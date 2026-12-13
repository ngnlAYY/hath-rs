//! 五类 TLS / HTTP/3 并发访客负载与响应校验。

use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use h3::{
    client::SendRequest,
    error::{Code, StreamError},
};
use h3_quinn::OpenStreams;
use hath_protocol::{hvfile::HvFile, settings::unix_now, sign::sha1_hex};
use hyper::{
    Request, StatusCode,
    body::{Buf, Bytes},
};
use quinn::{Endpoint, VarInt, crypto::rustls::QuicClientConfig};
use rustls::crypto::aws_lc_rs::{cipher_suite as cs, default_provider, kx_group as kx};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore, SupportedCipherSuite, SupportedProtocolVersion,
    client::Resumption,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::TcpStream,
    task::JoinSet,
    time::timeout,
};
use tokio_rustls::TlsConnector;

use crate::{Failure, identity::NAME};

const ABREAST: usize = 4;
const PATIENCE: Duration = Duration::from_secs(120);
const NO_ERROR: VarInt = VarInt::from_u32(0x100);

pub(crate) struct Site {
    pub(crate) address: SocketAddr,
    pub(crate) trusted: CertificateDer<'static>,
    pub(crate) files: Vec<HvFile>,
    pub(crate) key: String,
}

#[derive(Clone, Copy)]
struct Manner {
    name: &'static str,
    rounds: usize,
    http3: bool,
    version: &'static SupportedProtocolVersion,
    group: &'static dyn SupportedKxGroup,
    suite: SupportedCipherSuite,
    resumes: bool,
}

fn manners() -> [Manner; 5] {
    let (a256, ch) = (cs::TLS13_AES_256_GCM_SHA384, cs::TLS13_CHACHA20_POLY1305_SHA256);
    let (r12, x) = (cs::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256, kx::X25519);
    let b = Manner {
        name: "TLS 1.3, sessions resumed",
        rounds: 8,
        http3: false,
        version: &TLS13,
        group: kx::X25519MLKEM768,
        suite: cs::TLS13_AES_128_GCM_SHA256,
        resumes: false,
    };
    [
        Manner { resumes: true, ..b },
        Manner { name: "TLS 1.3, full handshakes", rounds: 3, suite: a256, ..b },
        Manner { name: "TLS 1.3, X25519 and ChaCha20", rounds: 1, group: x, suite: ch, ..b },
        Manner { name: "TLS 1.2", rounds: 1, version: &TLS12, group: x, suite: r12, ..b },
        Manner { name: "HTTP/3", rounds: 4, http3: true, ..b },
    ]
}

#[derive(Default)]
struct Tally {
    requests: usize,
    bytes: usize,
    resumed: usize,
}

impl Tally {
    fn add(&mut self, other: &Self) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.resumed += other.resumed;
    }

    fn took(&mut self, file: &HvFile, ok: bool, received: usize) -> Result<(), Failure> {
        if !ok || u32::try_from(received) != Ok(file.size()) {
            let status = if ok { "success" } else { "failure" };
            return Err(format!("{file} came back as a {status} of {received} bytes").into());
        }
        self.requests += 1;
        self.bytes += received;
        Ok(())
    }
}

/// 进程到此刻用掉的 CPU 时间（用户态、内核态，毫秒），读自 /proc。
fn cpu(pid: Option<u32>) -> Option<(u64, u64)> {
    ticks(&std::fs::read_to_string(format!("/proc/{}/stat", pid?)).ok()?)
}

/// `/proc/{pid}/stat` 里的 utime、stime（第 14、15 项）：单位 USER_HZ 在 Linux 上是 1/100 秒。
fn ticks(stat: &str) -> Option<(u64, u64)> {
    let mut ticks = stat.rsplit_once(") ")?.1.split(' ').skip(11).map(str::parse::<u64>);
    Some((ticks.next()?.ok()? * 10, ticks.next()?.ok()? * 10))
}

/// 各类访客依次走一遍；client 是被访问的客户端进程，给了就连它每一类上花的 CPU 一起报。
pub(crate) async fn visit(site: &Arc<Site>, client: Option<u32>) -> Result<Vec<String>, Failure> {
    let mut report = Vec::new();
    for m in manners() {
        let (began, before) = (Instant::now(), cpu(client));
        let mut visitors = JoinSet::new();
        for _ in 0..ABREAST {
            visitors.spawn(m.visitor(Arc::clone(site)));
        }
        let mut tally = Tally::default();
        while let Some(visitor) = visitors.join_next().await {
            let called = visitor.map_err(Failure::from).flatten();
            tally.add(&called.map_err(|e| format!("{}: {e}", m.name))?);
        }
        if m.resumes && tally.resumed == 0 {
            return Err(format!("{}: no session was resumed", m.name).into());
        }
        let wall = began.elapsed().as_millis();
        let spent = before.zip(cpu(client)).map_or_else(String::new, |(before, after)| {
            format!(", client CPU {} + {} ms", after.0 - before.0, after.1 - before.1)
        });
        report.push(format!(
            "{}: {} requests, {} MiB, {} handshakes resumed, {wall} ms{spent}",
            m.name,
            tally.requests,
            tally.bytes >> 20,
            tally.resumed
        ));
    }
    Ok(report)
}

impl Manner {
    /// 一路访客：每一轮用新的配置把全部文件取一遍。
    async fn visitor(self, site: Arc<Site>) -> Result<Tally, Failure> {
        let mut tally = Tally::default();
        for _ in 0..self.rounds {
            let cfg = self.config(&site.trusted)?;
            let round = async {
                if self.http3 { over_quic(cfg, &site).await } else { over_tls(cfg, &site).await }
            };
            tally.add(&timeout(PATIENCE, round).await??);
        }
        Ok(tally)
    }

    fn config(&self, trusted: &CertificateDer<'static>) -> Result<ClientConfig, Failure> {
        let provider = CryptoProvider {
            cipher_suites: vec![self.suite],
            kx_groups: vec![self.group],
            ..default_provider()
        };
        let mut roots = RootCertStore::empty();
        roots.add(trusted.clone())?;
        let mut cfg = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[self.version])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if !self.resumes {
            cfg.resumption = Resumption::disabled();
        }
        Ok(cfg)
    }
}

async fn over_tls(config: ClientConfig, site: &Site) -> Result<Tally, Failure> {
    let connector = TlsConnector::from(Arc::new(config));
    let mut tally = Tally::default();
    for file in &site.files {
        let mut stream = connector
            .connect(ServerName::try_from(NAME)?, TcpStream::connect(site.address).await?)
            .await?;
        tally.resumed +=
            usize::from(stream.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed));
        let req = format!("GET {} HTTP/1.1\r\nHost: {NAME}\r\n\r\n", target(file, &site.key));
        stream.write_all(req.as_bytes()).await?;
        let mut resp = Vec::new();
        stream.read_to_end(&mut resp).await?;
        let head = resp
            .windows(4)
            .position(|e| e == b"\r\n\r\n")
            .ok_or("a response without an end to its head")?;
        tally.took(file, resp.starts_with(b"HTTP/1.1 200 "), resp.len() - head - 4)?;
    }
    Ok(tally)
}

async fn over_quic(mut config: ClientConfig, site: &Site) -> Result<Tally, Failure> {
    config.alpn_protocols = vec![b"h3".to_vec()];
    let cfg = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config)?));
    let ep = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let conn = ep.connect_with(cfg, site.address, NAME)?.await?;
    let (mut driver, requests) = h3::client::new(h3_quinn::Connection::new(conn.clone())).await?;
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });

    let mut fetches = JoinSet::new();
    for file in &site.files {
        let (requests, file, target) = (requests.clone(), *file, target(file, &site.key));
        fetches.spawn(async move { fetch(requests, target).await.map(|r| (file, r)) });
    }
    let mut tally = Tally::default();
    while let Some(fetched) = fetches.join_next().await {
        let (file, (ok, received)) = fetched??;
        tally.took(&file, ok, received)?;
    }
    conn.close(NO_ERROR, b"");
    ep.wait_idle().await;
    Ok(tally)
}

async fn fetch(
    mut requests: SendRequest<OpenStreams, Bytes>,
    target: String,
) -> Result<(bool, usize), Failure> {
    let mut stream =
        requests.send_request(Request::get(format!("https://{NAME}{target}")).body(())?).await?;
    // 客户端读完请求头即可关闭对端写流（H3_NO_ERROR），依 RFC 9114 §4.1 仍须正常读完响应。
    match stream.finish().await {
        Ok(()) | Err(StreamError::RemoteTerminate { code: Code::H3_NO_ERROR, .. }) => {}
        Err(error) => return Err(error.into()),
    }
    let ok = stream.recv_response().await?.status() == StatusCode::OK;
    let mut received = 0;
    while let Some(chunk) = stream.recv_data().await? {
        received += chunk.remaining();
    }
    Ok((ok, received))
}

fn target(file: &HvFile, key: &str) -> String {
    let time = unix_now();
    let stamp = sha1_hex(&format!("{time}-{file}-{key}-hotlinkthis"));
    format!("/h/{file}/keystamp={time}-{};fileindex=1;xres=org/x.jpg", &stamp[..10])
}

#[cfg(test)]
mod tests {
    use hath_protocol::sign::Credentials;
    use hyper::Response;
    use quinn::crypto::rustls::QuicServerConfig;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;
    use crate::identity;

    const KEY: &str = "abcdefghij0123456789";

    fn sample() -> HvFile {
        HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-5-jpg").unwrap()
    }

    #[test]
    fn keystamp_config_and_tally_checks() {
        let file = sample();
        let target = target(&file, KEY);
        let (stamp, rest) =
            target.strip_prefix(&format!("/h/{file}/keystamp=")).unwrap().split_once(';').unwrap();
        assert_eq!(rest, "fileindex=1;xres=org/x.jpg");
        let check = |k| {
            Credentials::new(7, k).unwrap().verify_keystamp(stamp, &file.to_string(), unix_now())
        };
        assert!(check(KEY) && !check("abcdefghij012345678X"));

        let trusted = identity::issue(KEY).unwrap().certificate;
        for m in manners() {
            assert!(m.config(&trusted).is_ok(), "{}", m.name);
        }

        let mut tally = Tally::default();
        assert!(tally.took(&file, true, 4).is_err() && tally.took(&file, false, 5).is_err());
        tally.took(&file, true, 5).unwrap();
        tally.add(&Tally { requests: 2, bytes: 10, resumed: 1 });
        assert_eq!((tally.requests, tally.bytes, tally.resumed), (3, 15, 1));
    }

    /// 回环上同一个端口号起 TLS（TCP）与 HTTP/3（UDP）两个只答 "hello" 的站点。
    async fn mock_site(files: usize) -> Site {
        let trusted = identity::issue(KEY).unwrap().certificate;
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = tcp.local_addr().unwrap();
        let acc = TlsAcceptor::from(Arc::new(identity::tests::server_tls(&[])));
        tokio::spawn(async move {
            while let Ok((s, _)) = tcp.accept().await {
                let acc = acc.clone();
                tokio::spawn(async move {
                    let mut s = acc.accept(s).await.unwrap();
                    let _ = s.read(&mut [0u8; 512]).await.unwrap();
                    s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                        .await
                        .unwrap();
                    let _ = s.shutdown().await;
                });
            }
        });
        let qcfg = QuicServerConfig::try_from(identity::tests::server_tls(&[b"h3"])).unwrap();
        let ep =
            Endpoint::server(quinn::ServerConfig::with_crypto(Arc::new(qcfg)), address).unwrap();
        tokio::spawn(async move {
            while let Some(inc) = ep.accept().await {
                tokio::spawn(async move {
                    let mut h3 = h3::server::builder()
                        .build(h3_quinn::Connection::new(inc.await.unwrap()))
                        .await
                        .unwrap();
                    while let Ok(Some(r)) = h3.accept().await {
                        let (_, mut stream) = r.resolve_request().await.unwrap();
                        stream.send_response(Response::new(())).await.unwrap();
                        stream.send_data(Bytes::from_static(b"hello")).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                });
            }
        });
        Site { address, trusted, files: vec![sample(); files], key: KEY.into() }
    }

    #[test]
    fn cpu_ticks_come_from_the_fields_after_the_command_name() {
        let stat = "7 (a b) c) S 1 1 1 0 -1 4194560 100 0 0 0 7 3 0 0 20 0 1 0";
        assert_eq!(ticks(stat), Some((70, 30)));
        assert_eq!(ticks("7 (x) S 1"), None);
        assert_eq!(ticks("7 (x) S 1 1 1 0 -1 4 1 0 0 0 a b"), None);
        assert_eq!(cpu(None), None);
        assert!(cpu(Some(std::process::id())).is_some());
    }

    #[tokio::test]
    async fn every_manner_visits_loopback_servers_and_reports() {
        let site = Arc::new(mock_site(2).await);
        let report = visit(&site, Some(std::process::id())).await.unwrap();
        let [resumed, full, chacha, tls12, h3] = report.as_slice() else { panic!("{report:?}") };
        let start = |line: &str, want: &str| assert!(line.starts_with(want), "{line}");
        start(resumed, "TLS 1.3, sessions resumed: 64 requests, 0 MiB, ");
        start(full, "TLS 1.3, full handshakes: 24 requests, 0 MiB, 0 handshakes resumed, ");
        start(chacha, "TLS 1.3, X25519 and ChaCha20: 8 requests, 0 MiB, 0 handshakes resumed, ");
        start(tls12, "TLS 1.2: 8 requests, 0 MiB, 0 handshakes resumed, ");
        start(h3, "HTTP/3: 32 requests, 0 MiB, 0 handshakes resumed, ");
        assert!(report.iter().all(|l| l.contains(" ms, client CPU ")), "{report:?}");

        // 没有 pid 就不报 CPU；没有谁在听，则错误带着访问方式的名字。
        let quiet = visit(&site, None).await.unwrap();
        assert!(quiet.iter().all(|l| l.ends_with(" ms")), "{quiet:?}");
        let dead = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = dead.local_addr().unwrap();
        drop(dead);
        let site = Arc::new(Site {
            address,
            trusted: site.trusted.clone(),
            files: Vec::new(),
            key: KEY.into(),
        });
        let err = visit(&site, None).await.unwrap_err().to_string();
        assert_eq!(err, "TLS 1.3, sessions resumed: no session was resumed");
    }
}
