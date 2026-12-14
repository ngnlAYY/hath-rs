//! 五类 TLS / HTTP/3 并发访客负载与响应校验，以及站点的证书。

use std::{
    future::poll_fn,
    net::{Ipv4Addr, SocketAddr},
    sync::Arc,
    time::{Duration, Instant},
};

use base64::{Engine, prelude::BASE64_STANDARD};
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
use rcgen::{CertificateParams, KeyPair};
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

use crate::Failure;

const ABREAST: usize = 4;
const PATIENCE: Duration = Duration::from_secs(120);
const NO_ERROR: VarInt = VarInt::from_u32(0x100);
/// 站点证书上的名字。
const NAME: &str = "hath.network";
/// 站点证书的 RSA-2048 私钥（PKCS#8）：公开的测试私钥，只用于本机回环握手。
const PKCS8: &str = "\
    MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCeP7wRuBs+B2BJ8598uNEikRDLDnRsA7AbTR/r\
    af5IGgcxSmXqWp7OhKLf+aFQhayY5gw/MXgrziedO/tkIeQ1IZoZDMRmi2JsvqrHGcqCJC5K2TcH3ZQ5Pfa7lf4y\
    R+W5AzNdZQaHDN6CxFoZuGeChLJC8y+YVhn6ke4poxBv8z7PXhdQ4Mz43hUxcYFvmA7MHNI1JIAxM6K3MY2JhrSP\
    e1wAEndZ9OyIxlKxlZi6wpqaY+GWQdY8TpPg/v43dq0bV3TmdN7cy7O1gR7EUKjduqXdkm9IwZUMle1J0TvlwykC\
    Ch1kfLIp2sPuizjHNljPJapJUJqMN1kn6R0Yf7eZAgMBAAECggEAIpZjkKvgqGoMTZ2F2ki6zQdP2FHMeF9F+nGc\
    7GM6RKALumY8aEBuPU0YHEP/Ug4lbzW4r4cscMaaOe+GPph5vHMfryHvO0pztLjnsqSccl1eENXxBTMU1n4Ik29x\
    I6Q7PXjJnTwbdSEG8SXhW4XGeexu2ds1J+KJww5qM4eEbDMyI1L1CrpJHN85MbjmVMVJzI3VxFXy6B8443LDuLwC\
    XIppaOJ2ebzeeAKp7PixXwB/UIJK0g0wGQ6lkBIPvRqgfq+vK3itIcOx6ECXic0MnEIMM1s/CQnp86RIzH41tZsM\
    MER/R8Rl/+fKeg+QRNWzfcpgChrwG22A9i+3nknCUQKBgQDNEuJ+p4/z9cnwa5PycFHeMVctymI0kmTxfQAapcWX\
    xUcdiUWosyB3R7cDl38YsdDzCC1HPjFJEu7OI7SPqavukOw3ffeRZNADRXZHAIXGRjvZNBZlZDeTUYbm3e/ii6Kt\
    TEJ4IbVai3jMDYKNHhfk1MV5/++igPBb0dtM3nKYmwKBgQDFjBDJPk9HHoYzxMF2cmCYOtdUdEWiFZVE3+jU1nZa\
    C6xz4OQft0ixygLoKkTasAzr97K4AWupJRt0Q/tMLtAmGpuatzNxvb228a17ks/9O8y2sKSsPOG9t6ilU4U7i3C7\
    j7xbxBthjNYF25B09wGQ3lGkzd12UmElu44soByx2wKBgQCas3dXclJfCHj5PD5UcrTfuDr62SSyYglyPwj4ETv5\
    HSJjvq1k8RQ5x0jhlcSUPXfSDsYRa3JEnNq3eSn6AlYoVv1Lc2RyMynUfe8W6ub/xvXZCbknba2bHbJ1sNEJBquG\
    rfOqqksj7fkHfd2RVTVTM8txGEiPP1OTAMG9wEWUpwKBgC/QBMgQcrOt6aFh/8khScvOgguI0Mm4G5a98uaAuch1\
    htnNFqmufMO7NxTmFiAv+BCstO7gOSSJPKnZQltgATUXv42kxajD2cULnYeJMxoBfTzCaDjfy2tVplXNbzPIPhLH\
    aTl0r4PeyHZGfCIzHofnpy8SPIXEzoqJaJHYdtl9AoGADfE60uR/RQUTnnbSUhZXhz+hSllpMaEZA+iMuyF5SJIt\
    qrlTufRUS33BI+mWADoqhx+bnQDvXG96sqOHCCIv1MbFGsmbp1KYfgmWkBE6gtM9QxdDr22HQ5EyM9fXNm6ElaPq\
    KGGHmtvCqBW7v79FxsPyQ2UWSw2LrQi6USDhGvI=";

/// 站点的自签名证书，以及用 `password` 打包成 PKCS#12 的证书与私钥。
pub(crate) fn identity(password: &str) -> Result<(CertificateDer<'static>, Vec<u8>), Failure> {
    let key = BASE64_STANDARD.decode(PKCS8)?;
    let pair = KeyPair::try_from(key.as_slice())?;
    let cert = CertificateParams::new(vec![NAME.to_owned()])?.self_signed(&pair)?.der().clone();
    let p12 = p12::PFX::new(&cert, &key, None, password, NAME)
        .ok_or("the certificate could not be packed as PKCS#12")?
        .to_der();
    Ok((cert, p12))
}

pub(crate) struct Site {
    pub(crate) address: SocketAddr,
    pub(crate) trusted: CertificateDer<'static>,
    pub(crate) files: Vec<HvFile>,
    pub(crate) key: String,
}

/// 一类访客：每路访客把全部文件取 `rounds` 轮，每一轮用新的配置。
#[derive(Clone, Copy)]
pub(crate) struct Manner {
    name: &'static str,
    rounds: usize,
    http3: bool,
    version: &'static SupportedProtocolVersion,
    group: &'static dyn SupportedKxGroup,
    suite: SupportedCipherSuite,
    resumes: bool,
}

pub(crate) fn manners() -> [Manner; 5] {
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

/// 进程到此刻用掉的 CPU 时间（用户态、内核态，毫秒）：`/proc/{pid}/stat` 里的 utime、stime（第 14、15
/// 项），单位 USER_HZ 在 Linux 上是 1/100 秒。
fn cpu(pid: Option<u32>) -> Option<(u64, u64)> {
    let stat = std::fs::read_to_string(format!("/proc/{}/stat", pid?)).ok()?;
    let mut ticks = stat.rsplit_once(") ")?.1.split(' ').skip(11).map(str::parse::<u64>);
    let (Some(Ok(user)), Some(Ok(system))) = (ticks.next(), ticks.next()) else { return None };
    Some((user * 10, system * 10))
}

/// 各类访客依次走一遍；client 是被访问的客户端进程，给了就连它每一类上花的 CPU 一起报。
pub(crate) async fn visit(
    site: &Arc<Site>,
    manners: [Manner; 5],
    client: Option<u32>,
) -> Result<Vec<String>, Failure> {
    let mut report = Vec::new();
    for m in manners {
        let (began, before) = (Instant::now(), cpu(client));
        let mut visitors: JoinSet<_> = (0..ABREAST).map(|_| m.visitor(Arc::clone(site))).collect();
        let mut tally = Tally::default();
        while let Some(visitor) = visitors.join_next().await {
            let called = visitor.map_err(Failure::from).flatten();
            tally.add(&called.map_err(|e| format!("{}: {e}", m.name))?);
        }
        if m.resumes && tally.resumed == 0 {
            return Err(format!("{}: no session was resumed", m.name).into());
        }
        let Tally { requests, bytes, resumed } = tally;
        let wall = began.elapsed().as_millis();
        let spent = before.zip(cpu(client)).map_or_else(String::new, |(before, after)| {
            format!(", client CPU {} + {} ms", after.0 - before.0, after.1 - before.1)
        });
        report.push(format!(
            "{}: {requests} requests, {} MiB, {resumed} handshakes resumed, {wall} ms{spent}",
            m.name,
            bytes >> 20
        ));
    }
    Ok(report)
}

impl Manner {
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
    use hath_protocol::request::{Route, route};
    use hath_protocol::sign::Credentials;
    use hyper::Response;
    use quinn::crypto::rustls::QuicServerConfig;
    use rustls::pki_types::PrivateKeyDer;
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn every_manner_visits_loopback_servers_and_reports() {
        // 回环上同一个端口号起 TLS（TCP）与 HTTP/3（UDP）两个只答 "hello" 的站点（不打包 PKCS#12，省时间）。
        let key = BASE64_STANDARD.decode(PKCS8).unwrap();
        let pair = KeyPair::try_from(key.as_slice()).unwrap();
        let trusted =
            CertificateParams::new(vec![NAME.into()]).unwrap().self_signed(&pair).unwrap();
        let trusted = trusted.der().clone();
        let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(default_provider()))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![trusted.clone()], PrivateKeyDer::Pkcs8(key.into()))
            .unwrap();
        tls.alpn_protocols = vec![b"h3".to_vec()];
        let tcp = TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).await.unwrap();
        let address = tcp.local_addr().unwrap();
        let quic = quinn::ServerConfig::with_crypto(Arc::new(
            QuicServerConfig::try_from(tls.clone()).unwrap(),
        ));
        let ep = Endpoint::server(quic, address).unwrap();
        let acc = TlsAcceptor::from(Arc::new(tls));
        tokio::spawn(async move {
            loop {
                let (s, _) = tcp.accept().await.unwrap();
                let acc = acc.clone();
                tokio::spawn(async move {
                    if let Ok(mut s) = acc.accept(s).await {
                        let _ = s.read(&mut [0u8; 512]).await;
                        let _ =
                            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello").await;
                        let _ = s.shutdown().await;
                    }
                });
            }
        });
        tokio::spawn(async move {
            loop {
                let inc = ep.accept().await.unwrap();
                tokio::spawn(async move {
                    let conn = h3_quinn::Connection::new(inc.await.unwrap());
                    let mut h3 = h3::server::builder().build(conn).await.unwrap();
                    while let Ok(Some(r)) = h3.accept().await {
                        let (_, mut stream) = r.resolve_request().await.unwrap();
                        // 和 hath-rs 一样先叫访客别再发：直接丢掉流的话 quinn 发的是 0 号码，访客晚一步 finish 就报错
                        stream.stop_sending(Code::H3_NO_ERROR);
                        stream.send_response(Response::new(())).await.unwrap();
                        stream.send_data(Bytes::from_static(b"hello")).await.unwrap();
                        stream.finish().await.unwrap();
                    }
                });
            }
        });
        let site =
            |files| Arc::new(Site { address, trusted: trusted.clone(), files, key: KEY.into() });
        let file = HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-5-jpg").unwrap();

        // 每类各一轮（两个文件，第二个续用第一个的会话）；训练时的轮数另行核对。
        assert_eq!(manners().map(|m| m.rounds), [8, 3, 1, 1, 4]);
        let once = manners().map(|m| Manner { rounds: 1, ..m });
        let report = visit(&site(vec![file; 2]), once, Some(std::process::id())).await.unwrap();
        let [resumed, full, chacha, tls12, h3] = report.try_into().unwrap();
        let start = |line: String, want| {
            assert!(line.starts_with(want) && line.contains(" ms, client CPU "), "{line}");
        };
        start(resumed, "TLS 1.3, sessions resumed: 8 requests, 0 MiB, ");
        start(full, "TLS 1.3, full handshakes: 8 requests, 0 MiB, 0 handshakes resumed, ");
        start(chacha, "TLS 1.3, X25519 and ChaCha20: 8 requests, 0 MiB, 0 handshakes resumed, ");
        start(tls12, "TLS 1.2: 8 requests, 0 MiB, 0 handshakes resumed, ");
        start(h3, "HTTP/3: 8 requests, 0 MiB, 0 handshakes resumed, ");

        // 访客的 /h/ 地址（keystamp、fileindex、xres）客户端认得。
        let creds = Credentials::new(7, KEY).unwrap();
        let routed = route(&target(&file, KEY), false, &creds, unix_now());
        assert_eq!(routed, Route::File { file, fileindex: "1".into(), xres: "org".into() });

        // 字节数对不上、“会话复用”一类一次也没续用，都报错，错误带着访问方式的名字。
        let long = HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-6-jpg").unwrap();
        let err = visit(&site(vec![long]), once, None).await.unwrap_err().to_string();
        assert_eq!(
            err,
            format!("TLS 1.3, sessions resumed: {long} came back as a success of 5 bytes")
        );
        let err = visit(&site(Vec::new()), once, None).await.unwrap_err().to_string();
        assert_eq!(err, "TLS 1.3, sessions resumed: no session was resumed");
    }
}
