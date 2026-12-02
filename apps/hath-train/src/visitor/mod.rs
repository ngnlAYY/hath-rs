//! 扮访客来取文件。平常的访客有几种来法（TLS 的版本、密钥交换、加密算法，续不续上回的会话，
//! 走不走 HTTP/3），各来若干回。训练时没走到的路，优化时会被当成用不着的冷代码，反倒比不按
//! 剖面优化时慢：平常走得多的路都要在这里，新添了访客走得到的热路径也要添进来。

use std::future::poll_fn;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use h3::client::SendRequest;
use h3::error::{Code, StreamError};
use h3_quinn::OpenStreams;
use hath_protocol::hvfile::HvFile;
use hath_protocol::settings::unix_now;
use hath_protocol::sign::sha1_hex;
use hyper::body::{Buf, Bytes};
use hyper::{Request, StatusCode};
use quinn::crypto::rustls::QuicClientConfig;
use quinn::{Endpoint, VarInt};
use rustls::client::Resumption;
use rustls::crypto::aws_lc_rs::{cipher_suite, default_provider, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, HandshakeKind, RootCertStore, SupportedCipherSuite, SupportedProtocolVersion,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::Failure;
use crate::identity::NAME;

/// 同一种来法，同时有这么多个访客在取。
const ABREAST: usize = 4;

/// 一个访客把全部文件取一遍，最多等这么久。
const PATIENCE: Duration = Duration::from_secs(120);

/// 访客走的时候关 HTTP/3 连接用的代号：没出什么事（H3_NO_ERROR）。
const NO_ERROR: VarInt = VarInt::from_u32(0x100);

/// 访客要去的地方和要取的东西。
pub(crate) struct Site {
    /// 客户端在这里提供服务。
    pub(crate) address: SocketAddr,
    /// 客户端出示的证书：访客只信这一张。
    pub(crate) trusted: CertificateDer<'static>,
    /// 要取的文件。
    pub(crate) files: Vec<HvFile>,
    /// 客户端密钥：请求地址上的戳是拿它签的。
    pub(crate) key: String,
}

/// 访客的一种来法。它只肯用这一个版本、这一组密钥交换和这一个加密算法，谈成的就一定是它们。
#[derive(Clone, Copy)]
struct Manner {
    name: &'static str,
    /// 每一路访客来几回。来一回是一个新的访客把全部文件取一遍。
    rounds: usize,
    http3: bool,
    version: &'static SupportedProtocolVersion,
    group: &'static dyn SupportedKxGroup,
    suite: SupportedCipherSuite,
    /// 取下一个文件时续着上一条连接的会话，不从头握手。
    resumes: bool,
}

/// 各种来法和各自的分量。绝大多数是浏览器：TLS 1.3、后量子的密钥交换、AES-GCM，一个页面上的
/// 图一张接一张地取，头一张之后都续着会话。其余几种来得少，来几回只为了那几条路不被当成冷的。
fn manners() -> [Manner; 5] {
    let tls13 = Manner {
        name: "TLS 1.3, sessions resumed",
        rounds: 8,
        http3: false,
        version: &TLS13,
        group: kx_group::X25519MLKEM768,
        suite: cipher_suite::TLS13_AES_128_GCM_SHA256,
        resumes: true,
    };
    [
        tls13,
        Manner {
            name: "TLS 1.3, full handshakes",
            rounds: 3,
            suite: cipher_suite::TLS13_AES_256_GCM_SHA384,
            resumes: false,
            ..tls13
        },
        Manner {
            name: "TLS 1.3, X25519 and ChaCha20",
            rounds: 1,
            group: kx_group::X25519,
            suite: cipher_suite::TLS13_CHACHA20_POLY1305_SHA256,
            resumes: false,
            ..tls13
        },
        Manner {
            name: "TLS 1.2",
            rounds: 1,
            version: &TLS12,
            group: kx_group::X25519,
            suite: cipher_suite::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
            resumes: false,
            ..tls13
        },
        // 一个访客的请求都在同一条连接上，握手只有一次，谈不上续会话
        Manner { name: "HTTP/3", rounds: 4, http3: true, resumes: false, ..tls13 },
    ]
}

/// 取了多少。
#[derive(Default)]
struct Tally {
    requests: usize,
    bytes: usize,
    /// 其中有多少次握手是续的上回的会话。
    resumed: usize,
}

impl Tally {
    fn add(&mut self, other: &Self) {
        self.requests += other.requests;
        self.bytes += other.bytes;
        self.resumed += other.resumed;
    }

    /// 记下取到了 file：答复得是成功的，正文得一个字节不差。没发成的不算练到了。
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

/// 各种来法挨个来一遍。回来的是每种来法取了多少，写给人看的。
pub(crate) async fn visit(site: &Arc<Site>) -> Result<Vec<String>, Failure> {
    let mut report = Vec::new();
    for manner in manners() {
        let mut visitors = JoinSet::new();
        for _ in 0..ABREAST {
            let site = Arc::clone(site);
            visitors.spawn(async move {
                let mut tally = Tally::default();
                for _ in 0..manner.rounds {
                    tally.add(&timeout(PATIENCE, manner.call(&site)).await??);
                }
                Ok::<_, Failure>(tally)
            });
        }
        let mut tally = Tally::default();
        while let Some(visitor) = visitors.join_next().await {
            let called = visitor.map_err(Failure::from).flatten();
            tally.add(&called.map_err(|failure| format!("{}: {failure}", manner.name))?);
        }
        if manner.resumes && tally.resumed == 0 {
            return Err(format!("{}: no session was resumed", manner.name).into());
        }
        let Tally { requests, bytes, resumed } = tally;
        report.push(format!(
            "{}: {requests} requests, {} MiB, {resumed} handshakes resumed",
            manner.name,
            bytes >> 20
        ));
    }
    Ok(report)
}

impl Manner {
    /// 一个新的访客（谁的会话都不记得）照这种来法把 site 的文件取一遍。
    async fn call(&self, site: &Site) -> Result<Tally, Failure> {
        let config = self.config(&site.trusted)?;
        if self.http3 { over_quic(config, site).await } else { over_tls(config, site).await }
    }

    /// 这种来法的访客握手时的讲究。
    fn config(&self, trusted: &CertificateDer<'static>) -> Result<ClientConfig, Failure> {
        let provider = CryptoProvider {
            cipher_suites: vec![self.suite],
            kx_groups: vec![self.group],
            ..default_provider()
        };
        let mut roots = RootCertStore::empty();
        roots.add(trusted.clone())?;
        let mut config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_protocol_versions(&[self.version])?
            .with_root_certificates(roots)
            .with_no_client_auth();
        if !self.resumes {
            config.resumption = Resumption::disabled();
        }
        Ok(config)
    }
}

/// 经 TLS 一个接一个地取：每个文件一条连接、一次握手，同官方客户端打交道就是这样。
async fn over_tls(config: ClientConfig, site: &Site) -> Result<Tally, Failure> {
    let connector = TlsConnector::from(Arc::new(config));
    let mut tally = Tally::default();
    for file in &site.files {
        let socket = TcpStream::connect(site.address).await?;
        let mut stream = connector.connect(ServerName::try_from(NAME)?, socket).await?;
        let resumed = stream.get_ref().1.handshake_kind() == Some(HandshakeKind::Resumed);
        tally.resumed += usize::from(resumed);
        let request = format!("GET {} HTTP/1.1\r\nHost: {NAME}\r\n\r\n", target(file, &site.key));
        stream.write_all(request.as_bytes()).await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        let head = response.windows(4).position(|end| end == b"\r\n\r\n");
        let head = head.ok_or("a response without an end to its head")?;
        tally.took(file, response.starts_with(b"HTTP/1.1 200 "), response.len() - head - 4)?;
    }
    Ok(tally)
}

/// 经 HTTP/3 取：一条连接，文件在上面一起取，浏览器就是这样。
async fn over_quic(mut config: ClientConfig, site: &Site) -> Result<Tally, Failure> {
    config.alpn_protocols = vec![b"h3".to_vec()];
    let config = quinn::ClientConfig::new(Arc::new(QuicClientConfig::try_from(config)?));
    let endpoint = Endpoint::client(SocketAddr::from((Ipv4Addr::LOCALHOST, 0)))?;
    let connection = endpoint.connect_with(config, site.address, NAME)?.await?;
    let (mut driver, requests) =
        h3::client::new(h3_quinn::Connection::new(connection.clone())).await?;
    // 客户端那边发来的设置和道别，要有人一直读着
    tokio::spawn(async move { poll_fn(|cx| driver.poll_close(cx)).await });

    let mut fetches = JoinSet::new();
    for file in &site.files {
        let (requests, file, target) = (requests.clone(), *file, target(file, &site.key));
        fetches.spawn(async move { fetch(requests, target).await.map(|fetched| (file, fetched)) });
    }
    let mut tally = Tally::default();
    while let Some(fetched) = fetches.join_next().await {
        let (file, (ok, received)) = fetched??;
        tally.took(&file, ok, received)?;
    }
    // 访客走了，说一声：客户端那边不必等到连接闲得超时
    connection.close(NO_ERROR, b"");
    endpoint.wait_idle().await;
    Ok(tally)
}

/// 在一条 HTTP/3 连接上要 target。回来的是答复是不是成功，和正文的字节数。
async fn fetch(
    mut requests: SendRequest<OpenStreams, Bytes>,
    target: String,
) -> Result<(bool, usize), Failure> {
    let request = Request::get(format!("https://{NAME}{target}")).body(())?;
    let mut stream = requests.send_request(request).await?;
    // 客户端读完请求头就叫访客这一边别再发了（H3_NO_ERROR），不等请求的末尾。叫停赶在 finish 前头
    // 到的话 finish 就失败：这不算出错，响应照读（RFC 9114 第 4.1 节：不得因此丢掉完整的响应）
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

/// 取 file 的请求地址。上面的戳本是服务器拿客户端密钥 key 签的，客户端要验。
fn target(file: &HvFile, key: &str) -> String {
    let time = unix_now();
    let stamp = sha1_hex(&format!("{time}-{file}-{key}-hotlinkthis"));
    format!("/h/{file}/keystamp={time}-{};fileindex=1;xres=org/x.jpg", &stamp[..10])
}

#[cfg(test)]
mod tests {
    use hath_protocol::sign::Credentials;

    use super::*;
    use crate::identity;

    const KEY: &str = "abcdefghij0123456789";

    fn file() -> HvFile {
        HvFile::parse("da39a3ee5e6b4b0d3255bfef95601890afd80709-5-jpg").unwrap()
    }

    #[test]
    fn the_stamp_on_a_request_is_one_the_client_accepts() {
        let file = file();
        let target = target(&file, KEY);

        let rest = target.strip_prefix(&format!("/h/{file}/keystamp=")).unwrap();
        let (stamp, rest) = rest.split_once(';').unwrap();
        assert_eq!(rest, "fileindex=1;xres=org/x.jpg");
        let credentials = Credentials::new(7, KEY).unwrap();
        assert!(credentials.verify_keystamp(stamp, &file.to_string(), unix_now()));
        let other = Credentials::new(7, "abcdefghij012345678X").unwrap();
        assert!(!other.verify_keystamp(stamp, &file.to_string(), unix_now()));
    }

    #[test]
    fn every_manner_is_one_a_visitor_can_come_by() {
        let trusted = identity::issue(KEY).unwrap().certificate;
        for manner in manners() {
            let config = manner.config(&trusted);
            assert!(config.is_ok(), "{}: {:?}", manner.name, config.err());
        }
    }

    #[test]
    fn a_file_that_came_back_short_or_refused_is_not_counted() {
        let (file, mut tally) = (file(), Tally::default());

        assert!(tally.took(&file, true, 4).is_err());
        assert!(tally.took(&file, false, 5).is_err());
        assert_eq!((tally.requests, tally.bytes), (0, 0));
        tally.took(&file, true, 5).unwrap();
        assert_eq!((tally.requests, tally.bytes), (1, 5));
    }
}
