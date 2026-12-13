//! TLS 与 QUIC 握手配置：按本机硬件与对端偏好选择 AES/ChaCha20 套件。

use std::io;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::aws_lc_rs::cipher_suite::{
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::server::{
    Acceptor, NoServerSessionStorage, ResolvesServerCert, ServerSessionMemoryCache,
};
use rustls::{CipherSuite, ServerConfig, SupportedCipherSuite, SupportedProtocolVersion};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

const CHACHA: [CipherSuite; 3] = [
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];
const QUIC_SESSIONS: usize = 65536;

fn aes_first() -> Vec<SupportedCipherSuite> {
    vec![
        TLS13_AES_128_GCM_SHA256,
        TLS13_AES_256_GCM_SHA384,
        TLS13_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
        TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
        TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
        TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    ]
}

fn chacha_first() -> Vec<SupportedCipherSuite> {
    let mut suites = aes_first();
    suites.sort_by_key(|suite| !CHACHA.contains(&suite.suite()));
    suites
}

#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) fn hardware_aes() -> bool {
    std::arch::is_x86_feature_detected!("aes")
}

#[cfg(target_arch = "aarch64")]
pub(super) fn hardware_aes() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
}

#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn hardware_aes() -> bool {
    false
}

/// TCP 与 QUIC 共用的服务端配置骨架：套件按我们排的顺序选，不按对端的。
fn base(
    cipher_suites: Vec<SupportedCipherSuite>,
    versions: &[&'static SupportedProtocolVersion],
    identity: Arc<dyn ResolvesServerCert>,
) -> io::Result<ServerConfig> {
    let provider =
        CryptoProvider { cipher_suites, ..rustls::crypto::aws_lc_rs::default_provider() };
    let builder = ServerConfig::builder_with_provider(Arc::new(provider));
    builder.with_protocol_versions(versions).map_err(io::Error::other).map(|builder| {
        let mut config = builder.with_no_client_auth().with_cert_resolver(identity);
        config.ignore_client_order = true;
        config
    })
}

pub(super) fn quic(
    identity: Arc<dyn ResolvesServerCert>,
    hardware_aes: bool,
) -> io::Result<ServerConfig> {
    let cipher_suites = if hardware_aes { aes_first() } else { chacha_first() };
    base(cipher_suites, &[&rustls::version::TLS13], identity).map(|mut config| {
        config.session_storage = ServerSessionMemoryCache::new(QUIC_SESSIONS);
        config.send_tls13_tickets = 1;
        config.max_early_data_size = u32::MAX;
        config.send_half_rtt_data = true;
        config.alpn_protocols = vec![b"h3".to_vec()];
        config
    })
}

pub(super) struct Tls {
    usual: Arc<ServerConfig>,
    chacha_first: Arc<ServerConfig>,
}

impl Tls {
    pub(super) fn new(
        identity: Arc<dyn ResolvesServerCert>,
        hardware_aes: bool,
    ) -> io::Result<Self> {
        let ticketer = rustls::crypto::aws_lc_rs::Ticketer::new().map_err(io::Error::other)?;
        let config = |cipher_suites| {
            base(cipher_suites, rustls::DEFAULT_VERSIONS, identity.clone()).map(|mut config| {
                config.ticketer = ticketer.clone();
                config.session_storage = Arc::new(NoServerSessionStorage {});
                config.send_tls13_tickets = 1;
                Arc::new(config)
            })
        };
        let chacha_first = config(chacha_first())?;
        let usual = if hardware_aes { config(aes_first())? } else { chacha_first.clone() };
        Ok(Self { usual, chacha_first })
    }

    pub(super) async fn accept(&self, stream: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let config = self.config_for(start.client_hello().cipher_suites()).clone();
        start.into_stream(config).await
    }

    /// 对端最想要的、我们也有的套件是 ChaCha20 时用 ChaCha20 打头的那套配置。
    fn config_for(&self, offered: &[CipherSuite]) -> &Arc<ServerConfig> {
        let ours = &self.usual.crypto_provider().cipher_suites;
        let favourite = offered.iter().find(|&&suite| ours.iter().any(|our| our.suite() == suite));
        let chacha = favourite.is_some_and(|suite| CHACHA.contains(suite));
        if chacha { &self.chacha_first } else { &self.usual }
    }
}

#[cfg(test)]
mod tests {
    use rustls::server::ResolvesServerCertUsingSni;

    use super::*;

    #[test]
    fn suites_follow_the_hardware_and_the_clients_favourite() {
        let first = |config: &ServerConfig| config.crypto_provider().cipher_suites[0].suite();
        let identity = || Arc::new(ResolvesServerCertUsingSni::new());
        let [software, hardware] = [false, true].map(|aes| Tls::new(identity(), aes).unwrap());
        let (grease, aes, chacha) = (
            CipherSuite::Unknown(0x0a0a),
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        );
        for (tls, offered, expected) in [
            (&hardware, &[grease, aes, chacha][..], aes),
            (&hardware, &[grease, chacha, aes], chacha),
            (&hardware, &[grease], aes),
            (&software, &[aes], chacha),
        ] {
            let config = tls.config_for(offered);
            assert_eq!(first(config), expected, "{offered:?}");
            assert!(config.ignore_client_order);
        }
        for (hardware_aes, expected) in [(true, aes), (false, chacha)] {
            assert_eq!(first(&quic(identity(), hardware_aes).unwrap()), expected);
        }
    }
}
