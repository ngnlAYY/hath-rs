//! TLS 握手用的配置。密码套件由这一头来挑：这台机器算 AES 有硬件帮忙就先 AES，没有就先
//! ChaCha20；对端最想用 ChaCha20 的话依它，多半是它那一头算 AES 没有硬件帮忙。
//!
//! 对端收得了压缩过的证书就压了再发，握手能少发些字节。这是 rustls 自己做的，条件是编进了
//! brotli 和 zlib。

use std::io;
use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::crypto::ring::cipher_suite::{
    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256, TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256, TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
    TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384, TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
    TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256,
};
use rustls::server::{
    Acceptor, NoServerSessionStorage, ResolvesServerCert, ServerSessionMemoryCache,
};
use rustls::{CipherSuite, ServerConfig, SupportedCipherSuite};
use tokio::net::TcpStream;
use tokio_rustls::LazyConfigAcceptor;
use tokio_rustls::server::TlsStream;

use super::kx::X25519MlKem768;

/// 用 ChaCha20 的密码套件。
const CHACHA: [CipherSuite; 3] = [
    CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
    CipherSuite::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
];

/// 这边会的密码套件，照算 AES 有硬件帮忙时的先后排；128 位的已经够用，比 256 位的省事。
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

/// 同样这些套件，用 ChaCha20 的提到前面。
fn chacha_first() -> Vec<SupportedCipherSuite> {
    let (mut suites, rest): (Vec<_>, Vec<_>) =
        aes_first().into_iter().partition(|suite| CHACHA.contains(&suite.suite()));
    suites.extend(rest);
    suites
}

/// 这台机器算 AES 有没有硬件帮忙。
#[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
pub(super) fn hardware_aes() -> bool {
    std::arch::is_x86_feature_detected!("aes")
}

/// 这台机器算 AES 有没有硬件帮忙。
#[cfg(target_arch = "aarch64")]
pub(super) fn hardware_aes() -> bool {
    std::arch::is_aarch64_feature_detected!("aes")
}

/// 这台机器算 AES 有没有硬件帮忙。这种机器上看不出来，当作没有。
#[cfg(not(any(target_arch = "x86", target_arch = "x86_64", target_arch = "aarch64")))]
pub(super) fn hardware_aes() -> bool {
    false
}

/// 握手用的各样算法：密码套件照 cipher_suites 的先后；密钥交换在 ring 会的那几组之外，再加上
/// 后量子的一组。用哪一组依对端的喜好，这边的先后不起作用。
fn provider(cipher_suites: Vec<SupportedCipherSuite>) -> CryptoProvider {
    let mut provider = CryptoProvider { cipher_suites, ..rustls::crypto::ring::default_provider() };
    provider.kx_groups.insert(0, &X25519MlKem768);
    provider
}

/// QUIC 握手时，服务这边替回头客存着这么多个会话，与 hath-rust 一样。
const QUIC_SESSIONS: usize = 65536;

/// QUIC 上握手用的配置。QUIC 只用 TLS 1.3。密码套件的先后只看这台机器的硬件：quinn 要在看到
/// 对端报出哪些套件之前就把配置定下来，没法再照对端的喜好换一份。
pub(super) fn quic(
    identity: Arc<dyn ResolvesServerCert>,
    hardware_aes: bool,
) -> io::Result<ServerConfig> {
    let cipher_suites = if hardware_aes { aes_first() } else { chacha_first() };
    let mut config = ServerConfig::builder_with_provider(Arc::new(provider(cipher_suites)))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_cert_resolver(identity);
    config.ignore_client_order = true;
    // 回头客可以在头一个包里就把请求带来（0-RTT）。这样恢复的会话得存在服务这边，光靠票据不行
    config.session_storage = ServerSessionMemoryCache::new(QUIC_SESSIONS);
    config.send_tls13_tickets = 1;
    config.max_early_data_size = u32::MAX;
    config.send_half_rtt_data = true;
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
}

/// 握手用的两份配置，只差在密码套件的先后上。
pub(super) struct Tls {
    /// 平常用的。
    usual: Arc<ServerConfig>,
    /// 对端最想用 ChaCha20 时用的。
    chacha_first: Arc<ServerConfig>,
}

impl Tls {
    /// 握手时出示 identity 给的证书。hardware_aes 是这台机器算 AES 有没有硬件帮忙。
    pub(super) fn new(
        identity: Arc<dyn ResolvesServerCert>,
        hardware_aes: bool,
    ) -> io::Result<Self> {
        // 会话靠票据恢复，状态由客户端带着，服务这边一个也不存：存的话只记得住最近的几百个，
        // 来的人一多，回头客就都得从头握手。两份配置共用一个发票据的，哪一份发的票据都认
        let ticketer = rustls::crypto::ring::Ticketer::new().map_err(io::Error::other)?;
        let config = |cipher_suites| -> io::Result<Arc<ServerConfig>> {
            let mut config = ServerConfig::builder_with_provider(Arc::new(provider(cipher_suites)))
                .with_safe_default_protocol_versions()
                .map_err(io::Error::other)?
                .with_no_client_auth()
                .with_cert_resolver(identity.clone());
            config.ignore_client_order = true;
            config.ticketer = ticketer.clone();
            config.session_storage = Arc::new(NoServerSessionStorage {});
            config.send_tls13_tickets = 1;
            Ok(Arc::new(config))
        };
        let chacha_first = config(chacha_first())?;
        let usual = if hardware_aes { config(aes_first())? } else { chacha_first.clone() };
        Ok(Self { usual, chacha_first })
    }

    /// 与刚连进来的对端握手。
    pub(super) async fn accept(&self, stream: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let config = self.config_for(start.client_hello().cipher_suites()).clone();
        start.into_stream(config).await
    }

    /// 对端按 offered 的先后报出它会的套件时用哪一份配置。它最想用的，是其中这边也会的头一个：
    /// 排在更前面的那些这边不认识的（比如浏览器塞进去占位的 GREASE）不算数。
    fn config_for(&self, offered: &[CipherSuite]) -> &Arc<ServerConfig> {
        let ours = &self.usual.crypto_provider().cipher_suites;
        let favourite = offered.iter().find(|&&suite| ours.iter().any(|our| our.suite() == suite));
        if favourite.is_some_and(|suite| CHACHA.contains(suite)) {
            &self.chacha_first
        } else {
            &self.usual
        }
    }
}

#[cfg(test)]
mod tests {
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection};

    use super::*;
    use crate::cert::{Identity, Issued};

    /// 一张给 hath.network 的证书：握手时出示它的那一头，和证书本身。
    fn identity() -> (Arc<Identity>, CertificateDer<'static>) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()).into();
        let provider = rustls::crypto::ring::default_provider();
        let certificate = issued.cert.der().clone();
        let key = CertifiedKey::from_der(vec![certificate.clone()], key, &provider).unwrap();
        let identity = Identity::new(Issued { key: Arc::new(key), not_after: 0 }, false);
        (Arc::new(identity), certificate)
    }

    fn tls(hardware_aes: bool) -> Tls {
        Tls::new(identity().0, hardware_aes).unwrap()
    }

    /// 只会 X25519MLKEM768 这一组、只信任 trusted 的对端，与用 config 的服务把握手做完；
    /// 返回服务这边看到的定下来的是哪一组。
    fn post_quantum_handshake(
        config: Arc<ServerConfig>,
        trusted: CertificateDer<'static>,
    ) -> NamedGroup {
        let mut roots = RootCertStore::empty();
        roots.add(trusted).unwrap();
        let provider = CryptoProvider {
            kx_groups: vec![&X25519MlKem768],
            ..rustls::crypto::ring::default_provider()
        };
        let client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let name = "hath.network".try_into().unwrap();
        let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
        let mut server = ServerConnection::new(config).unwrap();
        while client.is_handshaking() || server.is_handshaking() {
            let mut sent = Vec::new();
            client.write_tls(&mut sent).unwrap();
            server.read_tls(&mut sent.as_slice()).unwrap();
            server.process_new_packets().unwrap();
            let mut sent = Vec::new();
            server.write_tls(&mut sent).unwrap();
            client.read_tls(&mut sent.as_slice()).unwrap();
            client.process_new_packets().unwrap();
        }
        server.negotiated_key_exchange_group().unwrap().name()
    }

    /// 对端按 offered 的先后报出它会的套件，握手定下来用的是哪一个。
    fn agreed(tls: &Tls, offered: &[SupportedCipherSuite]) -> CipherSuite {
        let provider = CryptoProvider {
            cipher_suites: offered.to_vec(),
            ..rustls::crypto::ring::default_provider()
        };
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let name = "hath.network".try_into().unwrap();
        let mut client = ClientConnection::new(Arc::new(config), name).unwrap();
        let mut hello = Vec::new();
        client.write_tls(&mut hello).unwrap();

        let mut acceptor = Acceptor::default();
        acceptor.read_tls(&mut hello.as_slice()).unwrap();
        let accepted = acceptor.accept().map_err(|(error, _)| error).unwrap().unwrap();
        let config = tls.config_for(accepted.client_hello().cipher_suites()).clone();
        let server = accepted.into_connection(config).map_err(|(error, _)| error).unwrap();
        server.negotiated_cipher_suite().unwrap().suite()
    }

    #[test]
    fn with_hardware_aes_the_peer_gets_aes_128_unless_chacha_is_what_it_likes_best() {
        let tls = tls(true);
        // 对端把 256 位的排在前面，但先后由这一头定
        let offered =
            [TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_128_GCM_SHA256];
        assert_eq!(agreed(&tls, &offered), CipherSuite::TLS13_AES_128_GCM_SHA256);
        let offered =
            [TLS13_CHACHA20_POLY1305_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];
        assert_eq!(agreed(&tls, &offered), CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);

        // 只会 TLS 1.2 的对端也一样
        let offered = [
            TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ];
        assert_eq!(agreed(&tls, &offered), CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256);
        let offered = [
            TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
        ];
        assert_eq!(
            agreed(&tls, &offered),
            CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
        );
    }

    #[test]
    fn without_hardware_aes_the_peer_gets_chacha_whatever_it_likes_best() {
        let tls = tls(false);
        let offered =
            [TLS13_AES_128_GCM_SHA256, TLS13_AES_256_GCM_SHA384, TLS13_CHACHA20_POLY1305_SHA256];
        assert_eq!(agreed(&tls, &offered), CipherSuite::TLS13_CHACHA20_POLY1305_SHA256);
        // 对端不会 ChaCha20 的话，还是有得用
        let offered = [TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256];
        assert_eq!(agreed(&tls, &offered), CipherSuite::TLS13_AES_128_GCM_SHA256);
    }

    #[test]
    fn a_peer_that_asks_for_the_post_quantum_key_exchange_gets_it() {
        let (identity, certificate) = identity();
        let tls = Tls::new(identity.clone(), true).unwrap();
        for config in [tls.usual, tls.chacha_first, Arc::new(quic(identity, true).unwrap())] {
            let agreed = post_quantum_handshake(config, certificate.clone());
            assert_eq!(agreed, NamedGroup::X25519MLKEM768);
        }
    }

    #[test]
    fn the_certificate_goes_out_compressed_to_those_who_can_take_it() {
        // 压缩是 rustls 自己做的，条件是编进了算法：两种都要在
        let tls = tls(true);
        assert_eq!(tls.usual.cert_compressors.len(), 2);
        assert_eq!(tls.chacha_first.cert_compressors.len(), 2);
    }

    #[test]
    fn suites_unknown_here_do_not_hide_what_the_peer_likes_best() {
        let tls = tls(true);
        let grease = CipherSuite::Unknown(0x0a0a);
        let offered = [
            grease,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
        ];
        assert!(Arc::ptr_eq(tls.config_for(&offered), &tls.chacha_first));
        let offered = [
            grease,
            CipherSuite::TLS13_AES_128_GCM_SHA256,
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
        ];
        assert!(Arc::ptr_eq(tls.config_for(&offered), &tls.usual));
        assert!(Arc::ptr_eq(tls.config_for(&[grease]), &tls.usual));
    }
}
