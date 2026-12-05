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
use rustls::{CipherSuite, ServerConfig, SupportedCipherSuite};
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
    let (mut suites, rest): (Vec<_>, Vec<_>) =
        aes_first().into_iter().partition(|suite| CHACHA.contains(&suite.suite()));
    suites.extend(rest);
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

fn provider(cipher_suites: Vec<SupportedCipherSuite>) -> CryptoProvider {
    CryptoProvider { cipher_suites, ..rustls::crypto::aws_lc_rs::default_provider() }
}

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
    config.session_storage = ServerSessionMemoryCache::new(QUIC_SESSIONS);
    config.send_tls13_tickets = 1;
    config.max_early_data_size = u32::MAX;
    config.send_half_rtt_data = true;
    config.alpn_protocols = vec![b"h3".to_vec()];
    Ok(config)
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

    pub(super) async fn accept(&self, stream: TcpStream) -> io::Result<TlsStream<TcpStream>> {
        let start = LazyConfigAcceptor::new(Acceptor::default(), stream).await?;
        let config = self.config_for(start.client_hello().cipher_suites()).clone();
        start.into_stream(config).await
    }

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
    use rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768;
    use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
    use rustls::sign::CertifiedKey;
    use rustls::{ClientConfig, ClientConnection, NamedGroup, RootCertStore, ServerConnection};

    use super::*;
    use crate::http::cert::{Identity, Issued};

    fn identity() -> (Arc<Identity>, CertificateDer<'static>) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der()).into();
        let provider = rustls::crypto::aws_lc_rs::default_provider();
        let certificate = issued.cert.der().clone();
        let key = CertifiedKey::from_der(vec![certificate.clone()], key, &provider).unwrap();
        let identity = Identity::new(Issued { key: Arc::new(key), not_after: 0 }, false);
        (Arc::new(identity), certificate)
    }

    fn tls(hardware_aes: bool) -> Tls {
        Tls::new(identity().0, hardware_aes).unwrap()
    }

    fn post_quantum_handshake(
        config: Arc<ServerConfig>,
        trusted: CertificateDer<'static>,
    ) -> NamedGroup {
        let mut roots = RootCertStore::empty();
        roots.add(trusted).unwrap();
        let provider = CryptoProvider {
            kx_groups: vec![X25519MLKEM768],
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let client = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(client), "hath.network".try_into().unwrap()).unwrap();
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

    fn agreed(tls: &Tls, offered: &[SupportedCipherSuite]) -> CipherSuite {
        let provider = CryptoProvider {
            cipher_suites: offered.to_vec(),
            ..rustls::crypto::aws_lc_rs::default_provider()
        };
        let config = ClientConfig::builder_with_provider(Arc::new(provider))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(RootCertStore::empty())
            .with_no_client_auth();
        let mut client =
            ClientConnection::new(Arc::new(config), "hath.network".try_into().unwrap()).unwrap();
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
    fn cipher_suite_selection_and_grease() {
        let hw = tls(true);
        for (offered, expected) in [
            (
                &[
                    TLS13_AES_256_GCM_SHA384,
                    TLS13_CHACHA20_POLY1305_SHA256,
                    TLS13_AES_128_GCM_SHA256,
                ][..],
                CipherSuite::TLS13_AES_128_GCM_SHA256,
            ),
            (
                &[
                    TLS13_CHACHA20_POLY1305_SHA256,
                    TLS13_AES_256_GCM_SHA384,
                    TLS13_AES_128_GCM_SHA256,
                ],
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
            ),
            (
                &[
                    TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
                    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ],
                CipherSuite::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
            ),
            (
                &[
                    TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
                    TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
                ],
                CipherSuite::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
            ),
        ] {
            assert_eq!(agreed(&hw, offered), expected);
        }

        let sw = tls(false);
        assert_eq!(
            agreed(
                &sw,
                &[
                    TLS13_AES_128_GCM_SHA256,
                    TLS13_AES_256_GCM_SHA384,
                    TLS13_CHACHA20_POLY1305_SHA256
                ]
            ),
            CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
        );
        assert_eq!(
            agreed(&sw, &[TLS13_AES_256_GCM_SHA384, TLS13_AES_128_GCM_SHA256]),
            CipherSuite::TLS13_AES_128_GCM_SHA256
        );

        let grease = CipherSuite::Unknown(0x0a0a);
        assert!(Arc::ptr_eq(
            hw.config_for(&[
                grease,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256,
                CipherSuite::TLS13_AES_128_GCM_SHA256
            ]),
            &hw.chacha_first
        ));
        assert!(Arc::ptr_eq(
            hw.config_for(&[
                grease,
                CipherSuite::TLS13_AES_128_GCM_SHA256,
                CipherSuite::TLS13_CHACHA20_POLY1305_SHA256
            ]),
            &hw.usual
        ));
        assert!(Arc::ptr_eq(hw.config_for(&[grease]), &hw.usual));
    }

    #[test]
    fn post_quantum_and_compressed_certificates() {
        let (identity, certificate) = identity();
        let tls = Tls::new(identity.clone(), true).unwrap();
        assert_eq!(tls.usual.cert_compressors.len(), 2);
        assert_eq!(tls.chacha_first.cert_compressors.len(), 2);
        for config in [tls.usual, tls.chacha_first, Arc::new(quic(identity, true).unwrap())] {
            assert_eq!(
                post_quantum_handshake(config, certificate.clone()),
                NamedGroup::X25519MLKEM768
            );
        }
    }
}
