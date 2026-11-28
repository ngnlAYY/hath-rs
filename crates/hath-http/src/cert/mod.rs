//! 服务器为本客户端签发的 TLS 证书。

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use hath_protocol::sign::Credentials;
use parking_lot::RwLock;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;

#[derive(Debug)]
pub(crate) enum CertError {
    /// 不是 PKCS#12，或者用客户端密钥解不开。
    Unreadable,
    /// 里面没有私钥。
    NoKey,
    /// 证书和私钥对不上，或者用了不支持的算法。
    Unusable(rustls::Error),
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => f.write_str("not a PKCS#12 file that the client key can decrypt"),
            Self::NoKey => f.write_str("the file contains no private key"),
            Self::Unusable(error) => write!(f, "{error}"),
        }
    }
}

impl Error for CertError {}

/// 解开服务器下发的 PKCS#12（口令是客户端密钥），得到证书链和私钥。
pub(crate) fn parse(
    p12: &[u8],
    credentials: &Credentials,
    provider: &CryptoProvider,
) -> Result<CertifiedKey, CertError> {
    let password = credentials.key();
    let pfx = p12::PFX::parse(p12).map_err(|_| CertError::Unreadable)?;
    if !pfx.verify_mac(password) {
        return Err(CertError::Unreadable);
    }
    let key = pfx
        .key_bags(password)
        .map_err(|_| CertError::Unreadable)?
        .pop()
        .ok_or(CertError::NoKey)?;
    let chain = pfx
        .cert_x509_bags(password)
        .map_err(|_| CertError::Unreadable)?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    CertifiedKey::from_der(chain, PrivatePkcs8KeyDer::from(key).into(), provider)
        .map_err(CertError::Unusable)
}

/// 握手时出示的证书；运行中可以换成新签发的，已经建立的连接不受影响。
#[derive(Debug)]
pub(crate) struct Identity(RwLock<Arc<CertifiedKey>>);

impl Identity {
    pub(crate) fn new(certificate: CertifiedKey) -> Self {
        Self(RwLock::new(Arc::new(certificate)))
    }

    pub(crate) fn replace(&self, certificate: CertifiedKey) {
        *self.0.write() = Arc::new(certificate);
    }
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, _client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        Some(self.0.read().clone())
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::ring::default_provider;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    fn credentials(key: &str) -> Credentials {
        Credentials::new(12345, key).unwrap()
    }

    /// 一张自签名证书和它的私钥（PKCS#8）。
    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        (
            issued.cert.der().to_vec(),
            issued.signing_key.serialize_der(),
        )
    }

    fn p12(cert: &[u8], key: &[u8]) -> Vec<u8> {
        p12::PFX::new(cert, key, None, KEY, "hath.network")
            .unwrap()
            .to_der()
    }

    #[test]
    fn the_client_key_unlocks_the_certificate() {
        let (cert, key) = self_signed();
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert_eq!(parsed.cert, [CertificateDer::from(cert)]);
    }

    #[test]
    fn another_key_does_not() {
        let (cert, key) = self_signed();
        let other = credentials("ABCDEFGHIJ0123456789");
        let result = parse(&p12(&cert, &key), &other, &default_provider());
        assert!(matches!(result, Err(CertError::Unreadable)));
    }

    #[test]
    fn anything_else_is_unreadable() {
        for body in [&b""[..], b"FAIL", b"<html>503</html>"] {
            let result = parse(body, &credentials(KEY), &default_provider());
            assert!(matches!(result, Err(CertError::Unreadable)), "{body:?}");
        }
    }

    #[test]
    fn the_private_key_must_belong_to_the_certificate() {
        let (cert, _) = self_signed();
        let (_, other_key) = self_signed();
        let result = parse(
            &p12(&cert, &other_key),
            &credentials(KEY),
            &default_provider(),
        );
        assert!(matches!(result, Err(CertError::Unusable(_))));
    }
}
