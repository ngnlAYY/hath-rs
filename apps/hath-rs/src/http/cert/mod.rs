//! 服务器为本客户端签发的 TLS 证书。

mod x509;

use std::error::Error;
use std::fmt;
use std::sync::Arc;

use hath_protocol::sign::Credentials;
use parking_lot::RwLock;
use rustls::client::verify_server_name;
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer, ServerName};
use rustls::server::{ClientHello, ParsedCertificate, ResolvesServerCert};
use rustls::sign::CertifiedKey;

#[derive(Debug)]
pub(crate) enum CertError {
    Unreadable,
    NoKey,
    Unusable(rustls::Error),
    Undated,
}

impl fmt::Display for CertError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Unreadable => f.write_str("not a PKCS#12 file that the client key can decrypt"),
            Self::NoKey => {
                f.write_str("the file contains no private key that the client key can decrypt")
            }
            Self::Unusable(error) => write!(f, "{error}"),
            Self::Undated => f.write_str("the expiry date of the certificate could not be read"),
        }
    }
}

impl Error for CertError {}

#[derive(Debug)]
pub(crate) struct Issued {
    pub(crate) key: Arc<CertifiedKey>,
    pub(crate) not_after: i64,
}

pub(crate) fn parse(
    p12: &[u8],
    credentials: &Credentials,
    provider: &CryptoProvider,
) -> Result<Issued, CertError> {
    let password = credentials.key();
    let pfx = p12::PFX::parse(p12).map_err(|_| CertError::Unreadable)?;
    // 不调用 verify_mac：p12 0.6.3 一律按 HMAC-SHA1 验 MAC，口令错时下面解密仍会失败。
    let key =
        pfx.key_bags(password).map_err(|_| CertError::Unreadable)?.pop().ok_or(CertError::NoKey)?;
    let chain: Vec<CertificateDer<'static>> = pfx
        .cert_x509_bags(password)
        .map_err(|_| CertError::Unreadable)?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    let not_after =
        chain.first().and_then(|leaf| x509::not_after(leaf)).ok_or(CertError::Undated)?;
    let key = CertifiedKey::from_der(chain, PrivatePkcs8KeyDer::from(key).into(), provider)
        .map_err(CertError::Unusable)?;
    Ok(Issued { key: Arc::new(key), not_after })
}

#[derive(Debug)]
pub(crate) struct Identity {
    issued: RwLock<Issued>,
    strict: bool,
}

impl Identity {
    pub(crate) fn new(certificate: Issued, strict: bool) -> Self {
        Self { issued: RwLock::new(certificate), strict }
    }

    pub(crate) fn replace(&self, certificate: Issued) {
        *self.issued.write() = certificate;
    }

    pub(crate) fn not_after(&self) -> i64 {
        self.issued.read().not_after
    }
}

impl ResolvesServerCert for Identity {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let key = self.issued.read().key.clone();
        if self.strict && !names(&key, client_hello.server_name()) {
            return None;
        }
        Some(key)
    }
}

fn names(key: &CertifiedKey, wanted: Option<&str>) -> bool {
    let (Some(wanted), Ok(leaf)) = (wanted, key.end_entity_cert()) else {
        return false;
    };
    alternative_names_cover(leaf, wanted)
        || x509::common_names(leaf).into_iter().any(|name| covers(name, wanted))
}

fn alternative_names_cover(leaf: &CertificateDer<'_>, wanted: &str) -> bool {
    let Ok(wanted) = ServerName::try_from(wanted) else {
        return false;
    };
    ParsedCertificate::try_from(leaf)
        .is_ok_and(|certificate| verify_server_name(&certificate, &wanted).is_ok())
}

fn covers(pattern: &str, name: &str) -> bool {
    match pattern.strip_prefix("*.") {
        Some(parent) => name
            .split_once('.')
            .is_some_and(|(label, rest)| !label.is_empty() && rest.eq_ignore_ascii_case(parent)),
        None => pattern.eq_ignore_ascii_case(name),
    }
}

#[cfg(test)]
mod tests {
    use rustls::crypto::aws_lc_rs::default_provider;

    use super::*;

    const KEY: &str = "abcdefghij0123456789";

    fn credentials(key: &str) -> Credentials {
        Credentials::new(12345, key).unwrap()
    }

    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        (issued.cert.der().to_vec(), issued.signing_key.serialize_der())
    }

    fn p12(cert: &[u8], key: &[u8]) -> Vec<u8> {
        p12::PFX::new(cert, key, None, KEY, "hath.network").unwrap().to_der()
    }

    fn named_in_subject(name: &str) -> (Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap().der().to_vec(), key.serialize_der())
    }

    #[test]
    fn parse_unlocks_and_checks_errors() {
        let (cert, key) = self_signed();
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert_eq!(parsed.key.cert, [CertificateDer::from(cert.clone())]);
        assert!(parsed.not_after > 60_000_000_000);

        let identity = Identity::new(parsed, false);
        assert!(identity.not_after() > 60_000_000_000);

        // SHA-256 MAC 对不上 SHA-1 时仍能解开
        let mut pfx = p12::PFX::new(&cert, &key, None, KEY, "hath.network").unwrap();
        pfx.mac_data.as_mut().unwrap().mac.digest = vec![0; 32];
        assert!(!pfx.verify_mac(KEY));
        assert_eq!(
            parse(&pfx.to_der(), &credentials(KEY), &default_provider()).unwrap().key.cert,
            [CertificateDer::from(cert.clone())]
        );

        let other = credentials("ABCDEFGHIJ0123456789");
        assert!(matches!(
            parse(&p12(&cert, &key), &other, &default_provider()),
            Err(CertError::Unreadable)
        ));
        for body in [&b""[..], b"FAIL", b"<html>503</html>"] {
            assert!(matches!(
                parse(body, &credentials(KEY), &default_provider()),
                Err(CertError::Unreadable)
            ));
        }
        let (_, other_key) = self_signed();
        let unusable =
            parse(&p12(&cert, &other_key), &credentials(KEY), &default_provider()).unwrap_err();
        assert!(matches!(unusable, CertError::Unusable(_)));

        for err in [CertError::Unreadable, CertError::NoKey, CertError::Undated, unusable] {
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn certificate_name_matching_covers_san_cn_and_wildcards() {
        let (cert, key) = self_signed();
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert!(names(&parsed.key, Some("hath.network")));
        for bad in [Some("scanner.example"), Some("not a host!"), Some(""), None] {
            assert!(!names(&parsed.key, bad), "{bad:?}");
        }

        let (cn_cert, cn_key) = named_in_subject("client.hath.network");
        let parsed =
            parse(&p12(&cn_cert, &cn_key), &credentials(KEY), &default_provider()).unwrap();
        for (name, expected) in [
            (Some("client.hath.network"), true),
            (Some("Client.Hath.Network"), true),
            (Some("other.hath.network"), false),
            (Some("hath.network"), false),
            (None, false),
        ] {
            assert_eq!(names(&parsed.key, name), expected, "{name:?}");
        }

        let (wc_cert, wc_key) = named_in_subject("*.hath.network");
        let parsed =
            parse(&p12(&wc_cert, &wc_key), &credentials(KEY), &default_provider()).unwrap();
        for (name, expected) in [
            ("client.hath.network", true),
            ("CLIENT.HATH.NETWORK", true),
            ("hath.network", false),
            (".hath.network", false),
            ("a.client.hath.network", false),
            ("client.hath.network.example", false),
            ("scanner.example", false),
        ] {
            assert_eq!(names(&parsed.key, Some(name)), expected, "{name}");
        }
    }
}
