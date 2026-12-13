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
    // 不调用 verify_mac：p12 0.6.3 一律按 HMAC-SHA1 验 MAC，口令错时下面解密仍会失败。
    let bags = p12::PFX::parse(p12).and_then(|pfx| pfx.bags(password));
    let bags = bags.map_err(|_| CertError::Unreadable)?;
    // 私钥另用 PKCS#12 的 BMPString 口令加密：UTF-16BE，末尾两个零字节。
    let bmp: Vec<u8> = password.encode_utf16().chain([0]).flat_map(u16::to_be_bytes).collect();
    let key = bags.iter().rev().find_map(|bag| bag.bag.get_key(&bmp)).ok_or(CertError::NoKey)?;
    let chain = bags.iter().filter_map(|bag| bag.bag.get_x509_cert());
    let chain: Vec<CertificateDer<'static>> = chain.map(CertificateDer::from).collect();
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
        let named =
            || key.end_entity_cert().is_ok_and(|leaf| names(leaf, client_hello.server_name()));
        (!self.strict || named()).then_some(key)
    }
}

/// 证书是否写着对端要的名字：先看 SAN，再看 subject 里的 CN（可以是 *. 开头的通配名）。
fn names(leaf: &CertificateDer<'_>, wanted: Option<&str>) -> bool {
    let Some(wanted) = wanted else {
        return false;
    };
    let alternative = ServerName::try_from(wanted).is_ok_and(|name| {
        ParsedCertificate::try_from(leaf).is_ok_and(|leaf| verify_server_name(&leaf, &name).is_ok())
    });
    alternative || x509::common_names(leaf).into_iter().any(|name| covers(name, wanted))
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

    /// 新签一张 hath.network 的自签证书，和私钥（或者顶替它的 key）一起按 KEY 打包。
    fn bundle(key: Option<&[u8]>) -> (Vec<u8>, p12::PFX) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        let cert = issued.cert.der().to_vec();
        let key = key.map_or_else(|| issued.signing_key.serialize_der(), <[u8]>::to_vec);
        let pfx = p12::PFX::new(&cert, &key, None, KEY, "hath.network").unwrap();
        (cert, pfx)
    }

    fn open(p12: &[u8], password: &str) -> Result<Issued, CertError> {
        parse(p12, &Credentials::new(12345, password).unwrap(), &default_provider())
    }

    #[test]
    fn issued_bundles_open_only_with_the_client_key() {
        let (cert, mut pfx) = bundle(None);
        // 服务器发的包按 SHA-256 算 MAC，p12 只会按 SHA-1 验：对不上也照样打开
        pfx.mac_data.as_mut().unwrap().mac.digest = vec![0; 32];
        let parsed = open(&pfx.to_der(), KEY).unwrap();
        assert_eq!(parsed.key.cert, [CertificateDer::from(cert)]);
        assert!(Identity::new(parsed, false).not_after() > 60_000_000_000);
        let wrong = open(&pfx.to_der(), "ABCDEFGHIJ0123456789");
        assert!(matches!(wrong, Err(CertError::Unreadable)));
    }

    #[test]
    fn broken_bundles_are_told_apart() {
        assert!(matches!(open(b"FAIL", KEY), Err(CertError::Unreadable)));
        let unusable = open(&bundle(Some(b"not a key")).1.to_der(), KEY).unwrap_err();
        assert!(matches!(unusable, CertError::Unusable(_)));
        for error in [CertError::NoKey, CertError::Undated, unusable] {
            assert!(!error.to_string().is_empty());
        }
    }

    #[test]
    fn strict_names_come_from_alternative_or_common_names() {
        let leaf = |alternative: &str, common: &str| {
            let mut params = rcgen::CertificateParams::new(vec![alternative.to_owned()]).unwrap();
            params.distinguished_name.push(rcgen::DnType::CommonName, common);
            let key = rcgen::KeyPair::generate().unwrap();
            CertificateDer::from(params.self_signed(&key).unwrap().der().to_vec())
        };
        let (named, wildcard) =
            (leaf("hath.network", "client.hath.network"), leaf("a.b", "*.hath.network"));
        for (leaf, wanted, expected) in [
            (&named, Some("hath.network"), true),
            (&named, Some("Client.Hath.Network"), true),
            (&named, Some("other.hath.network"), false),
            (&named, Some("not a host!"), false),
            (&named, None, false),
            (&wildcard, Some("CLIENT.hath.network"), true),
            (&wildcard, Some("hath.network"), false),
            (&wildcard, Some(".hath.network"), false),
            (&wildcard, Some("a.client.hath.network"), false),
        ] {
            assert_eq!(names(leaf, wanted), expected, "{wanted:?}");
        }
    }
}
