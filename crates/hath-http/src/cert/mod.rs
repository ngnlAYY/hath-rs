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
    /// 不是 PKCS#12，或者用客户端密钥解不开。
    Unreadable,
    /// 里面没有用客户端密钥解得开的私钥。
    NoKey,
    /// 证书和私钥对不上，或者用了不支持的算法。
    Unusable(rustls::Error),
    /// 读不出证书的到期时间。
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

/// 一张解开了的证书。
#[derive(Debug)]
pub(crate) struct Issued {
    pub(crate) key: Arc<CertifiedKey>,
    /// 到期的时间（Unix 秒）。
    pub(crate) not_after: i64,
}

/// 解开服务器下发的 PKCS#12（口令是客户端密钥），得到证书链、私钥和到期时间。
pub(crate) fn parse(
    p12: &[u8],
    credentials: &Credentials,
    provider: &CryptoProvider,
) -> Result<Issued, CertError> {
    let password = credentials.key();
    let pfx = p12::PFX::parse(p12).map_err(|_| CertError::Unreadable)?;
    // 不调用 verify_mac：p12 0.6.3 不看文件声明的摘要算法，一律按 HMAC-SHA1 验，MAC 用了别的
    // 算法的文件会被它当成口令不对。口令真的不对时，下面的解密本来就过不去。
    let key =
        pfx.key_bags(password).map_err(|_| CertError::Unreadable)?.pop().ok_or(CertError::NoKey)?;
    let chain: Vec<CertificateDer<'static>> = pfx
        .cert_x509_bags(password)
        .map_err(|_| CertError::Unreadable)?
        .into_iter()
        .map(CertificateDer::from)
        .collect();
    // 链上的第一张是本客户端自己的证书
    let not_after =
        chain.first().and_then(|leaf| x509::not_after(leaf)).ok_or(CertError::Undated)?;
    let key = CertifiedKey::from_der(chain, PrivatePkcs8KeyDer::from(key).into(), provider)
        .map_err(CertError::Unusable)?;
    Ok(Issued { key: Arc::new(key), not_after })
}

/// 握手时出示的证书；运行中可以换成新签发的，已经建立的连接不受影响。
#[derive(Debug)]
pub(crate) struct Identity {
    issued: RwLock<Issued>,
    /// 只出示给要对了名字的对端：拿着地址挨个试的扫描器就看不到它。
    strict: bool,
}

impl Identity {
    pub(crate) fn new(certificate: Issued, strict: bool) -> Self {
        Self { issued: RwLock::new(certificate), strict }
    }

    pub(crate) fn replace(&self, certificate: Issued) {
        *self.issued.write() = certificate;
    }

    /// 现在出示的这张证书到期的时间（Unix 秒）。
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

/// 证书上有没有对端要的这个名字。对端没说要哪个名字，就是没有。
fn names(key: &CertifiedKey, wanted: Option<&str>) -> bool {
    let (Some(wanted), Ok(leaf)) = (wanted, key.end_entity_cert()) else {
        return false;
    };
    // 名字平常写在 SAN 里；老式的证书没有 SAN，只把它写在 CN 里
    alternative_names_cover(leaf, wanted)
        || x509::common_names(leaf).into_iter().any(|name| covers(name, wanted))
}

/// 证书的 SAN 里有没有管着 wanted 的名字。
fn alternative_names_cover(leaf: &CertificateDer<'_>, wanted: &str) -> bool {
    let Ok(wanted) = ServerName::try_from(wanted) else {
        return false;
    };
    ParsedCertificate::try_from(leaf)
        .is_ok_and(|certificate| verify_server_name(&certificate, &wanted).is_ok())
}

/// 证书上写的 pattern 管不管 name。开头的 `*.` 管它后面那个域紧底下的各个名字：星号只顶
/// 一段，也不能是空的。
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

    /// 一张自签名证书和它的私钥（PKCS#8）。
    fn self_signed() -> (Vec<u8>, Vec<u8>) {
        let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
        (issued.cert.der().to_vec(), issued.signing_key.serialize_der())
    }

    fn p12(cert: &[u8], key: &[u8]) -> Vec<u8> {
        p12::PFX::new(cert, key, None, KEY, "hath.network").unwrap().to_der()
    }

    #[test]
    fn the_client_key_unlocks_the_certificate() {
        let (cert, key) = self_signed();
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert_eq!(parsed.key.cert, [CertificateDer::from(cert)]);
        // rcgen 签出的证书默认到 4096 年才过期
        assert!(parsed.not_after > 60_000_000_000);
    }

    #[test]
    fn the_certificate_names_only_what_it_was_issued_for() {
        let (cert, key) = self_signed();
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert!(names(&parsed.key, Some("hath.network")));
        assert!(!names(&parsed.key, Some("scanner.example")));
        assert!(!names(&parsed.key, None));
    }

    /// 一张老式的自签名证书和它的私钥：名字只写在 CN 里，没有 SAN。
    fn named_in_the_subject(name: &str) -> (Vec<u8>, Vec<u8>) {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        (params.self_signed(&key).unwrap().der().to_vec(), key.serialize_der())
    }

    #[test]
    fn a_name_written_only_as_the_common_name_counts_as_a_name_on_the_certificate() {
        let (cert, key) = named_in_the_subject("client.hath.network");
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert!(names(&parsed.key, Some("client.hath.network")));
        assert!(names(&parsed.key, Some("Client.Hath.Network")));
        assert!(!names(&parsed.key, Some("other.hath.network")));
        assert!(!names(&parsed.key, Some("hath.network")));
        assert!(!names(&parsed.key, None));
    }

    #[test]
    fn a_wildcard_common_name_stands_for_one_label() {
        let (cert, key) = named_in_the_subject("*.hath.network");
        let parsed = parse(&p12(&cert, &key), &credentials(KEY), &default_provider()).unwrap();
        assert!(names(&parsed.key, Some("client.hath.network")));
        assert!(names(&parsed.key, Some("CLIENT.HATH.NETWORK")));
        assert!(!names(&parsed.key, Some("hath.network")));
        assert!(!covers("*.hath.network", ".hath.network"));
        assert!(!names(&parsed.key, Some("a.client.hath.network")));
        assert!(!names(&parsed.key, Some("client.hath.network.example")));
        assert!(!names(&parsed.key, Some("scanner.example")));
    }

    #[test]
    fn another_key_does_not() {
        let (cert, key) = self_signed();
        let other = credentials("ABCDEFGHIJ0123456789");
        let result = parse(&p12(&cert, &key), &other, &default_provider());
        assert!(matches!(result, Err(CertError::Unreadable)));
    }

    #[test]
    fn a_mac_that_does_not_verify_as_sha1_is_no_obstacle() {
        let (cert, key) = self_signed();
        let mut pfx = p12::PFX::new(&cert, &key, None, KEY, "hath.network").unwrap();
        // SHA-256 的 MAC 有 32 个字节，按 SHA-1 去验一定对不上
        pfx.mac_data.as_mut().unwrap().mac.digest = vec![0; 32];
        assert!(!pfx.verify_mac(KEY));

        let parsed = parse(&pfx.to_der(), &credentials(KEY), &default_provider()).unwrap();
        assert_eq!(parsed.key.cert, [CertificateDer::from(cert)]);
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
        let result = parse(&p12(&cert, &other_key), &credentials(KEY), &default_provider());
        assert!(matches!(result, Err(CertError::Unusable(_))));
    }
}
