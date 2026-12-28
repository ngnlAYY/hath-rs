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
    // 不经 PFX::parse：它连 MacData 一起读，p12 0.6.3 要求其中的 iterations 必须写出，而服务器发的包照 DER
    // 省掉了这个取默认值 1 的字段。MAC 本来也不验（p12 一律按 HMAC-SHA1 验），口令错时下面解密仍会失败。
    let auth_safe = auth_safe(p12).and_then(|der| p12::ContentInfo::from_der(der).ok());
    let auth_safe = auth_safe.ok_or(CertError::Unreadable)?;
    let pfx = p12::PFX { version: 3, auth_safe, mac_data: None };
    let bags = pfx.bags(password).map_err(|_| CertError::Unreadable)?;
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

/// PFX 里的 authSafe 元素（连标签和长度）：外层 SEQUENCE 里跟在 version 后面的那一个。
fn auth_safe(p12: &[u8]) -> Option<&[u8]> {
    let (fields, _) = x509::element(p12, x509::SEQUENCE)?;
    let from_auth_safe = x509::skip(fields)?;
    let after = x509::skip(from_auth_safe)?;
    from_auth_safe.get(..from_auth_safe.len() - after.len())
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

    /// 一个 DER 元素：标签、最短写法的长度、内容。
    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        let length = body.len().to_be_bytes();
        let digits = &length[length.iter().take_while(|&&digit| digit == 0).count()..];
        let head = match u8::try_from(body.len()) {
            Ok(short) if short < 0x80 => vec![tag, short],
            _ => [&[tag, 0x80 | u8::try_from(digits.len()).unwrap()], digits].concat(),
        };
        [head, body.to_vec()].concat()
    }

    /// 照服务器的写法编码：MacData 写到盐为止，取默认值 1 的 iterations 按 DER 省掉。
    fn as_served(pfx: &p12::PFX) -> Vec<u8> {
        const OCTET_STRING: u8 = 0x04;
        let mac = pfx.mac_data.as_ref().unwrap();
        let sha1 = der(x509::SEQUENCE, &[0x06, 5, 0x2b, 0x0e, 3, 2, 0x1a, 5, 0]);
        let digest = [sha1, der(OCTET_STRING, &mac.mac.digest)].concat();
        let mac = [der(x509::SEQUENCE, &digest), der(OCTET_STRING, &mac.salt)].concat();
        let fields = [vec![2, 1, 3], pfx.auth_safe.to_der(), der(x509::SEQUENCE, &mac)].concat();
        der(x509::SEQUENCE, &fields)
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
    fn bundles_open_without_the_mac_iterations() {
        let (cert, pfx) = bundle(None);
        let served = as_served(&pfx);
        let parsed = open(&served, KEY).unwrap();
        assert_eq!(parsed.key.cert, [CertificateDer::from(cert)]);
        assert!(matches!(open(&served, "ABCDEFGHIJ0123456789"), Err(CertError::Unreadable)));
    }

    #[test]
    fn broken_bundles_are_told_apart() {
        let version = vec![2, 1, 3];
        let no_content = [version.clone(), der(x509::SEQUENCE, &[])].concat();
        for unreadable in [&b"FAIL"[..], &der(x509::SEQUENCE, &[]), &der(x509::SEQUENCE, &version)]
        {
            assert!(matches!(open(unreadable, KEY), Err(CertError::Unreadable)), "{unreadable:?}");
        }
        assert!(matches!(open(&der(x509::SEQUENCE, &no_content), KEY), Err(CertError::Unreadable)));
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
