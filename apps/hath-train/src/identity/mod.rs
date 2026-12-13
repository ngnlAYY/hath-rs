//! 训练用 RSA-2048 自签名证书（公开测试私钥，仅用于本机回环握手）。

use base64::{Engine, prelude::BASE64_STANDARD};
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::CertificateDer;

use crate::Failure;

pub(crate) const NAME: &str = "hath.network";
const KEY: &str = "\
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

pub(crate) struct Identity {
    pub(crate) certificate: CertificateDer<'static>,
    pub(crate) p12: Vec<u8>,
}

pub(crate) fn issue(password: &str) -> Result<Identity, Failure> {
    let key = BASE64_STANDARD.decode(KEY)?;
    let pair = KeyPair::try_from(key.as_slice())?;
    let cert = CertificateParams::new(vec![NAME.to_owned()])?.self_signed(&pair)?.der().clone();
    let p12 = p12::PFX::new(&cert, &key, None, password, NAME)
        .ok_or("the certificate could not be packed as PKCS#12")?
        .to_der();
    Ok(Identity { certificate: cert, p12 })
}

#[cfg(test)]
pub(crate) mod tests {
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
    use rustls::{SignatureAlgorithm, crypto::aws_lc_rs::sign::any_supported_type};

    use super::*;

    /// 供各处测试用的假站点 TLS 配置（与训练用的是同一张证书）。
    pub(crate) fn server_tls(alpn: &[&[u8]]) -> rustls::ServerConfig {
        use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
        let cert = issue("t").unwrap().certificate;
        let key =
            PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(BASE64_STANDARD.decode(KEY).unwrap()));
        let provider = std::sync::Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut cfg = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        cfg
    }

    #[test]
    fn packed_certificate_opens_and_holds_rsa_key() {
        let id = issue("secret").unwrap();
        let packed = p12::PFX::parse(&id.p12).unwrap();
        assert!(packed.verify_mac("secret"));
        assert_eq!(packed.cert_x509_bags("secret").unwrap(), [id.certificate.to_vec()]);
        let keys = packed.key_bags("secret").unwrap();
        let [key] = keys.as_slice() else { panic!("{} keys", keys.len()) };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone()));
        assert_eq!(any_supported_type(&key).unwrap().algorithm(), SignatureAlgorithm::RSA);
    }
}
