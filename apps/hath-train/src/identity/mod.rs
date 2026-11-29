//! 训练时客户端出示的证书。真的服务器发下来的证书是 RSA-2048 的密钥，握手里最费工夫的就是拿它
//! 签名，所以训练也得用 RSA 的。这里带着一把现成的，不必每回训练都现生成一把。

use base64::Engine;
use base64::prelude::BASE64_STANDARD;
use rcgen::{CertificateParams, KeyPair};
use rustls::pki_types::CertificateDer;

use crate::Failure;

/// 证书上写的名字，也是访客握手时报的名字。
pub(crate) const NAME: &str = "hath.network";

/// 一把 RSA-2048 私钥（PKCS#8，DER 的 base64）。它是公开的，什么也保护不了：只在训练时拿来在
/// 本机回环上握手。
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
    KGGHmtvCqBW7v79FxsPyQ2UWSw2LrQi6USDhGvI=\
    ";

/// 一张自签名证书，和服务器下发的那种 PKCS#12。
pub(crate) struct Identity {
    /// 访客要信任的就是这一张。
    pub(crate) certificate: CertificateDer<'static>,
    /// 证书连同私钥。
    pub(crate) p12: Vec<u8>,
}

/// 签一张证书，包成 PKCS#12。口令是 password：服务器用的是客户端密钥。
pub(crate) fn issue(password: &str) -> Result<Identity, Failure> {
    let key = BASE64_STANDARD.decode(KEY)?;
    let pair = KeyPair::try_from(key.as_slice())?;
    let certificate = CertificateParams::new(vec![NAME.to_owned()])?.self_signed(&pair)?;
    let certificate = certificate.der().clone();
    let p12 = p12::PFX::new(&certificate, &key, None, password, NAME)
        .ok_or("the certificate could not be packed as PKCS#12")?
        .to_der();
    Ok(Identity { certificate, p12 })
}

#[cfg(test)]
mod tests {
    use rustls::SignatureAlgorithm;
    use rustls::crypto::aws_lc_rs::sign::any_supported_type;
    use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

    use super::*;

    #[test]
    fn the_packed_certificate_opens_with_the_password_and_holds_an_rsa_key() {
        let identity = issue("secret").unwrap();
        let packed = p12::PFX::parse(&identity.p12).unwrap();

        assert!(packed.verify_mac("secret"));
        assert_eq!(packed.cert_x509_bags("secret").unwrap(), [identity.certificate.to_vec()]);
        let keys = packed.key_bags("secret").unwrap();
        let [key] = keys.as_slice() else { panic!("{} keys", keys.len()) };
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.clone()));
        assert_eq!(any_supported_type(&key).unwrap().algorithm(), SignatureAlgorithm::RSA);
    }
}
