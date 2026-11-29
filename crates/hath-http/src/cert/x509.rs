//! 从证书里读出本程序要的两样：到期时间，和写在 subject 里的名字（CN）。只为这两件事，
//! 不值得引入一整套 X.509 解析。

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OBJECT_IDENTIFIER: u8 = 0x06;
/// TBSCertificate 开头可选的版本号：`[0] EXPLICIT`。
const VERSION: u8 = 0xa0;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
/// 域名能用的那些字符，在这三种字符串里都是它本身那一个字节。
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const IA5_STRING: u8 = 0x16;

/// id-at-commonName（2.5.4.3）。
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

/// 证书（DER）的 notAfter，换算成 Unix 秒；读不出来时是 None。
pub(crate) fn not_after(certificate: &[u8]) -> Option<i64> {
    // Validity ::= SEQUENCE { notBefore, notAfter }
    let (validity, _) = element(from_validity(certificate)?, SEQUENCE)?;
    let not_after = skip(validity)?;
    let &tag = not_after.first()?;
    let (time, _) = element(not_after, tag)?;
    timestamp(tag, time)
}

/// 证书（DER）的 subject 里写的各个 CN；读不出来时一个也没有。老式的证书把自己的域名写在
/// 这里，而不是 SAN 里。
pub(crate) fn common_names(certificate: &[u8]) -> Vec<&str> {
    let mut found = Vec::new();
    // Name ::= SEQUENCE OF RelativeDistinguishedName
    let subject = from_validity(certificate).and_then(skip);
    let Some((mut names, _)) = subject.and_then(|fields| element(fields, SEQUENCE)) else {
        return found;
    };
    // RelativeDistinguishedName ::= SET OF AttributeTypeAndValue
    while let Some((mut attributes, rest)) = element(names, SET) {
        names = rest;
        while let Some((attribute, rest)) = element(attributes, SEQUENCE) {
            attributes = rest;
            found.extend(common_name(attribute));
        }
    }
    found
}

/// TBSCertificate 里从 validity 起的那些字段：validity, subject, ...
fn from_validity(certificate: &[u8]) -> Option<&[u8]> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signature }
    let (certificate, _) = element(certificate, SEQUENCE)?;
    // TBSCertificate ::= SEQUENCE { [version], serialNumber, signature, issuer, validity, ... }
    let (mut fields, _) = element(certificate, SEQUENCE)?;
    if fields.first() == Some(&VERSION) {
        fields = skip(fields)?;
    }
    for _ in 0..3 {
        fields = skip(fields)?;
    }
    Some(fields)
}

/// attribute 说的是 CN 的话，它的值。
fn common_name(attribute: &[u8]) -> Option<&str> {
    // AttributeTypeAndValue ::= SEQUENCE { type OBJECT IDENTIFIER, value ANY }
    let (kind, value) = element(attribute, OBJECT_IDENTIFIER)?;
    let &tag = value.first()?;
    if kind != COMMON_NAME || !matches!(tag, UTF8_STRING | PRINTABLE_STRING | IA5_STRING) {
        return None;
    }
    let (text, _) = element(value, tag)?;
    std::str::from_utf8(text).ok()
}

/// 读出开头那个标签为 tag 的元素，返回它的内容和它后面剩下的部分。
fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        // 长格式：低七位是后面用几个字节表示长度
        let (digits, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if digits.len() > size_of::<usize>() {
            return None;
        }
        let length = digits.iter().fold(0, |length, &digit| length << 8 | usize::from(digit));
        (length, rest)
    };
    rest.split_at_checked(length)
}

/// 跳过开头的一个元素，不管它是什么。
fn skip(input: &[u8]) -> Option<&[u8]> {
    let (_, rest) = element(input, *input.first()?)?;
    Some(rest)
}

/// UTCTime 是 YYMMDDHHMMSSZ，GeneralizedTime 是 YYYYMMDDHHMMSSZ；证书里的时间总是 UTC。
fn timestamp(tag: u8, time: &[u8]) -> Option<i64> {
    let time = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    if !time.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match tag {
        UTC_TIME => {
            let (year, rest) = time.split_at_checked(2)?;
            let year: i64 = year.parse().ok()?;
            // 两位年份按 RFC 5280 的约定落在 1950 到 2049 之间
            (if year < 50 { 2000 + year } else { 1900 + year }, rest)
        }
        GENERALIZED_TIME => {
            let (year, rest) = time.split_at_checked(4)?;
            (year.parse().ok()?, rest)
        }
        _ => return None,
    };
    if rest.len() != 10 {
        return None;
    }
    let field = |at: usize| rest[at..at + 2].parse::<i64>().ok();
    let (month, day) = (field(0)?, field(2)?);
    let (hour, minute, second) = (field(4)?, field(6)?, field(8)?);
    Some(days_since_epoch(year, month, day) * 86400 + hour * 3600 + minute * 60 + second)
}

/// 公历的某一天距 1970-01-01 多少天。算法出自 Howard Hinnant 的 days_from_civil：
/// 把三月当作一年的开头，闰日就落在年末，每 400 年正好是 146097 天。
fn days_since_epoch(year: i64, month: i64, day: i64) -> i64 {
    let year = if month <= 2 { year - 1 } else { year };
    let (era, year_of_era) = (year.div_euclid(400), year.rem_euclid(400));
    let month_from_march = (month + 9) % 12;
    let day_of_year = (153 * month_from_march + 2) / 5 + day - 1;
    let day_of_era = year_of_era * 365 + year_of_era / 4 - year_of_era / 100 + day_of_year;
    era * 146_097 + day_of_era - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 一张到 year-month-day 零点为止有效的自签名证书。
    fn expiring(year: i32, month: u8, day: u8) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec!["hath.network".to_owned()]).unwrap();
        params.not_after = rcgen::date_time_ymd(year, month, day);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn the_expiry_is_read_from_either_time_format() {
        // 2049 年及以前是 UTCTime，之后是 GeneralizedTime
        assert_eq!(not_after(&expiring(2030, 1, 2)), Some(1_893_542_400));
        assert_eq!(not_after(&expiring(2024, 2, 29)), Some(1_709_164_800));
        assert_eq!(not_after(&expiring(2055, 3, 4)), Some(2_687_731_200));
    }

    #[test]
    fn anything_that_is_not_a_certificate_has_no_expiry() {
        let certificate = expiring(2030, 1, 2);
        assert_eq!(not_after(b""), None);
        assert_eq!(not_after(b"not a certificate"), None);
        assert_eq!(not_after(&certificate[..certificate.len() / 2]), None);
    }

    /// 一张名字只写在 subject 里的证书：organization 是 "Example"，CN 是 name。
    fn subject_of(name: impl Into<rcgen::DnValue>) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::OrganizationName, "Example");
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn the_common_name_is_picked_out_of_the_subject() {
        assert_eq!(common_names(&subject_of("*.hath.network")), ["*.hath.network"]);
        let printable = rcgen::DnValue::PrintableString("client.hath.network".try_into().unwrap());
        assert_eq!(common_names(&subject_of(printable)), ["client.hath.network"]);
    }

    #[test]
    fn a_name_in_an_encoding_that_cannot_be_read_as_it_stands_is_passed_over() {
        // BMPString 一个字符占两个字节
        let wide = rcgen::DnValue::BmpString("client.hath.network".try_into().unwrap());
        assert!(common_names(&subject_of(wide)).is_empty());
    }

    #[test]
    fn anything_that_is_not_a_certificate_has_no_common_name() {
        let certificate = subject_of("client.hath.network");
        assert!(common_names(b"").is_empty());
        assert!(common_names(b"not a certificate").is_empty());
        assert!(common_names(&certificate[..certificate.len() / 3]).is_empty());
    }

    #[test]
    fn days_are_counted_from_1970() {
        assert_eq!(days_since_epoch(1970, 1, 1), 0);
        assert_eq!(days_since_epoch(1969, 12, 31), -1);
        assert_eq!(days_since_epoch(2000, 3, 1), 11_017);
    }
}
