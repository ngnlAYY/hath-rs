//! 从 DER 证书读取 notAfter 与 subject 中的 CN。

const SEQUENCE: u8 = 0x30;
const SET: u8 = 0x31;
const OBJECT_IDENTIFIER: u8 = 0x06;
const VERSION: u8 = 0xa0;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const UTF8_STRING: u8 = 0x0c;
const PRINTABLE_STRING: u8 = 0x13;
const IA5_STRING: u8 = 0x16;
const COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

pub(crate) fn not_after(certificate: &[u8]) -> Option<i64> {
    let (validity, _) = element(from_validity(certificate)?, SEQUENCE)?;
    let not_after = skip(validity)?;
    let &tag = not_after.first()?;
    let (time, _) = element(not_after, tag)?;
    timestamp(tag, time)
}

pub(crate) fn common_names(certificate: &[u8]) -> Vec<&str> {
    let mut found = Vec::new();
    let subject = from_validity(certificate).and_then(skip);
    let Some((mut names, _)) = subject.and_then(|fields| element(fields, SEQUENCE)) else {
        return found;
    };
    while let Some((mut attributes, rest)) = element(names, SET) {
        names = rest;
        while let Some((attribute, rest)) = element(attributes, SEQUENCE) {
            attributes = rest;
            found.extend(common_name(attribute));
        }
    }
    found
}

fn from_validity(certificate: &[u8]) -> Option<&[u8]> {
    let (certificate, _) = element(certificate, SEQUENCE)?;
    let (mut fields, _) = element(certificate, SEQUENCE)?;
    if fields.first() == Some(&VERSION) {
        fields = skip(fields)?;
    }
    for _ in 0..3 {
        fields = skip(fields)?;
    }
    Some(fields)
}

fn common_name(attribute: &[u8]) -> Option<&str> {
    let (kind, value) = element(attribute, OBJECT_IDENTIFIER)?;
    let &tag = value.first()?;
    if kind != COMMON_NAME || !matches!(tag, UTF8_STRING | PRINTABLE_STRING | IA5_STRING) {
        return None;
    }
    let (text, _) = element(value, tag)?;
    std::str::from_utf8(text).ok()
}

fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (&found, rest) = input.split_first()?;
    if found != tag {
        return None;
    }
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (digits, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if digits.len() > size_of::<usize>() {
            return None;
        }
        let length = digits.iter().fold(0, |length, &digit| length << 8 | usize::from(digit));
        (length, rest)
    };
    rest.split_at_checked(length)
}

fn skip(input: &[u8]) -> Option<&[u8]> {
    let (_, rest) = element(input, *input.first()?)?;
    Some(rest)
}

fn timestamp(tag: u8, time: &[u8]) -> Option<i64> {
    let time = std::str::from_utf8(time).ok()?.strip_suffix('Z')?;
    if !time.bytes().all(|digit| digit.is_ascii_digit()) {
        return None;
    }
    let (year, rest) = match tag {
        UTC_TIME => {
            let (year, rest) = time.split_at_checked(2)?;
            let year: i64 = year.parse().ok()?;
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

    fn expiring(year: i32, month: u8, day: u8) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(vec!["hath.network".to_owned()]).unwrap();
        params.not_after = rcgen::date_time_ymd(year, month, day);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    fn subject_of(name: impl Into<rcgen::DnValue>) -> Vec<u8> {
        let mut params = rcgen::CertificateParams::new(Vec::new()).unwrap();
        params.distinguished_name.push(rcgen::DnType::OrganizationName, "Example");
        params.distinguished_name.push(rcgen::DnType::CommonName, name);
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap().der().to_vec()
    }

    #[test]
    fn expiry_and_common_name_parsing() {
        for ((y, m, d), expected) in [
            ((2030, 1, 2), 1_893_542_400),
            ((2024, 2, 29), 1_709_164_800),
            ((2055, 3, 4), 2_687_731_200),
        ] {
            assert_eq!(not_after(&expiring(y, m, d)), Some(expected));
        }

        let cert = expiring(2030, 1, 2);
        for bad in [&b""[..], b"not a certificate", &cert[..cert.len() / 2]] {
            assert_eq!(not_after(bad), None);
        }

        assert_eq!(common_names(&subject_of("*.hath.network")), ["*.hath.network"]);
        let printable = rcgen::DnValue::PrintableString("client.hath.network".try_into().unwrap());
        assert_eq!(common_names(&subject_of(printable)), ["client.hath.network"]);
        let wide = rcgen::DnValue::BmpString("client.hath.network".try_into().unwrap());
        assert!(common_names(&subject_of(wide)).is_empty());

        let cn_cert = subject_of("client.hath.network");
        for bad in [&b""[..], b"not a certificate", &cn_cert[..cn_cert.len() / 3]] {
            assert!(common_names(bad).is_empty());
        }

        assert_eq!(days_since_epoch(1970, 1, 1), 0);
        assert_eq!(days_since_epoch(1969, 12, 31), -1);
        assert_eq!(days_since_epoch(2000, 3, 1), 11_017);
    }

    #[test]
    fn malformed_asn1_and_timestamps_return_none() {
        assert_eq!(element(&[SEQUENCE, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9], SEQUENCE), None);
        assert_eq!(timestamp(UTC_TIME, b"30010a000000Z"), None);
        assert_eq!(timestamp(UTC_TIME, b"300102Z"), None);
        assert_eq!(timestamp(0x00, b"300102000000Z"), None);
        // 无 [0] VERSION 字段的 v1 TBS（serial, sig, issuer, validity...）
        let v1 = [SEQUENCE, 11, SEQUENCE, 9, 0x02, 1, 1, 0x02, 1, 2, 0x02, 1, 3];
        assert!(from_validity(&v1).is_some());
    }
}
