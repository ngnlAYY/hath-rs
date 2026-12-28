//! 从 DER 证书读取 notAfter 与 subject 中的 CN。

pub(super) const SEQUENCE: u8 = 0x30;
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
    let subject = from_validity(certificate).and_then(skip).and_then(|f| element(f, SEQUENCE));
    let names = subject.map_or(&[][..], |(names, _)| names);
    each(names, SET).flat_map(|set| each(set, SEQUENCE)).filter_map(common_name).collect()
}

/// TBS 里从有效期起的字段：跳过 `[0]` 版本（v1 证书没有）、序列号、签名算法和颁发者。
fn from_validity(certificate: &[u8]) -> Option<&[u8]> {
    let (fields, _) = element(certificate, SEQUENCE).and_then(|(tbs, _)| element(tbs, SEQUENCE))?;
    let skipped = if fields.first() == Some(&VERSION) { 4 } else { 3 };
    (0..skipped).try_fold(fields, |fields, _| skip(fields))
}

fn common_name(attribute: &[u8]) -> Option<&str> {
    let (_, value) =
        element(attribute, OBJECT_IDENTIFIER).filter(|&(kind, _)| kind == COMMON_NAME)?;
    let &tag =
        value.first().filter(|tag| matches!(**tag, UTF8_STRING | PRINTABLE_STRING | IA5_STRING))?;
    let (text, _) = element(value, tag)?;
    std::str::from_utf8(text).ok()
}

/// input 开头一个接一个、标签都是 tag 的元素，碰到别的或残缺的就停。
fn each(mut input: &[u8], tag: u8) -> impl Iterator<Item = &[u8]> {
    std::iter::from_fn(move || {
        let (item, rest) = element(input, tag)?;
        input = rest;
        Some(item)
    })
}

/// 开头标签为 tag 的元素：返回它的内容和后面剩下的。
pub(super) fn element(input: &[u8], tag: u8) -> Option<(&[u8], &[u8])> {
    let (_, rest) = input.split_first().filter(|&(&found, _)| found == tag)?;
    let (&first, rest) = rest.split_first()?;
    let (length, rest) = if first < 0x80 {
        (usize::from(first), rest)
    } else {
        let (digits, rest) = rest.split_at_checked(usize::from(first & 0x7f))?;
        if digits.len() > size_of::<usize>() {
            return None;
        }
        (digits.iter().fold(0, |length, &digit| length << 8 | usize::from(digit)), rest)
    };
    rest.split_at_checked(length)
}

pub(super) fn skip(input: &[u8]) -> Option<&[u8]> {
    element(input, *input.first()?).map(|(_, rest)| rest)
}

/// UTCTime（两位年份，50 以下算 20xx）或 GeneralizedTime，只认 YYMMDDhhmmssZ 这样到秒、以 Z 结尾的。
fn timestamp(tag: u8, time: &[u8]) -> Option<i64> {
    let year_digits = match tag {
        UTC_TIME => 2,
        GENERALIZED_TIME => 4,
        _ => return None,
    };
    let digits = time.strip_suffix(b"Z").filter(|digits| {
        digits.len() == year_digits + 10 && digits.iter().all(u8::is_ascii_digit)
    })?;
    let number = |from: usize, length: usize| {
        digits[from..from + length]
            .iter()
            .fold(0, |number, &digit| number * 10 + i64::from(digit - b'0'))
    };
    let year = match number(0, year_digits) {
        year if year_digits == 4 => year,
        year if year < 50 => 2000 + year,
        year => 1900 + year,
    };
    let field = |at: usize| number(year_digits + at, 2);
    let days = days_since_epoch(year, field(0), field(2));
    Some(days * 86400 + field(4) * 3600 + field(6) * 60 + field(8))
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

    fn der(tag: u8, body: &[u8]) -> Vec<u8> {
        [&[tag, u8::try_from(body.len()).unwrap()], body].concat()
    }

    /// 只有骨架的证书：`[0]` 版本（可以没有）、序列号、签名算法、颁发者，后面接上 fields。
    fn certificate(version: bool, fields: &[Vec<u8>]) -> Vec<u8> {
        let empty = der(SEQUENCE, &[]);
        let head = [der(VERSION, &der(2, &[2])), der(2, &[1]), empty.clone(), empty];
        let tbs = [&head[usize::from(!version)..], fields].concat().concat();
        der(SEQUENCE, &der(SEQUENCE, &tbs))
    }

    #[test]
    fn timestamps_in_both_forms() {
        for (tag, time, expected) in [
            (UTC_TIME, &b"300102000000Z"[..], Some(1_893_542_400)),
            (UTC_TIME, b"240229000000Z", Some(1_709_164_800)),
            (UTC_TIME, b"000301000000Z", Some(951_868_800)),
            (UTC_TIME, b"691231235959Z", Some(-1)),
            (GENERALIZED_TIME, b"20550304000000Z", Some(2_687_731_200)),
            (UTC_TIME, b"30010a000000Z", None),
            (UTC_TIME, b"300102000000", None),
            (UTC_TIME, b"3001020000Z", None),
            (GENERALIZED_TIME, b"300102000000Z", None),
            (0x00, b"300102000000Z", None),
        ] {
            assert_eq!(timestamp(tag, time), expected, "{tag} {time:?}");
        }
    }

    #[test]
    fn only_well_formed_certificates_are_read() {
        let time = |text: &[u8]| der(UTC_TIME, text);
        let validity = der(SEQUENCE, &[time(b"300101000000Z"), time(b"300102000000Z")].concat());
        let name = |kind: &[u8], value: Vec<u8>| {
            der(SET, &der(SEQUENCE, &[der(OBJECT_IDENTIFIER, kind), value].concat()))
        };
        let with_names = |names: &[Vec<u8>]| {
            certificate(true, &[validity.clone(), der(SEQUENCE, &names.concat())])
        };
        for version in [true, false] {
            let cert = certificate(version, std::slice::from_ref(&validity));
            assert_eq!(not_after(&cert), Some(1_893_542_400));
        }
        let names = [
            name(&[0x55, 0x04, 0x0a], der(UTF8_STRING, b"Example")),
            name(COMMON_NAME, der(UTF8_STRING, b"a.example")),
            name(COMMON_NAME, der(PRINTABLE_STRING, b"b.example")),
        ];
        assert_eq!(common_names(&with_names(&names)), ["a.example", "b.example"]);

        // 字段缺了、残缺或者类型不对就读不出
        for fields in [
            vec![],
            vec![der(SEQUENCE, &[])],
            vec![der(SEQUENCE, &time(b"300101000000Z"))],
            vec![der(SEQUENCE, &[time(b"300101000000Z"), vec![UTC_TIME, 9, b'3']].concat())],
        ] {
            assert_eq!(not_after(&certificate(false, &fields)), None, "{fields:?}");
        }
        for broken in [
            name(COMMON_NAME, der(0x1e, b"a.example")),
            name(COMMON_NAME, der(UTF8_STRING, &[0xff, 0xfe])),
            name(COMMON_NAME, vec![]),
            name(COMMON_NAME, vec![UTF8_STRING, 9, b'a']),
            der(SET, &der(SEQUENCE, &der(2, &[1]))),
        ] {
            assert!(common_names(&with_names(std::slice::from_ref(&broken))).is_empty());
        }
        let long = [SEQUENCE, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9];
        let truncated = [SEQUENCE, 0x82, 1];
        for bad in [&b"not a certificate"[..], &[SEQUENCE], &truncated, &long, &der(SEQUENCE, &[])]
        {
            assert_eq!(not_after(bad), None);
            assert!(common_names(bad).is_empty());
        }
    }
}
