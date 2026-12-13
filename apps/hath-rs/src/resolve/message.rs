//! DNS 报文（RFC 1035）：构造 A 记录查询与解析响应中的 IPv4 地址。

use std::net::Ipv4Addr;

const HEADER_LENGTH: usize = 12;
const RECURSION_DESIRED: u8 = 0x01;
const RESPONSE: u8 = 0x80;
const TRUNCATED: u8 = 0x02;
const CODE: u8 = 0x0F;
const NO_ERROR: u8 = 0;
const NAME_ERROR: u8 = 3;
const MAX_NAME: usize = 253;
const MAX_LABEL: u8 = 63;
const POINTER: u8 = 0xC0;

/// 解析后的 DNS 应答。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Addresses(Vec<Ipv4Addr>),
    Truncated,
    Failed(u8),
}

/// 构造询问 `name` 的 A 记录查询；非法主机名返回 `None`。
pub(crate) fn query(id: u16, name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > MAX_NAME {
        return None;
    }
    let mut buf = Vec::with_capacity(HEADER_LENGTH + name.len() + 6);
    buf.extend(id.to_be_bytes());
    buf.extend([RECURSION_DESIRED, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let len = u8::try_from(label.len()).ok().filter(|l| (1..=MAX_LABEL).contains(l))?;
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return None;
        }
        buf.push(len);
        buf.extend(label.as_bytes());
    }
    buf.extend([0, 0, 1, 0, 1]);
    Some(buf)
}

/// 解析对应 `query` 的应答报文；序号或问题不匹配或报文截断/损坏时返回 `None`。
pub(crate) fn answer(query: &[u8], reply: &[u8]) -> Option<Answer> {
    let (id, question) = (query.get(..2)?, query.get(HEADER_LENGTH..)?);
    let (header, body) = reply.split_first_chunk::<HEADER_LENGTH>()?;
    let (asked, mut records) = body.split_at_checked(question.len())?;
    let [i0, i1, flags, code, 0, 1, a0, a1, ..] = *header else {
        return None;
    };
    if [i0, i1] != *id || flags & RESPONSE == 0 || !asked.eq_ignore_ascii_case(question) {
        return None;
    }
    if flags & TRUNCATED != 0 {
        return Some(Answer::Truncated);
    }
    match code & CODE {
        NO_ERROR => {}
        NAME_ERROR => return Some(Answer::Addresses(Vec::new())),
        code => return Some(Answer::Failed(code)),
    }
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([a0, a1]) {
        let (fixed, rest) = after_name(records)?.split_first_chunk::<10>()?;
        let (data, rest) =
            rest.split_at_checked(usize::from(u16::from_be_bytes([fixed[8], fixed[9]])))?;
        if let (&[0, 1, 0, 1, ..], &[a, b, c, d]) = (fixed, data) {
            addresses.push(Ipv4Addr::new(a, b, c, d));
        }
        records = rest;
    }
    Some(Answer::Addresses(addresses))
}

fn after_name(mut data: &[u8]) -> Option<&[u8]> {
    loop {
        let (&length, rest) = data.split_first()?;
        data = match length {
            0 => return Some(rest),
            1..=MAX_LABEL => rest.get(usize::from(length)..)?,
            POINTER.. => return rest.get(1..),
            _ => return None,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_host_names_make_queries() {
        let label = "a".repeat(63);
        let long = format!("{label}.{label}.{label}.{}", "d".repeat(61));
        for name in ["my_host-1.example.", label.as_str(), long.as_str()] {
            assert!(query(1, name).is_some(), "{name}");
        }
        let (label, long) = (format!("{label}a"), format!("{long}e"));
        let odd =
            ["", ".", "a..b", ".example.com", "exa mple.com", "example.com:80", "bücher.example"];
        for name in odd.into_iter().chain([label.as_str(), long.as_str()]) {
            assert!(query(1, name).is_none(), "{name}");
        }
    }

    #[test]
    fn only_a_matching_well_formed_reply_is_read() {
        let query = query(0x1234, "example.com").unwrap();
        let record = |kind, data: &[u8]| {
            let length = u8::try_from(data.len()).unwrap();
            [&[0xC0, 0x0C, 0, kind, 0, 1, 0, 0, 0, 60, 0, length], data].concat()
        };
        let reply = |records: &[Vec<u8>]| {
            let mut message = query.clone();
            (message[2], message[3], message[7]) = (0x81, 0x80, records.len() as u8);
            [message, records.concat()].concat()
        };
        // 别名记录、把名字写全了的记录、AAAA 记录与 A 记录混在一起
        let alias = record(5, &[3, b'w', b'w', b'w', 0xC0, 0x0C]);
        let spelled = [&[3, b'w', b'w', b'w'], &query[12..], &[0, 0, 0, 60, 0, 4, 192, 0, 2, 1]];
        let mixed =
            reply(&[alias, spelled.concat(), record(28, &[0x20; 16]), record(1, &[1, 2, 3, 4])]);
        let read = vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(1, 2, 3, 4)];
        assert_eq!(answer(&query, &mixed), Some(Answer::Addresses(read)));

        let mut good = reply(&[record(1, &[192, 0, 2, 1])]);
        good[13..20].make_ascii_uppercase();
        let read = vec![Ipv4Addr::new(192, 0, 2, 1)];
        assert_eq!(answer(&query, &good), Some(Answer::Addresses(read)));
        // 序号、响应位、问题、问题数、回答数不对，用了保留的标签长度，或者报文不全
        for (at, value) in [(1, 0x35), (2, 0x01), (14, b'f'), (5, 2), (7, 2), (query.len(), 0x80)] {
            let mut bad = good.clone();
            bad[at] = value;
            assert_eq!(answer(&query, &bad), None, "{at}");
        }
        for message in [good, mixed] {
            for length in 0..message.len() {
                assert_eq!(answer(&query, &message[..length]), None, "{length}");
            }
        }
    }
}
