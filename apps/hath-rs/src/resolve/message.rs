//! DNS 报文（RFC 1035）：构造 A 记录查询与解析响应中的 IPv4 地址。

use std::net::Ipv4Addr;
use std::ops::Deref;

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

/// 单条 A 查询报文的最大字节数（12 字节头 + 最长 255 字节域名线格式 + 4 字节类型与类别）。
pub(crate) const MAX_QUERY: usize = HEADER_LENGTH + MAX_NAME + 6;

/// 栈上存放的 DNS 查询报文，避免每次解析都堆分配。
pub(crate) struct Query {
    buf: [u8; MAX_QUERY],
    len: usize,
}

impl Deref for Query {
    type Target = [u8];

    fn deref(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// 解析后的 DNS 应答。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    Addresses(Vec<Ipv4Addr>),
    Truncated,
    Failed(u8),
}

/// 构造询问 `name` 的 A 记录查询；非法主机名返回 `None`。
pub(crate) fn query(id: u16, name: &str) -> Option<Query> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > MAX_NAME {
        return None;
    }
    let mut buf = [0u8; MAX_QUERY];
    buf[..2].copy_from_slice(&id.to_be_bytes());
    buf[2..12].copy_from_slice(&[RECURSION_DESIRED, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    let mut pos = HEADER_LENGTH;
    for label in name.split('.') {
        let len = u8::try_from(label.len()).ok().filter(|l| (1..=MAX_LABEL).contains(l))?;
        if !label.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_')) {
            return None;
        }
        buf[pos] = len;
        pos += 1;
        buf[pos..pos + label.len()].copy_from_slice(label.as_bytes());
        pos += label.len();
    }
    buf[pos..pos + 5].copy_from_slice(&[0, 0, 1, 0, 1]);
    Some(Query { buf, len: pos + 5 })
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

    const QUERY: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
        b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];

    fn reply(flags: u8, code: u8, answers: u8) -> Vec<u8> {
        let mut message = QUERY.to_vec();
        message[2] = flags;
        message[3] = code;
        message[7] = answers;
        message
    }

    fn record(kind: u8, data: &[u8]) -> Vec<u8> {
        let length = u8::try_from(data.len()).unwrap();
        [&[0xC0, 0x0C, 0, kind, 0, 1, 0, 0, 0, 60, 0, length], data].concat()
    }

    #[test]
    fn a_query_asks_for_the_a_records_of_one_name() {
        assert_eq!(&*query(0x1234, "example.com").unwrap(), &QUERY);
        assert_eq!(&*query(0x1234, "example.com.").unwrap(), &QUERY);
    }

    #[test]
    fn what_is_not_a_host_name_makes_no_query() {
        for bad in [
            "",
            ".",
            "a..b",
            ".example.com",
            ":",
            "exa mple.com",
            "example.com:80",
            "bücher.example",
            "a/b",
        ] {
            assert!(query(1, bad).is_none(), "{bad}");
        }
        assert!(query(1, "my_host-1.example").is_some());
        assert!(query(1, &"a".repeat(63)).is_some());
        assert!(query(1, &"a".repeat(64)).is_none());
        let long = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        assert_eq!(long.len(), 253);
        assert!(query(1, &long).is_some());
        assert!(query(1, &format!("{long}e")).is_none());
    }

    #[test]
    fn the_addresses_are_read_past_aliases_and_other_records() {
        let mut message = reply(0x81, 0x80, 4);
        message.extend(record(5, &[3, b'w', b'w', b'w', 0xC0, 0x0C]));
        message.extend([3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3]);
        message.extend([b'c', b'o', b'm', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        message.extend(record(28, &[0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        message.extend(record(1, &[192, 0, 2, 2]));
        let expected = vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        assert_eq!(answer(&QUERY, &message), Some(Answer::Addresses(expected)));
    }

    #[test]
    fn error_codes_and_truncation_are_told_apart() {
        assert_eq!(answer(&QUERY, &reply(0x81, 0x83, 0)), Some(Answer::Addresses(Vec::new())));
        assert_eq!(answer(&QUERY, &reply(0x81, 0x80, 0)), Some(Answer::Addresses(Vec::new())));
        assert_eq!(answer(&QUERY, &reply(0x81, 0x82, 0)), Some(Answer::Failed(2)));
        assert_eq!(answer(&QUERY, &reply(0x81, 0x85, 0)), Some(Answer::Failed(5)));
        assert_eq!(answer(&QUERY, &reply(0x83, 0x80, 0)), Some(Answer::Truncated));
    }

    #[test]
    fn only_a_matching_well_formed_reply_is_read() {
        let mut good = reply(0x81, 0x80, 1);
        good.extend(record(1, &[192, 0, 2, 1]));
        let expected = Some(Answer::Addresses(vec![Ipv4Addr::new(192, 0, 2, 1)]));
        assert_eq!(answer(&QUERY, &good), expected);

        let mut shouting = good.clone();
        shouting[13..20].make_ascii_uppercase();
        assert_eq!(answer(&QUERY, &shouting), expected);

        for (idx, val) in [(1, good[1] ^ 0xFF), (2, 0x01), (13, b'f'), (5, 2), (7, 2)] {
            let mut bad = good.clone();
            bad[idx] = val;
            assert_eq!(answer(&QUERY, &bad), None, "idx {idx}");
        }
        for length in 0..good.len() {
            assert_eq!(answer(&QUERY, &good[..length]), None, "{length}");
        }
        let mut reserved = good;
        reserved[QUERY.len()] = 0x80;
        assert_eq!(answer(&QUERY, &reserved), None);
    }
}
