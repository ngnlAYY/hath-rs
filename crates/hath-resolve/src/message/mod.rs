//! DNS 报文（RFC 1035）里用得到的那一点：拼一个问 A 记录的查询，从答复里读出地址。

use std::net::Ipv4Addr;

/// 报文头：序号、两个字节的标志、四个段各有几条。
const HEADER_LENGTH: usize = 12;

/// 查询的标志：请服务器替我们一路问到底。
const RECURSION_DESIRED: u8 = 0x01;
/// 标志的头一个字节里：这是答复；答复装不下，截短了。
const RESPONSE: u8 = 0x80;
const TRUNCATED: u8 = 0x02;
/// 标志的第二个字节里放答复码的那几位，和用得到的两个答复码。
const CODE: u8 = 0x0F;
const NO_ERROR: u8 = 0;
const NAME_ERROR: u8 = 3;

/// 名字写出来最长这么长，一段最长这么长。
const MAX_NAME: usize = 253;
const MAX_LABEL: u8 = 63;
/// 头两位是 11 的不是一段的长度，是指回报文前面的指针的头一个字节。
const POINTER: u8 = 0xC0;

/// 一份答复说的是什么。
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Answer {
    /// 名字的 IPv4 地址；名字不存在，或者没有 A 记录，就是空的。
    Addresses(Vec<Ipv4Addr>),
    /// 答复装不下，截短了：要经 TCP 再问。
    Truncated,
    /// 服务器答不了，带着它给的答复码（2 是它自己出了岔子，5 是它不肯答）。
    Failed(u8),
}

/// 问 name 的 A 记录的查询。name 不成其为主机名时是 None：有一段是空的、太长，或者里面有字母、
/// 数字、连字符、下划线之外的字符。那样的名字不拿去问。
pub(crate) fn query(id: u16, name: &str) -> Option<Vec<u8>> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.len() > MAX_NAME {
        return None;
    }
    let mut message = Vec::with_capacity(HEADER_LENGTH + name.len() + 6);
    message.extend_from_slice(&id.to_be_bytes());
    // 问题一个，别的段都是空的
    message.extend_from_slice(&[RECURSION_DESIRED, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
    for label in name.split('.') {
        let length =
            u8::try_from(label.len()).ok().filter(|length| (1..=MAX_LABEL).contains(length))?;
        if !label.bytes().all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_')) {
            return None;
        }
        message.push(length);
        message.extend_from_slice(label.as_bytes());
    }
    // 名字以长度为 0 的一段结束；后面是类型 A 和类别 IN
    message.extend_from_slice(&[0, 0, 1, 0, 1]);
    Some(message)
}

/// 读 reply。它不是对 query 的答复（序号对不上，问题不是原样抄回来的），或者读不通，是 None。
pub(crate) fn answer(query: &[u8], reply: &[u8]) -> Option<Answer> {
    let (id, question) = (query.get(..2)?, query.get(HEADER_LENGTH..)?);
    let (header, body) = reply.split_first_chunk::<HEADER_LENGTH>()?;
    let (asked, mut records) = body.split_at_checked(question.len())?;
    let [i0, i1, flags, code, 0, 1, a0, a1, ..] = *header else {
        return None;
    };
    // 名字里的字母，服务器抄回来时大小写可以不一样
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
    // 回答那一段里除了地址还会有别名（CNAME）：服务器已经顺着别名问到底了，只收地址
    let mut addresses = Vec::new();
    for _ in 0..u16::from_be_bytes([a0, a1]) {
        // 一条记录：名字，然后是类型、类别、有效期（四个字节）和数据的长度，再是数据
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

/// 跳过报文里的一个名字，返回它后面的部分。名字是一段一段的，每段前面是它的长度；以长度为 0 的
/// 一段结束，或者以一个指回前面的指针（两个字节）结束。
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

    /// 序号 0x1234、问 example.com 的查询。
    const QUERY: [u8; 29] = [
        0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0, 7, b'e', b'x', b'a', b'm', b'p', b'l',
        b'e', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1,
    ];

    /// 对 QUERY 的答复的开头：flags 和 code 是标志的两个字节，后面跟着 answers 条记录。
    fn reply(flags: u8, code: u8, answers: u8) -> Vec<u8> {
        let mut message = QUERY.to_vec();
        message[2] = flags;
        message[3] = code;
        message[7] = answers;
        message
    }

    /// 一条记录：名字是指回问题里那个名字的指针。
    fn record(kind: u8, data: &[u8]) -> Vec<u8> {
        let length = u8::try_from(data.len()).unwrap();
        [&[0xC0, 0x0C, 0, kind, 0, 1, 0, 0, 0, 60, 0, length], data].concat()
    }

    #[test]
    fn a_query_asks_for_the_a_records_of_one_name() {
        assert_eq!(query(0x1234, "example.com").unwrap(), QUERY);
        assert_eq!(query(0x1234, "example.com.").unwrap(), QUERY);
    }

    #[test]
    fn what_is_not_a_host_name_makes_no_query() {
        assert_eq!(query(1, ""), None);
        assert_eq!(query(1, "."), None);
        assert_eq!(query(1, "a..b"), None);
        assert_eq!(query(1, ".example.com"), None);
        for name in [":", "exa mple.com", "example.com:80", "bücher.example", "a/b"] {
            assert_eq!(query(1, name), None, "{name}");
        }
        assert!(query(1, "my_host-1.example").is_some());

        assert!(query(1, &"a".repeat(63)).is_some());
        assert_eq!(query(1, &"a".repeat(64)), None);
        let long = ["a".repeat(63), "b".repeat(63), "c".repeat(63), "d".repeat(61)].join(".");
        assert_eq!(long.len(), 253);
        assert!(query(1, &long).is_some());
        assert_eq!(query(1, &format!("{long}e")), None);
    }

    #[test]
    fn the_addresses_are_read_past_aliases_and_other_records() {
        let mut message = reply(0x81, 0x80, 4);
        // 别名：www.example.com，写成 www 加一个指回问题的指针
        message.extend(record(5, &[3, b'w', b'w', b'w', 0xC0, 0x0C]));
        // 名字不用指针、整个写出来的一条
        message.extend([3, b'w', b'w', b'w', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 3]);
        message.extend([b'c', b'o', b'm', 0, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 192, 0, 2, 1]);
        // IPv6 的地址不要
        message.extend(record(28, &[0x20, 0x01, 0x0D, 0xB8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]));
        message.extend(record(1, &[192, 0, 2, 2]));

        let expected = vec![Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];
        assert_eq!(answer(&QUERY, &message), Some(Answer::Addresses(expected)));
    }

    #[test]
    fn a_name_that_does_not_exist_or_has_no_a_record_has_no_addresses() {
        assert_eq!(answer(&QUERY, &reply(0x81, 0x83, 0)), Some(Answer::Addresses(Vec::new())));
        assert_eq!(answer(&QUERY, &reply(0x81, 0x80, 0)), Some(Answer::Addresses(Vec::new())));
    }

    #[test]
    fn a_server_that_cannot_answer_and_an_answer_that_does_not_fit_are_told_apart() {
        assert_eq!(answer(&QUERY, &reply(0x81, 0x82, 0)), Some(Answer::Failed(2)));
        assert_eq!(answer(&QUERY, &reply(0x81, 0x85, 0)), Some(Answer::Failed(5)));
        assert_eq!(answer(&QUERY, &reply(0x83, 0x80, 0)), Some(Answer::Truncated));
    }

    #[test]
    fn only_a_reply_to_this_very_query_is_read() {
        let mut good = reply(0x81, 0x80, 1);
        good.extend(record(1, &[192, 0, 2, 1]));
        let expected = Some(Answer::Addresses(vec![Ipv4Addr::new(192, 0, 2, 1)]));
        assert_eq!(answer(&QUERY, &good), expected);

        // 名字抄回来时大小写变了，照样认
        let mut shouting = good.clone();
        shouting[13..20].make_ascii_uppercase();
        assert_eq!(answer(&QUERY, &shouting), expected);

        let mut other_id = good.clone();
        other_id[1] ^= 0xFF;
        assert_eq!(answer(&QUERY, &other_id), None);

        let mut not_a_reply = good.clone();
        not_a_reply[2] = 0x01;
        assert_eq!(answer(&QUERY, &not_a_reply), None);

        let mut other_name = good.clone();
        other_name[13] = b'f';
        assert_eq!(answer(&QUERY, &other_name), None);

        let mut two_questions = good.clone();
        two_questions[5] = 2;
        assert_eq!(answer(&QUERY, &two_questions), None);
    }

    #[test]
    fn a_reply_that_is_cut_short_or_garbled_is_not_read() {
        let mut good = reply(0x81, 0x80, 1);
        good.extend(record(1, &[192, 0, 2, 1]));
        for length in 0..good.len() {
            assert_eq!(answer(&QUERY, &good[..length]), None, "{length}");
        }

        // 说有两条，只来了一条
        let mut missing = good.clone();
        missing[7] = 2;
        assert_eq!(answer(&QUERY, &missing), None);

        // 一段的长度头两位是 10：没有这种写法
        let mut reserved = good;
        reserved[QUERY.len()] = 0x80;
        assert_eq!(answer(&QUERY, &reserved), None);
    }
}
