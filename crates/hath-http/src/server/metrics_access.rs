//! /metrics 上的读数给谁看。

use hyper::header::{AUTHORIZATION, HeaderMap};
use subtle::ConstantTimeEq;

use crate::admission::Peer;

/// /metrics 上的读数给谁看。端口是对所有人开着的，读数却不是：不给看的对端来要，得到的与
/// 随便一个没有的地址一样。
pub enum MetricsAccess {
    /// 谁也不给。
    Nobody,
    /// 给本机和本地网络里的对端。
    OwnNetwork,
    /// 给出示了这个口令的请求，不管它从哪里来；本机和本地网络里的对端也得出示。口令写在
    /// 请求头里：Authorization: Bearer 口令。
    Token(String),
}

impl MetricsAccess {
    /// 这个对端带着这些请求头来要读数，给不给它。
    pub(super) fn admits(&self, peer: Peer, headers: &HeaderMap) -> bool {
        match self {
            Self::Nobody => false,
            Self::OwnNetwork => peer.on_own_network(),
            Self::Token(token) => presented_token(headers)
                .is_some_and(|presented| presented.ct_eq(token.as_bytes()).into()),
        }
    }
}

/// 请求头里出示的口令。
fn presented_token(headers: &HeaderMap) -> Option<&[u8]> {
    let (scheme, token) = headers.get(AUTHORIZATION)?.to_str().ok()?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("Bearer").then_some(token.as_bytes())
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;
    use hyper::header::HeaderValue;

    use super::*;

    const TOKEN: &str = "0123456789abcdefghij";

    fn peer(address: &str) -> Peer {
        Peer::classify(address.parse().unwrap(), &Settings::default())
    }

    /// Authorization 头写着 authorization 的请求头。
    fn carrying(authorization: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(authorization).unwrap());
        headers
    }

    #[test]
    fn with_a_token_the_readings_go_to_whoever_presents_it() {
        let access = MetricsAccess::Token(TOKEN.to_owned());
        let presented = carrying(&format!("Bearer {TOKEN}"));

        for from in ["127.0.0.1", "192.168.1.2", "203.0.113.8"] {
            assert!(access.admits(peer(from), &presented), "{from}");
        }
        // 认证方式的名字不分大小写
        assert!(access.admits(peer("203.0.113.8"), &carrying(&format!("bearer {TOKEN}"))));
    }

    #[test]
    fn with_a_token_nobody_is_shown_the_readings_without_it() {
        let access = MetricsAccess::Token(TOKEN.to_owned());
        let wrong = [
            "Bearer 0123456789abcdefghiJ".to_owned(),
            format!("Bearer {}", &TOKEN[1..]),
            format!("Bearer {}", &TOKEN[..TOKEN.len() - 1]),
            format!("Bearer {TOKEN}0"),
            format!("Bearer  {TOKEN}"),
            format!("Basic {TOKEN}"),
            TOKEN.to_owned(),
            "Bearer ".to_owned(),
            "Bearer".to_owned(),
            String::new(),
        ];

        // 就在本机上、在本地网络里的也一样
        for from in ["127.0.0.1", "192.168.1.2", "203.0.113.8"] {
            assert!(!access.admits(peer(from), &HeaderMap::new()), "{from}");
            for authorization in &wrong {
                let headers = carrying(authorization);
                assert!(!access.admits(peer(from), &headers), "{from}: {authorization:?}");
            }
        }
    }

    #[test]
    fn without_a_token_presenting_one_opens_nothing() {
        let presented = carrying(&format!("Bearer {TOKEN}"));

        assert!(!MetricsAccess::Nobody.admits(peer("127.0.0.1"), &presented));
        assert!(!MetricsAccess::OwnNetwork.admits(peer("203.0.113.8"), &presented));
        assert!(MetricsAccess::OwnNetwork.admits(peer("192.168.1.2"), &HeaderMap::new()));
    }
}
