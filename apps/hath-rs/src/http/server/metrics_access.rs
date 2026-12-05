//! /metrics 的访问控制。

use hyper::header::{AUTHORIZATION, HeaderMap};
use subtle::ConstantTimeEq;

use crate::http::admission::Peer;

pub(crate) enum MetricsAccess {
    Nobody,
    OwnNetwork,
    Token(String),
}

impl MetricsAccess {
    pub(super) fn admits(&self, peer: Peer, headers: &HeaderMap) -> bool {
        match self {
            Self::Nobody => false,
            Self::OwnNetwork => peer.on_own_network(),
            Self::Token(token) => presented_token(headers)
                .is_some_and(|presented| presented.ct_eq(token.as_bytes()).into()),
        }
    }
}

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

    fn carrying(authorization: &str) -> HeaderMap {
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_str(authorization).unwrap());
        headers
    }

    #[test]
    fn metrics_access_enforces_token_and_network_rules() {
        let access = MetricsAccess::Token(TOKEN.to_owned());
        for header in [format!("Bearer {TOKEN}"), format!("bearer {TOKEN}")] {
            let headers = carrying(&header);
            for from in ["127.0.0.1", "192.168.1.2", "203.0.113.8"] {
                assert!(access.admits(peer(from), &headers), "{from} {header}");
            }
        }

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
        for from in ["127.0.0.1", "192.168.1.2", "203.0.113.8"] {
            assert!(!access.admits(peer(from), &HeaderMap::new()), "{from}");
            for auth in &wrong {
                assert!(!access.admits(peer(from), &carrying(auth)), "{from}: {auth:?}");
            }
        }

        let presented = carrying(&format!("Bearer {TOKEN}"));
        assert!(!MetricsAccess::Nobody.admits(peer("127.0.0.1"), &presented));
        assert!(!MetricsAccess::OwnNetwork.admits(peer("203.0.113.8"), &presented));
        assert!(MetricsAccess::OwnNetwork.admits(peer("192.168.1.2"), &HeaderMap::new()));
    }
}
