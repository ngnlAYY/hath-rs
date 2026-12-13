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
    let (scheme, token) =
        headers.get(AUTHORIZATION)?.to_str().unwrap_or_default().split_once(' ')?;
    scheme.eq_ignore_ascii_case("Bearer").then_some(token.as_bytes())
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;

    #[test]
    fn only_the_exact_bearer_token_opens_metrics() {
        let access = MetricsAccess::Token("0123456789abcdefghij".to_owned());
        let stranger = Peer { ip: [203, 0, 113, 8].into(), rpc_server: false, local: false };
        let near = Peer { ip: [192, 168, 1, 2].into(), ..stranger };
        let carrying = |authorization| {
            HeaderMap::from_iter([(AUTHORIZATION, HeaderValue::from_static(authorization))])
        };
        assert!(access.admits(stranger, &carrying("Bearer 0123456789abcdefghij")));
        assert!(access.admits(stranger, &carrying("bearer 0123456789abcdefghij")));
        for wrong in [
            "Bearer 0123456789abcdefghiJ",
            "Bearer 123456789abcdefghij",
            "Bearer 0123456789abcdefghij0",
            "Bearer  0123456789abcdefghij",
            "Basic 0123456789abcdefghij",
            "0123456789abcdefghij",
            "Bearer",
            "",
        ] {
            assert!(!access.admits(near, &carrying(wrong)), "{wrong:?}");
        }
        assert!(!access.admits(near, &HeaderMap::new()));
        assert!(!MetricsAccess::Nobody.admits(near, &carrying("Bearer 0123456789abcdefghij")));
        assert!(MetricsAccess::OwnNetwork.admits(near, &HeaderMap::new()));
        assert!(!MetricsAccess::OwnNetwork.admits(stranger, &HeaderMap::new()));
    }
}
