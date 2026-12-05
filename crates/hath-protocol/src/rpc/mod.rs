//! 服务器对 RPC 的答复：首行是状态和签名，其后是数据行。

use std::error::Error;
use std::fmt;

use crate::sign::{Credentials, same_signature};

/// 一次 RPC 没有成功的原因。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RpcError {
    /// 没有收到响应。
    NoResponse,
    /// 服务器答复 TEMPORARILY_UNAVAILABLE。
    Unavailable,
    /// 签名不符，或者 OK 行的格式不对：响应不是服务器签发的，不能采信。
    BadSignature,
    /// 服务器拒绝了请求；内容是它答复的首行，例如 FAIL_CONNECT_TEST。
    Rejected(String),
}

impl fmt::Display for RpcError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NoResponse => f.write_str("no response from the RPC server"),
            Self::Unavailable => f.write_str("the RPC server is temporarily unavailable"),
            Self::BadSignature => f.write_str("the RPC response has an invalid signature"),
            Self::Rejected(code) => write!(f, "the server answered {code}"),
        }
    }
}

impl Error for RpcError {}

/// 校验一次 RPC 的响应体，返回首行之后的数据行。
pub fn parse_response(body: &str, credentials: &Credentials) -> Result<Vec<String>, RpcError> {
    let trimmed = body.trim_end_matches('\n');
    if trimmed.is_empty() {
        return Err(RpcError::NoResponse);
    }
    let lines: Vec<&str> = trimmed.split('\n').collect();
    let (status, data) = (lines[0], &lines[1..]);
    if status.starts_with("TEMPORARILY_UNAVAILABLE") {
        return Err(RpcError::Unavailable);
    }
    let Some(header) = status.strip_prefix("OK-") else {
        return Err(RpcError::Rejected(status.to_owned()));
    };

    let mut fields = header.split('-');
    let time = fields.next().and_then(|t| t.parse::<i32>().ok());
    match (time, fields.next()) {
        (Some(time), Some(signature))
            if same_signature(signature, &credentials.response_signature(time, data)) =>
        {
            Ok(data.iter().map(|&line| line.to_owned()).collect())
        }
        _ => Err(RpcError::BadSignature),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn empty_body_and_error_formatting() {
        let c = Credentials::new(12345, "abcdefghij0123456789").unwrap();
        assert_eq!(parse_response("", &c), Err(RpcError::NoResponse));
        assert_eq!(parse_response("\n\n", &c), Err(RpcError::NoResponse));

        for (err, expected) in [
            (RpcError::NoResponse, "no response from the RPC server"),
            (RpcError::Unavailable, "the RPC server is temporarily unavailable"),
            (RpcError::BadSignature, "the RPC response has an invalid signature"),
            (RpcError::Rejected("FAIL".into()), "the server answered FAIL"),
        ] {
            assert_eq!(err.to_string(), expected);
        }
    }
}
