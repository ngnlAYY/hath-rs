//! 客户端密钥参与的 SHA-1 签名。每一种格式都必须与官方客户端逐字节一致。

use aws_lc_rs::digest::{SHA1_FOR_LEGACY_USE_ONLY, digest};
use subtle::ConstantTimeEq;

use crate::CLIENT_BUILD;

/// servercmd 和测速请求允许的时间偏差（秒）。
const MAX_KEY_TIME_DRIFT: u64 = 300;

/// keystamp 的有效期（秒）。
const KEYSTAMP_LIFETIME: u64 = 900;

/// 来者给的签名是不是算出来的那一个。比的时候花多久不看对上了几位：不然试签名的人可以掐着
/// 时间一位一位地猜。
pub(crate) fn same_signature(presented: &str, expected: &str) -> bool {
    presented.as_bytes().ct_eq(expected.as_bytes()).into()
}

/// 小写十六进制的 SHA-1。
pub fn sha1_hex(data: &str) -> String {
    hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, data.as_bytes()))
}

/// 客户端身份：ID 和 20 位字母数字密钥。
///
/// 故意不实现 Debug，避免密钥被打进日志。
#[derive(Clone)]
pub struct Credentials {
    id: u32,
    key: String,
}

impl Credentials {
    /// ID 必须为正数，密钥必须正好是 20 位字母数字。
    pub fn new(id: u32, key: &str) -> Option<Self> {
        let valid = id > 0 && key.len() == 20 && key.bytes().all(|b| b.is_ascii_alphanumeric());
        valid.then(|| Self { id, key: key.to_owned() })
    }

    /// 解析 client_login 文件的内容 {id}-{key}，忽略首尾空白。
    pub fn parse(s: &str) -> Option<Self> {
        let (id, key) = s.trim().split_once('-')?;
        Self::new(id.parse().ok()?, key)
    }

    /// 客户端 ID。
    pub fn id(&self) -> u32 {
        self.id
    }

    /// 密钥本身：服务器用它加密下发的证书。
    pub fn key(&self) -> &str {
        &self.key
    }

    /// RPC 请求的查询串（不含问号）。time 是服务器时间。
    pub fn rpc_query(&self, act: &str, add: &str, time: i64) -> String {
        let (id, key) = (self.id, &self.key);
        let actkey = sha1_hex(&format!("hentai@home-{act}-{add}-{id}-{time}-{key}"));
        format!(
            "clientbuild={CLIENT_BUILD}&act={act}&add={add}&cid={id}&acttime={time}&actkey={actkey}"
        )
    }

    /// 校验 /h/ 请求的 keystamp：{time}-{签名前 10 位}，且签发时间距服务器时间不到 900 秒。
    pub fn verify_keystamp(&self, keystamp: &str, fileid: &str, server_time: i64) -> bool {
        let Some((time, signature)) = keystamp.split_once('-') else {
            return false;
        };
        let Ok(time) = time.parse::<i64>() else {
            return false;
        };
        let expected = sha1_hex(&format!("{time}-{fileid}-{}-hotlinkthis", self.key));
        // 官方客户端不分大小写；算出来的是小写
        time.abs_diff(server_time) < KEYSTAMP_LIFETIME
            && same_signature(&signature.to_ascii_lowercase(), &expected[..10])
    }

    /// 校验 /servercmd/{command}/{additional}/{time}/{key} 的时效和签名。
    pub fn verify_servercmd(
        &self,
        command: &str,
        additional: &str,
        time: i64,
        key: &str,
        server_time: i64,
    ) -> bool {
        let (id, secret) = (self.id, &self.key);
        let expected =
            sha1_hex(&format!("hentai@home-servercmd-{command}-{additional}-{id}-{time}-{secret}"));
        time.abs_diff(server_time) <= MAX_KEY_TIME_DRIFT && same_signature(key, &expected)
    }

    /// 校验 /t/{size}/{time}/{key} 测速请求的时效和签名。
    pub fn verify_speedtest(&self, size: u32, time: i64, key: &str, server_time: i64) -> bool {
        let (id, secret) = (self.id, &self.key);
        let expected = sha1_hex(&format!("hentai@home-speedtest-{size}-{time}-{id}-{secret}"));
        time.abs_diff(server_time) <= MAX_KEY_TIME_DRIFT && same_signature(key, &expected)
    }

    /// 向上游取文件时发送的 Hath-Request 头。
    pub fn hath_request(&self, fileid: &str) -> String {
        format!("{}-{}", self.id, sha1_hex(&format!("{}{fileid}", self.key)))
    }

    /// 服务器对 RPC 响应的签名：{time}-{key} 之后接上每一个数据行，各带一个前导换行。
    pub fn response_signature(&self, time: i32, lines: &[&str]) -> String {
        let mut signed = format!("{time}-{}", self.key);
        for line in lines {
            signed.push('\n');
            signed.push_str(line);
        }
        sha1_hex(&signed)
    }

    /// client_login 文件的内容：{id}-{key}。
    pub fn client_login(&self) -> String {
        format!("{}-{}", self.id, self.key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sha1_hex_known_answer() {
        assert_eq!(sha1_hex("abc"), "a9993e364706816aba3e25717850c26c9cd0d89d");
    }

    #[test]
    fn parses_client_login() {
        let credentials = Credentials::parse("12345-abcdefghij0123456789\n").unwrap();
        assert_eq!(credentials.id(), 12345);
        assert_eq!(credentials.client_login(), "12345-abcdefghij0123456789");

        for invalid in [
            "12345",
            "0-abcdefghij0123456789",
            "x-abcdefghij0123456789",
            "12345-abcdefghij012345678",
            "12345-abcdefghij01234567890",
            "12345-abcdefghij01234567-9",
        ] {
            assert!(Credentials::parse(invalid).is_none(), "{invalid}");
        }
    }
}
