//! 客户端密钥参与的 SHA-1 签名。每一种格式都必须与官方客户端逐字节一致。

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, digest};
use subtle::ConstantTimeEq;

use crate::CLIENT_BUILD;

const MAX_KEY_TIME_DRIFT: u64 = 300;
const KEYSTAMP_LIFETIME: u64 = 900;
const HEX: &[u8; 16] = b"0123456789abcdef";

pub(crate) fn same_signature(presented: &str, expected: &str) -> bool {
    presented.as_bytes().ct_eq(expected.as_bytes()).into()
}

/// 小写十六进制的 SHA-1。
pub fn sha1_hex(data: &str) -> String {
    hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, data.as_bytes()))
}

fn sha1_parts_hex(parts: &[&[u8]]) -> [u8; 40] {
    let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
    for part in parts {
        ctx.update(part);
    }
    let mut out = [0u8; 40];
    for (i, &b) in ctx.finish().as_ref().iter().enumerate() {
        out[i * 2] = HEX[usize::from(b >> 4)];
        out[i * 2 + 1] = HEX[usize::from(b & 0x0f)];
    }
    out
}

fn fmt_i64(n: i64, buf: &mut [u8; 20]) -> &[u8] {
    let mut v = n.unsigned_abs();
    let mut i = buf.len();
    loop {
        i -= 1;
        buf[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    if n < 0 {
        i -= 1;
        buf[i] = b'-';
    }
    &buf[i..]
}

/// 客户端身份：ID 和 20 位字母数字密钥。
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
        let (mut id_buf, mut time_buf) = ([0u8; 20], [0u8; 20]);
        let hex = sha1_parts_hex(&[
            b"hentai@home-",
            act.as_bytes(),
            b"-",
            add.as_bytes(),
            b"-",
            fmt_i64(i64::from(self.id), &mut id_buf),
            b"-",
            fmt_i64(time, &mut time_buf),
            b"-",
            self.key.as_bytes(),
        ]);
        let actkey = std::str::from_utf8(&hex).unwrap_or_default();
        format!(
            "clientbuild={CLIENT_BUILD}&act={act}&add={add}&cid={}&acttime={time}&actkey={actkey}",
            self.id
        )
    }

    /// 校验 /h/ 请求的 keystamp：{time}-{签名前 10 位}，且签发时间距服务器时间不到 900 秒。
    pub fn verify_keystamp(&self, keystamp: &str, fileid: &str, server_time: i64) -> bool {
        let Some((time, signature)) = keystamp.split_once('-') else {
            return false;
        };
        if signature.len() != 10 {
            return false;
        }
        let Ok(parsed_time) = time.parse::<i64>() else {
            return false;
        };
        if parsed_time.abs_diff(server_time) >= KEYSTAMP_LIFETIME {
            return false;
        }
        let mut presented = [0u8; 10];
        for (dst, &src) in presented.iter_mut().zip(signature.as_bytes()) {
            *dst = src.to_ascii_lowercase();
        }
        let mut time_buf = [0u8; 20];
        let expected = sha1_parts_hex(&[
            fmt_i64(parsed_time, &mut time_buf),
            b"-",
            fileid.as_bytes(),
            b"-",
            self.key.as_bytes(),
            b"-hotlinkthis",
        ]);
        presented.ct_eq(&expected[..10]).into()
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
        if time.abs_diff(server_time) > MAX_KEY_TIME_DRIFT || key.len() != 40 {
            return false;
        }
        let (mut id_buf, mut time_buf) = ([0u8; 20], [0u8; 20]);
        let expected = sha1_parts_hex(&[
            b"hentai@home-servercmd-",
            command.as_bytes(),
            b"-",
            additional.as_bytes(),
            b"-",
            fmt_i64(i64::from(self.id), &mut id_buf),
            b"-",
            fmt_i64(time, &mut time_buf),
            b"-",
            self.key.as_bytes(),
        ]);
        key.as_bytes().ct_eq(&expected).into()
    }

    /// 校验 /t/{size}/{time}/{key} 测速请求的时效和签名。
    pub fn verify_speedtest(&self, size: u32, time: i64, key: &str, server_time: i64) -> bool {
        if time.abs_diff(server_time) > MAX_KEY_TIME_DRIFT || key.len() != 40 {
            return false;
        }
        let (mut size_buf, mut time_buf, mut id_buf) = ([0u8; 20], [0u8; 20], [0u8; 20]);
        let expected = sha1_parts_hex(&[
            b"hentai@home-speedtest-",
            fmt_i64(i64::from(size), &mut size_buf),
            b"-",
            fmt_i64(time, &mut time_buf),
            b"-",
            fmt_i64(i64::from(self.id), &mut id_buf),
            b"-",
            self.key.as_bytes(),
        ]);
        key.as_bytes().ct_eq(&expected).into()
    }

    /// 向上游取文件时发送的 Hath-Request 头。
    pub fn hath_request(&self, fileid: &str) -> String {
        let hex = sha1_parts_hex(&[self.key.as_bytes(), fileid.as_bytes()]);
        let sig = std::str::from_utf8(&hex).unwrap_or_default();
        format!("{}-{sig}", self.id)
    }

    /// 服务器对 RPC 响应的签名：{time}-{key} 之后接上每一个数据行，各带一个前导换行。
    pub fn response_signature(&self, time: i32, lines: &[&str]) -> String {
        let mut time_buf = [0u8; 20];
        let mut ctx = Context::new(&SHA1_FOR_LEGACY_USE_ONLY);
        ctx.update(fmt_i64(i64::from(time), &mut time_buf));
        ctx.update(b"-");
        ctx.update(self.key.as_bytes());
        for line in lines {
            ctx.update(b"\n");
            ctx.update(line.as_bytes());
        }
        hex::encode(ctx.finish())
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
        let c = Credentials::parse("12345-abcdefghij0123456789\n").unwrap();
        assert_eq!(c.id(), 12345);
        assert_eq!(c.key(), "abcdefghij0123456789");
        assert_eq!(c.client_login(), "12345-abcdefghij0123456789");
        assert_eq!(c.response_signature(-1, &[]).len(), 40);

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
