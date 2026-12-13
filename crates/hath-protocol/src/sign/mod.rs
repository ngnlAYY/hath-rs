//! 客户端密钥参与的 SHA-1 签名。每一种格式都必须与官方客户端逐字节一致。

use std::fmt::{self, Write};

use aws_lc_rs::digest::{Context, SHA1_FOR_LEGACY_USE_ONLY, digest};
use subtle::ConstantTimeEq;

use crate::CLIENT_BUILD;

const MAX_KEY_TIME_DRIFT: u64 = 300;
const KEYSTAMP_LIFETIME: u64 = 900;

pub(crate) fn same_signature(presented: &str, expected: &str) -> bool {
    presented.as_bytes().ct_eq(expected.as_bytes()).into()
}

/// 小写十六进制的 SHA-1。
pub fn sha1_hex(data: &str) -> String {
    hex::encode(digest(&SHA1_FOR_LEGACY_USE_ONLY, data.as_bytes()))
}

/// 把格式化的输出直接喂给 SHA-1，不经过中间字符串。
struct Sha1(Context);

impl Write for Sha1 {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

/// 格式化 args 并求其 SHA-1，得到小写十六进制。
fn sha1_fmt(args: fmt::Arguments<'_>) -> [u8; 40] {
    let mut sha = Sha1(Context::new(&SHA1_FOR_LEGACY_USE_ONLY));
    // Sha1::write_str 不会失败，Display 实现也只在写入失败时报错；输出缓冲区恰为摘要的两倍长。
    let _ = sha.write_fmt(args);
    let mut out = [0u8; 40];
    let _ = hex::encode_to_slice(sha.0.finish(), &mut out);
    out
}

fn as_str(hex: &[u8; 40]) -> &str {
    std::str::from_utf8(hex).unwrap_or_default()
}

/// servercmd 与测速请求共用的校验：时效在 300 秒内，且 key 是 args 的签名。
fn fresh_and_signed(time: i64, server_time: i64, key: &str, args: fmt::Arguments<'_>) -> bool {
    time.abs_diff(server_time) <= MAX_KEY_TIME_DRIFT
        && key.len() == 40
        && key.as_bytes().ct_eq(&sha1_fmt(args)).into()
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
        let (id, key) = (self.id, &self.key);
        let hex = sha1_fmt(format_args!("hentai@home-{act}-{add}-{id}-{time}-{key}"));
        let actkey = as_str(&hex);
        format!(
            "clientbuild={CLIENT_BUILD}&act={act}&add={add}&cid={id}&acttime={time}&actkey={actkey}"
        )
    }

    /// 校验 /h/ 请求的 keystamp：{time}-{签名前 10 位}，且签发时间距服务器时间不到 900 秒。
    pub fn verify_keystamp(&self, keystamp: &str, fileid: &str, server_time: i64) -> bool {
        let Some((Ok(time), Ok(mut presented))) =
            keystamp.split_once('-').map(|(time, signature)| {
                (time.parse::<i64>(), <[u8; 10]>::try_from(signature.as_bytes()))
            })
        else {
            return false;
        };
        if time.abs_diff(server_time) >= KEYSTAMP_LIFETIME {
            return false;
        }
        presented.make_ascii_lowercase();
        let expected = sha1_fmt(format_args!("{time}-{fileid}-{}-hotlinkthis", self.key));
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
        let (id, secret) = (self.id, &self.key);
        let args =
            format_args!("hentai@home-servercmd-{command}-{additional}-{id}-{time}-{secret}");
        fresh_and_signed(time, server_time, key, args)
    }

    /// 校验 /t/{size}/{time}/{key} 测速请求的时效和签名。
    pub fn verify_speedtest(&self, size: u32, time: i64, key: &str, server_time: i64) -> bool {
        let (id, secret) = (self.id, &self.key);
        let args = format_args!("hentai@home-speedtest-{size}-{time}-{id}-{secret}");
        fresh_and_signed(time, server_time, key, args)
    }

    /// 向上游取文件时发送的 Hath-Request 头。
    pub fn hath_request(&self, fileid: &str) -> String {
        let hex = sha1_fmt(format_args!("{}{fileid}", self.key));
        format!("{}-{}", self.id, as_str(&hex))
    }

    /// 服务器对 RPC 响应的签名：{time}-{key} 之后接上每一个数据行，各带一个前导换行。
    pub fn response_signature(&self, time: i32, lines: &[&str]) -> String {
        let lines = fmt::from_fn(|f| lines.iter().try_for_each(|line| write!(f, "\n{line}")));
        as_str(&sha1_fmt(format_args!("{time}-{}{lines}", self.key))).to_owned()
    }

    /// client_login 文件的内容：{id}-{key}。
    pub fn client_login(&self) -> String {
        format!("{}-{}", self.id, self.key)
    }
}
