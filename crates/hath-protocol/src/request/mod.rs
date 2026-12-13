//! 入站请求的去向，对应官方客户端的 HTTPResponse.parseRequest。

use std::borrow::Cow;

use crate::hvfile::HvFile;
use crate::sign::Credentials;

const DEFAULT_SPEED_TEST_SIZE: u32 = 1_000_000;

/// 一个 GET/HEAD 请求经过校验后的去向。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Route {
    /// 以这个状态码回绝。
    Reject(u16),
    /// 重定向到主站的图标。
    Favicon,
    /// 发送 robots.txt。
    Robots,
    /// 发送一个文件。fileindex 和 xres 只在本地没有、要向上游取时用到。
    File {
        /// 要的是哪个文件。
        file: HvFile,
        /// 这个文件在服务器那边的编号。
        fileindex: String,
        /// 要的是哪一档横向分辨率；org 是原图。
        xres: String,
    },
    /// 发送这么多字节的随机数据。
    SpeedTest(u32),
    /// 执行 RPC 服务器下发的命令。
    Command(Command),
}

/// RPC 服务器经 servercmd 下发的命令。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Command {
    /// 问一声客户端还在不在。
    StillAlive,
    /// 发送这么多字节的随机数据。
    SpeedTest(u32),
    /// 向另一个客户端取测速数据，看取得有多快。
    ProxyTest(ProxyTest),
    /// 重新向服务器要一遍设置。
    RefreshSettings,
    /// 去下载排在队列里的画廊。
    StartDownloader,
    /// 重新向服务器要一张证书。
    RefreshCerts,
    /// 不认识的命令，或者参数不全。
    Invalid,
}

/// threaded_proxy_test 的参数：向另一个客户端并发取 count 份测速数据。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProxyTest {
    /// http 或者 https；服务器没说就是 http。
    pub protocol: String,
    /// 那个客户端的主机名。
    pub hostname: String,
    /// 那个客户端的端口。
    pub port: u16,
    /// 每一份的字节数。
    pub size: u32,
    /// 一共取几份。
    pub count: u32,
    /// 服务器给这次测速签名时的时间，原样带给那个客户端。
    pub time: i64,
    /// 服务器给这次测速的签名，原样带给那个客户端。
    pub key: String,
}

/// 判定一个请求的去向。
///
/// target 是请求行里的原始路径，不做百分号解码；from_rpc_server 表示连接来自 RPC 服务器。
pub fn route(
    target: &str,
    from_rpc_server: bool,
    credentials: &Credentials,
    server_time: i64,
) -> Route {
    // 官方客户端只还原小写的 %3d
    let target = if target.contains("%3d") {
        Cow::Owned(target.replace("%3d", "="))
    } else {
        Cow::Borrowed(target)
    };
    let Some(rest) = target.trim_end_matches('/').strip_prefix('/') else {
        return Route::Reject(404);
    };
    let mut parts = rest.split('/');
    match parts.next() {
        Some("h") => match (parts.next(), parts.next()) {
            (Some(fileid), Some(additional)) => {
                file_route(fileid, additional, credentials, server_time)
            }
            _ => Route::Reject(400),
        },
        Some("t") => match (parts.next(), parts.next(), parts.next()) {
            (Some(size), Some(time), Some(key)) => match (size.parse(), time.parse()) {
                (Ok(size), Ok(time))
                    if credentials.verify_speedtest(size, time, key, server_time) =>
                {
                    Route::SpeedTest(size)
                }
                _ => Route::Reject(403),
            },
            _ => Route::Reject(400),
        },
        Some("servercmd") => match (parts.next(), parts.next(), parts.next(), parts.next()) {
            (Some(command), Some(additional), Some(time), Some(key))
                if from_rpc_server
                    && time.parse().is_ok_and(|time| {
                        credentials.verify_servercmd(command, additional, time, key, server_time)
                    }) =>
            {
                Route::Command(Command::parse(command, additional))
            }
            _ => Route::Reject(403),
        },
        Some("favicon.ico") if parts.next().is_none() => Route::Favicon,
        Some("robots.txt") if parts.next().is_none() => Route::Robots,
        _ => Route::Reject(404),
    }
}

fn file_route(
    fileid: &str,
    additional: &str,
    credentials: &Credentials,
    server_time: i64,
) -> Route {
    if !field(additional, "keystamp")
        .is_some_and(|ks| credentials.verify_keystamp(ks, fileid, server_time))
    {
        return Route::Reject(403);
    }
    match (HvFile::parse(fileid), field(additional, "fileindex"), field(additional, "xres")) {
        (Some(file), Some(fileindex), Some(xres))
            if is_digits(fileindex) && (xres == "org" || is_digits(xres)) =>
        {
            Route::File { file, fileindex: fileindex.to_owned(), xres: xres.to_owned() }
        }
        _ => Route::Reject(404),
    }
}

impl Command {
    fn parse(command: &str, additional: &str) -> Self {
        if command.eq_ignore_ascii_case("still_alive") {
            Self::StillAlive
        } else if command.eq_ignore_ascii_case("speed_test") {
            match field(additional, "testsize") {
                None => Self::SpeedTest(DEFAULT_SPEED_TEST_SIZE),
                Some(size) => size.parse().map_or(Self::Invalid, Self::SpeedTest),
            }
        } else if command.eq_ignore_ascii_case("threaded_proxy_test") {
            ProxyTest::parse(additional).map_or(Self::Invalid, Self::ProxyTest)
        } else if command.eq_ignore_ascii_case("refresh_settings") {
            Self::RefreshSettings
        } else if command.eq_ignore_ascii_case("start_downloader") {
            Self::StartDownloader
        } else if command.eq_ignore_ascii_case("refresh_certs") {
            Self::RefreshCerts
        } else {
            Self::Invalid
        }
    }
}

impl ProxyTest {
    fn parse(additional: &str) -> Option<Self> {
        let get = |key| field(additional, key);
        Some(Self {
            protocol: get("protocol").unwrap_or("http").to_owned(),
            hostname: get("hostname")?.to_owned(),
            port: get("port")?.parse().ok()?,
            size: get("testsize")?.parse().ok()?,
            count: get("testcount")?.parse().ok()?,
            time: get("testtime")?.parse().ok()?,
            key: get("testkey")?.to_owned(),
        })
    }
}

/// additional 里 key=value;key=value 形式的某一项。重复的键以最后一个为准；
/// 不足三个字符的条目不可能是 k=v，与官方客户端一致直接忽略。
fn field<'a>(additional: &'a str, key: &str) -> Option<&'a str> {
    additional
        .rsplit(';')
        .filter(|pair| pair.len() > 2)
        .filter_map(|pair| pair.split_once('='))
        .find_map(|(k, v)| (k == key).then_some(v))
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proxy_test_parameters() {
        let additional = "hostname=a.hath.network;protocol=https;port=443;testsize=5000;testcount=3;testtime=1700000000;testkey=abc";
        let expected = ProxyTest {
            protocol: "https".to_owned(),
            hostname: "a.hath.network".to_owned(),
            port: 443,
            size: 5000,
            count: 3,
            time: 1_700_000_000,
            key: "abc".to_owned(),
        };
        assert_eq!(
            Command::parse("threaded_proxy_test", additional),
            Command::ProxyTest(expected.clone())
        );

        let plain = additional.replace("protocol=https;", "");
        let expected = ProxyTest { protocol: "http".to_owned(), ..expected };
        assert_eq!(Command::parse("threaded_proxy_test", &plain), Command::ProxyTest(expected));

        for key in ["hostname", "port", "testsize", "testcount", "testtime", "testkey"] {
            let pairs: Vec<_> = additional.split(';').filter(|p| !p.starts_with(key)).collect();
            let incomplete = Command::parse("threaded_proxy_test", &pairs.join(";"));
            assert_eq!(incomplete, Command::Invalid, "{key}");
        }
        let unparsable = additional.replace("port=443", "port=99999");
        assert_eq!(Command::parse("threaded_proxy_test", &unparsable), Command::Invalid);
    }
}
