//! 入站请求的去向，对应官方客户端的 HTTPResponse.parseRequest。

use std::collections::HashMap;

use crate::hvfile::HvFile;
use crate::sign::Credentials;

/// servercmd 的 speed_test 没有指定大小时发送的字节数。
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
/// target 是请求行里的原始路径，不做百分号解码；from_rpc_server 表示连接来自 RPC 服务器，
/// 只有它们可以下发 servercmd。
pub fn route(
    target: &str,
    from_rpc_server: bool,
    credentials: &Credentials,
    server_time: i64,
) -> Route {
    // 官方客户端只还原小写的 %3d
    let target = target.replace("%3d", "=");
    let mut parts: Vec<&str> = target.split('/').collect();
    while parts.last().is_some_and(|part| part.is_empty()) {
        parts.pop();
    }
    match parts[..] {
        // /h/{fileid}/{additional}/{filename}
        ["", "h", fileid, additional, ..] => {
            file_route(fileid, additional, credentials, server_time)
        }
        // /t/{size}/{time}/{key}
        ["", "t", size, time, key, ..] => match (size.parse(), time.parse()) {
            (Ok(size), Ok(time)) if credentials.verify_speedtest(size, time, key, server_time) => {
                Route::SpeedTest(size)
            }
            _ => Route::Reject(403),
        },
        ["", "h" | "t", ..] => Route::Reject(400),
        // /servercmd/{command}/{additional}/{time}/{key}
        ["", "servercmd", command, additional, time, key, ..] if from_rpc_server => {
            let signed = time.parse().is_ok_and(|time| {
                credentials.verify_servercmd(command, additional, time, key, server_time)
            });
            if signed {
                Route::Command(Command::parse(command, additional))
            } else {
                Route::Reject(403)
            }
        }
        ["", "servercmd", ..] => Route::Reject(403),
        ["", "favicon.ico"] => Route::Favicon,
        ["", "robots.txt"] => Route::Robots,
        _ => Route::Reject(404),
    }
}

/// keystamp 不对时一律 403，哪怕 fileid 本身就不合规。
fn file_route(
    fileid: &str,
    additional: &str,
    credentials: &Credentials,
    server_time: i64,
) -> Route {
    let additional = parse_additional(additional);
    let signed = additional
        .get("keystamp")
        .is_some_and(|keystamp| credentials.verify_keystamp(keystamp, fileid, server_time));
    if !signed {
        return Route::Reject(403);
    }
    match (HvFile::parse(fileid), additional.get("fileindex"), additional.get("xres")) {
        (Some(file), Some(&fileindex), Some(&xres))
            if is_digits(fileindex) && (xres == "org" || is_digits(xres)) =>
        {
            Route::File { file, fileindex: fileindex.to_owned(), xres: xres.to_owned() }
        }
        _ => Route::Reject(404),
    }
}

impl Command {
    fn parse(command: &str, additional: &str) -> Self {
        let additional = parse_additional(additional);
        match command.to_ascii_lowercase().as_str() {
            "still_alive" => Self::StillAlive,
            "speed_test" => match additional.get("testsize") {
                None => Self::SpeedTest(DEFAULT_SPEED_TEST_SIZE),
                Some(size) => size.parse().map_or(Self::Invalid, Self::SpeedTest),
            },
            "threaded_proxy_test" => {
                ProxyTest::parse(&additional).map_or(Self::Invalid, Self::ProxyTest)
            }
            "refresh_settings" => Self::RefreshSettings,
            "start_downloader" => Self::StartDownloader,
            "refresh_certs" => Self::RefreshCerts,
            _ => Self::Invalid,
        }
    }
}

impl ProxyTest {
    fn parse(additional: &HashMap<&str, &str>) -> Option<Self> {
        Some(Self {
            protocol: additional.get("protocol").unwrap_or(&"http").to_string(),
            hostname: additional.get("hostname")?.to_string(),
            port: additional.get("port")?.parse().ok()?,
            size: additional.get("testsize")?.parse().ok()?,
            count: additional.get("testcount")?.parse().ok()?,
            time: additional.get("testtime")?.parse().ok()?,
            key: additional.get("testkey")?.to_string(),
        })
    }
}

/// 附加参数：分号分隔的 key=value，重复的键以最后一个为准。
/// 与官方客户端一样，不足三个字符的条目不可能是 k=v，直接忽略。
fn parse_additional(additional: &str) -> HashMap<&str, &str> {
    additional
        .split(';')
        .filter(|pair| pair.len() > 2)
        .filter_map(|pair| pair.split_once('='))
        .collect()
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

        // 没有 protocol 时用 http
        let plain = additional.replace("protocol=https;", "");
        let expected = ProxyTest { protocol: "http".to_owned(), ..expected };
        assert_eq!(Command::parse("threaded_proxy_test", &plain), Command::ProxyTest(expected));

        // 其余参数缺一不可
        let incomplete = additional.replace("port=443;", "");
        assert_eq!(Command::parse("threaded_proxy_test", &incomplete), Command::Invalid);
    }
}
