//! 与官方 Java 客户端 1.6.6 的对照测试，以及对照向量照不到的几处边角。
//!
//! 期望值在 tests/golden/vectors.tsv 里，是用官方客户端的真实代码算出来的。生成它的程序是
//! Java 写的，不放在这个只有 Rust 的仓库里；要增补向量时从历史里取：
//! git show 60d7558:crates/hath-protocol/tests/golden/Golden.java

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use hath_protocol::hvfile::HvFile;
use hath_protocol::request::{Command, ProxyTest, Route, route};
use hath_protocol::rpc::{RpcError, parse_response};
use hath_protocol::settings::{ApplyError, Settings, unix_now};
use hath_protocol::sign::{Credentials, sha1_hex};

const VECTORS: &str = include_str!("golden/vectors.tsv");

/// 某一类向量的字段（不含类别名）。一条都没有时直接失败，避免测试空转。
fn vectors(kind: &str) -> Vec<Vec<&'static str>> {
    let rows: Vec<_> = VECTORS
        .lines()
        .filter_map(|line| line.strip_prefix(kind)?.strip_prefix('\t'))
        .map(|fields| fields.split('\t').collect())
        .collect();
    assert!(!rows.is_empty(), "vectors.tsv 里没有 {kind} 向量");
    rows
}

/// 还原生成器转义过的换行和回车。
fn unescape(field: &str) -> String {
    field.replace("\\n", "\n").replace("\\r", "\r")
}

fn credentials() -> Credentials {
    Credentials::parse(vectors("credentials")[0][0]).unwrap()
}

#[test]
fn hvfile_matches_java() {
    for row in vectors("hvfile") {
        let input = unescape(row[0]);
        let actual = HvFile::parse(&input).map_or_else(
            || "null".to_owned(),
            |file| {
                assert_eq!(hex::encode(file.hash()), input[..40]);
                let (kind, path) = (file.kind(), file.local_path(Path::new("cache")));
                let (size, range) = (file.size(), file.static_range());
                format!(
                    "{file}|{size}|{}|{}|{range:04x}|{}",
                    kind.as_str(),
                    kind.mime(),
                    path.display()
                )
            },
        );
        assert_eq!(actual, row[1], "fileid {input:?}");
    }
}

#[test]
fn rpc_query_matches_java() {
    for row in vectors("query") {
        assert_eq!(credentials().rpc_query(row[0], row[1], row[2].parse().unwrap()), row[3]);
    }
}

#[test]
fn keystamp_matches_java() {
    for row in vectors("keystamp") {
        let accepted = credentials().verify_keystamp(row[1], row[0], row[2].parse().unwrap());
        assert_eq!(accepted, row[3] == "accept", "{row:?}");
    }
}

#[test]
fn servercmd_matches_java() {
    for row in vectors("servercmd") {
        let (time, server_time) = (row[2].parse().unwrap(), row[4].parse().unwrap());
        let accepted = credentials().verify_servercmd(row[0], row[1], time, row[3], server_time);
        assert_eq!(accepted, row[5] == "accept", "{row:?}");
    }
}

#[test]
fn speedtest_matches_java() {
    for row in vectors("speedtest") {
        let (size, time) = (row[0].parse().unwrap(), row[1].parse().unwrap());
        let accepted = credentials().verify_speedtest(size, time, row[2], row[3].parse().unwrap());
        assert_eq!(accepted, row[4] == "accept", "{row:?}");
    }
}

#[test]
fn hath_request_matches_java() {
    for row in vectors("hath_request") {
        assert_eq!(credentials().hath_request(row[0]), row[1]);
    }
}

#[test]
fn rpc_response_matches_java() {
    for row in vectors("response") {
        let body = unescape(row[0]);
        let expected = match (row[1], row[2]) {
            ("ok", _) if row[3] == "0" => Ok(Vec::new()),
            ("ok", lines) => Ok(unescape(lines).split('\n').map(str::to_owned).collect()),
            ("null", "TEMPORARILY_UNAVAILABLE") => Err(RpcError::Unavailable),
            ("null", _) => Err(RpcError::NoResponse),
            // 官方客户端遇到格式不对的 OK 行会直接抛出异常；这里与签名不符同等对待
            ("exception", _) | ("fail", "RESPONSE_HASH_FAILED") => Err(RpcError::BadSignature),
            ("fail", code) => Err(RpcError::Rejected(code.to_owned())),
            other => panic!("unexpected vector {other:?}"),
        };
        assert_eq!(parse_response(&body, &credentials()), expected, "{body:?}");
    }
}

/// 把官方客户端对一个请求的处理换算成 hath-rs 的 Route。
/// calls 是官方代码交给客户端其余部分的调用，kind 和 detail 是它最终的响应。
fn official_route(target: &str, calls: &str, kind: &str, detail: &str) -> Route {
    if let Some(args) = calls.strip_prefix("srfetch ") {
        let args: Vec<&str> = args.split(';').collect();
        let file = HvFile::parse(args[2]).expect("官方只为合规的 fileid 向上游取文件");
        return Route::File { file, fileindex: args[0].to_owned(), xres: args[1].to_owned() };
    }
    let fields: Vec<&str> = detail.splitn(4, '|').collect();
    let status: u16 = fields[0].parse().unwrap_or_default();
    let body = fields.get(3).map_or_else(String::new, |body| unescape(body));
    match (calls, kind, body.as_str()) {
        ("refresh_settings", "text", _) => Route::Command(Command::RefreshSettings),
        ("start_downloader", "text", _) => Route::Command(Command::StartDownloader),
        ("refresh_certs", "text", _) => Route::Command(Command::RefreshCerts),
        // 官方客户端解析数字失败时不发响应就断开连接；hath-rs 回绝这个请求
        ("", "exception", _) => Route::Reject(403),
        ("", "speedtest", _) if target.starts_with("/servercmd/") => {
            Route::Command(Command::SpeedTest(fields[1].parse().unwrap()))
        }
        ("", "speedtest", _) => Route::SpeedTest(fields[1].parse().unwrap()),
        ("", "text", "I feel FANTASTIC and I'm still alive") => Route::Command(Command::StillAlive),
        ("", "text", "INVALID_COMMAND") => Route::Command(Command::Invalid),
        ("", "text", "User-agent: *\nDisallow: /") => Route::Robots,
        ("", "text", "") if status == 301 => Route::Favicon,
        ("", "text", body) if body == format!("An error has occurred. ({status})") => {
            Route::Reject(status)
        }
        other => panic!("unexpected vector {other:?} for {target:?}"),
    }
}

#[test]
fn route_matches_java() {
    for row in vectors("route") {
        let (target, from_rpc_server) = (row[0], row[1] == "true");
        let actual = route(target, from_rpc_server, &credentials(), row[2].parse().unwrap());
        if row[5].ends_with("|OK:0-0") {
            // 一份都不取的测速：官方照常执行，汇报 0 次成功
            let proxy_test = matches!(actual, Route::Command(Command::ProxyTest(_)));
            assert!(proxy_test, "{target:?} gave {actual:?}");
        } else {
            assert_eq!(actual, official_route(target, row[3], row[4], row[5]), "{target:?}");
        }
    }
}

#[test]
fn settings_match_java() {
    let probes = vectors("probe").remove(0);
    let snapshot = |s: &Settings| {
        let in_range = |fileid: &str| s.is_static_range(&HvFile::parse(fileid).unwrap());
        let (port, throttle, limit, remaining) =
            (s.port, s.throttle_bytes, s.disk_limit_bytes, s.disk_remaining_bytes);
        let (first, second) = (in_range(probes[0]), in_range(probes[1]));
        format!(
            "{port}|{throttle}|{limit}|{remaining}|{}|{}|{first}|{second}|{}|{}|{}|{}",
            s.max_connections(),
            s.static_range_count,
            s.host,
            s.rpc_path,
            s.verify_cache,
            s.filesystem_blocksize
        )
    };
    let mut settings = Settings::default();
    assert_eq!(snapshot(&settings), vectors("settings_default")[0][0]);
    for row in vectors("setting") {
        let (key, value) = (row[0], row[1]);
        // 官方客户端把“要重启才生效”也算作已应用
        let applied =
            !matches!(settings.apply(key, value), Err(ApplyError::Unknown | ApplyError::Invalid));
        assert_eq!(applied.to_string(), row[2], "{key}={value}");
        assert_eq!(snapshot(&settings), row[3], "after {key}={value}");
    }
}

/// 向量里没有的设置：值解析不了、块大小过大都不收，人写的开关只认 true/false；
/// 关掉限速连画廊下载一起关；时钟偏差按服务器时间算，算到头饱和而不溢出；分到的 static range 列得出来。
#[test]
fn settings_beyond_the_vectors() {
    let mut s = Settings::default();
    let numbers = "min_client_build cur_client_build server_time rpc_server_port port \
        throttle_bytes disklimit_bytes diskremaining_bytes static_range_count max_connections \
        filesystem_blocksize max_allowed_filesize max_filename_length";
    for key in numbers.split_whitespace() {
        assert_eq!(s.apply(key, "x"), Err(ApplyError::Invalid), "{key}");
    }
    let flags = "verify_cache disable_bwm disable_download_bwm skip_free_space_check \
        disable_flood_control disable_ip_origin_check disable_file_verification disable_logging";
    for key in flags.split_whitespace() {
        assert_eq!(s.apply_strict(key, "TRUE"), Err(ApplyError::Invalid), "{key}");
    }
    assert_eq!(s.apply("filesystem_blocksize", "65537"), Err(ApplyError::Invalid));
    s.apply_strict("disable-bwm", "true").unwrap();
    assert!(s.disable_download_bwm);
    s.apply("server_time", &(unix_now() + 1000).to_string()).unwrap();
    assert!((999..=1001).contains(&s.server_time_delta));
    s.apply("server_time", &i64::MAX.to_string()).unwrap();
    assert_eq!(s.server_time(), i64::MAX);
    s.apply("static_ranges", "ffff;0a1b;0A1B;12").unwrap();
    let mut ranges: Vec<u16> = s.static_ranges().collect();
    ranges.sort_unstable();
    assert_eq!(ranges, [0x0a1b, 0xffff]);
}

/// 用向量里的凭据签一条 servercmd，看它的去向。
fn servercmd(command: &str, additional: &str) -> Route {
    let c = credentials();
    let signed = format!("hentai@home-servercmd-{command}-{additional}-{}-1-{}", c.id(), c.key());
    route(&format!("/servercmd/{command}/{additional}/1/{}", sha1_hex(&signed)), true, &c, 1)
}

/// 测速代理的参数缺一个、数字解析不了，命令都不执行；没说协议就是 http。
#[test]
fn proxy_test_needs_every_parameter() {
    let full = "hostname=h;port=1;testsize=2;testcount=3;testtime=4;testkey=k";
    let (protocol, hostname, key) = ("http".to_owned(), "h".to_owned(), "k".to_owned());
    let test = ProxyTest { protocol, hostname, port: 1, size: 2, count: 3, time: 4, key };
    assert_eq!(servercmd("threaded_proxy_test", full), Route::Command(Command::ProxyTest(test)));
    let missing = ["hostname", "port", "testsize", "testcount", "testtime", "testkey"]
        .map(|key| full.replace(&format!("{key}="), "_="));
    let unparsable = ["port", "testsize", "testcount", "testtime"]
        .map(|key| full.replace(&format!("{key}="), &format!("{key}=x")));
    for additional in missing.iter().chain(&unparsable) {
        let invalid = Route::Command(Command::Invalid);
        assert_eq!(servercmd("threaded_proxy_test", additional), invalid, "{additional}");
    }
}

/// 给人看的错误说明，以及读不出来的 client_login 和 fileid。
#[test]
fn error_texts_and_bad_inputs() {
    for (error, text) in [
        (RpcError::NoResponse.to_string(), "no response from the RPC server"),
        (RpcError::Unavailable.to_string(), "the RPC server is temporarily unavailable"),
        (RpcError::BadSignature.to_string(), "the RPC response has an invalid signature"),
        (RpcError::Rejected("FAIL".to_owned()).to_string(), "the server answered FAIL"),
        (ApplyError::RestartRequired.to_string(), "takes effect after a restart"),
    ] {
        assert_eq!(error, text);
    }
    for login in
        ["12345", "x-abcdefghij0123456789", "0-abcdefghij0123456789", "1-abcdefghij01234-6789"]
    {
        assert!(Credentials::parse(login).is_none(), "{login}");
    }
    assert_eq!(HvFile::parse(&format!("{}-100", "0".repeat(40))), None);
}
