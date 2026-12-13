//! 与官方 Java 客户端 1.6.6 的对照测试。
//!
//! 期望值在 tests/golden/vectors.tsv 里，是用官方客户端的真实代码算出来的。生成它的程序是
//! Java 写的，不放在这个只有 Rust 的仓库里；要增补向量时从历史里取：
//! git show 60d7558:crates/hath-protocol/tests/golden/Golden.java

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::path::Path;

use hath_protocol::hvfile::HvFile;
use hath_protocol::request::{Command, Route, route};
use hath_protocol::rpc::{RpcError, parse_response};
use hath_protocol::settings::{ApplyError, Settings};
use hath_protocol::sign::Credentials;

const VECTORS: &str = include_str!("golden/vectors.tsv");

/// 某一类向量的字段（不含类别名）。一条都没有时直接失败，避免测试空转。
fn vectors(kind: &str) -> Vec<Vec<&'static str>> {
    let rows: Vec<Vec<&str>> = VECTORS
        .lines()
        .map(|line| line.split('\t').collect::<Vec<_>>())
        .filter(|fields| fields[0] == kind)
        .map(|fields| fields[1..].to_vec())
        .collect();
    assert!(!rows.is_empty(), "vectors.tsv 里没有 {kind} 向量");
    rows
}

/// 还原生成器转义过的换行和回车。
fn unescape(field: &str) -> String {
    field.replace("\\n", "\n").replace("\\r", "\r")
}

fn credentials() -> Credentials {
    Credentials::parse(vectors("credentials")[0][0]).expect("向量里的凭据应当有效")
}

#[test]
fn hvfile_matches_java() {
    for row in vectors("hvfile") {
        let input = unescape(row[0]);
        let parsed = HvFile::parse(&input);
        let actual = match parsed.inspect(|file| assert_eq!(hex::encode(file.hash()), input[..40]))
        {
            None => "null".to_owned(),
            Some(file) => format!(
                "{file}|{}|{}|{}|{:04x}|{}",
                file.size(),
                file.kind().as_str(),
                file.kind().mime(),
                file.static_range(),
                file.local_path(Path::new("cache")).display()
            ),
        };
        assert_eq!(actual, row[1], "fileid {input:?}");
    }
}

#[test]
fn rpc_query_matches_java() {
    let credentials = credentials();
    for row in vectors("query") {
        let time = row[2].parse().unwrap();
        assert_eq!(credentials.rpc_query(row[0], row[1], time), row[3]);
    }
}

#[test]
fn keystamp_matches_java() {
    let credentials = credentials();
    for row in vectors("keystamp") {
        let server_time = row[2].parse().unwrap();
        let accepted = credentials.verify_keystamp(row[1], row[0], server_time);
        assert_eq!(accepted, row[3] == "accept", "keystamp {:?} at {server_time}", row[1]);
    }
}

#[test]
fn servercmd_matches_java() {
    let credentials = credentials();
    for row in vectors("servercmd") {
        let (time, server_time) = (row[2].parse().unwrap(), row[4].parse().unwrap());
        let accepted = credentials.verify_servercmd(row[0], row[1], time, row[3], server_time);
        assert_eq!(accepted, row[5] == "accept", "{row:?}");
    }
}

#[test]
fn speedtest_matches_java() {
    let credentials = credentials();
    for row in vectors("speedtest") {
        let (size, time) = (row[0].parse().unwrap(), row[1].parse().unwrap());
        let server_time = row[3].parse().unwrap();
        let accepted = credentials.verify_speedtest(size, time, row[2], server_time);
        assert_eq!(accepted, row[4] == "accept", "{row:?}");
    }
}

#[test]
fn hath_request_matches_java() {
    let credentials = credentials();
    for row in vectors("hath_request") {
        assert_eq!(credentials.hath_request(row[0]), row[1]);
    }
}

#[test]
fn rpc_response_matches_java() {
    let credentials = credentials();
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
        assert_eq!(parse_response(&body, &credentials), expected, "{body:?}");
    }
}

/// 把官方客户端对一个请求的处理换算成 hath-rs 的 Route。
/// calls 是官方代码交给客户端其余部分的调用，kind 和 detail 是它最终的响应。
fn official_route(target: &str, calls: &str, kind: &str, detail: &str) -> Route {
    if let Some(args) = calls.strip_prefix("srfetch ") {
        let args: Vec<&str> = args.split(';').collect();
        return Route::File {
            file: HvFile::parse(args[2]).expect("官方只为合规的 fileid 向上游取文件"),
            fileindex: args[0].to_owned(),
            xres: args[1].to_owned(),
        };
    }
    let fields: Vec<&str> = detail.splitn(4, '|').collect();
    match (calls, kind) {
        ("refresh_settings", "text") => Route::Command(Command::RefreshSettings),
        ("start_downloader", "text") => Route::Command(Command::StartDownloader),
        ("refresh_certs", "text") => Route::Command(Command::RefreshCerts),
        // 官方客户端解析数字失败时不发响应就断开连接；hath-rs 回绝这个请求
        ("", "exception") => Route::Reject(403),
        ("", "speedtest") => {
            let size = fields[1].parse().unwrap();
            if target.starts_with("/servercmd/") {
                Route::Command(Command::SpeedTest(size))
            } else {
                Route::SpeedTest(size)
            }
        }
        ("", "text") => {
            let status: u16 = fields[0].parse().unwrap();
            match unescape(fields[3]).as_str() {
                "I feel FANTASTIC and I'm still alive" => Route::Command(Command::StillAlive),
                "INVALID_COMMAND" => Route::Command(Command::Invalid),
                "User-agent: *\nDisallow: /" => Route::Robots,
                "" if status == 301 => Route::Favicon,
                body if body == format!("An error has occurred. ({status})") => {
                    Route::Reject(status)
                }
                body => panic!("unexpected response {body:?} to {target:?}"),
            }
        }
        other => panic!("unexpected vector {other:?} for {target:?}"),
    }
}

#[test]
fn route_matches_java() {
    let credentials = credentials();
    for row in vectors("route") {
        let (target, from_rpc_server) = (row[0], row[1] == "true");
        let actual = route(target, from_rpc_server, &credentials, row[2].parse().unwrap());
        if row[5].ends_with("|OK:0-0") {
            // 一份都不取的测速：官方照常执行，汇报 0 次成功
            let proxy_test = matches!(actual, Route::Command(Command::ProxyTest(_)));
            assert!(proxy_test, "{target:?} gave {actual:?}");
        } else {
            let expected = official_route(target, row[3], row[4], row[5]);
            assert_eq!(actual, expected, "{target:?}");
        }
    }
}

#[test]
fn settings_match_java() {
    let probes = vectors("probe").remove(0);
    let snapshot = |settings: &Settings| {
        let in_range = |fileid: &str| settings.is_static_range(&HvFile::parse(fileid).unwrap());
        format!(
            "{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}|{}",
            settings.port,
            settings.throttle_bytes,
            settings.disk_limit_bytes,
            settings.disk_remaining_bytes,
            settings.max_connections(),
            settings.static_range_count,
            in_range(probes[0]),
            in_range(probes[1]),
            settings.host,
            settings.rpc_path,
            settings.verify_cache,
            settings.filesystem_blocksize
        )
    };

    let mut settings = Settings::default();
    assert_eq!(snapshot(&settings), vectors("settings_default")[0][0]);
    for row in vectors("setting") {
        let (key, value) = (row[0], row[1]);
        let result = settings.apply(key, value);
        // 官方客户端把“要重启才生效”也算作已应用
        let applied = !matches!(result, Err(ApplyError::Unknown | ApplyError::Invalid));
        assert_eq!(applied.to_string(), row[2], "{key}={value}");
        assert_eq!(snapshot(&settings), row[3], "after {key}={value}");
    }
}
