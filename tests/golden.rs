//! 与官方 Java 客户端 1.6.6 的对照测试。
//!
//! 期望值在 tests/golden/vectors.tsv 里，由 tests/golden/Golden.java 调用官方客户端的真实代码生成。

use std::path::Path;

use hath_rs::hvfile::HvFile;
use hath_rs::rpc::{RpcError, parse_response};
use hath_rs::settings::{ApplyError, Settings};
use hath_rs::sign::Credentials;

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

fn verdict(accepted: bool) -> &'static str {
    if accepted { "accept" } else { "reject" }
}

#[test]
fn hvfile_matches_java() {
    for row in vectors("hvfile") {
        let input = unescape(row[0]);
        let actual = match HvFile::parse(&input) {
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
        assert_eq!(
            verdict(accepted),
            row[3],
            "keystamp {:?} at {server_time}",
            row[1]
        );
    }
}

#[test]
fn servercmd_matches_java() {
    let credentials = credentials();
    for row in vectors("servercmd") {
        let (time, server_time) = (row[2].parse().unwrap(), row[4].parse().unwrap());
        let accepted = credentials.verify_servercmd(row[0], row[1], time, row[3], server_time);
        assert_eq!(verdict(accepted), row[5], "{row:?}");
    }
}

#[test]
fn speedtest_matches_java() {
    let credentials = credentials();
    for row in vectors("speedtest") {
        let (size, time) = (row[0].parse().unwrap(), row[1].parse().unwrap());
        let server_time = row[3].parse().unwrap();
        let accepted = credentials.verify_speedtest(size, time, row[2], server_time);
        assert_eq!(verdict(accepted), row[4], "{row:?}");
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
