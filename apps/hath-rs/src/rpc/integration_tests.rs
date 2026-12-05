//! Integration tests for RpcClient against a local mock HTTP server.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

use crate::rpc::mock::{
    ID, KEY, closed_addr, http_reply, param, rpc_client, serve_http, serve_http_at, signed_ok,
};
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::unix_now;
use hath_protocol::sign::sha1_hex;

#[tokio::test]
async fn server_stat_signs_the_request_and_applies_the_reply() {
    let server_time = unix_now() + 5000;
    let (server, requests) = serve_http(move |_, _| {
        let time = format!("server_time={server_time}");
        http_reply(
            200,
            signed_ok(&[&time, "min_client_build=176", "cur_client_build=181", "unknown_key=1"]),
        )
    })
    .await;
    let (rpc, settings) = rpc_client(server);

    assert_eq!(rpc.server_stat().await, Ok(()));
    {
        let settings = settings.read();
        assert!((4999..=5001).contains(&settings.server_time_delta));
        assert_eq!((settings.min_client_build, settings.cur_client_build), (176, 181));
    }

    let requests = requests.lock();
    let head = &requests[0];
    let acttime = param(head, "acttime");
    assert!(head.starts_with(&format!(
        "GET /16/rpc?clientbuild=181&act=server_stat&add=&cid={ID}&acttime={acttime}&actkey="
    )));
    assert_eq!(
        param(head, "actkey"),
        sha1_hex(&format!("hentai@home-server_stat--{ID}-{acttime}-{KEY}"))
    );
    assert!(acttime.parse::<i64>().unwrap().abs_diff(unix_now()) <= 2);
    assert!(head.contains("\r\nUser-Agent: Hentai@Home 1.6.6\r\n"));
}

#[tokio::test]
async fn login_and_key_expired_retry_work() {
    let server_time = unix_now() + 7000;
    let logins = AtomicUsize::new(0);
    let (server, requests) = serve_http(move |head, _| match param(head, "act") {
        "server_stat" => http_reply(200, signed_ok(&[&format!("server_time={server_time}")])),
        _ if logins.fetch_add(1, Ordering::Relaxed) == 0 => http_reply(200, "KEY_EXPIRED"),
        _ => http_reply(
            200,
            signed_ok(&[
                "host=203.0.113.7",
                "port=4443",
                "throttle_bytes=250000",
                "static_ranges=0a1b;ffff",
            ]),
        ),
    })
    .await;
    let (rpc, settings) = rpc_client(server);

    assert_eq!(rpc.login().await, Ok(()));
    {
        let settings = settings.read();
        assert_eq!(settings.host, "203.0.113.7");
        assert_eq!(settings.port, 4443);
        assert_eq!(settings.max_connections(), 45);
        assert_eq!(settings.static_range_count, 2);
    }

    let requests = requests.lock();
    let acts: Vec<&str> = requests.iter().map(|head| param(head, "act")).collect();
    assert_eq!(acts, ["client_login", "server_stat", "client_login"]);
    let times: Vec<i64> =
        requests.iter().map(|head| param(head, "acttime").parse().unwrap()).collect();
    assert!((6999..=7002).contains(&(times[2] - times[0])));
}

#[tokio::test]
async fn rpc_error_and_retry_paths() {
    // Persistent KEY_EXPIRED
    let (server, requests) = serve_http(|head, _| match param(head, "act") {
        "server_stat" => http_reply(200, signed_ok(&[])),
        _ => http_reply(200, "KEY_EXPIRED"),
    })
    .await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.login().await, Err(RpcError::Rejected("KEY_EXPIRED".to_owned())));
    assert_eq!(requests.lock().len(), 3);

    // Tampered reply
    let (server, _) = serve_http(|_, _| {
        let tampered =
            String::from_utf8(signed_ok(&["port=4443"])).unwrap().replace("4443", "4444");
        http_reply(200, tampered)
    })
    .await;
    let (rpc, settings) = rpc_client(server);
    assert_eq!(rpc.login().await, Err(RpcError::BadSignature));
    assert_eq!(settings.read().port, 0);

    // Unavailable without retry
    let (server, requests) = serve_http(|_, _| http_reply(200, "TEMPORARILY_UNAVAILABLE")).await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.server_stat().await, Err(RpcError::Unavailable));
    assert_eq!(requests.lock().len(), 1);
    rpc.forgive_failed_server();

    // HTTP 500 retried 3 times
    let (server, requests) = serve_http(|_, _| http_reply(500, "")).await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
    assert_eq!(requests.lock().len(), 3);

    // Oversized reply refused
    let (server, requests) =
        serve_http(|_, _| http_reply(200, "x".repeat(10 * 1024 * 1024 + 1))).await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
    assert_eq!(requests.lock().len(), 3);

    // Unreachable server
    let (rpc, _) = rpc_client(closed_addr());
    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
}

#[tokio::test]
async fn failover_within_same_call() {
    let (broken, tried) = serve_http(|_, _| http_reply(500, "")).await;
    let healthy = SocketAddr::from(([127, 0, 0, 2], broken.port()));
    let (_, answered) = serve_http_at(healthy, |_, _| http_reply(200, signed_ok(&[]))).await;

    for _ in 0..20 {
        let (rpc, settings) = rpc_client(broken);
        settings.write().apply("rpc_server_ip", "127.0.0.1;127.0.0.2").unwrap();
        assert_eq!(rpc.still_alive().await, Ok(()));
    }
    assert!(tried.lock().len() <= 20);
    assert_eq!(answered.lock().len(), 20);
}

#[tokio::test]
async fn rpc_commands_and_binary_certificate() {
    let p12 = vec![0x30, 0x82, 0xff, 0x00, 0xfe, b'\n', 0x80];
    let p12_reply = p12.clone();
    let (server, requests) = serve_http(move |head, _| match param(head, "act") {
        "get_cert" => http_reply(200, p12_reply.clone()),
        "client_settings" => http_reply(200, signed_ok(&["throttle_bytes=250000"])),
        "get_blacklist" => http_reply(200, signed_ok(&["0a1b-1-jpg"])),
        "srfetch" => http_reply(200, signed_ok(&["http://a.test/1", "", "http://b.test/2"])),
        "dlfetch" => http_reply(200, signed_ok(&[])),
        _ => http_reply(200, signed_ok(&[])),
    })
    .await;
    let (rpc, settings) = rpc_client(server);

    assert_eq!(rpc.refresh_settings().await, Ok(()));
    assert_eq!(settings.read().throttle_bytes, 250_000);
    assert_eq!(rpc.notify_overload().await, Ok(()));
    assert_eq!(rpc.start().await, Ok(()));
    assert_eq!(rpc.stop().await, Ok(()));
    assert_eq!(rpc.suspend().await, Ok(()));
    assert_eq!(rpc.resume().await, Ok(()));
    assert_eq!(rpc.still_alive_and_resume().await, Ok(()));
    assert_eq!(rpc.blacklist(Duration::from_secs(60)).await, Ok(vec!["0a1b-1-jpg".to_owned()]));
    assert_eq!(
        rpc.static_range_fetch("1", "org", "abc").await,
        Ok(vec!["http://a.test/1".to_owned(), "http://b.test/2".to_owned()])
    );
    assert_eq!(rpc.downloader_fetch(7, 1, 2, "org", 1).await, Ok(None));
    assert_eq!(rpc.report_download_failures(&["h-1-org".to_owned()]).await, Ok(()));
    assert_eq!(rpc.certificate().await, Ok(p12));

    let sent: Vec<_> = requests
        .lock()
        .iter()
        .map(|h| (param(h, "act").to_owned(), param(h, "add").to_owned()))
        .collect();
    assert_eq!(
        sent,
        [
            ("client_settings", ""),
            ("overload", ""),
            ("client_start", ""),
            ("client_stop", ""),
            ("client_suspend", ""),
            ("client_resume", ""),
            ("still_alive", "resume"),
            ("get_blacklist", "60"),
            ("srfetch", "1;org;abc"),
            ("dlfetch", "7;1;2;org;1"),
            ("dlfails", "h-1-org"),
            ("get_cert", ""),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()))
    );
}
