//! `RpcClient` 对本地假 RPC 服务器的测试。

use std::sync::atomic::{AtomicUsize, Ordering};

use hath_protocol::settings::unix_now;
use hath_protocol::sign::sha1_hex;

use super::*;
use crate::rpc::mock::{
    ID, KEY, closed_addr, http_reply, param, rpc_client, serve_http, signed_ok,
};

#[tokio::test]
async fn server_stat_signs_the_request_and_applies_the_reply() {
    let server_time = unix_now() + 5000;
    let (server, requests) = serve_http(move |_, _| {
        let time = format!("server_time={server_time}");
        http_reply(200, signed_ok(&[&time, "min_client_build=176", "unknown_key=1"]))
    })
    .await;
    let (rpc, settings) = rpc_client(server);
    assert_eq!(rpc.server_stat().await, Ok(()));
    rpc.forgive_failed_server();
    assert!((4999..=5001).contains(&settings.read().server_time_delta));
    assert_eq!(settings.read().min_client_build, 176);
    // 路上花的时间按往返的四分之一算进时差
    let quarter = [3999, 4000, 10_000].map(|ms| seconds_on_the_way(Duration::from_millis(ms)));
    assert_eq!(quarter, [0, 1, 2]);

    let head = &requests.lock()[0];
    let acttime = param(head, "acttime");
    assert!(head.starts_with(&format!(
        "GET /16/rpc?clientbuild=181&act=server_stat&add=&cid={ID}&acttime={acttime}&actkey="
    )));
    let key = sha1_hex(&format!("hentai@home-server_stat--{ID}-{acttime}-{KEY}"));
    assert_eq!(param(head, "actkey"), key);
    assert!(acttime.parse::<i64>().unwrap().abs_diff(unix_now()) <= 2);
    assert!(head.contains("\r\nUser-Agent: Hentai@Home 1.6.6\r\n"));

    // 没列 RPC 服务器时用默认主机
    let fetcher = Arc::new(Fetcher::new(None, crate::fetch::Local::default()).unwrap());
    let rpc = RpcClient::new(Credentials::new(ID, KEY).unwrap(), Arc::default(), fetcher);
    let (server, url) = rpc.url_at(None, "server_stat", "");
    assert_eq!(server, None);
    assert!(url.starts_with("http://rpc.hentaiathome.net/16/rpc?clientbuild="), "{url}");
}

#[tokio::test]
async fn a_call_moves_on_from_a_server_that_does_not_answer() {
    let (server, requests) = serve_http(|_, _| http_reply(200, signed_ok(&[]))).await;
    let (rpc, settings) = rpc_client(server);
    // 127.0.0.2 的同一个端口上没有人在听
    let (alive, dead) = (Ipv4Addr::LOCALHOST, Ipv4Addr::new(127, 0, 0, 2));
    settings.write().rpc_servers = vec![dead, alive];
    rpc.servers.lock().current = Some(dead);
    assert_eq!(rpc.server_stat().await, Ok(()));
    assert_eq!(requests.lock().len(), 1);

    // 出过错的那台此后不挑，除非只剩它；原谅之后重新挑
    let mut pick = std::mem::take(&mut *rpc.servers.lock());
    assert_eq!((pick.current, pick.last_failed), (Some(alive), Some(dead)));
    pick.mark_failed(None);
    assert_eq!(pick.pick(&[dead, alive]), Some(alive));
    pick.mark_failed(Some(alive));
    assert_eq!(pick.pick(&[dead, alive]), Some(dead));
    assert_eq!(pick.pick(&[alive]), Some(alive));
    pick.forgive();
    assert_eq!((pick.current, pick.last_failed, pick.pick(&[])), (None, None, None));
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
            signed_ok(&["host=203.0.113.7", "port=4443", "static_ranges=0a1b;ffff"]),
        ),
    })
    .await;
    let (rpc, settings) = rpc_client(server);
    assert_eq!(rpc.login().await, Ok(()));
    let applied = settings.read();
    assert_eq!(
        (applied.host.as_str(), applied.port, applied.static_range_count),
        ("203.0.113.7", 4443, 2)
    );

    let requests = requests.lock();
    let acts: Vec<&str> = requests.iter().map(|head| param(head, "act")).collect();
    assert_eq!(acts, ["client_login", "server_stat", "client_login"]);
    let times: Vec<i64> =
        requests.iter().map(|head| param(head, "acttime").parse().unwrap()).collect();
    assert!((6999..=7002).contains(&(times[2] - times[0])));
}

#[tokio::test]
async fn rejections_retries_and_command_arguments() {
    // 一直 KEY_EXPIRED：只重试一次
    let (server, requests) = serve_http(|head, _| match param(head, "act") {
        "server_stat" => http_reply(200, signed_ok(&[])),
        _ => http_reply(200, "KEY_EXPIRED"),
    })
    .await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.login().await, Err(RpcError::Rejected("KEY_EXPIRED".to_owned())));
    assert_eq!(requests.lock().len(), 3);

    // 签名对不上的回复不采用
    let tampered = String::from_utf8(signed_ok(&["port=4443"])).unwrap().replace("4443", "4444");
    let (server, _) = serve_http(move |_, _| http_reply(200, &tampered)).await;
    let (rpc, settings) = rpc_client(server);
    assert_eq!(rpc.login().await, Err(RpcError::BadSignature));
    assert_eq!(settings.read().port, 0);

    // 不可用不重试；HTTP 500、超大的回复、连不上各试 3 次
    for (reply, expected, attempts) in [
        (http_reply(200, "TEMPORARILY_UNAVAILABLE"), RpcError::Unavailable, 1),
        (http_reply(500, ""), RpcError::NoResponse, 3),
        (http_reply(200, vec![b'x'; MAX_RESPONSE_BYTES + 1]), RpcError::NoResponse, 3),
    ] {
        let (server, requests) = serve_http(move |_, _| reply.clone()).await;
        let (rpc, _) = rpc_client(server);
        assert_eq!(rpc.server_stat().await, Err(expected));
        assert_eq!(requests.lock().len(), attempts);
        rpc.forgive_failed_server();
    }
    assert_eq!(rpc_client(closed_addr()).0.server_stat().await, Err(RpcError::NoResponse));

    // 和官方客户端一样的命令名与参数
    let (server, requests) = serve_http(|head, _| match param(head, "act") {
        "get_blacklist" => http_reply(200, signed_ok(&["0a1b-1-jpg"])),
        _ => http_reply(200, signed_ok(&["http://a.test/1", "", "http://b.test/2"])),
    })
    .await;
    let (rpc, _) = rpc_client(server);
    assert_eq!(rpc.notify_overload().await, Ok(()));
    assert_eq!(rpc.blacklist(Duration::from_secs(60)).await, Ok(vec!["0a1b-1-jpg".to_owned()]));
    let sources = vec!["http://a.test/1".to_owned(), "http://b.test/2".to_owned()];
    assert_eq!(rpc.static_range_fetch("1", "org", "abc").await, Ok(sources));
    let sent: Vec<_> = requests
        .lock()
        .iter()
        .map(|head| [param(head, "act"), param(head, "add")].join(" "))
        .collect();
    assert_eq!(sent, ["overload ", "get_blacklist 60", "srfetch 1;org;abc"]);
}
