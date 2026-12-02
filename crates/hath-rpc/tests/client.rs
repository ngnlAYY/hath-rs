//! RpcClient 面对一台本地假 RPC 服务器时的行为。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use hath_fetch::{Fetcher, Local};
use hath_protocol::rpc::RpcError;
use hath_protocol::settings::{Settings, unix_now};
use hath_protocol::sign::{Credentials, sha1_hex};
use hath_rpc::RpcClient;
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

const ID: u32 = 12345;
const KEY: &str = "abcdefghij0123456789";

/// 假服务器收到的请求头，按到达的先后排列。
type Requests = Arc<Mutex<Vec<String>>>;

/// 启动假服务器；respond 根据请求头给出状态码和响应体。
async fn serve<B: AsRef<[u8]> + Send>(
    respond: impl Fn(&str) -> (u16, B) + Send + 'static,
) -> (SocketAddr, Requests) {
    serve_at(SocketAddr::from(([127, 0, 0, 1], 0)), respond).await
}

/// 同上，假服务器在 address 上。
async fn serve_at<B: AsRef<[u8]> + Send>(
    address: SocketAddr,
    respond: impl Fn(&str) -> (u16, B) + Send + 'static,
) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind(address).await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut head = Vec::new();
            while !head.ends_with(b"\r\n\r\n") {
                let mut buffer = [0; 1024];
                let read = socket.read(&mut buffer).await.unwrap();
                assert!(read > 0, "request ended before its headers did");
                head.extend_from_slice(&buffer[..read]);
            }
            let head = String::from_utf8(head).unwrap();
            let (status, body) = respond(&head);
            seen.lock().push(head);
            let body = body.as_ref();
            let mut response =
                format!("HTTP/1.1 {status} Fake\r\nContent-Length: {}\r\n\r\n", body.len())
                    .into_bytes();
            response.extend_from_slice(body);
            // 客户端拒收过大的响应时会中途断开，所以写不完不算错
            let _ = socket.write_all(&response).await;
        }
    });
    (address, requests)
}

/// 一个把假服务器当作唯一 RPC 服务器的客户端。
fn client(server: SocketAddr) -> (RpcClient, Arc<RwLock<Settings>>) {
    let mut settings = Settings::default();
    settings.apply("rpc_server_ip", &server.ip().to_string()).unwrap();
    settings.apply("rpc_server_port", &server.port().to_string()).unwrap();
    let settings = Arc::new(RwLock::new(settings));
    let credentials = Credentials::new(ID, KEY).unwrap();
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    (RpcClient::new(credentials, settings.clone(), fetcher), settings)
}

/// 请求的查询串里的一个参数。
fn param<'a>(head: &'a str, name: &str) -> &'a str {
    let target = head.split(' ').nth(1).unwrap();
    let (_, query) = target.split_once('?').unwrap();
    query.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('=')).unwrap()
}

/// 服务器签名的成功响应。
fn ok(lines: &[&str]) -> String {
    let data: String = lines.iter().map(|line| format!("\n{line}")).collect();
    format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}")))
}

#[tokio::test]
async fn server_stat_signs_the_request_and_applies_the_reply() {
    let server_time = unix_now() + 5000;
    let (server, requests) = serve(move |_| {
        let time = format!("server_time={server_time}");
        (200, ok(&[&time, "min_client_build=176", "cur_client_build=181"]))
    })
    .await;
    let (rpc, settings) = client(server);

    assert_eq!(rpc.server_stat().await, Ok(()));

    let settings = settings.read();
    assert!((4999..=5001).contains(&settings.server_time_delta));
    assert_eq!((settings.min_client_build, settings.cur_client_build), (176, 181));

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
async fn login_applies_the_settings_from_the_server() {
    let (server, requests) = serve(|_| {
        (
            200,
            ok(&[
                "host=203.0.113.7",
                "port=4443",
                "throttle_bytes=250000",
                "static_ranges=0a1b;ffff",
            ]),
        )
    })
    .await;
    let (rpc, settings) = client(server);

    assert_eq!(rpc.login().await, Ok(()));

    let settings = settings.read();
    assert_eq!(settings.host, "203.0.113.7");
    assert_eq!(settings.port, 4443);
    assert_eq!(settings.max_connections(), 45);
    assert_eq!(settings.static_range_count, 2);
    assert_eq!(param(&requests.lock()[0], "act"), "client_login");
}

#[tokio::test]
async fn expired_key_refreshes_the_clock_and_retries() {
    let server_time = unix_now() + 7000;
    let logins = AtomicUsize::new(0);
    let (server, requests) = serve(move |head| match param(head, "act") {
        "server_stat" => (200, ok(&[&format!("server_time={server_time}")])),
        _ if logins.fetch_add(1, Ordering::Relaxed) == 0 => (200, "KEY_EXPIRED".to_owned()),
        _ => (200, ok(&["port=4443"])),
    })
    .await;
    let (rpc, settings) = client(server);

    assert_eq!(rpc.login().await, Ok(()));
    assert_eq!(settings.read().port, 4443);

    let requests = requests.lock();
    let acts: Vec<&str> = requests.iter().map(|head| param(head, "act")).collect();
    assert_eq!(acts, ["client_login", "server_stat", "client_login"]);
    let times: Vec<i64> =
        requests.iter().map(|head| param(head, "acttime").parse().unwrap()).collect();
    assert!((6999..=7002).contains(&(times[2] - times[0])));
}

#[tokio::test]
async fn a_key_that_stays_expired_is_reported() {
    let (server, requests) = serve(|head| match param(head, "act") {
        "server_stat" => (200, ok(&[])),
        _ => (200, "KEY_EXPIRED".to_owned()),
    })
    .await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.login().await, Err(RpcError::Rejected("KEY_EXPIRED".to_owned())));
    assert_eq!(requests.lock().len(), 3);
}

#[tokio::test]
async fn tampered_reply_is_not_applied() {
    let (server, _) = serve(|_| (200, ok(&["port=4443"]).replace("4443", "4444"))).await;
    let (rpc, settings) = client(server);

    assert_eq!(rpc.login().await, Err(RpcError::BadSignature));
    assert_eq!(settings.read().port, 0);
}

#[tokio::test]
async fn unavailable_server_is_reported_without_retrying() {
    let (server, requests) = serve(|_| (200, "TEMPORARILY_UNAVAILABLE".to_owned())).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.server_stat().await, Err(RpcError::Unavailable));
    assert_eq!(requests.lock().len(), 1);
}

#[tokio::test]
async fn http_errors_are_retried_then_reported() {
    let (server, requests) = serve(|_| (500, String::new())).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
    assert_eq!(requests.lock().len(), 3);
}

#[tokio::test]
async fn a_server_that_fails_is_left_for_another_within_the_same_call() {
    let (broken, tried) = serve(|_| (500, String::new())).await;
    // RPC 服务器共用一个端口，另一台只是地址不同
    let healthy = SocketAddr::from(([127, 0, 0, 2], broken.port()));
    let (_, answered) = serve_at(healthy, |_| (200, ok(&[]))).await;

    // 先选哪一台是随机的：二十个客户端，每一个的头一次调用都得拿到答复
    for _ in 0..20 {
        let (rpc, settings) = client(broken);
        settings.write().apply("rpc_server_ip", "127.0.0.1;127.0.0.2").unwrap();
        assert_eq!(rpc.still_alive().await, Ok(()));
    }
    // 坏的那台每个客户端最多试了一次
    assert!(tried.lock().len() <= 20);
    assert_eq!(answered.lock().len(), 20);
}

#[tokio::test]
async fn oversized_reply_is_refused() {
    let (server, requests) = serve(|_| (200, "x".repeat(10 * 1024 * 1024 + 1))).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
    assert_eq!(requests.lock().len(), 3);
}

#[tokio::test]
async fn unreachable_server_is_reported() {
    // 绑定后立刻释放，得到一个没有人监听的端口
    let server = TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
    let (rpc, _) = client(server);

    assert_eq!(rpc.server_stat().await, Err(RpcError::NoResponse));
}

#[tokio::test]
async fn refresh_settings_applies_the_reply() {
    let (server, requests) = serve(|_| (200, ok(&["throttle_bytes=250000"]))).await;
    let (rpc, settings) = client(server);

    assert_eq!(rpc.refresh_settings().await, Ok(()));
    assert_eq!(settings.read().throttle_bytes, 250_000);
    assert_eq!(param(&requests.lock()[0], "act"), "client_settings");
}

#[tokio::test]
async fn overload_is_reported_to_the_server() {
    let (server, requests) = serve(|_| (200, ok(&[]))).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.notify_overload().await, Ok(()));
    assert_eq!(param(&requests.lock()[0], "act"), "overload");
}

#[tokio::test]
async fn suspending_and_resuming_are_reported_to_the_server() {
    let (server, requests) = serve(|_| (200, ok(&[]))).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.suspend().await, Ok(()));
    assert_eq!(rpc.resume().await, Ok(()));
    assert_eq!(rpc.still_alive_and_resume().await, Ok(()));

    let requests = requests.lock();
    let sent: Vec<_> =
        requests.iter().map(|head| (param(head, "act"), param(head, "add"))).collect();
    assert_eq!(sent, [("client_suspend", ""), ("client_resume", ""), ("still_alive", "resume")]);
}

#[tokio::test]
async fn certificate_is_fetched_as_raw_bytes() {
    // 证书是二进制的，不是合法 UTF-8 的字节也必须原样拿到
    let p12 = vec![0x30, 0x82, 0xff, 0x00, 0xfe, b'\n', 0x80];
    let body = p12.clone();
    let (server, requests) = serve(move |_| (200, body.clone())).await;
    let (rpc, _) = client(server);

    assert_eq!(rpc.certificate().await, Ok(p12));
    assert_eq!(param(&requests.lock()[0], "act"), "get_cert");
}
