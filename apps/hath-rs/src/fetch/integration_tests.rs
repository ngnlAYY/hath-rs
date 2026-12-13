//! `Fetcher` 面对本地模拟服务器与代理时的集成测试。

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::task::JoinHandle;
use tokio::time::sleep;

use crate::fetch::{FetchError, Fetcher, Incoming, Limits, Local};

pub(super) const LIMITS: Limits =
    Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

pub(super) type Requests = Arc<Mutex<Vec<String>>>;

pub(super) async fn read_head(socket: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

async fn take(socket: &mut TcpStream, count: usize) -> Vec<u8> {
    let mut bytes = vec![0; count];
    socket.read_exact(&mut bytes).await.unwrap();
    bytes
}

/// 扮演 SOCKS5 代理走完握手（`login_len` 为用户名口令包的长度，0 表示不认证）；返回（登录包，连接请求）。
pub(super) async fn socks_accept(socket: &mut TcpStream, login_len: usize) -> (Vec<u8>, Vec<u8>) {
    let (greeting, chosen): (&[u8], &[u8]) =
        if login_len == 0 { (&[5, 1, 0], &[5, 0]) } else { (&[5, 2, 0, 2], &[5, 2]) };
    assert_eq!(take(socket, greeting.len()).await, greeting);
    socket.write_all(chosen).await.unwrap();
    let login = take(socket, login_len).await;
    if login_len > 0 {
        socket.write_all(&[1, 0]).await.unwrap();
    }
    let mut request = take(socket, 4).await;
    let name_length = match request[3] {
        1 => 4,
        3 => {
            request.extend(take(socket, 1).await);
            usize::from(request[4])
        }
        kind => panic!("bad address type {kind}"),
    };
    request.extend(take(socket, name_length + 2).await);
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    (login, request)
}

async fn serve<A, F>(answer: A) -> (SocketAddr, Requests)
where
    A: Fn(String, TcpStream) -> F + Send + 'static,
    F: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let head = read_head(&mut socket).await;
            seen.lock().unwrap().push(head.clone());
            tokio::spawn(answer(head, socket));
        }
    });
    (address, requests)
}

async fn answering(respond: impl Fn(&str) -> String + Send + 'static) -> (SocketAddr, Requests) {
    serve(move |head, mut socket| {
        let response = respond(&head);
        async move { socket.write_all(response.as_bytes()).await.unwrap() }
    })
    .await
}

async fn replying(response: &str) -> (SocketAddr, Requests) {
    let response = response.to_owned();
    answering(move |_| response.clone()).await
}

/// 收到请求头后就不再作声的服务器；返回它的地址和“收到了请求头”的通知。
async fn silent() -> (SocketAddr, Arc<Notify>) {
    let got_head = Arc::new(Notify::new());
    let seen = got_head.clone();
    let (server, _) = serve(move |_, socket| {
        let seen = seen.clone();
        async move {
            seen.notify_one();
            std::future::pending::<()>().await;
            drop(socket);
        }
    })
    .await;
    (server, got_head)
}

fn ok(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

fn moved(location: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
}

fn asked(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

async fn closed_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port()
}

fn direct() -> Fetcher {
    Fetcher::new(None, Local::default()).unwrap()
}

pub(super) async fn body(mut incoming: Incoming) -> Result<String, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = incoming.chunk().await? {
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body).unwrap())
}

async fn fetch(url: &str) -> Result<String, FetchError> {
    body(direct().get(url, &[], LIMITS, true).await?).await
}

async fn page(url: &str, form: Option<&str>) -> Result<String, FetchError> {
    direct().page(url, &[("Cookie", "a=1; b=2")], form, LIMITS, true).await
}

#[tokio::test]
async fn request_headers_refusals_and_missing_content_length() {
    let (server, requests) = replying(&ok("hello")).await;
    let incoming = direct()
        .get(&format!("http://{server}/h/file?x=1"), &[("Hath-Request", "1-abc")], LIMITS, true)
        .await
        .unwrap();
    assert_eq!(incoming.length(), 5);
    assert_eq!(body(incoming).await.unwrap(), "hello");
    let expected = format!(
        "GET /h/file?x=1 HTTP/1.1\r\nHost: {server}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nHath-Request: 1-abc\r\n\r\n"
    );
    assert_eq!(*requests.lock().unwrap(), [expected]);

    let (no_len, _) = replying("HTTP/1.1 200 OK\r\n\r\nhello").await;
    assert_eq!(
        fetch(&format!("http://{no_len}/")).await.unwrap_err().to_string(),
        "the remote host did not send Content-Length"
    );

    let (not_found, _) = replying("HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n").await;
    let err = fetch(&format!("http://{not_found}/")).await.unwrap_err();
    assert_eq!(err.to_string(), "the remote host answered 404 Not Found");
    assert_eq!(err.status(), Some(404));

    let (short, _) = replying("HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf").await;
    assert!(!fetch(&format!("http://{short}/")).await.unwrap_err().to_string().is_empty());

    let err = fetch(&format!("http://127.0.0.1:{}/", closed_port().await)).await.unwrap_err();
    assert!(err.to_string().contains("refused"), "{err}");
    assert_eq!(err.status(), None);
}

#[tokio::test]
async fn redirects_follow_same_scheme_and_stop_on_cross_scheme_or_loop() {
    let (server, requests) = answering(|head| {
        let host = head.split("\r\nHost: ").nth(1).unwrap().split("\r\n").next().unwrap();
        match asked(head) {
            "/a" => moved("/b?x=1"),
            "/b?x=1" => moved(&format!("http://{host}/c")),
            _ => ok("there"),
        }
    })
    .await;
    assert_eq!(fetch(&format!("http://{server}/a")).await.unwrap(), "there");
    assert_eq!(
        requests.lock().unwrap().iter().map(|h| asked(h)).collect::<Vec<_>>(),
        ["/a", "/b?x=1", "/c"]
    );

    let (cross, creqs) = replying(&moved("https://127.0.0.1:1/elsewhere")).await;
    assert_eq!(fetch(&format!("http://{cross}/a")).await.unwrap_err().status(), Some(302));
    assert_eq!(creqs.lock().unwrap().len(), 1);

    let (looping, lreqs) = replying(&moved("/again")).await;
    assert_eq!(
        fetch(&format!("http://{looping}/a")).await.unwrap_err().to_string(),
        "the remote host redirected too many times"
    );
    assert_eq!(lreqs.lock().unwrap().len(), 21);
}

#[tokio::test]
async fn a_host_that_never_answers_is_given_up_on() {
    // （首包等待先到期，总时限先到期）
    for (stall, total, reason) in [
        (200, 20_000, "the remote host did not answer in time"),
        (5_000, 200, "the request took too long"),
    ] {
        let (server, got_head) = silent().await;
        let limits =
            Limits { stall: Duration::from_millis(stall), total: Duration::from_millis(total) };
        let url = format!("http://{server}/");
        let (fetcher, started) = (direct(), Instant::now());
        let (res, ()) = tokio::join!(fetcher.get(&url, &[], limits, true), async {
            got_head.notified().await;
            tokio::time::pause();
            tokio::time::advance(Duration::from_millis(250)).await;
            tokio::time::resume();
        });
        assert_eq!(res.err().unwrap().to_string(), reason);
        assert!(started.elapsed() < Duration::from_secs(1));
    }
}

#[tokio::test]
async fn a_host_that_goes_quiet_in_the_middle_is_given_up_on() {
    let (server, _) = serve(|_, mut socket| async move {
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf").await.unwrap();
        std::future::pending::<()>().await;
    })
    .await;
    let limits = Limits { stall: Duration::from_millis(200), total: Duration::from_secs(20) };
    let started = Instant::now();
    let mut incoming = direct().get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
    assert_eq!(incoming.chunk().await.unwrap().unwrap(), "half");
    tokio::time::pause();
    let err = tokio::join!(incoming.chunk(), tokio::time::advance(Duration::from_millis(250)))
        .0
        .unwrap_err();
    assert_eq!(err.to_string(), "the remote host stopped sending");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_download_that_keeps_trickling_still_has_to_end_in_time() {
    let (server, _) = serve(|_, mut socket| async move {
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n").await.unwrap();
        while socket.write_all(b"x").await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let limits = Limits { stall: Duration::from_secs(5), total: Duration::from_millis(300) };
    let started = Instant::now();
    let mut incoming = direct().get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
    assert_eq!(incoming.chunk().await.unwrap().unwrap(), "x");
    tokio::time::pause();
    let (res, ()) = tokio::join!(body(incoming), async {
        for _ in 0..20 {
            tokio::task::yield_now().await;
            tokio::time::advance(Duration::from_millis(20)).await;
        }
    });
    assert_eq!(res.unwrap_err().to_string(), "the download took too long");
    assert!(started.elapsed() < Duration::from_secs(1));
}

/// 经一个假 SOCKS5 代理（`proxy` 由它的地址给出代理 URL）取 `url`；返回（登录包，连接请求，目标收到的请求头）。
async fn through_socks(
    proxy: impl Fn(SocketAddr) -> String,
    url: &str,
    login_len: usize,
) -> (Vec<u8>, Vec<u8>, String) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let serving: JoinHandle<_> = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let (login, request) = socks_accept(&mut socket, login_len).await;
        let head = read_head(&mut socket).await;
        socket.write_all(ok("through socks").as_bytes()).await.unwrap();
        (login, request, head)
    });
    let fetcher = Fetcher::new(Some(&proxy(address)), Local::default()).unwrap();
    let incoming = fetcher.get(url, &[], LIMITS, true).await.unwrap();
    assert_eq!(body(incoming).await.unwrap(), "through socks");
    serving.await.unwrap()
}

#[tokio::test]
async fn socks5_proxy_resolution_and_auth() {
    let (login, request, head) =
        through_socks(|a| format!("socks5h://{a}"), "http://files.example:8080/x", 0).await;
    assert!(login.is_empty());
    assert_eq!(request, [&[5, 1, 0, 3, 13][..], b"files.example", &[0x1f, 0x90]].concat());
    assert!(head.starts_with("GET /x HTTP/1.1\r\nHost: files.example:8080\r\n"), "{head}");

    let (login, request, _) =
        through_socks(|a| format!("socks5://user:p%40ss@{a}"), "http://192.0.2.1:8080/x", 11).await;
    assert_eq!(login, b"\x01\x04user\x04p@ss");
    assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 0x1f, 0x90]);
}

#[tokio::test]
async fn http_proxy_auth_bypass_and_fallback() {
    let (proxy, requests) = replying(&ok("through the proxy")).await;
    let fetcher =
        Fetcher::new(Some(&format!("http://user:pass@{proxy}")), Local::default()).unwrap();
    let incoming = fetcher.get("http://files.example/x?y=2", &[], LIMITS, true).await.unwrap();
    assert_eq!(body(incoming).await.unwrap(), "through the proxy");
    {
        let reqs = requests.lock().unwrap();
        assert!(
            reqs[0]
                .starts_with("GET http://files.example/x?y=2 HTTP/1.1\r\nHost: files.example\r\n")
        );
        assert!(reqs[0].contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"));
    }

    // 调用方不要求走代理时，直连
    let (server, _) = replying(&ok("direct")).await;
    let fetcher = Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap();
    let url = format!("http://{server}/");
    assert_eq!(body(fetcher.get(&url, &[], LIMITS, false).await.unwrap()).await.unwrap(), "direct");

    // 不可达或拒绝握手的代理会回退到直连；对端返回 HTTP 拒绝则不回退
    let (server, direct_requests) = replying(&ok("direct")).await;
    let gone = format!("http://127.0.0.1:{}", closed_port().await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unwilling = format!("socks5://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            take(&mut socket, 3).await;
            socket.write_all(&[5, 0xff]).await.unwrap();
        }
    });
    for proxy in [gone, unwilling] {
        let fetcher = Fetcher::new(Some(&proxy), Local::default()).unwrap();
        let url = format!("http://{server}/x");
        assert_eq!(
            body(fetcher.get(&url, &[], LIMITS, true).await.unwrap()).await.unwrap(),
            "direct"
        );
    }
    assert!(direct_requests.lock().unwrap().iter().all(|h| h.starts_with("GET /x HTTP/1.1\r\n")));

    let (site, site_requests) = replying("HTTP/1.1 404 Not Found\r\n\r\n").await;
    let (gateway, gateway_requests) =
        replying("HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n").await;
    let fetcher = Fetcher::new(Some(&format!("http://{gateway}")), Local::default()).unwrap();
    let err = fetcher.get(&format!("http://{site}/"), &[], LIMITS, true).await.err().unwrap();
    assert_eq!(err.status(), Some(502));
    assert_eq!(gateway_requests.lock().unwrap().len(), 1);
    assert!(site_requests.lock().unwrap().is_empty());
}

async fn taking_bodies(response: String) -> (SocketAddr, Requests) {
    let bodies = Requests::default();
    let seen = bodies.clone();
    let (address, _) = serve(move |head, mut socket| {
        let (response, seen) = (response.clone(), seen.clone());
        async move {
            let length = head
                .split("\r\nContent-Length: ")
                .nth(1)
                .map_or(0, |rest| rest.split("\r\n").next().unwrap().parse().unwrap());
            let body = String::from_utf8(take(&mut socket, length).await).unwrap();
            seen.lock().unwrap().push(head + &body);
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    })
    .await;
    (address, bodies)
}

#[tokio::test]
async fn page_get_post_redirect_refusal_and_limit() {
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (s1, reqs) = replying(chunked).await;
    assert_eq!(page(&format!("http://{s1}/a?x=1"), None).await.unwrap(), "hello world");
    let expected = format!(
        "GET /a?x=1 HTTP/1.1\r\nHost: {s1}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nCookie: a=1; b=2\r\n\r\n"
    );
    assert_eq!(*reqs.lock().unwrap(), [expected]);

    // 没有 Content-Length 的、以及带 trailer 的响应也能读完
    for response in [
        "HTTP/1.1 200 OK\r\n\r\nhello",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n\
         5\r\nhello\r\n0\r\nX-End: ok\r\n\r\n",
    ] {
        let (server, _) = replying(response).await;
        assert_eq!(page(&format!("http://{server}/"), None).await.unwrap(), "hello");
    }

    let (spost, preqs) = taking_bodies(ok("taken")).await;
    assert_eq!(
        page(&format!("http://{spost}/a?x=1"), Some("f_port=4443&f_name=a+b")).await.unwrap(),
        "taken"
    );
    let expected_post = format!(
        "POST /a?x=1 HTTP/1.1\r\nHost: {spost}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Cookie: a=1; b=2\r\nContent-Length: 22\r\n\r\nf_port=4443&f_name=a+b"
    );
    assert_eq!(*preqs.lock().unwrap(), [expected_post]);

    let (sredir, rreqs) = replying(&moved("/login")).await;
    assert_eq!(
        page(&format!("http://{sredir}/settings"), None).await.unwrap_err().status(),
        Some(302)
    );
    assert_eq!(rreqs.lock().unwrap().len(), 1);

    let (s403, _) = replying("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
    let err = page(&format!("http://{s403}/"), None).await.unwrap_err();
    assert_eq!(err.to_string(), "the remote host answered 403 Forbidden");
    assert_eq!(err.status(), Some(403));

    let (sbig, _) = replying(&ok(&"x".repeat((1 << 20) + 1))).await;
    assert_eq!(
        page(&format!("http://{sbig}/"), None).await.unwrap_err().to_string(),
        "the page is too large"
    );

    let err = Fetcher::new(Some("ftp://127.0.0.1:21"), Local::default()).err().unwrap();
    assert_eq!(err.to_string(), "the proxy address is not understood");
}
