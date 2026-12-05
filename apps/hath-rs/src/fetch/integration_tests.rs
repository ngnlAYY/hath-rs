//! `Fetcher` 面对本地模拟服务器与代理时的集成测试。

use std::future::Future;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Notify;
use tokio::time::sleep;

use crate::fetch::{FetchError, Fetcher, Incoming, Limits, Local};

const LIMITS: Limits = Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

pub(super) type Requests = Arc<Mutex<Vec<String>>>;

pub(super) async fn read_head(socket: &mut (impl AsyncRead + Unpin)) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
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

async fn body(mut incoming: Incoming) -> Result<String, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = incoming.chunk().await? {
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body).unwrap())
}

async fn fetch(url: &str) -> Result<String, FetchError> {
    body(Fetcher::new(None, Local::default()).unwrap().get(url, &[], LIMITS, true).await?).await
}

#[tokio::test]
async fn request_headers_refusals_and_missing_content_length() {
    let (server, requests) = answering(|_| ok("hello")).await;
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let incoming = fetcher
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

    let (no_len, _) = answering(|_| "HTTP/1.1 200 OK\r\n\r\nhello".to_owned()).await;
    assert_eq!(
        fetch(&format!("http://{no_len}/")).await.unwrap_err().to_string(),
        "the remote host did not send Content-Length"
    );

    let (not_found, _) =
        answering(|_| "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()).await;
    let err = fetch(&format!("http://{not_found}/")).await.unwrap_err();
    assert_eq!(err.to_string(), "the remote host answered 404 Not Found");
    assert_eq!(err.status(), Some(404));

    let closed = closed_port().await;
    let err = fetch(&format!("http://127.0.0.1:{closed}/")).await.unwrap_err();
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

    let (cross, creqs) = answering(|_| moved("https://127.0.0.1:1/elsewhere")).await;
    assert_eq!(fetch(&format!("http://{cross}/a")).await.unwrap_err().status(), Some(302));
    assert_eq!(creqs.lock().unwrap().len(), 1);

    let (looping, lreqs) = answering(|_| moved("/again")).await;
    assert_eq!(
        fetch(&format!("http://{looping}/a")).await.unwrap_err().to_string(),
        "the remote host redirected too many times"
    );
    assert_eq!(lreqs.lock().unwrap().len(), 21);
}

#[tokio::test]
async fn a_host_that_never_answers_is_given_up_on() {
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
    let limits = Limits { stall: Duration::from_millis(200), total: Duration::from_secs(20) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();
    let url = format!("http://{server}/");
    let (res, ()) = tokio::join!(fetcher.get(&url, &[], limits, true), async {
        got_head.notified().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(250)).await;
    });
    assert_eq!(res.err().unwrap().to_string(), "the remote host did not answer in time");
    assert!(started.elapsed() < Duration::from_secs(1));
}

#[tokio::test]
async fn a_host_that_goes_quiet_in_the_middle_is_given_up_on() {
    let (server, _) = serve(|_, mut socket| async move {
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf").await.unwrap();
        std::future::pending::<()>().await;
    })
    .await;
    let limits = Limits { stall: Duration::from_millis(200), total: Duration::from_secs(20) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();
    let mut incoming = fetcher.get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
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
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();
    let mut incoming = fetcher.get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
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

#[tokio::test]
async fn overall_deadline_and_early_eof_and_trailers() {
    // 总时限先于首包等待到期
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
    let limits = Limits { stall: Duration::from_secs(5), total: Duration::from_millis(200) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let url = format!("http://{server}/");
    let (res, ()) = tokio::join!(fetcher.get(&url, &[], limits, true), async {
        got_head.notified().await;
        tokio::time::pause();
        tokio::time::advance(Duration::from_millis(250)).await;
    });
    assert_eq!(res.err().unwrap().to_string(), "the request took too long");

    let (short, _) =
        answering(|_| "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf".to_owned()).await;
    let err = fetch(&format!("http://{short}/")).await.unwrap_err();
    assert!(!err.to_string().is_empty());

    // chunked 响应带 trailer 帧时，page 跳过 trailer 并正常读完正文
    let (trailed, _) = answering(|_| {
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n\
         5\r\nhello\r\n0\r\nX-End: ok\r\n\r\n"
            .to_owned()
    })
    .await;
    assert_eq!(page(&format!("http://{trailed}/"), None).await.unwrap(), "hello");
}

#[tokio::test]
async fn socks5_proxy_resolution_and_auth() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();

        let mut req = [0; 5];
        socket.read_exact(&mut req).await.unwrap();
        let [5, 1, 0, 3, len] = req else { panic!("bad req {req:?}") };
        let mut name = vec![0; usize::from(len)];
        socket.read_exact(&mut name).await.unwrap();
        let port = socket.read_u16().await.unwrap();
        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let head = read_head(&mut socket).await;
        socket.write_all(ok("through socks").as_bytes()).await.unwrap();
        (String::from_utf8(name).unwrap(), port, head)
    });
    let fetcher = Fetcher::new(Some(&format!("socks5h://{proxy}")), Local::default()).unwrap();
    let incoming = fetcher.get("http://files.example:8080/x", &[], LIMITS, true).await.unwrap();
    assert_eq!(body(incoming).await.unwrap(), "through socks");
    let (name, port, head) = serving.await.unwrap();
    assert_eq!((name.as_str(), port), ("files.example", 8080));
    assert!(head.starts_with("GET /x HTTP/1.1\r\nHost: files.example:8080\r\n"), "{head}");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut g = [0; 4];
        socket.read_exact(&mut g).await.unwrap();
        assert_eq!(g, [5, 2, 0, 2]);
        socket.write_all(&[5, 2]).await.unwrap();
        let mut login = [0; 11];
        socket.read_exact(&mut login).await.unwrap();
        socket.write_all(&[1, 0]).await.unwrap();
        let mut req = [0; 10];
        socket.read_exact(&mut req).await.unwrap();
        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        read_head(&mut socket).await;
        socket.write_all(ok("through socks").as_bytes()).await.unwrap();
        (login, req)
    });
    let fetcher =
        Fetcher::new(Some(&format!("socks5://user:p%40ss@{proxy}")), Local::default()).unwrap();
    let incoming = fetcher.get("http://192.0.2.1:8080/x", &[], LIMITS, true).await.unwrap();
    assert_eq!(body(incoming).await.unwrap(), "through socks");
    let (login, req) = serving.await.unwrap();
    assert_eq!(&login, b"\x01\x04user\x04p@ss");
    assert_eq!(req, [5, 1, 0, 1, 192, 0, 2, 1, 0x1f, 0x90]);
}

#[tokio::test]
async fn http_proxy_auth_bypass_and_fallback() {
    let (proxy, requests) = answering(|_| ok("through the proxy")).await;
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

    let (direct_srv, _) = answering(|_| ok("direct")).await;
    let fetcher = Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap();
    let url = format!("http://{direct_srv}/");
    assert_eq!(body(fetcher.get(&url, &[], LIMITS, false).await.unwrap()).await.unwrap(), "direct");

    // 不可达或拒绝握手的代理会回退到直连；对端返回 HTTP 拒绝则不回退
    let (server, dreqs) = answering(|_| ok("direct")).await;
    let gone = format!("http://127.0.0.1:{}", closed_port().await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unwilling = format!("socks5://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut g = [0; 3];
            socket.read_exact(&mut g).await.unwrap();
            socket.write_all(&[5, 0xff]).await.unwrap();
        }
    });
    for p in [gone, unwilling] {
        let f = Fetcher::new(Some(&p), Local::default()).unwrap();
        assert_eq!(
            body(f.get(&format!("http://{server}/x"), &[], LIMITS, true).await.unwrap())
                .await
                .unwrap(),
            "direct"
        );
    }
    assert!(dreqs.lock().unwrap().iter().all(|h| h.starts_with("GET /x HTTP/1.1\r\n")));

    let (srv2, sreqs) = answering(|_| "HTTP/1.1 404 Not Found\r\n\r\n".to_owned()).await;
    let (p502, preqs) =
        answering(|_| "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n".to_owned()).await;
    let f = Fetcher::new(Some(&format!("http://{p502}")), Local::default()).unwrap();
    assert_eq!(
        f.get(&format!("http://{srv2}/"), &[], LIMITS, true).await.err().unwrap().status(),
        Some(502)
    );
    assert_eq!(preqs.lock().unwrap().len(), 1);
    assert!(sreqs.lock().unwrap().is_empty());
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
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            seen.lock().unwrap().push(head + &String::from_utf8(body).unwrap());
            socket.write_all(response.as_bytes()).await.unwrap();
        }
    })
    .await;
    (address, bodies)
}

async fn page(url: &str, form: Option<&str>) -> Result<String, FetchError> {
    Fetcher::new(None, Local::default())
        .unwrap()
        .page(url, &[("Cookie", "a=1; b=2")], form, LIMITS, true)
        .await
}

#[tokio::test]
async fn page_get_post_redirect_refusal_and_limit() {
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (s1, reqs) = answering(|_| chunked.to_owned()).await;
    assert_eq!(page(&format!("http://{s1}/a?x=1"), None).await.unwrap(), "hello world");
    let expected = format!(
        "GET /a?x=1 HTTP/1.1\r\nHost: {s1}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nCookie: a=1; b=2\r\n\r\n"
    );
    assert_eq!(*reqs.lock().unwrap(), [expected]);

    let (s2, _) = answering(|_| "HTTP/1.1 200 OK\r\n\r\nhello".to_owned()).await;
    assert_eq!(page(&format!("http://{s2}/"), None).await.unwrap(), "hello");

    let (s3, _) = answering(|_| ok("hello")).await;
    assert_eq!(page(&format!("http://{s3}/"), None).await.unwrap(), "hello");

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

    let (sredir, rreqs) = answering(|_| moved("/login")).await;
    assert_eq!(
        page(&format!("http://{sredir}/settings"), None).await.unwrap_err().status(),
        Some(302)
    );
    assert_eq!(rreqs.lock().unwrap().len(), 1);

    let (s403, _) =
        answering(|_| "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned()).await;
    let err = page(&format!("http://{s403}/"), None).await.unwrap_err();
    assert_eq!(err.to_string(), "the remote host answered 403 Forbidden");
    assert_eq!(err.status(), Some(403));

    let (sbig, _) = answering(|_| ok(&"x".repeat((1 << 20) + 1))).await;
    assert_eq!(
        page(&format!("http://{sbig}/"), None).await.unwrap_err().to_string(),
        "the page is too large"
    );

    let err = Fetcher::new(Some("ftp://127.0.0.1:21"), Local::default()).err().unwrap();
    assert_eq!(err.to_string(), "the proxy address is not understood");
}
