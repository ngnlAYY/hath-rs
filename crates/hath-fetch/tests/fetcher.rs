//! Fetcher 面对本地的假服务器和假代理时的行为。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hath_fetch::{FetchError, Fetcher, Incoming, Limits, Local};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::sleep;

const LIMITS: Limits = Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

/// 假服务器收到的请求头，按到达的先后排列。
type Requests = Arc<Mutex<Vec<String>>>;

/// 读到请求头结束为止。
async fn read_head(socket: &mut TcpStream) -> String {
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        head.push(socket.read_u8().await.unwrap());
    }
    String::from_utf8(head).unwrap()
}

/// 启动假服务器：每来一条连接，读完请求头后交给 answer。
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

/// 一台假服务器：respond 根据请求头给出整个响应，发完就挂断。
async fn answering(respond: impl Fn(&str) -> String + Send + 'static) -> (SocketAddr, Requests) {
    serve(move |head, mut socket| {
        let response = respond(&head);
        async move { socket.write_all(response.as_bytes()).await.unwrap() }
    })
    .await
}

/// 一个带着正文的成功响应。
fn ok(body: &str) -> String {
    format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
}

/// 让客户端去 location 取的响应。
fn moved(location: &str) -> String {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n")
}

/// 请求行里的地址。
fn asked(head: &str) -> &str {
    head.split(' ').nth(1).unwrap()
}

/// 本机上一个没有人监听的端口。
async fn closed_port() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().port()
}

/// 把正文读完。
async fn body(mut incoming: Incoming) -> Result<String, FetchError> {
    let mut body = Vec::new();
    while let Some(chunk) = incoming.chunk().await? {
        body.extend_from_slice(&chunk);
    }
    Ok(String::from_utf8(body).unwrap())
}

/// 不经代理，取 url 的正文。
async fn fetch(url: &str) -> Result<String, FetchError> {
    body(Fetcher::new(None, Local::default()).unwrap().get(url, &[], LIMITS, true).await?).await
}

#[tokio::test]
async fn a_request_carries_the_headers_of_the_official_client_and_the_caller_s_own() {
    let (server, requests) = answering(|_| ok("hello")).await;
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let url = format!("http://{server}/h/file?x=1");

    let incoming = fetcher.get(&url, &[("Hath-Request", "1-abc")], LIMITS, true).await.unwrap();

    assert_eq!(incoming.length(), 5);
    assert_eq!(body(incoming).await.unwrap(), "hello");
    let expected = format!(
        "GET /h/file?x=1 HTTP/1.1\r\nHost: {server}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nHath-Request: 1-abc\r\n\r\n"
    );
    assert_eq!(*requests.lock().unwrap(), [expected]);
}

#[tokio::test]
async fn a_response_that_does_not_say_how_long_it_is_is_not_taken() {
    let (server, _) = answering(|_| "HTTP/1.1 200 OK\r\n\r\nhello".to_owned()).await;

    let error = fetch(&format!("http://{server}/")).await.unwrap_err();

    assert_eq!(error.to_string(), "the remote host did not send Content-Length");
    assert_eq!(error.status(), None);
}

#[tokio::test]
async fn a_refusal_carries_its_status() {
    let (server, _) =
        answering(|_| "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()).await;

    let error = fetch(&format!("http://{server}/")).await.unwrap_err();

    assert_eq!(error.to_string(), "the remote host answered 404 Not Found");
    assert_eq!(error.status(), Some(404));
}

#[tokio::test]
async fn a_host_that_is_not_there_is_reported() {
    let port = closed_port().await;

    let error = fetch(&format!("http://127.0.0.1:{port}/")).await.unwrap_err();

    assert!(error.to_string().contains("refused"), "{error}");
    assert_eq!(error.status(), None);
}

#[tokio::test]
async fn a_redirect_is_followed_to_another_path_and_to_another_address() {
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

    let requests = requests.lock().unwrap();
    let paths: Vec<&str> = requests.iter().map(|head| asked(head)).collect();
    assert_eq!(paths, ["/a", "/b?x=1", "/c"]);
}

#[tokio::test]
async fn a_redirect_to_the_other_scheme_is_not_followed() {
    let (server, requests) = answering(|_| moved("https://127.0.0.1:1/elsewhere")).await;

    let error = fetch(&format!("http://{server}/a")).await.unwrap_err();

    assert_eq!(error.status(), Some(302));
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn redirects_that_never_end_are_given_up_on() {
    let (server, requests) = answering(|_| moved("/again")).await;

    let error = fetch(&format!("http://{server}/a")).await.unwrap_err();

    assert_eq!(error.to_string(), "the remote host redirected too many times");
    assert_eq!(requests.lock().unwrap().len(), 21);
}

#[tokio::test]
async fn a_host_that_never_answers_is_given_up_on() {
    let (server, _) = serve(|_, socket| async move {
        sleep(Duration::from_secs(30)).await;
        drop(socket);
    })
    .await;
    let limits = Limits { stall: Duration::from_millis(200), total: Duration::from_secs(20) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();

    let error = fetcher.get(&format!("http://{server}/"), &[], limits, true).await.err().unwrap();

    assert_eq!(error.to_string(), "the remote host did not answer in time");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_host_that_goes_quiet_in_the_middle_is_given_up_on() {
    let (server, _) = serve(|_, mut socket| async move {
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf").await.unwrap();
        sleep(Duration::from_secs(30)).await;
    })
    .await;
    let limits = Limits { stall: Duration::from_millis(200), total: Duration::from_secs(20) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();

    let mut incoming = fetcher.get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
    assert_eq!(incoming.chunk().await.unwrap().unwrap(), "half");
    let error = incoming.chunk().await.unwrap_err();

    assert_eq!(error.to_string(), "the remote host stopped sending");
    assert!(started.elapsed() < Duration::from_secs(5));
}

#[tokio::test]
async fn a_download_that_keeps_trickling_still_has_to_end_in_time() {
    let (server, _) = serve(|_, mut socket| async move {
        socket.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 100000\r\n\r\n").await.unwrap();
        // 客户端不等了就写不进去了
        while socket.write_all(b"x").await.is_ok() {
            sleep(Duration::from_millis(20)).await;
        }
    })
    .await;
    let limits = Limits { stall: Duration::from_secs(5), total: Duration::from_millis(300) };
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let started = Instant::now();

    let incoming = fetcher.get(&format!("http://{server}/"), &[], limits, true).await.unwrap();
    let error = body(incoming).await.unwrap_err();

    assert_eq!(error.to_string(), "the download took too long");
    assert!(started.elapsed() < Duration::from_secs(4));
}

#[tokio::test]
async fn a_body_that_ends_early_is_an_error() {
    let (server, _) =
        answering(|_| "HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf".to_owned()).await;

    assert!(fetch(&format!("http://{server}/")).await.is_err());
}

#[tokio::test]
async fn a_socks_proxy_is_given_the_name_to_look_up() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    // 代理把客户端要它连的地方记下来，然后自己充当那台主机
    let serving = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 0]);
        socket.write_all(&[5, 0]).await.unwrap();

        let mut request = [0; 5];
        socket.read_exact(&mut request).await.unwrap();
        let [5, 1, 0, 3, length] = request else {
            panic!("not a request to connect to a name: {request:?}");
        };
        let mut name = vec![0; usize::from(length)];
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
}

#[tokio::test]
async fn a_socks_proxy_is_given_the_user_name_and_password_it_asks_for() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    let serving = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 4];
        socket.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 2, 0, 2]);
        socket.write_all(&[5, 2]).await.unwrap();

        // 用户名和口令各带着自己的长度
        let mut login = [0; 11];
        socket.read_exact(&mut login).await.unwrap();
        socket.write_all(&[1, 0]).await.unwrap();

        let mut request = [0; 10];
        socket.read_exact(&mut request).await.unwrap();
        socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        read_head(&mut socket).await;
        socket.write_all(ok("through socks").as_bytes()).await.unwrap();
        (login, request)
    });
    let proxy = format!("socks5://user:p%40ss@{proxy}");
    let fetcher = Fetcher::new(Some(&proxy), Local::default()).unwrap();

    let incoming = fetcher.get("http://192.0.2.1:8080/x", &[], LIMITS, true).await.unwrap();

    assert_eq!(body(incoming).await.unwrap(), "through socks");
    let (login, request) = serving.await.unwrap();
    assert_eq!(&login, b"\x01\x04user\x04p@ss");
    assert_eq!(request, [5, 1, 0, 1, 192, 0, 2, 1, 0x1f, 0x90]);
}

#[tokio::test]
async fn an_http_proxy_is_given_the_user_name_and_password_with_the_request() {
    let (proxy, requests) = answering(|_| ok("through the proxy")).await;
    let proxy = format!("http://user:pass@{proxy}");
    let fetcher = Fetcher::new(Some(&proxy), Local::default()).unwrap();

    let incoming = fetcher.get("http://files.example/x", &[], LIMITS, true).await.unwrap();

    assert_eq!(body(incoming).await.unwrap(), "through the proxy");
    let requests = requests.lock().unwrap();
    assert!(
        requests[0].contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"),
        "{}",
        requests[0]
    );
}

#[tokio::test]
async fn an_http_proxy_is_asked_for_the_whole_address() {
    let (proxy, requests) = answering(|_| ok("through the proxy")).await;
    let fetcher = Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap();

    let incoming = fetcher.get("http://files.example/x?y=2", &[], LIMITS, true).await.unwrap();

    assert_eq!(body(incoming).await.unwrap(), "through the proxy");
    let requests = requests.lock().unwrap();
    assert!(
        requests[0]
            .starts_with("GET http://files.example/x?y=2 HTTP/1.1\r\nHost: files.example\r\n"),
        "{}",
        requests[0]
    );
}

#[tokio::test]
async fn the_proxy_is_passed_by_when_the_caller_says_so() {
    let (server, _) = answering(|_| ok("direct")).await;
    let (proxy, _) = answering(|_| ok("through the proxy")).await;
    let fetcher = Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap();
    let url = format!("http://{server}/");

    let through = fetcher.get(&url, &[], LIMITS, true).await.unwrap();
    assert_eq!(body(through).await.unwrap(), "through the proxy");
    assert_eq!(body(fetcher.get(&url, &[], LIMITS, false).await.unwrap()).await.unwrap(), "direct");
}

#[tokio::test]
async fn a_proxy_that_cannot_be_reached_is_passed_by() {
    let (server, requests) = answering(|_| ok("direct")).await;
    let url = format!("http://{server}/x");
    // 一个没有人在听，一个连得上却不肯往下连
    let gone = format!("http://127.0.0.1:{}", closed_port().await);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let unwilling = format!("socks5://{}", listener.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            socket.read_exact(&mut greeting).await.unwrap();
            socket.write_all(&[5, 0xff]).await.unwrap();
        }
    });

    for proxy in [gone, unwilling] {
        let fetcher = Fetcher::new(Some(&proxy), Local::default()).unwrap();
        let incoming = fetcher.get(&url, &[], LIMITS, true).await.unwrap();
        assert_eq!(body(incoming).await.unwrap(), "direct", "{proxy}");
    }
    // 直接去的时候，请求是照直接去的样子写的
    let requests = requests.lock().unwrap();
    assert!(requests.iter().all(|head| head.starts_with("GET /x HTTP/1.1\r\n")), "{requests:?}");
}

#[tokio::test]
async fn a_host_that_refuses_is_not_asked_again_without_the_proxy() {
    let (server, requests) = answering(|_| "HTTP/1.1 404 Not Found\r\n\r\n".to_owned()).await;
    let (proxy, forwarded) = serve(move |_, mut socket| async move {
        let refusal = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n";
        socket.write_all(refusal.as_bytes()).await.unwrap();
    })
    .await;
    let fetcher = Fetcher::new(Some(&format!("http://{proxy}")), Local::default()).unwrap();

    let error = fetcher.get(&format!("http://{server}/"), &[], LIMITS, true).await.err().unwrap();

    // 代理是连上了的：它转达的拒绝就是答复
    assert_eq!(error.status(), Some(502));
    assert_eq!(forwarded.lock().unwrap().len(), 1);
    assert!(requests.lock().unwrap().is_empty());
}

/// 一台假服务器：把请求的正文也读完（照 Content-Length），记在请求头后面，再答复 response。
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

/// 不经代理，取 url 那一页；form 不是 None 时把它提交过去。
async fn page(url: &str, form: Option<&str>) -> Result<String, FetchError> {
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    fetcher.page(url, &[("Cookie", "a=1; b=2")], form, LIMITS, true).await
}

#[tokio::test]
async fn a_page_that_does_not_say_how_long_it_is_is_read_to_its_end() {
    let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n\
                   5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
    let (server, requests) = answering(|_| chunked.to_owned()).await;
    assert_eq!(page(&format!("http://{server}/a?x=1"), None).await.unwrap(), "hello world");
    let expected = format!(
        "GET /a?x=1 HTTP/1.1\r\nHost: {server}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nCookie: a=1; b=2\r\n\r\n"
    );
    assert_eq!(*requests.lock().unwrap(), [expected]);

    // 发完就挂断、靠挂断表示结束的也一样
    let (server, _) = answering(|_| "HTTP/1.1 200 OK\r\n\r\nhello".to_owned()).await;
    assert_eq!(page(&format!("http://{server}/"), None).await.unwrap(), "hello");

    // 声明了长度的自然也收
    let (server, _) = answering(|_| ok("hello")).await;
    assert_eq!(page(&format!("http://{server}/"), None).await.unwrap(), "hello");
}

#[tokio::test]
async fn a_form_is_posted_as_the_body_with_its_type_and_length() {
    let (server, requests) = taking_bodies(ok("taken")).await;

    let answer = page(&format!("http://{server}/a?x=1"), Some("f_port=4443&f_name=a+b")).await;

    assert_eq!(answer.unwrap(), "taken");
    let expected = format!(
        "POST /a?x=1 HTTP/1.1\r\nHost: {server}\r\nUser-Agent: Hentai@Home 1.6.6\r\n\
         Accept: */*\r\nConnection: close\r\nContent-Type: application/x-www-form-urlencoded\r\n\
         Cookie: a=1; b=2\r\nContent-Length: 22\r\n\r\nf_port=4443&f_name=a+b"
    );
    assert_eq!(*requests.lock().unwrap(), [expected]);
}

#[tokio::test]
async fn a_page_that_sends_the_caller_elsewhere_is_not_followed() {
    // 跟过去的话，cookie 就带到别处去了
    let (server, requests) = answering(|_| moved("/login")).await;

    let error = page(&format!("http://{server}/settings"), None).await.unwrap_err();

    assert_eq!(error.status(), Some(302));
    assert_eq!(requests.lock().unwrap().len(), 1);
}

#[tokio::test]
async fn a_page_that_is_refused_carries_its_status() {
    let (server, _) =
        answering(|_| "HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n".to_owned()).await;

    let error = page(&format!("http://{server}/"), None).await.unwrap_err();

    assert_eq!(error.to_string(), "the remote host answered 403 Forbidden");
    assert_eq!(error.status(), Some(403));
}

#[tokio::test]
async fn a_page_that_is_too_large_is_given_up_on() {
    let (server, _) = answering(|_| ok(&"x".repeat((1 << 20) + 1))).await;

    let error = page(&format!("http://{server}/"), None).await.unwrap_err();

    assert_eq!(error.to_string(), "the page is too large");
}

#[test]
fn a_proxy_address_that_makes_no_sense_is_refused() {
    let error = Fetcher::new(Some("ftp://127.0.0.1:21"), Local::default()).err().unwrap();

    assert_eq!(error.to_string(), "the proxy address is not understood");
}
