//! `Fetcher` 面对本地假服务器与假代理的测试。

use std::net::{Ipv4Addr, SocketAddr};

use rustls::ServerConfig;
use rustls::pki_types::PrivatePkcs8KeyDer;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket};
use tokio_rustls::TlsAcceptor;

use super::*;
use crate::rpc::mock::{Requests, closed_addr, http_reply, serve_http};

const LIMITS: Limits = Limits { stall: Duration::from_secs(5), total: Duration::from_secs(5) };

/// 每来一个连接就交给 `handle` 的 TCP 服务器。
async fn raw<F, R>(handle: F) -> SocketAddr
where
    F: Fn(TcpStream) -> R + Send + 'static,
    R: Future<Output = ()> + Send + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            tokio::spawn(handle(socket));
        }
    });
    address
}

async fn replying(reply: Vec<u8>) -> (SocketAddr, Requests) {
    serve_http(move |_, _| reply.clone()).await
}

fn moved(location: &str) -> Vec<u8> {
    format!("HTTP/1.1 302 Found\r\nLocation: {location}\r\nContent-Length: 0\r\n\r\n").into()
}

async fn read_head(socket: &mut (impl AsyncRead + Unpin)) -> String {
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

/// 扮演 SOCKS5 代理走完握手（`login` 为用户名口令包的长度，0 表示不认证）；返回（登录包，连接请求）。
async fn socks_accept(socket: &mut TcpStream, login: usize) -> (Vec<u8>, Vec<u8>) {
    let (greeting, chosen): (&[u8], &[u8]) =
        if login == 0 { (&[5, 1, 0], &[5, 0]) } else { (&[5, 2, 0, 2], &[5, 2]) };
    assert_eq!(take(socket, greeting.len()).await, greeting);
    socket.write_all(chosen).await.unwrap();
    let login = take(socket, login).await;
    if !login.is_empty() {
        socket.write_all(&[1, 0]).await.unwrap();
    }
    let mut request = take(socket, 5).await;
    let rest = if request[3] == 1 { 3 } else { usize::from(request[4]) };
    request.extend(take(socket, rest + 2).await);
    socket.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
    (login, request)
}

fn direct() -> Fetcher {
    Fetcher::new(None, Local::default()).unwrap()
}

async fn fetch(fetcher: &Fetcher, url: &str, limits: Limits) -> Result<String, FetchError> {
    let body = fetcher.get(url, &[], limits, true).await?.read_to_end(usize::MAX, "").await?;
    Ok(String::from_utf8(body).unwrap())
}

#[test]
fn host_header_schemes_and_redirect_statuses() {
    for (url, host) in [
        ("http://files.example/x", "files.example"),
        ("http://files.example:80/x", "files.example"),
        ("https://files.example:443/x", "files.example"),
        ("http://files.example:443/x", "files.example:443"),
    ] {
        let request = Target::parse(url).unwrap().request(&[], None, None).unwrap();
        assert_eq!(request.headers()[HOST], host, "{url}");
    }
    for odd in ["ftp://files.example/x", "files.example/x", "/x", "http://", "http:///x"] {
        assert!(Target::parse(odd).is_err(), "{odd}");
    }
    let base = Target::parse("http://files.example/a").unwrap();
    for status in [301, 303, 307, 308] {
        let moved = Response::builder().status(status).header(LOCATION, "/b").body(()).unwrap();
        assert_eq!(base.redirected(&moved).unwrap().uri.path(), "/b");
    }
    assert!(base.redirected(&Response::builder().status(302).body(()).unwrap()).is_none());

    // Location 不完整时接在现在的地址上；换了协议的、不是 http 的不跟随
    let base = Target::parse("http://files.example:81/a/b?q=1").unwrap();
    for (location, next) in [
        ("http://other.example/c", Some("http://other.example/c")),
        ("//other.example/c?x", Some("http://other.example/c?x")),
        ("/c?x=1#top", Some("http://files.example:81/c?x=1")),
        ("c", Some("http://files.example:81/a/c")),
        ("c/d?y=http://z/", Some("http://files.example:81/a/c/d?y=http://z/")),
        ("./c/../d/", Some("http://files.example:81/a/d/")),
        ("../c", Some("http://files.example:81/c")),
        ("../../../c/.", Some("http://files.example:81/c/")),
        ("..", Some("http://files.example:81/")),
        ("?z=3", Some("http://files.example:81/a/b?z=3")),
        ("#top", Some("http://files.example:81/a/b?q=1")),
        ("https://files.example/c", None),
        ("//", None),
        ("mailto:someone@files.example", None),
        ("c d", None),
    ] {
        let moved = Response::builder().status(302).header(LOCATION, location).body(()).unwrap();
        let followed = base.redirected(&moved).map(|next| next.uri.to_string());
        assert_eq!(followed.as_deref(), next, "{location}");
    }
}

#[tokio::test]
async fn requests_redirects_pages_and_refusals() {
    let (server, requests) = serve_http(|head, address| match head.split(' ').nth(1).unwrap() {
        "/h?x=1" | "/form" => http_reply(200, "hello"),
        "/plain" => b"HTTP/1.1 200 OK\r\n\r\nhello".to_vec(),
        "/short" => b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf".to_vec(),
        "/chunked" => b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nTrailer: X-End\r\n\r\n\
              5\r\nhello\r\n6\r\n world\r\n0\r\nX-End: ok\r\n\r\n"
            .to_vec(),
        "/big" => http_reply(200, vec![b'x'; MAX_PAGE + 1]),
        "/a" => moved("/b?x=1"),
        "/b?x=1" => moved(&format!("http://{address}/c")),
        "/c" => http_reply(200, "there"),
        "/cross" => moved("https://127.0.0.1:1/elsewhere"),
        "/bad1" => moved("http://a b/"),
        "/bad2" => moved("/a b"),
        "/bad3" => b"HTTP/1.1 302 Found\r\nLocation: /\xff\r\nContent-Length: 0\r\n\r\n".to_vec(),
        "/closed" => Vec::new(),
        "/loop" => moved("/loop"),
        _ => http_reply(404, ""),
    })
    .await;
    let url = |path| format!("http://{server}{path}");
    let incoming = direct().get(&url("/h?x=1"), &[("Hath-Request", "1-abc")], LIMITS, true).await;
    let incoming = incoming.unwrap();
    assert_eq!(incoming.length(), 5);
    assert_eq!(incoming.read_to_end(5, "").await.unwrap(), b"hello");
    assert_eq!(fetch(&direct(), &url("/a"), LIMITS).await.unwrap(), "there");
    for (path, reason, status) in [
        ("/plain", "the remote host did not send Content-Length", None),
        ("/missing", "the remote host answered 404 Not Found", Some(404)),
        ("/loop", "the remote host redirected too many times", None),
    ] {
        let error = fetch(&direct(), &url(path), LIMITS).await.unwrap_err();
        assert_eq!((error.to_string().as_str(), error.status()), (reason, status));
    }
    // 跨协议的、Location 读不懂的重定向都不跟随
    for path in ["/cross", "/bad1", "/bad2", "/bad3"] {
        assert_eq!(fetch(&direct(), &url(path), LIMITS).await.unwrap_err().status(), Some(302));
    }
    let error = fetch(&direct(), &url("/short"), LIMITS).await.unwrap_err().to_string();
    assert!(error.contains(": "), "{error}");
    assert!(fetch(&direct(), &url("/closed"), LIMITS).await.is_err());
    assert!(direct().get(&url("/"), &[("Bad", "a\nb")], LIMITS, true).await.is_err());
    let error = fetch(&direct(), "ftp://files.example/", LIMITS).await.unwrap_err();
    assert_eq!(error.to_string(), "only http and https addresses can be fetched");
    let error = fetch(&direct(), &format!("http://{}/", closed_addr()), LIMITS).await.unwrap_err();
    assert!(error.to_string().contains("refused") && error.status().is_none(), "{error}");

    // 网页：不要求 Content-Length，不跟随重定向，有大小上限
    let page = |path, form| async move {
        direct().page(&url(path), &[("Cookie", "a=1")], form, LIMITS, true).await
    };
    assert_eq!(page("/plain", None).await.unwrap(), "hello");
    assert_eq!(page("/chunked", None).await.unwrap(), "hello world");
    assert_eq!(page("/form", Some("f_port=4443&f_name=a+b")).await.unwrap(), "hello");
    assert_eq!(page("/a", None).await.unwrap_err().status(), Some(302));
    assert_eq!(page("/big", None).await.unwrap_err().to_string(), "the page is too large");

    let requests = requests.lock();
    let asked: Vec<_> = requests.iter().map(|head| head.split(' ').nth(1).unwrap()).collect();
    assert_eq!(asked[1..4], ["/a", "/b?x=1", "/c"]);
    assert_eq!(asked.iter().filter(|&&path| path == "/loop").count(), 21);
    let agent = "User-Agent: Hentai@Home 1.6.6\r\nAccept: */*\r\nConnection: close\r\n";
    let get =
        format!("GET /h?x=1 HTTP/1.1\r\nHost: {server}\r\n{agent}Hath-Request: 1-abc\r\n\r\n");
    assert_eq!(requests[0], get);
    let post = format!(
        "POST /form HTTP/1.1\r\nHost: {server}\r\n{agent}\
         Content-Type: application/x-www-form-urlencoded\r\nCookie: a=1\r\n\
         Content-Length: 22\r\n\r\nf_port=4443&f_name=a+b"
    );
    assert!(requests.contains(&post), "{requests:?}");
    let error = Fetcher::new(Some("ftp://127.0.0.1:21"), Local::default()).err().unwrap();
    assert_eq!(error.to_string(), "the proxy address is not understood");
}

#[tokio::test(start_paused = true)]
async fn slow_hosts_are_given_up_on() {
    let half = b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhalf";
    // （对端先发的内容，首包等待，总时限，放弃的原因）
    for (said, stall, total, reason) in [
        (&b""[..], 200, 20_000, "the remote host did not answer in time"),
        (b"", 5_000, 200, "the request took too long"),
        (half, 200, 20_000, "the remote host stopped sending"),
        (half, 5_000, 200, "the download took too long"),
    ] {
        let server = raw(move |mut socket| async move {
            socket.write_all(said).await.unwrap();
            std::future::pending::<()>().await;
        })
        .await;
        let (stall, total) = (Duration::from_millis(stall), Duration::from_millis(total));
        let error = fetch(&direct(), &format!("http://{server}/"), Limits { stall, total }).await;
        assert_eq!(error.unwrap_err().to_string(), reason);
    }
}

#[tokio::test]
async fn http_proxy_forwarding_bypass_and_fallback() {
    let (proxy, proxied) = replying(http_reply(200, "proxied")).await;
    let (server, direct_requests) = replying(http_reply(200, "direct")).await;
    let fetcher = Fetcher::new(Some(&format!("http://user:pass@{proxy}")), Local::default());
    let fetcher = fetcher.unwrap();
    assert_eq!(fetch(&fetcher, "http://files.example/x?y=2", LIMITS).await.unwrap(), "proxied");
    let head = proxied.lock()[0].clone();
    assert!(head.starts_with("GET http://files.example/x?y=2 HTTP/1.1\r\nHost: files.example\r\n"));
    assert!(head.contains("\r\nProxy-Authorization: Basic dXNlcjpwYXNz\r\n"), "{head}");

    // 调用方不要求走代理时直连；代理不可达或拒绝握手时回退直连，并记一条警告
    let _logs =
        tracing::subscriber::set_default(tracing_subscriber::fmt().with_writer(io::sink).finish());
    let url = format!("http://{server}/x");
    let body = fetcher.get(&url, &[], LIMITS, false).await.unwrap().read_to_end(9, "").await;
    assert_eq!(body.unwrap(), b"direct");
    let unwilling = raw(|mut socket| async move {
        take(&mut socket, 3).await;
        socket.write_all(&[5, 0xff]).await.unwrap();
    })
    .await;
    for proxy in [format!("http://{}", closed_addr()), format!("socks5://{unwilling}")] {
        let fetcher = Fetcher::new(Some(&proxy), Local::default()).unwrap();
        assert_eq!(fetch(&fetcher, &url, LIMITS).await.unwrap(), "direct");
    }
    assert!(direct_requests.lock().iter().all(|head| head.starts_with("GET /x HTTP/1.1\r\n")));
    let fetcher = Fetcher::new(Some(&format!("http://{unwilling}")), Local::default()).unwrap();
    let error = fetch(&fetcher, &format!("https://{}/", closed_addr()), LIMITS).await.unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");

    // 代理答了 HTTP 错误就不回退
    let (gateway, _) = replying(http_reply(502, "")).await;
    let fetcher = Fetcher::new(Some(&format!("http://{gateway}")), Local::default()).unwrap();
    assert_eq!(fetch(&fetcher, &url, LIMITS).await.unwrap_err().status(), Some(502));
    assert_eq!(direct_requests.lock().len(), 3);
}

#[tokio::test]
async fn socks5_proxy_resolution_and_auth() {
    let named = [&[5, 1, 0, 3, 13][..], b"files.example", &[0x1f, 0x90]].concat();
    let numbered = vec![5, 1, 0, 1, 192, 0, 2, 1, 0x1f, 0x90];
    for (proxy, url, login, request) in [
        ("socks5h://", "http://files.example:8080/x", &b""[..], named),
        ("socks5://user:p%40ss@", "http://192.0.2.1:8080/x", b"\x01\x04user\x04p@ss", numbered),
    ] {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let serving = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            let handshake = socks_accept(&mut socket, login.len()).await;
            let head = read_head(&mut socket).await;
            socket.write_all(&http_reply(200, "socks")).await.unwrap();
            (handshake, head)
        });
        let fetcher = Fetcher::new(Some(&format!("{proxy}{address}")), Local::default()).unwrap();
        assert_eq!(fetch(&fetcher, url, LIMITS).await.unwrap(), "socks");
        let (handshake, head) = serving.await.unwrap();
        assert_eq!(handshake, (login.to_vec(), request));
        assert!(head.starts_with("GET /x HTTP/1.1\r\n"), "{head}");
    }
}

/// 一个 TLS 服务器，`via` 为它先扮演的代理种类（`None` 即直连）；返回地址和收到的请求头。
async fn serve_tls(acceptor: TlsAcceptor, via: Option<Kind>) -> (SocketAddr, Requests) {
    let heads = Requests::default();
    let seen = heads.clone();
    let address = raw(move |mut socket| {
        let (acceptor, seen) = (acceptor.clone(), seen.clone());
        async move {
            match via {
                Some(Kind::Http) => {
                    let head = read_head(&mut socket).await;
                    seen.lock().push(head);
                    let established = b"HTTP/1.1 200 Connection established\r\n\r\n";
                    socket.write_all(established).await.unwrap();
                }
                Some(Kind::Socks) => drop(socks_accept(&mut socket, 0).await),
                None => {}
            }
            if let Ok(mut secured) = acceptor.accept(socket).await {
                let head = read_head(&mut secured).await;
                seen.lock().push(head);
                secured.write_all(&http_reply(200, "secret")).await.unwrap();
                secured.shutdown().await.unwrap();
            }
        }
    })
    .await;
    (address, heads)
}

#[tokio::test]
async fn https_direct_tunnel_socks_and_unknown_issuer() {
    let issued = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()]).unwrap();
    let cert = issued.cert.der().clone();
    let key = PrivatePkcs8KeyDer::from(issued.signing_key.serialize_der());
    let mut roots = RootCertStore::empty();
    roots.add(cert.clone()).unwrap();
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let config = ServerConfig::builder_with_provider(provider)
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert], key.into())
        .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let trusting = |proxy: String| {
        let proxy = Some(proxy.as_str()).filter(|proxy| !proxy.is_empty());
        Fetcher::trusting(roots.clone(), proxy, Local::default()).unwrap()
    };

    let (server, heads) = serve_tls(acceptor.clone(), None).await;
    let url = format!("https://localhost:{}/x", server.port());
    assert_eq!(fetch(&trusting(String::new()), &url, LIMITS).await.unwrap(), "secret");
    let host = format!("GET /x HTTP/1.1\r\nHost: localhost:{}\r\n", server.port());
    assert!(heads.lock()[0].starts_with(&host));

    let (tunnel, heads) = serve_tls(acceptor.clone(), Some(Kind::Http)).await;
    let fetcher = trusting(format!("http://user:pass@{tunnel}"));
    assert_eq!(fetch(&fetcher, "https://localhost:8443/x", LIMITS).await.unwrap(), "secret");
    let connect = "CONNECT localhost:8443 HTTP/1.1\r\nHost: localhost:8443\r\n\
                   Proxy-Authorization: Basic dXNlcjpwYXNz\r\n\r\n";
    assert_eq!(heads.lock()[0], connect);
    // 代理的口令不进隧道
    assert!(!heads.lock()[1].contains("Proxy-Authorization"));

    let (socks, _) = serve_tls(acceptor, Some(Kind::Socks)).await;
    let fetcher = trusting(format!("socks5h://{socks}"));
    assert_eq!(fetch(&fetcher, "https://localhost:8443/x", LIMITS).await.unwrap(), "secret");

    let error = fetch(&direct(), &url, LIMITS).await.unwrap_err();
    assert!(error.to_string().contains("UnknownIssuer"), "{error}");
}

#[tokio::test]
async fn connections_carry_the_local_settings() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let local = Local {
        address: Some(Ipv4Addr::LOCALHOST),
        interface: Some("lo"),
        dscp: 12,
        ..Local::default()
    };
    let fetcher = Fetcher::new(Some(&format!("http://127.0.0.1:{port}")), local).unwrap();
    let tos = |stream: TcpStream| {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).tos_v4().unwrap()
    };
    let here = Target::parse(&format!("http://127.0.0.1:{port}/x")).unwrap();
    assert_eq!(tos(fetcher.reach(&here, None).await.unwrap()), 48);
    let elsewhere = Target::parse("http://files.example/x").unwrap();
    assert_eq!(tos(fetcher.reach(&elsewhere, fetcher.proxy.as_ref()).await.unwrap()), 48);
    let away = Local { address: Some(Ipv4Addr::new(192, 0, 2, 1)), ..Local::default() };
    for nowhere in [Local { interface: Some("no-such-nic0"), ..local }, away] {
        assert!(dial::dial("127.0.0.1", port, nowhere).await.is_err());
    }

    tokio::time::pause();
    let never = std::future::pending::<io::Result<()>>();
    let error = within(Instant::now() + Duration::from_millis(5), never).await.unwrap_err();
    assert!(error.unreached && error.to_string() == "connecting took too long");
}
