//! SettingsPage 和 reach 面对本机上的假网站时的行为。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use hath_fetch::{Fetcher, Local};
use hath_site::{Account, SettingsPage, SiteError, reach};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

/// 假网站眼下的样子，和它收到过的请求。
#[derive(Default)]
struct Site {
    /// 设置页上登记的端口。
    port: u16,
    /// 端口那一栏锁着。
    locked: bool,
    /// 不认 cookie：让去登录。
    signed_out: bool,
    /// 出了毛病：什么都答 503。
    broken: bool,
    /// 收到的请求，请求头连着正文。
    requests: Vec<String>,
}

impl Site {
    /// 对一个请求的答复。同真实的网站一样，网页不声明长度，分块发；提交上来的端口记下来。
    fn answer(&mut self, request: &str) -> String {
        self.requests.push(request.to_owned());
        if self.broken {
            return "HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_owned();
        }
        if self.signed_out {
            return "HTTP/1.1 302 Found\r\nLocation: /bounce_login.php?b=d&bt=1-11\r\n\
                    Content-Length: 0\r\n\r\n"
                .to_owned();
        }
        if request.starts_with("POST ")
            && let Some((_, port)) = request.split_once("&f_port=")
        {
            self.port = port.split('&').next().unwrap().parse().unwrap();
        }
        let disabled = if self.locked { r#" disabled="disabled""# } else { "" };
        let html = format!(
            r#"<html><body><form method="post"><input type="hidden" name="settings" value="1" />
<input type="text" name="f_cname" value="my client" />
<input type="text" name="f_port" value="{}" size="5"{disabled} />
<input type="checkbox" name="f_enable_bwm" checked="checked" />
<input type="checkbox" name="f_disable_logging" />
<input type="submit" name="f_apply" value="Apply Settings" /></form></body></html>"#,
            self.port
        );
        let length = html.len();
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{length:x}\r\n{html}\r\n0\r\n\r\n"
        )
    }
}

/// 起一台假网站，返回它的地址和它自己。
async fn serve(site: Site) -> (SocketAddr, Arc<Mutex<Site>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let site = Arc::new(Mutex::new(site));
    let served = site.clone();
    tokio::spawn(async move {
        loop {
            let (mut socket, _) = listener.accept().await.unwrap();
            let mut request = Vec::new();
            while !request.ends_with(b"\r\n\r\n") {
                request.push(socket.read_u8().await.unwrap());
            }
            let mut request = String::from_utf8(request).unwrap();
            let length = request
                .split("\r\nContent-Length: ")
                .nth(1)
                .map_or(0, |rest| rest.split("\r\n").next().unwrap().parse().unwrap());
            let mut body = vec![0; length];
            socket.read_exact(&mut body).await.unwrap();
            request.push_str(&String::from_utf8(body).unwrap());
            let answer = served.lock().unwrap().answer(&request);
            socket.write_all(answer.as_bytes()).await.unwrap();
        }
    });
    (address, site)
}

/// 客户端 12345 在 address 那台网站上的设置页。
fn page_at(address: SocketAddr) -> SettingsPage {
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    let account = Account::new("7654321", "0123456789abcdef").unwrap();
    SettingsPage::new(fetcher, &format!("http://{address}"), account, 12345)
}

const COOKIE: &str = "\r\nCookie: ipb_member_id=7654321; ipb_pass_hash=0123456789abcdef\r\n";

#[tokio::test]
async fn the_page_of_the_client_is_asked_for_with_the_cookies_of_the_account() {
    let (address, site) = serve(Site { port: 4443, ..Site::default() }).await;

    let form = page_at(address).read().await.unwrap();

    assert_eq!(form.port(), 4443);
    assert!(!form.locked());
    let requests = &site.lock().unwrap().requests;
    assert_eq!(requests.len(), 1);
    assert!(
        requests[0].starts_with("GET /hentaiathome.php?cid=12345&act=settings HTTP/1.1\r\n"),
        "{}",
        requests[0]
    );
    assert!(requests[0].contains(COOKIE), "{}", requests[0]);
}

#[tokio::test]
async fn the_port_is_changed_by_sending_the_whole_form_back() {
    let (address, site) = serve(Site { port: 4443, ..Site::default() }).await;
    let page = page_at(address);

    let form = page.read().await.unwrap();
    page.submit(&form, 50001).await.unwrap();

    assert_eq!(page.read().await.unwrap().port(), 50001);
    let requests = &site.lock().unwrap().requests;
    assert_eq!(requests.len(), 3);
    assert!(
        requests[1].starts_with("POST /hentaiathome.php?cid=12345&act=settings HTTP/1.1\r\n"),
        "{}",
        requests[1]
    );
    assert!(requests[1].contains(COOKIE), "{}", requests[1]);
    let sent = requests[1].split("\r\n\r\n").nth(1).unwrap();
    assert_eq!(
        sent,
        "settings=1&f_cname=my+client&f_port=50001&f_enable_bwm=on&f_apply=Apply+Settings"
    );
}

#[tokio::test]
async fn a_port_that_is_locked_is_not_sent() {
    let (address, site) = serve(Site { port: 4443, locked: true, ..Site::default() }).await;
    let page = page_at(address);

    let form = page.read().await.unwrap();
    assert_eq!(form.port(), 4443);
    assert!(form.locked());

    // 锁着的那一栏浏览器不提交：交上去的表单里就没有端口了
    assert!(matches!(page.submit(&form, 50001).await, Err(SiteError::Locked)));
    assert_eq!(site.lock().unwrap().requests.len(), 1);
}

#[tokio::test]
async fn cookies_that_the_site_does_not_accept_are_told_apart() {
    let (address, site) = serve(Site { signed_out: true, ..Site::default() }).await;

    let error = page_at(address).read().await.unwrap_err();

    assert!(matches!(error, SiteError::Redirected), "{error}");
    // 没有跟到登录页去：cookie 只交给设置页
    assert_eq!(site.lock().unwrap().requests.len(), 1);
}

#[tokio::test]
async fn a_site_that_cannot_be_reached_is_reported() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);

    let error = page_at(address).read().await.unwrap_err();

    assert!(matches!(error, SiteError::Fetch(_)), "{error}");
    assert!(error.to_string().contains("refused"), "{error}");
}

#[tokio::test]
async fn a_site_that_answers_can_be_reached_and_is_asked_without_cookies() {
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    // 没有登录的，真实的网站让去登录页：那也是答了
    let (address, site) = serve(Site { signed_out: true, ..Site::default() }).await;

    reach(&fetcher, &format!("http://{address}")).await.unwrap();

    {
        let requests = &site.lock().unwrap().requests;
        assert_eq!(requests.len(), 1);
        assert!(requests[0].starts_with("GET /hentaiathome.php HTTP/1.1\r\n"), "{}", requests[0]);
        assert!(!requests[0].contains("Cookie"), "{}", requests[0]);
    }

    let (address, _) = serve(Site::default()).await;
    reach(&fetcher, &format!("http://{address}")).await.unwrap();
}

#[tokio::test]
async fn a_site_that_answers_with_an_error_or_not_at_all_cannot_be_reached() {
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let (address, _) = serve(Site { broken: true, ..Site::default() }).await;

    let error = reach(&fetcher, &format!("http://{address}")).await.unwrap_err();

    assert!(matches!(error, SiteError::Fetch(_)), "{error}");
    assert!(error.to_string().contains("503"), "{error}");

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    drop(listener);
    let error = reach(&fetcher, &format!("http://{address}")).await.unwrap_err();
    assert!(error.to_string().contains("refused"), "{error}");
}
