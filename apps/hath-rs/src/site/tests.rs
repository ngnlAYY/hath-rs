//! `SettingsPage` 对本地假网站的测试。

use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicU16, Ordering};

use crate::fetch::{Fetcher, Local};
use crate::rpc::mock::{ID, closed_addr, http_reply, param, serve_http};
use crate::site::{Account, SettingsPage, SiteError};

fn page_at(address: SocketAddr, client: u32) -> SettingsPage {
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    let account = Account::new("7654321", "0123456789abcdef").unwrap();
    SettingsPage::new(fetcher, &format!("http://{address}"), account, client)
}

#[tokio::test]
async fn settings_page_read_submit_locked_and_errors() {
    // 客户端 1 的端口锁着，客户端 2 的 Cookie 不被接受
    let port = Arc::new(AtomicU16::new(4443));
    let (site, requests) = serve_http(move |request, _| {
        let client = param(request, "cid");
        if client == "2" {
            return b"HTTP/1.1 302 Found\r\nLocation: /bounce_login.php\r\n\r\n".to_vec();
        }
        if let Some((_, sent)) = request.split_once("&f_port=") {
            port.store(sent.split('&').next().unwrap().parse().unwrap(), Ordering::Relaxed);
        }
        let disabled = if client == "1" { "disabled" } else { "" };
        http_reply(
            200,
            format!(
                r#"<form method="post"><input type="hidden" name="settings" value="1" />
<input type="text" name="f_cname" value="my client" /><input type="checkbox" name="f_bwm" checked />
<input type="text" name="f_port" value="{}" {disabled}/><input type="submit" name="f_apply" value="Apply" /></form>"#,
                port.load(Ordering::Relaxed)
            ),
        )
    })
    .await;
    let page = page_at(site, ID);
    let form = page.read().await.unwrap();
    assert_eq!((form.port(), form.locked()), (4443, false));
    page.submit(&form, 50001).await.unwrap();
    assert_eq!(page.read().await.unwrap().port(), 50001);
    {
        let requests = requests.lock();
        let cookie = "\r\nCookie: ipb_member_id=7654321; ipb_pass_hash=0123456789abcdef\r\n";
        let target = "/hentaiathome.php?cid=12345&act=settings HTTP/1.1\r\n";
        assert!(requests[0].starts_with(&format!("GET {target}")) && requests[0].contains(cookie));
        assert!(requests[1].starts_with(&format!("POST {target}")) && requests[1].contains(cookie));
        let sent = "\r\n\r\nsettings=1&f_cname=my+client&f_bwm=on&f_port=50001&f_apply=Apply";
        assert!(requests[1].ends_with(sent), "{}", requests[1]);
    }

    let locked = page_at(site, 1);
    let form = locked.read().await.unwrap();
    assert!(form.locked());
    let error = locked.submit(&form, 50001).await.unwrap_err().to_string();
    assert!(error.starts_with("the port is locked on the settings page"), "{error}");
    let error = page_at(site, 2).read().await.unwrap_err().to_string();
    assert!(error.ends_with("as it does when it does not accept the cookies"), "{error}");
    assert_eq!(requests.lock().len(), 5);

    let error = page_at(closed_addr(), ID).read().await.unwrap_err();
    assert!(matches!(error, SiteError::Fetch(_)) && error.to_string().contains("refused"));
}
