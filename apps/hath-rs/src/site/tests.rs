//! Integration tests for SettingsPage and reach against a local mock site server.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};

use crate::fetch::{Fetcher, Local};
use crate::rpc::mock::{ID, closed_addr, serve_http};
use crate::site::{Account, SettingsPage, SiteError, reach};

#[derive(Default)]
struct Site {
    port: u16,
    locked: bool,
    signed_out: bool,
    broken: bool,
    requests: Vec<String>,
}

impl Site {
    fn answer(&mut self, request: &str) -> Vec<u8> {
        self.requests.push(request.to_owned());
        if self.broken {
            return b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec();
        }
        if self.signed_out {
            return b"HTTP/1.1 302 Found\r\nLocation: /bounce_login.php?b=d&bt=1-11\r\nContent-Length: 0\r\n\r\n".to_vec();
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
        format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n{:x}\r\n{html}\r\n0\r\n\r\n",
            html.len()
        )
        .into_bytes()
    }
}

async fn serve(site: Site) -> (SocketAddr, Arc<Mutex<Site>>) {
    let site = Arc::new(Mutex::new(site));
    let s = site.clone();
    let (addr, _) = serve_http(move |req, _| s.lock().unwrap().answer(req)).await;
    (addr, site)
}

fn page_at(address: SocketAddr) -> SettingsPage {
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    let account = Account::new("7654321", "0123456789abcdef").unwrap();
    SettingsPage::new(fetcher, &format!("http://{address}"), account, ID)
}

const COOKIE: &str = "\r\nCookie: ipb_member_id=7654321; ipb_pass_hash=0123456789abcdef\r\n";

#[tokio::test]
async fn settings_page_read_submit_locked_and_errors() {
    let (addr, site) = serve(Site { port: 4443, ..Site::default() }).await;
    let page = page_at(addr);
    let form = page.read().await.unwrap();
    assert_eq!((form.port(), form.locked()), (4443, false));
    page.submit(&form, 50001).await.unwrap();
    assert_eq!(page.read().await.unwrap().port(), 50001);

    {
        let reqs = &site.lock().unwrap().requests;
        assert_eq!(reqs.len(), 3);
        assert!(reqs[0].starts_with("GET /hentaiathome.php?cid=12345&act=settings HTTP/1.1\r\n"));
        assert!(reqs[0].contains(COOKIE) && reqs[1].contains(COOKIE));
        assert!(reqs[1].starts_with("POST /hentaiathome.php?cid=12345&act=settings HTTP/1.1\r\n"));
        assert_eq!(
            reqs[1].split("\r\n\r\n").nth(1).unwrap(),
            "settings=1&f_cname=my+client&f_port=50001&f_enable_bwm=on&f_apply=Apply+Settings"
        );
    }

    let (addr, site) = serve(Site { port: 4443, locked: true, ..Site::default() }).await;
    let page = page_at(addr);
    let form = page.read().await.unwrap();
    assert!(form.locked());
    assert!(matches!(page.submit(&form, 50001).await, Err(SiteError::Locked)));
    assert_eq!(site.lock().unwrap().requests.len(), 1);

    let (addr, site) = serve(Site { signed_out: true, ..Site::default() }).await;
    assert!(matches!(page_at(addr).read().await, Err(SiteError::Redirected)));
    assert_eq!(site.lock().unwrap().requests.len(), 1);

    let err = page_at(closed_addr()).read().await.unwrap_err();
    assert!(matches!(err, SiteError::Fetch(_)) && err.to_string().contains("refused"));
}

#[tokio::test]
async fn reach_checks_redirects_and_failures() {
    let fetcher = Fetcher::new(None, Local::default()).unwrap();
    let (addr, site) = serve(Site { signed_out: true, ..Site::default() }).await;
    reach(&fetcher, &format!("http://{addr}")).await.unwrap();
    {
        let reqs = &site.lock().unwrap().requests;
        assert_eq!(reqs.len(), 1);
        assert!(
            reqs[0].starts_with("GET /hentaiathome.php HTTP/1.1\r\n")
                && !reqs[0].contains("Cookie")
        );
    }

    let (addr, _) = serve(Site::default()).await;
    reach(&fetcher, &format!("http://{addr}")).await.unwrap();

    let (addr, _) = serve(Site { broken: true, ..Site::default() }).await;
    let err = reach(&fetcher, &format!("http://{addr}")).await.unwrap_err();
    assert!(matches!(err, SiteError::Fetch(_)) && err.to_string().contains("503"));

    let err = reach(&fetcher, &format!("http://{}", closed_addr())).await.unwrap_err();
    assert!(err.to_string().contains("refused"));
}
