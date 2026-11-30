//! 与网站的往来：带着账号的 cookie 读设置页，把改过端口的表单提交回去；不带 cookie 看网站够不够
//! 得着。

use std::sync::Arc;
use std::time::Duration;

use hath_fetch::{Fetcher, Limits};

use crate::error::SiteError;
use crate::form::Form;

/// 网站的地址。
pub const SITE: &str = "https://e-hentai.org";

/// 看一回、读一回、交一回各自的时限。
const LIMITS: Limits = Limits { stall: Duration::from_secs(15), total: Duration::from_secs(30) };

/// 看网站够不够得着：不带 cookie 要一下 H@H 的那一页。网站答了就算数：没有登录的，它让去登录页，
/// 那也是答了。没连上，或者答的是出了错（4xx、5xx），才是够不着。
pub async fn reach(fetcher: &Fetcher, site: &str) -> Result<(), SiteError> {
    let url = format!("{site}/hentaiathome.php");
    match fetcher.page(&url, &[], None, LIMITS, true).await {
        Err(error) if !matches!(error.status(), Some(300..=399)) => Err(SiteError::Fetch(error)),
        _ => Ok(()),
    }
}

/// 网站的账号：登录之后浏览器里存着的两个 cookie，ipb_member_id 和 ipb_pass_hash。
pub struct Account {
    cookie: String,
}

impl Account {
    /// member_id 得全是数字，pass_hash 得全是字母和数字，不然是 None：别的字符放进 Cookie 头
    /// 里，会被读成另一个 cookie。
    pub fn new(member_id: &str, pass_hash: &str) -> Option<Self> {
        let digits = !member_id.is_empty() && member_id.bytes().all(|byte| byte.is_ascii_digit());
        let plain =
            !pass_hash.is_empty() && pass_hash.bytes().all(|byte| byte.is_ascii_alphanumeric());
        let cookie = format!("ipb_member_id={member_id}; ipb_pass_hash={pass_hash}");
        (digits && plain).then_some(Self { cookie })
    }
}

/// 一个客户端的设置页。
pub struct SettingsPage {
    fetcher: Arc<Fetcher>,
    url: String,
    cookie: String,
}

impl SettingsPage {
    /// site 是网站的地址，平常就是 [`SITE`]；client_id 说的是哪一个客户端。
    pub fn new(fetcher: Arc<Fetcher>, site: &str, account: Account, client_id: u32) -> Self {
        let url = format!("{site}/hentaiathome.php?cid={client_id}&act=settings");
        Self { fetcher, url, cookie: account.cookie }
    }

    /// 读设置页上的表单。
    pub async fn read(&self) -> Result<Form, SiteError> {
        Form::parse(&self.exchange(None).await?)
    }

    /// 把 form 里的端口换成 port 提交回去，别的项原样。网站收下了不等于改成了：改成没有，要
    /// 再读一遍才知道。
    pub async fn submit(&self, form: &Form, port: u16) -> Result<(), SiteError> {
        if form.locked() {
            return Err(SiteError::Locked);
        }
        self.exchange(Some(&form.with_port(port))).await.map(drop)
    }

    /// 取设置页；form 不是 None 时把它提交过去。
    async fn exchange(&self, form: Option<&str>) -> Result<String, SiteError> {
        let headers = [("Cookie", self.cookie.as_str())];
        // 有图片代理就经它去：直接连不上网站的地方，多半就是靠它出门的
        let page = self.fetcher.page(&self.url, &headers, form, LIMITS, true).await;
        page.map_err(|error| match error.status() {
            Some(300..=399) => SiteError::Redirected,
            _ => SiteError::Fetch(error),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_account_takes_only_what_is_safe_in_a_cookie_header() {
        let account = Account::new("1234567", "0123456789abcdef0123456789ABCDEF").unwrap();
        assert_eq!(
            account.cookie,
            "ipb_member_id=1234567; ipb_pass_hash=0123456789abcdef0123456789ABCDEF"
        );

        for (member_id, pass_hash) in [
            ("", "abc"),
            ("123", ""),
            ("12a", "abc"),
            ("123", "abc; other=1"),
            ("123; other=1", "abc"),
            ("123", "abc\r\nX-Other: 1"),
            ("123", "a b"),
        ] {
            assert!(Account::new(member_id, pass_hash).is_none(), "{member_id:?} {pass_hash:?}");
        }
    }
}
