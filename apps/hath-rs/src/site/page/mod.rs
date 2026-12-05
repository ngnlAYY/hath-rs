//! HTTP client wrapper for e-hentai.org reachability and settings-page form read/submit.

use std::sync::Arc;
use std::time::Duration;

use crate::fetch::{Fetcher, Limits};
use crate::site::error::SiteError;
use crate::site::form::Form;

pub(crate) const SITE: &str = "https://e-hentai.org";
const LIMITS: Limits = Limits { stall: Duration::from_secs(15), total: Duration::from_secs(30) };

pub(crate) async fn reach(fetcher: &Fetcher, site: &str) -> Result<(), SiteError> {
    let url = format!("{site}/hentaiathome.php");
    match fetcher.page(&url, &[], None, LIMITS, true).await {
        Err(error) if !matches!(error.status(), Some(300..=399)) => Err(SiteError::Fetch(error)),
        _ => Ok(()),
    }
}

pub(crate) struct Account {
    cookie: String,
}

impl Account {
    pub(crate) fn new(member_id: &str, pass_hash: &str) -> Option<Self> {
        let digits = !member_id.is_empty() && member_id.bytes().all(|b| b.is_ascii_digit());
        let plain = !pass_hash.is_empty() && pass_hash.bytes().all(|b| b.is_ascii_alphanumeric());
        let cookie = format!("ipb_member_id={member_id}; ipb_pass_hash={pass_hash}");
        (digits && plain).then_some(Self { cookie })
    }
}

pub(crate) struct SettingsPage {
    fetcher: Arc<Fetcher>,
    url: String,
    cookie: String,
}

impl SettingsPage {
    pub(crate) fn new(fetcher: Arc<Fetcher>, site: &str, account: Account, client_id: u32) -> Self {
        let url = format!("{site}/hentaiathome.php?cid={client_id}&act=settings");
        Self { fetcher, url, cookie: account.cookie }
    }

    pub(crate) async fn read(&self) -> Result<Form, SiteError> {
        Form::parse(&self.exchange(None).await?)
    }

    pub(crate) async fn submit(&self, form: &Form, port: u16) -> Result<(), SiteError> {
        if form.locked() {
            return Err(SiteError::Locked);
        }
        self.exchange(Some(&form.with_port(port))).await.map(drop)
    }

    async fn exchange(&self, form: Option<&str>) -> Result<String, SiteError> {
        let headers = [("Cookie", self.cookie.as_str())];
        self.fetcher.page(&self.url, &headers, form, LIMITS, true).await.map_err(
            |error| match error.status() {
                Some(300..=399) => SiteError::Redirected,
                _ => SiteError::Fetch(error),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn account_validates_cookie_components() {
        let account = Account::new("1234567", "0123456789abcdef0123456789ABCDEF").unwrap();
        assert_eq!(
            account.cookie,
            "ipb_member_id=1234567; ipb_pass_hash=0123456789abcdef0123456789ABCDEF"
        );
        for (id, hash) in [
            ("", "abc"),
            ("123", ""),
            ("12a", "abc"),
            ("123", "abc; other=1"),
            ("123; other=1", "abc"),
            ("123", "abc\r\nX-Other: 1"),
            ("123", "a b"),
        ] {
            assert!(Account::new(id, hash).is_none());
        }
    }
}
