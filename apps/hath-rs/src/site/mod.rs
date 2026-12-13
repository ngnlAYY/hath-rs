//! E-Hentai 网站上本客户端的 H@H 设置页：读出上面登记的端口，把它改成另一个；以及看网站够不够
//! 得着。

mod form;

use std::error::Error;
use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use self::form::Form;
use crate::fetch::{FetchError, Fetcher, Limits};

pub(crate) const SITE: &str = "https://e-hentai.org";
const LIMITS: Limits = Limits { stall: Duration::from_secs(15), total: Duration::from_secs(30) };

#[derive(Debug)]
pub(crate) enum SiteError {
    Fetch(FetchError),
    Redirected,
    NoForm,
    NoPort,
    Unfamiliar(String),
    Locked,
}

impl fmt::Display for SiteError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Fetch(error) => write!(f, "{error}"),
            Self::Redirected => f.write_str(
                "the site sent the request elsewhere instead of answering it, as it does when it does not accept the cookies",
            ),
            Self::NoForm => f.write_str("the page has no settings form for this client"),
            Self::NoPort => f.write_str("the port on the settings page cannot be read"),
            Self::Unfamiliar(what) => write!(
                f,
                "the settings form is not one this client knows how to send back: it has {what}"
            ),
            Self::Locked => f.write_str(
                "the port is locked on the settings page, as it is while the server has the client as running",
            ),
        }
    }
}

impl Error for SiteError {}

/// 看网站够不够得着：答了重定向也算够得着。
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
        (digits && plain).then(|| Self {
            cookie: format!("ipb_member_id={member_id}; ipb_pass_hash={pass_hash}"),
        })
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
mod tests;
