//! 网站够不着，设置页没读成、没改成的缘故。

use std::error::Error;
use std::fmt;

use hath_fetch::FetchError;

/// 网站够不着，设置页没读成、没改成的缘故。
#[derive(Debug)]
pub enum SiteError {
    /// 请求没有做成：没连上，或者网站拒绝了。
    Fetch(FetchError),
    /// 网站没有给出设置页，而是让去别处：不认账号的 cookie 时，它让去登录。
    Redirected,
    /// 页面上没有带端口那一栏的表单。
    NoForm,
    /// 端口那一栏里写的不是端口。
    NoPort,
    /// 表单里有这里不会照浏览器的样子送回去的东西；里面说的是哪一样。
    Unfamiliar(String),
    /// 端口那一栏锁着，改不了：服务器当这个客户端还在线的时候是这样。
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
