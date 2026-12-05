//! E-Hentai 网站上本客户端的 H@H 设置页：读出上面登记的端口，把它改成另一个；以及看网站够不够
//! 得着。

mod error;
mod form;
mod page;

pub(crate) use error::SiteError;
pub(crate) use page::{Account, SITE, SettingsPage, reach};

#[cfg(test)]
mod tests;
