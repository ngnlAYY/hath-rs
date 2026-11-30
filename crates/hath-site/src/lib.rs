//! E-Hentai 网站上本客户端的 H@H 设置页：读出上面登记的端口，把它改成另一个；以及看网站够不够
//! 得着。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod error;
mod form;
mod page;

pub use error::SiteError;
pub use form::Form;
pub use page::{Account, SITE, SettingsPage, reach};
