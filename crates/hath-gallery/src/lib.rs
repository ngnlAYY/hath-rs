//! 画廊下载器：把用户在网站上排进队列的画廊下载到本地。对应官方客户端的 GalleryDownloader。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod downloader;
mod meta;

pub use downloader::Downloader;
