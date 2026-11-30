//! 向外发起的 HTTP 请求：上游的图片服务器、别的客户端的测速数据、画廊里的文件、RPC，还有网站上的网页。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod client;

pub use client::{FetchError, Fetcher, Incoming, Limits, Local};
