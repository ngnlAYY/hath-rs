//! 向外发起的下载：上游的图片服务器、别的客户端的测速数据、画廊里的文件。

mod client;

pub use client::{FetchError, Fetcher, Incoming};
