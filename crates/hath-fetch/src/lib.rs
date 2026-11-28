//! 向外发起的 HTTP 请求：上游的图片服务器、别的客户端的测速数据、画廊里的文件，还有 RPC。

mod client;

pub use client::{FetchError, Fetcher, Incoming, Limits, Local};
