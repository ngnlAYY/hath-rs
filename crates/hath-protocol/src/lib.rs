//! Hentai@Home 协议里不涉及 I/O 的部分：文件标识、签名、设置、入站请求和 RPC 答复的解析。
//!
//! 每一项都必须与官方 Java 客户端 1.6.6 (Build 181) 一致：签名差一个字节，服务器和访客就都不认。
//! tests/golden.rs 逐条对照 tests/golden/vectors.tsv，期望值是用官方客户端的真实代码算出来的；对照失败
//! 说明实现偏离了官方客户端，该改的是实现，不是期望值。生成向量的 Java 程序不在这个只有 Rust 的仓库里，
//! 要增补时从历史里取：`git show 60d7558:crates/hath-protocol/tests/golden/Golden.java`。

#![forbid(unsafe_code)]

pub mod hvfile;
pub mod request;
pub mod rpc;
pub mod settings;
pub mod sign;

/// 上报给服务器的 build 号。服务器据此判断客户端能力，必须等于所兼容的官方版本。
pub const CLIENT_BUILD: u32 = 181;

/// 所兼容的官方客户端版本。
pub const CLIENT_VERSION: &str = "1.6.6";
