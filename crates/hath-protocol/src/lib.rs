//! Hentai@Home 协议里不涉及 I/O 的部分：文件标识、签名、设置、入站请求和 RPC 答复的解析。
//!
//! 每一项都必须与官方 Java 客户端 1.6.6 (Build 181) 一致，由 tests/golden.rs 逐条对照。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

pub mod hvfile;
pub mod request;
pub mod rpc;
pub mod settings;
pub mod sign;

/// 上报给服务器的 build 号。服务器据此判断客户端能力，必须等于所兼容的官方版本。
pub const CLIENT_BUILD: u32 = 181;

/// 所兼容的官方客户端版本。
pub const CLIENT_VERSION: &str = "1.6.6";
