//! Hentai@Home 客户端的 Rust 重写。
//!
//! 协议行为以官方 Java 客户端 1.6.6 (Build 181) 为准；本项目由其源码衍生
//! (Copyright 2008-2026 E-Hentai.org)，同样以 GPL-3.0-or-later 发布。

pub mod cache;
pub mod cert;
pub mod cli;
pub mod hvfile;
pub mod login;
pub mod request;
pub mod rpc;
pub mod settings;
pub mod sign;

/// 上报给服务器的 build 号。服务器据此判断客户端能力，必须等于所兼容的官方版本。
pub const CLIENT_BUILD: u32 = 181;

/// 所兼容的官方客户端版本。
pub const CLIENT_VERSION: &str = "1.6.6";
