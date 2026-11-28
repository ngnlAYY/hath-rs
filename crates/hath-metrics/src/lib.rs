//! 运行中的各种读数，按 OpenMetrics 的格式给出去。名字和含义与 hath-rust 的 /metrics 一致。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod registry;

pub use registry::{Metrics, Readings};
