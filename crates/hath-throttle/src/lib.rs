//! 限速：几路传输共用的一个漏桶。上行和画廊下载各用一个，对应官方客户端的 HTTPBandwidthMonitor。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod bucket;

pub use bucket::Throttle;
