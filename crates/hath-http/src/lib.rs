//! 对外提供文件的 HTTPS 服务，对应官方客户端的 HTTPServer、HTTPSession 和各个 HTTPResponseProcessor。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod admission;
mod cert;
mod limits;
mod server;
mod throttle;

pub use limits::LocalLimits;
pub use server::{Context, MetricsAccess, Server, TEMP_FILE_PREFIX, X25519MlKem768};
