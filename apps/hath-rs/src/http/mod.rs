//! 对外提供文件的 HTTPS 服务，对应官方客户端的 HTTPServer、HTTPSession 和各个 HTTPResponseProcessor。

mod admission;
mod cert;
mod limits;
mod server;
mod throttle;

pub(crate) use limits::LocalLimits;
pub(crate) use server::{Context, MetricsAccess, Server, TEMP_FILE_PREFIX};

#[cfg(test)]
mod tests;
