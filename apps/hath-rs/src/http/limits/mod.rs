//! 本机自己定的连接数与上行速度限制（0 表示不限，RPC 服务器和本地网络除外）。

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct LocalLimits {
    pub(crate) connections: u64,
    pub(crate) connections_per_address: u64,
    pub(crate) upload: u64,
    pub(crate) upload_per_connection: u64,
}
