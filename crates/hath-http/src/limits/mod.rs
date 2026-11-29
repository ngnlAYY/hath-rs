//! 本机自己定的限制：同时处理多少条连接，上行多快。与服务器给这个客户端定的那一套各算各的，
//! 一条连接两边都得过。

/// 本机自己定的限制；每一项都是 0 表示不限。RPC 服务器和本地网络里的对端不在其内。
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LocalLimits {
    /// 同时处理的连接最多这么多条。
    pub connections: u64,
    /// 同一个地址来的连接，同时处理的最多这么多条。
    pub connections_per_address: u64,
    /// 发出去的数据合起来每秒最多这么多字节。
    pub upload: u64,
    /// 每条连接上发出去的数据每秒最多这么多字节。
    pub upload_per_connection: u64,
}
