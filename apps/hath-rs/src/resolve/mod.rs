//! 纯 Rust 的 IPv4 域名解析（不经 glibc `getaddrinfo`）：读 `/etc/hosts` 和 `/etc/resolv.conf`，向后者列出的 DNS 服务器查询 A 记录。

mod lookup;
mod message;
mod system;

pub(crate) use lookup::lookup;
