//! 纯 Rust 的 IPv4 域名解析（不经 glibc `getaddrinfo`）：先看 `/etc/hosts`，再向 `--dns` 指名的服务器（缺省是 Google 的）
//! 或 `/etc/resolv.conf` 列出的服务器查询 A 记录。

mod dns;
mod lookup;
mod message;
mod system;

pub(crate) use dns::Dns;
pub(crate) use lookup::lookup;
