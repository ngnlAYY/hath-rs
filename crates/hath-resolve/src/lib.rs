//! 把主机名解析成 IPv4 地址，不经 C 库的 getaddrinfo：静态链接的程序里，glibc 的那一个要到运行时
//! 去加载机器上的 glibc。这里照 glibc 平常的规矩自己来：读 /etc/hosts 和 /etc/resolv.conf，向后者
//! 写的 DNS 服务器问 A 记录。DNS 只实现了用得到的那一点。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod exchange;
mod lookup;
mod message;
mod system;

pub use lookup::lookup;
