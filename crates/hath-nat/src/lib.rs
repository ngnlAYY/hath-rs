//! 不靠中转服务器，让 NAT 后面的机器接受从公网连进来的 TCP 连接。两样办法，可以合着用：
//!
//! - 打洞（[`Hole`]），对付完全锥形的 NAT（NAT1）。做法与 Natter 相同：在同一个本地端口上
//!   既监听又向外连。向外的那条连接让 NAT 建立映射，完全锥形的 NAT 会把发到映射地址的连接
//!   不问来源地转进来；那条连接活着，映射就一直在。映射出来的公网地址向 STUN 服务器打听。
//! - 请路由器转发端口（[`Forward`]），用 NAT-PMP 或者 UPnP。路由器自己有公网地址时，单靠它
//!   就够了；路由器外面还隔着运营商的 NAT 时，洞打在外面那一层上，转发让自家的路由器放行
//!   从洞里进来的连接。

// 测试里的断言直接解包；这条豁免只在测试构建里生效，生产构建照工作区的 lint 拒绝 unwrap/expect。
#![cfg_attr(test, allow(clippy::unwrap_used, clippy::expect_used))]

mod forward;
mod gateway;
mod hole;
mod keepalive;
mod natpmp;
mod origin;
mod shared_port;
mod stun;
mod survey;
mod upnp;

pub use forward::{Forward, ForwardConfig, ForwardError, Protocol};
pub use hole::{Hole, HoleConfig, PunchError};
pub use survey::{Survey, survey};
