//! 不靠中转服务器，让完全锥形 NAT（NAT1）后面的机器接受从公网连进来的 TCP 连接。
//!
//! 做法与 Natter 相同：在同一个本地端口上既监听又向外连。向外的那条连接让 NAT 建立映射，
//! 完全锥形的 NAT 会把发到映射地址的连接不问来源地转进来；那条连接活着，映射就一直在。
//! 映射出来的公网地址向 STUN 服务器打听。

mod hole;
mod keepalive;
mod shared_port;
mod stun;

pub use hole::{Config, Hole, PunchError};
