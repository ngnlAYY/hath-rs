//! 不靠中转服务器，让 NAT 后的机器接受外部 TCP 连接：TCP 打洞（[`Hole`]）或路由器端口转发（[`Forward`]）。

mod forward;
mod hole;
mod natpmp;
mod origin;
mod shared_port;
mod stun;
mod survey;
mod upnp;

pub(crate) use forward::{Forward, ForwardConfig, Protocol};
#[cfg(test)]
pub(crate) use hole::PunchError;
pub(crate) use hole::{Hole, HoleConfig};
pub(crate) use survey::survey;

#[cfg(test)]
mod test_support;

#[cfg(test)]
mod forward_tests;

#[cfg(test)]
mod hole_tests;

#[cfg(test)]
mod survey_tests;
