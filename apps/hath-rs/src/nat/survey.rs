//! 只读网络探测（`--nat-probe`）：汇总本机出口、网关、NAT-PMP、UPnP 与 STUN 状态并给出建议。

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4};

use crate::nat::forward::ForwardConfig;
use crate::nat::hole::HoleConfig;
use crate::nat::natpmp;
use crate::nat::shared_port;
use crate::nat::stun;
use crate::nat::upnp;

const SOMEWHERE_OUTSIDE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);

pub(crate) struct Survey {
    local: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    natpmp: Result<Ipv4Addr, String>,
    upnp: Result<(Ipv4Addr, Result<Ipv4Addr, String>), String>,
    seen: Vec<SocketAddrV4>,
    unseen: Option<String>,
}

pub(crate) async fn survey(forward: &ForwardConfig, hole: &HoleConfig) -> Survey {
    let origin = forward.origin();
    let (gateway, natpmp_gateway, targets) = forward.routers();
    let local = origin.facing(*natpmp_gateway.as_ref().unwrap_or(&SOMEWHERE_OUTSIDE)).await.ok();
    let natpmp = async { natpmp::outer_address(origin, natpmp_gateway?).await };
    let upnp = upnp::look(&targets, origin, forward.upnp_search_wait);
    let (natpmp, upnp, (seen, unseen)) = tokio::join!(natpmp, upnp, mappings(hole));
    Survey { local, gateway, natpmp, upnp, seen, unseen }
}

async fn mappings(hole: &HoleConfig) -> (Vec<SocketAddrV4>, Option<String>) {
    let (_listener, local) = match shared_port::listen(hole.local(0)) {
        Ok(held) => held,
        Err(error) => return (Vec::new(), Some(format!("no local port could be opened: {error}"))),
    };
    let (mut seen, mut unseen) = (Vec::new(), None);
    for server in &hole.stun_servers {
        match stun::observe(local, server).await {
            Ok(address) => seen.push(address),
            Err(error) => unseen = Some(format!("{server}: {error}")),
        }
        if seen.len() == 2 {
            break;
        }
    }
    (seen, unseen)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Public,
    Private,
    Carrier,
    MadeUp,
}

impl Kind {
    fn of(ip: Ipv4Addr) -> Self {
        match ip.octets() {
            [198, 18 | 19, ..] => Self::MadeUp,
            [100, second, ..] if second & 0xC0 == 64 => Self::Carrier,
            _ if ip.is_private() || ip.is_loopback() || ip.is_link_local() => Self::Private,
            _ => Self::Public,
        }
    }
}

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Public => "public",
            Self::Private => "private",
            Self::Carrier => "shared address space, inside a carrier's NAT",
            Self::MadeUp => "made up by a proxy on this machine",
        })
    }
}

#[derive(Debug, PartialEq, Eq)]
enum Forwarding {
    NotNeeded,
    NoRouter,
    Enough(Ipv4Addr),
    Likely,
    NotAlone(Ipv4Addr),
    Elsewhere(Ipv4Addr),
}

#[derive(Debug, PartialEq, Eq)]
enum Punching {
    NotNeeded,
    Unknown,
    Symmetric,
    Possible,
}

impl Survey {
    fn direct(&self) -> bool {
        self.local.is_some_and(|local| {
            Kind::of(local) == Kind::Public && self.seen.iter().all(|seen| *seen.ip() == local)
        })
    }

    fn forwarding(&self) -> Forwarding {
        if self.direct() {
            return Forwarding::NotNeeded;
        }
        if self.natpmp.is_err() && self.upnp.is_err() {
            return Forwarding::NoRouter;
        }
        let upnp = self.upnp.as_ref().ok().and_then(|(_, outer)| outer.as_ref().ok());
        match self.natpmp.as_ref().ok().or(upnp).copied() {
            None => Forwarding::Likely,
            Some(outer) if Kind::of(outer) != Kind::Public => Forwarding::NotAlone(outer),
            Some(outer) if self.seen.iter().any(|seen| *seen.ip() != outer) => {
                Forwarding::Elsewhere(outer)
            }
            Some(outer) => Forwarding::Enough(outer),
        }
    }

    fn punching(&self) -> Punching {
        match self.seen.as_slice() {
            _ if self.direct() => Punching::NotNeeded,
            [first, second] if first == second => Punching::Possible,
            [_, _] => Punching::Symmetric,
            _ => Punching::Unknown,
        }
    }
}

impl fmt::Display for Survey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let local = match self.local {
            Some(local) => format!("{local} ({})", Kind::of(local)),
            None => "none, there is no route out".to_owned(),
        };
        let gateway = self.gateway.map_or_else(|| "none".to_owned(), |gateway| gateway.to_string());
        let natpmp = match &self.natpmp {
            Ok(outer) => {
                format!("the gateway answers; its outer address is {outer} ({})", Kind::of(*outer))
            }
            Err(reason) => format!("no: {reason}"),
        };
        let upnp = match &self.upnp {
            Ok((router, Ok(outer))) => format!(
                "the router at {router} maps ports; its outer address is {outer} ({})",
                Kind::of(*outer)
            ),
            Ok((router, Err(reason))) => {
                format!(
                    "the router at {router} maps ports; its outer address is not known: {reason}"
                )
            }
            Err(reason) => format!("no: {reason}"),
        };
        let mut stun = match self.seen.as_slice() {
            [a, b] if a == b => format!("two servers see this machine at {a}"),
            [a, b] => format!("one server sees this machine at {a}, another at {b}"),
            [only] => format!("only one server answered; it sees this machine at {only}"),
            _ => "no server answered".to_owned(),
        };
        if let Some(unseen) = self.unseen.as_ref().filter(|_| self.seen.len() < 2) {
            stun.push_str(&format!("\n  the last one that did not answer: {unseen}"));
        }
        let (forwarding, punching) = (self.forwarding(), self.punching());
        let forward = match forwarding {
            Forwarding::NotNeeded => "not needed".to_owned(),
            Forwarding::NoRouter => "no. No router here answers NAT-PMP or UPnP; one of them has to be turned on in the router".to_owned(),
            Forwarding::Enough(outer) => format!("yes. The router takes requests to forward ports and has the public address {outer} itself"),
            Forwarding::Likely => "likely. The router takes requests to forward ports; whether another NAT sits outside it could not be seen".to_owned(),
            Forwarding::NotAlone(outer) => format!("not on its own. The router takes requests to forward ports, but its outer address {outer} is not public: another NAT sits outside it"),
            Forwarding::Elsewhere(outer) => format!("cannot tell. The router takes requests to forward ports and its outer address {outer} is public, yet the STUN servers see this machine at another address"),
        };
        let punch = match punching {
            Punching::NotNeeded => "not needed",
            Punching::Unknown => {
                "cannot tell. It takes the answers of two STUN servers to see how the NAT maps"
            }
            Punching::Symmetric => {
                "no. The NAT is not full cone: it makes a mapping of its own for each destination"
            }
            Punching::Possible => {
                "possible. The NAT keeps one mapping whatever the destination. Whether it also lets in connections from anywhere (full cone, NAT1) cannot be seen from this machine alone"
            }
        };
        let advice = match (forwarding, punching) {
            (Forwarding::NotNeeded, _) => {
                "This machine has a public address of its own: start the client without NAT options. The port it listens on has to be open in the firewall, if there is one."
            }
            (Forwarding::Enough(_) | Forwarding::Likely, _) => {
                "Start the client with --nat-forward. It says at startup whether the router granted the forwarding."
            }
            (Forwarding::NotAlone(_), Punching::Possible) => {
                "Start the client with --nat-punch --nat-forward: the hole goes through the outer NAT, and your own router is asked to let the connections in."
            }
            (Forwarding::Elsewhere(_), _) => {
                "The router and the STUN servers do not agree on where this machine is: something else carries its connections, such as a proxy, a VPN or a second line. Keep the client's connections off it (--interface names the line to use) and look again."
            }
            (_, Punching::Possible) => "Start the client with --nat-punch.",
            (_, Punching::Unknown) => {
                "Whether --nat-punch can be used is not known: it takes two STUN servers that answer over TCP to see how the NAT maps. Others can be named with --nat-stun-servers."
            }
            _ => {
                "None of the ways this client has gets connections in here. If the router has a public address, forward the port on it by hand; otherwise it takes a public address from the provider."
            }
        };
        writeln!(
            f,
            "This machine\n  address: {local}\n  default gateway: {gateway}\nNAT-PMP\n  {natpmp}\nUPnP\n  {upnp}\nSTUN over TCP, from one local port\n  {stun}\nWhat can be used\n  --nat-forward: {forward}\n  --nat-punch: {punch}\n\n{advice}\nNothing was changed on the router and nothing was tried from outside: whether connections do get in shows when the client starts and the H@H server tests it."
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LAN: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 10);
    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);
    const PUBLIC: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
    const CARRIER: Ipv4Addr = Ipv4Addr::new(100, 72, 3, 9);
    const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(198, 51, 100, 9);

    /// 本机在 `local`；有 `outer` 时 192.168.1.1 的路由器两种协议都答、外网地址是它；STUN 看到 `seen`。
    fn survey(local: Ipv4Addr, outer: Option<Ipv4Addr>, seen: &[(Ipv4Addr, u16)]) -> Survey {
        Survey {
            local: Some(local),
            gateway: Some(ROUTER),
            natpmp: outer.ok_or_else(|| "refused".to_owned()),
            upnp: outer.map(|outer| (ROUTER, Ok(outer))).ok_or_else(|| "silent".to_owned()),
            seen: seen.iter().map(|&(ip, port)| SocketAddrV4::new(ip, port)).collect(),
            unseen: Some("stun.example: timed out".to_owned()),
        }
    }

    #[test]
    fn what_can_be_used_follows_from_what_was_seen() {
        let same = [(PUBLIC, 40_001); 2];
        let likely = Survey {
            local: None,
            gateway: None,
            upnp: Ok((ROUTER, Err("no outer".to_owned()))),
            ..survey(LAN, None, &[])
        };
        for (survey, said) in [
            (
                survey(LAN, Some(PUBLIC), &same),
                &[
                    "  address: 192.168.1.10 (private)\n  default gateway: 192.168.1.1\nNAT-PMP\n  the gateway answers; its outer address is 203.0.113.7 (public)\nUPnP\n  the router at 192.168.1.1 maps ports; its outer address is 203.0.113.7 (public)\n",
                    "  two servers see this machine at 203.0.113.7:40001\n",
                    "  --nat-forward: yes. ",
                    "  --nat-punch: possible. ",
                    "\n\nStart the client with --nat-forward. ",
                ][..],
            ),
            (
                survey(LAN, Some(CARRIER), &same),
                &[
                    "is 100.72.3.9 (shared address space, inside a carrier's NAT)\n",
                    "  --nat-forward: not on its own. ",
                    "\n\nStart the client with --nat-punch --nat-forward: ",
                ],
            ),
            (
                survey(LAN, None, &same),
                &[
                    "UPnP\n  no: silent\n",
                    "  --nat-forward: no. ",
                    "\n\nStart the client with --nat-punch.\n",
                ],
            ),
            (
                survey(LAN, Some(CARRIER), &[(PUBLIC, 40_001), (PUBLIC, 40_002)]),
                &[
                    "  one server sees this machine at 203.0.113.7:40001, another at 203.0.113.7:40002\n",
                    "  --nat-punch: no. ",
                    "\n\nNone of the ways this client has gets connections in here. ",
                ],
            ),
            (
                survey(Ipv4Addr::new(198, 18, 0, 1), Some(CARRIER), &same[..1]),
                &[
                    "  address: 198.18.0.1 (made up by a proxy on this machine)\n",
                    "  only one server answered; it sees this machine at 203.0.113.7:40001\n  the last one that did not answer: stun.example: timed out\n",
                    "  --nat-punch: cannot tell. ",
                    "\n\nWhether --nat-punch can be used is not known: ",
                ],
            ),
            (
                survey(PUBLIC, None, &same),
                &[
                    "  --nat-forward: not needed\n  --nat-punch: not needed\n",
                    "\n\nThis machine has a public address of its own: ",
                ],
            ),
            (
                survey(LAN, Some(PUBLIC), &[(ELSEWHERE, 40_001); 2]),
                &[
                    "  --nat-forward: cannot tell. ",
                    "\n\nThe router and the STUN servers do not agree on where this machine is",
                ],
            ),
            (
                likely,
                &[
                    "  address: none, there is no route out\n  default gateway: none\nNAT-PMP\n  no: refused\n",
                    "its outer address is not known: no outer\n",
                    "  no server answered\n",
                    "  --nat-forward: likely. ",
                ],
            ),
        ] {
            let text = survey.to_string();
            for line in said {
                assert!(text.contains(line), "{text}");
            }
        }
    }
}
