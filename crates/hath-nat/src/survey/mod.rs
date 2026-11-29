//! 看一看这台机器的网络，外面的连接有哪几条路进得来。只看不改：不建映射，不动路由器上的
//! 任何东西。

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::time::timeout;

use crate::forward::{self, ForwardConfig};
use crate::gateway;
use crate::hole::HoleConfig;
use crate::natpmp;
use crate::shared_port::{self, Local};
use crate::stun;
use crate::upnp;

/// 没有网关可问的时候，拿这个地址去问系统朝外说话用哪个地址：TEST-NET-1 里的，问的时候也
/// 不会有包发过去。
const SOMEWHERE_OUTSIDE: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 9);

/// 看到的这台机器的网络。打印出来就是给人看的那份结果，连同哪个选项用得上。
pub struct Survey {
    /// 本机朝网关（没有网关就朝外面）说话时用的地址；None 是出不了门。
    local: Option<Ipv4Addr>,
    /// 默认网关；None 是没有。
    gateway: Option<Ipv4Addr>,
    /// 网关经 NAT-PMP 说的它外侧的地址；Err 是没有问成的缘故。
    natpmp: Result<Ipv4Addr, String>,
    /// 经 UPnP 找到的路由器，和它外侧的地址（没有问出来的话是缘故）；Err 是没有找到的缘故。
    upnp: Result<(Ipv4Addr, Result<Ipv4Addr, String>), String>,
    /// 从同一个本地端口出去，头两台答复的 STUN 服务器各自看到的地址。
    seen: Vec<SocketAddrV4>,
    /// 最后一台没有答复的 STUN 服务器，和它出的错。
    unseen: Option<String>,
}

/// 把这台机器的网络看一遍。跟路由器说话照 forward 里的来，问 STUN 服务器照 hole 里的来；
/// 两边要转哪个端口、本地用哪个端口都不看。须在 runtime 里调用。
pub async fn survey(forward: &ForwardConfig, hole: &HoleConfig) -> Survey {
    let origin = forward.origin();
    let gateway = gateway::default_gateway(forward.interface);
    let natpmp_gateway = forward
        .natpmp_gateway
        .or_else(|| gateway.map(|gateway| SocketAddrV4::new(gateway, natpmp::PORT)));
    let local = origin.facing(natpmp_gateway.unwrap_or(SOMEWHERE_OUTSIDE)).await.ok();
    let natpmp = async {
        match natpmp_gateway {
            Some(gateway) => natpmp::outer_address(origin, gateway).await,
            None => Err("this machine has no default gateway".to_owned()),
        }
    };
    let targets = forward::search_targets(forward.upnp_search, gateway);
    let upnp = upnp::look(&targets, origin, forward.upnp_search_wait);
    let (natpmp, upnp, (seen, unseen)) = tokio::join!(natpmp, upnp, mappings(hole));
    Survey { local, gateway, natpmp, upnp, seen, unseen }
}

/// 从同一个本地端口挨个去问 STUN 服务器，问到有两台答复为止。返回它们各自看到的地址，和
/// 最后一台没有答复的服务器出的错。
async fn mappings(hole: &HoleConfig) -> (Vec<SocketAddrV4>, Option<String>) {
    let asked =
        Local { address: hole.local_address, interface: hole.interface, port: 0, dscp: hole.dscp };
    // 端口先占住：几回都要从同一个端口出门，才看得出映射变不变
    let held = shared_port::listen(asked)
        .and_then(|listener| Ok((listener.local_addr()?.port(), listener)));
    let (port, _listener) = match held {
        Ok(held) => held,
        Err(error) => return (Vec::new(), Some(format!("no local port could be opened: {error}"))),
    };
    let local = Local { port, ..asked };
    let (mut seen, mut unseen) = (Vec::new(), None);
    for server in &hole.stun_servers {
        let answer = timeout(stun::LIMIT, stun::observe(local, server))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()));
        match answer {
            Ok(address) => seen.push(address),
            Err(error) => unseen = Some(format!("{server}: {error}")),
        }
        if seen.len() == 2 {
            break;
        }
    }
    (seen, unseen)
}

/// 一个地址是哪一种。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Public,
    Private,
    /// 100.64.0.0/10：运营商的 NAT 里面用的。
    Carrier,
    /// 198.18.0.0/15：代理软件造出来的。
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

/// 请路由器转发端口（--nat-forward）这条路走不走得通。
#[derive(Debug, PartialEq, Eq)]
enum Forwarding {
    /// 本机自己就有公网地址。
    NotNeeded,
    /// 没有路由器答应。
    NoRouter,
    /// 路由器答应，它自己就有公网地址。
    Enough(Ipv4Addr),
    /// 路由器答应，它外侧的地址没有问出来。
    Likely,
    /// 路由器答应，可是它外侧的地址不是公网的：外面还隔着一层 NAT。
    NotAlone(Ipv4Addr),
    /// 路由器答应，外侧也是公网地址，可是外面看到的本机在另一个地址上。
    Elsewhere(Ipv4Addr),
}

/// 打洞（--nat-punch）这条路走不走得通。
#[derive(Debug, PartialEq, Eq)]
enum Punching {
    /// 本机自己就有公网地址。
    NotNeeded,
    /// 答复的 STUN 服务器不够两台，映射看不出来。
    Unknown,
    /// 去不同的地方，NAT 给的映射不一样。
    Symmetric,
    /// 去哪里都是同一个映射。放不放陌生的地址进来，从本机这一头看不出来。
    Possible,
}

impl Survey {
    /// 本机自己就有公网地址，中间没有 NAT。
    fn direct(&self) -> bool {
        self.local.is_some_and(|local| {
            Kind::of(local) == Kind::Public && self.seen.iter().all(|seen| *seen.ip() == local)
        })
    }

    /// 答应转发端口的路由器外侧的地址；没有路由器答应、或者没有问出来，是 None。
    fn outer(&self) -> Option<Ipv4Addr> {
        let upnp = self.upnp.as_ref().ok().and_then(|(_, outer)| outer.as_ref().ok());
        self.natpmp.as_ref().ok().or(upnp).copied()
    }

    fn forwarding(&self) -> Forwarding {
        if self.direct() {
            return Forwarding::NotNeeded;
        }
        if self.natpmp.is_err() && self.upnp.is_err() {
            return Forwarding::NoRouter;
        }
        match self.outer() {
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

    /// 该怎样启动客户端。
    fn advice(&self) -> &'static str {
        match (self.forwarding(), self.punching()) {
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
        }
    }
}

impl fmt::Display for Survey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        writeln!(f, "This machine")?;
        match self.local {
            Some(local) => writeln!(f, "  address: {local} ({})", Kind::of(local))?,
            None => writeln!(f, "  address: none, there is no route out")?,
        }
        match self.gateway {
            Some(gateway) => writeln!(f, "  default gateway: {gateway}")?,
            None => writeln!(f, "  default gateway: none")?,
        }

        writeln!(f, "NAT-PMP")?;
        match &self.natpmp {
            Ok(outer) => writeln!(
                f,
                "  the gateway answers; its outer address is {outer} ({})",
                Kind::of(*outer)
            )?,
            Err(reason) => writeln!(f, "  no: {reason}")?,
        }

        writeln!(f, "UPnP")?;
        match &self.upnp {
            Ok((router, Ok(outer))) => writeln!(
                f,
                "  the router at {router} maps ports; its outer address is {outer} ({})",
                Kind::of(*outer)
            )?,
            Ok((router, Err(reason))) => writeln!(
                f,
                "  the router at {router} maps ports; its outer address is not known: {reason}"
            )?,
            Err(reason) => writeln!(f, "  no: {reason}")?,
        }

        writeln!(f, "STUN over TCP, from one local port")?;
        match self.seen.as_slice() {
            [first, second] if first == second => {
                writeln!(f, "  two servers see this machine at {first}")?;
            }
            [first, second] => {
                writeln!(f, "  one server sees this machine at {first}, another at {second}")?;
            }
            [only] => writeln!(f, "  only one server answered; it sees this machine at {only}")?,
            _ => writeln!(f, "  no server answered")?,
        }
        if let Some(unseen) = self.unseen.as_ref().filter(|_| self.seen.len() < 2) {
            writeln!(f, "  the last one that did not answer: {unseen}")?;
        }

        writeln!(f, "What can be used")?;
        match self.forwarding() {
            Forwarding::NotNeeded => writeln!(f, "  --nat-forward: not needed")?,
            Forwarding::NoRouter => writeln!(
                f,
                "  --nat-forward: no. No router here answers NAT-PMP or UPnP; one of them has to be turned on in the router"
            )?,
            Forwarding::Enough(outer) => writeln!(
                f,
                "  --nat-forward: yes. The router takes requests to forward ports and has the public address {outer} itself"
            )?,
            Forwarding::Likely => writeln!(
                f,
                "  --nat-forward: likely. The router takes requests to forward ports; whether another NAT sits outside it could not be seen"
            )?,
            Forwarding::NotAlone(outer) => writeln!(
                f,
                "  --nat-forward: not on its own. The router takes requests to forward ports, but its outer address {outer} is not public: another NAT sits outside it"
            )?,
            Forwarding::Elsewhere(outer) => writeln!(
                f,
                "  --nat-forward: cannot tell. The router takes requests to forward ports and its outer address {outer} is public, yet the STUN servers see this machine at another address"
            )?,
        }
        match self.punching() {
            Punching::NotNeeded => writeln!(f, "  --nat-punch: not needed")?,
            Punching::Unknown => writeln!(
                f,
                "  --nat-punch: cannot tell. It takes the answers of two STUN servers to see how the NAT maps"
            )?,
            Punching::Symmetric => writeln!(
                f,
                "  --nat-punch: no. The NAT is not full cone: it makes a mapping of its own for each destination"
            )?,
            Punching::Possible => writeln!(
                f,
                "  --nat-punch: possible. The NAT keeps one mapping whatever the destination. Whether it also lets in connections from anywhere (full cone, NAT1) cannot be seen from this machine alone"
            )?,
        }

        writeln!(f)?;
        writeln!(f, "{}", self.advice())?;
        writeln!(
            f,
            "Nothing was changed on the router and nothing was tried from outside: whether connections do get in shows when the client starts and the H@H server tests it."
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

    fn at(ip: Ipv4Addr, port: u16) -> SocketAddrV4 {
        SocketAddrV4::new(ip, port)
    }

    /// 家里的路由器后面的一台机器：路由器两种协议都答应，外侧的地址是 outer；STUN 服务器看到的是 seen。
    fn behind_a_router(outer: Ipv4Addr, seen: &[SocketAddrV4]) -> Survey {
        Survey {
            local: Some(LAN),
            gateway: Some(ROUTER),
            natpmp: Ok(outer),
            upnp: Ok((ROUTER, Ok(outer))),
            seen: seen.to_vec(),
            unseen: None,
        }
    }

    /// said 里说 way 的那一行。
    fn line<'a>(said: &'a str, way: &str) -> &'a str {
        said.lines().find(|line| line.trim_start().starts_with(way)).unwrap()
    }

    #[test]
    fn addresses_are_told_apart() {
        let kinds = [
            ("203.0.113.7", Kind::Public),
            ("100.63.255.255", Kind::Public),
            ("100.64.0.0", Kind::Carrier),
            ("100.127.255.255", Kind::Carrier),
            ("100.128.0.0", Kind::Public),
            ("10.1.2.3", Kind::Private),
            ("172.16.0.1", Kind::Private),
            ("192.168.31.1", Kind::Private),
            ("127.0.0.1", Kind::Private),
            ("169.254.1.1", Kind::Private),
            ("198.18.0.1", Kind::MadeUp),
            ("198.19.255.255", Kind::MadeUp),
            ("198.20.0.0", Kind::Public),
        ];
        for (address, kind) in kinds {
            assert_eq!(Kind::of(address.parse().unwrap()), kind, "{address}");
        }
    }

    #[test]
    fn a_router_with_the_public_address_only_has_to_forward_the_port() {
        let seen = [at(PUBLIC, 40_001), at(PUBLIC, 40_001)];
        let survey = behind_a_router(PUBLIC, &seen);
        assert_eq!(survey.forwarding(), Forwarding::Enough(PUBLIC));
        assert_eq!(survey.punching(), Punching::Possible);

        let said = survey.to_string();
        assert!(
            said.contains("  address: 192.168.1.10 (private)\n  default gateway: 192.168.1.1\n")
        );
        assert!(
            said.contains("  the gateway answers; its outer address is 203.0.113.7 (public)\n")
        );
        assert!(said.contains(
            "  the router at 192.168.1.1 maps ports; its outer address is 203.0.113.7 (public)\n"
        ));
        assert!(said.contains("  two servers see this machine at 203.0.113.7:40001\n"));
        assert!(line(&said, "--nat-forward").starts_with("  --nat-forward: yes."), "{said}");
        assert!(said.contains("\n\nStart the client with --nat-forward. "), "{said}");

        // 只懂一种协议的路由器也一样
        let natpmp_only =
            Survey { upnp: Err("no answer".to_owned()), ..behind_a_router(PUBLIC, &seen) };
        let upnp_only =
            Survey { natpmp: Err("no answer".to_owned()), ..behind_a_router(PUBLIC, &seen) };
        assert_eq!(natpmp_only.forwarding(), Forwarding::Enough(PUBLIC));
        assert_eq!(upnp_only.forwarding(), Forwarding::Enough(PUBLIC));

        // STUN 那边没有问成也不碍事：路由器说了它的地址
        let unasked = Survey {
            unseen: Some("stun.example: timed out".to_owned()),
            ..behind_a_router(PUBLIC, &[])
        };
        assert_eq!(unasked.forwarding(), Forwarding::Enough(PUBLIC));
        assert_eq!(unasked.punching(), Punching::Unknown);
        let said = unasked.to_string();
        assert!(said.contains(
            "  no server answered\n  the last one that did not answer: stun.example: timed out\n"
        ));
        assert!(said.contains("\n\nStart the client with --nat-forward. "), "{said}");
    }

    #[test]
    fn behind_a_second_nat_the_hole_is_punched_and_the_router_asked_to_let_it_through() {
        let seen = [at(PUBLIC, 40_001), at(PUBLIC, 40_001)];
        let survey = behind_a_router(CARRIER, &seen);
        assert_eq!(survey.forwarding(), Forwarding::NotAlone(CARRIER));
        assert_eq!(survey.punching(), Punching::Possible);

        let said = survey.to_string();
        assert!(said.contains("is 100.72.3.9 (shared address space, inside a carrier's NAT)\n"));
        assert!(line(&said, "--nat-forward").contains("not on its own"), "{said}");
        assert!(line(&said, "--nat-punch").contains("possible"), "{said}");
        assert!(said.contains("\n\nStart the client with --nat-punch --nat-forward: "), "{said}");

        // 没有路由器答应的话，就只有打洞
        let alone = Survey {
            natpmp: Err("no answer from 192.168.1.1:5351: timed out".to_owned()),
            upnp: Err("no router answered the search".to_owned()),
            ..behind_a_router(CARRIER, &seen)
        };
        assert_eq!(alone.forwarding(), Forwarding::NoRouter);
        let said = alone.to_string();
        assert!(said.contains("NAT-PMP\n  no: no answer from 192.168.1.1:5351: timed out\n"));
        assert!(said.contains("UPnP\n  no: no router answered the search\n"));
        assert!(said.contains("\n\nStart the client with --nat-punch.\n"), "{said}");
    }

    #[test]
    fn a_nat_that_maps_each_destination_apart_leaves_no_way_in() {
        let seen = [at(PUBLIC, 40_001), at(PUBLIC, 40_002)];
        let survey = behind_a_router(CARRIER, &seen);
        assert_eq!(survey.punching(), Punching::Symmetric);

        let said = survey.to_string();
        assert!(said.contains(
            "  one server sees this machine at 203.0.113.7:40001, another at 203.0.113.7:40002\n"
        ));
        assert!(line(&said, "--nat-punch").starts_with("  --nat-punch: no."), "{said}");
        assert!(said.contains("\n\nNone of the ways this client has gets connections in here. "));

        // 只有一台答复，看不出映射变不变
        let once = behind_a_router(CARRIER, &seen[..1]);
        assert_eq!(once.punching(), Punching::Unknown);
        let said = once.to_string();
        assert!(
            said.contains(
                "  only one server answered; it sees this machine at 203.0.113.7:40001\n"
            )
        );
        assert!(line(&said, "--nat-punch").contains("cannot tell"), "{said}");
        // 没有看出来的，不说成走不通
        assert!(said.contains("\n\nWhether --nat-punch can be used is not known: "), "{said}");
    }

    #[test]
    fn a_machine_with_the_public_address_itself_needs_none_of_it() {
        let seen = [at(PUBLIC, 40_001), at(PUBLIC, 40_001)];
        let direct = |seen: &[SocketAddrV4]| Survey {
            local: Some(PUBLIC),
            gateway: None,
            natpmp: Err("this machine has no default gateway".to_owned()),
            upnp: Err("no router answered the search".to_owned()),
            seen: seen.to_vec(),
            unseen: None,
        };
        // STUN 问没问成都一样
        for survey in [direct(&seen), direct(&[])] {
            assert_eq!(survey.forwarding(), Forwarding::NotNeeded);
            assert_eq!(survey.punching(), Punching::NotNeeded);
            let said = survey.to_string();
            assert!(said.contains("  address: 203.0.113.7 (public)\n  default gateway: none\n"));
            assert!(said.contains("\n\nThis machine has a public address of its own: "), "{said}");
        }

        // 地址看着是公网的，外面看到的却是另一个：中间还是有 NAT
        let elsewhere = [at(Ipv4Addr::new(198, 51, 100, 9), 40_001); 2];
        let survey = direct(&elsewhere);
        assert_eq!(survey.forwarding(), Forwarding::NoRouter);
        assert_eq!(survey.punching(), Punching::Possible);
    }

    #[test]
    fn what_the_router_did_not_tell_or_the_outside_sees_otherwise_is_not_guessed() {
        // 路由器找到了，外侧的地址没有问出来
        let untold = Survey {
            natpmp: Err("no answer from 192.168.1.1:5351: timed out".to_owned()),
            upnp: Ok((ROUTER, Err("the router has no outer address to tell".to_owned()))),
            ..behind_a_router(PUBLIC, &[])
        };
        assert_eq!(untold.forwarding(), Forwarding::Likely);
        let said = untold.to_string();
        assert!(
            said.contains(
                "its outer address is not known: the router has no outer address to tell\n"
            )
        );
        assert!(said.contains("\n\nStart the client with --nat-forward. "), "{said}");

        // 路由器有公网地址，外面看到的本机却在别的地址上
        let other = [at(Ipv4Addr::new(198, 51, 100, 9), 40_001); 2];
        let survey = behind_a_router(PUBLIC, &other);
        assert_eq!(survey.forwarding(), Forwarding::Elsewhere(PUBLIC));
        let said = survey.to_string();
        assert!(line(&said, "--nat-forward").contains("cannot tell"), "{said}");
        // 外面看到的映射再稳，也不劝人打洞：那多半是代理的映射
        assert_eq!(survey.punching(), Punching::Possible);
        assert!(
            said.contains(
                "\n\nThe router and the STUN servers do not agree on where this machine is"
            ),
            "{said}"
        );

        // 出不了门
        let cut_off = Survey { local: None, gateway: None, ..behind_a_router(PUBLIC, &[]) };
        assert!(cut_off.to_string().contains("  address: none, there is no route out\n"));
    }
}
