//! 只读网络探测（`--nat-probe`）：汇总本机出口、网关、NAT-PMP、UPnP 与 STUN 状态并给出建议。

use std::fmt;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};

use tokio::time::timeout;

use crate::nat::forward::{self, ForwardConfig};
use crate::nat::hole::HoleConfig;
use crate::nat::natpmp;
use crate::nat::origin;
use crate::nat::shared_port::{self, Local};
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
    let gateway = origin::default_gateway(forward.interface);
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

async fn mappings(hole: &HoleConfig) -> (Vec<SocketAddrV4>, Option<String>) {
    let asked =
        Local { address: hole.local_address, interface: hole.interface, port: 0, dscp: hole.dscp };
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
            Some(gw) => writeln!(f, "  default gateway: {gw}")?,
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
            [a, b] if a == b => writeln!(f, "  two servers see this machine at {a}")?,
            [a, b] => writeln!(f, "  one server sees this machine at {a}, another at {b}")?,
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
        writeln!(
            f,
            "\n{}\nNothing was changed on the router and nothing was tried from outside: whether connections do get in shows when the client starts and the H@H server tests it.",
            self.advice()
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

    fn line<'a>(said: &'a str, way: &str) -> &'a str {
        said.lines().find(|line| line.trim_start().starts_with(way)).unwrap()
    }

    #[test]
    fn address_classification_and_display() {
        for (addr, kind, text) in [
            ("203.0.113.7", Kind::Public, "public"),
            ("100.63.255.255", Kind::Public, "public"),
            ("100.64.0.0", Kind::Carrier, "carrier's NAT"),
            ("100.127.255.255", Kind::Carrier, "carrier's NAT"),
            ("100.128.0.0", Kind::Public, "public"),
            ("10.1.2.3", Kind::Private, "private"),
            ("172.16.0.1", Kind::Private, "private"),
            ("192.168.31.1", Kind::Private, "private"),
            ("127.0.0.1", Kind::Private, "private"),
            ("169.254.1.1", Kind::Private, "private"),
            ("198.18.0.1", Kind::MadeUp, "made up by a proxy"),
            ("198.19.255.255", Kind::MadeUp, "made up by a proxy"),
            ("198.20.0.0", Kind::Public, "public"),
        ] {
            let k = Kind::of(addr.parse().unwrap());
            assert_eq!(k, kind, "{addr}");
            assert!(k.to_string().contains(text), "{k}");
        }
    }

    #[test]
    fn forwarding_punching_and_display_matrix() {
        let seen = [at(PUBLIC, 40_001), at(PUBLIC, 40_001)];
        let s = behind_a_router(PUBLIC, &seen);
        assert_eq!(
            (s.forwarding(), s.punching()),
            (Forwarding::Enough(PUBLIC), Punching::Possible)
        );
        let said = s.to_string();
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
        assert!(line(&said, "--nat-forward").starts_with("  --nat-forward: yes."));
        assert!(said.contains("\n\nStart the client with --nat-forward. "));

        assert_eq!(
            Survey { upnp: Err("no".into()), ..behind_a_router(PUBLIC, &seen) }.forwarding(),
            Forwarding::Enough(PUBLIC)
        );
        assert_eq!(
            Survey { natpmp: Err("no".into()), ..behind_a_router(PUBLIC, &seen) }.forwarding(),
            Forwarding::Enough(PUBLIC)
        );

        let unasked =
            Survey { unseen: Some("stun: timed out".into()), ..behind_a_router(PUBLIC, &[]) };
        assert_eq!(
            (unasked.forwarding(), unasked.punching()),
            (Forwarding::Enough(PUBLIC), Punching::Unknown)
        );
        assert!(unasked.to_string().contains(
            "  no server answered\n  the last one that did not answer: stun: timed out\n"
        ));

        let carrier = behind_a_router(CARRIER, &seen);
        assert_eq!(
            (carrier.forwarding(), carrier.punching()),
            (Forwarding::NotAlone(CARRIER), Punching::Possible)
        );
        let said = carrier.to_string();
        assert!(said.contains("is 100.72.3.9 (shared address space, inside a carrier's NAT)\n"));
        assert!(line(&said, "--nat-forward").contains("not on its own"));
        assert!(said.contains("\n\nStart the client with --nat-punch --nat-forward: "));

        let alone = Survey {
            natpmp: Err("no".into()),
            upnp: Err("no".into()),
            ..behind_a_router(CARRIER, &seen)
        };
        assert_eq!(alone.forwarding(), Forwarding::NoRouter);
        assert!(alone.to_string().contains("\n\nStart the client with --nat-punch.\n"));

        let sym = behind_a_router(CARRIER, &[at(PUBLIC, 40_001), at(PUBLIC, 40_002)]);
        assert_eq!(sym.punching(), Punching::Symmetric);
        assert!(
            sym.to_string()
                .contains("\n\nNone of the ways this client has gets connections in here. ")
        );

        let once = behind_a_router(CARRIER, &seen[..1]);
        assert_eq!(once.punching(), Punching::Unknown);
        assert!(once.to_string().contains("\n\nWhether --nat-punch can be used is not known: "));

        let direct = |seen: &[SocketAddrV4]| Survey {
            local: Some(PUBLIC),
            gateway: None,
            natpmp: Err("no gw".into()),
            upnp: Err("no upnp".into()),
            seen: seen.to_vec(),
            unseen: None,
        };
        for d in [direct(&seen), direct(&[])] {
            assert_eq!(
                (d.forwarding(), d.punching()),
                (Forwarding::NotNeeded, Punching::NotNeeded)
            );
            let said = d.to_string();
            assert!(said.contains("  address: 203.0.113.7 (public)\n  default gateway: none\n"));
            assert!(said.contains("\n\nThis machine has a public address of its own: "));
        }
        let elsewhere = direct(&[at(Ipv4Addr::new(198, 51, 100, 9), 40_001); 2]);
        assert_eq!(
            (elsewhere.forwarding(), elsewhere.punching()),
            (Forwarding::NoRouter, Punching::Possible)
        );

        let untold = Survey {
            natpmp: Err("timed out".into()),
            upnp: Ok((ROUTER, Err("no outer".into()))),
            ..behind_a_router(PUBLIC, &[])
        };
        assert_eq!(untold.forwarding(), Forwarding::Likely);
        assert!(untold.to_string().contains("its outer address is not known: no outer\n"));

        let other = behind_a_router(PUBLIC, &[at(Ipv4Addr::new(198, 51, 100, 9), 40_001); 2]);
        assert_eq!(
            (other.forwarding(), other.punching()),
            (Forwarding::Elsewhere(PUBLIC), Punching::Possible)
        );
        assert!(
            other.to_string().contains(
                "\n\nThe router and the STUN servers do not agree on where this machine is"
            )
        );

        let cut_off = Survey { local: None, gateway: None, ..behind_a_router(PUBLIC, &[]) };
        assert!(cut_off.to_string().contains("  address: none, there is no route out\n"));
    }

    #[tokio::test]
    async fn mappings_reports_unopenable_local_interface() {
        let cfg = HoleConfig { interface: Some("no-such-nic0"), ..HoleConfig::default() };
        let (seen, unseen) = mappings(&cfg).await;
        assert!(seen.is_empty());
        assert!(unseen.unwrap().contains("no local port could be opened"));
    }
}
