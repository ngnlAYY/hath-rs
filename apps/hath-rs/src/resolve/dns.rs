//! 域名问哪些 DNS 服务器：`--dns` 的取值，缺省是 Google 的两台。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};

pub(crate) const DNS_PORT: u16 = 53;

static GOOGLE: [SocketAddr; 2] = [
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8)), DNS_PORT),
    SocketAddr::new(IpAddr::V4(Ipv4Addr::new(8, 8, 4, 4)), DNS_PORT),
];

/// 域名问谁。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Dns {
    /// `/etc/resolv.conf` 里列的，连同那里的搜索后缀和时限。
    System,
    /// 指名的这几台，挨个问到有一台答为止。
    Servers(&'static [SocketAddr]),
}

impl Default for Dns {
    fn default() -> Self {
        Self::Servers(&GOOGLE)
    }
}

impl Dns {
    /// 读 `system`，或者逗号分隔的 `地址[:端口]`；有一项读不懂、或者一项也没有，就是 `None`。
    pub(crate) fn parse(value: &str) -> Option<Self> {
        if value.trim().eq_ignore_ascii_case("system") {
            return Some(Self::System);
        }
        let listed = value.split(',').map(str::trim).filter(|item| !item.is_empty());
        let servers: Vec<SocketAddr> = listed.map(server).collect::<Option<_>>()?;
        (!servers.is_empty()).then(|| Self::Servers(servers.leak()))
    }

    /// `host` 该问指名的哪几台；`None` 是问系统的。不带点的名字（容器名、局域网里的机器名）
    /// 只有本地的服务器才认得，总是问系统的。
    pub(crate) fn servers_for(self, host: &str) -> Option<&'static [SocketAddr]> {
        match self {
            Self::Servers(servers) if host.trim_end_matches('.').contains('.') => Some(servers),
            Self::Servers(_) | Self::System => None,
        }
    }
}

fn server(item: &str) -> Option<SocketAddr> {
    let bare = item.parse().map(|address: IpAddr| SocketAddr::new(address, DNS_PORT));
    bare.or_else(|_| item.parse()).ok().filter(|server| server.port() != 0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values_that_name_servers() {
        let listed = |value| match Dns::parse(value) {
            Some(Dns::Servers(servers)) => servers.iter().map(ToString::to_string).collect(),
            other => panic!("{value:?} came out as {other:?}"),
        };
        for (value, expected) in [
            ("1.1.1.1", vec!["1.1.1.1:53"]),
            (" 1.1.1.1 , 192.0.2.1:5353,", vec!["1.1.1.1:53", "192.0.2.1:5353"]),
            ("2001:db8::53,[2001:db8::1]:5353", vec!["[2001:db8::53]:53", "[2001:db8::1]:5353"]),
        ] {
            let servers: Vec<String> = listed(value);
            assert_eq!(servers, expected, "{value:?}");
        }
        for system in ["system", "System"] {
            assert_eq!(Dns::parse(system), Some(Dns::System));
        }
        for wrong in ["", ",", "true", "dns.google", "1.1.1.1:0", "1.1.1.1:x", "1.1.1.1,system"] {
            assert_eq!(Dns::parse(wrong), None, "{wrong:?}");
        }
        assert_eq!(Dns::default(), Dns::parse("8.8.8.8,8.8.4.4").unwrap());
    }

    #[test]
    fn names_without_a_dot_are_left_to_the_system() {
        let google = Dns::default();
        for host in ["rpc.hentaiathome.net", "nas.lan", "nas.lan."] {
            assert_eq!(google.servers_for(host), Some(&GOOGLE[..]), "{host}");
            assert_eq!(Dns::System.servers_for(host), None, "{host}");
        }
        for host in ["warp", "warp."] {
            assert_eq!(google.servers_for(host), None, "{host}");
        }
    }
}
