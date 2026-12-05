//! 读取 `/etc/hosts` 与 `/etc/resolv.conf` 中用于 IPv4 解析的配置。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub(crate) const HOSTS: &str = "/etc/hosts";
pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

const DNS_PORT: u16 = 53;
const MAX_SERVERS: usize = 3;

/// 返回 `hosts` 文本中 `name` 对应的去重 IPv4 地址列表（大小写无关，忽略末尾点）。
pub(crate) fn hosts(text: &str, name: &str) -> Vec<Ipv4Addr> {
    let name = bare(name);
    let mut found = Vec::new();
    for line in text.lines() {
        let mut fields = line.split('#').next().unwrap_or_default().split_whitespace();
        let Some(Ok(address)) = fields.next().map(str::parse::<Ipv4Addr>) else {
            continue;
        };
        if fields.any(|listed| bare(listed).eq_ignore_ascii_case(name)) && !found.contains(&address)
        {
            found.push(address);
        }
    }
    found
}

fn bare(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

/// `/etc/resolv.conf` 解析后的查询配置。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Config {
    pub(crate) servers: Vec<SocketAddr>,
    pub(crate) search: Vec<String>,
    pub(crate) ndots: usize,
    pub(crate) timeout: Duration,
    pub(crate) attempts: usize,
}

impl Config {
    /// 解析 `resolv.conf` 文本；未知项或格式错误字段按 glibc 规矩跳过。
    pub(crate) fn parse(text: &str) -> Self {
        let mut config = Self {
            servers: Vec::new(),
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 2,
        };
        for line in text.lines() {
            let mut fields = line.split_whitespace();
            match fields.next() {
                Some("nameserver") => {
                    if let Some(address) = fields.next().and_then(|f| f.parse::<IpAddr>().ok())
                        && config.servers.len() < MAX_SERVERS
                    {
                        config.servers.push(SocketAddr::new(address, DNS_PORT));
                    }
                }
                Some("search" | "domain") => config.search = fields.map(str::to_owned).collect(),
                Some("options") => fields.for_each(|option| config.option(option)),
                _ => {}
            }
        }
        if config.servers.is_empty() {
            config.servers.push(SocketAddr::from((Ipv4Addr::LOCALHOST, DNS_PORT)));
        }
        config
    }

    fn option(&mut self, option: &str) {
        let Some((name, Ok(value))) =
            option.split_once(':').map(|(name, value)| (name, value.parse::<u8>()))
        else {
            return;
        };
        match name {
            "ndots" => self.ndots = usize::from(value.min(15)),
            "timeout" => self.timeout = Duration::from_secs(u64::from(value.clamp(1, 30))),
            "attempts" => self.attempts = usize::from(value.clamp(1, 5)),
            _ => {}
        }
    }

    /// 按 `ndots` 与 `search` 规则生成待尝试的查询名称列表。
    pub(crate) fn names(&self, host: &str) -> Vec<String> {
        if host.ends_with('.') {
            return vec![host.to_owned()];
        }
        let mut names: Vec<_> =
            self.search.iter().map(|suffix| format!("{host}.{suffix}")).collect();
        if host.matches('.').count() >= self.ndots {
            names.insert(0, host.to_owned());
        } else {
            names.push(host.to_owned());
        }
        names
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const HOSTS_FILE: &str = "\
# Static table lookup for hostnames.
127.0.0.1\tlocalhost
::1\t\tlocalhost ip6-localhost
192.0.2.10   nas.lan nas   # the box under the stairs
192.0.2.11   NAS.lan
192.0.2.10   nas.lan
2001:db8::1  six.lan
not-an-address broken.lan
192.0.2.12
";

    #[test]
    fn hosts_file_lookup_and_filtering() {
        let listed = |name| hosts(HOSTS_FILE, name);
        assert_eq!(listed("localhost"), [Ipv4Addr::LOCALHOST]);
        assert_eq!(listed("nas"), [Ipv4Addr::new(192, 0, 2, 10)]);
        let both = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
        assert_eq!(listed("nas.lan"), both);
        assert_eq!(listed("Nas.LAN."), both);
        for missing in ["six.lan", "ip6-localhost", "broken.lan", "elsewhere.lan", "stairs"] {
            assert!(listed(missing).is_empty(), "{missing}");
        }
        assert!(hosts("", "localhost").is_empty());
    }

    fn server(address: &str) -> SocketAddr {
        SocketAddr::new(address.parse().unwrap(), 53)
    }

    #[test]
    fn resolv_conf_parsing_and_limits() {
        let stub = "# systemd\n\nnameserver 127.0.0.53\noptions edns0 trust-ad\nsearch lan\n";
        assert_eq!(
            Config::parse(stub),
            Config {
                servers: vec![server("127.0.0.53")],
                search: vec!["lan".to_owned()],
                ndots: 1,
                timeout: Duration::from_secs(5),
                attempts: 2,
            }
        );

        let many = "nameserver 192.0.2.1\nnameserver 2001:db8::53\nnameserver bad\n\
                    ; nameserver 192.0.2.9\n  nameserver\t192.0.2.2 \nnameserver 192.0.2.3\n";
        assert_eq!(
            Config::parse(many).servers,
            [server("192.0.2.1"), server("2001:db8::53"), server("192.0.2.2")]
        );
        assert_eq!(Config::parse("").servers, [server("127.0.0.1")]);
        assert_eq!(
            Config::parse("search lan\n# nameserver 192.0.2.1\n").servers,
            [server("127.0.0.1")]
        );

        for (line, expected) in [
            ("options ndots:5 timeout:2 attempts:3 rotate\n", (5, 2, 3)),
            ("options ndots:99 timeout:99\noptions attempts:99\n", (15, 30, 5)),
            ("options ndots:0 timeout:0 attempts:0\n", (0, 1, 1)),
            ("options ndots:many timeout: attempts:-1 ndots\n", (1, 5, 2)),
        ] {
            let c = Config::parse(line);
            assert_eq!((c.ndots, c.timeout.as_secs(), c.attempts), expected, "{line}");
        }

        assert_eq!(Config::parse("domain a\nsearch b c\n").search, ["b", "c"]);
        assert_eq!(Config::parse("search b c\ndomain a\n").search, ["a"]);
    }

    #[test]
    fn search_names_follow_ndots() {
        let config = Config::parse("search lan corp.example\n");
        assert_eq!(config.names("nas"), ["nas.lan", "nas.corp.example", "nas"]);
        assert_eq!(
            config.names("e-hentai.org"),
            ["e-hentai.org", "e-hentai.org.lan", "e-hentai.org.corp.example"]
        );
        assert_eq!(config.names("nas."), ["nas."]);
        let cluster = Config::parse("search svc.cluster.local\noptions ndots:5\n");
        assert_eq!(
            cluster.names("e-hentai.org"),
            ["e-hentai.org.svc.cluster.local", "e-hentai.org"]
        );
        assert_eq!(Config::parse("").names("nas"), ["nas"]);
    }
}
