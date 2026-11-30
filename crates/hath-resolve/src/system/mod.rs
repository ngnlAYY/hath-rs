//! 系统里管域名解析的两个文件，/etc/hosts 和 /etc/resolv.conf：照 glibc 的规矩读用得到的那几项。

use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

pub(crate) const HOSTS: &str = "/etc/hosts";
pub(crate) const RESOLV_CONF: &str = "/etc/resolv.conf";

const DNS_PORT: u16 = 53;

/// glibc 只用头三台服务器。
const MAX_SERVERS: usize = 3;

/// hosts 文件 text 里 name 名下的 IPv4 地址，按写的先后。名字不分大小写，末尾的点可有可无。
pub(crate) fn hosts(text: &str, name: &str) -> Vec<Ipv4Addr> {
    let name = bare(name);
    let mut found = Vec::new();
    for line in text.lines() {
        // 一行是一个地址，后面跟着它的几个名字；# 后面是注释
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

/// 名字去掉末尾的点。
fn bare(name: &str) -> &str {
    name.strip_suffix('.').unwrap_or(name)
}

/// /etc/resolv.conf 里用得到的几项。
#[derive(Debug, PartialEq, Eq)]
pub(crate) struct Config {
    /// DNS 服务器，按写的先后。
    pub(crate) servers: Vec<SocketAddr>,
    /// 没有写全的名字挨个接上这些后缀去问。
    pub(crate) search: Vec<String>,
    /// 名字里的点不到这么多个，就先接上后缀问，再问它自己。
    pub(crate) ndots: usize,
    /// 等一台服务器的答复最多这么久。
    pub(crate) timeout: Duration,
    /// 所有的服务器最多问这么多轮。
    pub(crate) attempts: usize,
}

impl Config {
    /// 读 resolv.conf 的内容。不认识的行、不认识的选项、写坏了的值都跳过，同 glibc 一样。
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
                    let address = fields.next().and_then(|field| field.parse::<IpAddr>().ok());
                    if let Some(address) = address
                        && config.servers.len() < MAX_SERVERS
                    {
                        config.servers.push(SocketAddr::new(address, DNS_PORT));
                    }
                }
                // 两样说的是同一件事，后写的算数
                Some("search" | "domain") => config.search = fields.map(str::to_owned).collect(),
                Some("options") => fields.for_each(|option| config.option(option)),
                _ => {}
            }
        }
        if config.servers.is_empty() {
            // 一台都没写：去问本机上的那一台
            config.servers.push(SocketAddr::from((Ipv4Addr::LOCALHOST, DNS_PORT)));
        }
        config
    }

    /// 一个“名字:数值”样子的选项；数值的上下限是 glibc 的。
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

    /// host 该拿去问的几个写法，按先后。写全了的（以点结尾）只问它自己；点够多的先问它自己，
    /// 再挨个接上后缀；点不够的反过来。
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
    fn the_hosts_file_gives_the_ipv4_addresses_listed_under_a_name() {
        let listed = |name| hosts(HOSTS_FILE, name);
        assert_eq!(listed("localhost"), [Ipv4Addr::LOCALHOST]);
        assert_eq!(listed("nas"), [Ipv4Addr::new(192, 0, 2, 10)]);
        // 同一个名字写了几行，几个地址都要，重复的只算一回；大小写、末尾的点不论
        let both = [Ipv4Addr::new(192, 0, 2, 10), Ipv4Addr::new(192, 0, 2, 11)];
        assert_eq!(listed("nas.lan"), both);
        assert_eq!(listed("Nas.LAN."), both);
    }

    #[test]
    fn what_the_hosts_file_does_not_list_under_an_ipv4_address_is_not_found() {
        let listed = |name| hosts(HOSTS_FILE, name);
        assert!(listed("six.lan").is_empty());
        assert!(listed("ip6-localhost").is_empty());
        assert!(listed("broken.lan").is_empty());
        assert!(listed("elsewhere.lan").is_empty());
        // 注释里的字不是名字
        assert!(listed("stairs").is_empty());
        assert!(hosts("", "localhost").is_empty());
    }

    fn server(address: &str) -> SocketAddr {
        SocketAddr::new(address.parse().unwrap(), 53)
    }

    #[test]
    fn a_plain_resolv_conf_gives_its_servers_and_the_usual_limits() {
        // systemd-resolved 写的那一种
        let stub = "# This is /run/systemd/resolve/stub-resolv.conf\n\nnameserver 127.0.0.53\n\
                    options edns0 trust-ad\nsearch lan\n";
        let expected = Config {
            servers: vec![server("127.0.0.53")],
            search: vec!["lan".to_owned()],
            ndots: 1,
            timeout: Duration::from_secs(5),
            attempts: 2,
        };
        assert_eq!(Config::parse(stub), expected);
    }

    #[test]
    fn the_servers_are_kept_in_the_order_they_are_written_and_only_the_first_three() {
        let text = "nameserver 192.0.2.1\nnameserver 2001:db8::53\nnameserver not-an-address\n\
                    ; nameserver 192.0.2.9\n  nameserver\t192.0.2.2 \nnameserver 192.0.2.3\n";
        let expected = [server("192.0.2.1"), server("2001:db8::53"), server("192.0.2.2")];
        assert_eq!(Config::parse(text).servers, expected);
    }

    #[test]
    fn without_a_server_the_one_on_this_machine_is_asked() {
        assert_eq!(Config::parse("").servers, [server("127.0.0.1")]);
        assert_eq!(
            Config::parse("search lan\n# nameserver 192.0.2.1\n").servers,
            [server("127.0.0.1")]
        );
    }

    #[test]
    fn the_options_are_read_and_kept_within_the_limits() {
        let config = Config::parse("options ndots:5 timeout:2 attempts:3 rotate\n");
        assert_eq!((config.ndots, config.timeout, config.attempts), (5, Duration::from_secs(2), 3));

        let config = Config::parse("options ndots:99 timeout:99\noptions attempts:99\n");
        assert_eq!(
            (config.ndots, config.timeout, config.attempts),
            (15, Duration::from_secs(30), 5)
        );

        let config = Config::parse("options ndots:0 timeout:0 attempts:0\n");
        assert_eq!((config.ndots, config.timeout, config.attempts), (0, Duration::from_secs(1), 1));

        // 写坏了的值不算数
        let config = Config::parse("options ndots:many timeout: attempts:-1 ndots\n");
        assert_eq!((config.ndots, config.timeout, config.attempts), (1, Duration::from_secs(5), 2));
    }

    #[test]
    fn the_search_list_is_the_one_written_last() {
        let config = Config::parse("domain home.example\nsearch lan corp.example\n");
        assert_eq!(config.search, ["lan", "corp.example"]);
        let config = Config::parse("search lan corp.example\ndomain home.example\n");
        assert_eq!(config.search, ["home.example"]);
    }

    #[test]
    fn the_names_to_ask_follow_the_dots_in_the_host() {
        let config = Config::parse("search lan corp.example\n");
        // 点不够：先接后缀
        assert_eq!(config.names("nas"), ["nas.lan", "nas.corp.example", "nas"]);
        // 点够了：先问它自己
        assert_eq!(
            config.names("e-hentai.org"),
            ["e-hentai.org", "e-hentai.org.lan", "e-hentai.org.corp.example"]
        );
        // 写全了的只问它自己
        assert_eq!(config.names("nas."), ["nas."]);

        let cluster = Config::parse("search svc.cluster.local\noptions ndots:5\n");
        assert_eq!(
            cluster.names("e-hentai.org"),
            ["e-hentai.org.svc.cluster.local", "e-hentai.org"]
        );

        assert_eq!(Config::parse("").names("nas"), ["nas"]);
    }
}
