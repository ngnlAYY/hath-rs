//! 入口：一个主机名的 IPv4 地址。

use std::io;
use std::net::{IpAddr, Ipv4Addr};

use crate::exchange;
use crate::system::{self, Config};

/// host 的 IPv4 地址。它没有 IPv4 地址时是空的：名字不存在，名下只有别的记录，或者写的是个 IPv6
/// 地址。问不出来（没有一台 DNS 服务器说得出结果）是错误。
///
/// 先后照 glibc 平常的配置（`hosts: files dns`）：host 写的就是地址，原样给回去；/etc/hosts 里有，
/// 就是那里写的；不然向 /etc/resolv.conf 里的 DNS 服务器问。localhost 和它下面的名字不拿去问
/// （RFC 6761），总是本机。两个文件每回都重新读，改了立刻算数；问来的结果不留着。
pub async fn lookup(host: &str) -> io::Result<Vec<Ipv4Addr>> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => return Ok(vec![address]),
        Ok(IpAddr::V6(_)) => return Ok(Vec::new()),
        Err(_) => {}
    }
    let listed = system::hosts(&read(system::HOSTS).await, host);
    if !listed.is_empty() {
        return Ok(listed);
    }
    if local(host) {
        return Ok(vec![Ipv4Addr::LOCALHOST]);
    }
    search(host, &Config::parse(&read(system::RESOLV_CONF).await)).await
}

/// 文件的内容。读不了就当它是空的：这两个文件没有也过得去，glibc 也是这样。
async fn read(path: &str) -> String {
    let bytes = tokio::fs::read(path).await.unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

/// 是不是 localhost，或者它下面的名字。
fn local(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase();
    name == "localhost" || name.ends_with(".localhost")
}

/// 照 config 向 DNS 服务器问：host 的几个写法挨个问，头一个有地址的算数。
async fn search(host: &str, config: &Config) -> io::Result<Vec<Ipv4Addr>> {
    for name in config.names(host) {
        let found = exchange::ask(config, &name).await?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::{TcpListener, UdpSocket};

    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);
    const NAME_ERROR: u8 = 3;
    const SERVER_FAILURE: u8 = 2;

    /// 假 DNS 服务器对一个名字的答法；没有交代的名字，它答“不存在”。
    #[derive(Clone)]
    enum Reply {
        /// 这些地址。
        Addresses(Vec<Ipv4Addr>),
        /// 一个答复码。
        Code(u8),
        /// 不答。
        Silence,
        /// 先来一份序号对不上的，带着别的地址，再来真的。
        Forged(Vec<Ipv4Addr>),
        /// UDP 上说装不下，TCP 上才给这些地址。
        OverTcp(Vec<Ipv4Addr>),
    }

    type Table = Vec<(String, Reply)>;

    /// 回环上的一台假 DNS 服务器，UDP 和 TCP 用同一个端口。
    struct Server {
        address: SocketAddr,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        async fn start(table: &[(&str, Reply)]) -> Self {
            let (udp, tcp) = loop {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                // TCP 挑到的端口，UDP 上碰巧让别人占着就再挑一个
                if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                    break (udp, tcp);
                }
            };
            let table: Table =
                table.iter().map(|(name, reply)| ((*name).to_owned(), reply.clone())).collect();
            let server = Self { address: udp.local_addr().unwrap(), asked: Arc::default() };
            tokio::spawn(serve_udp(udp, table.clone(), server.asked.clone()));
            tokio::spawn(serve_tcp(tcp, table));
            server
        }

        /// 经 UDP 问过它的名字，按先后。
        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    async fn serve_udp(socket: UdpSocket, table: Table, asked: Arc<Mutex<Vec<String>>>) {
        let mut buffer = [0; 512];
        loop {
            let (length, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..length];
            let name = asked_name(query);
            asked.lock().unwrap().push(name.clone());
            let replies = match told(&table, &name) {
                Reply::Addresses(addresses) => vec![reply(query, 0, &addresses)],
                Reply::Code(code) => vec![reply(query, code, &[])],
                Reply::Silence => Vec::new(),
                Reply::Forged(addresses) => {
                    let mut forged = reply(query, 0, &[Ipv4Addr::new(203, 0, 113, 66)]);
                    forged[0] ^= 0xFF;
                    vec![forged, reply(query, 0, &addresses)]
                }
                Reply::OverTcp(_) => {
                    let mut truncated = reply(query, 0, &[]);
                    truncated[2] |= 0x02;
                    vec![truncated]
                }
            };
            for message in replies {
                socket.send_to(&message, from).await.unwrap();
            }
        }
    }

    async fn serve_tcp(listener: TcpListener, table: Table) {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
            stream.read_exact(&mut query).await.unwrap();
            let message = match told(&table, &asked_name(&query)) {
                Reply::OverTcp(addresses) => reply(&query, 0, &addresses),
                _ => reply(&query, NAME_ERROR, &[]),
            };
            stream.write_u16(u16::try_from(message.len()).unwrap()).await.unwrap();
            stream.write_all(&message).await.unwrap();
        }
    }

    fn told(table: &Table, name: &str) -> Reply {
        let found = table.iter().find(|(listed, _)| listed == name);
        found.map_or(Reply::Code(NAME_ERROR), |(_, reply)| reply.clone())
    }

    /// 查询问的那个名字。
    fn asked_name(query: &[u8]) -> String {
        let mut labels = Vec::new();
        let mut rest = &query[12..];
        while rest[0] != 0 {
            let (label, tail) = rest[1..].split_at(usize::from(rest[0]));
            labels.push(String::from_utf8_lossy(label).into_owned());
            rest = tail;
        }
        labels.join(".")
    }

    /// 对 query 的答复：序号和问题照抄，每个地址一条 A 记录，名字是指回问题的指针。
    fn reply(query: &[u8], code: u8, addresses: &[Ipv4Addr]) -> Vec<u8> {
        let mut message = query.to_vec();
        message[2] |= 0x80;
        message[3] = 0x80 | code;
        message[7] = u8::try_from(addresses.len()).unwrap();
        for address in addresses {
            message.extend([0xC0, 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            message.extend(address.octets());
        }
        message
    }

    /// 只问这几台服务器的配置。等一台最多一秒，只问一轮。
    fn asking(servers: &[&Server]) -> Config {
        Config {
            servers: servers.iter().map(|server| server.address).collect(),
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(1),
            attempts: 1,
        }
    }

    #[tokio::test]
    async fn an_address_is_given_back_as_it_is_and_an_ipv6_one_has_no_ipv4_address() {
        assert_eq!(lookup("192.0.2.7").await.unwrap(), [Ipv4Addr::new(192, 0, 2, 7)]);
        assert!(lookup("::1").await.unwrap().is_empty());
        assert!(lookup("2001:db8::1").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn localhost_is_this_machine_and_no_server_is_asked_about_it() {
        for host in ["localhost", "LocalHost", "localhost.", "printer.localhost"] {
            assert!(local(host), "{host}");
        }
        for host in ["localhost.example", "notlocalhost", "local"] {
            assert!(!local(host), "{host}");
        }
        // 这台机器的 /etc/hosts 里有它也好，没有也好
        assert!(lookup("localhost").await.unwrap().contains(&Ipv4Addr::LOCALHOST));
        assert_eq!(lookup("printer.localhost").await.unwrap(), [Ipv4Addr::LOCALHOST]);
    }

    #[tokio::test]
    async fn the_first_server_that_knows_the_name_is_the_only_one_asked() {
        let other = Ipv4Addr::new(192, 0, 2, 2);
        let first = Server::start(&[("example.com", Reply::Addresses(vec![ADDRESS, other]))]).await;
        let second = Server::start(&[]).await;

        let found = search("example.com", &asking(&[&first, &second])).await.unwrap();
        assert_eq!(found, [ADDRESS, other]);
        assert_eq!(first.asked(), ["example.com"]);
        assert!(second.asked().is_empty());
    }

    #[tokio::test]
    async fn a_name_the_first_server_says_does_not_exist_is_not_asked_elsewhere() {
        let first = Server::start(&[]).await;
        let second = Server::start(&[("example.com", Reply::Addresses(vec![ADDRESS]))]).await;

        assert!(search("example.com", &asking(&[&first, &second])).await.unwrap().is_empty());
        assert!(second.asked().is_empty());
    }

    #[tokio::test]
    async fn a_server_that_stays_silent_or_cannot_answer_is_passed_over() {
        let silent = Server::start(&[("example.com", Reply::Silence)]).await;
        let failing = Server::start(&[("example.com", Reply::Code(SERVER_FAILURE))]).await;
        let good = Server::start(&[("example.com", Reply::Addresses(vec![ADDRESS]))]).await;

        let found = search("example.com", &asking(&[&silent, &failing, &good])).await.unwrap();
        assert_eq!(found, [ADDRESS]);
        assert_eq!(silent.asked(), ["example.com"]);
        assert_eq!(failing.asked(), ["example.com"]);
    }

    #[tokio::test]
    async fn when_no_server_has_an_answer_that_is_an_error_and_not_an_empty_list() {
        let failing = Server::start(&[("example.com", Reply::Code(SERVER_FAILURE))]).await;
        // 一个没有人在听的端口
        let nobody = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut config = asking(&[&failing]);
        config.servers.push(nobody);
        config.attempts = 2;

        let error = search("example.com", &config).await.unwrap_err().to_string();
        let expected = format!("the DNS server {nobody} could not resolve example.com: ");
        assert!(error.starts_with(&expected), "{error}");
        // 两轮都问过了
        assert_eq!(failing.asked(), ["example.com", "example.com"]);
    }

    #[tokio::test]
    async fn the_names_are_asked_one_after_another_until_one_has_an_address() {
        let server = Server::start(&[
            ("nas.lan", Reply::Addresses(vec![ADDRESS])),
            ("db.internal.lan", Reply::Addresses(vec![ADDRESS])),
        ])
        .await;
        let config = Config { search: vec!["lan".to_owned()], ..asking(&[&server]) };

        assert_eq!(search("nas", &config).await.unwrap(), [ADDRESS]);
        assert_eq!(search("db.internal", &config).await.unwrap(), [ADDRESS]);
        // 写全了的不接后缀
        assert!(search("nas.", &config).await.unwrap().is_empty());
        assert_eq!(server.asked(), ["nas.lan", "db.internal", "db.internal.lan", "nas"]);
    }

    #[tokio::test]
    async fn an_answer_that_does_not_fit_in_a_datagram_is_fetched_over_tcp() {
        let server = Server::start(&[("example.com", Reply::OverTcp(vec![ADDRESS]))]).await;
        assert_eq!(search("example.com", &asking(&[&server])).await.unwrap(), [ADDRESS]);
    }

    #[tokio::test]
    async fn a_reply_that_is_not_to_our_query_is_left_alone() {
        let server = Server::start(&[("example.com", Reply::Forged(vec![ADDRESS]))]).await;
        assert_eq!(search("example.com", &asking(&[&server])).await.unwrap(), [ADDRESS]);
    }

    #[tokio::test]
    async fn what_is_not_a_host_name_has_no_address_and_is_not_asked_about() {
        let server = Server::start(&[]).await;
        assert!(search("a..b", &asking(&[&server])).await.unwrap().is_empty());
        assert!(server.asked().is_empty());
    }
}
