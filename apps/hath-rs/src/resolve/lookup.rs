//! 解析入口与 DNS 查询交换：依次按 IP 字面量、`/etc/hosts`、`localhost`、`/etc/resolv.conf`（UDP 优先、截断回退 TCP）返回 IPv4 地址。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::resolve::message::{self, Answer};
use crate::resolve::system::{self, Config};

const DATAGRAM: usize = 4096;

/// 返回 `host` 的 IPv4 地址列表；不存在或仅有 IPv6 时返回空。
pub(crate) async fn lookup(host: &str) -> io::Result<Vec<Ipv4Addr>> {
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

async fn read(path: &str) -> String {
    let bytes = tokio::fs::read(path).await.unwrap_or_default();
    String::from_utf8_lossy(&bytes).into_owned()
}

fn local(host: &str) -> bool {
    let name = host.strip_suffix('.').unwrap_or(host).as_bytes();
    name.eq_ignore_ascii_case(b"localhost")
        || name.len() >= 10 && name[name.len() - 10..].eq_ignore_ascii_case(b".localhost")
}

async fn search(host: &str, config: &Config) -> io::Result<Vec<Ipv4Addr>> {
    for name in config.names(host) {
        let found = ask(config, &name).await?;
        if !found.is_empty() {
            return Ok(found);
        }
    }
    Ok(Vec::new())
}

async fn ask(config: &Config, name: &str) -> io::Result<Vec<Ipv4Addr>> {
    let Some(query) = message::query(fastrand::u16(..), name) else {
        return Ok(Vec::new());
    };
    let mut last = io::Error::other("there is no DNS server to ask");
    for _ in 0..config.attempts {
        for &server in &config.servers {
            let error = match timeout(config.timeout, exchange(server, &query)).await {
                Ok(Ok(addresses)) => return Ok(addresses),
                Ok(Err(error)) => error,
                Err(_) => io::ErrorKind::TimedOut.into(),
            };
            last = io::Error::new(
                error.kind(),
                format!("the DNS server {server} could not resolve {name}: {error}"),
            );
        }
    }
    Err(last)
}

async fn exchange(server: SocketAddr, query: &[u8]) -> io::Result<Vec<Ipv4Addr>> {
    let answer = match over_udp(server, query).await? {
        Answer::Truncated => over_tcp(server, query).await?,
        answer => answer,
    };
    match answer {
        Answer::Addresses(addresses) => Ok(addresses),
        Answer::Truncated => Err(io::Error::other("its answer does not fit even over TCP")),
        Answer::Failed(code) => {
            Err(io::Error::other(format!("it answered with the error code {code}")))
        }
    }
}

async fn over_udp(server: SocketAddr, query: &[u8]) -> io::Result<Answer> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0)).await?;
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buffer = [0; DATAGRAM];
    loop {
        let length = socket.recv(&mut buffer).await?;
        if let Some(answer) = message::answer(query, &buffer[..length]) {
            return Ok(answer);
        }
    }
}

async fn over_tcp(server: SocketAddr, query: &[u8]) -> io::Result<Answer> {
    let mut stream = TcpStream::connect(server).await?;
    let length = u16::try_from(query.len()).map_err(io::Error::other)?;
    let mut frame = [0u8; 2 + message::MAX_QUERY];
    let dst = &mut frame[..2 + query.len()];
    dst[..2].copy_from_slice(&length.to_be_bytes());
    dst[2..].copy_from_slice(query);
    stream.write_all(dst).await?;
    let mut len_buf = [0; 2];
    stream.read_exact(&mut len_buf).await?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(len_buf))];
    stream.read_exact(&mut reply).await?;
    message::answer(query, &reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "its answer could not be read"))
}

#[cfg(test)]
mod tests {
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::net::TcpListener;

    use super::*;

    const ADDRESS: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 1);

    #[derive(Clone)]
    enum Reply {
        Addresses(Vec<Ipv4Addr>),
        Code(u8),
        Silence,
        Forged(Vec<Ipv4Addr>),
        OverTcp(Vec<Ipv4Addr>),
        TcpTruncated,
        TcpGarbled,
    }

    type Table = Vec<(String, Reply)>;

    struct Server {
        address: SocketAddr,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Server {
        async fn start(table: &[(&str, Reply)]) -> Self {
            let (udp, tcp) = loop {
                let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
                if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                    break (udp, tcp);
                }
            };
            let table: Table = table.iter().map(|(n, r)| ((*n).to_owned(), r.clone())).collect();
            let server = Self { address: udp.local_addr().unwrap(), asked: Arc::default() };
            tokio::spawn(serve_udp(udp, table.clone(), server.asked.clone()));
            tokio::spawn(serve_tcp(tcp, table));
            server
        }

        fn asked(&self) -> Vec<String> {
            self.asked.lock().unwrap().clone()
        }
    }

    async fn serve_udp(socket: UdpSocket, table: Table, asked: Arc<Mutex<Vec<String>>>) {
        let mut buffer = [0; 512];
        loop {
            let (len, from) = socket.recv_from(&mut buffer).await.unwrap();
            let query = &buffer[..len];
            let name = asked_name(query);
            asked.lock().unwrap().push(name.clone());
            let replies = match told(&table, &name) {
                Reply::Addresses(a) => vec![reply(query, 0, &a)],
                Reply::Code(c) => vec![reply(query, c, &[])],
                Reply::Silence => Vec::new(),
                Reply::Forged(a) => {
                    let mut f = reply(query, 0, &[Ipv4Addr::new(203, 0, 113, 66)]);
                    f[0] ^= 0xFF;
                    vec![f, reply(query, 0, &a)]
                }
                Reply::OverTcp(_) | Reply::TcpTruncated | Reply::TcpGarbled => {
                    let mut t = reply(query, 0, &[]);
                    t[2] |= 0x02;
                    vec![t]
                }
            };
            for msg in replies {
                socket.send_to(&msg, from).await.unwrap();
            }
        }
    }

    async fn serve_tcp(listener: TcpListener, table: Table) {
        loop {
            let (mut s, _) = listener.accept().await.unwrap();
            let mut q = vec![0; usize::from(s.read_u16().await.unwrap())];
            s.read_exact(&mut q).await.unwrap();
            let msg = match told(&table, &asked_name(&q)) {
                Reply::OverTcp(a) => reply(&q, 0, &a),
                Reply::TcpTruncated => {
                    let mut t = reply(&q, 0, &[]);
                    t[2] |= 0x02;
                    t
                }
                Reply::TcpGarbled => vec![0, 0],
                _ => reply(&q, 3, &[]),
            };
            s.write_u16(u16::try_from(msg.len()).unwrap()).await.unwrap();
            s.write_all(&msg).await.unwrap();
        }
    }

    fn told(table: &Table, name: &str) -> Reply {
        table.iter().find(|(l, _)| l == name).map_or(Reply::Code(3), |(_, r)| r.clone())
    }

    fn asked_name(query: &[u8]) -> String {
        let (mut labels, mut rest) = (Vec::new(), &query[12..]);
        while rest[0] != 0 {
            let (label, tail) = rest[1..].split_at(usize::from(rest[0]));
            labels.push(String::from_utf8_lossy(label).into_owned());
            rest = tail;
        }
        labels.join(".")
    }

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

    fn asking(servers: &[SocketAddr]) -> Config {
        Config {
            servers: servers.to_vec(),
            search: Vec::new(),
            ndots: 1,
            timeout: Duration::from_secs(1),
            attempts: 1,
        }
    }

    #[tokio::test]
    async fn ip_literals_localhost_and_invalid_names() {
        assert_eq!(lookup("192.0.2.7").await.unwrap(), [Ipv4Addr::new(192, 0, 2, 7)]);
        assert!(lookup("::1").await.unwrap().is_empty());
        assert!(lookup("2001:db8::1").await.unwrap().is_empty());
        for host in ["localhost", "LocalHost", "localhost.", "printer.localhost"] {
            assert!(local(host), "{host}");
        }
        for host in ["localhost.example", "notlocalhost", "local"] {
            assert!(!local(host), "{host}");
        }
        assert!(lookup("localhost").await.unwrap().contains(&Ipv4Addr::LOCALHOST));
        assert_eq!(lookup("printer.localhost").await.unwrap(), [Ipv4Addr::LOCALHOST]);
        assert!(lookup("a..b").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn server_ordering_failover_and_errors() {
        let other = Ipv4Addr::new(192, 0, 2, 2);
        let first = Server::start(&[("example.com", Reply::Addresses(vec![ADDRESS, other]))]).await;
        let second = Server::start(&[]).await;
        assert_eq!(
            search("example.com", &asking(&[first.address, second.address])).await.unwrap(),
            [ADDRESS, other]
        );
        assert_eq!(first.asked(), ["example.com"]);
        assert!(second.asked().is_empty());

        assert!(
            search("example.com", &asking(&[second.address, first.address]))
                .await
                .unwrap()
                .is_empty()
        );
        assert_eq!(first.asked(), ["example.com"]);

        let silent = Server::start(&[("example.com", Reply::Silence)]).await;
        let failing = Server::start(&[("example.com", Reply::Code(2))]).await;
        let good = Server::start(&[("example.com", Reply::Addresses(vec![ADDRESS]))]).await;
        assert_eq!(
            search("example.com", &asking(&[silent.address, failing.address, good.address]))
                .await
                .unwrap(),
            [ADDRESS]
        );
        assert_eq!(
            (silent.asked(), failing.asked()),
            (vec!["example.com".into()], vec!["example.com".into()])
        );

        let nobody = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let mut cfg = asking(&[failing.address, nobody]);
        cfg.attempts = 2;
        let err = search("example.com", &cfg).await.unwrap_err().to_string();
        assert!(
            err.starts_with(&format!("the DNS server {nobody} could not resolve example.com: ")),
            "{err}"
        );
        assert_eq!(failing.asked().len(), 3);
        assert!(
            ask(&asking(&[]), "example.com")
                .await
                .unwrap_err()
                .to_string()
                .contains("no DNS server")
        );
    }

    #[tokio::test]
    async fn search_suffixes_tcp_fallback_ipv6_and_forged_replies() {
        let server = Server::start(&[
            ("nas.lan", Reply::Addresses(vec![ADDRESS])),
            ("db.internal.lan", Reply::Addresses(vec![ADDRESS])),
            ("big.example", Reply::OverTcp(vec![ADDRESS])),
            ("spoof.example", Reply::Forged(vec![ADDRESS])),
            ("trunc.example", Reply::TcpTruncated),
            ("bad.example", Reply::TcpGarbled),
        ])
        .await;
        let cfg = Config { search: vec!["lan".to_owned()], ..asking(&[server.address]) };
        assert_eq!(search("nas", &cfg).await.unwrap(), [ADDRESS]);
        assert_eq!(search("db.internal", &cfg).await.unwrap(), [ADDRESS]);
        assert!(search("nas.", &cfg).await.unwrap().is_empty());
        assert_eq!(server.asked(), ["nas.lan", "db.internal", "db.internal.lan", "nas"]);

        let bare = asking(&[server.address]);
        assert_eq!(search("big.example", &bare).await.unwrap(), [ADDRESS]);
        assert_eq!(search("spoof.example", &bare).await.unwrap(), [ADDRESS]);
        assert!(search("a..b", &bare).await.unwrap().is_empty());
        assert!(
            search("trunc.example", &bare).await.unwrap_err().to_string().contains("even over TCP")
        );
        assert_eq!(
            search("bad.example", &bare).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );

        let udp6 = UdpSocket::bind("[::1]:0").await.unwrap();
        let addr6 = udp6.local_addr().unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            let (len, from) = udp6.recv_from(&mut buf).await.unwrap();
            udp6.send_to(&reply(&buf[..len], 0, &[ADDRESS]), from).await.unwrap();
        });
        assert_eq!(ask(&asking(&[addr6]), "example.com").await.unwrap(), [ADDRESS]);
    }
}
