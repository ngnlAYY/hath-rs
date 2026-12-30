//! 解析入口与 DNS 查询交换：依次按 IP 字面量、`/etc/hosts`、`localhost`、DNS 服务器（UDP 优先、截断回退 TCP）返回 IPv4 地址。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::resolve::dns::Dns;
use crate::resolve::message::{self, Answer};
use crate::resolve::system::{self, Config};

const DATAGRAM: usize = 4096;

/// 返回 `host` 的 IPv4 地址列表，`/etc/hosts` 里没有的问 `dns`；不存在或仅有 IPv6 时返回空。
pub(crate) async fn lookup(host: &str, dns: Dns) -> io::Result<Vec<Ipv4Addr>> {
    match host.parse::<IpAddr>() {
        Ok(IpAddr::V4(address)) => return Ok(vec![address]),
        Ok(IpAddr::V6(_)) => return Ok(Vec::new()),
        Err(_) => {}
    }
    let listed = system::hosts(&read("/etc/hosts").await, host);
    if !listed.is_empty() {
        return Ok(listed);
    }
    if local(host) {
        return Ok(vec![Ipv4Addr::LOCALHOST]);
    }
    let config = match dns.servers_for(host) {
        Some(servers) => Config::asking(servers),
        None => Config::parse(&read("/etc/resolv.conf").await),
    };
    search(host, &config).await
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

/// 按搜索名单逐个查；有一个名字查到地址（或服务器都答不了）就停。
async fn search(host: &str, config: &Config) -> io::Result<Vec<Ipv4Addr>> {
    'names: for name in config.names(host) {
        let Some(query) = message::query(fastrand::u16(..), &name) else {
            continue;
        };
        let mut last = io::Error::other("there is no DNS server to ask");
        for _ in 0..config.attempts {
            for &server in &config.servers {
                let error = match timeout(config.timeout, exchange(server, &query)).await {
                    Ok(Ok(found)) if found.is_empty() => continue 'names,
                    Ok(Ok(found)) => return Ok(found),
                    Ok(Err(error)) => error,
                    Err(_) => io::ErrorKind::TimedOut.into(),
                };
                last = io::Error::new(
                    error.kind(),
                    format!("the DNS server {server} could not resolve {name}: {error}"),
                );
            }
        }
        return Err(last);
    }
    Ok(Vec::new())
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
    stream.write_all(&[&length.to_be_bytes(), query].concat()).await?;
    let mut reply = vec![0; usize::from(stream.read_u16().await?)];
    stream.read_exact(&mut reply).await?;
    message::answer(query, &reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "its answer could not be read"))
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::time::Duration;

    use parking_lot::Mutex;
    use tokio::net::TcpListener;

    use super::*;

    const FOUND: [Ipv4Addr; 2] = [Ipv4Addr::new(192, 0, 2, 1), Ipv4Addr::new(192, 0, 2, 2)];

    #[derive(Clone, Copy)]
    enum Reply {
        Found,
        Code(u8),
        Silence,
        /// 先来一个序号不对的假回复，再来真的
        Forged,
        /// 以下三种在 UDP 上都说截断了；TCP 上分别给出地址、又说截断、乱码
        OverTcp,
        TcpTruncated,
        TcpGarbled,
    }

    /// 在 `at` 上开一个假 DNS 服务器（UDP、TCP 同端口），`kind` 按名字定怎么答；返回地址和 UDP 上问过的名字。
    async fn dns(at: &str, kind: fn(&str) -> Reply) -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
        let (udp, tcp) = loop {
            let tcp = TcpListener::bind(at).await.unwrap();
            if let Ok(udp) = UdpSocket::bind(tcp.local_addr().unwrap()).await {
                break (udp, tcp);
            }
        };
        let address = udp.local_addr().unwrap();
        let asked = Arc::<Mutex<Vec<String>>>::default();
        let seen = asked.clone();
        tokio::spawn(async move {
            let mut buffer = [0; 512];
            loop {
                let (length, from) = udp.recv_from(&mut buffer).await.unwrap();
                let query = &buffer[..length];
                let name = asked_name(query);
                let replies = match kind(&name) {
                    Reply::Found => vec![reply(query, 0, &FOUND)],
                    Reply::Code(code) => vec![reply(query, code, &[])],
                    Reply::Silence => Vec::new(),
                    Reply::Forged => {
                        let mut forged = reply(query, 0, &[Ipv4Addr::new(203, 0, 113, 66)]);
                        forged[0] ^= 0xFF;
                        vec![forged, reply(query, 0, &FOUND)]
                    }
                    Reply::OverTcp | Reply::TcpTruncated | Reply::TcpGarbled => {
                        let mut truncated = reply(query, 0, &[]);
                        truncated[2] |= 0x02;
                        vec![truncated]
                    }
                };
                seen.lock().push(name);
                for message in replies {
                    udp.send_to(&message, from).await.unwrap();
                }
            }
        });
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = tcp.accept().await.unwrap();
                let mut query = vec![0; usize::from(stream.read_u16().await.unwrap())];
                stream.read_exact(&mut query).await.unwrap();
                let mut message = reply(&query, 0, &FOUND);
                match kind(&asked_name(&query)) {
                    Reply::TcpTruncated => message[2] |= 0x02,
                    Reply::TcpGarbled => message = vec![0, 0],
                    _ => {}
                }
                let length = u16::try_from(message.len()).unwrap().to_be_bytes();
                stream.write_all(&[&length[..], &message].concat()).await.unwrap();
            }
        });
        (address, asked)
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

    fn asking(servers: &[SocketAddr], attempts: usize) -> Config {
        let (search, timeout) = (vec!["lan".to_owned()], Duration::from_secs(1));
        Config { servers: servers.to_vec(), search, ndots: 1, timeout, attempts }
    }

    #[tokio::test]
    async fn literals_hosts_and_localhost() {
        let lookup = |host| lookup(host, Dns::System);
        assert_eq!(lookup("192.0.2.7").await.unwrap(), [Ipv4Addr::new(192, 0, 2, 7)]);
        assert!(lookup("2001:db8::1").await.unwrap().is_empty());
        let names = ["LocalHost.", "a.localhost", "localhost.example", "notlocalhost"];
        assert_eq!(names.map(local), [true, true, false, false]);
        assert!(lookup("localhost").await.unwrap().contains(&Ipv4Addr::LOCALHOST));
        assert_eq!(lookup("printer.localhost").await.unwrap(), [Ipv4Addr::LOCALHOST]);
        assert!(lookup("a..b").await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn named_servers_are_asked_for_the_name_as_it_is() {
        let (server, asked) = dns("127.0.0.1:0", |name| match name {
            "example.com" => Reply::Found,
            _ => Reply::Code(3),
        })
        .await;
        let named = Dns::parse(&server.to_string()).unwrap();
        assert_eq!(lookup("example.com", named).await.unwrap(), FOUND);
        assert!(lookup("missing.example", named).await.unwrap().is_empty());
        assert_eq!(*asked.lock(), ["example.com", "missing.example"]);
    }

    #[tokio::test(start_paused = true)]
    async fn servers_are_asked_in_turn_until_one_answers() {
        let (good, good_asked) = dns("127.0.0.1:0", |_| Reply::Found).await;
        let (empty, _) = dns("127.0.0.1:0", |_| Reply::Code(3)).await;
        let (silent, silent_asked) = dns("127.0.0.1:0", |_| Reply::Silence).await;
        let (failing, failing_asked) = dns("127.0.0.1:0", |_| Reply::Code(2)).await;
        let once = |servers: &[SocketAddr]| asking(servers, 1);
        // 答“没有这个名字”也算答了，不再问下一台
        assert_eq!(search("example.com.", &once(&[good, empty])).await.unwrap(), FOUND);
        assert!(search("example.com.", &once(&[empty, good])).await.unwrap().is_empty());
        assert_eq!(good_asked.lock().len(), 1);
        // 不出声的、答错误码的跳过
        let answered = search("example.com.", &once(&[silent, failing, good])).await;
        assert_eq!(answered.unwrap(), FOUND);
        assert_eq!((silent_asked.lock().len(), failing_asked.lock().len()), (1, 1));
        // 都答不了时报最后一台的错；每台问 attempts 遍
        let nobody = UdpSocket::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap();
        let error = search("example.com.", &asking(&[failing, nobody], 2)).await.unwrap_err();
        let prefix = format!("the DNS server {nobody} could not resolve example.com.: ");
        assert!(error.to_string().starts_with(&prefix), "{error}");
        assert_eq!(failing_asked.lock().len(), 3);

        let (six, _) = dns("[::1]:0", |_| Reply::Found).await;
        assert_eq!(search("example.com.", &once(&[six])).await.unwrap(), FOUND);
    }

    #[tokio::test]
    async fn search_suffixes_tcp_fallback_and_forged_replies() {
        let (server, asked) = dns("127.0.0.1:0", |name| match name {
            "nas.lan" | "db.internal.lan" => Reply::Found,
            "big.example" => Reply::OverTcp,
            "spoof.example" => Reply::Forged,
            "trunc.example" => Reply::TcpTruncated,
            "bad.example" => Reply::TcpGarbled,
            _ => Reply::Code(3),
        })
        .await;
        let config = asking(&[server], 1);
        for host in ["nas", "db.internal", "big.example.", "spoof.example."] {
            assert_eq!(search(host, &config).await.unwrap(), FOUND, "{host}");
        }
        assert!(search("nas.", &config).await.unwrap().is_empty());
        let names =
            ["nas.lan", "db.internal", "db.internal.lan", "big.example", "spoof.example", "nas"];
        assert_eq!(*asked.lock(), names);
        let error = search("trunc.example.", &config).await.unwrap_err();
        assert!(error.to_string().ends_with(": its answer does not fit even over TCP"), "{error}");
        let error = search("bad.example.", &config).await.unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
    }
}
