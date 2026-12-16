//! 图片代理：SOCKS5（远端解析域名）和 HTTP CONNECT 隧道。

use std::fmt;
use std::io;
use std::net::Ipv4Addr;

use base64::prelude::{BASE64_STANDARD, Engine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

const MAX_REPLY_HEAD: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Socks,
    Http,
}

/// 解析后的图片代理配置。
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct Proxy {
    pub(crate) kind: Kind,
    pub(crate) host: String,
    pub(crate) port: u16,
    login: Option<(String, String)>,
    /// HTTP 代理认证所需的 `Proxy-Authorization` 头内容。
    pub(crate) auth: Option<String>,
}

/// 账号和密码不印出来：这个类型哪天被打进日志，也漏不出去。
impl fmt::Debug for Proxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Self { kind, host, port, login: _, auth: _ } = self;
        f.debug_struct("Proxy")
            .field("kind", kind)
            .field("host", host)
            .field("port", port)
            .finish_non_exhaustive()
    }
}

impl Proxy {
    /// 解析 `socks5h://`、`socks5://` 或 `http://` 代理地址。
    pub(crate) fn parse(url: &str) -> Option<Self> {
        let (scheme, rest) = url.split_once("://")?;
        let kind = match scheme {
            "socks5h" | "socks5" => Kind::Socks,
            "http" => Kind::Http,
            _ => return None,
        };
        let rest = rest.trim_end_matches('/');
        let (login, address) = match rest.rsplit_once('@') {
            Some((login, address)) => {
                let (user, password) = login.split_once(':').unwrap_or((login, ""));
                (Some((unescape(user)?, unescape(password)?)), address)
            }
            None => (None, rest),
        };
        let (host, port) = address.rsplit_once(':')?;
        if host.is_empty() {
            return None;
        }
        let auth = login.as_ref().map(|(user, pass)| {
            format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{pass}")))
        });
        Some(Self { kind, host: host.to_owned(), port: port.parse().ok()?, login, auth })
    }

    /// 在 `stream` 上完成 SOCKS5 握手并请求连接到 `host:port`。
    pub(crate) async fn socks5(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let greeting: &[u8] = if self.login.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(greeting).await?;
        let mut chosen = [0; 2];
        stream.read_exact(&mut chosen).await?;
        match (chosen, &self.login) {
            ([5, 0], _) => {}
            ([5, 2], Some((user, password))) => {
                let what = "user name or password";
                let login = [&[1][..], &field(user, what)?, &field(password, what)?].concat();
                stream.write_all(&login).await?;
                stream.read_exact(&mut chosen).await?;
                if chosen[1] != 0 {
                    let refused = "the SOCKS proxy does not accept the user name and password";
                    return Err(io::Error::other(refused));
                }
            }
            _ => return Err(io::Error::other("the SOCKS proxy wants authentication")),
        }

        let mut req = vec![5, 1, 0];
        match host.parse::<Ipv4Addr>() {
            Ok(ip) => {
                req.push(1);
                req.extend(ip.octets());
            }
            Err(_) => {
                req.push(3);
                req.extend(field(host, "host name")?);
            }
        }
        req.extend(port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        let alien = || io::Error::other("the proxy does not speak SOCKS5");
        let [5, result, _, kind] = reply else {
            return Err(alien());
        };
        if result != 0 {
            let refused = format!("the SOCKS proxy could not connect (code {result})");
            return Err(io::Error::other(refused));
        }
        let bound = match kind {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => return Err(alien()),
        };
        stream.read_exact(&mut [0; 257][..bound + 2]).await?;
        Ok(())
    }

    /// 在 `stream` 上通过 HTTP `CONNECT` 建立到 `host:port` 的隧道。
    pub(crate) async fn tunnel(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let auth = self.auth.as_ref().map(|auth| format!("Proxy-Authorization: {auth}\r\n"));
        let auth = auth.unwrap_or_default();
        let req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n{auth}\r\n");
        stream.write_all(req.as_bytes()).await?;

        let mut head = Vec::with_capacity(256);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_REPLY_HEAD {
                return Err(io::Error::other("the proxy's answer is too long"));
            }
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8_lossy(&head);
        match head.split(' ').nth(1).unwrap_or_default() {
            "200" => Ok(()),
            status => Err(io::Error::other(format!("the proxy refused the tunnel ({status})"))),
        }
    }
}

/// SOCKS 报文里带一字节长度前缀的字段。
fn field(text: &str, what: &str) -> io::Result<Vec<u8>> {
    let length = u8::try_from(text.len())
        .map_err(|_| io::Error::other(format!("the {what} is too long for SOCKS")))?;
    Ok([&[length], text.as_bytes()].concat())
}

fn unescape(text: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        rest = tail;
        bytes.push(if *first == b'%' {
            let (code, after) = tail.split_at_checked(2)?;
            rest = after;
            u8::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok()?
        } else {
            *first
        });
    }
    String::from_utf8(bytes).ok()
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// 一对已连上的套接字：客户端那头，加上服务端那头（已写完 `reply` 并关了写的一头，须保持存活）。
    async fn pair(reply: &[u8]) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) =
            tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let (client, mut server) = (client.unwrap(), server.unwrap().0);
        server.write_all(reply).await.unwrap();
        server.shutdown().await.unwrap();
        (client, server)
    }

    #[test]
    fn parse_proxy_urls_and_credentials() {
        let socks = Proxy::parse("socks5h://proxy.local:1080").unwrap();
        let parts = (socks.kind, socks.host.as_str(), socks.port, socks.auth.as_deref());
        assert_eq!(parts, (Kind::Socks, "proxy.local", 1080, None));
        assert_eq!(Proxy::parse("socks5://proxy.local:1080/"), Some(socks));
        assert_eq!(Proxy::parse("http://10.0.0.1:8080").unwrap().kind, Kind::Http);
        for odd in [
            "ftp://10.0.0.1:21",
            "https://10.0.0.1:443",
            "10.0.0.1:8080",
            "http://10.0.0.1",
            "http://10.0.0.1:port",
            "http://:8080",
            "http://user:p%4@10.0.0.1:8080",
            "http://%zz@10.0.0.1:8080",
            "http://%aé@10.0.0.1:8080",
        ] {
            assert_eq!(Proxy::parse(odd), None, "{odd}");
        }
        let login = |url| Proxy::parse(url).unwrap().login.unwrap();
        assert_eq!(
            login("http://us%40er:p%3A%2F%25@10.0.0.1:8080"),
            ("us@er".into(), "p:/%".into())
        );
        assert_eq!(login("http://user@10.0.0.1:8080"), ("user".into(), String::new()));
        // 印出来的样子里没有账号、密码和由它们编出来的认证头
        let shown = format!("{:?}", Proxy::parse("http://someone:secret@10.0.0.1:8080").unwrap());
        assert_eq!(shown, "Proxy { kind: Http, host: \"10.0.0.1\", port: 8080, .. }");
    }

    #[tokio::test]
    async fn socks5_and_tunnel_answers() {
        let (login, plain) = ("socks5://user:pass@127.0.0.1:1", "socks5://127.0.0.1:1");
        let long_user = format!("socks5://{}:p@127.0.0.1:1", "u".repeat(256));
        let long_password = format!("socks5://u:{}@127.0.0.1:1", "p".repeat(256));
        let (long_host, ipv6) = ("a".repeat(256), [&[5, 0, 5, 0, 0, 4][..], &[0; 18]].concat());
        let too_long = "the user name or password is too long for SOCKS";
        // （代理地址，目标主机，代理的回复，期望的错误片段；空串表示握手成功）
        let cases: &[(&str, &str, &[u8], &str)] = &[
            // 要认证时对端选“无需认证”也行；IPv6 和域名形式的绑定地址
            (login, "127.0.0.1", &ipv6, ""),
            (login, "example.com", &[5, 0, 5, 0, 0, 3, 1, b'x', 0, 80], ""),
            (login, "example.com", &[5, 2, 1, 1], "does not accept the user name and password"),
            (plain, "127.0.0.1", &[5, 0, 4, 0, 0, 1], "does not speak SOCKS5"),
            (plain, "127.0.0.1", &[5, 0, 5, 1, 0, 1], "could not connect (code 1)"),
            (plain, "127.0.0.1", &[5, 0, 5, 0, 0, 9], "does not speak SOCKS5"),
            (plain, "127.0.0.1", &[5, 2], "wants authentication"),
            (plain, &long_host, &[5, 0], "the host name is too long for SOCKS"),
            (&long_user, "127.0.0.1", &[5, 2], too_long),
            (&long_password, "127.0.0.1", &[5, 2], too_long),
            // 话说到一半断了
            (plain, "127.0.0.1", &[], "UnexpectedEof"),
            (login, "127.0.0.1", &[5, 2], "UnexpectedEof"),
            (plain, "127.0.0.1", &[5, 0], "UnexpectedEof"),
            (plain, "127.0.0.1", &[5, 0, 5, 0, 0, 3], "UnexpectedEof"),
            (plain, "127.0.0.1", &[5, 0, 5, 0, 0, 1], "UnexpectedEof"),
        ];
        for &(proxy, host, reply, expected) in cases {
            let (mut client, _server) = pair(reply).await;
            let result = Proxy::parse(proxy).unwrap().socks5(&mut client, host, 80).await;
            let error =
                result.err().map_or_default(|error| format!("{error} ({:?})", error.kind()));
            assert!(error.contains(expected) && error.is_empty() == expected.is_empty(), "{error}");
        }

        let http = Proxy::parse("http://127.0.0.1:1").unwrap();
        for (reply, expected) in [
            (&b"HTTP/1.1 407 Auth\r\n\r\n"[..], "the proxy refused the tunnel (407)"),
            (&[b'A'; MAX_REPLY_HEAD + 10], "the proxy's answer is too long"),
            (b"HTTP/1.1 200", "UnexpectedEof"),
        ] {
            let (mut client, _server) = pair(reply).await;
            let error = http.tunnel(&mut client, "example.com", 443).await.unwrap_err();
            assert!(format!("{error} ({:?})", error.kind()).contains(expected), "{error}");
        }
    }
}
