//! 图片代理：SOCKS5（远端解析域名）和 HTTP CONNECT 隧道。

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
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Proxy {
    pub(crate) kind: Kind,
    pub(crate) host: String,
    pub(crate) port: u16,
    login: Option<(String, String)>,
    auth: Option<String>,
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

    /// HTTP 代理认证所需的 `Proxy-Authorization` 头内容。
    pub(crate) fn authorization(&self) -> Option<&str> {
        self.auth.as_deref()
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
            ([5, 2], Some((user, password))) => authenticate(stream, user, password).await?,
            _ => return Err(refused("the SOCKS proxy wants authentication")),
        }

        let mut req = vec![5, 1, 0];
        match host.parse::<Ipv4Addr>() {
            Ok(ip) => {
                req.push(1);
                req.extend(ip.octets());
            }
            Err(_) => {
                let length = u8::try_from(host.len())
                    .map_err(|_| refused("the host name is too long for SOCKS"))?;
                req.extend([3, length]);
                req.extend(host.as_bytes());
            }
        }
        req.extend(port.to_be_bytes());
        stream.write_all(&req).await?;

        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        let [5, result, _, kind] = reply else {
            return Err(refused("the proxy does not speak SOCKS5"));
        };
        if result != 0 {
            return Err(refused(format!("the SOCKS proxy could not connect (code {result})")));
        }
        let bound = match kind {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => return Err(refused("the proxy does not speak SOCKS5")),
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
        let mut req = format!("CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(auth) = self.authorization() {
            req.push_str(&format!("Proxy-Authorization: {auth}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await?;

        let mut head = Vec::with_capacity(256);
        while !head.ends_with(b"\r\n\r\n") {
            if head.len() >= MAX_REPLY_HEAD {
                return Err(refused("the proxy's answer is too long"));
            }
            head.push(stream.read_u8().await?);
        }
        let head = String::from_utf8_lossy(&head);
        let status = head.split(' ').nth(1).unwrap_or_default();
        if status == "200" {
            Ok(())
        } else {
            Err(refused(format!("the proxy refused the tunnel ({status})")))
        }
    }
}

fn refused(reason: impl Into<String>) -> io::Error {
    io::Error::other(reason.into())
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

async fn authenticate(stream: &mut TcpStream, user: &str, password: &str) -> io::Result<()> {
    let field = |s: &str| {
        u8::try_from(s.len())
            .map_err(|_| refused("the user name or password is too long for SOCKS"))
    };
    let mut request = vec![1, field(user)?];
    request.extend(user.as_bytes());
    request.push(field(password)?);
    request.extend(password.as_bytes());
    stream.write_all(&request).await?;

    let mut verdict = [0; 2];
    stream.read_exact(&mut verdict).await?;
    if verdict[1] == 0 {
        Ok(())
    } else {
        Err(refused("the SOCKS proxy does not accept the user name and password"))
    }
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpListener;

    use super::*;

    /// 一对已连上的套接字：客户端那头，加上服务端那头（已写入 `reply`，须保持存活）。
    async fn pair(reply: &'static [u8]) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let (client, server) =
            tokio::join!(TcpStream::connect(listener.local_addr().unwrap()), listener.accept());
        let (client, mut server) = (client.unwrap(), server.unwrap().0);
        server.write_all(reply).await.unwrap();
        (client, server)
    }

    #[test]
    fn parse_proxy_urls_and_credentials() {
        let socks = Proxy::parse("socks5h://proxy.local:1080").unwrap();
        assert_eq!(
            (socks.kind, socks.host.as_str(), socks.port),
            (Kind::Socks, "proxy.local", 1080)
        );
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
        ] {
            assert_eq!(Proxy::parse(odd), None, "{odd}");
        }

        let named = Proxy::parse("http://user:pass@10.0.0.1:8080").unwrap();
        assert_eq!(named.authorization(), Some("Basic dXNlcjpwYXNz"));
        assert_eq!(Proxy::parse("http://10.0.0.1:8080").unwrap().authorization(), None);
        let escaped = Proxy::parse("http://us%40er:p%3A%2F%25@10.0.0.1:8080").unwrap();
        assert_eq!(escaped.login, Some(("us@er".to_owned(), "p:/%".to_owned())));
        let no_pass = Proxy::parse("http://user@10.0.0.1:8080").unwrap();
        assert_eq!(no_pass.login, Some(("user".to_owned(), String::new())));
    }

    #[tokio::test]
    async fn socks5_edge_and_error_cases() {
        let long_user = format!("socks5://{}:p@127.0.0.1:1080", "u".repeat(256));
        let long_host = "a".repeat(256);
        // （代理地址，目标主机，服务端的回复，期望的错误片段；`None` 表示握手成功）
        let cases: [(&str, &str, &[u8], Option<&str>); 9] = [
            // 代理要求认证时，对端先选“无需认证”也行；IPv6 的绑定地址
            (
                "socks5://user:pass@127.0.0.1:1080",
                "127.0.0.1",
                &[5, 0, 5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 80],
                None,
            ),
            // 域名形式的绑定地址
            (
                "socks5://user:pass@127.0.0.1:1080",
                "example.com",
                &[5, 0, 5, 0, 0, 3, 1, b'x', 0, 80],
                None,
            ),
            (
                "socks5://user:pass@127.0.0.1:1080",
                "example.com",
                &[5, 2, 1, 1],
                Some("user name and password"),
            ),
            (
                "socks5://127.0.0.1:1080",
                "127.0.0.1",
                &[5, 0, 4, 0, 0, 1],
                Some("does not speak SOCKS5"),
            ),
            ("socks5://127.0.0.1:1080", "127.0.0.1", &[5, 0, 5, 1, 0, 1], Some("code 1")),
            (
                "socks5://127.0.0.1:1080",
                "127.0.0.1",
                &[5, 0, 5, 0, 0, 9],
                Some("does not speak SOCKS5"),
            ),
            ("socks5://127.0.0.1:1080", "127.0.0.1", &[5, 2], Some("wants authentication")),
            ("socks5://127.0.0.1:1080", &long_host, &[5, 0], Some("too long for SOCKS")),
            (&long_user, "127.0.0.1", &[5, 2], Some("too long for SOCKS")),
        ];
        for (proxy, host, reply, expected) in cases {
            let (mut client, _server) = pair(reply).await;
            let result = Proxy::parse(proxy).unwrap().socks5(&mut client, host, 80).await;
            match expected {
                None => result.unwrap(),
                Some(text) => {
                    let error = result.unwrap_err().to_string();
                    assert!(error.contains(text), "{host} {reply:?}: {error}");
                }
            }
        }
    }

    #[tokio::test]
    async fn http_tunnel_refusal_and_oversized_head() {
        let proxy = Proxy::parse("http://127.0.0.1:8080").unwrap();
        for (reply, expected) in
            [(&b"HTTP/1.1 407 Auth\r\n\r\n"[..], "407"), (&[b'A'; MAX_REPLY_HEAD + 10], "too long")]
        {
            let (mut client, _server) = pair(reply).await;
            let error = proxy.tunnel(&mut client, "example.com", 443).await.unwrap_err();
            assert!(error.to_string().contains(expected), "{error}");
        }
    }
}
