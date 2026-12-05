//! 图片代理：SOCKS5（远端解析域名）和 HTTP CONNECT 隧道。

use std::fmt::Write as _;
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
            let mut header = String::from("Basic ");
            let mut raw = String::with_capacity(user.len() + pass.len() + 1);
            raw.push_str(user);
            raw.push(':');
            raw.push_str(pass);
            BASE64_STANDARD.encode_string(raw, &mut header);
            header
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

        let mut req = [0u8; 262];
        req[..3].copy_from_slice(&[5, 1, 0]);
        let mut len = 3;
        match host.parse::<Ipv4Addr>() {
            Ok(ip) => {
                req[len] = 1;
                req[len + 1..len + 5].copy_from_slice(&ip.octets());
                len += 5;
            }
            Err(_) => {
                let hlen = u8::try_from(host.len())
                    .map_err(|_| refused("the host name is too long for SOCKS"))?;
                req[len] = 3;
                req[len + 1] = hlen;
                req[len + 2..len + 2 + host.len()].copy_from_slice(host.as_bytes());
                len += 2 + host.len();
            }
        }
        req[len..len + 2].copy_from_slice(&port.to_be_bytes());
        stream.write_all(&req[..len + 2]).await?;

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
        let mut rest = [0u8; 257];
        stream.read_exact(&mut rest[..bound + 2]).await?;
        Ok(())
    }

    /// 在 `stream` 上通过 HTTP `CONNECT` 建立到 `host:port` 的隧道。
    pub(crate) async fn tunnel(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let mut req = String::with_capacity(64 + host.len() * 2);
        let _ = write!(req, "CONNECT {host}:{port} HTTP/1.1\r\nHost: {host}:{port}\r\n");
        if let Some(auth) = self.authorization() {
            let _ = write!(req, "Proxy-Authorization: {auth}\r\n");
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
    if !text.contains('%') {
        return Some(text.to_owned());
    }
    let mut bytes = Vec::with_capacity(text.len());
    let mut rest = text.as_bytes();
    while let [first, tail @ ..] = rest {
        if *first == b'%' {
            let (code, tail) = tail.split_at_checked(2)?;
            bytes.push(u8::from_str_radix(std::str::from_utf8(code).ok()?, 16).ok()?);
            rest = tail;
        } else {
            bytes.push(*first);
            rest = tail;
        }
    }
    String::from_utf8(bytes).ok()
}

async fn authenticate(stream: &mut TcpStream, user: &str, password: &str) -> io::Result<()> {
    let field = |s: &str| {
        u8::try_from(s.len())
            .map_err(|_| refused("the user name or password is too long for SOCKS"))
    };
    let (ulen, plen) = (field(user)?, field(password)?);
    let mut buf = [0u8; 513];
    buf[0] = 1;
    buf[1] = ulen;
    let uend = 2 + user.len();
    buf[2..uend].copy_from_slice(user.as_bytes());
    buf[uend] = plen;
    let total = uend + 1 + password.len();
    buf[uend + 1..total].copy_from_slice(password.as_bytes());
    stream.write_all(&buf[..total]).await?;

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

    fn proxy(kind: Kind, host: &str, port: u16, login: Option<(&str, &str)>) -> Option<Proxy> {
        let mut s = format!("{}://", if kind == Kind::Socks { "socks5" } else { "http" });
        if let Some((u, p)) = login {
            s.push_str(&format!("{u}:{p}@"));
        }
        s.push_str(&format!("{host}:{port}"));
        Proxy::parse(&s)
    }

    async fn pair(reply: &'static [u8]) -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c, (mut s, _)) = (c.unwrap(), s.unwrap());
        s.write_all(reply).await.unwrap();
        let _ = &mut c;
        (c, s)
    }

    #[test]
    fn parse_proxy_urls_and_credentials() {
        let socks = proxy(Kind::Socks, "proxy.local", 1080, None);
        assert_eq!(Proxy::parse("socks5h://proxy.local:1080"), socks);
        assert_eq!(Proxy::parse("socks5://proxy.local:1080/"), socks);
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
        let no_auth = Proxy::parse("socks5://user:pass@127.0.0.1:1080").unwrap();
        let (mut c, _s) =
            pair(&[5, 0, 5, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 80]).await;
        no_auth.socks5(&mut c, "127.0.0.1", 80).await.unwrap();

        let (mut c, _s) = pair(&[5, 0, 5, 0, 0, 3, 1, b'x', 0, 80]).await;
        no_auth.socks5(&mut c, "example.com", 80).await.unwrap();

        let (mut c, _s) = pair(&[5, 2, 1, 1]).await;
        assert!(
            no_auth
                .socks5(&mut c, "example.com", 80)
                .await
                .unwrap_err()
                .to_string()
                .contains("user name and password")
        );

        for (reply, msg) in [
            (&[5, 0, 4, 0, 0, 1][..], "does not speak SOCKS5"),
            (&[5, 0, 5, 1, 0, 1], "code 1"),
            (&[5, 0, 5, 0, 0, 9], "does not speak SOCKS5"),
        ] {
            let (mut c, _s) = pair(reply).await;
            let err = no_auth.socks5(&mut c, "127.0.0.1", 80).await.unwrap_err().to_string();
            assert!(err.contains(msg), "{err}");
        }

        let (mut c, _s) = pair(&[5, 0]).await;
        assert!(
            no_auth
                .socks5(&mut c, &"a".repeat(256), 80)
                .await
                .unwrap_err()
                .to_string()
                .contains("too long for SOCKS")
        );

        let long_user =
            Proxy::parse(&format!("socks5://{}:p@127.0.0.1:1080", "u".repeat(256))).unwrap();
        let (mut c, _s) = pair(&[5, 2]).await;
        assert!(
            long_user
                .socks5(&mut c, "127.0.0.1", 80)
                .await
                .unwrap_err()
                .to_string()
                .contains("too long for SOCKS")
        );
    }

    #[tokio::test]
    async fn http_tunnel_refusal_and_oversized_head() {
        let p = Proxy::parse("http://127.0.0.1:8080").unwrap();
        let (mut c, _s) = pair(b"HTTP/1.1 407 Auth\r\n\r\n").await;
        assert!(
            p.tunnel(&mut c, "example.com", 443).await.unwrap_err().to_string().contains("407")
        );

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (c, s) = tokio::join!(TcpStream::connect(addr), listener.accept());
        let (mut c, (mut s, _)) = (c.unwrap(), s.unwrap());
        tokio::spawn(async move {
            let _ = s.write_all(&vec![b'A'; MAX_REPLY_HEAD + 10]).await;
        });
        assert!(
            p.tunnel(&mut c, "example.com", 443)
                .await
                .unwrap_err()
                .to_string()
                .contains("too long")
        );
    }
}
