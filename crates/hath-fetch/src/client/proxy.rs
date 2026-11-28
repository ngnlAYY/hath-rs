//! 图片代理：SOCKS5（名字交给代理去解析）和 HTTP 代理的隧道。

use std::io;
use std::net::IpAddr;

use base64::prelude::{BASE64_STANDARD, Engine};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 代理答复隧道请求时，头部最多读这么多。
const MAX_REPLY_HEAD: usize = 8192;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Socks,
    Http,
}

/// 一个图片代理。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Proxy {
    pub(crate) kind: Kind,
    pub(crate) host: String,
    pub(crate) port: u16,
    /// 代理要认证时交给它的用户名和口令。
    login: Option<(String, String)>,
}

impl Proxy {
    /// 认 socks5h://、socks5:// 和 http://，后面是 `[用户名:口令@]主机:端口`。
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
        // IPv6 的地址在这里是带着方括号写的
        let host = host.strip_prefix('[').and_then(|host| host.strip_suffix(']')).unwrap_or(host);
        if host.is_empty() {
            return None;
        }
        Some(Self { kind, host: host.to_owned(), port: port.parse().ok()?, login })
    }

    /// HTTP 代理要认证时，Proxy-Authorization 头的内容。
    pub(crate) fn authorization(&self) -> Option<String> {
        let (user, password) = self.login.as_ref()?;
        Some(format!("Basic {}", BASE64_STANDARD.encode(format!("{user}:{password}"))))
    }

    /// 在连到这个 SOCKS5 代理的连接上，请它连到 host:port。
    pub(crate) async fn socks5(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        // 版本 5；会的认证方式是不认证，手上有用户名和口令的话再加上这一种
        let greeting: &[u8] = if self.login.is_some() { &[5, 2, 0, 2] } else { &[5, 1, 0] };
        stream.write_all(greeting).await?;
        let mut chosen = [0; 2];
        stream.read_exact(&mut chosen).await?;
        match (chosen, &self.login) {
            ([5, 0], _) => {}
            ([5, 2], Some((user, password))) => authenticate(stream, user, password).await?,
            _ => return Err(refused("the SOCKS proxy wants authentication")),
        }

        let mut request = vec![5, 1, 0];
        match host.parse::<IpAddr>() {
            Ok(IpAddr::V4(ip)) => {
                request.push(1);
                request.extend(ip.octets());
            }
            Ok(IpAddr::V6(ip)) => {
                request.push(4);
                request.extend(ip.octets());
            }
            Err(_) => {
                let length = u8::try_from(host.len())
                    .map_err(|_| refused("the host name is too long for SOCKS"))?;
                request.extend([3, length]);
                request.extend(host.as_bytes());
            }
        }
        request.extend(port.to_be_bytes());
        stream.write_all(&request).await?;

        let mut reply = [0; 4];
        stream.read_exact(&mut reply).await?;
        let [5, result, _, kind] = reply else {
            return Err(refused("the proxy does not speak SOCKS5"));
        };
        if result != 0 {
            return Err(refused(format!("the SOCKS proxy could not connect (code {result})")));
        }
        // 答复里还跟着代理那一头的地址和端口，读掉
        let bound = match kind {
            1 => 4,
            4 => 16,
            3 => usize::from(stream.read_u8().await?),
            _ => return Err(refused("the proxy does not speak SOCKS5")),
        };
        let mut rest = vec![0; bound + 2];
        stream.read_exact(&mut rest).await?;
        Ok(())
    }

    /// 在连到这个 HTTP 代理的连接上，请它打一条到 host:port 的隧道。
    pub(crate) async fn tunnel(
        &self,
        stream: &mut TcpStream,
        host: &str,
        port: u16,
    ) -> io::Result<()> {
        let authority =
            if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
        let mut request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n");
        if let Some(authorization) = self.authorization() {
            request.push_str(&format!("Proxy-Authorization: {authorization}\r\n"));
        }
        request.push_str("\r\n");
        stream.write_all(request.as_bytes()).await?;

        // 一个字节一个字节地读：头部后面紧跟着的就是隧道里的数据，不能多读
        let mut head = Vec::new();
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

/// 把地址里 %XX 这样的转义还原；转义写得不对时是 None。
fn unescape(text: &str) -> Option<String> {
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

/// 把用户名和口令交给 SOCKS5 代理（RFC 1929）。
async fn authenticate(stream: &mut TcpStream, user: &str, password: &str) -> io::Result<()> {
    let length = |text: &str| {
        u8::try_from(text.len())
            .map_err(|_| refused("the user name or password is too long for SOCKS"))
    };
    let mut request = vec![1, length(user)?];
    request.extend(user.as_bytes());
    request.push(length(password)?);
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
    use super::*;

    fn proxy(kind: Kind, host: &str, port: u16, login: Option<(&str, &str)>) -> Option<Proxy> {
        let login = login.map(|(user, password)| (user.to_owned(), password.to_owned()));
        Some(Proxy { kind, host: host.to_owned(), port, login })
    }

    #[test]
    fn the_proxy_address_gives_its_kind_host_and_port() {
        let socks = proxy(Kind::Socks, "proxy.local", 1080, None);
        assert_eq!(Proxy::parse("socks5h://proxy.local:1080"), socks);
        assert_eq!(Proxy::parse("socks5://proxy.local:1080/"), socks);
        assert_eq!(Proxy::parse("http://10.0.0.1:8080"), proxy(Kind::Http, "10.0.0.1", 8080, None));
        assert_eq!(Proxy::parse("socks5://[::1]:1080"), proxy(Kind::Socks, "::1", 1080, None));
        for odd in [
            "ftp://10.0.0.1:21",
            "https://10.0.0.1:443",
            "10.0.0.1:8080",
            "http://10.0.0.1",
            "http://10.0.0.1:port",
            "http://:8080",
        ] {
            assert_eq!(Proxy::parse(odd), None, "{odd}");
        }
    }

    #[test]
    fn the_proxy_address_may_carry_a_user_name_and_password() {
        let login = Some(("user", "pass"));
        assert_eq!(
            Proxy::parse("socks5://user:pass@proxy.local:1080"),
            proxy(Kind::Socks, "proxy.local", 1080, login)
        );
        let named = Proxy::parse("http://user:pass@10.0.0.1:8080").unwrap();
        assert_eq!(named.authorization().as_deref(), Some("Basic dXNlcjpwYXNz"));
        assert_eq!(Proxy::parse("http://10.0.0.1:8080").unwrap().authorization(), None);

        // 口令里的记号是转义着写的；只有用户名的话，口令是空的
        assert_eq!(
            Proxy::parse("http://us%40er:p%3A%2F%25@10.0.0.1:8080"),
            proxy(Kind::Http, "10.0.0.1", 8080, Some(("us@er", "p:/%")))
        );
        assert_eq!(
            Proxy::parse("http://user@10.0.0.1:8080"),
            proxy(Kind::Http, "10.0.0.1", 8080, Some(("user", "")))
        );
        assert_eq!(Proxy::parse("http://user:p%4@10.0.0.1:8080"), None);
    }
}
