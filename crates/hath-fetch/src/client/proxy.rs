//! 图片代理：SOCKS5（名字交给代理去解析）和 HTTP 代理的隧道。

use std::io;
use std::net::IpAddr;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// 代理答复隧道请求时，头部最多读这么多。
const MAX_REPLY_HEAD: usize = 8192;

/// 一个图片代理，和它自己的主机、端口。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Proxy {
    Socks(String, u16),
    Http(String, u16),
}

impl Proxy {
    /// 认 socks5h://主机:端口、socks5://主机:端口 和 http://主机:端口。
    pub(crate) fn parse(url: &str) -> Option<Self> {
        let (scheme, address) = url.split_once("://")?;
        let (host, port) = address.trim_end_matches('/').rsplit_once(':')?;
        let (host, port) = (host.to_owned(), port.parse().ok()?);
        match scheme {
            "socks5h" | "socks5" => Some(Self::Socks(host, port)),
            "http" => Some(Self::Http(host, port)),
            _ => None,
        }
    }
}

fn refused(reason: impl Into<String>) -> io::Error {
    io::Error::other(reason.into())
}

/// 在连到 SOCKS5 代理的连接上，请它连到 host:port。
pub(crate) async fn socks5(stream: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
    // 版本 5，只会一种认证方式：不认证
    stream.write_all(&[5, 1, 0]).await?;
    let mut chosen = [0; 2];
    stream.read_exact(&mut chosen).await?;
    if chosen != [5, 0] {
        return Err(refused("the SOCKS proxy wants authentication"));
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

/// 在连到 HTTP 代理的连接上，请它打一条到 host:port 的隧道。
pub(crate) async fn tunnel(stream: &mut TcpStream, host: &str, port: u16) -> io::Result<()> {
    let authority =
        if host.contains(':') { format!("[{host}]:{port}") } else { format!("{host}:{port}") };
    let request = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_proxy_address_gives_its_kind_host_and_port() {
        let socks = Proxy::Socks("proxy.local".to_owned(), 1080);
        assert_eq!(Proxy::parse("socks5h://proxy.local:1080"), Some(socks.clone()));
        assert_eq!(Proxy::parse("socks5://proxy.local:1080/"), Some(socks));
        assert_eq!(
            Proxy::parse("http://10.0.0.1:8080"),
            Some(Proxy::Http("10.0.0.1".to_owned(), 8080))
        );
        for odd in ["ftp://10.0.0.1:21", "10.0.0.1:8080", "http://10.0.0.1", "http://10.0.0.1:port"]
        {
            assert_eq!(Proxy::parse(odd), None, "{odd}");
        }
    }
}
