//! 轻量 HTTP/1.1 客户端（仅供 UPnP 设备描述与 SOAP 控制调用）。

use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::nat::origin::Origin;

const LIMIT: Duration = Duration::from_secs(5);
const MAX_REPLY: usize = 256 * 1024;
const DEFAULT_PORT: u16 = 80;
const LAST_CHUNK: &[u8] = b"\r\n0\r\n\r\n";
const AGENT: &str = "hath-rs UPnP/1.1";

/// 拆分 `http://<ipv4>[:port]/path` 为主机地址与路径；拒绝域名或含空白/控制字符的路径。
pub(crate) fn split_url(url: &str) -> Option<(SocketAddrV4, &str)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(slash) => rest.split_at(slash),
        None => (rest, "/"),
    };
    if !path.bytes().all(|byte| byte.is_ascii_graphic()) {
        return None;
    }
    let host = authority
        .parse()
        .or_else(|_| authority.parse().map(|ip: Ipv4Addr| SocketAddrV4::new(ip, DEFAULT_PORT)))
        .ok()?;
    Some((host, path))
}

pub(crate) async fn get(
    origin: Origin,
    host: SocketAddrV4,
    path: &str,
) -> io::Result<(u16, String)> {
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nAccept: */*\r\nConnection: close\r\n\r\n"
    );
    exchange(origin, host, request.as_bytes()).await
}

pub(crate) async fn post(
    origin: Origin,
    host: SocketAddrV4,
    path: &str,
    soap_action: &str,
    body: &str,
) -> io::Result<(u16, String)> {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: {host}\r\nUser-Agent: {AGENT}\r\nContent-Type: text/xml; charset=\"utf-8\"\r\nSOAPAction: {soap_action}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    exchange(origin, host, request.as_bytes()).await
}

async fn exchange(origin: Origin, host: SocketAddrV4, request: &[u8]) -> io::Result<(u16, String)> {
    let mut reply = Vec::new();
    let in_time = match timeout(LIMIT, converse(origin, host, request, &mut reply)).await {
        Ok(conversed) => conversed.map(|()| true)?,
        Err(_) => false,
    };
    parse(&reply).ok_or_else(|| {
        if in_time {
            io::Error::new(io::ErrorKind::InvalidData, "the reply is not HTTP")
        } else {
            io::ErrorKind::TimedOut.into()
        }
    })
}

async fn converse(
    origin: Origin,
    host: SocketAddrV4,
    request: &[u8],
    reply: &mut Vec<u8>,
) -> io::Result<()> {
    let mut stream = origin.tcp()?.connect(host.into()).await?;
    stream.write_all(request).await?;
    let mut buffer = [0; 4096];
    loop {
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Ok(());
        }
        reply.extend_from_slice(&buffer[..read]);
        if reply.len() > MAX_REPLY {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "the reply is too long"));
        }
        if complete(reply) {
            return Ok(());
        }
    }
}

fn complete(reply: &[u8]) -> bool {
    head(reply).is_some_and(|head| match head.length {
        _ if head.chunked => reply.ends_with(LAST_CHUNK),
        Some(length) => reply.len() >= head.body.saturating_add(length),
        None => false,
    })
}

struct Head {
    status: u16,
    body: usize,
    length: Option<usize>,
    chunked: bool,
}

fn head(reply: &[u8]) -> Option<Head> {
    let end = reply.windows(4).position(|window| window == b"\r\n\r\n")?;
    let mut lines = std::str::from_utf8(reply.get(..end)?).ok()?.split("\r\n");
    let status = lines.next()?.split(' ').nth(1)?.parse().ok()?;
    let mut head = Head { status, body: end + 4, length: None, chunked: false };
    for (name, value) in lines.filter_map(|line| line.split_once(':')) {
        if name.eq_ignore_ascii_case("content-length") {
            head.length = value.trim().parse().ok();
        } else if name.eq_ignore_ascii_case("transfer-encoding") {
            head.chunked = value.trim().eq_ignore_ascii_case("chunked");
        }
    }
    Some(head)
}

fn parse(reply: &[u8]) -> Option<(u16, String)> {
    let head = head(reply)?;
    let body = reply.get(head.body..)?;
    let body: Cow<'_, [u8]> = if head.chunked {
        Cow::Owned(dechunk(body))
    } else {
        Cow::Borrowed(head.length.and_then(|length| body.get(..length)).unwrap_or(body))
    };
    Some((head.status, String::from_utf8_lossy(&body).into_owned()))
}

fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut content = Vec::new();
    while let Some(line_end) = body.windows(2).position(|window| window == b"\r\n") {
        let size = std::str::from_utf8(&body[..line_end])
            .ok()
            .and_then(|line| line.split(';').next())
            .and_then(|size| usize::from_str_radix(size.trim(), 16).ok());
        let rest = &body[line_end + 2..];
        let Some(chunk) = size.filter(|&size| size > 0).and_then(|size| rest.get(..size)) else {
            break;
        };
        content.extend_from_slice(chunk);
        body = rest.get(chunk.len() + 2..).unwrap_or_default();
    }
    content
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn url_splitting_and_http_reply_parsing() {
        let host = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 5000);
        assert_eq!(
            split_url("http://192.168.1.1:5000/rootDesc.xml"),
            Some((host, "/rootDesc.xml"))
        );
        assert_eq!(split_url("http://192.168.1.1:5000"), Some((host, "/")));
        let default = SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), 80);
        assert_eq!(split_url("http://192.168.1.1/ctl?x=1"), Some((default, "/ctl?x=1")));
        for bad in [
            "https://192.168.1.1/",
            "http://router.lan/",
            "/ctl/IPConn",
            "http://[::1]/",
            "http://192.168.1.1/a b",
            "http://192.168.1.1/a\r\nHost: x",
        ] {
            assert_eq!(split_url(bad), None, "{bad}");
        }

        assert_eq!(
            parse(b"HTTP/1.1 500 Internal Server Error\r\nCONTENT-LENGTH: 5\r\n\r\nhelloEXTRA"),
            Some((500, "hello".to_owned()))
        );
        assert_eq!(parse(b"HTTP/1.0 200 OK\r\n\r\nall of it"), Some((200, "all of it".to_owned())));
        assert_eq!(parse(b"HTTP/1.1 200 OK\r\nContent-Le"), None);
        assert_eq!(parse(b"garbage\r\n\r\n"), None);

        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell"));
        assert!(complete(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello"));
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        assert!(!complete(format!("{chunked}4\r\n<roo\r\n").as_bytes()));
        assert!(complete(format!("{chunked}4\r\n<roo\r\n0\r\n\r\n").as_bytes()));
        assert!(complete(format!("{chunked}0\r\n\r\n").as_bytes()));
        assert!(!complete(b"HTTP/1.0 200 OK\r\n\r\nall of it"));
        assert!(!complete(b"HTTP/1.1 200 OK\r\nContent-Le"));

        let reply = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n<roo\r\nA;x=y\r\nt>01234567\r\n0\r\n\r\n";
        assert_eq!(parse(reply), Some((200, "<root>01234567".to_owned())));
        assert_eq!(dechunk(b"4\r\n<roo\r\nff\r\nt>"), b"<roo");
    }
}
