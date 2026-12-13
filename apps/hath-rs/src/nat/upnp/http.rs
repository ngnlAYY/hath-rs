//! 轻量 HTTP/1.1 客户端（仅供 UPnP 设备描述与 SOAP 控制调用）。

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
    exchange(origin, host, request).await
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
    exchange(origin, host, request).await
}

/// 发出请求并读答复，直到对方关闭连接、答复读全或超时；超时前读到的部分仍会拿去解析。
async fn exchange(
    origin: Origin,
    host: SocketAddrV4,
    request: String,
) -> io::Result<(u16, String)> {
    let mut reply = Vec::new();
    let conversing = async {
        let mut stream = origin.tcp()?.connect(host.into()).await?;
        stream.write_all(request.as_bytes()).await?;
        let mut buffer = [0; 4096];
        while !complete(&reply) {
            let read = stream.read(&mut buffer).await?;
            if read == 0 {
                break;
            }
            reply.extend_from_slice(&buffer[..read]);
            if reply.len() > MAX_REPLY {
                return Err(io::Error::new(io::ErrorKind::InvalidData, "the reply is too long"));
            }
        }
        Ok(())
    };
    let failure = match timeout(LIMIT, conversing).await {
        Ok(conversed) => {
            conversed?;
            io::Error::new(io::ErrorKind::InvalidData, "the reply is not HTTP")
        }
        Err(_) => io::ErrorKind::TimedOut.into(),
    };
    parse(&reply).ok_or(failure)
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
    let mut lines = std::str::from_utf8(&reply[..end]).ok()?.split("\r\n");
    let status = lines.next().and_then(|line| line.split(' ').nth(1)?.parse().ok())?;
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
    let body = &reply[head.body..];
    let body = if head.chunked {
        dechunk(body)
    } else {
        head.length.and_then(|length| body.get(..length)).unwrap_or(body).to_vec()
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
    use crate::nat::tests::scripted;

    #[test]
    fn only_plain_http_urls_of_an_ipv4_host_are_followed() {
        let router = |port| SocketAddrV4::new(Ipv4Addr::new(192, 168, 1, 1), port);
        assert_eq!(
            split_url("http://192.168.1.1:5000/rootDesc.xml"),
            Some((router(5000), "/rootDesc.xml"))
        );
        assert_eq!(split_url("http://192.168.1.1:5000"), Some((router(5000), "/")));
        assert_eq!(split_url("http://192.168.1.1/ctl?x=1"), Some((router(80), "/ctl?x=1")));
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
    }

    #[test]
    fn replies_end_where_their_length_or_last_chunk_says() {
        let chunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n";
        for (reply, complete_, parsed) in [
            (
                "HTTP/1.1 500 Oops\r\nCONTENT-LENGTH: 5\r\n\r\nhelloEXTRA",
                true,
                Some((500, "hello")),
            ),
            ("HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhell", false, Some((200, "hell"))),
            ("HTTP/1.0 200 OK\r\n\r\nall of it", false, Some((200, "all of it"))),
            (
                &format!("{chunked}4\r\n<roo\r\nA;x=y\r\nt>01234567\r\n0\r\n\r\n"),
                true,
                Some((200, "<root>01234567")),
            ),
            (&format!("{chunked}4\r\n<roo\r\n"), false, Some((200, "<roo"))),
            (&format!("{chunked}4\r\n<roo\r\nff\r\nt>"), false, Some((200, "<roo"))),
            ("HTTP/1.1 200 OK\r\nContent-Le", false, None),
            ("garbage\r\n\r\n", false, None),
            ("HTTP/1.1 OK\r\n\r\n", false, None),
        ] {
            assert_eq!(complete(reply.as_bytes()), complete_, "{reply}");
            let parsed = parsed.map(|(status, body)| (status, body.to_owned()));
            assert_eq!(parse(reply.as_bytes()), parsed, "{reply}");
        }
        assert_eq!(parse(b"HTTP/1.1 200 \xff\r\n\r\n"), None);
    }

    #[tokio::test(start_paused = true)]
    async fn a_reply_that_never_comes_is_given_up_on() {
        let silent = scripted(None).await;
        let anywhere = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };
        assert_eq!(get(anywhere, silent, "/").await.unwrap_err().kind(), io::ErrorKind::TimedOut);
        let elsewhere = Origin { address: Ipv4Addr::new(192, 0, 2, 1), interface: None };
        let nowhere = Origin { interface: Some("no-such-nic0"), ..anywhere };
        for origin in [elsewhere, nowhere] {
            assert!(get(origin, silent, "/").await.is_err());
        }
    }

    #[tokio::test]
    async fn a_reply_that_goes_on_too_long_is_cut_off() {
        let endless = scripted(Some(vec![b'x'; MAX_REPLY + 1])).await;
        let anywhere = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };
        assert_eq!(
            get(anywhere, endless, "/").await.unwrap_err().to_string(),
            "the reply is too long"
        );
    }
}
