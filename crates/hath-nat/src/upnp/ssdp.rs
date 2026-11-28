//! SSDP：在局域网里喊一声，看哪些设备自称是互联网网关，记下它们的描述放在哪里。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use super::http;

/// 搜索发往这个多播地址。
pub(crate) const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);

/// 要找的设备类型。新版本的设备也得答应这个版本的搜索。
const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";

/// 设备可以拖上这么多秒再答复：它们各自随机挑一个时刻，免得挤在一起。
const MAX_DELAY: u32 = 2;

/// UDP 说丢就丢，搜索发这么多遍。
const SHOUTS: u32 = 2;

/// 一次进行中的搜索。
pub(crate) struct Search {
    socket: UdpSocket,
    deadline: Instant,
    /// 已经交出去的描述地址：同一台设备往往答复好几遍。
    seen: Vec<(SocketAddrV4, String)>,
}

impl Search {
    /// 向 target 发出搜索；此后 wait 这么久之内到的答复算数。
    pub(crate) async fn start(target: SocketAddrV4, wait: Duration) -> io::Result<Self> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
        // UPnP 规定搜索可以跨一台路由器
        socket.set_multicast_ttl_v4(2)?;
        let message = format!(
            "M-SEARCH * HTTP/1.1\r\nHOST: {GROUP}\r\nMAN: \"ssdp:discover\"\r\nMX: {MAX_DELAY}\r\nST: {DEVICE}\r\n\r\n"
        );
        for _ in 0..SHOUTS {
            socket.send_to(message.as_bytes(), target).await?;
        }
        Ok(Self { socket, deadline: Instant::now() + wait, seen: Vec::new() })
    }

    /// 下一台设备的描述在哪里：主机和路径。到了时限再没有新的答复，返回 None。
    pub(crate) async fn next(&mut self) -> Option<(SocketAddrV4, String)> {
        loop {
            let mut answer = [0; 2048];
            let received = timeout_at(self.deadline, self.socket.recv_from(&mut answer)).await;
            let (length, from) = received.ok()?.ok()?;
            let SocketAddr::V4(from) = from else {
                continue;
            };
            let Some((host, path)) = described_at(&answer[..length], *from.ip()) else {
                continue;
            };
            let found = (host, path.to_owned());
            if !self.seen.contains(&found) {
                self.seen.push(found.clone());
                return Some(found);
            }
        }
    }
}

/// 一份答复说它的描述放在哪里。只认答复者自己机器上的地址：不替它去敲第三台机器的门。
fn described_at(answer: &[u8], from: Ipv4Addr) -> Option<(SocketAddrV4, &str)> {
    let mut lines = std::str::from_utf8(answer).ok()?.split("\r\n");
    if lines.next()?.split(' ').nth(1) != Some("200") {
        return None;
    }
    let (_, location) = lines
        .filter_map(|line| line.split_once(':'))
        .find(|(name, _)| name.eq_ignore_ascii_case("location"))?;
    http::split_url(location.trim()).filter(|(host, _)| *host.ip() == from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ROUTER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    fn answer(location: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {DEVICE}\r\nEXT:\r\nLocation:{location}\r\n\r\n"
        )
    }

    #[test]
    fn the_description_is_where_the_answer_says() {
        let answer = answer(" http://192.168.1.1:5000/rootDesc.xml");
        assert_eq!(
            described_at(answer.as_bytes(), ROUTER),
            Some((SocketAddrV4::new(ROUTER, 5000), "/rootDesc.xml"))
        );
    }

    #[test]
    fn an_answer_that_points_at_another_machine_is_ignored() {
        let answer = answer("http://192.168.1.1:5000/rootDesc.xml");
        assert_eq!(described_at(answer.as_bytes(), Ipv4Addr::new(192, 168, 1, 66)), None);
    }

    #[test]
    fn what_is_not_a_search_answer_is_ignored() {
        let notify = "NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let failed = "HTTP/1.1 500 Oops\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let nowhere = "HTTP/1.1 200 OK\r\nST: x\r\n\r\n";
        for answer in [notify, failed, nowhere, "", "\u{0}\u{1}"] {
            assert_eq!(described_at(answer.as_bytes(), ROUTER), None, "{answer}");
        }
    }
}
