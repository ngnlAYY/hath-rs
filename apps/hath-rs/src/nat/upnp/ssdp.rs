//! SSDP：在局域网内搜索 UPnP 互联网网关设备并收集其描述 URL。

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::{Instant, timeout_at};

use super::http;
use crate::nat::origin::Origin;

pub(crate) const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const MAX_DELAY: u32 = 2;
const SHOUTS: u32 = 2;

pub(crate) struct Search {
    socket: UdpSocket,
    deadline: Instant,
    seen: Vec<(SocketAddrV4, String)>,
}

impl Search {
    pub(crate) async fn start(
        targets: &[SocketAddrV4],
        origin: Origin,
        wait: Duration,
    ) -> io::Result<Self> {
        let socket = origin.udp().await?;
        socket.set_multicast_ttl_v4(2)?;
        // 发出去一条就算成功；一条都没发出去时报最后的错误
        let mut sent: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
        for target in targets {
            let message = format!(
                "M-SEARCH * HTTP/1.1\r\nHOST: {target}\r\nMAN: \"ssdp:discover\"\r\nMX: {MAX_DELAY}\r\nST: {DEVICE}\r\n\r\n"
            );
            for _ in 0..SHOUTS {
                let shout = socket.send_to(message.as_bytes(), target).await;
                sent = shout.map(drop).or_else(|error| sent.or(Err(error)));
            }
        }
        sent?;
        Ok(Self { socket, deadline: Instant::now() + wait, seen: Vec::new() })
    }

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

fn described_at(answer: &[u8], from: Ipv4Addr) -> Option<(SocketAddrV4, &str)> {
    let mut lines = std::str::from_utf8(answer).ok()?.split("\r\n");
    if lines.next().and_then(|status| status.split(' ').nth(1)) != Some("200") {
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

    #[test]
    fn only_a_device_that_describes_itself_at_its_own_address_counts() {
        let router = Ipv4Addr::new(192, 168, 1, 1);
        let answer =
            "HTTP/1.1 200 OK\r\nST: x\r\nLocation: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n";
        let at = Some((SocketAddrV4::new(router, 5000), "/rootDesc.xml"));
        assert_eq!(described_at(answer.as_bytes(), router), at);
        assert_eq!(described_at(answer.as_bytes(), Ipv4Addr::new(192, 168, 1, 66)), None);
        for bad in [
            "NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n",
            "HTTP/1.1 200 OK\r\nST: x\r\n\r\n",
        ] {
            assert_eq!(described_at(bad.as_bytes(), router), None, "{bad}");
        }
        assert_eq!(described_at(b"HTTP/1.1 200 OK\xff\r\n\r\n", router), None);
    }
}
