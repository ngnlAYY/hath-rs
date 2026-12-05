//! SSDP：在局域网内搜索 UPnP 互联网网关设备并收集其描述 URL。

use std::fmt::Write as _;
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
        let mut sent: io::Result<()> = Err(io::ErrorKind::InvalidInput.into());
        let mut message = String::with_capacity(160);
        for target in targets {
            message.clear();
            let _ = write!(
                message,
                "M-SEARCH * HTTP/1.1\r\nHOST: {target}\r\nMAN: \"ssdp:discover\"\r\nMX: {MAX_DELAY}\r\nST: {DEVICE}\r\n\r\n"
            );
            for _ in 0..SHOUTS {
                sent = match socket.send_to(message.as_bytes(), target).await {
                    Ok(_) => Ok(()),
                    Err(error) => sent.or(Err(error)),
                };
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
    const ANYWHERE: Origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };

    fn answer(location: &str) -> String {
        format!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {DEVICE}\r\nEXT:\r\nLocation:{location}\r\n\r\n"
        )
    }

    #[tokio::test]
    async fn search_targets_dedup_and_error() {
        let silent = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let device = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let targets = [silent.local_addr().unwrap(), device.local_addr().unwrap()].map(|target| {
            let SocketAddr::V4(target) = target else { unreachable!() };
            target
        });
        let wait = Duration::from_millis(50);
        let mut search = Search::start(&targets, ANYWHERE, wait).await.unwrap();

        let mut request = [0; 1024];
        for (socket, target) in [(&silent, targets[0]), (&device, targets[1])] {
            let (length, _) = socket.recv_from(&mut request).await.unwrap();
            let req = String::from_utf8_lossy(&request[..length]);
            assert!(
                req.starts_with("M-SEARCH * HTTP/1.1\r\n")
                    && req.contains(&format!("\r\nHOST: {target}\r\n"))
            );
        }
        let (_, from) = device.recv_from(&mut request).await.unwrap();
        for _ in 0..2 {
            device
                .send_to(answer("http://127.0.0.1:5000/rootDesc.xml").as_bytes(), from)
                .await
                .unwrap();
        }
        let found = (SocketAddrV4::new(Ipv4Addr::LOCALHOST, 5000), "/rootDesc.xml".to_owned());
        assert_eq!(search.next().await, Some(found));
        tokio::time::pause();
        tokio::time::advance(wait).await;
        assert_eq!(search.next().await, None);
        assert!(Search::start(&[], ANYWHERE, wait).await.is_err());
    }

    #[test]
    fn parse_ssdp_location_responses() {
        assert_eq!(
            described_at(answer(" http://192.168.1.1:5000/rootDesc.xml").as_bytes(), ROUTER),
            Some((SocketAddrV4::new(ROUTER, 5000), "/rootDesc.xml"))
        );
        assert_eq!(
            described_at(
                answer("http://192.168.1.1:5000/rootDesc.xml").as_bytes(),
                Ipv4Addr::new(192, 168, 1, 66)
            ),
            None
        );
        for bad in [
            "NOTIFY * HTTP/1.1\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n",
            "HTTP/1.1 500 Oops\r\nLOCATION: http://192.168.1.1:5000/rootDesc.xml\r\n\r\n",
            "HTTP/1.1 200 OK\r\nST: x\r\n\r\n",
            "",
            "\u{0}\u{1}",
        ] {
            assert_eq!(described_at(bad.as_bytes(), ROUTER), None, "{bad}");
        }
    }
}
