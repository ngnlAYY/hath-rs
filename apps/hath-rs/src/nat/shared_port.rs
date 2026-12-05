//! 共用同一本地端口的套接字（`SO_REUSEADDR`/`SO_REUSEPORT`）：监听与主动外连并行。

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

use tokio::net::{TcpListener, TcpSocket, TcpStream};
use tokio::time::timeout;

use crate::nat::origin;
use crate::resolve::lookup;

const CONNECT_LIMIT: Duration = Duration::from_secs(5);
const BACKLOG: u32 = 1024;
const KEEP_OUT: &str = "hole punching needs direct connections, so keep this client out of the proxy \
     (--dscp marks its packets for a rule to tell them by)";

#[derive(Debug, Clone, Copy)]
pub(crate) struct Local {
    pub(crate) address: Ipv4Addr,
    pub(crate) interface: Option<&'static str>,
    pub(crate) port: u16,
    pub(crate) dscp: u8,
}

fn socket(local: Local) -> io::Result<TcpSocket> {
    let socket = origin::tcp_on(local.interface)?;
    socket.set_reuseaddr(true)?;
    #[cfg(unix)]
    socket.set_reuseport(true)?;
    if local.dscp != 0 {
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    socket.bind(SocketAddr::from((local.address, local.port)))?;
    Ok(socket)
}

pub(crate) fn listen(local: Local) -> io::Result<TcpListener> {
    socket(local)?.listen(BACKLOG)
}

pub(crate) async fn connect(
    local: Local,
    target: &str,
    default_port: u16,
) -> io::Result<TcpStream> {
    let connecting = async {
        let remote = resolve(target, default_port).await?;
        if made_up(remote.ip()) {
            return Err(io::Error::other(format!(
                "a proxy answers for {target} with the made-up address {}; {KEEP_OUT}",
                remote.ip()
            )));
        }
        let socket = socket(local)?;
        socket.set_zero_linger()?;
        let stream = socket.connect(remote).await?;
        let local_ip = stream.local_addr()?.ip();
        if made_up(local_ip) {
            return Err(io::Error::other(format!(
                "the connection to {target} leaves through a proxy on this machine, from {local_ip}; {KEEP_OUT}"
            )));
        }
        Ok(stream)
    };
    timeout(CONNECT_LIMIT, connecting).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

fn made_up(ip: IpAddr) -> bool {
    matches!(ip, IpAddr::V4(ip) if matches!(ip.octets(), [198, 18 | 19, ..]))
}

async fn resolve(target: &str, default_port: u16) -> io::Result<SocketAddr> {
    let (host, port) = match target.rsplit_once(':') {
        Some((host, port)) => (
            host,
            port.parse()
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid port value"))?,
        ),
        None => (target, default_port),
    };
    lookup(host)
        .await?
        .into_iter()
        .next()
        .map(|address| SocketAddr::from((address, port)))
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "the host has no IPv4 address"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn anywhere(dscp: u8) -> Local {
        Local { address: Ipv4Addr::UNSPECIFIED, interface: None, port: 0, dscp }
    }

    fn tos(stream: TcpStream) -> u32 {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).tos_v4().unwrap()
    }

    fn device(stream: TcpStream) -> Option<Vec<u8>> {
        TcpSocket::from_std_stream(stream.into_std().unwrap()).device().unwrap()
    }

    #[test]
    fn only_the_range_that_proxies_borrow_counts_as_made_up() {
        for ip in ["198.18.0.1", "198.18.255.255", "198.19.0.0", "198.19.255.254"] {
            assert!(made_up(ip.parse().unwrap()), "{ip}");
        }
        for ip in ["198.17.255.255", "198.20.0.0", "192.168.18.1", "127.0.0.1", "::1"] {
            assert!(!made_up(ip.parse().unwrap()), "{ip}");
        }
    }

    #[tokio::test]
    async fn target_port_resolution_and_fake_ip_rejection() {
        let at = |port| SocketAddr::from(([192, 0, 2, 1], port));
        assert_eq!(resolve("192.0.2.1", 3478).await.unwrap(), at(3478));
        assert_eq!(resolve("192.0.2.1:19302", 3478).await.unwrap(), at(19302));
        assert_eq!(
            resolve("192.0.2.1:stun", 3478).await.unwrap_err().kind(),
            io::ErrorKind::InvalidInput
        );
        assert_eq!(resolve("::1", 80).await.unwrap_err().kind(), io::ErrorKind::NotFound);

        let error = connect(anywhere(0), "198.18.0.1", 80).await.unwrap_err().to_string();
        assert!(error.contains("answers for 198.18.0.1 with the made-up address"), "{error}");
    }

    #[tokio::test]
    async fn mark_and_address_are_kept_on_outgoing_and_incoming() {
        let listener = listen(anywhere(10)).unwrap();
        let local = Local { port: listener.local_addr().unwrap().port(), ..anywhere(10) };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(
            tos(connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap()),
            40
        );
        let visitor = TcpStream::connect(("127.0.0.1", local.port)).await.unwrap();
        let (arrived, _) = listener.accept().await.unwrap();
        assert_eq!((tos(arrived), tos(visitor)), (40, 0));

        let home = Ipv4Addr::new(127, 0, 0, 3);
        let listener = listen(Local { address: home, ..anywhere(0) }).unwrap();
        let local =
            Local { address: home, port: listener.local_addr().unwrap().port(), ..anywhere(0) };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();
        connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap();
        assert_eq!(peer.accept().await.unwrap().1, SocketAddr::from((home, local.port)));
        assert!(TcpStream::connect(("127.0.0.1", local.port)).await.is_err());
        TcpStream::connect((home, local.port)).await.unwrap();
    }

    #[tokio::test]
    async fn everything_is_tied_to_the_interface_it_was_given() {
        let tied = Local { interface: Some("lo"), ..anywhere(0) };
        let listener = listen(tied).unwrap();
        let local = Local { port: listener.local_addr().unwrap().port(), ..tied };
        let peer = TcpListener::bind("127.0.0.1:0").await.unwrap();

        let leaving = connect(local, &peer.local_addr().unwrap().to_string(), 80).await.unwrap();
        assert_eq!(device(leaving), Some(b"lo".to_vec()));

        let visitor = TcpStream::connect(("127.0.0.1", local.port)).await.unwrap();
        let (arrived, _) = listener.accept().await.unwrap();
        assert_eq!(device(arrived), Some(b"lo".to_vec()));
        assert_eq!(device(visitor), None);

        let nowhere = Local { interface: Some("no-such-nic0"), ..anywhere(0) };
        assert!(listen(nowhere).is_err());
    }
}
