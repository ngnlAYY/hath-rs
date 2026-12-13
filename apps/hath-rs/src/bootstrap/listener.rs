//! TCP and optional HTTP/3 UDP listener setup with host, interface, and DSCP binding.

use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::fetch::Local;
use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, UdpSocket};
use tracing::{info, warn};

use super::{Fallible, notice};

const BACKLOG: i32 = 1024;
const UDP_BUFFER: usize = 7 * 1024 * 1024;

pub(super) fn listen(local: Local, port: u16) -> Fallible<TcpListener> {
    if port == 0 {
        return Err("The server did not tell us which port to listen on.".into());
    }
    let address = SocketAddrV4::new(local.address.unwrap_or(Ipv4Addr::UNSPECIFIED), port);
    let listening = bound(Type::STREAM, address.into(), local).and_then(|socket| {
        socket.listen(BACKLOG)?;
        TcpListener::from_std(socket.into())
    });
    listening.map_err(|error| {
        notice(&[
            "Could not start the internal HTTP server.",
            &format!(
                "This is most likely caused by something else running on port {port}, which H@H is trying to use."
            ),
            "In order to fix this, either shut down whatever else is using the port, or assign a different port to H@H.",
            "Ports below 1024 may also need elevated privileges.",
        ]);
        format!("Could not listen on {address}: {error}").into()
    })
}

/// 非阻塞的 IPv4 套接字：照 `local` 打上 DSCP、拴到网卡上，再绑到 `address`。
fn bound(kind: Type, address: SocketAddr, local: Local) -> io::Result<Socket> {
    let socket = Socket::new(Domain::IPV4, kind, None)?;
    socket.set_nonblocking(true)?;
    if kind == Type::STREAM {
        socket.set_reuse_address(true)?;
    }
    if local.dscp != 0 {
        socket.set_tos_v4(u32::from(local.dscp) << 2)?;
    }
    if let Some(interface) = local.interface {
        socket.bind_device(Some(interface.as_bytes()))?;
    }
    socket.bind(&address.into())?;
    Ok(socket)
}

/// 把 UDP 的收发缓冲各要到 `wanted` 字节；系统不肯给那么多时说一声。
fn widen(socket: &Socket, wanted: usize) {
    let receive = socket.set_recv_buffer_size(wanted).and_then(|()| socket.recv_buffer_size());
    let send = socket.set_send_buffer_size(wanted).and_then(|()| socket.send_buffer_size());
    match (receive, send) {
        (Ok(receive), Ok(send)) if receive >= wanted && send >= wanted => {}
        (Ok(receive), Ok(send)) => info!(
            "The system caps the UDP buffers for HTTP/3 at {} KiB (receive) and {} KiB (send). Raising net.core.rmem_max and net.core.wmem_max to {wanted} (on the host, when running in a container) lets them be bigger.",
            receive / 1024,
            send / 1024,
        ),
        (Err(error), _) | (_, Err(error)) => {
            warn!("Could not enlarge the UDP buffers for HTTP/3: {error}");
        }
    }
}

pub(super) fn try_interface(interface: &str) -> io::Result<()> {
    Socket::new(Domain::IPV4, Type::STREAM, None)?.bind_device(Some(interface.as_bytes()))
}

pub(super) fn listen_http3(listener: &TcpListener, local: Local) -> Option<UdpSocket> {
    let opened = listener.local_addr().and_then(|address| {
        let socket = bound(Type::DGRAM, address, local)?;
        widen(&socket, UDP_BUFFER);
        Ok((UdpSocket::from_std(socket.into())?, address.port()))
    });
    match opened {
        Ok((socket, port)) => {
            info!(
                "Experimental HTTP/3 support is on. Make sure that UDP port {port} is open as well."
            );
            Some(socket)
        }
        Err(error) => {
            warn!("Could not open the UDP port for HTTP/3, which stays off: {error}");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::bootstrap::tests::heard;
    use crate::rpc::mock::closed_addr;
    use tokio::net::{TcpSocket, TcpStream};

    use super::*;

    /// 从 `address` 连上来，返回接进来的那一头。
    async fn visited(listener: &TcpListener, address: Ipv4Addr) -> TcpSocket {
        let port = listener.local_addr().unwrap().port();
        let _visitor = TcpStream::connect((address, port)).await.unwrap();
        TcpSocket::from_std_stream(listener.accept().await.unwrap().0.into_std().unwrap())
    }

    #[tokio::test]
    async fn the_sockets_carry_the_dscp_mark_and_stay_on_the_address_and_interface() {
        let _heard = heard();
        let home = Ipv4Addr::new(127, 0, 0, 4);
        let local = Local { address: Some(home), interface: Some("lo"), dscp: 10 };
        let listener = listen(local, closed_addr().port()).unwrap();
        let accepted = visited(&listener, home).await;
        assert_eq!(
            (accepted.tos_v4().unwrap(), accepted.device().unwrap()),
            (40, Some(b"lo".into()))
        );
        // 只绑在 home 上；不去连 127.0.0.1 上的同一个端口：并行的测试可能正好拿到它
        assert_eq!(listener.local_addr().unwrap().ip(), home);
        let udp = listen_http3(&listener, local).unwrap();
        assert_eq!(udp.local_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!((udp.tos_v4().unwrap(), udp.device().unwrap()), (40, Some(b"lo".into())));
        let ceiling = |name: &str| {
            let path = format!("/proc/sys/net/core/{name}");
            std::fs::read_to_string(path).unwrap().trim().parse::<usize>().unwrap() * 2
        };
        let udp = socket2::SockRef::from(&udp);
        assert!(udp.recv_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("rmem_max")));
        assert!(udp.send_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("wmem_max")));
        widen(&udp, 1 << 30); // 要得比系统肯给的多：照实说出给了多少
        assert!(listen_http3(&listener, local).is_none());

        let plain = listen(Local::default(), closed_addr().port()).unwrap();
        let accepted = visited(&plain, Ipv4Addr::LOCALHOST).await;
        assert_eq!((accepted.tos_v4().unwrap(), accepted.device().unwrap()), (0, None));
        assert_eq!(listen_http3(&plain, Local::default()).unwrap().device().unwrap(), None);
        let port = plain.local_addr().unwrap().port();
        let taken = listen(Local::default(), port).unwrap_err().to_string();
        assert!(taken.starts_with(&format!("Could not listen on 0.0.0.0:{port}: ")), "{taken}");
        assert!(listen(Local::default(), 0).is_err());

        try_interface("lo").unwrap();
        assert!(try_interface("no-such-nic0").unwrap_err().to_string().contains("No such device"));
        let elsewhere = Local { interface: Some("no-such-nic0"), ..local };
        assert!(listen(elsewhere, closed_addr().port()).is_err());
    }
}
