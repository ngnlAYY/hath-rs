//! TCP and optional HTTP/3 UDP listener setup with host, interface, and DSCP binding.

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use crate::fetch::Local;
use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use tracing::{info, warn};

use super::notice;

const BACKLOG: u32 = 1024;
const UDP_BUFFER: usize = 7 * 1024 * 1024;

pub(super) fn listen(local: Local, port: u16) -> Result<TcpListener, Box<dyn Error>> {
    if port == 0 {
        return Err("The server did not tell us which port to listen on.".into());
    }
    let address = SocketAddrV4::new(local.address.unwrap_or(Ipv4Addr::UNSPECIFIED), port);
    bind(address, local).map_err(|error| {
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

fn bind(address: SocketAddrV4, local: Local) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    socket.set_reuseaddr(true)?;
    if local.dscp != 0 {
        socket.set_tos_v4(tos(local.dscp))?;
    }
    if let Some(interface) = local.interface {
        tie(&socket, interface)?;
    }
    socket.bind(address.into())?;
    socket.listen(BACKLOG)
}

fn bind_udp(address: SocketAddr, local: Local) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
    socket.set_nonblocking(true)?;
    if local.dscp != 0 {
        socket.set_tos_v4(tos(local.dscp))?;
    }
    if let Some(interface) = local.interface {
        tie(&socket, interface)?;
    }
    socket.bind(&address.into())?;
    widen(&socket);
    UdpSocket::from_std(socket.into())
}

fn widen(socket: &Socket) {
    let receive = socket.set_recv_buffer_size(UDP_BUFFER).and_then(|()| socket.recv_buffer_size());
    let send = socket.set_send_buffer_size(UDP_BUFFER).and_then(|()| socket.send_buffer_size());
    match (receive, send) {
        (Ok(receive), Ok(send)) if receive >= UDP_BUFFER && send >= UDP_BUFFER => {}
        (Ok(receive), Ok(send)) => info!(
            "The system caps the UDP buffers for HTTP/3 at {} KiB (receive) and {} KiB (send). Raising net.core.rmem_max and net.core.wmem_max to {UDP_BUFFER} (on the host, when running in a container) lets them be bigger.",
            receive / 1024,
            send / 1024,
        ),
        (Err(error), _) | (_, Err(error)) => {
            warn!("Could not enlarge the UDP buffers for HTTP/3: {error}");
        }
    }
}

#[cfg(target_os = "linux")]
fn tie(socket: &impl std::os::fd::AsFd, interface: &str) -> io::Result<()> {
    socket2::SockRef::from(socket).bind_device(Some(interface.as_bytes()))
}

#[cfg(not(target_os = "linux"))]
fn tie<S>(_socket: &S, _interface: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a socket can be bound to an interface only on Linux",
    ))
}

pub(super) fn try_interface(interface: &str) -> io::Result<()> {
    tie(&TcpSocket::new_v4()?, interface)
}

fn tos(dscp: u8) -> u32 {
    u32::from(dscp) << 2
}

pub(super) fn listen_http3(listener: &TcpListener, local: Local) -> Option<UdpSocket> {
    let bound =
        listener.local_addr().and_then(|address| Ok((bind_udp(address, local)?, address.port())));
    match bound {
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
    use tokio::net::TcpStream;

    use super::*;

    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    fn marked(dscp: u8) -> Local {
        Local { dscp, ..Local::default() }
    }

    #[tokio::test]
    async fn dscp_host_interface_and_http3_binding() {
        for (dscp, expected_tos) in [(10, 40), (0, 0)] {
            let listener = listen(marked(dscp), free_port()).unwrap();
            let port = listener.local_addr().unwrap().port();
            let _visitor = TcpStream::connect((Ipv4Addr::LOCALHOST, port)).await.unwrap();
            let (accepted, _) = listener.accept().await.unwrap();
            assert_eq!(
                TcpSocket::from_std_stream(accepted.into_std().unwrap()).tos_v4().unwrap(),
                expected_tos
            );
        }

        let home = Ipv4Addr::new(127, 0, 0, 4);
        let elsewhere = TcpSocket::new_v4().unwrap();
        elsewhere.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let port = elsewhere.local_addr().unwrap().port();
        let _listener = listen(Local { address: Some(home), ..marked(0) }, port).unwrap();
        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        TcpStream::connect((home, port)).await.unwrap();

        try_interface("lo").unwrap();
        assert!(try_interface("no-such-nic0").unwrap_err().to_string().contains("No such device"));
        assert!(
            listen(Local { interface: Some("no-such-nic0"), ..marked(0) }, free_port()).is_err()
        );

        let local = Local { address: Some(home), ..marked(10) };
        let listener = listen(local, free_port()).unwrap();
        let socket = listen_http3(&listener, local).unwrap();
        assert_eq!(socket.local_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(socket.tos_v4().unwrap(), 40);
        let ceiling = |name: &str| {
            std::fs::read_to_string(format!("/proc/sys/net/core/{name}"))
                .unwrap()
                .trim()
                .parse::<usize>()
                .unwrap()
                * 2
        };
        let sref = socket2::SockRef::from(&socket);
        assert!(sref.recv_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("rmem_max")));
        assert!(sref.send_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("wmem_max")));
        assert!(listen_http3(&listener, local).is_none());

        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let taken_port = taken.local_addr().unwrap().port();
        assert!(
            listen(marked(0), taken_port)
                .unwrap_err()
                .to_string()
                .starts_with(&format!("Could not listen on 0.0.0.0:{taken_port}: "))
        );
        assert!(listen(marked(0), 0).is_err());
    }

    #[tokio::test]
    async fn an_interface_ties_both_ports_and_what_is_let_in_down_to_it() {
        let local = Local { interface: Some("lo"), ..marked(0) };
        let listener = listen(local, free_port()).unwrap();
        let port = listener.local_addr().unwrap().port();

        let _visitor = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        let accepted = TcpSocket::from_std_stream(accepted.into_std().unwrap());
        assert_eq!(accepted.device().unwrap(), Some(b"lo".to_vec()));
        let socket = listen_http3(&listener, local).unwrap();
        assert_eq!(socket.device().unwrap(), Some(b"lo".to_vec()));

        let listener = listen(marked(0), free_port()).unwrap();
        assert_eq!(listen_http3(&listener, marked(0)).unwrap().device().unwrap(), None);
    }
}
