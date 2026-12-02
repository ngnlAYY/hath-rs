//! 在服务器登记的端口上监听；要答 HTTP/3 的话，同号的 UDP 端口也开着。

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};

use hath_fetch::Local;
use socket2::{Domain, Socket, Type};
use tokio::net::{TcpListener, TcpSocket, UdpSocket};
use tracing::{info, warn};

use super::notice;

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

/// HTTP/3 用的 UDP 套接字的收发缓冲各要这么大，与 quic-go 一样。系统默认的（Linux 常见是
/// 208 KiB）在吞吐高的时候装不下：收不过来的包直接丢掉，对端只好重传、放慢。
const UDP_BUFFER: usize = 7 * 1024 * 1024;

/// 在 port 上开始监听。H@H 只走 IPv4。local 是本机的这一头，与出门的连接用的是同一份：只在
/// 哪个地址上听（None 是所有的地址）、拴在哪块网卡上、给发出去的包打什么标记。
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

/// 接进来的连接随监听的套接字：带着同样的标记，拴在同一块网卡上。
fn bind(address: SocketAddrV4, local: Local) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    // 与 TcpListener::bind 一样：重启时不必等上一个进程留下的连接散尽
    socket.set_reuseaddr(true)?;
    if local.dscp != 0 {
        socket.set_tos_v4(tos(local.dscp))?;
    }
    if let Some(interface) = local.interface {
        // 要在绑定地址之前拴：别的网卡上可以有另一个客户端听着同一个端口
        tie(&socket, interface)?;
    }
    socket.bind(address.into())?;
    socket.listen(BACKLOG)
}

/// 与 bind 一样，开的是 UDP 的。tokio 的 UdpSocket 开出来就已经绑定了地址，来不及先拴网卡，
/// 所以自己一步一步来。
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

/// 把 socket 的收发缓冲放大到 UDP_BUFFER。系统的上限（Linux 的 net.core.rmem_max、wmem_max）
/// 比它小时只放得到上限，这不算错，说一声怎么放宽；放不了也照样用。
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

/// 把套接字拴在网卡 interface 上（SO_BINDTODEVICE）：它只收这块网卡上来的包，发出去的也只
/// 走这块网卡，不管路由表怎么说。
#[cfg(target_os = "linux")]
fn tie(socket: &impl std::os::fd::AsFd, interface: &str) -> io::Result<()> {
    socket2::SockRef::from(socket).bind_device(Some(interface.as_bytes()))
}

/// 别的系统上没有这回事。
#[cfg(not(target_os = "linux"))]
fn tie<S>(_socket: &S, _interface: &str) -> io::Result<()> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "a socket can be bound to an interface only on Linux",
    ))
}

/// 网卡 interface 拴不拴得上：开一个套接字试一下。这里拴不上的话，后面开的每一个套接字也都
/// 一样，不如一开始就说清楚。
pub(super) fn try_interface(interface: &str) -> io::Result<()> {
    tie(&TcpSocket::new_v4()?, interface)
}

/// 标记占 TOS 那个字节的高六位。
fn tos(dscp: u8) -> u32 {
    u32::from(dscp) << 2
}

/// 在 listener 听着的那个地址上再开一个 UDP 套接字，给 HTTP/3 用；local 的意思与 listen 的
/// 一样。开不成只告警：没有 HTTP/3，TCP 那边照样服务。须在 runtime 里调用。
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

    /// 本机上一个眼下没有人用的端口。
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// 从 from 连到 listener，返回它接进来的那条连接上 TOS 字节的值。
    async fn accepted_tos(listener: &TcpListener, from: Ipv4Addr) -> u32 {
        let port = listener.local_addr().unwrap().port();
        let _visitor = TcpStream::connect((from, port)).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        TcpSocket::from_std_stream(accepted.into_std().unwrap()).tos_v4().unwrap()
    }

    /// 给包打上 dscp 这个标记、别的都不挑的本机这一头。
    fn marked(dscp: u8) -> Local {
        Local { dscp, ..Local::default() }
    }

    #[tokio::test]
    async fn connections_that_are_let_in_carry_the_mark() {
        let home = Ipv4Addr::LOCALHOST;
        assert_eq!(accepted_tos(&listen(marked(10), free_port()).unwrap(), home).await, 40);
        assert_eq!(accepted_tos(&listen(marked(0), free_port()).unwrap(), home).await, 0);
    }

    #[tokio::test]
    async fn a_host_narrows_the_listening_down_to_its_address() {
        let home = Ipv4Addr::new(127, 0, 0, 4);
        // 127.0.0.1 上的这个端口自己占着（不听）：放掉的话，别的测试正好听到它上面，下面那一连
        // 就连上了
        let elsewhere = TcpSocket::new_v4().unwrap();
        elsewhere.bind(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 0).into()).unwrap();
        let port = elsewhere.local_addr().unwrap().port();
        let _listener = listen(Local { address: Some(home), ..marked(0) }, port).unwrap();

        assert!(TcpStream::connect(("127.0.0.1", port)).await.is_err());
        TcpStream::connect((home, port)).await.unwrap();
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

        // 不拴的时候哪一个也不拴
        let listener = listen(marked(0), free_port()).unwrap();
        assert_eq!(listen_http3(&listener, marked(0)).unwrap().device().unwrap(), None);
    }

    #[tokio::test]
    async fn an_interface_that_cannot_be_used_is_found_out_by_trying() {
        try_interface("lo").unwrap();

        let error = try_interface("no-such-nic0").unwrap_err().to_string();
        assert!(error.contains("No such device"), "{error}");
        let nowhere = Local { interface: Some("no-such-nic0"), ..marked(0) };
        assert!(listen(nowhere, free_port()).is_err());
    }

    #[tokio::test]
    async fn http3_gets_the_udp_port_of_the_same_number_and_the_same_mark() {
        let home = Ipv4Addr::new(127, 0, 0, 4);
        let local = Local { address: Some(home), ..marked(10) };
        let listener = listen(local, free_port()).unwrap();

        let socket = listen_http3(&listener, local).unwrap();

        assert_eq!(socket.local_addr().unwrap(), listener.local_addr().unwrap());
        assert_eq!(socket.tos_v4().unwrap(), 40);
        // 收发缓冲放大了，最多放到系统准许的上限（Linux 报出来的是设下的两倍）
        let ceiling = |name: &str| {
            let path = format!("/proc/sys/net/core/{name}");
            std::fs::read_to_string(path).unwrap().trim().parse::<usize>().unwrap() * 2
        };
        let socket_ref = socket2::SockRef::from(&socket);
        assert!(socket_ref.recv_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("rmem_max")));
        assert!(socket_ref.send_buffer_size().unwrap() >= UDP_BUFFER.min(ceiling("wmem_max")));
        // 这个号的 UDP 端口现在有人占着了
        assert!(listen_http3(&listener, local).is_none());
    }

    #[tokio::test]
    async fn a_port_that_is_taken_or_missing_is_an_error() {
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = taken.local_addr().unwrap().port();

        let error = listen(marked(0), port).unwrap_err().to_string();
        assert!(error.starts_with(&format!("Could not listen on 0.0.0.0:{port}: ")), "{error}");
        assert!(listen(marked(0), 0).is_err());
    }
}
