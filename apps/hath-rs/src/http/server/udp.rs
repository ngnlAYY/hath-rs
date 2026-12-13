//! 保留套接字 DSCP 标记（IP_TOS）的 QUIC UDP 套接字封装。

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::debug;

const MARK_BITS: u32 = 0xfc;

pub(super) fn is_marked(socket: &UdpSocket) -> io::Result<bool> {
    Ok(socket.tos_v4()? != 0)
}

#[derive(Debug)]
pub(super) struct Marked {
    io: UdpSocket,
    state: UdpSocketState,
    mark: u8,
    batch: AtomicUsize,
}

impl Marked {
    pub(super) fn new(io: UdpSocket) -> io::Result<Self> {
        let state = UdpSocketState::new((&io).into())?;
        let mark = u8::try_from(io.tos_v4()? & MARK_BITS).unwrap_or_default();
        let batch = if cfg!(target_os = "linux") { state.max_gso_segments() } else { 1 };
        Ok(Self { io, state, mark, batch: AtomicUsize::new(batch) })
    }
}

impl AsyncUdpSocket for Marked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable { socket: self, waiting: None })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        match send(&self.io, self.mark, transmit) {
            Ok(()) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            Err(error) => {
                #[cfg(target_os = "linux")]
                if matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL)) {
                    self.batch.store(1, Ordering::Relaxed);
                }
                debug!("Could not send a QUIC packet to {}: {error}", transmit.destination);
                Ok(())
            }
        }
    }

    fn max_transmit_segments(&self) -> usize {
        self.batch.load(Ordering::Relaxed)
    }

    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [IoSliceMut<'_>],
        meta: &mut [RecvMeta],
    ) -> Poll<io::Result<usize>> {
        loop {
            ready!(self.io.poll_recv_ready(cx))?;
            let receive = || self.state.recv((&self.io).into(), bufs, meta);
            if let Ok(received) = self.io.try_io(Interest::READABLE, receive) {
                return Poll::Ready(Ok(received));
            }
        }
    }

    fn local_addr(&self) -> io::Result<SocketAddr> {
        self.io.local_addr()
    }

    fn max_receive_segments(&self) -> usize {
        self.state.gro_segments()
    }

    fn may_fragment(&self) -> bool {
        self.state.may_fragment()
    }
}

#[cfg(target_os = "linux")]
const fn control_space<T>() -> usize {
    // SAFETY: CMSG_SPACE 只做常数算术计算。
    unsafe { libc::CMSG_SPACE(size_of::<T>() as libc::c_uint) as usize }
}

#[cfg(target_os = "linux")]
const CONTROL_LEN: usize =
    control_space::<libc::c_int>() + control_space::<u16>() + control_space::<libc::in_pktinfo>();

#[cfg(target_os = "linux")]
#[repr(align(8))]
struct Control([u8; CONTROL_LEN]);

#[cfg(target_os = "linux")]
impl Control {
    fn push<T: Copy>(
        &mut self,
        used: usize,
        level: libc::c_int,
        kind: libc::c_int,
        value: T,
    ) -> usize {
        let end = used + control_space::<T>();
        let note = self.0[used..end].as_mut_ptr().cast::<libc::cmsghdr>();
        // SAFETY: 缓冲区 8 字节对齐且预留了 control_space::<T>() 空间；value 用非对齐写入。
        unsafe {
            let mut header: libc::cmsghdr = std::mem::zeroed();
            header.cmsg_len = libc::CMSG_LEN(size_of::<T>() as libc::c_uint) as _;
            header.cmsg_level = level;
            header.cmsg_type = kind;
            note.write(header);
            libc::CMSG_DATA(note).cast::<T>().write_unaligned(value);
        }
        end
    }
}

#[cfg(target_os = "linux")]
fn in_addr(address: std::net::Ipv4Addr) -> libc::in_addr {
    libc::in_addr { s_addr: u32::from_ne_bytes(address.octets()) }
}

#[cfg(target_os = "linux")]
fn send(io: &UdpSocket, mark: u8, transmit: &Transmit<'_>) -> io::Result<()> {
    use std::net::{IpAddr, Ipv4Addr};
    use std::os::fd::AsRawFd;

    let SocketAddr::V4(destination) = transmit.destination else {
        return Err(io::Error::new(io::ErrorKind::Unsupported, "this socket speaks IPv4 only"));
    };
    let mut name = libc::sockaddr_in {
        sin_family: libc::AF_INET as libc::sa_family_t,
        sin_port: destination.port().to_be(),
        sin_addr: in_addr(*destination.ip()),
        sin_zero: [0; 8],
    };
    let mut contents = libc::iovec {
        iov_base: transmit.contents.as_ptr().cast_mut().cast(),
        iov_len: transmit.contents.len(),
    };

    let mut control = Control([0; CONTROL_LEN]);
    let ecn = transmit.ecn.map_or(0, |ecn| ecn as u8);
    let tos = libc::c_int::from(mark | ecn);
    let mut used = control.push(0, libc::IPPROTO_IP, libc::IP_TOS, tos);
    let each = transmit.segment_size.filter(|&each| each < transmit.contents.len());
    if let Some(each) = each.and_then(|each| u16::try_from(each).ok()) {
        used = control.push(used, libc::SOL_UDP, libc::UDP_SEGMENT, each);
    }
    if let Some(IpAddr::V4(from)) = transmit.src_ip {
        let from = libc::in_pktinfo {
            ipi_ifindex: 0,
            ipi_spec_dst: in_addr(from),
            ipi_addr: in_addr(Ipv4Addr::UNSPECIFIED),
        };
        used = control.push(used, libc::IPPROTO_IP, libc::IP_PKTINFO, from);
    }

    // SAFETY: msghdr 全零为合法初值，指针引用的局部变量在 sendmsg 调用期间保持有效。
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut name).cast();
    message.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    message.msg_iov = &raw mut contents;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = used as _;
    io.try_io(Interest::WRITABLE, || {
        loop {
            // SAFETY: message 及其内部指针在本次调用期间有效，内核只读。
            let sent = unsafe { libc::sendmsg(io.as_raw_fd(), &raw const message, 0) };
            if sent >= 0 {
                return Ok(());
            }
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
    })
}

#[cfg(not(target_os = "linux"))]
fn send(io: &UdpSocket, _mark: u8, transmit: &Transmit<'_>) -> io::Result<()> {
    io.try_send_to(transmit.contents, transmit.destination).map(drop)
}

struct Writable {
    socket: Arc<Marked>,
    waiting: Option<Pin<Box<dyn Future<Output = io::Result<()>> + Send + Sync>>>,
}

impl fmt::Debug for Writable {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Writable").field("socket", &self.socket).finish_non_exhaustive()
    }
}

impl UdpPoller for Writable {
    fn poll_writable(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        let waiting = this.waiting.get_or_insert_with(|| {
            let socket = this.socket.clone();
            Box::pin(async move { socket.io.writable().await })
        });
        let writable = ready!(waiting.as_mut().poll(cx));
        this.waiting = None;
        Poll::Ready(writable)
    }
}

#[cfg(test)]
mod tests {
    use std::future::poll_fn;

    use super::*;
    use crate::http::tests::Logs;

    async fn send_packet(marked: &Arc<Marked>, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut writable = marked.clone().create_io_poller();
        poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
        marked.try_send(transmit)
    }

    fn packet(destination: SocketAddr, contents: &[u8]) -> Transmit<'_> {
        Transmit { destination, ecn: None, contents, segment_size: None, src_ip: None }
    }

    #[cfg(target_os = "linux")]
    struct Received {
        length: usize,
        from: std::net::Ipv4Addr,
        tos: u8,
    }

    #[cfg(target_os = "linux")]
    async fn receiver() -> UdpSocket {
        use std::os::fd::AsRawFd;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let on: libc::c_int = 1;
        // SAFETY: on 在 setsockopt 调用期间有效。
        let set = unsafe {
            libc::setsockopt(
                socket.as_raw_fd(),
                libc::IPPROTO_IP,
                libc::IP_RECVTOS,
                (&raw const on).cast(),
                size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        assert_eq!(set, 0, "{}", io::Error::last_os_error());
        socket
    }

    #[cfg(target_os = "linux")]
    async fn receive(socket: &UdpSocket) -> Received {
        use std::os::fd::AsRawFd;

        let mut packet = [0u8; 2048];
        let mut contents =
            libc::iovec { iov_base: packet.as_mut_ptr().cast(), iov_len: packet.len() };
        let mut control = Control([0; CONTROL_LEN]);
        // SAFETY: from 和 message 均以全零初始化。
        let (mut from, mut message): (libc::sockaddr_in, libc::msghdr) =
            unsafe { (std::mem::zeroed(), std::mem::zeroed()) };
        message.msg_name = (&raw mut from).cast();
        message.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
        message.msg_iov = &raw mut contents;
        message.msg_iovlen = 1;
        message.msg_control = control.0.as_mut_ptr().cast();
        message.msg_controllen = CONTROL_LEN as _;
        let length = loop {
            socket.readable().await.unwrap();
            let received = socket.try_io(Interest::READABLE, || {
                // SAFETY: message 及其缓冲在 recvmsg 期间保持有效。
                let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
                usize::try_from(length).map_err(|_| io::Error::last_os_error())
            });
            match received {
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                received => break received.unwrap(),
            }
        };
        // SAFETY: 内核已按 CONTROL_LEN 写入控制消息并更新 msg_controllen。
        let tos = unsafe {
            let note = libc::CMSG_FIRSTHDR(&raw const message);
            assert!(!note.is_null(), "the packet came without its TOS byte");
            assert_eq!(((*note).cmsg_level, (*note).cmsg_type), (libc::IPPROTO_IP, libc::IP_TOS));
            *libc::CMSG_DATA(note)
        };
        Received { length, from: from.sin_addr.s_addr.to_ne_bytes().into(), tos }
    }

    #[cfg(target_os = "linux")]
    const MARK: u8 = 10 << 2;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn linux_dscp_ecn_src_ip_and_gso() {
        use quinn::udp::EcnCodepoint;

        let recv = receiver().await;
        let to = recv.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!is_marked(&sender).unwrap());
        sender.set_tos_v4(MARK.into()).unwrap();
        assert!(is_marked(&sender).unwrap());
        let marked = Arc::new(Marked::new(sender).unwrap());
        send_packet(&marked, &packet(to, b"plain")).await.unwrap();
        send_packet(&marked, &Transmit { ecn: Some(EcnCodepoint::Ect0), ..packet(to, b"ecn") })
            .await
            .unwrap();
        assert_eq!(receive(&recv).await.tos, MARK);
        assert_eq!(receive(&recv).await.tos, MARK | 0b10);

        let any = Marked::new(UdpSocket::bind("0.0.0.0:0").await.unwrap()).unwrap();
        let any = Arc::new(any);
        let asked_at = std::net::Ipv4Addr::new(127, 0, 0, 2);
        send_packet(&any, &Transmit { src_ip: Some(asked_at.into()), ..packet(to, b"reply") })
            .await
            .unwrap();
        assert_eq!(receive(&recv).await.from, asked_at);

        assert!(any.max_transmit_segments() > 1);
        let three = [1; 2 * 1200 + 100];
        send_packet(&any, &Transmit { segment_size: Some(1200), ..packet(to, &three) })
            .await
            .unwrap();
        let mut lengths = Vec::new();
        for _ in 0..3 {
            lengths.push(receive(&recv).await.length);
        }
        assert_eq!(lengths, [1200, 1200, 100]);

        let v6_dest: SocketAddr = "[::1]:1234".parse().unwrap();
        assert_eq!(
            send(&any.io, 0, &packet(v6_dest, b"x")).unwrap_err().kind(),
            io::ErrorKind::Unsupported
        );
    }

    #[tokio::test]
    async fn oversized_packet_and_repeated_poll_writable() {
        let (logs, _guard) = Logs::capture();
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let marked = Arc::new(Marked::new(socket).unwrap());
        let oversized = vec![0; 70_000];
        assert!(
            send_packet(&marked, &packet(marked.local_addr().unwrap(), &oversized)).await.is_ok()
        );
        assert!(logs.has("Could not send a QUIC packet"));

        let mut writable = marked.create_io_poller();
        assert!(format!("{writable:?}").contains("Writable"));
        for _ in 0..2 {
            poll_fn(|cx| writable.as_mut().poll_writable(cx)).await.unwrap();
        }
    }
}
