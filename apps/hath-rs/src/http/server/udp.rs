//! 保留套接字 DSCP 标记（IP_TOS）的 QUIC UDP 套接字封装。

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::os::fd::AsRawFd;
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
        let batch = AtomicUsize::new(state.max_gso_segments());
        Ok(Self { io, state, mark, batch })
    }
}

impl AsyncUdpSocket for Marked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable { socket: self, waiting: None })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        match send(&self.io, self.mark, transmit) {
            Err(error) if error.kind() != io::ErrorKind::WouldBlock => {
                // 内核不肯按 GSO 分段发：此后一个包一个包地发
                if matches!(error.raw_os_error(), Some(libc::EIO | libc::EINVAL)) {
                    self.batch.store(1, Ordering::Relaxed);
                }
                debug!("Could not send a QUIC packet to {}: {error}", transmit.destination);
                Ok(())
            }
            sent => sent,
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

const fn control_space<T>() -> usize {
    // SAFETY: CMSG_SPACE 只做常数算术计算。
    unsafe { libc::CMSG_SPACE(size_of::<T>() as libc::c_uint) as usize }
}

const CONTROL_LEN: usize =
    control_space::<libc::c_int>() + control_space::<u16>() + control_space::<libc::in_pktinfo>();

#[repr(align(8))]
struct Control([u8; CONTROL_LEN]);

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

fn in_addr(address: Ipv4Addr) -> libc::in_addr {
    libc::in_addr { s_addr: u32::from_ne_bytes(address.octets()) }
}

fn send(io: &UdpSocket, mark: u8, transmit: &Transmit<'_>) -> io::Result<()> {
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

    #[tokio::test]
    async fn unsendable_packets_are_logged_and_dropped_and_gso_falls_back() {
        let (logs, _guard) = Logs::capture();
        let marked = Arc::new(Marked::new(UdpSocket::bind("127.0.0.1:0").await.unwrap()).unwrap());
        let mut writable = marked.clone().create_io_poller();
        assert!(format!("{writable:?}").contains("Writable"));
        assert!(marked.max_transmit_segments() > 1);
        // 太大的包、IPv6 的去处、内核不肯分段的：记一笔丢掉，不当错误报给 quinn
        let here = marked.local_addr().unwrap();
        let v6 = "[::1]:1".parse().unwrap();
        for (destination, length, segment_size) in
            [(here, 70_000, None), (v6, 1, None), (here, 300, Some(1))]
        {
            poll_fn(|cx| writable.as_mut().poll_writable(cx)).await.unwrap();
            let contents = &vec![0; length];
            let transmit =
                Transmit { destination, ecn: None, contents, segment_size, src_ip: None };
            assert!(marked.try_send(&transmit).is_ok());
        }
        assert!(logs.has("Could not send a QUIC packet"));
        assert_eq!(marked.max_transmit_segments(), 1);
    }
}
