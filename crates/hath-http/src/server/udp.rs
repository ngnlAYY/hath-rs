//! 给 QUIC 用的 UDP 套接字里，发出去的包留得住套接字上设的 DSCP 标记的那一种。
//!
//! quinn 自己发包时，每个包都附一条控制消息去写 TOS 那个字节里的 ECN 两位，同一个字节里
//! 套接字上设的标记就被盖成了 0。所以这里自己发：那条控制消息写的是整个字节，标记和 ECN
//! 都在里面。quinn 附的另外两条也照样附：回包从哪个地址出门，几个包合成一次系统调用发的
//! 时候一个包有多大。收包照旧。
//!
//! 这几条控制消息是 Linux 的。别的系统上发包什么也不附：标记留得住，但是没有 ECN，包只能
//! 一个一个地发，在不止一个地址上听的时候回包从哪个地址出门由系统照路由去挑。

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

/// TOS 那个字节里标记占的高六位；低两位是 ECN 的。
const MARK_BITS: u32 = 0xfc;

/// socket 上设了标记没有。
pub(super) fn is_marked(socket: &UdpSocket) -> io::Result<bool> {
    Ok(socket.tos_v4()? != 0)
}

/// 发出去的包带着套接字上的标记的 UDP 套接字。
#[derive(Debug)]
pub(super) struct Marked {
    io: UdpSocket,
    state: UdpSocketState,
    /// 套接字上设的标记，摆在 TOS 字节里它该在的那六位上。
    mark: u8,
    /// 一次系统调用最多交给内核几个包。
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
            // 发不出去的包就当是路上丢了，quinn 自己发包时也是这样：报上去的话整条连接就断了。
            // 探测路径上能过多大的包时，发不出去是常事
            Err(error) => {
                // 有的网卡不会把几个包合在一起发，内核要到真发的时候才拿这两个错说出来：
                // 往后一次只交一个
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
            // 说是有包可收，去收却没有：再等下一回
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

/// 一条带着一个 T 的控制消息，连同补齐一共占多少字节。
#[cfg(target_os = "linux")]
const fn control_space<T>() -> usize {
    // SAFETY: CMSG_SPACE 只做算术；它标成 unsafe，是因为照的是 C 里的宏。
    unsafe { libc::CMSG_SPACE(size_of::<T>() as libc::c_uint) as usize }
}

/// 一个包最多附三条控制消息：TOS 字节、一个包有多大、从哪个地址出门。
#[cfg(target_os = "linux")]
const CONTROL_LEN: usize =
    control_space::<libc::c_int>() + control_space::<u16>() + control_space::<libc::in_pktinfo>();

/// 放控制消息的缓冲区。控制消息的头要对齐着放，8 个字节在哪种机器上都够。
#[cfg(target_os = "linux")]
#[repr(align(8))]
struct Control([u8; CONTROL_LEN]);

#[cfg(target_os = "linux")]
impl Control {
    /// 从第 used 个字节起写下一条带着 value 的控制消息，返回写到了哪里。
    fn push<T: Copy>(
        &mut self,
        used: usize,
        level: libc::c_int,
        kind: libc::c_int,
        value: T,
    ) -> usize {
        let end = used + control_space::<T>();
        let note = self.0[used..end].as_mut_ptr().cast::<libc::cmsghdr>();
        // SAFETY: note 指着缓冲区里 used..end 这一段，正好放得下一个头和跟在后面的 value。缓冲区
        // 是对齐的，每一条占的字节数又都是对齐单位的整倍数，所以 note 也是对齐的；value 的位置
        // 不保证对齐，照不对齐的写。全零是 cmsghdr 的合法值。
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

/// 地址在 C 那边的样子：四个字节照原来的顺序放着。
#[cfg(target_os = "linux")]
fn in_addr(address: std::net::Ipv4Addr) -> libc::in_addr {
    libc::in_addr { s_addr: u32::from_ne_bytes(address.octets()) }
}

/// 把 transmit 交给内核去发，带着标记 mark。io 眼下发不出去的话是 WouldBlock。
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
    // 只有一个包的时候不提这一条：有的网卡驱动听了反而发不出去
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

    // SAFETY: msghdr 是 C 那边只装数据的结构，全零是它的合法值。
    let mut message: libc::msghdr = unsafe { std::mem::zeroed() };
    message.msg_name = (&raw mut name).cast();
    message.msg_namelen = size_of::<libc::sockaddr_in>() as libc::socklen_t;
    message.msg_iov = &raw mut contents;
    message.msg_iovlen = 1;
    message.msg_control = control.0.as_mut_ptr().cast();
    message.msg_controllen = used as _;
    io.try_io(Interest::WRITABLE, || {
        loop {
            // SAFETY: message 里的指针指着 name、contents 和 control，长度都如实，这几样都活到
            // 调用之后；内核只读不写。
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

/// 别的系统上没有那几条控制消息：包什么也不附就发，标记是套接字自己带着的。
#[cfg(not(target_os = "linux"))]
fn send(io: &UdpSocket, _mark: u8, transmit: &Transmit<'_>) -> io::Result<()> {
    io.try_send_to(transmit.contents, transmit.destination).map(drop)
}

/// 等 Marked 又发得出包。quinn 的每条连接各拿一个，谁等的谁被叫醒。
struct Writable {
    socket: Arc<Marked>,
    /// 眼下等着的那一回；等到了就丢掉，下回再等新的。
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

    /// 像 quinn 那样发：等到 marked 发得出包了，把 transmit 交给它。
    async fn send(marked: &Arc<Marked>, transmit: &Transmit<'_>) -> io::Result<()> {
        let mut writable = marked.clone().create_io_poller();
        poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
        marked.try_send(transmit)
    }

    /// 发给 destination 的一个包，别的都照最省事的来。
    fn packet(destination: SocketAddr, contents: &[u8]) -> Transmit<'_> {
        Transmit { destination, ecn: None, contents, segment_size: None, src_ip: None }
    }

    /// 收到的一个包：有多长，从哪个地址来，TOS 那个字节是多少。
    #[cfg(target_os = "linux")]
    struct Received {
        length: usize,
        from: std::net::Ipv4Addr,
        tos: u8,
    }

    /// 在回环上开一个套接字，收到的包的 TOS 字节它报得出来。
    #[cfg(target_os = "linux")]
    async fn receiver() -> UdpSocket {
        use std::os::fd::AsRawFd;

        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let on: libc::c_int = 1;
        // SAFETY: on 活到调用之后，报的长度就是它的大小。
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

    /// 等 socket（receiver 开的）上来一个包。
    #[cfg(target_os = "linux")]
    async fn receive(socket: &UdpSocket) -> Received {
        use std::os::fd::AsRawFd;

        let mut packet = [0u8; 2048];
        let mut contents =
            libc::iovec { iov_base: packet.as_mut_ptr().cast(), iov_len: packet.len() };
        let mut control = Control([0; CONTROL_LEN]);
        // SAFETY: 这两个都是 C 那边只装数据的结构，全零是它们的合法值。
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
                // SAFETY: message 里的指针指着 from、packet 和 control，长度都如实，这几样都活到
                // 调用之后。
                let length = unsafe { libc::recvmsg(socket.as_raw_fd(), &raw mut message, 0) };
                usize::try_from(length).map_err(|_| io::Error::last_os_error())
            });
            match received {
                // 说是有包可收，去收却没有：再等下一回
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {}
                received => break received.unwrap(),
            }
        };
        // SAFETY: 内核把控制消息写在了 control 里，msg_controllen 改成了写下的长度：头一条要么
        // 没有（空指针），要么是完整的。套接字只要了 TOS 字节，它是一个字节。
        let tos = unsafe {
            let note = libc::CMSG_FIRSTHDR(&raw const message);
            assert!(!note.is_null(), "the packet came without its TOS byte");
            assert_eq!(((*note).cmsg_level, (*note).cmsg_type), (libc::IPPROTO_IP, libc::IP_TOS));
            *libc::CMSG_DATA(note)
        };
        Received { length, from: from.sin_addr.s_addr.to_ne_bytes().into(), tos }
    }

    /// 套接字上设的标记，摆在 TOS 字节里的样子。
    #[cfg(target_os = "linux")]
    const MARK: u8 = 10 << 2;

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn what_is_sent_carries_the_mark_and_the_congestion_bits() {
        use quinn::udp::EcnCodepoint;

        let receiver = receiver().await;
        let to = receiver.local_addr().unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!is_marked(&sender).unwrap());
        sender.set_tos_v4(MARK.into()).unwrap();
        assert!(is_marked(&sender).unwrap());
        let marked = Arc::new(Marked::new(sender).unwrap());

        send(&marked, &packet(to, b"plain")).await.unwrap();
        let capable = Transmit { ecn: Some(EcnCodepoint::Ect0), ..packet(to, b"capable") };
        send(&marked, &capable).await.unwrap();

        assert_eq!(receive(&receiver).await.tos, MARK);
        assert_eq!(receive(&receiver).await.tos, MARK | 0b10);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn a_reply_leaves_from_the_address_the_request_came_to() {
        let receiver = receiver().await;
        // 哪个地址都听：回包从哪个地址出门，让系统自己挑的话是 127.0.0.1
        let socket = UdpSocket::bind("0.0.0.0:0").await.unwrap();
        let marked = Arc::new(Marked::new(socket).unwrap());
        let asked_at = std::net::Ipv4Addr::new(127, 0, 0, 2);

        let reply = packet(receiver.local_addr().unwrap(), b"reply");
        send(&marked, &Transmit { src_ip: Some(asked_at.into()), ..reply }).await.unwrap();

        assert_eq!(receive(&receiver).await.from, asked_at);
    }

    #[cfg(target_os = "linux")]
    #[tokio::test]
    async fn several_packets_are_handed_over_in_one_go() {
        let receiver = receiver().await;
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let marked = Arc::new(Marked::new(socket).unwrap());
        assert!(marked.max_transmit_segments() > 1);
        // 三个包首尾相接：前两个一样大，最后一个小些
        let three = [1; 2 * 1200 + 100];

        let batch = packet(receiver.local_addr().unwrap(), &three);
        send(&marked, &Transmit { segment_size: Some(1200), ..batch }).await.unwrap();

        let mut lengths = Vec::new();
        for _ in 0..3 {
            lengths.push(receive(&receiver).await.length);
        }
        assert_eq!(lengths, [1200, 1200, 100]);
    }

    #[tokio::test]
    async fn a_packet_that_cannot_be_sent_counts_as_lost() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let marked = Arc::new(Marked::new(socket).unwrap());
        // 回环上发不出这么大的包
        let oversized = vec![0; 70_000];

        let sent = send(&marked, &packet(marked.local_addr().unwrap(), &oversized)).await;

        assert!(sent.is_ok(), "{sent:?}");
    }

    #[tokio::test]
    async fn waiting_to_send_can_be_done_over_and_over() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let mut writable = Arc::new(Marked::new(socket).unwrap()).create_io_poller();

        for _ in 0..2 {
            poll_fn(|cx| writable.as_mut().poll_writable(cx)).await.unwrap();
        }
    }
}
