//! 给 QUIC 用的 UDP 套接字里，发出去的包留得住套接字上设的 DSCP 标记的那一种。
//!
//! quinn 自己发包时，每个包都附一条控制消息去写 TOS（IPv6 里是 Traffic Class）那个字节里的
//! ECN 两位，同一个字节里套接字上设的标记就被盖成了 0。这里发包不附控制消息，标记留得住。
//! 代价是没有 ECN；几个包不能合成一次系统调用发；在不止一个地址上听的时候，回包从哪个地址
//! 出门由系统照路由去挑。收包照旧。

use std::fmt;
use std::future::Future;
use std::io::{self, IoSliceMut};
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll, ready};

use quinn::udp::{RecvMeta, Transmit, UdpSocketState};
use quinn::{AsyncUdpSocket, UdpPoller};
use tokio::io::Interest;
use tokio::net::UdpSocket;
use tracing::debug;

/// socket 上设了标记没有。
pub(super) fn is_marked(socket: &UdpSocket) -> io::Result<bool> {
    // IPv6 的套接字也发 IPv4 的包，两样都要看
    let marked_v6 = socket.local_addr()?.is_ipv6() && socket.tclass_v6()? != 0;
    Ok(marked_v6 || socket.tos_v4()? != 0)
}

/// 发出去的包带着套接字上的标记的 UDP 套接字。
#[derive(Debug)]
pub(super) struct Marked {
    io: UdpSocket,
    state: UdpSocketState,
}

impl Marked {
    pub(super) fn new(io: UdpSocket) -> io::Result<Self> {
        let state = UdpSocketState::new((&io).into())?;
        Ok(Self { io, state })
    }
}

impl AsyncUdpSocket for Marked {
    fn create_io_poller(self: Arc<Self>) -> Pin<Box<dyn UdpPoller>> {
        Box::pin(Writable { socket: self, waiting: None })
    }

    fn try_send(&self, transmit: &Transmit<'_>) -> io::Result<()> {
        // 一次只交来一个包：max_transmit_segments 没有改，是 1
        match self.io.try_send_to(transmit.contents, transmit.destination) {
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::WouldBlock => Err(error),
            // 发不出去的包就当是路上丢了，quinn 自己发包时也是这样：报上去的话整条连接就断了。
            // 探测路径上能过多大的包时，发不出去是常事
            Err(error) => {
                debug!("Could not send a QUIC packet to {}: {error}", transmit.destination);
                Ok(())
            }
        }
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

    use quinn::udp::EcnCodepoint;

    use super::*;

    /// TOS 那个字节：标记是 10，外加 ECN 两位里的 ECT(0)。收的那一头只报得出后面这两位，
    /// 就拿它们来看这个字节是不是原样到了。
    const TOS: u32 = 10 << 2 | 0b10;

    /// 像 quinn 那样发一个包：等到 marked 发得出包了，把 contents 发给 destination。
    async fn send(
        marked: &Arc<Marked>,
        destination: SocketAddr,
        contents: &[u8],
    ) -> io::Result<()> {
        let mut writable = marked.clone().create_io_poller();
        poll_fn(|cx| writable.as_mut().poll_writable(cx)).await?;
        marked.try_send(&Transmit {
            destination,
            ecn: None,
            contents,
            segment_size: None,
            src_ip: None,
        })
    }

    #[tokio::test]
    async fn what_is_sent_keeps_the_byte_set_on_the_socket() {
        let receiver = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let receiving = UdpSocketState::new((&receiver).into()).unwrap();
        let sender = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert!(!is_marked(&sender).unwrap());
        sender.set_tos_v4(TOS).unwrap();
        assert!(is_marked(&sender).unwrap());
        let marked = Arc::new(Marked::new(sender).unwrap());

        send(&marked, receiver.local_addr().unwrap(), b"marked").await.unwrap();

        receiver.readable().await.unwrap();
        let mut packet = [0; 64];
        let mut meta = [RecvMeta::default()];
        let receive =
            || receiving.recv((&receiver).into(), &mut [IoSliceMut::new(&mut packet)], &mut meta);
        assert_eq!(receiver.try_io(Interest::READABLE, receive).unwrap(), 1);
        assert_eq!(meta[0].ecn, Some(EcnCodepoint::Ect0));
        assert_eq!(&packet[..meta[0].len], b"marked");
    }

    #[tokio::test]
    async fn a_packet_that_cannot_be_sent_counts_as_lost() {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let marked = Arc::new(Marked::new(socket).unwrap());
        // 回环上发不出这么大的包
        let oversized = vec![0; 70_000];

        let sent = send(&marked, marked.local_addr().unwrap(), &oversized).await;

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
