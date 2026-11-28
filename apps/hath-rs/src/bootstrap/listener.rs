//! 在服务器登记的端口上监听。

use std::error::Error;
use std::io;
use std::net::{Ipv4Addr, SocketAddr};

use tokio::net::{TcpListener, TcpSocket};

use super::notice;

/// 监听队列的长度，与 tokio 的 TcpListener::bind 相同。
const BACKLOG: u32 = 1024;

/// 在 port 上开始监听。dscp 是给发出去的包打的标记，0 是不打。
pub(super) fn listen(port: u16, dscp: u8) -> Result<TcpListener, Box<dyn Error>> {
    if port == 0 {
        return Err("The server did not tell us which port to listen on.".into());
    }
    bind(port, dscp).map_err(|error| {
        notice(&[
            "Could not start the internal HTTP server.",
            &format!(
                "This is most likely caused by something else running on port {port}, which H@H is trying to use."
            ),
            "In order to fix this, either shut down whatever else is using the port, or assign a different port to H@H.",
            "Ports below 1024 may also need elevated privileges.",
        ]);
        format!("Could not listen on port {port}: {error}").into()
    })
}

/// 接进来的连接随监听的套接字，带着同样的标记。
fn bind(port: u16, dscp: u8) -> io::Result<TcpListener> {
    let socket = TcpSocket::new_v4()?;
    // 与 TcpListener::bind 一样：重启时不必等上一个进程留下的连接散尽
    socket.set_reuseaddr(true)?;
    if dscp != 0 {
        // 标记占 TOS 那个字节的高六位
        socket.set_tos_v4(u32::from(dscp) << 2)?;
    }
    socket.bind(SocketAddr::from((Ipv4Addr::UNSPECIFIED, port)))?;
    socket.listen(BACKLOG)
}

#[cfg(test)]
mod tests {
    use tokio::net::TcpStream;

    use super::*;

    /// 本机上一个眼下没有人用的端口。
    fn free_port() -> u16 {
        std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
    }

    /// 连到 listener，返回它接进来的那条连接上 TOS 字节的值。
    async fn accepted_tos(listener: &TcpListener) -> u32 {
        let port = listener.local_addr().unwrap().port();
        let _visitor = TcpStream::connect(("127.0.0.1", port)).await.unwrap();
        let (accepted, _) = listener.accept().await.unwrap();
        TcpSocket::from_std_stream(accepted.into_std().unwrap()).tos_v4().unwrap()
    }

    #[tokio::test]
    async fn connections_that_are_let_in_carry_the_mark() {
        assert_eq!(accepted_tos(&listen(free_port(), 10).unwrap()).await, 40);
        assert_eq!(accepted_tos(&listen(free_port(), 0).unwrap()).await, 0);
    }

    #[tokio::test]
    async fn a_port_that_is_taken_or_missing_is_an_error() {
        let taken = std::net::TcpListener::bind("0.0.0.0:0").unwrap();
        let port = taken.local_addr().unwrap().port();

        let error = listen(port, 0).unwrap_err().to_string();
        assert!(error.starts_with(&format!("Could not listen on port {port}: ")), "{error}");
        assert!(listen(0, 0).is_err());
    }
}
