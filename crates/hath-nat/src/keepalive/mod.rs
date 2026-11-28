//! 维持映射的那条连接：一条 HTTP keep-alive 连接，隔一阵发一个 HEAD 请求。

use std::io;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::shared_port;

const DEFAULT_PORT: u16 = 80;

/// 发出请求之后，等答复最多等这么久。
const REPLY_LIMIT: Duration = Duration::from_secs(5);

/// 答复的头部最多接受这么长。
const MAX_REPLY: usize = 16 * 1024;

pub(crate) struct KeepAlive {
    port: u16,
    host: String,
    request: Vec<u8>,
    stream: Option<TcpStream>,
}

impl KeepAlive {
    /// port 是本地端口；host 是“主机”或者“主机:端口”。连接等到第一次 beat 才建立。
    pub(crate) fn new(port: u16, host: String) -> Self {
        let request = format!(
            "HEAD / HTTP/1.1\r\nHost: {host}\r\nUser-Agent: keep-alive\r\nAccept: */*\r\nConnection: keep-alive\r\n\r\n"
        );
        Self {
            port,
            host,
            request: request.into_bytes(),
            stream: None,
        }
    }

    /// 发一个请求并等到答复。返回这次是不是换了一条新的连接。
    pub(crate) async fn beat(&mut self) -> io::Result<bool> {
        if let Some(mut stream) = self.stream.take() {
            if exchange(&mut stream, &self.request).await.is_ok() {
                self.stream = Some(stream);
                return Ok(false);
            }
            // 服务器把连接关掉是常有的事。马上重新连，别让映射空着没有连接撑着
        }
        let mut stream = shared_port::connect(self.port, &self.host, DEFAULT_PORT).await?;
        exchange(&mut stream, &self.request).await?;
        self.stream = Some(stream);
        Ok(true)
    }
}

/// 发出请求，在时限内等到答复。
async fn exchange(stream: &mut TcpStream, request: &[u8]) -> io::Result<()> {
    timeout(REPLY_LIMIT, converse(stream, request))
        .await
        .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

async fn converse(stream: &mut TcpStream, request: &[u8]) -> io::Result<()> {
    stream.write_all(request).await?;
    // HEAD 的答复只有头部：读到空行就是读完了
    let mut reply = Vec::new();
    let mut buffer = [0; 1024];
    while !reply.windows(4).any(|window| window == b"\r\n\r\n") {
        if reply.len() > MAX_REPLY {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "the reply does not look like HTTP",
            ));
        }
        let read = stream.read(&mut buffer).await?;
        if read == 0 {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        reply.extend_from_slice(&buffer[..read]);
    }
    Ok(())
}
