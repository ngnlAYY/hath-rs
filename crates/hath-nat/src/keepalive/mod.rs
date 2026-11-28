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

    /// 发一个请求并等到答复；连接不在就先连上。
    pub(crate) async fn beat(&mut self) -> io::Result<()> {
        // 出错时连接就丢在这里，下一次重新连
        let mut stream = match self.stream.take() {
            Some(stream) => stream,
            None => shared_port::connect(self.port, &self.host, DEFAULT_PORT).await?,
        };
        timeout(REPLY_LIMIT, exchange(&mut stream, &self.request))
            .await
            .unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))?;
        self.stream = Some(stream);
        Ok(())
    }
}

async fn exchange(stream: &mut TcpStream, request: &[u8]) -> io::Result<()> {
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
