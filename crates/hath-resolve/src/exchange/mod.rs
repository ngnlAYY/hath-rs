//! 拿一个名字去问 DNS 服务器：先经 UDP，答复装不下再经 TCP。

use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use crate::message::{self, Answer};
use crate::system::Config;

/// 收 UDP 答复的缓冲。查询没有声明 EDNS，答复该在 512 字节之内；留宽一些，不守这条规矩的服务器的
/// 答复也读得了。
const DATAGRAM: usize = 4096;

/// name 的 IPv4 地址，向 config 里的服务器问来；名字不存在，或者没有 A 记录，就是空的。
///
/// 照 glibc 的办法问：服务器按写的先后，头一台说得出结果的算数，“不存在”也是结果，不再去问后面
/// 的；不答的、答不了的换下一台，一轮下来都没有结果就再来一轮。
pub(crate) async fn ask(config: &Config, name: &str) -> io::Result<Vec<Ipv4Addr>> {
    // 序号随便挑：连同系统给套接字挑的端口，是冒充服务器的人得猜中的东西
    let Some(query) = message::query(fastrand::u16(..), name) else {
        // 不成其为主机名的名字，没有地址
        return Ok(Vec::new());
    };
    let mut last = io::Error::other("there is no DNS server to ask");
    for _ in 0..config.attempts {
        for &server in &config.servers {
            let error = match timeout(config.timeout, exchange(server, &query)).await {
                Ok(Ok(addresses)) => return Ok(addresses),
                Ok(Err(error)) => error,
                Err(_) => io::ErrorKind::TimedOut.into(),
            };
            let reason = format!("the DNS server {server} could not resolve {name}: {error}");
            last = io::Error::new(error.kind(), reason);
        }
    }
    Err(last)
}

/// 问一台服务器。
async fn exchange(server: SocketAddr, query: &[u8]) -> io::Result<Vec<Ipv4Addr>> {
    let answer = match over_udp(server, query).await? {
        Answer::Truncated => over_tcp(server, query).await?,
        answer => answer,
    };
    match answer {
        Answer::Addresses(addresses) => Ok(addresses),
        Answer::Truncated => Err(io::Error::other("its answer does not fit even over TCP")),
        Answer::Failed(code) => {
            Err(io::Error::other(format!("it answered with the error code {code}")))
        }
    }
}

async fn over_udp(server: SocketAddr, query: &[u8]) -> io::Result<Answer> {
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    let socket = UdpSocket::bind(SocketAddr::new(any, 0)).await?;
    // 连上之后，内核只把这台服务器发来的包交上来
    socket.connect(server).await?;
    socket.send(query).await?;
    let mut buffer = [0; DATAGRAM];
    loop {
        let length = socket.recv(&mut buffer).await?;
        // 对不上这个查询的包不理，接着等：迟到的、冒充的都有可能
        if let Some(answer) = message::answer(query, &buffer[..length]) {
            return Ok(answer);
        }
    }
}

async fn over_tcp(server: SocketAddr, query: &[u8]) -> io::Result<Answer> {
    let mut stream = TcpStream::connect(server).await?;
    // TCP 上每份报文前面有两个字节的长度
    let length = u16::try_from(query.len()).map_err(io::Error::other)?;
    stream.write_all(&[length.to_be_bytes().as_slice(), query].concat()).await?;
    let mut length = [0; 2];
    stream.read_exact(&mut length).await?;
    let mut reply = vec![0; usize::from(u16::from_be_bytes(length))];
    stream.read_exact(&mut reply).await?;
    message::answer(query, &reply)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "its answer could not be read"))
}
