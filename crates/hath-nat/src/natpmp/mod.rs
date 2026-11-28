//! NAT-PMP（RFC 6886）里用得到的那一点：请网关把它 WAN 口上的一个 TCP 端口转给本机。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::net::UdpSocket;
use tokio::time::timeout;

/// 网关在这个 UDP 端口上听请求。
pub(crate) const PORT: u16 = 5351;

const VERSION: u8 = 0;
/// “映射 TCP 端口”的操作码；答复里的操作码是它加上 REPLY。
const MAP_TCP: u8 = 2;
const REPLY: u8 = 0x80;

/// 头一次等答复等这么久，之后每次加倍，与 RFC 6886 一样。只是不像它那样重发九次：
/// 这里还要靠它判断网关到底懂不懂 NAT-PMP，等不了一分钟。
const FIRST_WAIT: Duration = Duration::from_millis(250);
const ATTEMPTS: u32 = 3;

/// 请 gateway 把 WAN 口上的 TCP 端口 port 转给本机的同一个端口，为期 lifetime 秒。
pub(crate) async fn map(gateway: SocketAddrV4, port: u16, lifetime: u32) -> Result<(), String> {
    let external = ask(gateway, port, port, lifetime).await?;
    if external == port {
        return Ok(());
    }
    // 网关可以改派别的端口，可是连进来的人只认说好的那一个：改派的用不上，退掉
    let _ = unmap(gateway, port).await;
    Err(format!("the gateway offered port {external} instead"))
}

/// 撤销 map 建立的转发。
pub(crate) async fn unmap(gateway: SocketAddrV4, port: u16) -> Result<(), String> {
    // 外部端口和租期都填 0 就是撤销
    ask(gateway, port, 0, 0).await.map(drop)
}

/// 发一个映射请求，返回网关派的外部端口。
async fn ask(
    gateway: SocketAddrV4,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<u16, String> {
    let reply = exchange(gateway, &request(internal, external, lifetime))
        .await
        .map_err(|error| format!("no answer from {gateway}: {error}"))?;
    granted_port(&reply, internal)
}

fn request(internal: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut message = [0; 12];
    message[0] = VERSION;
    message[1] = MAP_TCP;
    // 第 2、3 字节保留
    message[4..6].copy_from_slice(&internal.to_be_bytes());
    message[6..8].copy_from_slice(&external.to_be_bytes());
    message[8..].copy_from_slice(&lifetime.to_be_bytes());
    message
}

/// 把请求发给网关，等它的答复；等不到就重发。
async fn exchange(gateway: SocketAddrV4, request: &[u8]) -> io::Result<Vec<u8>> {
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0)).await?;
    // 连上之后只收得到网关发来的包；网关不听这个端口时，收包会立刻报错，不用干等
    socket.connect(gateway).await?;
    let mut wait = FIRST_WAIT;
    for _ in 0..ATTEMPTS {
        socket.send(request).await?;
        let mut reply = [0; 64];
        if let Ok(received) = timeout(wait, socket.recv(&mut reply)).await {
            return Ok(reply[..received?].to_vec());
        }
        wait *= 2;
    }
    Err(io::ErrorKind::TimedOut.into())
}

/// 答复里网关派的外部端口。网关拒绝了、或者答复对不上请求，返回原因。
fn granted_port(reply: &[u8], internal: u16) -> Result<u16, String> {
    let &[VERSION, operation, r0, r1, ref rest @ ..] = reply else {
        return Err("the answer is not NAT-PMP".to_owned());
    };
    if operation != REPLY | MAP_TCP {
        return Err("the answer is not for a TCP mapping request".to_owned());
    }
    let result = u16::from_be_bytes([r0, r1]);
    if result != 0 {
        return Err(format!("the gateway refused: {}", refusal(result)));
    }
    // 接下来是 4 个字节的启动时间，然后是内部端口、外部端口和租期
    let &[_, _, _, _, i0, i1, e0, e1, _, _, _, _] = rest else {
        return Err("the answer is truncated".to_owned());
    };
    if u16::from_be_bytes([i0, i1]) != internal {
        return Err("the answer is for another port".to_owned());
    }
    Ok(u16::from_be_bytes([e0, e1]))
}

/// 结果码的含义。
fn refusal(result: u16) -> String {
    match result {
        1 => "unsupported version".to_owned(),
        2 => "not authorized; port mapping may be turned off on the gateway".to_owned(),
        3 => "network failure; the gateway may have no address of its own yet".to_owned(),
        4 => "out of resources".to_owned(),
        5 => "unsupported operation".to_owned(),
        other => format!("result code {other}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapping_request_follows_the_rfc_layout() {
        assert_eq!(request(4443, 4443, 180), [0, 2, 0, 0, 0x11, 0x5B, 0x11, 0x5B, 0, 0, 0, 180]);
        assert_eq!(request(4443, 0, 0), [0, 2, 0, 0, 0x11, 0x5B, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_granted_port_is_read_from_a_success_answer() {
        let reply = [0, 130, 0, 0, 0, 1, 2, 3, 0x11, 0x5B, 0x22, 0xB8, 0, 0, 0, 180];
        assert_eq!(granted_port(&reply, 4443), Ok(8888));
        assert!(granted_port(&reply, 4444).is_err());
        assert!(granted_port(&reply[..15], 4443).is_err());
    }

    #[test]
    fn a_refusal_may_be_cut_short_after_the_result_code() {
        let refused = granted_port(&[0, 130, 0, 2, 0, 1, 2, 3], 4443).unwrap_err();
        assert!(refused.contains("not authorized"), "{refused}");
    }

    #[test]
    fn other_answers_are_not_taken_for_a_grant() {
        // 问外部地址的答复、别的版本、空包
        for reply in [&[0, 128, 0, 0, 0, 1, 2, 3, 203, 0, 113, 7][..], &[2, 130, 0, 0], &[]] {
            assert!(granted_port(reply, 4443).is_err(), "{reply:?}");
        }
    }
}
