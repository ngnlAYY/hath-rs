//! NAT-PMP（RFC 6886）里用得到的那一点：请网关把它 WAN 口上的一个端口转给本机。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::time::timeout;

use crate::forward::Protocol;
use crate::origin::Origin;

/// 网关在这个 UDP 端口上听请求。
pub(crate) const PORT: u16 = 5351;

const VERSION: u8 = 0;
/// 答复里的操作码是请求里的加上它。
const REPLY: u8 = 0x80;

/// “你外侧的地址是什么”的操作码。
const ADDRESS: u8 = 0;

/// “映射这种协议的端口”的操作码。
fn operation(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Udp => 1,
        Protocol::Tcp => 2,
    }
}

/// 头一次等答复等这么久，之后每次加倍，与 RFC 6886 一样。只是不像它那样重发九次：
/// 这里还要靠它判断网关到底懂不懂 NAT-PMP，等不了一分钟。
const FIRST_WAIT: Duration = Duration::from_millis(250);
const ATTEMPTS: u32 = 3;

/// 请 gateway 把 WAN 口上 protocol 的端口 port 转给本机的同一个端口，为期 lifetime 秒。请求从
/// 本机的 origin 发出去：网关把端口转给它看到的那个地址。返回网关实际给的租期：它可以给得比
/// 要的短。
pub(crate) async fn map(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    port: u16,
    lifetime: u32,
) -> Result<Duration, String> {
    let Grant { external, lifetime } =
        ask(origin, gateway, operation(protocol), port, port, lifetime).await?;
    if external != port {
        // 网关可以改派别的端口，可是连进来的人只认说好的那一个：改派的用不上，退掉
        let _ = unmap(origin, gateway, protocol, port).await;
        return Err(format!("the gateway offered port {external} instead"));
    }
    // 租期是 0 的转发等于没有：这是撤销时才该有的答复
    if lifetime == 0 {
        return Err("the gateway granted the mapping for no time at all".to_owned());
    }
    Ok(Duration::from_secs(lifetime.into()))
}

/// 撤销 map 建立的转发。
pub(crate) async fn unmap(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    port: u16,
) -> Result<(), String> {
    // 外部端口和租期都填 0 就是撤销
    ask(origin, gateway, operation(protocol), port, 0, 0).await.map(drop)
}

/// 问 gateway 它外侧的地址。只问不改：拿来看网关懂不懂 NAT-PMP，它外面是不是还隔着一层 NAT。
pub(crate) async fn outer_address(
    origin: Origin,
    gateway: SocketAddrV4,
) -> Result<Ipv4Addr, String> {
    let reply = exchange(origin, gateway, &[VERSION, ADDRESS])
        .await
        .map_err(|error| format!("no answer from {gateway}: {error}"))?;
    // 接下来是 4 个字节的启动时间，然后是地址
    let &[_, _, _, _, a0, a1, a2, a3] = accepted(&reply, ADDRESS)? else {
        return Err("the answer is truncated".to_owned());
    };
    Ok(Ipv4Addr::new(a0, a1, a2, a3))
}

/// 网关答应下来的：派的外部端口，和这份转发留多少秒。
#[derive(Debug, PartialEq, Eq)]
struct Grant {
    external: u16,
    lifetime: u32,
}

/// 发一个操作码是 operation 的映射请求，返回网关答应下来的。
async fn ask(
    origin: Origin,
    gateway: SocketAddrV4,
    operation: u8,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<Grant, String> {
    let reply = exchange(origin, gateway, &request(operation, internal, external, lifetime))
        .await
        .map_err(|error| format!("no answer from {gateway}: {error}"))?;
    grant(&reply, operation, internal)
}

fn request(operation: u8, internal: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut message = [0; 12];
    message[0] = VERSION;
    message[1] = operation;
    // 第 2、3 字节保留
    message[4..6].copy_from_slice(&internal.to_be_bytes());
    message[6..8].copy_from_slice(&external.to_be_bytes());
    message[8..].copy_from_slice(&lifetime.to_be_bytes());
    message
}

/// 把请求发给网关，等它的答复；等不到就重发。
async fn exchange(origin: Origin, gateway: SocketAddrV4, request: &[u8]) -> io::Result<Vec<u8>> {
    let socket = origin.udp().await?;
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

/// 网关照办了的答复里，结果码后面的那一截；operation 是请求的操作码。网关拒绝了、或者答复
/// 对不上请求，返回原因。
fn accepted(reply: &[u8], operation: u8) -> Result<&[u8], String> {
    let &[VERSION, answered, r0, r1, ref rest @ ..] = reply else {
        return Err("the answer is not NAT-PMP".to_owned());
    };
    if answered != REPLY | operation {
        return Err("the answer is not for this request".to_owned());
    }
    let result = u16::from_be_bytes([r0, r1]);
    if result != 0 {
        return Err(format!("the gateway refused: {}", refusal(result)));
    }
    Ok(rest)
}

/// 答复里网关答应下来的；operation 是请求的操作码。网关拒绝了、或者答复对不上请求，
/// 返回原因。
fn grant(reply: &[u8], operation: u8, internal: u16) -> Result<Grant, String> {
    // 接下来是 4 个字节的启动时间，然后是内部端口、外部端口和租期
    let &[_, _, _, _, i0, i1, e0, e1, l0, l1, l2, l3] = accepted(reply, operation)? else {
        return Err("the answer is truncated".to_owned());
    };
    if u16::from_be_bytes([i0, i1]) != internal {
        return Err("the answer is for another port".to_owned());
    }
    Ok(Grant {
        external: u16::from_be_bytes([e0, e1]),
        lifetime: u32::from_be_bytes([l0, l1, l2, l3]),
    })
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

    const TCP: u8 = 2;
    const UDP: u8 = 1;

    #[test]
    fn a_mapping_request_follows_the_rfc_layout() {
        assert_eq!((operation(Protocol::Tcp), operation(Protocol::Udp)), (TCP, UDP));
        let asked = request(TCP, 4443, 4443, 180);
        assert_eq!(asked, [0, 2, 0, 0, 0x11, 0x5B, 0x11, 0x5B, 0, 0, 0, 180]);
        assert_eq!(request(TCP, 4443, 0, 0), [0, 2, 0, 0, 0x11, 0x5B, 0, 0, 0, 0, 0, 0]);
        assert_eq!(request(UDP, 4443, 0, 0), [0, 1, 0, 0, 0x11, 0x5B, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn the_granted_port_and_lifetime_are_read_from_a_success_answer() {
        let reply = [0, 130, 0, 0, 0, 1, 2, 3, 0x11, 0x5B, 0x22, 0xB8, 0, 0, 1, 44];
        assert_eq!(grant(&reply, TCP, 4443), Ok(Grant { external: 8888, lifetime: 300 }));
        assert!(grant(&reply, TCP, 4444).is_err());
        assert!(grant(&reply[..15], TCP, 4443).is_err());
        // 问的是 UDP 的端口，答的却是 TCP 的
        assert!(grant(&reply, UDP, 4443).is_err());
    }

    #[test]
    fn a_refusal_may_be_cut_short_after_the_result_code() {
        let refused = grant(&[0, 130, 0, 2, 0, 1, 2, 3], TCP, 4443).unwrap_err();
        assert!(refused.contains("not authorized"), "{refused}");
    }

    #[test]
    fn the_part_after_the_result_code_is_handed_over_only_when_the_gateway_agreed() {
        let address = [0, 128, 0, 0, 0, 1, 2, 3, 203, 0, 113, 7];
        assert_eq!(accepted(&address, ADDRESS), Ok(&address[4..]));
        // 网关还没有外侧的地址
        let refused = accepted(&[0, 128, 0, 3, 0, 1, 2, 3], ADDRESS).unwrap_err();
        assert!(refused.contains("network failure"), "{refused}");
        // 答的是别的请求、别的版本、空包
        for reply in [&[0, 130, 0, 0, 0, 1, 2, 3][..], &[2, 128, 0, 0], &[]] {
            assert!(accepted(reply, ADDRESS).is_err(), "{reply:?}");
        }
    }

    #[test]
    fn other_answers_are_not_taken_for_a_grant() {
        // 问外部地址的答复、别的版本、空包
        for reply in [&[0, 128, 0, 0, 0, 1, 2, 3, 203, 0, 113, 7][..], &[2, 130, 0, 0], &[]] {
            assert!(grant(reply, TCP, 4443).is_err(), "{reply:?}");
        }
    }
}
