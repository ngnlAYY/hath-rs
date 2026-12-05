//! NAT-PMP（RFC 6886）客户端：向网关请求端口映射与外网地址查询。

use std::borrow::Cow;
use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::time::timeout;

use crate::nat::forward::Protocol;
use crate::nat::origin::Origin;

pub(crate) const PORT: u16 = 5351;
const VERSION: u8 = 0;
const REPLY: u8 = 0x80;
const ADDRESS: u8 = 0;
const FIRST_WAIT: Duration = Duration::from_millis(250);
const ATTEMPTS: u32 = 3;

fn operation(protocol: Protocol) -> u8 {
    match protocol {
        Protocol::Udp => 1,
        Protocol::Tcp => 2,
    }
}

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
        let _ = unmap(origin, gateway, protocol, port).await;
        return Err(format!("the gateway offered port {external} instead"));
    }
    if lifetime == 0 {
        return Err("the gateway granted the mapping for no time at all".to_owned());
    }
    Ok(Duration::from_secs(lifetime.into()))
}

pub(crate) async fn unmap(
    origin: Origin,
    gateway: SocketAddrV4,
    protocol: Protocol,
    port: u16,
) -> Result<(), String> {
    ask(origin, gateway, operation(protocol), port, 0, 0).await.map(drop)
}

pub(crate) async fn outer_address(
    origin: Origin,
    gateway: SocketAddrV4,
) -> Result<Ipv4Addr, String> {
    let (reply, len) = exchange(origin, gateway, &[VERSION, ADDRESS])
        .await
        .map_err(|error| format!("no answer from {gateway}: {error}"))?;
    let &[_, _, _, _, a0, a1, a2, a3] = accepted(&reply[..len], ADDRESS)? else {
        return Err("the answer is truncated".to_owned());
    };
    Ok(Ipv4Addr::new(a0, a1, a2, a3))
}

#[derive(Debug, PartialEq, Eq)]
struct Grant {
    external: u16,
    lifetime: u32,
}

async fn ask(
    origin: Origin,
    gateway: SocketAddrV4,
    operation: u8,
    internal: u16,
    external: u16,
    lifetime: u32,
) -> Result<Grant, String> {
    let (reply, len) = exchange(origin, gateway, &request(operation, internal, external, lifetime))
        .await
        .map_err(|error| format!("no answer from {gateway}: {error}"))?;
    grant(&reply[..len], operation, internal)
}

fn request(operation: u8, internal: u16, external: u16, lifetime: u32) -> [u8; 12] {
    let mut message = [0; 12];
    message[0] = VERSION;
    message[1] = operation;
    message[4..6].copy_from_slice(&internal.to_be_bytes());
    message[6..8].copy_from_slice(&external.to_be_bytes());
    message[8..].copy_from_slice(&lifetime.to_be_bytes());
    message
}

async fn exchange(
    origin: Origin,
    gateway: SocketAddrV4,
    request: &[u8],
) -> io::Result<([u8; 64], usize)> {
    let socket = origin.udp().await?;
    socket.connect(gateway).await?;
    let mut wait = FIRST_WAIT;
    for _ in 0..ATTEMPTS {
        socket.send(request).await?;
        let mut reply = [0; 64];
        if let Ok(received) = timeout(wait, socket.recv(&mut reply)).await {
            return Ok((reply, received?));
        }
        wait *= 2;
    }
    Err(io::ErrorKind::TimedOut.into())
}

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

fn grant(reply: &[u8], operation: u8, internal: u16) -> Result<Grant, String> {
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

fn refusal(result: u16) -> Cow<'static, str> {
    match result {
        1 => Cow::Borrowed("unsupported version"),
        2 => Cow::Borrowed("not authorized; port mapping may be turned off on the gateway"),
        3 => Cow::Borrowed("network failure; the gateway may have no address of its own yet"),
        4 => Cow::Borrowed("out of resources"),
        5 => Cow::Borrowed("unsupported operation"),
        other => Cow::Owned(format!("result code {other}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: u8 = 2;
    const UDP: u8 = 1;

    #[test]
    fn request_and_reply_parsing_and_refusals() {
        assert_eq!((operation(Protocol::Tcp), operation(Protocol::Udp)), (TCP, UDP));
        assert_eq!(
            request(TCP, 4443, 4443, 180),
            [0, 2, 0, 0, 0x11, 0x5B, 0x11, 0x5B, 0, 0, 0, 180]
        );
        assert_eq!(request(TCP, 4443, 0, 0), [0, 2, 0, 0, 0x11, 0x5B, 0, 0, 0, 0, 0, 0]);
        assert_eq!(request(UDP, 4443, 0, 0), [0, 1, 0, 0, 0x11, 0x5B, 0, 0, 0, 0, 0, 0]);

        let reply = [0, 130, 0, 0, 0, 1, 2, 3, 0x11, 0x5B, 0x22, 0xB8, 0, 0, 1, 44];
        assert_eq!(grant(&reply, TCP, 4443), Ok(Grant { external: 8888, lifetime: 300 }));
        assert!(grant(&reply, TCP, 4444).is_err());
        assert!(grant(&reply[..15], TCP, 4443).is_err());
        assert!(grant(&reply, UDP, 4443).is_err());

        let refused = grant(&[0, 130, 0, 2, 0, 1, 2, 3], TCP, 4443).unwrap_err();
        assert!(refused.contains("not authorized"), "{refused}");

        let address = [0, 128, 0, 0, 0, 1, 2, 3, 203, 0, 113, 7];
        assert_eq!(accepted(&address, ADDRESS), Ok(&address[4..]));
        assert!(
            accepted(&[0, 128, 0, 3, 0, 1, 2, 3], ADDRESS).unwrap_err().contains("network failure")
        );
        for bad in [&[0, 130, 0, 0, 0, 1, 2, 3][..], &[2, 128, 0, 0], &[]] {
            assert!(accepted(bad, ADDRESS).is_err(), "{bad:?}");
        }
        for bad in [&address[..], &[2, 130, 0, 0], &[]] {
            assert!(grant(bad, TCP, 4443).is_err(), "{bad:?}");
        }
        for (code, needle) in [(1, "version"), (4, "resources"), (5, "operation"), (99, "99")] {
            assert!(refusal(code).contains(needle));
        }
    }
}
