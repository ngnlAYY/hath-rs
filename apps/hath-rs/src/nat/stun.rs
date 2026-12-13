//! STUN（RFC 5389）客户端：发送 Binding Request 并解析 IPv4 映射地址。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::time::timeout;

use crate::nat::shared_port::{self, Local};

const DEFAULT_PORT: u16 = 3478;
const LIMIT: Duration = Duration::from_secs(5);

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const HEADER_LENGTH: usize = 20;
const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_IPV4: u8 = 0x01;
const MAX_ATTRIBUTES: usize = 1024;

pub(crate) async fn observe(local: Local, server: &str) -> io::Result<SocketAddrV4> {
    let asking = async {
        let mut stream = shared_port::connect(local, server, DEFAULT_PORT).await?;
        let mut request = [0; HEADER_LENGTH];
        request[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
        request[4..8].copy_from_slice(&MAGIC_COOKIE);
        fastrand::fill(&mut request[8..]);
        stream.write_all(&request).await?;

        let mut header = [0; HEADER_LENGTH];
        stream.read_exact(&mut header).await?;
        let length = usize::from(u16::from_be_bytes([header[2], header[3]]));
        // 魔数与事务号都要和请求的一样
        if header[..2] != BINDING_SUCCESS.to_be_bytes()
            || header[4..] != request[4..]
            || length > MAX_ATTRIBUTES
        {
            return Err(invalid("not a success response to the Binding request"));
        }
        let mut attributes = [0u8; MAX_ATTRIBUTES];
        stream.read_exact(&mut attributes[..length]).await?;
        mapped_address(&attributes[..length])
            .ok_or_else(|| invalid("the response does not carry an IPv4 mapped address"))
    };
    timeout(LIMIT, asking).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn mapped_address(mut attributes: &[u8]) -> Option<SocketAddrV4> {
    let mut plain = None;
    while let Some((head, rest)) = attributes.split_at_checked(4) {
        let kind = u16::from_be_bytes([head[0], head[1]]);
        let length = usize::from(u16::from_be_bytes([head[2], head[3]]));
        let value = rest.get(..length)?;
        match kind {
            XOR_MAPPED_ADDRESS => return address(value, MAGIC_COOKIE),
            MAPPED_ADDRESS => plain = address(value, [0; 4]),
            _ => {}
        }
        attributes = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    plain
}

fn address(value: &[u8], mask: [u8; 4]) -> Option<SocketAddrV4> {
    let &[_, FAMILY_IPV4, p0, p1, a0, a1, a2, a3] = value else {
        return None;
    };
    Some(SocketAddrV4::new(
        Ipv4Addr::new(a0 ^ mask[0], a1 ^ mask[1], a2 ^ mask[2], a3 ^ mask[3]),
        u16::from_be_bytes([p0 ^ mask[0], p1 ^ mask[1]]),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_mapped_address_is_read_from_the_attributes() {
        let xor = [0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];
        let plain = [0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x80, 0x55, 10, 0, 0, 9];
        let software = [0x80, 0x22, 0x00, 0x03, b'h', b'@', b'h', 0];
        let mut ipv6 = xor;
        ipv6[5] = 0x02;
        let seen = |ip: [u8; 4]| Some(SocketAddrV4::new(ip.into(), 32853));
        for (attributes, address) in [
            ([&software[..], &xor].concat(), seen([192, 0, 2, 1])),
            ([&plain[..], &xor].concat(), seen([192, 0, 2, 1])),
            (plain.to_vec(), seen([10, 0, 0, 9])),
            (xor[..10].to_vec(), None),
            (ipv6.to_vec(), None),
        ] {
            assert_eq!(mapped_address(&attributes), address, "{attributes:?}");
        }
    }
}
