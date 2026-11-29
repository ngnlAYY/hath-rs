//! STUN（RFC 5389）里用得到的那一点：发一个 Binding Request，从答复里读出对方看到的地址。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::shared_port::{self, Local};

const DEFAULT_PORT: u16 = 3478;

/// 问一台 STUN 服务器最多花这么久。
pub(crate) const LIMIT: Duration = Duration::from_secs(5);

const BINDING_REQUEST: u16 = 0x0001;
const BINDING_SUCCESS: u16 = 0x0101;
const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const HEADER_LENGTH: usize = 20;

const MAPPED_ADDRESS: u16 = 0x0001;
const XOR_MAPPED_ADDRESS: u16 = 0x0020;
const FAMILY_IPV4: u8 = 0x01;

/// 答复的属性部分最多接受这么长。
const MAX_ATTRIBUTES: usize = 1024;

type Transaction = [u8; 12];

/// 从本地的那一头 local 连到 STUN 服务器，问它看到的地址。
pub(crate) async fn observe(local: Local, server: &str) -> io::Result<SocketAddrV4> {
    let mut stream = shared_port::connect(local, server, DEFAULT_PORT).await?;
    query(&mut stream).await
}

async fn query(stream: &mut TcpStream) -> io::Result<SocketAddrV4> {
    let mut transaction = Transaction::default();
    fastrand::fill(&mut transaction);
    stream.write_all(&request(&transaction)).await?;

    let mut header = [0; HEADER_LENGTH];
    stream.read_exact(&mut header).await?;
    let length = attributes_length(&header, &transaction)
        .filter(|&length| length <= MAX_ATTRIBUTES)
        .ok_or_else(|| invalid("not a success response to the Binding request"))?;
    let mut attributes = vec![0; length];
    stream.read_exact(&mut attributes).await?;
    mapped_address(&attributes)
        .ok_or_else(|| invalid("the response does not carry an IPv4 mapped address"))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn request(transaction: &Transaction) -> [u8; HEADER_LENGTH] {
    let mut message = [0; HEADER_LENGTH];
    message[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    // 第 2、3 字节是属性部分的长度：请求不带属性
    message[4..8].copy_from_slice(&MAGIC_COOKIE);
    message[8..].copy_from_slice(transaction);
    message
}

/// 答复里属性部分的长度；不是这次请求的成功答复时是 None。
fn attributes_length(header: &[u8; HEADER_LENGTH], transaction: &Transaction) -> Option<usize> {
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let length = u16::from_be_bytes([header[2], header[3]]);
    let ours =
        kind == BINDING_SUCCESS && header[4..8] == MAGIC_COOKIE && header[8..] == *transaction;
    ours.then_some(usize::from(length))
}

/// 从属性里读出映射地址。XOR-MAPPED-ADDRESS 优先：有的 NAT 会改写包里明文写着的地址。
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
        // 属性的值补齐到 4 字节的整数倍
        attributes = rest.get(length.next_multiple_of(4)..).unwrap_or_default();
    }
    plain
}

/// 地址属性的值：一个保留字节、地址族、端口、地址；端口和地址异或了 mask。
fn address(value: &[u8], mask: [u8; 4]) -> Option<SocketAddrV4> {
    let &[_, FAMILY_IPV4, p0, p1, a0, a1, a2, a3] = value else {
        return None;
    };
    let port = u16::from_be_bytes([p0 ^ mask[0], p1 ^ mask[1]]);
    let ip = Ipv4Addr::new(a0 ^ mask[0], a1 ^ mask[1], a2 ^ mask[2], a3 ^ mask[3]);
    Some(SocketAddrV4::new(ip, port))
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRANSACTION: Transaction =
        [0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE];

    // RFC 5769 第 2.2 节的示例答复里的属性：192.0.2.1:32853
    const SOFTWARE: [u8; 16] = [
        0x80, 0x22, 0x00, 0x0B, b't', b'e', b's', b't', b' ', b'v', b'e', b'c', b't', b'o', b'r',
        b' ',
    ];
    const XOR_MAPPED: [u8; 12] =
        [0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];

    fn expected() -> SocketAddrV4 {
        SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 32853)
    }

    #[test]
    fn a_binding_request_is_a_bare_header() {
        let message = request(&TRANSACTION);
        assert_eq!(message[..8], [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(message[8..], TRANSACTION);
    }

    #[test]
    fn only_a_success_response_to_our_request_is_accepted() {
        let mut header = request(&TRANSACTION);
        header[..4].copy_from_slice(&[0x01, 0x01, 0x00, 0x3C]);
        assert_eq!(attributes_length(&header, &TRANSACTION), Some(60));

        assert_eq!(attributes_length(&header, &[0; 12]), None);
        // Binding Error Response
        header[..2].copy_from_slice(&[0x01, 0x11]);
        assert_eq!(attributes_length(&header, &TRANSACTION), None);
    }

    #[test]
    fn the_xor_mapped_address_is_found_behind_a_padded_attribute() {
        let attributes = [SOFTWARE.as_slice(), &XOR_MAPPED].concat();
        assert_eq!(mapped_address(&attributes), Some(expected()));
    }

    #[test]
    fn a_plain_mapped_address_is_used_when_there_is_nothing_better() {
        let plain = [0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x80, 0x55, 10, 0, 0, 9];
        assert_eq!(
            mapped_address(&plain),
            Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 32853))
        );
        let both = [plain.as_slice(), &XOR_MAPPED].concat();
        assert_eq!(mapped_address(&both), Some(expected()));
    }

    #[test]
    fn attributes_that_are_cut_short_or_not_ipv4_yield_nothing() {
        assert_eq!(mapped_address(&XOR_MAPPED[..10]), None);
        assert_eq!(mapped_address(&SOFTWARE), None);
        let mut ipv6 = XOR_MAPPED;
        ipv6[5] = 0x02;
        assert_eq!(mapped_address(&ipv6), None);
    }
}
