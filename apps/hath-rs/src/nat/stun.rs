//! STUN（RFC 5389）客户端：发送 Binding Request 并解析 IPv4 映射地址。

use std::io;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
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

type Transaction = [u8; 12];

pub(crate) async fn observe(local: Local, server: &str) -> io::Result<SocketAddrV4> {
    let asking = async {
        let mut stream = shared_port::connect(local, server, DEFAULT_PORT).await?;
        query(&mut stream).await
    };
    timeout(LIMIT, asking).await.unwrap_or_else(|_| Err(io::ErrorKind::TimedOut.into()))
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
    let mut attributes = [0u8; MAX_ATTRIBUTES];
    stream.read_exact(&mut attributes[..length]).await?;
    mapped_address(&attributes[..length])
        .ok_or_else(|| invalid("the response does not carry an IPv4 mapped address"))
}

fn invalid(reason: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, reason)
}

fn request(transaction: &Transaction) -> [u8; HEADER_LENGTH] {
    let mut message = [0; HEADER_LENGTH];
    message[..2].copy_from_slice(&BINDING_REQUEST.to_be_bytes());
    message[4..8].copy_from_slice(&MAGIC_COOKIE);
    message[8..].copy_from_slice(transaction);
    message
}

fn attributes_length(header: &[u8; HEADER_LENGTH], transaction: &Transaction) -> Option<usize> {
    let kind = u16::from_be_bytes([header[0], header[1]]);
    let length = u16::from_be_bytes([header[2], header[3]]);
    (kind == BINDING_SUCCESS && header[4..8] == MAGIC_COOKIE && header[8..] == *transaction)
        .then_some(usize::from(length))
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
    use tokio::net::TcpListener;

    use super::*;

    const TRANSACTION: Transaction =
        [0xB7, 0xE7, 0xA7, 0x01, 0xBC, 0x34, 0xD6, 0x86, 0xFA, 0x87, 0xDF, 0xAE];
    const SOFTWARE: [u8; 16] = [
        0x80, 0x22, 0x00, 0x0B, b't', b'e', b's', b't', b' ', b'v', b'e', b'c', b't', b'o', b'r',
        b' ',
    ];
    const XOR_MAPPED: [u8; 12] =
        [0x00, 0x20, 0x00, 0x08, 0x00, 0x01, 0xA1, 0x47, 0xE1, 0x12, 0xA6, 0x43];

    #[test]
    fn stun_header_and_attribute_parsing() {
        let req = request(&TRANSACTION);
        assert_eq!(req[..8], [0x00, 0x01, 0x00, 0x00, 0x21, 0x12, 0xA4, 0x42]);
        assert_eq!(req[8..], TRANSACTION);

        let mut header = req;
        header[..4].copy_from_slice(&[0x01, 0x01, 0x00, 0x3C]);
        assert_eq!(attributes_length(&header, &TRANSACTION), Some(60));
        assert_eq!(attributes_length(&header, &[0; 12]), None);
        header[..2].copy_from_slice(&[0x01, 0x11]);
        assert_eq!(attributes_length(&header, &TRANSACTION), None);

        let expected = SocketAddrV4::new(Ipv4Addr::new(192, 0, 2, 1), 32853);
        assert_eq!(mapped_address(&[SOFTWARE.as_slice(), &XOR_MAPPED].concat()), Some(expected));
        let plain = [0x00, 0x01, 0x00, 0x08, 0x00, 0x01, 0x80, 0x55, 10, 0, 0, 9];
        assert_eq!(
            mapped_address(&plain),
            Some(SocketAddrV4::new(Ipv4Addr::new(10, 0, 0, 9), 32853))
        );
        assert_eq!(mapped_address(&[plain.as_slice(), &XOR_MAPPED].concat()), Some(expected));

        assert_eq!(mapped_address(&XOR_MAPPED[..10]), None);
        assert_eq!(mapped_address(&SOFTWARE), None);
        let mut ipv6 = XOR_MAPPED;
        ipv6[5] = 0x02;
        assert_eq!(mapped_address(&ipv6), None);
    }

    #[tokio::test]
    async fn query_rejects_bad_or_addressless_responses() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move {
            for oversized in [true, false] {
                let (mut s, _) = listener.accept().await.unwrap();
                let mut req = [0; 20];
                s.read_exact(&mut req).await.unwrap();
                let mut hdr = [
                    0x01, 0x01, 0xFF, 0xFF, 0x21, 0x12, 0xA4, 0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                    0, 0,
                ];
                hdr[8..].copy_from_slice(&req[8..]);
                if oversized {
                    let _ = s.write_all(&hdr).await;
                } else {
                    hdr[2..4].copy_from_slice(&[0, 0]);
                    let _ = s.write_all(&hdr).await;
                }
            }
        });
        let local = Local { address: Ipv4Addr::UNSPECIFIED, interface: None, port: 0, dscp: 0 };
        assert_eq!(
            observe(local, &addr.to_string()).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
        assert_eq!(
            observe(local, &addr.to_string()).await.unwrap_err().kind(),
            io::ErrorKind::InvalidData
        );
    }
}
