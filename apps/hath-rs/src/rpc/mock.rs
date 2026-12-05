//! Shared HTTP/RPC test mocks used across rpc, gallery, site, bootstrap, and upkeep tests.

use std::net::SocketAddr;
use std::sync::Arc;

use crate::fetch::{Fetcher, Local};
use crate::rpc::RpcClient;
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use parking_lot::{Mutex, RwLock};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

pub(crate) const ID: u32 = 12345;
pub(crate) const KEY: &str = "abcdefghij0123456789";

pub(crate) type Requests = Arc<Mutex<Vec<String>>>;

pub(crate) fn signed_ok(lines: &[&str]) -> Vec<u8> {
    let data: String = lines.iter().map(|line| format!("\n{line}")).collect();
    format!("OK-1-{}{data}", sha1_hex(&format!("1-{KEY}{data}"))).into_bytes()
}

pub(crate) fn http_reply(status: u16, body: impl AsRef<[u8]>) -> Vec<u8> {
    let body = body.as_ref();
    let mut response =
        format!("HTTP/1.1 {status} Fake\r\nContent-Length: {}\r\n\r\n", body.len()).into_bytes();
    response.extend_from_slice(body);
    response
}

pub(crate) async fn serve_http(
    respond: impl Fn(&str, SocketAddr) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, Requests) {
    serve_http_at(SocketAddr::from(([127, 0, 0, 1], 0)), respond).await
}

pub(crate) async fn serve_http_at(
    address: SocketAddr,
    respond: impl Fn(&str, SocketAddr) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind(address).await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut socket, _)) = listener.accept().await else { break };
            let mut raw = Vec::new();
            let mut buf = [0; 1024];
            let header_end = loop {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    break pos + 4;
                }
                let Ok(read) = socket.read(&mut buf).await else { break 0 };
                if read == 0 {
                    break 0;
                }
                raw.extend_from_slice(&buf[..read]);
            };
            if header_end == 0 {
                continue;
            }
            let head = String::from_utf8_lossy(&raw[..header_end]);
            let content_len = head
                .lines()
                .find_map(|l| {
                    let (k, v) = l.split_once(':')?;
                    k.eq_ignore_ascii_case("content-length")
                        .then(|| v.trim().parse::<usize>().ok())?
                })
                .unwrap_or(0);
            while raw.len() < header_end + content_len {
                let Ok(read) = socket.read(&mut buf).await else { break };
                if read == 0 {
                    break;
                }
                raw.extend_from_slice(&buf[..read]);
            }
            let request = String::from_utf8(raw).unwrap();
            let reply = respond(&request, address);
            seen.lock().push(request);
            let _ = socket.write_all(&reply).await;
        }
    });
    (address, requests)
}

pub(crate) fn rpc_client(server: SocketAddr) -> (RpcClient, Arc<RwLock<Settings>>) {
    let mut settings = Settings::default();
    settings.apply("rpc_server_ip", &server.ip().to_string()).unwrap();
    settings.apply("rpc_server_port", &server.port().to_string()).unwrap();
    let settings = Arc::new(RwLock::new(settings));
    let credentials = Credentials::new(ID, KEY).unwrap();
    let fetcher = Arc::new(Fetcher::new(None, Local::default()).unwrap());
    (RpcClient::new(credentials, settings.clone(), fetcher), settings)
}

pub(crate) fn closed_addr() -> SocketAddr {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap()
}

pub(crate) fn param<'a>(head: &'a str, name: &str) -> &'a str {
    let target = head.split(' ').nth(1).unwrap();
    let (_, query) = target.split_once('?').unwrap();
    query.split('&').find_map(|pair| pair.strip_prefix(name)?.strip_prefix('=')).unwrap()
}

pub(crate) fn issue_p12(key: &str) -> Vec<u8> {
    let issued = rcgen::generate_simple_self_signed(vec!["hath.network".to_owned()]).unwrap();
    let cert = issued.cert.der().clone();
    let priv_key = issued.signing_key.serialize_der();
    p12::PFX::new(&cert, &priv_key, None, key, "hath.network").unwrap().to_der()
}
