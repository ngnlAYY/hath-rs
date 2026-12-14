//! Shared HTTP/RPC test mocks used across rpc, gallery, site, bootstrap, and upkeep tests.

use std::mem;
use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use crate::fetch::{Fetcher, Local};
use crate::rpc::RpcClient;
use hath_protocol::settings::Settings;
use hath_protocol::sign::{Credentials, sha1_hex};
use parking_lot::{Mutex, RwLock};
use socket2::{Domain, Socket, Type};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinSet;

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

/// 本机上的假 HTTP 服务器：每个请求（含正文）记下来，用 `respond` 的结果作答。
/// 各条连接各自应付：被丢下的连接不一定马上断开（别的测试正好在起子进程时，子进程手里还有一份），
/// 一条一条来的话后面的请求会被它挡住。
pub(crate) async fn serve_http(
    respond: impl Fn(&str, SocketAddr) -> Vec<u8> + Send + 'static,
) -> (SocketAddr, Requests) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Requests::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        let mut reading = JoinSet::new();
        loop {
            tokio::select! {
                accepted = listener.accept() => {
                    let mut socket = accepted.unwrap().0;
                    reading.spawn(async move { (read_request(&mut socket).await, socket) });
                }
                Some(read) = reading.join_next() => {
                    if let (Some(request), mut socket) = read.unwrap() {
                        let reply = respond(&request, address);
                        seen.lock().push(request);
                        let _ = socket.write_all(&reply).await;
                    }
                }
            }
        }
    });
    (address, requests)
}

/// 读到请求头结束并读满 `Content-Length` 的正文；头没读全就断开则为 `None`。
async fn read_request(socket: &mut TcpStream) -> Option<String> {
    let mut raw = Vec::new();
    while !complete(&raw) {
        socket.read_buf(&mut raw).await.ok().filter(|&read| read > 0)?;
    }
    Some(String::from_utf8(raw).unwrap())
}

/// 请求头已到齐，正文也够 `Content-Length` 了。
fn complete(raw: &[u8]) -> bool {
    let text = String::from_utf8_lossy(raw).to_ascii_lowercase();
    let Some((head, body)) = text.split_once("\r\n\r\n") else {
        return false;
    };
    let length = head.split_once("\r\ncontent-length:").map_or("", |(_, rest)| rest);
    let digits: String = length.trim_start().chars().take_while(char::is_ascii_digit).collect();
    body.len() >= digits.parse().unwrap_or(0)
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

/// 测试里起子进程、写可执行文件之前都先拿这把锁。fork 到 exec 之间，子进程手里有全进程所有描述符的
/// 副本：别的测试正写着的脚本这时算是还开着写，写完马上执行它会报 Text file busy。
pub(crate) static STARTING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// 回环上连不进去的地址。
pub(crate) fn closed_addr() -> SocketAddr {
    closed_at(Ipv4Addr::LOCALHOST)
}

/// `host` 上连不进去的地址：套接字只绑不听，留到进程结束，连它的一律被拒。
/// 先绑后放再拿来用的话，这个端口随后可能被别的测试、或同时在跑的另一份测试程序绑 0 端口时拿走，
/// 连过去就连到了别人的假服务器上。
pub(crate) fn closed_at(host: Ipv4Addr) -> SocketAddr {
    let reserved = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    reserved.bind(&SocketAddr::from((host, 0)).into()).unwrap();
    let address = reserved.local_addr().unwrap().as_socket().unwrap();
    mem::forget(reserved);
    address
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
