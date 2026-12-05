//! 共享的 NAT 模拟服务器与同步辅助（供 `forward_tests`、`hole_tests`、`survey_tests` 共用）。

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;

pub(super) const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];
const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
pub(super) const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const DESCRIPTION: &str = "<?xml version=\"1.0\"?>
<root xmlns=\"urn:schemas-upnp-org:device-1-0\">
<device><deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device><deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL>
</service></serviceList></device></deviceList></device></deviceList></device></root>";
const ONLY_PERMANENT: &str = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";

pub(super) fn local_v4(address: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(address) = address else {
        unreachable!("the socket is on IPv4");
    };
    address
}

pub(super) async fn nobody() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = local_v4(socket.local_addr().unwrap());
    (socket, address)
}

pub(super) async fn dead_addr() -> String {
    TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().to_string()
}

pub(super) async fn eventually(notify: &Notify, mut check: impl FnMut() -> bool) {
    timeout(Duration::from_secs(10), async {
        loop {
            let notified = notify.notified();
            if check() {
                return;
            }
            notified.await;
        }
    })
    .await
    .expect("it should have happened by now");
}

pub(super) fn argument<'a>(body: &'a str, name: &str) -> &'a str {
    let (_, rest) = body.split_once(&format!("<{name}>")).unwrap();
    rest.split_once(&format!("</{name}>")).unwrap().0
}

pub(super) type NatPmpReq = (u16, u16, u32);

pub(super) struct MockGateway {
    pub(super) address: SocketAddrV4,
    pub(super) requests: Arc<Mutex<Vec<NatPmpReq>>>,
    pub(super) raw: Arc<Mutex<Vec<Vec<u8>>>>,
    pub(super) askers: Arc<Mutex<Vec<IpAddr>>>,
    pub(super) operations: Arc<Mutex<Vec<u8>>>,
    pub(super) result: Arc<AtomicU16>,
    pub(super) longest: Arc<AtomicU32>,
    pub(super) notify: Arc<Notify>,
}

impl MockGateway {
    pub(super) async fn start(skew: u16, outer: Ipv4Addr) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let address = local_v4(socket.local_addr().unwrap());
        let requests = Arc::new(Mutex::new(Vec::new()));
        let raw = Arc::new(Mutex::new(Vec::new()));
        let askers = Arc::new(Mutex::new(Vec::new()));
        let operations = Arc::new(Mutex::new(Vec::new()));
        let result = Arc::new(AtomicU16::new(0));
        let longest = Arc::new(AtomicU32::new(u32::MAX));
        let notify = Arc::new(Notify::new());
        let (rq, rw, ak, op, res, cap, n) = (
            Arc::clone(&requests),
            Arc::clone(&raw),
            Arc::clone(&askers),
            Arc::clone(&operations),
            Arc::clone(&result),
            Arc::clone(&longest),
            Arc::clone(&notify),
        );
        tokio::spawn(async move {
            let mut buf = [0; 64];
            loop {
                let (len, from) = socket.recv_from(&mut buf).await.unwrap();
                rw.lock().unwrap().push(buf[..len].to_vec());
                let code = res.load(Ordering::Relaxed);
                let reply = match buf[..len] {
                    [0, 0] => {
                        [0, 128, 0, 0, 0, 0, 0, 1].into_iter().chain(outer.octets()).collect()
                    }
                    [0, op_code, 0, 0, i0, i1, e0, e1, l0, l1, l2, l3] => {
                        ak.lock().unwrap().push(from.ip());
                        op.lock().unwrap().push(op_code);
                        let (int, ext, life) = (
                            u16::from_be_bytes([i0, i1]),
                            u16::from_be_bytes([e0, e1]),
                            u32::from_be_bytes([l0, l1, l2, l3]),
                        );
                        rq.lock().unwrap().push((int, ext, life));
                        let granted = if life == 0 { 0 } else { ext + skew };
                        let mut r = vec![0, 128 + op_code];
                        r.extend(code.to_be_bytes());
                        r.extend([0, 0, 0, 1]);
                        r.extend(int.to_be_bytes());
                        r.extend(granted.to_be_bytes());
                        r.extend(life.min(cap.load(Ordering::Relaxed)).to_be_bytes());
                        r
                    }
                    _ => panic!("unexpected NAT-PMP packet: {:?}", &buf[..len]),
                };
                socket.send_to(&reply, from).await.unwrap();
                n.notify_waiters();
            }
        });
        Self { address, requests, raw, askers, operations, result, longest, notify }
    }

    pub(super) fn requests(&self) -> Vec<NatPmpReq> {
        self.requests.lock().unwrap().clone()
    }

    pub(super) fn operations(&self) -> Vec<u8> {
        self.operations.lock().unwrap().clone()
    }
}

pub(super) struct MockRouter {
    pub(super) search: SocketAddrV4,
    pub(super) searchers: Arc<Mutex<Vec<IpAddr>>>,
    pub(super) visitors: Arc<Mutex<Vec<IpAddr>>>,
    pub(super) calls: Arc<Mutex<Vec<(String, String)>>>,
    pub(super) fail_delete: Arc<AtomicBool>,
    pub(super) notify: Arc<Notify>,
}

impl MockRouter {
    pub(super) async fn start(only_permanent: bool, outer: &'static str) -> Self {
        let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let http_addr = http.local_addr().unwrap();
        let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let search = local_v4(ssdp.local_addr().unwrap());
        let searchers = Arc::new(Mutex::new(Vec::new()));
        let visitors = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(Mutex::new(Vec::new()));
        let fail_delete = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let heard = Arc::clone(&searchers);
        tokio::spawn(async move {
            let mut buf = [0; 1024];
            loop {
                let (len, from) = ssdp.recv_from(&mut buf).await.unwrap();
                heard.lock().unwrap().push(from.ip());
                let req = String::from_utf8_lossy(&buf[..len]);
                assert!(req.starts_with("M-SEARCH * HTTP/1.1\r\n"));
                assert!(req.contains(&format!("\r\nHOST: {search}\r\n")));
                assert!(req.contains("\r\nMAN: \"ssdp:discover\"\r\n"));
                assert!(req.contains(&format!("\r\nST: {DEVICE}\r\n")));
                let ans = format!(
                    "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {DEVICE}\r\nEXT:\r\nSERVER: Test/1.0 UPnP/1.1 Fake/1.0\r\nLOCATION: http://{http_addr}/rootDesc.xml\r\n\r\n"
                );
                ssdp.send_to(ans.as_bytes(), from).await.unwrap();
            }
        });
        let (seen, arrived, fail_del, n) = (
            Arc::clone(&calls),
            Arc::clone(&visitors),
            Arc::clone(&fail_delete),
            Arc::clone(&notify),
        );
        tokio::spawn(async move {
            loop {
                let (stream, from) = http.accept().await.unwrap();
                arrived.lock().unwrap().push(from.ip());
                tokio::spawn(serve_upnp(
                    stream,
                    Arc::clone(&seen),
                    Arc::clone(&fail_del),
                    Arc::clone(&n),
                    only_permanent,
                    outer,
                ));
            }
        });
        Self { search, searchers, visitors, calls, fail_delete, notify }
    }

    pub(super) fn calls(&self) -> Vec<(String, String)> {
        self.calls.lock().unwrap().clone()
    }

    pub(super) fn leases(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter(|(action, _)| action == "AddPortMapping")
            .map(|(_, body)| argument(&body, "NewLeaseDuration").to_owned())
            .collect()
    }
}

async fn serve_upnp(
    mut stream: TcpStream,
    calls: Arc<Mutex<Vec<(String, String)>>>,
    fail_delete: Arc<AtomicBool>,
    notify: Arc<Notify>,
    only_permanent: bool,
    outer: &str,
) {
    let mut request = Vec::new();
    let mut buf = [0; 4096];
    let (head, body) = loop {
        let Ok(read) = stream.read(&mut buf).await else { return };
        if read == 0 {
            return;
        }
        request.extend_from_slice(&buf[..read]);
        let text = String::from_utf8_lossy(&request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
        let len = head
            .lines()
            .find_map(|l| l.strip_prefix("Content-Length: "))
            .map_or(0, |l| l.parse().unwrap());
        if body.len() >= len {
            break (head.to_owned(), body.to_owned());
        }
    };
    let reply = if head.starts_with("GET /rootDesc.xml HTTP/1.1\r\n") {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{DESCRIPTION}")
    } else if head.starts_with("POST /ctl/IPConn HTTP/1.1\r\n") {
        let action = head
            .lines()
            .find_map(|l| l.strip_prefix(&format!("SOAPAction: \"{SERVICE}#")))
            .and_then(|a| a.strip_suffix('"'))
            .unwrap()
            .to_owned();
        let refused = only_permanent
            && action == "AddPortMapping"
            && argument(&body, "NewLeaseDuration") != "0";
        let del_fail = action == "DeletePortMapping" && fail_delete.load(Ordering::Relaxed);
        let is_outer = action == "GetExternalIPAddress";
        calls.lock().unwrap().push((action.clone(), body));
        if refused {
            format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{ONLY_PERMANENT}",
                ONLY_PERMANENT.len()
            )
        } else if del_fail {
            "HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_owned()
        } else if is_outer {
            let xml = format!(
                "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{action}Response xmlns:u=\"{SERVICE}\"><NewExternalIPAddress>{outer}</NewExternalIPAddress></u:{action}Response></s:Body></s:Envelope>"
            );
            format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{xml}", xml.len())
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()
        }
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
    };
    let _ = stream.write_all(reply.as_bytes()).await;
    notify.notify_waiters();
}

pub(super) struct MockStun {
    pub(super) addr: String,
    pub(super) skew: Arc<AtomicU16>,
    pub(super) silent: Arc<AtomicBool>,
    pub(super) refuse: Arc<AtomicBool>,
}

impl MockStun {
    pub(super) async fn start(ip: Option<Ipv4Addr>, initial_skew: u16) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let skew = Arc::new(AtomicU16::new(initial_skew));
        let silent = Arc::new(AtomicBool::new(false));
        let refuse = Arc::new(AtomicBool::new(false));
        let (sk, sl, rf) = (Arc::clone(&skew), Arc::clone(&silent), Arc::clone(&refuse));
        tokio::spawn(async move {
            let mut waiting = Vec::new();
            loop {
                let (mut stream, peer) = listener.accept().await.unwrap();
                if rf.load(Ordering::Relaxed) {
                    continue;
                }
                let SocketAddr::V4(peer) = peer else { unreachable!() };
                let mut req = [0; 20];
                if stream.read_exact(&mut req).await.is_err() {
                    continue;
                }
                if sl.load(Ordering::Relaxed) {
                    waiting.push(stream);
                    continue;
                }
                let port = (peer.port() + sk.load(Ordering::Relaxed)).to_be_bytes();
                let seen_ip = ip.unwrap_or_else(|| *peer.ip()).octets();
                let mut resp = vec![0x01, 0x01, 0x00, 0x0C];
                resp.extend_from_slice(&req[4..]);
                resp.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
                resp.extend([port[0] ^ MAGIC_COOKIE[0], port[1] ^ MAGIC_COOKIE[1]]);
                resp.extend(seen_ip.iter().zip(MAGIC_COOKIE).map(|(b, m)| b ^ m));
                let _ = stream.write_all(&resp).await;
            }
        });
        Self { addr, skew, silent, refuse }
    }
}

pub(super) struct MockHttp {
    pub(super) addr: String,
    pub(super) requests: Arc<AtomicUsize>,
    pub(super) down: Arc<AtomicBool>,
    pub(super) saw_down: Arc<AtomicBool>,
    pub(super) notify: Arc<Notify>,
}

impl MockHttp {
    pub(super) async fn start(per_connection: usize) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let requests = Arc::new(AtomicUsize::new(0));
        let down = Arc::new(AtomicBool::new(false));
        let saw_down = Arc::new(AtomicBool::new(false));
        let notify = Arc::new(Notify::new());
        let (cnt, dn, sd, n) =
            (Arc::clone(&requests), Arc::clone(&down), Arc::clone(&saw_down), Arc::clone(&notify));
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                if dn.load(Ordering::Relaxed) {
                    sd.store(true, Ordering::Relaxed);
                    n.notify_waiters();
                    continue;
                }
                let (cnt, dn, sd, n) =
                    (Arc::clone(&cnt), Arc::clone(&dn), Arc::clone(&sd), Arc::clone(&n));
                tokio::spawn(async move {
                    let mut buf = [0; 1024];
                    for _ in 0..per_connection {
                        match stream.read(&mut buf).await {
                            Ok(r) if r > 0 && !dn.load(Ordering::Relaxed) => {}
                            _ => {
                                if dn.load(Ordering::Relaxed) {
                                    sd.store(true, Ordering::Relaxed);
                                    n.notify_waiters();
                                }
                                return;
                            }
                        }
                        cnt.fetch_add(1, Ordering::Relaxed);
                        n.notify_waiters();
                        if stream
                            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n")
                            .await
                            .is_err()
                        {
                            return;
                        }
                    }
                });
            }
        });
        Self { addr, requests, down, saw_down, notify }
    }
}
