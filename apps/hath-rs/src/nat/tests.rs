//! NAT 模块的回环测试：模拟的 NAT-PMP 网关、UPnP 路由器、STUN 与心跳服务器，和走完整流程的场景。

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::Ordering::Relaxed;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU16, AtomicU32, AtomicUsize};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpSocket, TcpStream, UdpSocket};
use tokio::sync::Notify;
use tokio::time::timeout;
use tracing::subscriber::DefaultGuard;

use super::origin::Origin;
use super::{Forward, ForwardConfig, Hole, HoleConfig, Protocol, natpmp, survey};
use crate::resolve::Dns;
use crate::rpc::mock::closed_addr;

const PORT: u16 = 4443;
const HOUR: Duration = Duration::from_secs(3600);
const FAST: Duration = Duration::from_millis(10);
const OUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
/// 回环上的另一个地址：算作另一台路由器。
const ELSEWHERE: Ipv4Addr = Ipv4Addr::new(127, 0, 0, 2);
const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";
const DESCRIPTION: &str = "<root><device><deviceList><device><serviceList><service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType><controlURL>/ctl/IPConn</controlURL></service></serviceList></device></deviceList></device></root>";
/// STUN 模拟器的应对：照常答、一连上就关、收了请求不答、答的长度超限、答的成功响应不带地址、答到一半。
const ANSWER: u8 = 0;
const REFUSE: u8 = 1;
const SILENT: u8 = 2;
const OVERSIZED: u8 = 3;
const ADDRESSLESS: u8 = 4;
const TRUNCATED: u8 = 5;

/// 打开各级日志（写到空处），日志的参数也就算进覆盖率。
pub(super) fn logs() -> DefaultGuard {
    let logs = tracing_subscriber::fmt().with_max_level(tracing::Level::TRACE);
    tracing::subscriber::set_default(logs.with_writer(std::io::sink).finish())
}

fn v4(address: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(address) = address else { unreachable!("only IPv4 is used") };
    address
}

async fn udp() -> (UdpSocket, SocketAddrV4) {
    udp_at(Ipv4Addr::LOCALHOST).await
}

async fn udp_at(at: Ipv4Addr) -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind((at, 0)).await.unwrap();
    let address = v4(socket.local_addr().unwrap());
    (socket, address)
}

async fn tcp() -> (TcpListener, SocketAddrV4) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = v4(listener.local_addr().unwrap());
    (listener, address)
}

/// 连不进去的地址。
pub(super) fn refusing() -> SocketAddrV4 {
    v4(closed_addr())
}

/// 每个连接读一次就回 `reply` 再关掉；`reply` 为 `None` 时收下连接，一声不吭。
pub(super) async fn scripted(reply: Option<Vec<u8>>) -> SocketAddrV4 {
    let (listener, address) = tcp().await;
    tokio::spawn(async move {
        let mut held = Vec::new();
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            match &reply {
                Some(reply) => {
                    let _ = stream.read(&mut [0; 4096]).await;
                    let _ = stream.write_all(reply).await;
                }
                None => held.push(stream),
            }
        }
    });
    address
}

/// 等到 `check` 成立，`notify` 每响一次看一回。
async fn eventually(notify: &Notify, mut check: impl FnMut() -> bool) {
    let waiting = async {
        loop {
            let notified = notify.notified();
            if check() {
                return;
            }
            notified.await;
        }
    };
    timeout(Duration::from_secs(10), waiting).await.expect("it should have happened by now");
}

fn argument<'a>(body: &'a str, name: &str) -> &'a str {
    let value = body.split_once(&format!("<{name}>")).map(|(_, rest)| rest);
    value.and_then(|rest| rest.split_once(&format!("</{name}>"))).map_or("", |(value, _)| value)
}

/// NAT-PMP 网关收到的请求：（操作码，内部端口，外部端口，租期）；查外网地址的记成全 0。
type Asked = (u8, u16, u16, u32);

/// 模拟的 NAT-PMP 网关。
#[derive(Clone)]
struct Gateway {
    address: SocketAddrV4,
    requests: Arc<Mutex<Vec<Asked>>>,
    askers: Arc<Mutex<Vec<IpAddr>>>,
    /// 答复的结果码
    result: Arc<AtomicU16>,
    /// 给的外部端口比要的多多少
    skew: Arc<AtomicU16>,
    /// 给的租期最长多少秒
    longest: Arc<AtomicU32>,
    /// 有就拿它当下一个答复
    canned: Arc<Mutex<Option<Vec<u8>>>>,
    /// 装聋：要映射、续租的请求只记下不答，撤销的照答
    deaf: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Gateway {
    async fn start() -> Self {
        Self::start_at(Ipv4Addr::LOCALHOST).await
    }

    async fn start_at(at: Ipv4Addr) -> Self {
        let (socket, address) = udp_at(at).await;
        let gateway = Self {
            address,
            requests: Arc::default(),
            askers: Arc::default(),
            result: Arc::default(),
            skew: Arc::default(),
            longest: Arc::new(AtomicU32::new(u32::MAX)),
            canned: Arc::default(),
            deaf: Arc::default(),
            notify: Arc::default(),
        };
        let state = gateway.clone();
        tokio::spawn(async move {
            let mut packet = [0; 64];
            loop {
                let (len, from) = socket.recv_from(&mut packet).await.unwrap();
                state.askers.lock().unwrap().push(from.ip());
                let reply = state.canned.lock().unwrap().take();
                let reply = reply.unwrap_or_else(|| state.answer(&packet[..len]));
                let mapping = len == 12 && packet[8..12] != [0; 4];
                if !(mapping && state.deaf.load(Relaxed)) {
                    socket.send_to(&reply, from).await.unwrap();
                }
                state.notify.notify_waiters();
            }
        });
        gateway
    }

    fn answer(&self, packet: &[u8]) -> Vec<u8> {
        let [r0, r1] = self.result.load(Relaxed).to_be_bytes();
        let (operation, internal, external, life) = match *packet {
            [0, 0] => (0, 0, 0, 0),
            [0, op, 0, 0, i0, i1, e0, e1, l0, l1, l2, l3] => (
                op,
                u16::from_be_bytes([i0, i1]),
                u16::from_be_bytes([e0, e1]),
                u32::from_be_bytes([l0, l1, l2, l3]),
            ),
            _ => panic!("not a NAT-PMP request: {packet:?}"),
        };
        self.requests.lock().unwrap().push((operation, internal, external, life));
        let head = [0, 128 + operation, r0, r1, 0, 0, 0, 1];
        if operation == 0 {
            return head.into_iter().chain(OUTER.octets()).collect();
        }
        let granted = if life == 0 { 0 } else { external + self.skew.load(Relaxed) };
        let life = life.min(self.longest.load(Relaxed));
        [&head[..], &internal.to_be_bytes(), &granted.to_be_bytes(), &life.to_be_bytes()].concat()
    }

    fn requests(&self) -> Vec<Asked> {
        self.requests.lock().unwrap().clone()
    }
}

/// UPnP 路由器模拟器的状态。
#[derive(Default)]
pub(super) struct Table {
    /// 收到的 SOAP 动作及其参数
    pub(super) calls: Vec<(String, String)>,
    /// 搜过它的、连过它的 HTTP 的来源地址
    searchers: Vec<IpAddr>,
    visitors: Vec<IpAddr>,
    /// 现有映射指向的内部地址
    pub(super) holder: Option<Ipv4Addr>,
    /// 端口上已有映射时一律算冲突，指着同一个内部地址的也不例外
    pub(super) strict: bool,
    /// 不许删映射
    pub(super) locked: bool,
    /// 只收永不过期的映射
    permanent_only: bool,
    /// 有就拿它当设备描述的整个 HTTP 答复
    pub(super) described: Option<&'static str>,
    /// GetExternalIPAddress 答的地址
    pub(super) outer: &'static str,
}

/// 模拟的 UPnP 路由器：SSDP 应答、设备描述与 SOAP 控制。
#[derive(Clone)]
pub(super) struct Router {
    pub(super) search: SocketAddrV4,
    pub(super) table: Arc<Mutex<Table>>,
    notify: Arc<Notify>,
}

impl Router {
    pub(super) async fn start() -> Self {
        let (ssdp, search) = udp().await;
        let (http, http_address) = tcp().await;
        let table = Table { outer: "203.0.113.7", ..Table::default() };
        let router = Self { search, table: Arc::new(Mutex::new(table)), notify: Arc::default() };
        let state = router.clone();
        tokio::spawn(async move {
            let mut packet = [0; 1024];
            loop {
                let (len, from) = ssdp.recv_from(&mut packet).await.unwrap();
                state.table.lock().unwrap().searchers.push(from.ip());
                let request = String::from_utf8_lossy(&packet[..len]);
                let expected = format!(
                    "M-SEARCH * HTTP/1.1\r\nHOST: {search}\r\nMAN: \"ssdp:discover\"\r\nMX: 2\r\nST: {DEVICE}\r\n\r\n"
                );
                assert_eq!(request, expected);
                // 先答一个描述在别处的，那个不该去问
                for at in ["192.0.2.1:80".to_owned(), http_address.to_string()] {
                    let answer = format!(
                        "HTTP/1.1 200 OK\r\nST: {DEVICE}\r\nLOCATION: http://{at}/rootDesc.xml\r\n\r\n"
                    );
                    ssdp.send_to(answer.as_bytes(), from).await.unwrap();
                }
            }
        });
        let state = router.clone();
        tokio::spawn(async move {
            loop {
                let (stream, from) = http.accept().await.unwrap();
                state.table.lock().unwrap().visitors.push(from.ip());
                tokio::spawn(state.clone().serve(stream));
            }
        });
        router
    }

    async fn serve(self, mut stream: TcpStream) {
        let (mut request, mut buffer) = (Vec::new(), [0; 4096]);
        let (head, body) = loop {
            let Ok(read @ 1..) = stream.read(&mut buffer).await else { return };
            request.extend_from_slice(&buffer[..read]);
            let text = String::from_utf8_lossy(&request);
            let Some((head, body)) = text.split_once("\r\n\r\n") else { continue };
            let length = head.lines().find_map(|line| line.strip_prefix("Content-Length: "));
            if body.len() >= length.map_or(0, |length| length.parse().unwrap()) {
                break (head.to_owned(), body.to_owned());
            }
        };
        let reply = self.answer(&head, &body);
        let _ = stream.write_all(reply.as_bytes()).await;
        self.notify.notify_waiters();
    }

    fn answer(&self, head: &str, body: &str) -> String {
        let mut table = self.table.lock().unwrap();
        if head.starts_with("GET /rootDesc.xml HTTP/1.1\r\n") {
            let described =
                format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{DESCRIPTION}");
            return table.described.map_or(described, str::to_owned);
        }
        let (_, action) = head.split_once(&format!("SOAPAction: \"{SERVICE}#")).unwrap();
        let action = action.split('"').next().unwrap();
        let client = argument(body, "NewInternalClient").parse().ok();
        table.calls.push((action.to_owned(), body.to_owned()));
        let refused = |code, said| {
            let detail =
                format!("<errorCode>{code}</errorCode><errorDescription>{said}</errorDescription>");
            (500, detail)
        };
        let (status, reply) = match action {
            "AddPortMapping"
                if table.permanent_only && argument(body, "NewLeaseDuration") != "0" =>
            {
                refused(725, "OnlyPermanentLeasesSupported")
            }
            "AddPortMapping"
                if table.holder.is_some_and(|holder| table.strict || Some(holder) != client) =>
            {
                refused(718, "ConflictInMappingEntry")
            }
            "AddPortMapping" => {
                table.holder = client;
                (200, String::new())
            }
            "DeletePortMapping" if table.locked => refused(606, "Action not authorized"),
            "DeletePortMapping" => {
                table.holder = None;
                (200, String::new())
            }
            "GetSpecificPortMappingEntry" => match table.holder {
                Some(holder) => (200, format!("<NewInternalClient>{holder}</NewInternalClient>")),
                None => refused(714, "NoSuchEntryInArray"),
            },
            "GetExternalIPAddress" if table.outer.is_empty() => refused(501, "ActionFailed"),
            "GetExternalIPAddress" => {
                (200, format!("<NewExternalIPAddress>{}</NewExternalIPAddress>", table.outer))
            }
            other => panic!("unexpected action {other}"),
        };
        format!("HTTP/1.1 {status} Answered\r\nContent-Length: {}\r\n\r\n{reply}", reply.len())
    }

    fn calls(&self) -> Vec<(String, String)> {
        self.table.lock().unwrap().calls.clone()
    }

    fn leases(&self) -> Vec<String> {
        let calls = self.calls().into_iter().filter(|(action, _)| action == "AddPortMapping");
        calls.map(|(_, body)| argument(&body, "NewLeaseDuration").to_owned()).collect()
    }
}

/// 模拟的 STUN 服务器（TCP），报出的是来源地址（或指定的地址）和端口加上 `skew`。
#[derive(Clone, Default)]
struct Stun {
    addr: String,
    skew: Arc<AtomicU16>,
    mode: Arc<AtomicU8>,
}

impl Stun {
    async fn start(seen: Option<Ipv4Addr>) -> Self {
        let (listener, address) = tcp().await;
        let stun = Self { addr: address.to_string(), ..Self::default() };
        let state = stun.clone();
        tokio::spawn(async move {
            let mut held = Vec::new();
            loop {
                let (mut stream, peer) = listener.accept().await.unwrap();
                let mode = state.mode.load(Relaxed);
                let mut request = [0; 20];
                if mode == REFUSE || stream.read_exact(&mut request).await.is_err() {
                    continue;
                }
                if mode == SILENT {
                    held.push(stream);
                    continue;
                }
                let peer = v4(peer);
                let [p0, p1] = (peer.port() + state.skew.load(Relaxed)).to_be_bytes();
                let [a0, a1, a2, a3] = seen.unwrap_or_else(|| *peer.ip()).octets();
                let length: u16 = [12, 0, 0, 0xFFFF, 0, 12][usize::from(mode)];
                let mut reply = [&[0x01, 0x01][..], &length.to_be_bytes(), &request[4..]].concat();
                if mode == ANSWER {
                    let address =
                        [p0 ^ 0x21, p1 ^ 0x12, a0 ^ 0x21, a1 ^ 0x12, a2 ^ 0xA4, a3 ^ 0x42];
                    reply.extend([0x00, 0x20, 0x00, 0x08, 0x00, 0x01].into_iter().chain(address));
                }
                let _ = stream.write_all(&reply).await;
            }
        });
        stun
    }
}

/// 模拟的心跳服务器：每个连接答 `per_connection` 次就关，`down` 时连接一来就关。
#[derive(Clone, Default)]
struct Keepalive {
    addr: String,
    beats: Arc<AtomicUsize>,
    refused: Arc<AtomicUsize>,
    down: Arc<AtomicBool>,
    notify: Arc<Notify>,
}

impl Keepalive {
    async fn start(per_connection: usize) -> Self {
        let (listener, address) = tcp().await;
        let keepalive = Self { addr: address.to_string(), ..Self::default() };
        let state = keepalive.clone();
        tokio::spawn(async move {
            loop {
                let (mut stream, _) = listener.accept().await.unwrap();
                let state = state.clone();
                tokio::spawn(async move {
                    let mut request = [0; 1024];
                    for _ in 0..per_connection {
                        if !matches!(stream.read(&mut request).await, Ok(1..)) {
                            break;
                        }
                        if state.down.load(Relaxed) {
                            state.refused.fetch_add(1, Relaxed);
                            break;
                        }
                        state.beats.fetch_add(1, Relaxed);
                        let _ =
                            stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
                        state.notify.notify_waiters();
                    }
                    state.notify.notify_waiters();
                });
            }
        });
        keepalive
    }

    fn beats(&self) -> usize {
        self.beats.load(Relaxed)
    }
}

fn forward(gateway: SocketAddrV4, search: SocketAddrV4, renew_interval: Duration) -> ForwardConfig {
    ForwardConfig {
        port: PORT,
        natpmp_gateway: Some(gateway),
        upnp_search: Some(search),
        // 路由器一回话搜索就结束，等得久不耽误事；等得短了，机器正忙时会等不到
        upnp_search_wait: Duration::from_secs(5),
        renew_interval,
        upnp_lease: renew_interval * 3,
        ..ForwardConfig::default()
    }
}

async fn opened(config: ForwardConfig) -> Forward {
    let (forward, outcome) = Forward::open(config).await;
    outcome.unwrap();
    forward
}

#[tokio::test]
async fn natpmp_is_asked_before_upnp_and_each_withdraws_its_mapping() {
    let _logs = logs();
    let (gateway, router) = (Gateway::start().await, Router::start().await);
    let tcp = forward(gateway.address, router.search, HOUR);
    let udp = ForwardConfig { protocol: Protocol::Udp, ..tcp.clone() };
    opened(tcp).await.close().await;
    opened(udp.clone()).await.close().await;
    let mapped =
        [(2, PORT, PORT, 10_800), (2, PORT, 0, 0), (1, PORT, PORT, 10_800), (1, PORT, 0, 0)];
    assert_eq!(gateway.requests(), mapped);
    assert!(router.calls().is_empty());

    gateway.result.store(2, Relaxed);
    opened(udp).await.close().await;
    let calls = router.calls();
    let actions: Vec<_> = calls.iter().map(|(action, _)| action.as_str()).collect();
    assert_eq!(actions, ["AddPortMapping", "GetSpecificPortMappingEntry", "DeletePortMapping"]);
    for (name, value) in [
        ("NewRemoteHost", ""),
        ("NewExternalPort", "4443"),
        ("NewProtocol", "UDP"),
        ("NewInternalPort", "4443"),
        ("NewInternalClient", "127.0.0.1"),
        ("NewEnabled", "1"),
        ("NewLeaseDuration", "10800"),
    ] {
        assert_eq!(argument(&calls[0].1, name), value, "{name}");
    }
}

#[tokio::test]
async fn upnp_takes_over_when_natpmp_fails_and_keeps_a_mapping_that_never_expires() {
    let _logs = logs();
    // 网关和路由器是同一台时，换过去之后那上面的映射已经是新的，不撤；是两台就把旧网关上的撤掉
    for (at, withdrawn) in [(Ipv4Addr::LOCALHOST, false), (ELSEWHERE, true)] {
        let (gateway, router) = (Gateway::start_at(at).await, Router::start().await);
        router.table.lock().unwrap().permanent_only = true;
        // 租期放到十个间隔：定时器晚上几个间隔（机器正忙、别的测试在起子进程），也还是先问几回才重新添加
        let patient = forward(gateway.address, router.search, FAST);
        let mut forward = opened(ForwardConfig { upnp_lease: FAST * 10, ..patient }).await;
        gateway.result.store(3, Relaxed);
        // 租期过半才重新添加，其间只问映射还在不在
        eventually(&router.notify, || router.leases().len() >= 4).await;
        assert_eq!(gateway.requests().contains(&(2, PORT, 0, 0)), withdrawn);
        router.table.lock().unwrap().locked = true;
        forward.close().await;
        let leases = router.leases();
        assert_eq!(leases[..2], ["1", "0"]);
        assert!(leases[2..].iter().all(|lease| lease == "0"), "{leases:?}");
        let calls = router.calls();
        assert_eq!(calls.last().unwrap().0, "DeletePortMapping");
        let asked = calls.iter().filter(|(action, _)| action == "GetSpecificPortMappingEntry");
        assert!(asked.count() >= 2, "{calls:?}");
    }
}

#[tokio::test]
async fn forwarding_comes_back_after_the_router_refuses() {
    let _logs = logs();
    let gateway = Gateway::start().await;
    let (_silent, search) = udp().await;
    gateway.result.store(2, Relaxed);
    // 这里的搜索没人回话，回回都等到头：等短些
    let patient = forward(gateway.address, search, FAST);
    let config = ForwardConfig { upnp_search_wait: Duration::from_millis(50), ..patient };
    let (mut forward, outcome) = Forward::open(config).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("NAT-PMP: the gateway refused: not authorized"), "{error}");
    assert!(error.contains("UPnP: no router answered the search"), "{error}");
    // 先是又被拒了几回才拿到映射，再是续租被拒一阵又恢复
    for result in [2, 0, 2, 0] {
        gateway.result.store(result, Relaxed);
        let asked = gateway.requests().len();
        eventually(&gateway.notify, || gateway.requests().len() >= asked + 2).await;
    }
    forward.close().await;
    assert_eq!(gateway.requests().last(), Some(&(2, PORT, 0, 0)));
}

#[tokio::test]
async fn a_name_with_several_addresses_is_tried_one_address_after_another() {
    let (_listener, listening) = tcp().await;
    let local = super::shared_port::Local {
        address: Ipv4Addr::LOCALHOST,
        interface: None,
        port: 0,
        dscp: 0,
        dns: Dns::default(),
    };
    let connect = |remotes: Vec<SocketAddr>| async move {
        super::shared_port::connect_any(local, &remotes, "example.org").await
    };
    // 头一个地址连不进去，轮到第二个
    let reached = connect(vec![refusing().into(), listening.into()]).await.unwrap();
    assert_eq!(reached.peer_addr().unwrap(), listening.into());
    // 都不通的报最后一个的错；一个地址也没有的另说
    let refused = connect(vec![refusing().into()]).await.unwrap_err();
    assert_eq!(refused.kind(), std::io::ErrorKind::ConnectionRefused);
    assert_eq!(connect(Vec::new()).await.unwrap_err().kind(), std::io::ErrorKind::NotFound);
}

#[tokio::test]
async fn closing_does_not_wait_for_a_renewal_the_router_leaves_unanswered() {
    let _logs = logs();
    let gateway = Gateway::start().await;
    let (_silent, search) = udp().await;
    let mut forward = opened(forward(gateway.address, search, FAST)).await;
    gateway.deaf.store(true, Relaxed);
    let before = gateway.requests().len();
    eventually(&gateway.notify, || gateway.requests().len() > before).await;
    // 正等着网关答续租的时候叫停：不等了，直接撤销；再叫一回也无妨
    forward.close().await;
    forward.close().await;
    let since = &gateway.requests()[before..];
    assert_eq!(since.last(), Some(&(2, PORT, 0, 0)));
    // 一回续租没人答要发三遍，接着从头再找路由器又是三遍：都等完的话远不止这几个
    assert!(since.len() <= 4, "{since:?}");
}

#[tokio::test]
async fn requests_leave_from_the_address_and_the_interface_given() {
    let _logs = logs();
    let (gateway, router) = (Gateway::start().await, Router::start().await);
    let from = Ipv4Addr::new(127, 0, 0, 3);
    let config = ForwardConfig {
        local_address: from,
        interface: Some("lo"),
        ..forward(gateway.address, router.search, HOUR)
    };
    opened(config.clone()).await.close().await;
    gateway.result.store(2, Relaxed);
    opened(config).await.close().await;
    assert!(gateway.askers.lock().unwrap().iter().all(|&ip| ip == from));
    let table = router.table.lock().unwrap();
    assert!(table.searchers.iter().chain(&table.visitors).all(|&ip| ip == from));
    assert_eq!(argument(&table.calls[0].1, "NewInternalClient"), "127.0.0.3");
}

#[tokio::test]
async fn natpmp_answers_that_cannot_be_used() {
    let gateway = Gateway::start().await;
    let origin = Origin { address: Ipv4Addr::UNSPECIFIED, interface: None };
    let map = || natpmp::map(origin, gateway.address, Protocol::Tcp, PORT, 60);
    for (canned, reason) in [
        (&[0, 130, 0, 0, 0, 0, 0, 1, 0x11, 0x5B][..], "the answer is truncated"),
        (&[0, 130, 0, 0, 0, 0, 0, 1, 0x11, 0x5C, 0x11, 0x5B, 0, 0, 0, 60], "for another port"),
        (&[0, 129, 0, 0, 0, 0, 0, 1, 0x11, 0x5B, 0x11, 0x5B, 0, 0, 0, 60], "not for this request"),
        (&[1, 130, 0, 0], "the answer is not NAT-PMP"),
        (&[0, 130, 0, 5], "the gateway refused: unsupported operation"),
        (&[0, 130, 0, 99], "the gateway refused: result code 99"),
    ] {
        *gateway.canned.lock().unwrap() = Some(canned.to_vec());
        assert!(map().await.unwrap_err().contains(reason), "{reason}");
    }
    *gateway.canned.lock().unwrap() = Some(vec![0, 128, 0, 0, 0, 0, 0, 1]);
    let outer = natpmp::outer_address(origin, gateway.address).await;
    assert_eq!(outer.unwrap_err(), "the answer is truncated");

    gateway.longest.store(0, Relaxed);
    assert!(map().await.unwrap_err().contains("granted the mapping for no time at all"));
    gateway.longest.store(u32::MAX, Relaxed);
    gateway.skew.store(1, Relaxed);
    assert_eq!(map().await.unwrap_err(), "the gateway offered port 4444 instead");
    // 不要的映射撤销掉
    assert_eq!(gateway.requests().last(), Some(&(2, PORT, 0, 0)));
}

#[tokio::test]
async fn the_survey_looks_at_every_way_in_and_changes_nothing() {
    let _logs = logs();
    let (gateway, router) = (Gateway::start().await, Router::start().await);
    let stun = [
        Stun::start(Some(OUTER)).await,
        Stun::start(Some(OUTER)).await,
        Stun::start(Some(OUTER)).await,
    ];
    stun[2].skew.store(1, Relaxed);
    let dead = refusing().to_string();
    let stun_servers = [dead].into_iter().chain(stun.map(|server| server.addr)).collect();
    let hole = HoleConfig { stun_servers, ..HoleConfig::default() };
    let said = survey(&forward(gateway.address, router.search, HOUR), &hole).await.to_string();
    for line in [
        "  address: 127.0.0.1 (private)\n",
        "  the gateway answers; its outer address is 203.0.113.7 (public)\n",
        "  the router at 127.0.0.1 maps ports; its outer address is 203.0.113.7 (public)\n",
        "  two servers see this machine at 203.0.113.7:",
        "\n\nStart the client with --nat-forward. ",
    ] {
        assert!(said.contains(line), "{said}");
    }
    assert!(!said.contains("did not answer"), "{said}");
    assert_eq!(gateway.requests(), [(0, 0, 0, 0)]);
    assert_eq!(router.calls().len(), 1);
    assert_eq!(router.calls()[0].0, "GetExternalIPAddress");
}

#[tokio::test]
async fn without_the_interface_nothing_can_be_reached() {
    let _logs = logs();
    let forward = ForwardConfig { interface: Some("no-such-nic0"), ..ForwardConfig::default() };
    let hole = HoleConfig { interface: Some("no-such-nic0"), ..HoleConfig::default() };
    let said = survey(&forward, &hole).await.to_string();
    for line in [
        "  address: none, there is no route out\n  default gateway: none\n",
        "NAT-PMP\n  no: this machine has no default gateway\n",
        "UPnP\n  no: could not search the local network: No such device",
        "  the last one that did not answer: no local port could be opened: No such device",
    ] {
        assert!(said.contains(line), "{said}");
    }
    let (_forward, outcome) = Forward::open(forward).await;
    let error = outcome.unwrap_err().to_string();
    assert!(
        error.starts_with("NAT-PMP: this machine has no default gateway; UPnP: could not search")
    );
    let gateway = SocketAddrV4::new(Ipv4Addr::LOCALHOST, natpmp::PORT);
    for (address, interface) in
        [(Ipv4Addr::UNSPECIFIED, Some("no-such-nic0")), (Ipv4Addr::new(192, 0, 2, 1), None)]
    {
        let outer = natpmp::outer_address(Origin { address, interface }, gateway).await;
        assert!(outer.unwrap_err().starts_with("no answer from 127.0.0.1:5351: "));
    }
}

#[tokio::test(start_paused = true)]
async fn what_never_answers_is_given_up_on_in_time() {
    let _logs = logs();
    let ((gateway_socket, gateway), (_router, search)) = (udp().await, udp().await);
    let silent = scripted(None).await.to_string();
    let hole = HoleConfig { stun_servers: vec![silent.clone()], ..HoleConfig::default() };
    let said = survey(&forward(gateway, search, HOUR), &hole).await.to_string();
    for line in [
        format!("NAT-PMP\n  no: no answer from {gateway}: "),
        "UPnP\n  no: no router answered the search\n".to_owned(),
        format!("  the last one that did not answer: {silent}: timed out\n"),
    ] {
        assert!(said.contains(&line), "{said}");
    }
    // NAT-PMP 问了三次（250 毫秒起加倍等待）才放弃
    let mut asked = 0;
    while timeout(Duration::from_millis(100), gateway_socket.recv(&mut [0; 64])).await.is_ok() {
        asked += 1;
    }
    assert_eq!(asked, 3);

    // 心跳服务器连上了不答，或者连不上（等待接受的队列满了，握手无人应）
    let full = TcpSocket::new_v4().unwrap();
    full.bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).unwrap();
    let full = full.listen(0).unwrap();
    let _queued = TcpStream::connect(full.local_addr().unwrap()).await.unwrap();
    for keepalive_host in [silent, full.local_addr().unwrap().to_string()] {
        let config = HoleConfig { keepalive_host, ..HoleConfig::default() };
        let error = Hole::punch(config).await.err().unwrap().to_string();
        assert_eq!(error, "could not reach the keep-alive server: timed out");
    }
}

fn hole(stun: &[&Stun], keepalive: &Keepalive) -> HoleConfig {
    HoleConfig {
        stun_servers: stun.iter().map(|server| server.addr.clone()).collect(),
        keepalive_host: keepalive.addr.clone(),
        keepalive_interval: Duration::from_millis(2),
        ..HoleConfig::default()
    }
}

#[tokio::test]
async fn the_hole_follows_the_address_the_stun_servers_agree_on() {
    let _logs = logs();
    let (s1, s2, keepalive) =
        (Stun::start(None).await, Stun::start(None).await, Keepalive::start(usize::MAX).await);
    let (listener, hole) = Hole::punch(hole(&[&s1, &s2], &keepalive)).await.unwrap();
    let public = hole.public_addr();
    assert_eq!(public, SocketAddrV4::new(Ipv4Addr::LOCALHOST, hole.local_port()));
    assert_eq!(listener.local_addr().unwrap().port(), hole.local_port());
    // 一台不答时，另一台报的新地址它自己再说多少遍也不算数；那一台也这么说了才跟过去
    s2.mode.store(SILENT, Relaxed);
    s1.skew.store(7, Relaxed);
    s2.skew.store(7, Relaxed);
    let beats = keepalive.beats();
    eventually(&keepalive.notify, || keepalive.beats() >= beats + 60).await;
    assert_eq!(hole.public_addr(), public);
    s2.mode.store(ANSWER, Relaxed);
    let moved = timeout(Duration::from_secs(5), hole.moved(public)).await.unwrap().unwrap();
    assert_eq!(moved, SocketAddrV4::new(*public.ip(), public.port() + 7));
    assert_eq!(hole.public_addr(), moved);
}

// 停着的时钟只在没事可做时前进：每一拍的复查都问得完两台服务器
#[tokio::test(start_paused = true)]
async fn neither_a_broken_keepalive_nor_stun_trouble_moves_the_hole() {
    let _logs = logs();
    let (s1, s2, keepalive) =
        (Stun::start(None).await, Stun::start(None).await, Keepalive::start(1).await);
    let config = HoleConfig { keepalive_interval: FAST, dscp: 10, ..hole(&[&s1, &s2], &keepalive) };
    let (_listener, hole) = Hole::punch(config).await.unwrap();
    // 每拍都得重连，重连后就复查地址；然后心跳断一阵，期间 STUN 也不答
    eventually(&keepalive.notify, || keepalive.beats() >= 3).await;
    s1.mode.store(REFUSE, Relaxed);
    s2.mode.store(REFUSE, Relaxed);
    keepalive.down.store(true, Relaxed);
    eventually(&keepalive.notify, || keepalive.refused.load(Relaxed) >= 2).await;
    keepalive.down.store(false, Relaxed);
    let beats = keepalive.beats();
    eventually(&keepalive.notify, || keepalive.beats() >= beats + 2).await;
    // 两台说法不一
    s1.skew.store(3, Relaxed);
    s2.skew.store(4, Relaxed);
    s1.mode.store(ANSWER, Relaxed);
    s2.mode.store(ANSWER, Relaxed);
    let beats = keepalive.beats();
    eventually(&keepalive.notify, || keepalive.beats() >= beats + 3).await;
    assert_eq!(hole.public_addr().port(), hole.local_port());
}

#[tokio::test]
async fn punching_stops_with_the_reason() {
    let _logs = logs();
    let mut stun = Vec::new();
    for (mode, skew) in [(ANSWER, 0), (ANSWER, 1), (OVERSIZED, 0), (ADDRESSLESS, 0), (TRUNCATED, 0)]
    {
        let server = Stun::start(None).await;
        server.mode.store(mode, Relaxed);
        server.skew.store(skew, Relaxed);
        stun.push(server.addr);
    }
    let [good, skewed, oversized, addressless, truncated] = &stun[..] else { unreachable!() };
    let keepalive = Keepalive::start(usize::MAX).await.addr;
    let dead = refusing().to_string();
    let garbage = scripted(Some(vec![b'x'; 17 * 1024])).await.to_string();
    let hangs_up = scripted(Some(Vec::new())).await.to_string();
    let config = |stun: &[&str], keepalive: &str| HoleConfig {
        stun_servers: stun.iter().map(|server| (*server).to_owned()).collect(),
        keepalive_host: keepalive.to_owned(),
        ..HoleConfig::default()
    };
    let wrong =
        [&dead, oversized, addressless, truncated, "127.0.0.1:stun", "::1:3478", "198.18.0.1:3478"];
    for (config, reason) in [
        (config(&[good, skewed], &keepalive), "the NAT is not full cone"),
        (config(&[&dead, good], &keepalive), "only one STUN server answered"),
        (config(&[good, good], &keepalive), "only one STUN server answered"),
        (
            config(&wrong, &keepalive),
            "none of the STUN servers answered; the last one: a proxy answers for 198.18.0.1:3478 with the made-up address 198.18.0.1; hole punching needs direct connections, so keep this client out of the proxy",
        ),
        (config(&[good], "198.19.0.1"), "keep-alive server: a proxy answers for 198.19.0.1"),
        (config(&[good], &garbage), "keep-alive server: the reply does not look like HTTP"),
        (config(&[good], &hangs_up), "keep-alive server: unexpected end of file"),
        (
            HoleConfig { interface: Some("no-such-nic0"), ..config(&[good], &keepalive) },
            "could not listen on the local port: No such device",
        ),
        (
            HoleConfig {
                local_address: Ipv4Addr::new(192, 0, 2, 1),
                ..config(&[good], &keepalive)
            },
            "could not listen on the local port: Cannot assign requested address",
        ),
    ] {
        // 同一个本地端口接连去连同一台服务器，靠的是上一条连接一关就没了。别的测试正好在起子进程时，
        // 子进程手里还有一份，这时会连不上：重来
        let mut error = String::new();
        for _ in 0..100 {
            error = Hole::punch(config.clone()).await.err().unwrap().to_string();
            if error.contains(reason) || !error.contains("Cannot assign requested address") {
                break;
            }
        }
        assert!(error.contains(reason), "{error}");
    }
}
