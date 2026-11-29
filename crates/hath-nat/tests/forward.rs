//! 在回环上演一遍：假的 NAT-PMP 网关记下收到的请求、照设定答复；假的 UPnP 路由器答复搜索、
//! 交出设备描述、记下收到的调用。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::atomic::{AtomicU16, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hath_nat::{Forward, ForwardConfig, Protocol};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::time::{sleep, timeout};

const PORT: u16 = 4443;

/// 续租间隔：长到测试里轮不到续租的，和短到马上就续的。后一种的租期凑不满一秒，按一秒算。
const SLOW: Duration = Duration::from_secs(3600);
const FAST: Duration = Duration::from_millis(20);

const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

const DESCRIPTION: &str = "<?xml version=\"1.0\"?>
<root xmlns=\"urn:schemas-upnp-org:device-1-0\">
<specVersion><major>1</major><minor>0</minor></specVersion>
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
<controlURL>/ctl/CmnIfCfg</controlURL>
</service></serviceList>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>
<controlURL>/ctl/IPConn</controlURL>
<eventSubURL>/evt/IPConn</eventSubURL>
<SCPDURL>/WANIPCn.xml</SCPDURL>
</service></serviceList>
</device></deviceList>
</device></deviceList>
</device>
</root>";

const ONLY_PERMANENT: &str = "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring><detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>725</errorCode><errorDescription>OnlyPermanentLeasesSupported</errorDescription></UPnPError></detail></s:Fault></s:Body></s:Envelope>";

/// 假网关收到的一个 NAT-PMP 请求：内部端口、想要的外部端口、租期。
type Request = (u16, u16, u32);

struct Gateway {
    address: SocketAddrV4,
    requests: Arc<Mutex<Vec<Request>>>,
    /// 各个请求是从哪些地址发来的。
    askers: Arc<Mutex<Vec<IpAddr>>>,
    /// 各个请求的操作码。
    operations: Arc<Mutex<Vec<u8>>>,
    /// 答复里的结果码；0 是照办。
    result: Arc<AtomicU16>,
    /// 它给的租期最长这么多秒。
    longest: Arc<AtomicU32>,
}

impl Gateway {
    fn requests(&self) -> Vec<Request> {
        self.requests.lock().unwrap().clone()
    }

    fn operations(&self) -> Vec<u8> {
        self.operations.lock().unwrap().clone()
    }
}

fn local_v4(address: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(address) = address else {
        unreachable!("the socket is on IPv4");
    };
    address
}

/// 一台 NAT-PMP 网关。它派的外部端口比请求里想要的大 skew。
async fn gateway(skew: u16) -> Gateway {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = local_v4(socket.local_addr().unwrap());
    let requests = Arc::new(Mutex::new(Vec::new()));
    let askers = Arc::new(Mutex::new(Vec::new()));
    let operations = Arc::new(Mutex::new(Vec::new()));
    let result = Arc::new(AtomicU16::new(0));
    let longest = Arc::new(AtomicU32::new(u32::MAX));
    let (seen, asked, verdict) = (requests.clone(), operations.clone(), result.clone());
    let (heard, cap) = (askers.clone(), longest.clone());
    tokio::spawn(async move {
        loop {
            let mut request = [0; 64];
            let (length, from) = socket.recv_from(&mut request).await.unwrap();
            let [0, operation, 0, 0, ..] = request else {
                panic!("not a mapping request: {:?}", &request[..length]);
            };
            assert_eq!(length, 12);
            heard.lock().unwrap().push(from.ip());
            asked.lock().unwrap().push(operation);
            let internal = u16::from_be_bytes([request[4], request[5]]);
            let external = u16::from_be_bytes([request[6], request[7]]);
            let lifetime = u32::from_be_bytes([request[8], request[9], request[10], request[11]]);
            seen.lock().unwrap().push((internal, external, lifetime));

            let granted = if lifetime == 0 { 0 } else { external + skew };
            let mut reply = vec![0, 128 + operation];
            reply.extend(verdict.load(Ordering::Relaxed).to_be_bytes());
            reply.extend([0, 0, 0, 1]);
            reply.extend(internal.to_be_bytes());
            reply.extend(granted.to_be_bytes());
            reply.extend(lifetime.min(cap.load(Ordering::Relaxed)).to_be_bytes());
            socket.send_to(&reply, from).await.unwrap();
        }
    });
    Gateway { address, requests, askers, operations, result, longest }
}

/// 一个收得到包、但是从不答复的地址。套接字要留着，地址才一直有人占着。
async fn nobody() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = local_v4(socket.local_addr().unwrap());
    (socket, address)
}

/// 假路由器收到的一次调用：动作名和正文。
type Call = (String, String);

struct Router {
    /// 搜索发到这里，它就答复。
    search: SocketAddrV4,
    /// 历次搜索是从哪些地址发来的。
    searchers: Arc<Mutex<Vec<IpAddr>>>,
    /// 历次 HTTP 请求是从哪些地址连来的。
    visitors: Arc<Mutex<Vec<IpAddr>>>,
    calls: Arc<Mutex<Vec<Call>>>,
}

impl Router {
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }

    /// 历次 AddPortMapping 要的租期。
    fn leases(&self) -> Vec<String> {
        self.calls()
            .iter()
            .filter(|(action, _)| action == "AddPortMapping")
            .map(|(_, body)| argument(body, "NewLeaseDuration").to_owned())
            .collect()
    }
}

/// 一台 UPnP 路由器。only_permanent 时它只肯做不过期的映射。
async fn router(only_permanent: bool) -> Router {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_address = http.local_addr().unwrap();
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let search = local_v4(ssdp.local_addr().unwrap());
    let searchers = Arc::new(Mutex::new(Vec::new()));
    let heard = searchers.clone();
    tokio::spawn(async move {
        loop {
            let mut request = [0; 1024];
            let (length, from) = ssdp.recv_from(&mut request).await.unwrap();
            heard.lock().unwrap().push(from.ip());
            let request = String::from_utf8_lossy(&request[..length]);
            assert!(request.starts_with("M-SEARCH * HTTP/1.1\r\n"), "{request}");
            assert!(request.contains(&format!("\r\nHOST: {search}\r\n")), "{request}");
            assert!(request.contains("\r\nMAN: \"ssdp:discover\"\r\n"), "{request}");
            assert!(request.contains(&format!("\r\nST: {DEVICE}\r\n")), "{request}");
            let answer = format!(
                "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=120\r\nST: {DEVICE}\r\nEXT:\r\nSERVER: Test/1.0 UPnP/1.1 Fake/1.0\r\nLOCATION: http://{http_address}/rootDesc.xml\r\n\r\n"
            );
            ssdp.send_to(answer.as_bytes(), from).await.unwrap();
        }
    });
    let calls = Arc::new(Mutex::new(Vec::new()));
    let visitors = Arc::new(Mutex::new(Vec::new()));
    let (seen, arrived) = (calls.clone(), visitors.clone());
    tokio::spawn(async move {
        loop {
            let (stream, from) = http.accept().await.unwrap();
            arrived.lock().unwrap().push(from.ip());
            tokio::spawn(serve(stream, seen.clone(), only_permanent));
        }
    });
    Router { search, searchers, visitors, calls }
}

/// 答复一个 HTTP 请求。
async fn serve(mut stream: TcpStream, calls: Arc<Mutex<Vec<Call>>>, only_permanent: bool) {
    let Some((head, body)) = read_request(&mut stream).await else {
        return;
    };
    let reply = if head.starts_with("GET /rootDesc.xml HTTP/1.1\r\n") {
        // 不报长度，说完就关连接
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{DESCRIPTION}")
    } else if head.starts_with("POST /ctl/IPConn HTTP/1.1\r\n") {
        let action = head
            .lines()
            .find_map(|line| line.strip_prefix(&format!("SOAPAction: \"{SERVICE}#")))
            .and_then(|action| action.strip_suffix('"'))
            .unwrap()
            .to_owned();
        let refused = only_permanent
            && action == "AddPortMapping"
            && argument(&body, "NewLeaseDuration") != "0";
        calls.lock().unwrap().push((action, body));
        if refused {
            format!(
                "HTTP/1.1 500 Internal Server Error\r\nContent-Length: {}\r\n\r\n{ONLY_PERMANENT}",
                ONLY_PERMANENT.len()
            )
        } else {
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_owned()
        }
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
    };
    let _ = stream.write_all(reply.as_bytes()).await;
}

/// 读一个请求，返回头部和正文。
async fn read_request(stream: &mut TcpStream) -> Option<(String, String)> {
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    loop {
        let read = stream.read(&mut buffer).await.ok()?;
        if read == 0 {
            return None;
        }
        request.extend_from_slice(&buffer[..read]);
        let text = String::from_utf8_lossy(&request);
        let Some((head, body)) = text.split_once("\r\n\r\n") else {
            continue;
        };
        let length = head
            .lines()
            .find_map(|line| line.strip_prefix("Content-Length: "))
            .map_or(0, |length| length.parse().unwrap());
        if body.len() >= length {
            return Some((head.to_owned(), body.to_owned()));
        }
    }
}

/// 调用的正文里一个参数的值。
fn argument<'a>(body: &'a str, name: &str) -> &'a str {
    let (_, rest) = body.split_once(&format!("<{name}>")).unwrap();
    rest.split_once(&format!("</{name}>")).unwrap().0
}

fn config(gateway: SocketAddrV4, search: SocketAddrV4, renew_interval: Duration) -> ForwardConfig {
    ForwardConfig {
        protocol: Protocol::Tcp,
        port: PORT,
        natpmp_gateway: Some(gateway),
        upnp_search: Some(search),
        local_address: Ipv4Addr::UNSPECIFIED,
        interface: None,
        upnp_search_wait: Duration::from_millis(200),
        renew_interval,
    }
}

/// 请路由器转发，而且头一回就得做成。
async fn established(config: ForwardConfig) -> Forward {
    let (forward, outcome) = Forward::open(config).await;
    outcome.unwrap();
    forward
}

/// 等到 check 成立。
async fn eventually(check: impl Fn() -> bool) {
    let checked = async {
        while !check() {
            sleep(Duration::from_millis(5)).await;
        }
    };
    timeout(Duration::from_secs(10), checked).await.expect("it should have happened by now");
}

#[tokio::test]
async fn the_gateway_is_asked_first_and_the_forwarding_is_withdrawn_on_close() {
    let gateway = gateway(0).await;
    let router = router(false).await;

    let forward = established(config(gateway.address, router.search, SLOW)).await;
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800)]);

    forward.close().await;
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800), (PORT, 0, 0)]);
    // 要的是 TCP 的端口
    assert_eq!(gateway.operations(), [2, 2]);
    assert_eq!(router.calls(), []);
}

#[tokio::test]
async fn a_udp_port_is_asked_for_as_such() {
    let gateway = gateway(0).await;
    let router = router(false).await;
    let udp =
        ForwardConfig { protocol: Protocol::Udp, ..config(gateway.address, router.search, SLOW) };

    established(udp.clone()).await.close().await;
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800), (PORT, 0, 0)]);
    assert_eq!(gateway.operations(), [1, 1]);

    // 经 UPnP 也一样
    gateway.result.store(2, Ordering::Relaxed);
    established(udp).await.close().await;
    let protocols: Vec<_> = router
        .calls()
        .iter()
        .map(|(action, body)| (action.clone(), argument(body, "NewProtocol").to_owned()))
        .collect();
    let expected = [("AddPortMapping", "UDP"), ("DeletePortMapping", "UDP")]
        .map(|(action, protocol)| (action.to_owned(), protocol.to_owned()));
    assert_eq!(protocols, expected);
}

#[tokio::test]
async fn the_forwarding_is_renewed_for_as_long_as_it_is_held() {
    let gateway = gateway(0).await;
    let (_socket, search) = nobody().await;

    let forward = established(config(gateway.address, search, FAST)).await;
    eventually(|| gateway.requests().len() >= 4).await;
    forward.close().await;

    let requests = gateway.requests();
    let (withdrawal, renewals) = requests.split_last().unwrap();
    assert!(renewals.iter().all(|&renewal| renewal == (PORT, PORT, 1)), "{renewals:?}");
    assert_eq!(*withdrawal, (PORT, 0, 0));
}

#[tokio::test]
async fn the_gateway_is_asked_again_in_step_with_the_time_it_grants() {
    let gateway = gateway(0).await;
    gateway.longest.store(2, Ordering::Relaxed);
    let (_socket, search) = nobody().await;

    // 照设定的间隔，测试里是轮不到续租的；网关只给两秒，那就得赶在这之前
    let forward = established(config(gateway.address, search, SLOW)).await;
    // 续的那一回它给足了：往后就不用赶了
    gateway.longest.store(u32::MAX, Ordering::Relaxed);
    eventually(|| gateway.requests().len() >= 2).await;
    sleep(Duration::from_millis(1500)).await;
    forward.close().await;

    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800), (PORT, PORT, 10_800), (PORT, 0, 0)]);
}

#[tokio::test]
async fn a_gateway_that_grants_no_time_at_all_has_not_granted_anything() {
    let gateway = gateway(0).await;
    gateway.longest.store(0, Ordering::Relaxed);
    let (_socket, search) = nobody().await;

    let (forward, outcome) = Forward::open(config(gateway.address, search, SLOW)).await;
    let error = outcome.unwrap_err().to_string();
    assert!(
        error.contains("NAT-PMP: the gateway granted the mapping for no time at all"),
        "{error}"
    );
    forward.close().await;
}

#[tokio::test]
async fn dropping_the_forward_withdraws_it_in_the_background() {
    let gateway = gateway(0).await;
    let (_socket, search) = nobody().await;

    drop(established(config(gateway.address, search, SLOW)).await);
    eventually(|| gateway.requests().last() == Some(&(PORT, 0, 0))).await;
}

#[tokio::test]
async fn a_gateway_that_offers_another_port_is_turned_down() {
    let gateway = gateway(1).await;
    let (_socket, search) = nobody().await;

    let (forward, outcome) = Forward::open(config(gateway.address, search, SLOW)).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("NAT-PMP: the gateway offered port 4444 instead"), "{error}");
    // 改派的那个端口退掉了
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800), (PORT, 0, 0)]);

    // 没有做成的转发，也就没有什么可撤的
    forward.close().await;
    assert_eq!(gateway.requests().len(), 2);
}

#[tokio::test]
async fn a_router_is_found_over_upnp_when_the_gateway_refuses() {
    let gateway = gateway(0).await;
    gateway.result.store(2, Ordering::Relaxed);
    let router = router(false).await;

    let forward = established(config(gateway.address, router.search, SLOW)).await;
    let calls = router.calls();
    let [(action, body)] = calls.as_slice() else {
        panic!("one call was expected: {calls:?}");
    };
    assert_eq!(action, "AddPortMapping");
    assert!(body.contains(&format!("<u:AddPortMapping xmlns:u=\"{SERVICE}\">")), "{body}");
    let expected = [
        ("NewRemoteHost", ""),
        ("NewExternalPort", "4443"),
        ("NewProtocol", "TCP"),
        ("NewInternalPort", "4443"),
        ("NewInternalClient", "127.0.0.1"),
        ("NewEnabled", "1"),
        ("NewLeaseDuration", "10800"),
    ];
    for (name, value) in expected {
        assert_eq!(argument(body, name), value, "{name}");
    }

    forward.close().await;
    let calls = router.calls();
    let [_, (action, body)] = calls.as_slice() else {
        panic!("two calls were expected: {calls:?}");
    };
    assert_eq!(action, "DeletePortMapping");
    for (name, value) in
        [("NewRemoteHost", ""), ("NewExternalPort", "4443"), ("NewProtocol", "TCP")]
    {
        assert_eq!(argument(body, name), value, "{name}");
    }
}

#[tokio::test]
async fn the_router_is_talked_to_from_the_address_that_was_given() {
    let gateway = gateway(0).await;
    let router = router(false).await;
    let from = Ipv4Addr::new(127, 0, 0, 3);
    let config =
        ForwardConfig { local_address: from, ..config(gateway.address, router.search, SLOW) };

    // 建立和撤销，各一个请求
    established(config.clone()).await.close().await;
    assert_eq!(*gateway.askers.lock().unwrap(), [from, from]);

    // 经 UPnP 也一样：搜索、读描述、调用都从那里出门，端口也转给那个地址
    gateway.result.store(2, Ordering::Relaxed);
    established(config).await.close().await;
    let searchers = router.searchers.lock().unwrap().clone();
    assert!(searchers.iter().all(|&searcher| searcher == from), "{searchers:?}");
    // 读描述、建立、撤销，各一条连接
    assert_eq!(*router.visitors.lock().unwrap(), [from, from, from]);
    assert_eq!(argument(&router.calls()[0].1, "NewInternalClient"), "127.0.0.3");
}

#[tokio::test]
async fn tied_to_an_interface_the_router_is_reached_over_it_or_not_at_all() {
    let gateway = gateway(0).await;
    let router = router(false).await;
    let over = |interface| ForwardConfig {
        interface: Some(interface),
        ..config(gateway.address, router.search, SLOW)
    };

    // 假的路由器都在回环上
    established(over("lo")).await.close().await;
    assert_eq!(gateway.requests().len(), 2);
    gateway.result.store(2, Ordering::Relaxed);
    established(over("lo")).await.close().await;
    assert_eq!(router.calls().len(), 2);

    let heard = (gateway.requests().len(), router.calls().len());
    let (_forward, outcome) = Forward::open(over("no-such-nic0")).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("NAT-PMP: no answer from"), "{error}");
    assert!(error.contains("UPnP: could not search the local network"), "{error}");
    assert_eq!(error.matches("No such device").count(), 2, "{error}");
    // 哪一边都没有再听到什么
    assert_eq!((gateway.requests().len(), router.calls().len()), heard);
}

#[tokio::test]
async fn a_router_that_only_keeps_permanent_mappings_is_given_one() {
    let gateway = gateway(0).await;
    gateway.result.store(2, Ordering::Relaxed);
    let router = router(true).await;

    let forward = established(config(gateway.address, router.search, FAST)).await;
    eventually(|| router.leases().len() >= 4).await;
    forward.close().await;

    // 头一回照常要租期，碰了钉子之后要的都是不过期的
    let leases = router.leases();
    assert_eq!(leases[0], "1");
    assert!(leases[1..].iter().all(|lease| lease == "0"), "{leases:?}");
    assert_eq!(router.calls().last().unwrap().0, "DeletePortMapping");
}

#[tokio::test]
async fn when_the_gateway_stops_cooperating_the_router_is_looked_for_again() {
    let gateway = gateway(0).await;
    let router = router(false).await;

    let forward = established(config(gateway.address, router.search, FAST)).await;
    assert_eq!(router.calls(), []);

    gateway.result.store(3, Ordering::Relaxed);
    eventually(|| !router.calls().is_empty()).await;
    forward.close().await;
    // 撤销也是找后来的那一台
    assert_eq!(router.calls().last().unwrap().0, "DeletePortMapping");
}

#[tokio::test]
async fn a_router_that_refuses_at_first_is_asked_again_until_it_agrees() {
    let gateway = gateway(0).await;
    gateway.result.store(2, Ordering::Relaxed);
    let (_socket, search) = nobody().await;

    let (forward, outcome) = Forward::open(config(gateway.address, search, FAST)).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("NAT-PMP: the gateway refused: not authorized"), "{error}");

    gateway.result.store(0, Ordering::Relaxed);
    // 改口之后的头一个请求得到了照办的答复，才会有下一个
    let asked = gateway.requests().len();
    eventually(|| gateway.requests().len() >= asked + 2).await;
    forward.close().await;
    // 这回有转发可撤了
    assert_eq!(gateway.requests().last(), Some(&(PORT, 0, 0)));
}

#[tokio::test]
async fn without_a_router_that_cooperates_both_reasons_are_given() {
    let (gateway_socket, gateway) = nobody().await;
    let (_socket, search) = nobody().await;

    let (_forward, outcome) = Forward::open(config(gateway, search, SLOW)).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains(&format!("NAT-PMP: no answer from {gateway}")), "{error}");
    assert!(error.contains("UPnP: no router answered the search"), "{error}");

    // 没有答复的请求重发过
    let mut sent = 0;
    let mut request = [0; 64];
    while timeout(Duration::from_millis(100), gateway_socket.recv_from(&mut request)).await.is_ok()
    {
        sent += 1;
    }
    assert_eq!(sent, 3);
}
