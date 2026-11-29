//! 在回环上演一遍：假的 NAT-PMP 网关、假的 UPnP 路由器和假的 STUN 服务器各说各看到的。看的是
//! 探测把它们都问到了，而且只问不改。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use hath_nat::{ForwardConfig, HoleConfig, survey};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};

const OUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

const DEVICE: &str = "urn:schemas-upnp-org:device:InternetGatewayDevice:1";
const SERVICE: &str = "urn:schemas-upnp-org:service:WANIPConnection:1";

const DESCRIPTION: &str = "<?xml version=\"1.0\"?>
<root xmlns=\"urn:schemas-upnp-org:device-1-0\">
<device>
<deviceType>urn:schemas-upnp-org:device:InternetGatewayDevice:1</deviceType>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANDevice:1</deviceType>
<deviceList><device>
<deviceType>urn:schemas-upnp-org:device:WANConnectionDevice:1</deviceType>
<serviceList><service>
<serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>
<controlURL>/ctl/IPConn</controlURL>
</service></serviceList>
</device></deviceList>
</device></deviceList>
</device>
</root>";

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// 记下来的东西：网关收到的请求，或者路由器上被调用的动作。
type Seen<T> = Arc<Mutex<Vec<T>>>;

fn local_v4(address: SocketAddr) -> SocketAddrV4 {
    let SocketAddr::V4(address) = address else {
        unreachable!("the socket is on IPv4");
    };
    address
}

/// 一台 NAT-PMP 网关，外侧的地址是 outer。不管问的是什么，它都当成在问地址来答。
async fn gateway(outer: Ipv4Addr) -> (SocketAddrV4, Seen<Vec<u8>>) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = local_v4(socket.local_addr().unwrap());
    let requests = Seen::default();
    let seen = requests.clone();
    tokio::spawn(async move {
        loop {
            let mut request = [0; 64];
            let (length, from) = socket.recv_from(&mut request).await.unwrap();
            seen.lock().unwrap().push(request[..length].to_vec());
            let mut reply = vec![0, 128, 0, 0, 0, 0, 0, 1];
            reply.extend(outer.octets());
            socket.send_to(&reply, from).await.unwrap();
        }
    });
    (address, requests)
}

/// 一个收得到包、但是从不答复的地址。套接字要留着，地址才一直有人占着。
async fn nobody() -> (UdpSocket, SocketAddrV4) {
    let socket = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let address = local_v4(socket.local_addr().unwrap());
    (socket, address)
}

/// 一台 UPnP 路由器，问它外侧的地址时答 outer。返回搜索该发到哪里，和它上面被调用过的动作。
async fn router(outer: &'static str) -> (SocketAddrV4, Seen<String>) {
    let http = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let http_address = http.local_addr().unwrap();
    let ssdp = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let search = local_v4(ssdp.local_addr().unwrap());
    tokio::spawn(async move {
        loop {
            let mut request = [0; 1024];
            let (_, from) = ssdp.recv_from(&mut request).await.unwrap();
            let answer = format!(
                "HTTP/1.1 200 OK\r\nST: {DEVICE}\r\nLOCATION: http://{http_address}/rootDesc.xml\r\n\r\n"
            );
            ssdp.send_to(answer.as_bytes(), from).await.unwrap();
        }
    });
    let actions = Seen::default();
    let seen = actions.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = http.accept().await.unwrap();
            tokio::spawn(serve(stream, seen.clone(), outer));
        }
    });
    (search, actions)
}

/// 答复一个 HTTP 请求：设备描述，或者对服务的一次调用。
async fn serve(mut stream: TcpStream, actions: Seen<String>, outer: &str) {
    let mut request = Vec::new();
    let mut buffer = [0; 4096];
    // 调用的正文用不着：读到头部完了就答
    while !request.windows(4).any(|window| window == b"\r\n\r\n") {
        match stream.read(&mut buffer).await {
            Ok(read) if read > 0 => request.extend_from_slice(&buffer[..read]),
            _ => return,
        }
    }
    let head = String::from_utf8_lossy(&request);
    let reply = if head.starts_with("GET /rootDesc.xml HTTP/1.1\r\n") {
        format!("HTTP/1.1 200 OK\r\nContent-Type: text/xml\r\n\r\n{DESCRIPTION}")
    } else if head.starts_with("POST /ctl/IPConn HTTP/1.1\r\n") {
        let action = head
            .lines()
            .find_map(|line| line.strip_prefix(&format!("SOAPAction: \"{SERVICE}#")))
            .and_then(|action| action.strip_suffix('"'))
            .unwrap()
            .to_owned();
        let body = format!(
            "<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\"><s:Body><u:{action}Response xmlns:u=\"{SERVICE}\"><NewExternalIPAddress>{outer}</NewExternalIPAddress></u:{action}Response></s:Body></s:Envelope>"
        );
        actions.lock().unwrap().push(action);
        format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}", body.len())
    } else {
        "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n".to_owned()
    };
    let _ = stream.write_all(reply.as_bytes()).await;
}

/// 一台 STUN 服务器：说它看到的对端在地址 ip 上，端口比真看到的大 skew。
async fn stun_server(ip: Ipv4Addr, skew: u16) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (mut stream, peer) = listener.accept().await.unwrap();
            let mut request = [0; 20];
            if stream.read_exact(&mut request).await.is_err() {
                continue;
            }
            let port = (peer.port() + skew).to_be_bytes();
            let mut response = vec![0x01, 0x01, 0x00, 0x0C];
            response.extend_from_slice(&request[4..]);
            response.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
            response.extend([port[0] ^ MAGIC_COOKIE[0], port[1] ^ MAGIC_COOKIE[1]]);
            response.extend(ip.octets().iter().zip(MAGIC_COOKIE).map(|(byte, mask)| byte ^ mask));
            let _ = stream.write_all(&response).await;
        }
    });
    address.to_string()
}

/// 本机上一个没有人在听的 TCP 地址：连过去立刻被拒。
async fn dead_server() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    listener.local_addr().unwrap().to_string()
}

fn forward(gateway: SocketAddrV4, search: SocketAddrV4) -> ForwardConfig {
    ForwardConfig {
        natpmp_gateway: Some(gateway),
        upnp_search: Some(search),
        upnp_search_wait: Duration::from_millis(200),
        ..ForwardConfig::default()
    }
}

fn hole(stun_servers: Vec<String>) -> HoleConfig {
    HoleConfig { stun_servers, ..HoleConfig::default() }
}

#[tokio::test]
async fn every_way_in_is_looked_at_and_nothing_is_changed() {
    let (gateway, requests) = gateway(OUTER).await;
    let (search, actions) = router("203.0.113.7").await;
    // 两台答复就够了：第三台问到的话，它看到的端口不一样
    let stun =
        vec![stun_server(OUTER, 0).await, stun_server(OUTER, 0).await, stun_server(OUTER, 1).await];

    let said = survey(&forward(gateway, search), &hole(stun)).await.to_string();

    assert!(said.contains("  address: 127.0.0.1 (private)\n"), "{said}");
    assert!(
        said.contains("  the gateway answers; its outer address is 203.0.113.7 (public)\n"),
        "{said}"
    );
    assert!(
        said.contains(
            "  the router at 127.0.0.1 maps ports; its outer address is 203.0.113.7 (public)\n"
        ),
        "{said}"
    );
    assert!(said.contains("  two servers see this machine at 203.0.113.7:"), "{said}");
    assert!(said.contains("  --nat-forward: yes. "), "{said}");
    assert!(said.contains("\n\nStart the client with --nat-forward. "), "{said}");

    // 网关只被问了地址，路由器上只调了问地址的那个动作：没有哪一样是改东西的
    assert_eq!(*requests.lock().unwrap(), [[0, 0]]);
    assert_eq!(*actions.lock().unwrap(), ["GetExternalIPAddress"]);
}

#[tokio::test]
async fn what_does_not_answer_is_said_so_and_the_next_stun_server_is_asked() {
    let (_gateway, gateway) = nobody().await;
    let (_router, search) = nobody().await;
    // 头一台连不上；后两台看到的端口不一样
    let (dead, first, second) =
        (dead_server().await, stun_server(OUTER, 0).await, stun_server(OUTER, 1).await);

    let said =
        survey(&forward(gateway, search), &hole(vec![dead, first, second])).await.to_string();

    assert!(said.contains(&format!("NAT-PMP\n  no: no answer from {gateway}: ")), "{said}");
    assert!(said.contains("UPnP\n  no: no router answered the search\n"), "{said}");
    assert!(said.contains("  one server sees this machine at 203.0.113.7:"), "{said}");
    // 够两台答复了，连不上的那一台就不提了
    assert!(!said.contains("did not answer"), "{said}");
    assert!(said.contains("  --nat-forward: no. "), "{said}");
    assert!(said.contains("  --nat-punch: no. "), "{said}");
    assert!(
        said.contains("\n\nNone of the ways this client has gets connections in here. "),
        "{said}"
    );
}

#[tokio::test]
async fn a_router_without_an_outer_address_and_no_stun_server_leave_it_at_likely() {
    let (_gateway, gateway) = nobody().await;
    let (search, actions) = router("0.0.0.0").await;

    let said =
        survey(&forward(gateway, search), &hole(vec![dead_server().await])).await.to_string();

    assert!(
        said.contains(
            "  the router at 127.0.0.1 maps ports; its outer address is not known: the router has no outer address to tell\n"
        ),
        "{said}"
    );
    assert!(
        said.contains("  no server answered\n  the last one that did not answer: 127.0.0.1:"),
        "{said}"
    );
    assert!(said.contains("  --nat-forward: likely. "), "{said}");
    assert!(said.contains("  --nat-punch: cannot tell. "), "{said}");
    assert_eq!(*actions.lock().unwrap(), ["GetExternalIPAddress"]);
}
