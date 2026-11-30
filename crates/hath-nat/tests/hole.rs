//! 在回环上演一遍：假的 STUN 服务器把看到的对端地址报回来，假的 HTTP 服务器答复 HEAD。
//! 回环上没有 NAT，所以“公网地址”就是 127.0.0.1 加上本地端口。

// 集成测试里只有测试代码，断言直接解包。
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU16, AtomicUsize, Ordering};
use std::time::Duration;

use hath_nat::{Hole, HoleConfig, PunchError};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::time::{sleep, timeout};

const MAGIC_COOKIE: [u8; 4] = [0x21, 0x12, 0xA4, 0x42];

/// 一台 STUN 服务器，报回来的端口比看到的大 skew。
async fn stun_server(skew: Arc<AtomicU16>) -> String {
    stun_server_until(skew, Arc::new(AtomicBool::new(false))).await
}

/// 同上；silent 之后它接了连接却不答复，让对方一直等着。
async fn stun_server_until(skew: Arc<AtomicU16>, silent: Arc<AtomicBool>) -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        let mut waiting = Vec::new();
        loop {
            let (mut stream, peer) = listener.accept().await.unwrap();
            let SocketAddr::V4(peer) = peer else {
                unreachable!("the listener is on IPv4");
            };
            let mut request = [0; 20];
            if stream.read_exact(&mut request).await.is_err() {
                continue;
            }
            if silent.load(Ordering::Relaxed) {
                waiting.push(stream);
                continue;
            }
            let port = (peer.port() + skew.load(Ordering::Relaxed)).to_be_bytes();
            let ip = peer.ip().octets();
            let mut response = vec![0x01, 0x01, 0x00, 0x0C];
            response.extend_from_slice(&request[4..]);
            response.extend_from_slice(&[0x00, 0x20, 0x00, 0x08, 0x00, 0x01]);
            response.extend([port[0] ^ MAGIC_COOKIE[0], port[1] ^ MAGIC_COOKIE[1]]);
            response.extend(ip.iter().zip(MAGIC_COOKIE).map(|(byte, mask)| byte ^ mask));
            let _ = stream.write_all(&response).await;
        }
    });
    address.to_string()
}

/// 一台 HTTP 服务器，数着收到的请求；每条连接答复 per_connection 个请求之后关掉。
async fn http_server(per_connection: usize) -> (String, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let requests = Arc::new(AtomicUsize::new(0));
    let counter = requests.clone();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            let counter = counter.clone();
            tokio::spawn(async move {
                let mut buffer = [0; 1024];
                for _ in 0..per_connection {
                    match stream.read(&mut buffer).await {
                        Ok(read) if read > 0 => {}
                        _ => return,
                    }
                    counter.fetch_add(1, Ordering::Relaxed);
                    let reply = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
                    if stream.write_all(reply).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    (address.to_string(), requests)
}

fn config(stun_servers: Vec<String>, keepalive_host: String) -> HoleConfig {
    HoleConfig {
        local_address: Ipv4Addr::UNSPECIFIED,
        interface: None,
        local_port: 0,
        stun_servers,
        keepalive_host,
        keepalive_interval: Duration::from_millis(10),
        dscp: 0,
    }
}

fn no_skew() -> Arc<AtomicU16> {
    Arc::new(AtomicU16::new(0))
}

#[tokio::test]
async fn connections_to_the_public_address_reach_the_listener() {
    let stun = vec![stun_server(no_skew()).await, stun_server(no_skew()).await];
    let (http, requests) = http_server(usize::MAX).await;

    let (listener, hole) = Hole::punch(config(stun, http)).await.unwrap();
    let public = hole.public_addr();
    assert_eq!(public, SocketAddrV4::new(Ipv4Addr::LOCALHOST, hole.local_port()));
    assert_eq!(listener.local_addr().unwrap().port(), hole.local_port());
    assert_eq!(requests.load(Ordering::Relaxed), 1);

    let mut client = TcpStream::connect(public).await.unwrap();
    let (mut accepted, peer) = listener.accept().await.unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    client.write_all(b"ping").await.unwrap();
    let mut received = [0; 4];
    accepted.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ping");
}

#[tokio::test]
async fn the_hole_is_punched_over_the_interface_that_was_given() {
    let stun = vec![stun_server(no_skew()).await, stun_server(no_skew()).await];
    let (http, _) = http_server(usize::MAX).await;
    let over =
        |interface| HoleConfig { interface: Some(interface), ..config(stun.clone(), http.clone()) };

    // 假的服务器都在回环上
    Hole::punch(over("lo")).await.unwrap();

    let Err(error) = Hole::punch(over("no-such-nic0")).await else {
        panic!("the hole should not have been punched");
    };
    assert!(matches!(error, PunchError::Listen(_)), "{error}");
}

#[tokio::test]
async fn a_nat_that_maps_each_destination_differently_is_refused() {
    let stun = vec![stun_server(no_skew()).await, stun_server(Arc::new(AtomicU16::new(1))).await];
    let (http, _) = http_server(usize::MAX).await;

    let Err(error) = Hole::punch(config(stun, http)).await else {
        panic!("the hole should not have been punched");
    };
    assert!(matches!(error, PunchError::NotFullCone(first, second) if first != second));
}

#[tokio::test]
async fn one_stun_server_alone_cannot_tell_how_the_nat_maps() {
    // 这个地址上没有人在听
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nobody = closed.local_addr().unwrap().to_string();
    drop(closed);
    let answers = stun_server(no_skew()).await;
    let (http, _) = http_server(usize::MAX).await;

    // 只有一台答复，只给了一台，同一台写了两遍：问到的都是同一个目的地
    for stun in [vec![nobody, answers.clone()], vec![answers.clone()], vec![answers.clone(); 2]] {
        let Err(error) = Hole::punch(config(stun, http.clone())).await else {
            panic!("the hole should not have been punched");
        };
        assert!(matches!(error, PunchError::OneStunServer(seen) if seen.ip().is_loopback()));
        let error = error.to_string();
        assert!(error.contains("only one STUN server answered"), "{error}");
        assert!(error.contains("--nat-stun-servers"), "{error}");
    }
}

#[tokio::test]
async fn punching_fails_when_no_stun_server_answers() {
    // 这个地址上没有人在听
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let nobody = closed.local_addr().unwrap().to_string();
    drop(closed);
    let (http, _) = http_server(usize::MAX).await;

    let Err(error) = Hole::punch(config(vec![nobody], http)).await else {
        panic!("the hole should not have been punched");
    };
    assert!(matches!(error, PunchError::NoStunServer(_)));
    // 为什么没有答复，也说得出来
    let error = error.to_string();
    assert!(error.contains("none of the STUN servers answered; the last one: "), "{error}");
    assert!(error.to_lowercase().contains("refused"), "{error}");
}

#[tokio::test]
async fn servers_that_a_proxy_answers_for_are_not_taken_for_the_real_ones() {
    // 198.18.0.0/15 里的地址是代理软件造出来的；这里在连接之前就拦下了，没有包发出去
    let (http, _) = http_server(usize::MAX).await;
    let Err(error) = Hole::punch(config(vec!["198.18.0.1:3478".to_owned()], http)).await else {
        panic!("the hole should not have been punched");
    };
    assert!(matches!(error, PunchError::NoStunServer(_)));
    let error = error.to_string();
    assert!(error.contains("keep this client out of the proxy"), "{error}");

    let stun = vec![stun_server(no_skew()).await];
    let Err(error) = Hole::punch(config(stun, "198.19.0.1".to_owned())).await else {
        panic!("the hole should not have been punched");
    };
    assert!(matches!(error, PunchError::KeepAlive(_)));
    let error = error.to_string();
    assert!(
        error.contains("answers for 198.19.0.1 with the made-up address 198.19.0.1"),
        "{error}"
    );
}

#[tokio::test]
async fn a_change_of_the_public_address_is_noticed() {
    let skew = no_skew();
    let stun = vec![stun_server(skew.clone()).await, stun_server(skew.clone()).await];
    let (http, _) = http_server(usize::MAX).await;

    let (_listener, hole) = Hole::punch(config(stun, http)).await.unwrap();
    let original = hole.public_addr();
    let unchanged = timeout(Duration::from_millis(500), hole.moved(original)).await;
    assert!(unchanged.is_err(), "the address did not change yet");

    skew.store(7, Ordering::Relaxed);
    let moved = timeout(Duration::from_secs(10), hole.moved(original)).await.unwrap().unwrap();
    assert_eq!(moved.port(), original.port() + 7);
    assert_eq!(hole.public_addr(), moved);
}

#[tokio::test]
async fn stun_servers_that_keep_it_waiting_do_not_hold_up_the_keepalive() {
    let silent = Arc::new(AtomicBool::new(false));
    let stun = vec![
        stun_server_until(no_skew(), silent.clone()).await,
        stun_server_until(no_skew(), silent.clone()).await,
    ];
    let (http, requests) = http_server(usize::MAX).await;

    let (_listener, hole) = Hole::punch(config(stun, http)).await.unwrap();
    silent.store(true, Ordering::Relaxed);
    // 每发 20 个请求复查一次地址。服务器让它等着（一台要等上 5 秒）的时候，请求照样按时发
    let kept_up = async {
        while requests.load(Ordering::Relaxed) < 100 {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(4), kept_up).await.unwrap();
    assert_eq!(hole.public_addr().port(), hole.local_port());
}

#[tokio::test]
async fn a_change_is_noticed_while_another_stun_server_keeps_it_waiting() {
    let (skew, silent) = (no_skew(), Arc::new(AtomicBool::new(false)));
    let stun = vec![
        stun_server(skew.clone()).await,
        stun_server_until(skew.clone(), silent.clone()).await,
    ];
    let (http, _) = http_server(usize::MAX).await;

    let (_listener, hole) = Hole::punch(config(stun, http)).await.unwrap();
    let original = hole.public_addr();
    silent.store(true, Ordering::Relaxed);
    skew.store(7, Ordering::Relaxed);

    // 去证实的那一问落在不答复的那台上，被放下了；下一拍接着证实，不从头问起
    let moved = timeout(Duration::from_secs(4), hole.moved(original)).await.unwrap().unwrap();
    assert_eq!(moved.port(), original.port() + 7);
}

#[tokio::test]
async fn the_keepalive_connection_is_made_again_when_the_server_closes_it() {
    let stun = vec![stun_server(no_skew()).await, stun_server(no_skew()).await];
    let (http, requests) = http_server(1).await;

    let (_listener, hole) = Hole::punch(config(stun, http)).await.unwrap();
    // 每条连接只答复一次：请求数能涨上去，说明从同一个端口重新连上了
    let reconnected = async {
        while requests.load(Ordering::Relaxed) < 4 {
            sleep(Duration::from_millis(10)).await;
        }
    };
    timeout(Duration::from_secs(10), reconnected).await.unwrap();
    assert_eq!(hole.public_addr().port(), hole.local_port());
}
