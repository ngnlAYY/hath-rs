//! `Hole` 的回环集成测试（使用共享模拟 STUN 与 HTTP 服务器）。

use std::net::{Ipv4Addr, SocketAddrV4};
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::timeout;

use crate::nat::test_support::{MockHttp, MockStun, dead_addr, eventually};
use crate::nat::{Hole, HoleConfig, PunchError};

fn config(stun_servers: Vec<String>, keepalive_host: String) -> HoleConfig {
    HoleConfig {
        local_address: Ipv4Addr::UNSPECIFIED,
        interface: None,
        local_port: 0,
        stun_servers,
        keepalive_host,
        keepalive_interval: Duration::from_millis(2),
        dscp: 0,
    }
}

#[tokio::test]
async fn connections_and_interface_binding() {
    let stun = vec![MockStun::start(None, 0).await.addr, MockStun::start(None, 0).await.addr];
    let http = MockHttp::start(usize::MAX).await;

    let (listener, hole) = Hole::punch(config(stun.clone(), http.addr.clone())).await.unwrap();
    let public = hole.public_addr();
    assert_eq!(public, SocketAddrV4::new(Ipv4Addr::LOCALHOST, hole.local_port()));
    assert_eq!(listener.local_addr().unwrap().port(), hole.local_port());
    assert!(http.requests.load(Ordering::Relaxed) >= 1);

    let mut client = TcpStream::connect(public).await.unwrap();
    let (mut accepted, peer) = listener.accept().await.unwrap();
    assert_eq!(peer, client.local_addr().unwrap());
    client.write_all(b"ping").await.unwrap();
    let mut received = [0; 4];
    accepted.read_exact(&mut received).await.unwrap();
    assert_eq!(&received, b"ping");

    let over =
        |iface| HoleConfig { interface: Some(iface), ..config(stun.clone(), http.addr.clone()) };
    Hole::punch(over("lo")).await.unwrap();
    let err = Hole::punch(over("no-such-nic0")).await.err().unwrap();
    assert!(matches!(err, PunchError::Listen(_)), "{err}");
}

#[tokio::test]
async fn punch_failures_and_fake_ip_rejection() {
    let s1 = MockStun::start(None, 0).await.addr;
    let s2 = MockStun::start(None, 1).await.addr;
    let http = MockHttp::start(usize::MAX).await;

    let err = Hole::punch(config(vec![s1.clone(), s2], http.addr.clone())).await.err().unwrap();
    assert!(matches!(err, PunchError::NotFullCone(a, b) if a != b));
    assert!(err.to_string().contains("not full cone"), "{err}");

    let nobody = dead_addr().await;
    for stun in [vec![nobody.clone(), s1.clone()], vec![s1.clone()], vec![s1.clone(); 2]] {
        let err = Hole::punch(config(stun, http.addr.clone())).await.err().unwrap();
        assert!(matches!(err, PunchError::OneStunServer(seen) if seen.ip().is_loopback()));
        let msg = err.to_string();
        assert!(
            msg.contains("only one STUN server answered") && msg.contains("--nat-stun-servers")
        );
    }

    for stun in [vec![nobody], Vec::new()] {
        let err = Hole::punch(config(stun, http.addr.clone())).await.err().unwrap();
        assert!(matches!(err, PunchError::NoStunServer(_)));
        assert!(err.to_string().contains("none of the STUN servers answered"));
    }

    let err = Hole::punch(config(vec!["198.18.0.1:3478".into()], http.addr)).await.err().unwrap();
    assert!(
        matches!(err, PunchError::NoStunServer(_))
            && err.to_string().contains("keep this client out of the proxy")
    );

    let err = Hole::punch(config(vec![s1], "198.19.0.1".into())).await.err().unwrap();
    assert!(
        matches!(err, PunchError::KeepAlive(_))
            && err.to_string().contains("made-up address 198.19.0.1")
    );
}

#[tokio::test]
async fn address_change_and_stun_silence_during_keeper() {
    let s1 = MockStun::start(None, 0).await;
    let s2 = MockStun::start(None, 0).await;
    let http = MockHttp::start(usize::MAX).await;

    let (_listener, hole) =
        Hole::punch(config(vec![s1.addr.clone(), s2.addr.clone()], http.addr.clone()))
            .await
            .unwrap();
    let original = hole.public_addr();
    // 至少完成一轮 20 拍 STUN 复查后再切端口，避免无意义等待
    eventually(&http.notify, || http.requests.load(Ordering::Relaxed) >= 22).await;
    assert_eq!(hole.public_addr(), original);

    s1.skew.store(7, Ordering::Relaxed);
    s2.skew.store(7, Ordering::Relaxed);
    let moved = timeout(Duration::from_secs(5), hole.moved(original)).await.unwrap().unwrap();
    assert_eq!(moved.port(), original.port() + 7);
    assert_eq!(hole.public_addr(), moved);

    // 一台沉默时，不阻塞心跳；另一台给出新地址时在后续节拍完成证实
    let s3 = MockStun::start(None, 0).await;
    let s4 = MockStun::start(None, 0).await;
    let h2 = MockHttp::start(usize::MAX).await;
    let (_l2, hole2) =
        Hole::punch(config(vec![s3.addr.clone(), s4.addr.clone()], h2.addr.clone())).await.unwrap();
    let orig2 = hole2.public_addr();
    s4.silent.store(true, Ordering::Relaxed);
    s3.skew.store(7, Ordering::Relaxed);
    s4.skew.store(7, Ordering::Relaxed);
    let moved2 = timeout(Duration::from_secs(5), hole2.moved(orig2)).await.unwrap().unwrap();
    assert_eq!(moved2.port(), orig2.port() + 7);

    s3.silent.store(true, Ordering::Relaxed);
    let base = h2.requests.load(Ordering::Relaxed);
    eventually(&h2.notify, || h2.requests.load(Ordering::Relaxed) >= base + 40).await;
    assert_eq!(hole2.public_addr(), moved2);
}

#[tokio::test]
async fn keepalive_reconnect_recovery_and_stun_check_errors() {
    let s1 = MockStun::start(None, 0).await;
    let s2 = MockStun::start(None, 0).await;
    let http = MockHttp::start(1).await;

    let mut cfg = config(vec![s1.addr.clone(), s2.addr.clone()], http.addr.clone());
    cfg.keepalive_interval = Duration::from_millis(10);
    let (_listener, hole) = Hole::punch(cfg).await.unwrap();
    eventually(&http.notify, || http.requests.load(Ordering::Relaxed) >= 4).await;
    assert_eq!(hole.public_addr().port(), hole.local_port());

    // 模拟心跳断连并恢复，同时覆盖 STUN 全部拒答与两台不一致的告警分支
    s1.refuse.store(true, Ordering::Relaxed);
    s2.refuse.store(true, Ordering::Relaxed);
    http.down.store(true, Ordering::Relaxed);
    eventually(&http.notify, || http.saw_down.load(Ordering::Relaxed)).await;
    let before = http.requests.load(Ordering::Relaxed);
    http.down.store(false, Ordering::Relaxed);
    eventually(&http.notify, || http.requests.load(Ordering::Relaxed) >= before + 2).await;

    s1.skew.store(3, Ordering::Relaxed);
    s2.skew.store(4, Ordering::Relaxed);
    s1.refuse.store(false, Ordering::Relaxed);
    s2.refuse.store(false, Ordering::Relaxed);
    let before2 = http.requests.load(Ordering::Relaxed);
    eventually(&http.notify, || http.requests.load(Ordering::Relaxed) >= before2 + 3).await;
    assert_eq!(hole.public_addr().port(), hole.local_port());
}
