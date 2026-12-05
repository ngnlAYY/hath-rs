//! `Forward` 的回环集成测试（使用共享模拟 NAT-PMP 网关与 UPnP 路由器）。

use std::net::Ipv4Addr;
use std::sync::atomic::Ordering;
use std::time::Duration;

use tokio::time::timeout;

use crate::nat::test_support::{MockGateway, MockRouter, argument, eventually, nobody};
use crate::nat::{Forward, ForwardConfig, Protocol};

const PORT: u16 = 4443;
const OUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);
const SLOW: Duration = Duration::from_secs(3600);
const FAST: Duration = Duration::from_millis(10);

fn config(
    gateway: std::net::SocketAddrV4,
    search: std::net::SocketAddrV4,
    renew_interval: Duration,
) -> ForwardConfig {
    ForwardConfig {
        protocol: Protocol::Tcp,
        port: PORT,
        natpmp_gateway: Some(gateway),
        upnp_search: Some(search),
        local_address: Ipv4Addr::UNSPECIFIED,
        interface: None,
        upnp_search_wait: Duration::from_millis(50),
        renew_interval,
    }
}

async fn established(cfg: ForwardConfig) -> Forward {
    let (forward, outcome) = Forward::open(cfg).await;
    outcome.unwrap();
    forward
}

#[tokio::test]
async fn natpmp_priority_udp_protocol_and_withdrawal() {
    let gateway = MockGateway::start(0, OUTER).await;
    let router = MockRouter::start(false, "203.0.113.7").await;

    let forward = established(config(gateway.address, router.search, SLOW)).await;
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800)]);
    forward.close().await;
    assert_eq!(gateway.requests(), [(PORT, PORT, 10_800), (PORT, 0, 0)]);
    assert_eq!(gateway.operations(), [2, 2]);
    assert_eq!(router.calls(), []);

    let udp =
        ForwardConfig { protocol: Protocol::Udp, ..config(gateway.address, router.search, SLOW) };
    established(udp.clone()).await.close().await;
    assert_eq!(gateway.operations(), [2, 2, 1, 1]);

    gateway.result.store(2, Ordering::Relaxed);
    established(udp).await.close().await;
    let protocols: Vec<_> = router
        .calls()
        .into_iter()
        .map(|(action, body)| (action, argument(&body, "NewProtocol").to_owned()))
        .collect();
    assert_eq!(
        protocols,
        [("AddPortMapping".into(), "UDP".into()), ("DeletePortMapping".into(), "UDP".into())]
    );
}

#[tokio::test]
async fn renewal_short_lease_and_recovery_after_failure() {
    let gateway = MockGateway::start(0, OUTER).await;
    let (_socket, search) = nobody().await;

    let forward = established(config(gateway.address, search, FAST)).await;
    eventually(&gateway.notify, || gateway.requests().len() >= 4).await;
    forward.close().await;
    let reqs = gateway.requests();
    let (withdrawal, renewals) = reqs.split_last().unwrap();
    assert!(renewals.iter().all(|&r| r == (PORT, PORT, 1)), "{renewals:?}");
    assert_eq!(*withdrawal, (PORT, 0, 0));

    // 网关只给 2 秒租期，须在 1 秒左右续租；续租给足后 1.5 秒内不再重问
    let gw2 = MockGateway::start(0, OUTER).await;
    gw2.longest.store(2, Ordering::Relaxed);
    let f2 = established(config(gw2.address, search, SLOW)).await;
    gw2.longest.store(u32::MAX, Ordering::Relaxed);
    eventually(&gw2.notify, || gw2.requests().len() >= 2).await;
    tokio::time::pause();
    tokio::time::advance(Duration::from_millis(1500)).await;
    f2.close().await;
    assert_eq!(gw2.requests(), [(PORT, PORT, 10_800), (PORT, PORT, 10_800), (PORT, 0, 0)]);
}

#[tokio::test]
async fn renewal_failure_recovery_and_drop_withdrawal() {
    let gateway = MockGateway::start(0, OUTER).await;
    let (_socket, search) = nobody().await;

    let forward = established(config(gateway.address, search, FAST)).await;
    gateway.result.store(2, Ordering::Relaxed);
    eventually(&gateway.notify, || gateway.requests().len() >= 3).await;
    gateway.result.store(0, Ordering::Relaxed);
    let at = gateway.requests().len();
    eventually(&gateway.notify, || gateway.requests().len() >= at + 2).await;
    forward.close().await;

    let gw2 = MockGateway::start(0, OUTER).await;
    drop(established(config(gw2.address, search, SLOW)).await);
    eventually(&gw2.notify, || gw2.requests().last() == Some(&(PORT, 0, 0))).await;
}

#[tokio::test]
async fn natpmp_zero_lease_and_mismatched_port_rejections() {
    let (_socket, search) = nobody().await;
    let gw_zero = MockGateway::start(0, OUTER).await;
    gw_zero.longest.store(0, Ordering::Relaxed);
    let (f, outcome) = Forward::open(config(gw_zero.address, search, SLOW)).await;
    assert!(outcome.unwrap_err().to_string().contains("granted the mapping for no time at all"));
    f.close().await;

    let gw_skew = MockGateway::start(1, OUTER).await;
    let (f2, outcome2) = Forward::open(config(gw_skew.address, search, SLOW)).await;
    assert!(outcome2.unwrap_err().to_string().contains("offered port 4444 instead"));
    assert_eq!(gw_skew.requests(), [(PORT, PORT, 10_800), (PORT, 0, 0)]);
    f2.close().await;
    assert_eq!(gw_skew.requests().len(), 2);
}

#[tokio::test]
async fn upnp_fallback_permanent_leases_and_close_failure() {
    let gateway = MockGateway::start(0, OUTER).await;
    gateway.result.store(2, Ordering::Relaxed);
    let router = MockRouter::start(false, "203.0.113.7").await;

    let forward = established(config(gateway.address, router.search, SLOW)).await;
    let calls = router.calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].0, "AddPortMapping");
    for (name, val) in [
        ("NewRemoteHost", ""),
        ("NewExternalPort", "4443"),
        ("NewProtocol", "TCP"),
        ("NewInternalPort", "4443"),
        ("NewInternalClient", "127.0.0.1"),
        ("NewEnabled", "1"),
        ("NewLeaseDuration", "10800"),
    ] {
        assert_eq!(argument(&calls[0].1, name), val, "{name}");
    }
    router.fail_delete.store(true, Ordering::Relaxed);
    forward.close().await;
    let calls = router.calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[1].0, "DeletePortMapping");

    let perm_router = MockRouter::start(true, "203.0.113.7").await;
    let perm_fwd = established(config(gateway.address, perm_router.search, FAST)).await;
    eventually(&perm_router.notify, || perm_router.leases().len() >= 4).await;
    perm_fwd.close().await;
    let leases = perm_router.leases();
    assert_eq!(leases[0], "1");
    assert!(leases[1..].iter().all(|l| l == "0"), "{leases:?}");
    assert_eq!(perm_router.calls().last().unwrap().0, "DeletePortMapping");
}

#[tokio::test]
async fn local_address_and_interface_binding() {
    let gateway = MockGateway::start(0, OUTER).await;
    let router = MockRouter::start(false, "203.0.113.7").await;
    let from = Ipv4Addr::new(127, 0, 0, 3);
    let cfg = ForwardConfig { local_address: from, ..config(gateway.address, router.search, SLOW) };

    established(cfg.clone()).await.close().await;
    assert_eq!(*gateway.askers.lock().unwrap(), [from, from]);

    gateway.result.store(2, Ordering::Relaxed);
    established(cfg).await.close().await;
    assert!(router.searchers.lock().unwrap().iter().all(|&s| s == from));
    assert_eq!(*router.visitors.lock().unwrap(), [from, from, from]);
    assert_eq!(argument(&router.calls()[0].1, "NewInternalClient"), "127.0.0.3");

    let gw2 = MockGateway::start(0, OUTER).await;
    let r2 = MockRouter::start(false, "203.0.113.7").await;
    let over =
        |iface| ForwardConfig { interface: Some(iface), ..config(gw2.address, r2.search, SLOW) };
    established(over("lo")).await.close().await;
    assert_eq!(gw2.requests().len(), 2);
    gw2.result.store(2, Ordering::Relaxed);
    established(over("lo")).await.close().await;
    assert_eq!(r2.calls().len(), 2);

    let heard = (gw2.requests().len(), r2.calls().len());
    let (_, outcome) = Forward::open(over("no-such-nic0")).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains("NAT-PMP: no answer from") && error.contains("UPnP: could not search"));
    assert_eq!(error.matches("No such device").count(), 2, "{error}");
    assert_eq!((gw2.requests().len(), r2.calls().len()), heard);
}

#[tokio::test]
async fn failover_between_protocols_and_retry_on_initial_refusal() {
    let gateway = MockGateway::start(0, OUTER).await;
    let router = MockRouter::start(false, "203.0.113.7").await;
    let forward = established(config(gateway.address, router.search, FAST)).await;
    assert_eq!(router.calls(), []);
    gateway.result.store(3, Ordering::Relaxed);
    eventually(&router.notify, || !router.calls().is_empty()).await;
    forward.close().await;
    assert_eq!(router.calls().last().unwrap().0, "DeletePortMapping");

    let gw2 = MockGateway::start(0, OUTER).await;
    gw2.result.store(2, Ordering::Relaxed);
    let (_sock, search) = nobody().await;
    let (f2, outcome) = Forward::open(config(gw2.address, search, FAST)).await;
    assert!(
        outcome.unwrap_err().to_string().contains("NAT-PMP: the gateway refused: not authorized")
    );
    gw2.result.store(0, Ordering::Relaxed);
    let asked = gw2.requests().len();
    eventually(&gw2.notify, || gw2.requests().len() >= asked + 2).await;
    f2.close().await;
    assert_eq!(gw2.requests().last(), Some(&(PORT, 0, 0)));
}

#[tokio::test(start_paused = true)]
async fn without_a_router_that_cooperates_both_reasons_are_given() {
    let (gateway_socket, gateway) = nobody().await;
    let (_socket, search) = nobody().await;

    let (_forward, outcome) = Forward::open(config(gateway, search, SLOW)).await;
    let error = outcome.unwrap_err().to_string();
    assert!(error.contains(&format!("NAT-PMP: no answer from {gateway}")), "{error}");
    assert!(error.contains("UPnP: no router answered the search"), "{error}");

    let mut sent = 0;
    let mut request = [0; 64];
    while timeout(Duration::from_millis(100), gateway_socket.recv_from(&mut request)).await.is_ok()
    {
        sent += 1;
    }
    assert_eq!(sent, 3);
}
