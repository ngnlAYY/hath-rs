//! `survey` 的回环集成测试（使用共享模拟 NAT-PMP、UPnP 与 STUN 服务器）。

use std::net::{Ipv4Addr, SocketAddrV4};
use std::time::Duration;

use crate::nat::test_support::{MockGateway, MockRouter, MockStun, dead_addr, nobody};
use crate::nat::{ForwardConfig, HoleConfig, survey};

const OUTER: Ipv4Addr = Ipv4Addr::new(203, 0, 113, 7);

fn forward(gateway: SocketAddrV4, search: SocketAddrV4) -> ForwardConfig {
    ForwardConfig {
        natpmp_gateway: Some(gateway),
        upnp_search: Some(search),
        upnp_search_wait: Duration::from_millis(50),
        ..ForwardConfig::default()
    }
}

fn hole(stun_servers: Vec<String>) -> HoleConfig {
    HoleConfig { stun_servers, ..HoleConfig::default() }
}

#[tokio::test]
async fn every_way_in_is_looked_at_and_nothing_is_changed() {
    let gateway = MockGateway::start(0, OUTER).await;
    let router = MockRouter::start(false, "203.0.113.7").await;
    let stun = vec![
        MockStun::start(Some(OUTER), 0).await.addr,
        MockStun::start(Some(OUTER), 0).await.addr,
        MockStun::start(Some(OUTER), 1).await.addr,
    ];

    let said = survey(&forward(gateway.address, router.search), &hole(stun)).await.to_string();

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

    assert_eq!(*gateway.raw.lock().unwrap(), [[0, 0]]);
    assert_eq!(
        router.calls().into_iter().map(|(a, _)| a).collect::<Vec<_>>(),
        ["GetExternalIPAddress"]
    );
}

#[tokio::test]
async fn failing_routers_and_partial_or_missing_stun_servers() {
    let (_gw, gateway) = nobody().await;
    let (_rt, search) = nobody().await;
    let (dead, s1, s2) = (
        dead_addr().await,
        MockStun::start(Some(OUTER), 0).await.addr,
        MockStun::start(Some(OUTER), 1).await.addr,
    );

    let said = survey(&forward(gateway, search), &hole(vec![dead.clone(), s1.clone(), s2]))
        .await
        .to_string();
    assert!(said.contains(&format!("NAT-PMP\n  no: no answer from {gateway}: ")), "{said}");
    assert!(said.contains("UPnP\n  no: no router answered the search\n"), "{said}");
    assert!(said.contains("  one server sees this machine at 203.0.113.7:"), "{said}");
    assert!(!said.contains("did not answer"), "{said}");
    assert!(said.contains("  --nat-forward: no. ") && said.contains("  --nat-punch: no. "));

    let router = MockRouter::start(false, "0.0.0.0").await;
    let said2 =
        survey(&forward(gateway, router.search), &hole(vec![dead.clone()])).await.to_string();
    assert!(
        said2.contains("its outer address is not known: the router has no outer address to tell\n"),
        "{said2}"
    );
    assert!(
        said2.contains("  no server answered\n  the last one that did not answer: 127.0.0.1:"),
        "{said2}"
    );
    assert!(
        said2.contains("  --nat-forward: likely. ")
            && said2.contains("  --nat-punch: cannot tell. ")
    );
    assert_eq!(
        router.calls().into_iter().map(|(a, _)| a).collect::<Vec<_>>(),
        ["GetExternalIPAddress"]
    );

    let said3 = survey(&forward(gateway, search), &hole(vec![s1, dead])).await.to_string();
    assert!(
        said3.contains("  only one server answered; it sees this machine at 203.0.113.7:"),
        "{said3}"
    );
    assert!(said3.contains("  the last one that did not answer: 127.0.0.1:"), "{said3}");
}
