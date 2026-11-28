//! 连接准入：对端属于哪一类，现在该不该接受它的新连接。对应官方 HTTPServer 的接受循环。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tracing::warn;

/// 防洪容忍的连接次数。
const FLOOD_LIMIT: u32 = 10;

/// 触发防洪后封禁的时长，也是一个地址多久不再连接就不用再记着它。
const FLOOD_BLOCK: Duration = Duration::from_secs(60);

/// 连接的对端。
#[derive(Debug, Clone, Copy)]
pub(crate) struct Peer {
    pub(crate) ip: IpAddr,
    /// 是 RPC 服务器：启动期间也能连进来，不受连接数和防洪的限制，可以下达 servercmd。
    pub(crate) rpc_server: bool,
    /// 在本地网络里，或者就是本客户端自己的公网地址：不受连接数、防洪和限速的限制。
    pub(crate) local: bool,
}

impl Peer {
    pub(crate) fn classify(ip: IpAddr, settings: &Settings) -> Self {
        let ip = ip.to_canonical();
        let own_address = settings
            .host
            .parse::<IpAddr>()
            .is_ok_and(|host| host.to_canonical() == ip);
        Self {
            ip,
            rpc_server: settings.is_rpc_server(ip),
            local: own_address || is_local(ip),
        }
    }
}

/// 回环、私有和链路本地地址，范围与官方客户端的 localNetworkPattern 相同。
fn is_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(ip) => ip.is_loopback() || ip.is_private() || ip.is_link_local(),
        IpAddr::V6(ip) => ip.is_loopback() || ip.is_unique_local(),
    }
}

/// 接受连接的闸门。
pub(crate) struct Gate {
    /// 启动流程走完之前只接受 RPC 服务器的连接。
    open_to_all: AtomicBool,
    /// 正在处理的连接数。
    connections: AtomicU64,
    flood: Mutex<FloodControl>,
}

/// 一条被接受的连接；丢弃时把它从连接数里减掉。
pub(crate) struct Ticket {
    gate: Arc<Gate>,
    /// 接受它的时候，连接数已经超过上限的八成。
    pub(crate) crowded: bool,
}

impl Gate {
    pub(crate) fn new() -> Arc<Self> {
        Arc::new(Self {
            open_to_all: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            flood: Mutex::default(),
        })
    }

    /// 启动流程走完了，从现在起接受所有人的连接。
    pub(crate) fn open_to_all(&self) {
        self.open_to_all.store(true, Ordering::Relaxed);
    }

    /// 正在处理的连接数。
    pub(crate) fn open_connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    /// 接受来自 peer 的新连接吗？不接受时是 None。
    pub(crate) fn admit(
        self: &Arc<Self>,
        peer: Peer,
        settings: &Settings,
        now: Instant,
    ) -> Option<Ticket> {
        let mut crowded = false;
        if !peer.rpc_server {
            if !self.open_to_all.load(Ordering::Relaxed) {
                warn!(
                    "Rejecting connection request from {} during startup.",
                    peer.ip
                );
                return None;
            }
            if !peer.local {
                let open = self.connections.load(Ordering::Relaxed);
                let limit = settings.max_connections();
                if open > limit {
                    warn!("Exceeded the maximum allowed number of incoming connections ({limit}).");
                    return None;
                }
                crowded = open.saturating_mul(5) > limit.saturating_mul(4);
                if !settings.disable_flood_control && !self.flood.lock().admit(peer.ip, now) {
                    return None;
                }
            }
        }
        self.connections.fetch_add(1, Ordering::Relaxed);
        Some(Ticket {
            gate: self.clone(),
            crowded,
        })
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 防洪：每个地址有一个计数，每来一条连接加一，距上次连接每过一整秒减一；
/// 超过十就把这个地址封上一分钟。
#[derive(Default)]
struct FloodControl {
    entries: HashMap<IpAddr, FloodEntry>,
    last_sweep: Option<Instant>,
}

struct FloodEntry {
    count: u32,
    last_connect: Instant,
    blocked_until: Option<Instant>,
}

impl FloodControl {
    /// 记下 ip 的一条新连接，返回是否放行。
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        self.sweep(now);
        let entry = self.entries.entry(ip).or_insert(FloodEntry {
            count: 0,
            last_connect: now,
            blocked_until: None,
        });
        if entry.blocked_until.is_some_and(|until| now < until) {
            return false;
        }
        let idle_seconds = now.duration_since(entry.last_connect).as_secs();
        let forgiven = u32::try_from(idle_seconds).unwrap_or(u32::MAX);
        entry.count = entry.count.saturating_sub(forgiven) + 1;
        entry.last_connect = now;
        if entry.count > FLOOD_LIMIT {
            warn!("Flood control activated for {ip} (blocking for 60 seconds)");
            entry.blocked_until = Some(now + FLOOD_BLOCK);
            return false;
        }
        true
    }

    /// 忘掉一分钟没有再连接的地址；每分钟最多清一次。封禁恰好也在这时到期。
    fn sweep(&mut self, now: Instant) {
        if self
            .last_sweep
            .is_some_and(|last| now.duration_since(last) < FLOOD_BLOCK)
        {
            return;
        }
        self.last_sweep = Some(now);
        self.entries
            .retain(|_, entry| now.duration_since(entry.last_connect) < FLOOD_BLOCK);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    /// 一个既不是 RPC 服务器、也不在本地网络里的对端。
    fn stranger(address: &str) -> Peer {
        Peer {
            ip: ip(address),
            rpc_server: false,
            local: false,
        }
    }

    #[test]
    fn local_addresses_match_the_official_pattern() {
        for local in [
            "127.0.0.1",
            "10.1.2.3",
            "192.168.0.9",
            "172.16.0.1",
            "172.31.255.255",
            "169.254.1.1",
            "::1",
            "fc00::1",
            "fd12:3456::1",
        ] {
            assert!(is_local(ip(local)), "{local}");
        }
        for remote in [
            "8.8.8.8",
            "11.0.0.1",
            "172.15.0.1",
            "172.32.0.1",
            "192.169.0.1",
            "2001:db8::1",
            "fe80::1",
        ] {
            assert!(!is_local(ip(remote)), "{remote}");
        }
    }

    #[test]
    fn peers_are_classified_by_the_settings() {
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "198.51.100.1").unwrap();
        settings.apply("host", "::ffff:203.0.113.7").unwrap();

        let server = Peer::classify(ip("::ffff:198.51.100.1"), &settings);
        assert_eq!(server.ip, ip("198.51.100.1"));
        assert!(server.rpc_server && !server.local);
        // 自己的公网地址：经路由器绕回来访问自己
        let own = Peer::classify(ip("203.0.113.7"), &settings);
        assert!(own.local && !own.rpc_server);
        let other = Peer::classify(ip("203.0.113.8"), &settings);
        assert!(!other.local && !other.rpc_server);
        let neighbour = Peer::classify(ip("192.168.1.2"), &settings);
        assert!(neighbour.local && !neighbour.rpc_server);
    }

    #[test]
    fn only_rpc_servers_get_in_during_startup() {
        let (gate, settings, now) = (Gate::new(), Settings::default(), Instant::now());
        let server = Peer {
            rpc_server: true,
            ..stranger("198.51.100.1")
        };
        let neighbour = Peer {
            local: true,
            ..stranger("192.168.1.2")
        };
        assert!(gate.admit(server, &settings, now).is_some());
        assert!(gate.admit(neighbour, &settings, now).is_none());
        assert!(
            gate.admit(stranger("203.0.113.8"), &settings, now)
                .is_none()
        );

        gate.open_to_all();
        assert!(gate.admit(neighbour, &settings, now).is_some());
        assert!(
            gate.admit(stranger("203.0.113.8"), &settings, now)
                .is_some()
        );
    }

    #[test]
    fn the_connection_limit_spares_local_peers_and_rpc_servers() {
        let (gate, now) = (Gate::new(), Instant::now());
        gate.open_to_all();
        let mut settings = Settings::default();
        settings.apply("max_connections", "5").unwrap();
        settings.apply("disable_flood_control", "true").unwrap();

        // 与官方一样，连接数“超过”上限才拒绝，所以能进来 6 条；第 6 条进来时已经过了八成
        let tickets: Vec<Ticket> = (0..6)
            .map(|_| gate.admit(stranger("203.0.113.8"), &settings, now).unwrap())
            .collect();
        let crowded: Vec<bool> = tickets.iter().map(|ticket| ticket.crowded).collect();
        assert_eq!(crowded, [false, false, false, false, false, true]);

        assert!(
            gate.admit(stranger("203.0.113.9"), &settings, now)
                .is_none()
        );
        let neighbour = Peer {
            local: true,
            ..stranger("192.168.1.2")
        };
        assert!(gate.admit(neighbour, &settings, now).is_some());
        let server = Peer {
            rpc_server: true,
            ..stranger("198.51.100.1")
        };
        assert!(gate.admit(server, &settings, now).is_some());

        drop(tickets);
        assert!(
            gate.admit(stranger("203.0.113.9"), &settings, now)
                .is_some()
        );
    }

    #[test]
    fn flooding_gets_an_address_blocked_for_a_minute() {
        let (gate, settings, start) = (Gate::new(), Settings::default(), Instant::now());
        gate.open_to_all();
        for _ in 0..10 {
            assert!(
                gate.admit(stranger("203.0.113.8"), &settings, start)
                    .is_some()
            );
        }
        assert!(
            gate.admit(stranger("203.0.113.8"), &settings, start)
                .is_none()
        );
        assert!(
            gate.admit(stranger("203.0.113.9"), &settings, start)
                .is_some()
        );

        let almost = start + Duration::from_secs(59);
        assert!(
            gate.admit(stranger("203.0.113.8"), &settings, almost)
                .is_none()
        );
        let over = start + Duration::from_secs(60);
        assert!(
            gate.admit(stranger("203.0.113.8"), &settings, over)
                .is_some()
        );
    }

    #[test]
    fn flood_control_forgives_one_connection_per_second() {
        let mut flood = FloodControl::default();
        let (address, start) = (ip("203.0.113.8"), Instant::now());
        for _ in 0..10 {
            assert!(flood.admit(address, start));
        }
        // 过了 3 秒，抵掉 3 次：还能再连 3 条
        let later = start + Duration::from_secs(3);
        for _ in 0..3 {
            assert!(flood.admit(address, later));
        }
        assert!(!flood.admit(address, later));
    }

    #[test]
    fn flood_control_forgets_idle_addresses() {
        let mut flood = FloodControl::default();
        let start = Instant::now();
        assert!(flood.admit(ip("203.0.113.8"), start));
        assert!(flood.admit(ip("203.0.113.9"), start + Duration::from_secs(61)));
        assert_eq!(flood.entries.len(), 1);
    }
}
