//! 连接准入：对端属于哪一类，现在该不该接受它的新连接。对应官方 HTTPServer 的接受循环。

mod seats;

use std::collections::HashMap;
use std::mem;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, Instant};

use hath_protocol::settings::Settings;
use parking_lot::Mutex;
use tracing::warn;

use self::seats::{Seat, Seats};
use crate::limits::LocalLimits;

/// 防洪容忍的连接次数。
const FLOOD_LIMIT: u32 = 10;

/// 触发防洪后封禁的时长，也是一个地址多久不再连接就不用再记着它。
const FLOOD_BLOCK: Duration = Duration::from_secs(60);

/// 被回绝的连接可以来得像洪水，一条记一句的话，头一个被冲垮的就是日志：同一种告警隔这么久
/// 才说一次，其间有多少次没有说，下一次一并报。
const WARNING_INTERVAL: Duration = Duration::from_secs(10);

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
        let (rpc_server, local) = match ip {
            IpAddr::V4(ip) => {
                let own_address = settings.host_address() == Some(ip);
                (settings.is_rpc_server(ip), own_address || is_local(ip))
            }
            // H@H 只走 IPv4：别的地址哪一类都不是
            IpAddr::V6(_) => (false, false),
        };
        Self { ip, rpc_server, local }
    }

    /// 是不是从本机或者本地网络来的。与 local 不同，本客户端自己的公网地址不算在内：在运营商的
    /// NAT 后面，那个地址是同别的用户共用的。
    pub(crate) fn on_own_network(self) -> bool {
        matches!(self.ip, IpAddr::V4(ip) if is_local(ip))
    }

    /// 本机自己定的限制管不管它：RPC 服务器和本地网络里的都不管。
    pub(crate) fn limited(self) -> bool {
        !self.rpc_server && !self.local
    }
}

/// 回环、私有和链路本地地址，范围与官方客户端的 localNetworkPattern 里 IPv4 的那些相同。
fn is_local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

/// 接受连接的闸门。
pub(crate) struct Gate {
    /// 启动流程走完之前只接受 RPC 服务器的连接。
    open_to_all: AtomicBool,
    /// 正在处理的连接数。
    connections: AtomicU64,
    flood: Mutex<FloodControl>,
    /// 启动期间回绝连接的那句告警。
    early: Mutex<Sparing>,
    /// 连接数超过上限的那句告警。
    crowded: Mutex<Sparing>,
    /// 本机自己定的连接数上限；没有定的话是 None。
    seats: Option<Arc<Seats>>,
}

/// 一条连接进不来的缘由。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    /// 还在启动，或者连接已经够多了。
    Busy,
    /// 这个地址连得太勤。
    Flood,
}

/// 一条被接受的连接；丢弃时把它从连接数里减掉。
pub(crate) struct Ticket {
    gate: Arc<Gate>,
    /// 接受它的时候，连接数已经超过上限的八成。
    pub(crate) crowded: bool,
    /// 本机定了连接数上限的话，它在那边占着的位置。
    _seat: Option<Seat>,
}

impl Gate {
    pub(crate) fn new(limits: &LocalLimits) -> Arc<Self> {
        Arc::new(Self {
            open_to_all: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            flood: Mutex::default(),
            early: Mutex::default(),
            crowded: Mutex::default(),
            seats: Seats::new(limits),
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

    /// 接受来自 peer 的新连接吗？
    pub(crate) fn admit(
        self: &Arc<Self>,
        peer: Peer,
        settings: &Settings,
        now: Instant,
    ) -> Result<Ticket, Refusal> {
        let (mut crowded, mut seat) = (false, None);
        if !peer.rpc_server {
            if !self.open_to_all.load(Ordering::Relaxed) {
                if let Some(unsaid) = self.early.lock().due(now) {
                    warn!(
                        "Rejecting connection request from {} during startup.{}",
                        peer.ip,
                        more(unsaid)
                    );
                }
                return Err(Refusal::Busy);
            }
            if !peer.local {
                let open = self.connections.load(Ordering::Relaxed);
                let limit = settings.max_connections();
                if open > limit {
                    if let Some(unsaid) = self.crowded.lock().due(now) {
                        warn!(
                            "Exceeded the maximum allowed number of incoming connections ({limit}).{}",
                            more(unsaid)
                        );
                    }
                    return Err(Refusal::Busy);
                }
                crowded = open.saturating_mul(5) > limit.saturating_mul(4);
                // 本机的上限排在防洪前面：因为它进不来的连接，不算这个地址连得太勤
                if let Some(seats) = &self.seats {
                    seat = Some(seats.take(peer.ip, now)?);
                }
                if !settings.disable_flood_control && !self.flood.lock().admit(peer.ip, now) {
                    return Err(Refusal::Flood);
                }
            }
        }
        let mut ticket = self.hold();
        ticket.crowded = crowded;
        ticket._seat = seat;
        Ok(ticket)
    }

    /// 现在连握手都不必同 peer 做吗？只看不记账。QUIC 那边在握手之前拿它挡一挡；握手过后，
    /// 每个请求还是要过 admit。
    pub(crate) fn shuts_out(&self, peer: Peer, settings: &Settings, now: Instant) -> bool {
        if peer.rpc_server {
            return false;
        }
        if !self.open_to_all.load(Ordering::Relaxed) {
            return true;
        }
        !peer.local && !settings.disable_flood_control && self.flood.lock().blocks(peer.ip, now)
    }

    /// 占一个连接数，不过闸。收尾中的 QUIC 连接用它：还在路上的数据送到之前，它得算作还开着。
    pub(crate) fn hold(self: &Arc<Self>) -> Ticket {
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ticket { gate: self.clone(), crowded: false, _seat: None }
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.gate.connections.fetch_sub(1, Ordering::Relaxed);
    }
}

/// 一种会被洪水般的连接反复触发的告警：上回是什么时候说的，之后又有多少次没有说。
#[derive(Default)]
struct Sparing {
    last: Option<Instant>,
    unsaid: u64,
}

impl Sparing {
    /// 这一回该不该说。该说的话，返回的是上回说过之后有多少次没有说。
    fn due(&mut self, now: Instant) -> Option<u64> {
        if self.last.is_some_and(|last| now.duration_since(last) < WARNING_INTERVAL) {
            self.unsaid += 1;
            return None;
        }
        self.last = Some(now);
        Some(mem::take(&mut self.unsaid))
    }
}

/// 接在告警后面的半句：这之前还有 unsaid 次同样的事没有说。没有就什么也不接。
fn more(unsaid: u64) -> String {
    match unsaid {
        0 => String::new(),
        _ => format!(" {unsaid} more like it went unreported since the last such message."),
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

    /// ip 眼下是不是被封着。
    fn blocks(&self, ip: IpAddr, now: Instant) -> bool {
        let blocked_until = self.entries.get(&ip).and_then(|entry| entry.blocked_until);
        blocked_until.is_some_and(|until| now < until)
    }

    /// 忘掉一分钟没有再连接的地址；每分钟最多清一次。封禁恰好也在这时到期。
    fn sweep(&mut self, now: Instant) {
        if self.last_sweep.is_some_and(|last| now.duration_since(last) < FLOOD_BLOCK) {
            return;
        }
        self.last_sweep = Some(now);
        self.entries.retain(|_, entry| now.duration_since(entry.last_connect) < FLOOD_BLOCK);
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
        Peer { ip: ip(address), rpc_server: false, local: false }
    }

    #[test]
    fn local_addresses_match_the_official_pattern() {
        for local in
            ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.0.1", "172.31.255.255", "169.254.1.1"]
        {
            assert!(is_local(local.parse().unwrap()), "{local}");
        }
        for remote in ["8.8.8.8", "11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1"] {
            assert!(!is_local(remote.parse().unwrap()), "{remote}");
        }
    }

    #[test]
    fn peers_are_classified_by_the_settings() {
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "198.51.100.1").unwrap();
        settings.apply("host", "::ffff:203.0.113.7").unwrap();

        let server = Peer::classify(ip("198.51.100.1"), &settings);
        assert!(server.rpc_server && !server.local);
        // 自己的公网地址：经路由器绕回来访问自己
        let own = Peer::classify(ip("203.0.113.7"), &settings);
        assert!(own.local && !own.rpc_server);
        let other = Peer::classify(ip("203.0.113.8"), &settings);
        assert!(!other.local && !other.rpc_server);
        let neighbour = Peer::classify(ip("192.168.1.2"), &settings);
        assert!(neighbour.local && !neighbour.rpc_server);
        // 自己的公网地址上也可能是共用它的外人，本地网络里的才是自己人
        assert!(
            neighbour.on_own_network()
                && Peer::classify(ip("127.0.0.1"), &settings).on_own_network()
        );
        assert!(!own.on_own_network() && !other.on_own_network() && !server.on_own_network());
        // H@H 只走 IPv4：别的地址哪一类都不是，说不查来路也一样
        settings.apply("disable-ip-origin-check", "true").unwrap();
        let beyond = Peer::classify(ip("::1"), &settings);
        assert!(!beyond.local && !beyond.rpc_server && !beyond.on_own_network());
    }

    #[test]
    fn a_warning_that_keeps_coming_is_said_once_in_a_while_and_counts_what_it_left_out() {
        let (mut warning, start) = (Sparing::default(), Instant::now());
        assert_eq!(warning.due(start), Some(0));
        assert_eq!(warning.due(start), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL - Duration::from_millis(1)), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL), Some(2));
        // 新的一段从说出来的这一回算起
        assert_eq!(warning.due(start + WARNING_INTERVAL + Duration::from_secs(1)), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL * 2), Some(1));

        assert_eq!(more(0), "");
        assert_eq!(more(2), " 2 more like it went unreported since the last such message.");
    }

    #[test]
    fn only_rpc_servers_get_in_during_startup() {
        let (gate, settings, now) =
            (Gate::new(&LocalLimits::default()), Settings::default(), Instant::now());
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        assert!(gate.admit(server, &settings, now).is_ok());
        assert_eq!(gate.admit(neighbour, &settings, now).err(), Some(Refusal::Busy));
        assert_eq!(gate.admit(stranger("203.0.113.8"), &settings, now).err(), Some(Refusal::Busy));

        gate.open_to_all();
        assert!(gate.admit(neighbour, &settings, now).is_ok());
        assert!(gate.admit(stranger("203.0.113.8"), &settings, now).is_ok());
    }

    #[test]
    fn the_connection_limit_spares_local_peers_and_rpc_servers() {
        let (gate, now) = (Gate::new(&LocalLimits::default()), Instant::now());
        gate.open_to_all();
        let mut settings = Settings::default();
        settings.apply("max_connections", "5").unwrap();
        settings.apply("disable_flood_control", "true").unwrap();

        // 与官方一样，连接数“超过”上限才拒绝，所以能进来 6 条；第 6 条进来时已经过了八成
        let tickets: Vec<Ticket> =
            (0..6).map(|_| gate.admit(stranger("203.0.113.8"), &settings, now).unwrap()).collect();
        let crowded: Vec<bool> = tickets.iter().map(|ticket| ticket.crowded).collect();
        assert_eq!(crowded, [false, false, false, false, false, true]);

        assert_eq!(gate.admit(stranger("203.0.113.9"), &settings, now).err(), Some(Refusal::Busy));
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        assert!(gate.admit(neighbour, &settings, now).is_ok());
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        assert!(gate.admit(server, &settings, now).is_ok());

        drop(tickets);
        assert!(gate.admit(stranger("203.0.113.9"), &settings, now).is_ok());
    }

    #[test]
    fn flooding_gets_an_address_blocked_for_a_minute() {
        let (gate, settings, start) =
            (Gate::new(&LocalLimits::default()), Settings::default(), Instant::now());
        gate.open_to_all();
        for _ in 0..10 {
            assert!(gate.admit(stranger("203.0.113.8"), &settings, start).is_ok());
        }
        assert_eq!(
            gate.admit(stranger("203.0.113.8"), &settings, start).err(),
            Some(Refusal::Flood)
        );
        assert!(gate.admit(stranger("203.0.113.9"), &settings, start).is_ok());

        let almost = start + Duration::from_secs(59);
        assert_eq!(
            gate.admit(stranger("203.0.113.8"), &settings, almost).err(),
            Some(Refusal::Flood)
        );
        let over = start + Duration::from_secs(60);
        assert!(gate.admit(stranger("203.0.113.8"), &settings, over).is_ok());
    }

    #[test]
    fn those_who_would_not_get_in_anyway_are_shut_out_before_the_handshake() {
        let (gate, settings, start) =
            (Gate::new(&LocalLimits::default()), Settings::default(), Instant::now());
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        // 还在启动
        assert!(!gate.shuts_out(server, &settings, start));
        assert!(gate.shuts_out(neighbour, &settings, start));
        assert!(gate.shuts_out(stranger("203.0.113.8"), &settings, start));

        gate.open_to_all();
        assert!(!gate.shuts_out(neighbour, &settings, start));
        // 光是看一看不记账：看多少遍都不会把人关在门外
        for _ in 0..20 {
            assert!(!gate.shuts_out(stranger("203.0.113.8"), &settings, start));
        }
        for _ in 0..11 {
            drop(gate.admit(stranger("203.0.113.8"), &settings, start));
        }
        assert!(gate.shuts_out(stranger("203.0.113.8"), &settings, start));
        assert!(!gate.shuts_out(stranger("203.0.113.9"), &settings, start));
        assert!(!gate.shuts_out(stranger("203.0.113.8"), &settings, start + FLOOD_BLOCK));

        let mut lenient = Settings::default();
        lenient.apply("disable_flood_control", "true").unwrap();
        assert!(!gate.shuts_out(stranger("203.0.113.8"), &lenient, start));
    }

    #[test]
    fn a_held_place_counts_as_a_connection_until_it_is_let_go() {
        let gate = Gate::new(&LocalLimits::default());
        // 还在启动也占得上：占位的不是新来的人
        let held = gate.hold();
        assert_eq!(gate.open_connections(), 1);
        drop(held);
        assert_eq!(gate.open_connections(), 0);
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
