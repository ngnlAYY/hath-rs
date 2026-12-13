//! 连接准入：对端分类、全局连接上限与防洪控制。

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
use crate::http::limits::LocalLimits;

const FLOOD_LIMIT: u32 = 10;
const FLOOD_BLOCK: Duration = Duration::from_secs(60);
const WARNING_INTERVAL: Duration = Duration::from_secs(10);

#[derive(Debug, Clone, Copy)]
pub(crate) struct Peer {
    pub(crate) ip: IpAddr,
    pub(crate) rpc_server: bool,
    pub(crate) local: bool,
}

impl Peer {
    pub(crate) fn classify(ip: IpAddr, settings: &Settings) -> Self {
        let IpAddr::V4(v4) = ip else {
            return Self { ip, rpc_server: false, local: false };
        };
        let local = settings.host_address() == Some(v4) || is_local(v4);
        Self { ip, rpc_server: settings.is_rpc_server(v4), local }
    }

    pub(crate) fn on_own_network(self) -> bool {
        matches!(self.ip, IpAddr::V4(ip) if is_local(ip))
    }

    pub(crate) fn limited(self) -> bool {
        !self.rpc_server && !self.local
    }
}

fn is_local(ip: Ipv4Addr) -> bool {
    ip.is_loopback() || ip.is_private() || ip.is_link_local()
}

#[derive(Default)]
pub(crate) struct Gate {
    open_to_all: AtomicBool,
    connections: AtomicU64,
    flood: Mutex<FloodControl>,
    early: Mutex<Sparing>,
    crowded: Mutex<Sparing>,
    seats: Arc<Seats>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refusal {
    Busy,
    Flood,
}

pub(crate) struct Ticket {
    gate: Arc<Gate>,
    pub(crate) crowded: bool,
    _seat: Option<Seat>,
}

impl Gate {
    pub(crate) fn new(limits: &LocalLimits) -> Arc<Self> {
        let gate = Arc::new(Self::default());
        gate.limit(limits);
        gate
    }

    pub(crate) fn open_to_all(&self) {
        self.open_to_all.store(true, Ordering::Relaxed);
    }

    /// 换上新的本机连接数上限，见 [`Seats::limit`]。
    pub(crate) fn limit(&self, limits: &LocalLimits) {
        self.seats.limit(limits);
    }

    pub(crate) fn open_connections(&self) -> u64 {
        self.connections.load(Ordering::Relaxed)
    }

    pub(crate) fn admit(
        self: &Arc<Self>,
        peer: Peer,
        settings: &Settings,
        now: Instant,
    ) -> Result<Ticket, Refusal> {
        let (mut crowded, mut seat) = (false, None);
        if !peer.rpc_server {
            if !self.open_to_all.load(Ordering::Relaxed) {
                if let Some(more) = self.early.lock().due(now) {
                    warn!("Rejecting connection request from {} during startup.{more}", peer.ip);
                }
                return Err(Refusal::Busy);
            }
            if !peer.local {
                let open = self.connections.load(Ordering::Relaxed);
                let limit = settings.max_connections();
                if open > limit {
                    if let Some(more) = self.crowded.lock().due(now) {
                        warn!(
                            "Exceeded the maximum allowed number of incoming connections ({limit}).{more}"
                        );
                    }
                    return Err(Refusal::Busy);
                }
                crowded = open.saturating_mul(5) > limit.saturating_mul(4);
                seat = Some(self.seats.take(peer.ip, now)?);
                if !settings.disable_flood_control && !self.flood.lock().admit(peer.ip, now) {
                    return Err(Refusal::Flood);
                }
            }
        }
        self.connections.fetch_add(1, Ordering::Relaxed);
        Ok(Ticket { gate: self.clone(), crowded, _seat: seat })
    }

    pub(crate) fn shuts_out(&self, peer: Peer, settings: &Settings, now: Instant) -> bool {
        let flooding = || !settings.disable_flood_control && self.flood.lock().blocks(peer.ip, now);
        !peer.rpc_server
            && (!self.open_to_all.load(Ordering::Relaxed) || (!peer.local && flooding()))
    }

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

/// 同一种警告每 WARNING_INTERVAL 最多说一次。
#[derive(Default)]
struct Sparing {
    last: Option<Instant>,
    unsaid: u64,
}

impl Sparing {
    /// 该说的时候给出附在警告末尾的话（上次以来压下了几条）；不到时候就记上一条，返回 None。
    fn due(&mut self, now: Instant) -> Option<String> {
        if self.last.is_some_and(|last| now.duration_since(last) < WARNING_INTERVAL) {
            self.unsaid += 1;
            return None;
        }
        self.last = Some(now);
        Some(match mem::take(&mut self.unsaid) {
            0 => String::new(),
            unsaid => {
                format!(" {unsaid} more like it went unreported since the last such message.")
            }
        })
    }
}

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
    fn admit(&mut self, ip: IpAddr, now: Instant) -> bool {
        if self.last_sweep.is_none_or(|last| now.duration_since(last) >= FLOOD_BLOCK) {
            self.last_sweep = Some(now);
            self.entries.retain(|_, entry| now.duration_since(entry.last_connect) < FLOOD_BLOCK);
        }
        let fresh = FloodEntry { count: 0, last_connect: now, blocked_until: None };
        let entry = self.entries.entry(ip).or_insert(fresh);
        if entry.blocked_until.is_some_and(|until| now < until) {
            return false;
        }
        let forgiven =
            u32::try_from(now.duration_since(entry.last_connect).as_secs()).unwrap_or(u32::MAX);
        entry.count = entry.count.saturating_sub(forgiven) + 1;
        entry.last_connect = now;
        if entry.count > FLOOD_LIMIT {
            warn!("Flood control activated for {ip} (blocking for 60 seconds)");
            entry.blocked_until = Some(now + FLOOD_BLOCK);
            return false;
        }
        true
    }

    fn blocks(&self, ip: IpAddr, now: Instant) -> bool {
        self.entries
            .get(&ip)
            .is_some_and(|entry| entry.blocked_until.is_some_and(|until| now < until))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::http::tests::Logs;

    pub(super) fn stranger(address: &str) -> Peer {
        Peer { ip: address.parse().unwrap(), rpc_server: false, local: false }
    }

    #[test]
    fn peers_are_classified_by_address_and_settings() {
        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "198.51.100.1").unwrap();
        settings.apply("host", "::ffff:203.0.113.7").unwrap();
        for (address, rpc_server, local, own_network) in [
            ("198.51.100.1", true, false, false),
            ("203.0.113.7", false, true, false),
            ("203.0.113.8", false, false, false),
            ("127.0.0.1", false, true, true),
            ("10.1.2.3", false, true, true),
            ("172.31.255.255", false, true, true),
            ("169.254.1.1", false, true, true),
            ("172.32.0.1", false, false, false),
        ] {
            let peer = Peer::classify(address.parse().unwrap(), &settings);
            let classified = (peer.rpc_server, peer.local, peer.on_own_network());
            assert_eq!(classified, (rpc_server, local, own_network), "{address}");
        }
        // 关掉来源检查后每个 IPv4 地址都算 RPC 服务器，IPv6 地址仍然不算
        settings.disable_ip_origin_check = true;
        let beyond = Peer::classify("::1".parse().unwrap(), &settings);
        assert!(!beyond.local && !beyond.rpc_server && !beyond.on_own_network());
    }

    #[test]
    fn warnings_are_spared_for_ten_seconds() {
        let (mut warning, start) = (Sparing::default(), Instant::now());
        let more = " 2 more like it went unreported since the last such message.";
        for (after, said) in [(0, Some("")), (0, None), (9, None), (10, Some(more)), (11, None)] {
            assert_eq!(warning.due(start + Duration::from_secs(after)).as_deref(), said);
        }
    }

    #[test]
    fn startup_capacity_and_flood_control() {
        let (logs, _guard) = Logs::capture();
        let (gate, mut settings, start) =
            (Gate::new(&LocalLimits::default()), Settings::default(), Instant::now());
        let later = |seconds| start + Duration::from_secs(seconds);
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        let (visitor, other) = (stranger("203.0.113.8"), stranger("203.0.113.9"));

        // 启动期间只放 RPC 服务器进来
        for peer in [neighbour, visitor] {
            assert_eq!(gate.admit(peer, &settings, start).err(), Some(Refusal::Busy));
            assert!(gate.shuts_out(peer, &settings, start));
        }
        assert!(gate.admit(server, &settings, start).is_ok());
        assert!(!gate.shuts_out(server, &settings, start));
        assert!(logs.has("Rejecting connection request from 192.168.1.2 during startup."));

        // 开着的超过 max_connections 才拒绝，超过它的五分之四算拥挤；本地网络和 RPC 服务器不受限
        gate.open_to_all();
        settings.apply("max_connections", "5").unwrap();
        settings.disable_flood_control = true;
        let tickets: Vec<_> =
            (0..6).map(|_| gate.admit(visitor, &settings, start).unwrap()).collect();
        let crowded: Vec<_> = tickets.iter().map(|ticket| ticket.crowded).collect();
        assert_eq!(crowded, [false, false, false, false, false, true]);
        for _ in 0..2 {
            assert_eq!(gate.admit(other, &settings, start).err(), Some(Refusal::Busy));
        }
        assert!(gate.admit(neighbour, &settings, start).is_ok());
        assert!(gate.admit(server, &settings, start).is_ok());
        assert!(logs.has("Exceeded the maximum allowed number of incoming connections (5)."));
        drop(tickets);
        assert_eq!(gate.open_connections(), 0);

        // 防洪：一口气连进来超过十次就封六十秒，每过一秒原谅一次；只看连进来的，不看 shuts_out
        settings.disable_flood_control = false;
        assert!((0..20).all(|_| !gate.shuts_out(visitor, &settings, start)));
        assert!((0..10).all(|_| gate.admit(visitor, &settings, start).is_ok()));
        assert_eq!(gate.admit(visitor, &settings, start).err(), Some(Refusal::Flood));
        assert!(logs.has("Flood control activated for 203.0.113.8 (blocking for 60 seconds)"));
        assert!(gate.shuts_out(visitor, &settings, start));
        assert!(!gate.shuts_out(other, &settings, start));
        assert!(!gate.shuts_out(neighbour, &settings, start));
        assert!((0..10).all(|_| gate.admit(other, &settings, start).is_ok()));
        assert!((0..3).all(|_| gate.admit(other, &settings, later(3)).is_ok()));
        assert_eq!(gate.admit(other, &settings, later(3)).err(), Some(Refusal::Flood));
        settings.disable_flood_control = true;
        assert!(!gate.shuts_out(visitor, &settings, start));
        settings.disable_flood_control = false;
        assert_eq!(gate.admit(visitor, &settings, later(59)).err(), Some(Refusal::Flood));
        // 一分钟后解封，一分钟没再来的地址从表里清掉
        assert!(gate.admit(stranger("203.0.113.10"), &settings, later(60)).is_ok());
        assert_eq!(gate.flood.lock().entries.len(), 2);
        assert!(!gate.shuts_out(visitor, &settings, later(60)));
        assert!(gate.admit(visitor, &settings, later(60)).is_ok());
        // 先取了时刻、后拿到锁的那一个：比表项还早的时刻不在封锁期里
        let late = stranger("203.0.113.11");
        assert!(gate.admit(late, &settings, later(61)).is_ok());
        assert!(gate.admit(late, &settings, later(60)).is_ok());
        assert!(!gate.shuts_out(late, &settings, later(60)));
    }
}
