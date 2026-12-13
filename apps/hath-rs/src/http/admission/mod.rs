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
        let (rpc_server, local) = match ip {
            IpAddr::V4(ip) => {
                let own_address = settings.host_address() == Some(ip);
                (settings.is_rpc_server(ip), own_address || is_local(ip))
            }
            IpAddr::V6(_) => (false, false),
        };
        Self { ip, rpc_server, local }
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
        Arc::new(Self {
            open_to_all: AtomicBool::new(false),
            connections: AtomicU64::new(0),
            flood: Mutex::default(),
            early: Mutex::default(),
            crowded: Mutex::default(),
            seats: Seats::new(limits),
        })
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
                seat = Some(self.seats.take(peer.ip, now)?);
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

    pub(crate) fn shuts_out(&self, peer: Peer, settings: &Settings, now: Instant) -> bool {
        if peer.rpc_server {
            return false;
        }
        if !self.open_to_all.load(Ordering::Relaxed) {
            return true;
        }
        !peer.local && !settings.disable_flood_control && self.flood.lock().blocks(peer.ip, now)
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

#[derive(Default)]
struct Sparing {
    last: Option<Instant>,
    unsaid: u64,
}

impl Sparing {
    fn due(&mut self, now: Instant) -> Option<u64> {
        if self.last.is_some_and(|last| now.duration_since(last) < WARNING_INTERVAL) {
            self.unsaid += 1;
            return None;
        }
        self.last = Some(now);
        Some(mem::take(&mut self.unsaid))
    }
}

fn more(unsaid: u64) -> String {
    match unsaid {
        0 => String::new(),
        _ => format!(" {unsaid} more like it went unreported since the last such message."),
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
        self.sweep(now);
        let entry = self.entries.entry(ip).or_insert(FloodEntry {
            count: 0,
            last_connect: now,
            blocked_until: None,
        });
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
        self.entries.get(&ip).and_then(|entry| entry.blocked_until).is_some_and(|until| now < until)
    }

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
    use std::fs::File;
    use std::io::{Read, Seek};

    use tracing::subscriber::DefaultGuard;

    use super::*;

    /// 把当前线程里的日志收进临时文件，供测试断言警告的文字。
    pub(super) struct Logs(File);

    impl Logs {
        pub(super) fn capture() -> (Self, DefaultGuard) {
            let file = tempfile::tempfile().unwrap();
            let writer = Arc::new(file.try_clone().unwrap());
            let subscriber =
                tracing_subscriber::fmt().with_writer(writer).with_ansi(false).finish();
            (Self(file), tracing::subscriber::set_default(subscriber))
        }

        pub(super) fn text(&self) -> String {
            let (mut file, mut text) = (&self.0, String::new());
            file.rewind().unwrap();
            file.read_to_string(&mut text).unwrap();
            text
        }
    }

    pub(super) fn refused(
        gate: &Arc<Gate>,
        peer: Peer,
        settings: &Settings,
        now: Instant,
    ) -> Option<Refusal> {
        gate.admit(peer, settings, now).err()
    }

    fn ip(address: &str) -> IpAddr {
        address.parse().unwrap()
    }

    fn stranger(address: &str) -> Peer {
        Peer { ip: ip(address), rpc_server: false, local: false }
    }

    #[test]
    fn peer_classification_and_local_addresses() {
        for local in
            ["127.0.0.1", "10.1.2.3", "192.168.0.9", "172.16.0.1", "172.31.255.255", "169.254.1.1"]
        {
            assert!(is_local(local.parse().unwrap()), "{local}");
        }
        for remote in ["8.8.8.8", "11.0.0.1", "172.15.0.1", "172.32.0.1", "192.169.0.1"] {
            assert!(!is_local(remote.parse().unwrap()), "{remote}");
        }

        let mut settings = Settings::default();
        settings.apply("rpc_server_ip", "198.51.100.1").unwrap();
        settings.apply("host", "::ffff:203.0.113.7").unwrap();

        for (addr, rpc, local, own_net) in [
            ("198.51.100.1", true, false, false),
            ("203.0.113.7", false, true, false),
            ("203.0.113.8", false, false, false),
            ("192.168.1.2", false, true, true),
            ("127.0.0.1", false, true, true),
        ] {
            let p = Peer::classify(ip(addr), &settings);
            assert_eq!(
                (p.rpc_server, p.local, p.on_own_network()),
                (rpc, local, own_net),
                "{addr}"
            );
        }
        settings.apply("disable-ip-origin-check", "true").unwrap();
        let beyond = Peer::classify(ip("::1"), &settings);
        assert!(!beyond.local && !beyond.rpc_server && !beyond.on_own_network());
    }

    #[test]
    fn sparing_warning_and_gate_startup_and_limits() {
        let (logs, _guard) = Logs::capture();
        let (mut warning, start) = (Sparing::default(), Instant::now());
        assert_eq!(warning.due(start), Some(0));
        assert_eq!(warning.due(start), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL - Duration::from_millis(1)), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL), Some(2));
        assert_eq!(warning.due(start + WARNING_INTERVAL + Duration::from_secs(1)), None);
        assert_eq!(warning.due(start + WARNING_INTERVAL * 2), Some(1));
        assert_eq!(more(0), "");
        assert_eq!(more(2), " 2 more like it went unreported since the last such message.");

        let gate = Gate::new(&LocalLimits::default());
        let held = gate.hold();
        assert_eq!(gate.open_connections(), 1);
        drop(held);
        assert_eq!(gate.open_connections(), 0);

        let mut settings = Settings::default();
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        assert!(gate.admit(server, &settings, start).is_ok());
        assert_eq!(refused(&gate, neighbour, &settings, start), Some(Refusal::Busy));
        assert_eq!(refused(&gate, stranger("203.0.113.8"), &settings, start), Some(Refusal::Busy));
        assert!(
            logs.text().contains("Rejecting connection request from 192.168.1.2 during startup.")
        );
        assert!(!gate.shuts_out(server, &settings, start));
        assert!(gate.shuts_out(neighbour, &settings, start));
        assert!(gate.shuts_out(stranger("203.0.113.8"), &settings, start));

        gate.open_to_all();
        assert!(gate.admit(neighbour, &settings, start).is_ok());
        assert!(gate.admit(stranger("203.0.113.8"), &settings, start).is_ok());

        settings.apply("max_connections", "5").unwrap();
        settings.apply("disable_flood_control", "true").unwrap();
        let tickets: Vec<Ticket> = (0..6)
            .map(|_| gate.admit(stranger("203.0.113.8"), &settings, start).unwrap())
            .collect();
        assert_eq!(
            tickets.iter().map(|t| t.crowded).collect::<Vec<_>>(),
            [false, false, false, false, false, true]
        );
        assert_eq!(refused(&gate, stranger("203.0.113.9"), &settings, start), Some(Refusal::Busy));
        assert!(gate.admit(neighbour, &settings, start).is_ok());
        assert!(gate.admit(server, &settings, start).is_ok());
        assert!(logs.text().contains("incoming connections (5)."));
        drop(tickets);
        assert!(gate.admit(stranger("203.0.113.9"), &settings, start).is_ok());
    }

    #[test]
    fn flood_control_and_shuts_out() {
        let (logs, _guard) = Logs::capture();
        let (gate, settings, start) =
            (Gate::new(&LocalLimits::default()), Settings::default(), Instant::now());
        gate.open_to_all();
        assert!(!gate.shuts_out(Peer { local: true, ..stranger("192.168.1.2") }, &settings, start));
        for _ in 0..20 {
            assert!(!gate.shuts_out(stranger("203.0.113.8"), &settings, start));
        }
        for _ in 0..10 {
            assert!(gate.admit(stranger("203.0.113.8"), &settings, start).is_ok());
        }
        assert_eq!(refused(&gate, stranger("203.0.113.8"), &settings, start), Some(Refusal::Flood));
        assert!(
            logs.text()
                .contains("Flood control activated for 203.0.113.8 (blocking for 60 seconds)")
        );
        assert!(gate.shuts_out(stranger("203.0.113.8"), &settings, start));
        assert!(!gate.shuts_out(stranger("203.0.113.9"), &settings, start));
        assert!(gate.admit(stranger("203.0.113.9"), &settings, start).is_ok());
        assert_eq!(
            refused(&gate, stranger("203.0.113.8"), &settings, start + Duration::from_secs(59)),
            Some(Refusal::Flood)
        );
        assert!(!gate.shuts_out(stranger("203.0.113.8"), &settings, start + FLOOD_BLOCK));
        assert!(gate.admit(stranger("203.0.113.8"), &settings, start + FLOOD_BLOCK).is_ok());

        let mut lenient = Settings::default();
        lenient.apply("disable_flood_control", "true").unwrap();
        for _ in 0..11 {
            drop(gate.admit(stranger("203.0.113.10"), &settings, start));
        }
        assert!(!gate.shuts_out(stranger("203.0.113.10"), &lenient, start));

        let mut flood = FloodControl::default();
        let addr = ip("203.0.113.8");
        for _ in 0..10 {
            assert!(flood.admit(addr, start));
        }
        let later = start + Duration::from_secs(3);
        for _ in 0..3 {
            assert!(flood.admit(addr, later));
        }
        assert!(!flood.admit(addr, later));
        assert!(flood.admit(ip("203.0.113.9"), later + Duration::from_secs(61)));
        assert_eq!(flood.entries.len(), 1);
    }
}
