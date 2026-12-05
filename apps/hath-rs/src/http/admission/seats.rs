//! 本机连接数上限：总连接数和单地址连接数。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use tracing::warn;

use super::{Refusal, Sparing, more};
use crate::http::limits::LocalLimits;

pub(super) struct Seats {
    total: u64,
    per_address: u64,
    taken: Mutex<Taken>,
    full: Mutex<Sparing>,
    greedy: Mutex<Sparing>,
}

#[derive(Default)]
struct Taken {
    total: u64,
    by_address: HashMap<IpAddr, u64>,
}

pub(super) struct Seat {
    seats: Arc<Seats>,
    ip: IpAddr,
}

impl Seats {
    pub(super) fn new(limits: &LocalLimits) -> Option<Arc<Self>> {
        if limits.connections == 0 && limits.connections_per_address == 0 {
            return None;
        }
        let or_unlimited = |limit| if limit == 0 { u64::MAX } else { limit };
        Some(Arc::new(Self {
            total: or_unlimited(limits.connections),
            per_address: or_unlimited(limits.connections_per_address),
            taken: Mutex::default(),
            full: Mutex::default(),
            greedy: Mutex::default(),
        }))
    }

    pub(super) fn take(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Seat, Refusal> {
        let mut taken = self.taken.lock();
        if taken.total >= self.total {
            if let Some(unsaid) = self.full.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections={} is reached.{}",
                    self.total,
                    more(unsaid)
                );
            }
            return Err(Refusal::Busy);
        }
        let held = taken.by_address.get(&ip).copied().unwrap_or(0);
        if held >= self.per_address {
            if let Some(unsaid) = self.greedy.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections-per-address={} is reached for it.{}",
                    self.per_address,
                    more(unsaid)
                );
            }
            return Err(Refusal::Busy);
        }
        taken.total += 1;
        taken.by_address.insert(ip, held + 1);
        Ok(Seat { seats: self.clone(), ip })
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut taken = self.seats.taken.lock();
        taken.total -= 1;
        if let Some(held) = taken.by_address.get_mut(&self.ip) {
            if *held > 1 {
                *held -= 1;
            } else {
                taken.by_address.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;
    use crate::http::admission::{Gate, Peer};

    fn stranger(address: &str) -> Peer {
        Peer { ip: address.parse().unwrap(), rpc_server: false, local: false }
    }

    fn gate(limits: LocalLimits) -> Arc<Gate> {
        let gate = Gate::new(&limits);
        gate.open_to_all();
        gate
    }

    fn taken(gate: &Gate) -> (u64, usize) {
        let taken = gate.seats.as_ref().unwrap().taken.lock();
        (taken.total, taken.by_address.len())
    }

    #[test]
    fn total_and_per_address_limits_are_enforced() {
        let (settings, now) = (Settings::default(), Instant::now());
        let gate_total = gate(LocalLimits { connections: 2, ..Default::default() });
        let first = gate_total.admit(stranger("198.51.100.1"), &settings, now).unwrap();
        let _second = gate_total.admit(stranger("198.51.100.2"), &settings, now).unwrap();
        assert_eq!(
            gate_total.admit(stranger("198.51.100.3"), &settings, now).err(),
            Some(Refusal::Busy)
        );
        assert_eq!(taken(&gate_total), (2, 2));
        drop(first);
        assert!(gate_total.admit(stranger("198.51.100.3"), &settings, now).is_ok());
        assert_eq!(taken(&gate_total), (1, 1));

        let gate_ip = gate(LocalLimits { connections_per_address: 2, ..Default::default() });
        let greedy = stranger("198.51.100.1");
        let first = gate_ip.admit(greedy, &settings, now).unwrap();
        let second = gate_ip.admit(greedy, &settings, now).unwrap();
        assert_eq!(gate_ip.admit(greedy, &settings, now).err(), Some(Refusal::Busy));
        let other = gate_ip.admit(stranger("198.51.100.2"), &settings, now).unwrap();
        drop(first);
        let third = gate_ip.admit(greedy, &settings, now).unwrap();
        assert_eq!(taken(&gate_ip), (3, 2));
        drop((second, third, other));
        assert_eq!(taken(&gate_ip), (0, 0));
    }

    #[test]
    fn privileged_peers_flood_and_server_limit_interaction() {
        let (settings, now) = (Settings::default(), Instant::now());
        let g = gate(LocalLimits {
            connections: 1,
            connections_per_address: 1,
            upload: 0,
            upload_per_connection: 0,
        });
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };
        let _held =
            [server, neighbour, server, neighbour].map(|p| g.admit(p, &settings, now).unwrap());
        assert_eq!(taken(&g), (0, 0));
        assert!(g.admit(stranger("198.51.100.2"), &settings, now).is_ok());

        // 座位不足不计入防洪；防洪拒绝时会归还座位
        let eager = stranger("198.51.100.1");
        let g_one = gate(LocalLimits { connections_per_address: 1, ..Default::default() });
        let held = g_one.admit(eager, &settings, now).unwrap();
        for _ in 0..50 {
            assert_eq!(g_one.admit(eager, &settings, now).err(), Some(Refusal::Busy));
        }
        drop(held);
        assert!(g_one.admit(eager, &settings, now).is_ok());

        let g_flood = gate(LocalLimits { connections: 100, ..Default::default() });
        let refusals: Vec<_> =
            (0..12).filter_map(|_| g_flood.admit(eager, &settings, now).err()).collect();
        assert_eq!(refusals, [Refusal::Flood, Refusal::Flood]);
        assert_eq!(taken(&g_flood), (0, 0));

        let mut capped = Settings::default();
        capped.apply("max_connections", "2").unwrap();
        capped.apply("disable_flood_control", "true").unwrap();
        let _held: Vec<_> = (0..3).map(|_| g_flood.admit(eager, &capped, now).unwrap()).collect();
        assert_eq!(g_flood.admit(eager, &capped, now).err(), Some(Refusal::Busy));
        assert_eq!(taken(&g_flood), (3, 1));

        assert!(Gate::new(&LocalLimits::default()).seats.is_none());
        let speed_only = LocalLimits { upload: 1, upload_per_connection: 1, ..Default::default() };
        assert!(Gate::new(&speed_only).seats.is_none());
    }
}
