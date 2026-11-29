//! 本机自己定的连接数上限：一共多少条，同一个地址多少条。与服务器那一套各算各的：满了就回绝，
//! 不向服务器报信。

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use tracing::warn;

use super::{Refusal, Sparing, more};
use crate::limits::LocalLimits;

/// 本机定了上限的那些位置。
pub(super) struct Seats {
    /// 一共这么多个；没有定的话是 u64::MAX。
    total: u64,
    /// 一个地址最多占这么多个；没有定的话是 u64::MAX。
    per_address: u64,
    taken: Mutex<Taken>,
    /// 位置都占满了的那句告警。
    full: Mutex<Sparing>,
    /// 一个地址占够了它那一份的那句告警。
    greedy: Mutex<Sparing>,
}

/// 眼下占着的位置。
#[derive(Default)]
struct Taken {
    total: u64,
    /// 只记着眼下有连接的地址。
    by_address: HashMap<IpAddr, u64>,
}

/// 占着的一个位置；丢弃时还回去。
pub(super) struct Seat {
    seats: Arc<Seats>,
    ip: IpAddr,
}

impl Seats {
    /// 两个上限都没有定的话是 None：没有账要记。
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

    /// 给 ip 来的新连接占一个位置；没有位置了就回绝。
    pub(super) fn take(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Seat, Refusal> {
        let mut taken = self.taken.lock();
        if taken.total >= self.total {
            if let Some(unsaid) = self.full.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: {} are open, as many as --limit-connections allows.{}",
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
                    "Refusing a connection from {ip}: it has {} open, as many as --limit-connections-per-address allows.{}",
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
        if let Entry::Occupied(mut held) = taken.by_address.entry(self.ip) {
            *held.get_mut() -= 1;
            if *held.get() == 0 {
                held.remove();
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;
    use crate::admission::{Gate, Peer};

    fn stranger(address: &str) -> Peer {
        Peer { ip: address.parse().unwrap(), rpc_server: false, local: false }
    }

    /// 对所有人开着的闸门，本机的上限是 limits。
    fn gate(limits: LocalLimits) -> Arc<Gate> {
        let gate = Gate::new(&limits);
        gate.open_to_all();
        gate
    }

    /// 眼下占着的位置：一共多少个，分在多少个地址上。
    fn taken(gate: &Gate) -> (u64, usize) {
        let taken = gate.seats.as_ref().unwrap().taken.lock();
        (taken.total, taken.by_address.len())
    }

    #[test]
    fn no_more_connections_are_open_at_a_time_than_this_machine_allows() {
        let gate = gate(LocalLimits { connections: 2, ..LocalLimits::default() });
        let (settings, now) = (Settings::default(), Instant::now());

        let first = gate.admit(stranger("198.51.100.1"), &settings, now).unwrap();
        let _second = gate.admit(stranger("198.51.100.2"), &settings, now).unwrap();
        assert_eq!(gate.admit(stranger("198.51.100.3"), &settings, now).err(), Some(Refusal::Busy));
        assert_eq!(taken(&gate), (2, 2));

        // 走了一条，就又进得来一条
        drop(first);
        assert!(gate.admit(stranger("198.51.100.3"), &settings, now).is_ok());
        assert_eq!(taken(&gate), (1, 1));
    }

    #[test]
    fn one_address_has_only_so_many_connections_open_at_a_time() {
        let gate = gate(LocalLimits { connections_per_address: 2, ..LocalLimits::default() });
        let (settings, now) = (Settings::default(), Instant::now());
        let greedy = stranger("198.51.100.1");

        let first = gate.admit(greedy, &settings, now).unwrap();
        let second = gate.admit(greedy, &settings, now).unwrap();
        assert_eq!(gate.admit(greedy, &settings, now).err(), Some(Refusal::Busy));
        // 别的地址不受它连累
        let other = gate.admit(stranger("198.51.100.2"), &settings, now).unwrap();

        drop(first);
        let third = gate.admit(greedy, &settings, now).unwrap();
        assert_eq!(taken(&gate), (3, 2));

        // 都走了以后，哪个地址也不用再记着
        drop((second, third, other));
        assert_eq!(taken(&gate), (0, 0));
    }

    #[test]
    fn the_server_and_the_local_network_take_no_seats() {
        let gate = gate(LocalLimits {
            connections: 1,
            connections_per_address: 1,
            upload: 0,
            upload_per_connection: 0,
        });
        let (settings, now) = (Settings::default(), Instant::now());
        let server = Peer { rpc_server: true, ..stranger("198.51.100.1") };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };

        let _held: Vec<_> = [server, neighbour, server, neighbour]
            .map(|peer| gate.admit(peer, &settings, now).unwrap())
            .into();
        assert_eq!(taken(&gate), (0, 0));
        assert!(gate.admit(stranger("198.51.100.2"), &settings, now).is_ok());
    }

    #[test]
    fn a_connection_turned_away_for_want_of_a_seat_does_not_count_as_flooding() {
        let gate = gate(LocalLimits { connections_per_address: 1, ..LocalLimits::default() });
        let (settings, now) = (Settings::default(), Instant::now());
        let eager = stranger("198.51.100.1");

        let held = gate.admit(eager, &settings, now).unwrap();
        for _ in 0..50 {
            assert_eq!(gate.admit(eager, &settings, now).err(), Some(Refusal::Busy));
        }
        drop(held);
        assert!(gate.admit(eager, &settings, now).is_ok());
    }

    #[test]
    fn a_connection_the_flood_control_turns_away_gives_its_seat_back() {
        let gate = gate(LocalLimits { connections: 100, ..LocalLimits::default() });
        let (settings, now) = (Settings::default(), Instant::now());
        let eager = stranger("198.51.100.1");

        let refusals: Vec<_> =
            (0..12).filter_map(|_| gate.admit(eager, &settings, now).err()).collect();
        assert_eq!(refusals, [Refusal::Flood, Refusal::Flood]);
        assert_eq!(taken(&gate), (0, 0));
    }

    #[test]
    fn the_limit_the_server_sets_holds_as_before() {
        let gate = gate(LocalLimits { connections: 100, ..LocalLimits::default() });
        let now = Instant::now();
        let mut settings = Settings::default();
        settings.apply("max_connections", "2").unwrap();
        settings.apply("disable_flood_control", "true").unwrap();

        // 服务器那一套是超过了才回绝：上限是 2 的话，第四条进不来
        let _held: Vec<_> =
            (0..3).map(|_| gate.admit(stranger("198.51.100.1"), &settings, now).unwrap()).collect();
        assert_eq!(gate.admit(stranger("198.51.100.1"), &settings, now).err(), Some(Refusal::Busy));
        assert_eq!(taken(&gate), (3, 1));
    }

    #[test]
    fn a_gate_without_limits_of_its_own_keeps_no_seats() {
        assert!(Gate::new(&LocalLimits::default()).seats.is_none());
        let speed_only =
            LocalLimits { upload: 1, upload_per_connection: 1, ..LocalLimits::default() };
        assert!(Gate::new(&speed_only).seats.is_none());
    }
}
