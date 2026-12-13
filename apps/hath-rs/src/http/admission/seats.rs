//! 本机连接数上限：总连接数和单地址连接数。上限运行中可以改，所以没设上限时座位也照数。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use tracing::warn;

use super::{Refusal, Sparing, more};
use crate::http::limits::LocalLimits;

pub(super) struct Seats {
    taken: Mutex<Taken>,
    full: Mutex<Sparing>,
    greedy: Mutex<Sparing>,
}

struct Taken {
    limit: u64,
    limit_per_address: u64,
    total: u64,
    by_address: HashMap<IpAddr, u64>,
}

pub(super) struct Seat {
    seats: Arc<Seats>,
    ip: IpAddr,
}

impl Seats {
    pub(super) fn new(limits: &LocalLimits) -> Arc<Self> {
        let (limit, limit_per_address) = or_unlimited(limits);
        Arc::new(Self {
            taken: Mutex::new(Taken {
                limit,
                limit_per_address,
                total: 0,
                by_address: HashMap::new(),
            }),
            full: Mutex::default(),
            greedy: Mutex::default(),
        })
    }

    /// 换上新的上限：只管此后来的连接；已经坐下的比新的上限多也不赶，等它们自己走。
    pub(super) fn limit(&self, limits: &LocalLimits) {
        let mut taken = self.taken.lock();
        (taken.limit, taken.limit_per_address) = or_unlimited(limits);
    }

    pub(super) fn take(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Seat, Refusal> {
        let mut taken = self.taken.lock();
        if taken.total >= taken.limit {
            if let Some(unsaid) = self.full.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections={} is reached.{}",
                    taken.limit,
                    more(unsaid)
                );
            }
            return Err(Refusal::Busy);
        }
        // 单地址上限至少为 1（0 已换成 u64::MAX），所以新插入的 0 不会触发拒绝，也不会残留。
        let limit = taken.limit_per_address;
        let held = taken.by_address.entry(ip).or_insert(0);
        if *held >= limit {
            if let Some(unsaid) = self.greedy.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections-per-address={limit} is reached for it.{}",
                    more(unsaid)
                );
            }
            return Err(Refusal::Busy);
        }
        *held += 1;
        taken.total += 1;
        Ok(Seat { seats: self.clone(), ip })
    }
}

fn or_unlimited(limits: &LocalLimits) -> (u64, u64) {
    let or_unlimited = |limit| if limit == 0 { u64::MAX } else { limit };
    (or_unlimited(limits.connections), or_unlimited(limits.connections_per_address))
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut taken = self.seats.taken.lock();
        taken.total -= 1;
        if let Some(held) = taken.by_address.get_mut(&self.ip) {
            *held -= 1;
            if *held == 0 {
                taken.by_address.remove(&self.ip);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;
    use crate::http::admission::tests::{Logs, refused};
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
        let taken = gate.seats.taken.lock();
        (taken.total, taken.by_address.len())
    }

    #[test]
    fn total_and_per_address_limits_are_enforced() {
        let (logs, _guard) = Logs::capture();
        let (settings, now) = (Settings::default(), Instant::now());
        let gate_total = gate(LocalLimits { connections: 2, ..Default::default() });
        let first = gate_total.admit(stranger("198.51.100.1"), &settings, now).unwrap();
        let _second = gate_total.admit(stranger("198.51.100.2"), &settings, now).unwrap();
        assert_eq!(
            refused(&gate_total, stranger("198.51.100.3"), &settings, now),
            Some(Refusal::Busy)
        );
        assert!(logs.text().contains("--limit-connections=2 is reached."));
        assert_eq!(taken(&gate_total), (2, 2));
        drop(first);
        assert!(gate_total.admit(stranger("198.51.100.3"), &settings, now).is_ok());
        assert_eq!(taken(&gate_total), (1, 1));

        let gate_ip = gate(LocalLimits { connections_per_address: 2, ..Default::default() });
        let greedy = stranger("198.51.100.1");
        let first = gate_ip.admit(greedy, &settings, now).unwrap();
        let second = gate_ip.admit(greedy, &settings, now).unwrap();
        assert_eq!(refused(&gate_ip, greedy, &settings, now), Some(Refusal::Busy));
        let other = gate_ip.admit(stranger("198.51.100.2"), &settings, now).unwrap();
        drop(first);
        assert!(logs.text().contains("--limit-connections-per-address=2 is reached for it."));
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
            assert_eq!(refused(&g_one, eager, &settings, now), Some(Refusal::Busy));
        }
        drop(held);
        assert!(g_one.admit(eager, &settings, now).is_ok());

        let g_flood = gate(LocalLimits { connections: 100, ..Default::default() });
        let refusals: Vec<_> =
            (0..12).filter_map(|_| refused(&g_flood, eager, &settings, now)).collect();
        assert_eq!(refusals, [Refusal::Flood, Refusal::Flood]);
        assert_eq!(taken(&g_flood), (0, 0));

        let mut capped = Settings::default();
        capped.apply("max_connections", "2").unwrap();
        capped.apply("disable_flood_control", "true").unwrap();
        let _held: Vec<_> = (0..3).map(|_| g_flood.admit(eager, &capped, now).unwrap()).collect();
        assert_eq!(refused(&g_flood, eager, &capped, now), Some(Refusal::Busy));
        assert_eq!(taken(&g_flood), (3, 1));
    }

    #[test]
    fn limits_change_while_connections_are_held() {
        let (mut settings, now) = (Settings::default(), Instant::now());
        settings.apply("max_connections", "100").unwrap();
        settings.apply("disable_flood_control", "true").unwrap();
        let (one, other) = (stranger("198.51.100.1"), stranger("198.51.100.2"));

        // 没设上限时座位也数着：之后设上了，已经在的连接算在里面
        let g = gate(LocalLimits { upload: 1, upload_per_connection: 1, ..Default::default() });
        let mut held: Vec<_> = [one, one, one, other]
            .into_iter()
            .map(|p| g.admit(p, &settings, now).unwrap())
            .collect();
        assert_eq!(taken(&g), (4, 2));

        // 调到比已经坐下的少：不赶人，也不再放人，走到新的上限以下才放
        g.limit(&LocalLimits { connections: 3, ..Default::default() });
        assert_eq!(refused(&g, other, &settings, now), Some(Refusal::Busy));
        assert_eq!(taken(&g), (4, 2));
        held.truncate(2);
        held.push(g.admit(other, &settings, now).unwrap());
        assert_eq!(refused(&g, other, &settings, now), Some(Refusal::Busy));

        // 换成只限单个地址：总数放开了，已经占了两个的那个地址进不来
        g.limit(&LocalLimits { connections_per_address: 2, ..Default::default() });
        assert_eq!(refused(&g, one, &settings, now), Some(Refusal::Busy));
        held.push(g.admit(other, &settings, now).unwrap());
        assert_eq!(refused(&g, other, &settings, now), Some(Refusal::Busy));
        assert_eq!(taken(&g), (4, 2));

        // 调高、去掉都立刻算数
        g.limit(&LocalLimits { connections_per_address: 3, ..Default::default() });
        held.push(g.admit(one, &settings, now).unwrap());
        assert_eq!(refused(&g, one, &settings, now), Some(Refusal::Busy));
        g.limit(&LocalLimits::default());
        held.extend((0..10).map(|_| g.admit(one, &settings, now).unwrap()));
        assert_eq!(taken(&g), (15, 2));
        drop(held);
        assert_eq!(taken(&g), (0, 0));
    }
}
