//! 本机连接数上限：总连接数和单地址连接数。上限运行中可以改，所以没设上限时座位也照数。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Instant;

use parking_lot::Mutex;
use tracing::warn;

use super::{Refusal, Sparing};
use crate::http::limits::LocalLimits;

#[derive(Default)]
pub(super) struct Seats {
    taken: Mutex<Taken>,
    full: Mutex<Sparing>,
    greedy: Mutex<Sparing>,
}

#[derive(Default)]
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
    /// 换上新的上限（0 是不限）：只管此后来的连接；已经坐下的比新的上限多也不赶，等它们自己走。
    pub(super) fn limit(&self, limits: &LocalLimits) {
        let or_unlimited = |limit| if limit == 0 { u64::MAX } else { limit };
        let mut taken = self.taken.lock();
        taken.limit = or_unlimited(limits.connections);
        taken.limit_per_address = or_unlimited(limits.connections_per_address);
    }

    pub(super) fn take(self: &Arc<Self>, ip: IpAddr, now: Instant) -> Result<Seat, Refusal> {
        let mut taken = self.taken.lock();
        if taken.total >= taken.limit {
            if let Some(more) = self.full.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections={} is reached.{more}",
                    taken.limit
                );
            }
            return Err(Refusal::Busy);
        }
        // 单地址上限至少为 1（0 已换成 u64::MAX），所以新插入的 0 不会触发拒绝，也不会残留。
        let limit = taken.limit_per_address;
        let held = taken.by_address.entry(ip).or_insert(0);
        if *held >= limit {
            if let Some(more) = self.greedy.lock().due(now) {
                warn!(
                    "Refusing a connection from {ip}: --limit-connections-per-address={limit} is reached for it.{more}"
                );
            }
            return Err(Refusal::Busy);
        }
        *held += 1;
        taken.total += 1;
        Ok(Seat { seats: self.clone(), ip })
    }
}

impl Drop for Seat {
    fn drop(&mut self) {
        let mut taken = self.seats.taken.lock();
        taken.total -= 1;
        // 坐着的地址一定在表里；走光了就从表里去掉。
        let held = taken.by_address.entry(self.ip).or_insert(1);
        *held -= 1;
        if *held == 0 {
            taken.by_address.remove(&self.ip);
        }
    }
}

#[cfg(test)]
mod tests {
    use hath_protocol::settings::Settings;

    use super::*;
    use crate::http::admission::tests::stranger;
    use crate::http::admission::{Gate, Peer};
    use crate::http::tests::Logs;

    fn taken(gate: &Gate) -> (u64, usize) {
        let taken = gate.seats.taken.lock();
        (taken.total, taken.by_address.len())
    }

    #[test]
    fn seats_follow_limits_as_they_change() {
        let (logs, _guard) = Logs::capture();
        let (mut settings, now) = (Settings::default(), Instant::now());
        settings.disable_flood_control = true;
        let gate = Gate::new(&LocalLimits::default());
        gate.open_to_all();
        let admit = |peer| gate.admit(peer, &settings, now);
        let (one, other) = (stranger("198.51.100.1"), stranger("198.51.100.2"));
        let server = Peer { rpc_server: true, ..one };
        let neighbour = Peer { local: true, ..stranger("192.168.1.2") };

        // 没设上限时座位也数着，之后设上了，已经在的连接算在里面；RPC 服务器和本地网络不占座位
        let mut held =
            Vec::from([one, one, one, other, server, neighbour].map(|p| admit(p).unwrap()));
        assert_eq!(taken(&gate), (4, 2));
        // 调到比已经坐下的少：不赶人，也不再放人，走到新的上限以下才放
        gate.limit(&LocalLimits { connections: 3, ..Default::default() });
        for _ in 0..2 {
            assert_eq!(admit(other).err(), Some(Refusal::Busy));
        }
        assert!(logs.has("--limit-connections=3 is reached."));
        assert!(admit(server).is_ok() && admit(neighbour).is_ok());
        held.truncate(2);
        held.push(admit(other).unwrap());
        // 换成只限单个地址：总数放开了，已经占了两个的那个地址进不来
        gate.limit(&LocalLimits { connections_per_address: 2, ..Default::default() });
        assert_eq!(admit(one).err(), Some(Refusal::Busy));
        assert!(logs.has("--limit-connections-per-address=2 is reached for it."));
        held.push(admit(other).unwrap());
        assert_eq!(taken(&gate), (4, 2));
        // 去掉上限立刻算数；走光以后表里不留
        gate.limit(&LocalLimits::default());
        held.extend((0..10).map(|_| admit(one).unwrap()));
        drop(held);
        assert_eq!(taken(&gate), (0, 0));
    }

    #[test]
    fn refused_seats_and_flood_control_leave_each_other_alone() {
        let (settings, now) = (Settings::default(), Instant::now());
        let gate = Gate::new(&LocalLimits { connections_per_address: 1, ..Default::default() });
        gate.open_to_all();
        let eager = stranger("198.51.100.1");
        // 座位不够的拒绝不算进防洪
        let seated = gate.admit(eager, &settings, now).unwrap();
        assert!((0..50).all(|_| gate.admit(eager, &settings, now).err() == Some(Refusal::Busy)));
        drop(seated);
        // 防洪拒绝时座位还回去
        let refusals: Vec<_> =
            (0..11).filter_map(|_| gate.admit(eager, &settings, now).err()).collect();
        assert_eq!(refusals, [Refusal::Flood, Refusal::Flood]);
        assert_eq!(taken(&gate), (0, 0));
    }
}
