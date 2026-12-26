//! CISCO-EIGRP-MIB. A VRF is a VPN there, so that all processes are shown.

use crate::dual::{Dest, From, Nbr};
use crate::engine::{Engine, Link};
use crate::packet::{AuthMode, Op, Packet};
use module_api::snmp::{index_of, trap, Trap, Value};
use proto_rt::cli::uptime;
use proto_rt::mib::Objects;
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::net::Ipv4Addr;
use std::time::Instant;

const MIB: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 449];
pub const ROOT: &[u32] = &[1, 3, 6, 1, 4, 1, 9, 9, 449, 1];
const IPV4: i32 = 1;

/// Packets of a process, by their kind: first sent, then received.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Traffic([[u32; 2]; 6]);

impl Traffic {
    pub fn count(&mut self, p: &Packet, received: bool) {
        let kind = match p.op {
            Op::Hello if p.ack != 0 => 4,
            Op::Hello => 0,
            Op::Update => 1,
            Op::Query => 2,
            Op::Reply => 3,
            Op::SiaQuery => 5,
            _ => return,
        };
        let c = &mut self.0[kind][received as usize];
        *c = c.wrapping_add(1);
    }
}

/// Packets of an interface.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct LinkTraffic {
    /// Sent: those that are to be acknowledged and the others, to the group and to one neighbor.
    pub sent: [[u32; 2]; 2],
    /// To one neighbor, although all were meant.
    pub exceptions: u32,
    pub again: u32,
    /// Received, but not in their turn.
    pub unexpected: u32,
}

fn gauge(n: impl TryInto<u32>) -> Value {
    Value::Gauge32(n.try_into().unwrap_or(u32::MAX))
}
fn counter(n: impl TryInto<u32>) -> Value {
    Value::Counter32(n.try_into().unwrap_or(u32::MAX))
}
fn bytes(a: Ipv4Addr) -> Value {
    Value::OctetString(a.octets().to_vec())
}
/// Type and address.
fn address(a: Option<Ipv4Addr>) -> [Value; 2] {
    match a {
        Some(a) => [IPV4.into(), bytes(a)],
        None => [0.into(), "".into()],
    }
}

impl Engine {
    fn index(&self) -> [u32; 2] {
        [self.vrf.0, self.asn as u32]
    }

    pub fn mib(&self, vrf: &str, now: Instant, o: &mut Objects) {
        let index = self.index();
        o.row(&[1, 1, 1], &index[..1], [(2, vrf.into())]);
        self.process(&index, o);
        for (p, d) in &self.table {
            self.destination(p, d, o);
        }
        for (h, (k, n)) in (0u32..).zip(&self.neighbors) {
            let since = if n.is_up() { uptime(now.saturating_duration_since(n.since)) } else { "00:00:00".into() };
            let [a, b, c, d] = n.version;
            let [kind, addr] = address(Some(k.1));
            let peer = [
                (2, kind),
                (3, addr),
                (4, (k.0 as i32).into()),
                (5, gauge(self.hold_left(*k, now).as_secs())),
                (6, since.as_str().into()),
                (7, gauge(n.srtt.map_or(0, |t| t.as_millis()))),
                (8, gauge(n.rto().as_millis())),
                (9, gauge(n.queued())),
                (10, gauge(n.last.map_or(0, |l| l.0))),
                (11, format!("{a}.{b}/{c}.{d}").as_str().into()),
                (12, counter(n.retransmits)),
                (13, gauge(n.retries())),
            ];
            o.row(&[4, 1, 1], &[index[0], index[1], h], peer);
        }
        for (i, l) in self.links.iter().filter(|l| l.1.running) {
            self.interface(*i, l, o);
        }
    }

    fn process(&self, index: &[u32], o: &mut Objects) {
        let entry = [2, 1, 1];
        o.row(&entry, index, [(2, gauge(self.neighbors.len()))]);
        let [hello, update, query, reply, ack, sia] = self.traffic.0;
        let kinds = (3..).step_by(2).zip([hello, update, query, reply, ack]).chain([(15, sia)]);
        for (at, [sent, received]) in kinds {
            o.row(&entry, index, [(at, Value::Counter32(sent)), (at + 1, Value::Counter32(received))]);
        }
        let head = self.table.values().map(|d| d.serial).min().unwrap_or(0);
        let missing: usize = self.table.values().filter_map(|d| d.active.as_ref()).map(|a| a.waiting.len()).sum();
        let rest = [
            // Packets are read one by one; there is no queue of ours.
            (13, gauge(0u32)),
            (14, counter(0u32)),
            (17, IPV4.into()),
            (18, bytes(self.id)),
            (19, counter(self.table.len())),
            (20, Value::Counter64(head)),
            (21, Value::Counter64(self.serial() + 1)),
            (22, gauge(missing)),
            (23, gauge(0u32)),
        ];
        o.row(&entry, index, rest);
    }

    fn topology_index(&self, p: &Prefix) -> Vec<u32> {
        [&self.index()[..], &[IPV4 as u32, 4], &index_of(p.addr()), &[p.len() as u32]].concat()
    }

    fn destination(&self, p: &Prefix, d: &Dest, o: &mut Objects) {
        let entry = [3, 1, 1];
        let index = self.topology_index(p);
        let stuck = d.active.as_ref().is_some_and(|a| !a.reminded.is_empty());
        let state = [
            (5, d.active.is_some().into()),
            (6, stuck.into()),
            (7, gauge(d.successors.len())),
            (8, gauge(d.feasible)),
            (17, Value::Counter64(d.feasible as u64)),
        ];
        o.row(&entry, &index, state);
        // There is room for one path only: the best.
        let nearest = || d.paths.iter().min_by_key(|p| p.1.distance).map(|p| *p.0);
        let Some(from) = d.successors.first().copied().or_else(nearest) else { return };
        let Some(path) = d.paths.get(&from) else { return };
        let external = path.route.external;
        let (kind, origin, next, name) = match from {
            From::Connected(i) => ("Connected", None, None, self.name(i)),
            From::Redistributed(_) => ("Redistributed", external.map(|e| e.router), None, ""),
            From::Summary => ("Summary", None, None, "Null0"),
            From::Neighbor(n) => {
                let hop = Some(path.route.nexthop).filter(|h| !h.is_unspecified()).unwrap_or(n.1);
                let kind = if external.is_some() { "External" } else { "Internal" };
                (kind, Some(external.map_or(n.1, |e| e.router)), Some(hop), self.name(n.0))
            }
        };
        let [origin_type, origin] = address(origin);
        let [next_type, next] = address(next);
        let best = [
            (9, kind.into()),
            (10, origin_type),
            (11, origin),
            (12, next_type),
            (13, next),
            (14, name.into()),
            (15, gauge(path.distance)),
            (16, gauge(path.reported)),
            (18, Value::Counter64(path.distance as u64)),
            (19, Value::Counter64(path.reported as u64)),
        ];
        o.row(&entry, &index, best);
    }

    fn interface(&self, i: u32, l: &Link, o: &mut Objects) {
        let entry = [5, 1, 1];
        let [vpn, asn] = self.index();
        let index = [vpn, asn, i];
        let t = self.link_traffic.get(&i).copied().unwrap_or_default();
        let peers = || self.neighbors.iter().filter(|n| n.0 .0 == i).map(|n| n.1);
        let times: Vec<u128> = peers().filter_map(|n| n.srtt).map(|t| t.as_millis()).collect();
        let srtt = times.iter().sum::<u128>() / times.len().max(1) as u128;
        let [reliable, unreliable] = t.sent;
        let row = [
            (3, gauge(peers().count())),
            (4, gauge(peers().map(|n| n.queued()).sum::<usize>())),
            // Those are sent at once, and nothing is paced.
            (5, gauge(0u32)),
            (6, gauge(srtt)),
            (7, gauge(0u32)),
            (8, gauge(0u32)),
            (9, gauge(0u32)),
            (10, gauge(peers().map(|n| n.queued_routes()).sum::<usize>())),
            (11, gauge(l.conf.hello)),
            (12, Value::Counter64(self.serial() + 1)),
            (13, counter(unreliable[0])),
            (14, counter(reliable[0])),
            (15, counter(unreliable[1])),
            (16, counter(reliable[1])),
            (17, counter(t.exceptions)),
            // We never use conditional receive, nor leave out acknowledgements.
            (18, counter(0u32)),
            (19, counter(0u32)),
            (20, counter(t.again)),
            (21, counter(t.unexpected)),
        ];
        o.row(&entry, &index, row);
        // There is no number for SHA-256.
        let mode = match l.mode {
            AuthMode::None => Some(1),
            AuthMode::Md5 => Some(2),
            AuthMode::Sha256 => None,
        };
        o.row(&entry, &index, mode.map(|m| (22, m.into())));
        let chain = l.conf.auth.get(&self.asn).and_then(|a| a.chain.as_deref());
        o.row(&entry, &index, [(23, chain.unwrap_or("").into())]);
    }

    // ---- Notifications

    fn notify(&self, number: u32, n: Nbr, more: Option<(Vec<u32>, Value)>) {
        // One that is not known has the number that it would get.
        let handle = self.neighbors.range(..n).count() as u32;
        let [vpn, asn] = self.index();
        let at = |c| [ROOT, &[4, 1, 1, c, vpn, asn, handle]].concat();
        let [kind, addr] = address(Some(n.1));
        let mut objects = vec![(at(2), kind), (at(3), addr)];
        objects.extend(more);
        trap(Trap { oid: [MIB, &[0, number]].concat(), objects });
    }
    pub(crate) fn notify_bad_auth(&self, n: Nbr) {
        self.notify(1, n, None);
    }
    pub(crate) fn notify_stuck(&self, p: &Prefix, n: Nbr) {
        let at = [ROOT, &[3, 1, 1, 6], &self.topology_index(p)].concat();
        self.notify(2, n, Some((at, true.into())));
    }
    /// Before it is forgotten.
    pub(crate) fn notify_down(&self, n: Nbr) {
        self.notify(3, n, None);
    }
}
