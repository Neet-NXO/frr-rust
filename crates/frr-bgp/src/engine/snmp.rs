//! SNMP: BGP4-MIB (RFC 4273), BGP4V2-MIB as FRR has it, and MPLS-L3VPN-STD-MIB
//! (RFC 4382), with the numbers and indexes of FRR.
//!
//! A request asks the engine for one object, so that nothing is copied while
//! nobody looks. Only the order of the routes is remembered for a while, because
//! the tables have none.

use super::*;
use crate::wire::{aspath, attr};
use module_api::snmp::{index_of, trap, Trap, Value};
use std::cell::RefCell;

const BGP4: &[u32] = &[1, 3, 6, 1, 2, 1, 15];
const BGP4V2: &[u32] = &[1, 3, 6, 1, 3, 5, 1];
const L3VPN: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 166, 11];

/// Prefixes in order. New ones are missing until the next walk begins.
type Order = Arc<Vec<Prefix>>;
/// Forgotten when nobody asked for so long.
const KEEP: Duration = Duration::from_secs(60);
/// A walk through a column that begins gets a new order after so long.
const RENEW: Duration = Duration::from_secs(10);

struct Remembered {
    made: Instant,
    used: Instant,
    order: Order,
}

#[derive(Default)]
pub(super) struct State {
    orders: RefCell<HashMap<(usize, Family), Remembered>>,
}

/// About a VRF with VPN routes. Its fields are a format: see `handover`.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct VrfStats {
    /// An interface is up. `None`: not looked at yet.
    active: Option<bool>,
    #[serde(with = "handover::time")]
    changed: Instant,
    pub added: u32,
    pub deleted: u32,
}

impl VrfStats {
    pub fn new() -> VrfStats {
        VrfStats { active: None, changed: Instant::now(), added: 0, deleted: 0 }
    }
}

type Index = Vec<u32>;
type Next = fn(&Engine, Option<&[u32]>) -> Option<Index>;
type Get = fn(&Engine, &[u32], u32) -> Option<Value>;

struct Table {
    root: &'static [u32],
    at: &'static [u32],
    columns: &'static [u32],
    next: Next,
    get: Get,
}

/// Scalars are a row with the index 0.
fn one(after: Option<&[u32]>) -> Option<Index> {
    after.is_none_or(<[u32]>::is_empty).then(|| vec![0])
}

/// In the order of their numbers, with the columns that they have.
const TABLES: &[Table] = &[
    Table { root: L3VPN, at: &[1, 1], columns: &[1, 2, 3, 4, 5, 6, 7], next: |_, a| one(a), get: Engine::vpn_scalar },
    Table { root: L3VPN, at: &[1, 2, 1, 1], columns: &[2, 4, 5], next: Engine::vpn_if_next, get: Engine::vpn_if },
    Table { root: L3VPN, at: &[1, 2, 2, 1], columns: &[2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15], next: Engine::vpn_vrf_next, get: Engine::vpn_vrf },
    Table { root: L3VPN, at: &[1, 2, 3, 1], columns: &[4, 5, 6, 7], next: Engine::vpn_rt_next, get: Engine::vpn_rt },
    Table { root: L3VPN, at: &[1, 3, 1, 1], columns: &[1, 2, 3], next: Engine::vpn_vrf_next, get: Engine::vpn_perf },
    Table {
        root: L3VPN,
        at: &[1, 4, 1, 1],
        columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18],
        next: Engine::vpn_route_next,
        get: Engine::vpn_route,
    },
    Table { root: BGP4, at: &[], columns: &[1, 2], next: |_, a| one(a), get: Engine::bgp4_scalar },
    Table {
        root: BGP4,
        at: &[3, 1],
        columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 23, 24],
        next: Engine::bgp4_peer_next,
        get: Engine::bgp4_peer,
    },
    Table { root: BGP4, at: &[], columns: &[4], next: |_, a| one(a), get: Engine::bgp4_scalar },
    Table { root: BGP4, at: &[6, 1], columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13], next: Engine::bgp4_path_next, get: Engine::bgp4_path },
    Table { root: BGP4V2, at: &[1, 2, 1], columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14], next: Engine::v2_peer_next, get: Engine::v2_peer },
    Table { root: BGP4V2, at: &[1, 3, 1], columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10], next: Engine::v2_peer_next, get: Engine::v2_errors },
    Table { root: BGP4V2, at: &[1, 4, 1], columns: &[1, 2], next: Engine::v2_peer_next, get: Engine::v2_times },
    Table {
        root: BGP4V2,
        at: &[1, 9, 1],
        columns: &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24],
        next: Engine::v2_path_next,
        get: Engine::v2_path,
    },
];

pub fn roots() -> Vec<Vec<u32>> {
    vec![L3VPN.into(), BGP4.into(), BGP4V2.into()]
}

/// The BGP4-MIB has 16 bits for the number of an AS. Longer ones are AS_TRANS (RFC 6793);
/// FRR makes negative numbers of some.
fn short_as(n: u32) -> Value {
    int(u16::try_from(n).unwrap_or(23456))
}
fn int(n: impl TryInto<i64>) -> Value {
    Value::Integer(n.try_into().unwrap_or(0) as i32)
}
fn counter(n: u64) -> Value {
    Value::Counter32(n as u32)
}
fn gauge(n: impl TryInto<u32>) -> Value {
    Value::Gauge32(n.try_into().unwrap_or(u32::MAX))
}
fn text(s: &str) -> Value {
    Value::OctetString(s.into())
}
/// IpAddress has no room for IPv6.
fn ip4(a: IpAddr) -> Value {
    Value::IpAddress(match a {
        IpAddr::V4(a) => a.octets(),
        IpAddr::V6(_) => [0; 4],
    })
}
fn octets(a: IpAddr) -> Value {
    Value::OctetString(match a {
        IpAddr::V4(a) => a.octets().into(),
        IpAddr::V6(a) => a.octets().into(),
    })
}
/// InetAddressType, and the address family.
fn kind(a: IpAddr) -> u32 {
    if a.is_ipv4() { 1 } else { 2 }
}
/// Type and address, as part of an index.
fn typed(a: IpAddr) -> Index {
    [vec![kind(a)], index_of(a)].concat()
}
fn ticks(since: Instant, t: Instant) -> Value {
    Value::TimeTicks((t.saturating_duration_since(since).as_millis() / 10) as u32)
}
fn bare(a: IpAddr) -> IpAddr {
    crate::scope::bare(a)
}

/// The first address of an index, and the rest.
fn address(i: &[u32], v6: bool) -> Option<(IpAddr, &[u32])> {
    let n = if v6 { 16 } else { 4 };
    let b: Vec<u8> = i.get(..n)?.iter().map(|x| u8::try_from(*x).ok()).collect::<Option<_>>()?;
    let a = if v6 { IpAddr::from(<[u8; 16]>::try_from(b).ok()?) } else { IpAddr::from(<[u8; 4]>::try_from(b).ok()?) };
    Some((a, &i[n..]))
}

/// Segments with numbers of two octets.
fn segments(p: &[u8]) -> Value {
    let mut o = vec![];
    aspath::encode_as2(p, &mut o);
    Value::OctetString(o)
}

/// Is `a` later than `after`?
fn later(a: &[u32], after: Option<&[u32]>) -> bool {
    after.is_none_or(|x| a > x)
}

impl Engine {
    /// The object with this number, or the first one after it.
    pub(super) fn mib(&self, oid: &[u32], next: bool) -> Option<(Vec<u32>, Value)> {
        if !next {
            return TABLES.iter().find_map(|t| {
                let (c, index) = oid.strip_prefix(t.root)?.strip_prefix(t.at)?.split_first()?;
                let v = t.columns.contains(c).then(|| (t.get)(self, index, *c))??;
                Some((oid.into(), v))
            });
        }
        TABLES.iter().find_map(|t| self.first(t, oid))
    }

    fn first(&self, t: &Table, oid: &[u32]) -> Option<(Vec<u32>, Value)> {
        let entry = [t.root, t.at].concat();
        let (from, mut after) = match oid.strip_prefix(&entry[..]) {
            Some([c, i @ ..]) => (*c, (!i.is_empty()).then_some(i)),
            _ if oid <= &entry[..] => (0, None),
            _ => return None,
        };
        for c in t.columns.iter().copied().filter(|c| *c >= from) {
            let mut last = if c == from { after.take().map(<[u32]>::to_vec) } else { None };
            while let Some(i) = (t.next)(self, last.as_deref()) {
                debug_assert!(later(&i, last.as_deref()));
                if let Some(v) = (t.get)(self, &i, c) {
                    return Some(([&entry[..], &[c], &i].concat(), v));
                }
                last = Some(i);
            }
        }
        None
    }

    fn mib_inst(&self) -> Option<usize> {
        self.insts.iter().position(|i| i.conf.vrf.is_none()).filter(|_| self.conf.instances.iter().any(|i| i.vrf.is_none()))
    }

    /// Forget what nobody asked for.
    pub(super) fn mib_tick(&mut self) {
        self.snmp.orders.get_mut().retain(|_, r| r.used.elapsed() < KEEP);
    }

    // ---- routes in order ----------------------------------------------------

    /// `fresh`: a walk begins.
    fn order(&self, i: usize, f: Family, fresh: bool) -> Order {
        let now = Instant::now();
        let mut all = self.snmp.orders.borrow_mut();
        if let Some(r) = all.get_mut(&(i, f)) {
            if !fresh || r.made + RENEW > now {
                r.used = now;
                return r.order.clone();
            }
        }
        let order: Vec<Prefix> = match &self.insts[i].tabs[f as usize] {
            Some(t) => t.t.sorted().into_iter().filter_map(|d| t.t.key(d).prefix(f)).collect(),
            None => vec![],
        };
        let order = Arc::new(order);
        all.insert((i, f), Remembered { made: now, used: now, order: order.clone() });
        order
    }

    /// The first row after `after` among the routes of a table. `rows` gives
    /// what follows the prefix in the index, in order.
    fn route_after(&self, i: usize, f: Family, after: Option<&[u32]>, mut rows: impl FnMut(&Tab, DestId) -> Vec<Index>) -> Option<Index> {
        let order = self.order(i, f, after.is_none());
        let tab = self.insts[i].tabs[f as usize].as_ref()?;
        let index = |p: &Prefix| [index_of(p.addr), vec![p.len as u32]].concat();
        let start = after.map_or(0, |a| {
            order.partition_point(|p| {
                let x = index(p);
                x[..] < *a && !a.starts_with(&x)
            })
        });
        order[start..].iter().find_map(|p| {
            let x = index(p);
            let d = tab.t.find_prefix(p)?;
            rows(tab, d).into_iter().map(|r| [&x[..], &r].concat()).find(|r| later(r, after))
        })
    }

    /// Paths of neighbours for a prefix, by the address of the neighbour:
    /// (address, number among those of this neighbour, position).
    fn by_peer(&self, tab: &Tab, d: DestId) -> Vec<(IpAddr, u32, usize)> {
        let mut v: Vec<(IpAddr, u32, usize)> = vec![];
        for (n, p) in tab.t.paths(d).iter().enumerate().filter(|(_, p)| p.peer != LOCAL && p.flags & P_FILTERED == 0) {
            let a = bare(self.peer(p.peer).ip());
            let k = v.iter().filter(|x| x.0 == a).count() as u32 + 1;
            v.push((a, k, n));
        }
        v.sort();
        v
    }

    // ---- BGP4-MIB -----------------------------------------------------------

    fn bgp4_scalar(&self, index: &[u32], c: u32) -> Option<Value> {
        let i = self.mib_inst();
        match (index, c) {
            ([0], 1) => Some(Value::OctetString(vec![0x10])),
            ([0], 2) => Some(short_as(self.insts[i?].conf.asn)),
            ([0], 4) => Some(self.insts[i?].router_id.into()),
            _ => None,
        }
    }

    /// Neighbours of all instances. Where VRFs share an address, the first one.
    fn peer_after(&self, v6: bool, after: Option<&[u32]>) -> Option<Index> {
        self.live_peers().map(|p| bare(p.ip())).filter(|a| a.is_ipv6() == v6).map(index_of).filter(|a| later(a, after)).min()
    }
    fn peer_at(&self, a: IpAddr) -> Option<&Peer> {
        self.live_peers().filter(|p| bare(p.ip()) == a).min_by_key(|p| (p.inst, p.id))
    }

    fn bgp4_peer_next(&self, after: Option<&[u32]>) -> Option<Index> {
        self.peer_after(false, after)
    }

    fn state_number(p: &Peer) -> Value {
        int(if p.sess.is_some() { 6 } else { (p.stats.state.load(Relaxed) + 1).min(5) })
    }

    fn since_update(p: &Peer) -> Value {
        let t = p.stats.last_update.load(Relaxed);
        gauge(if t == 0 { 0 } else { clock().saturating_sub(t) })
    }

    fn bgp4_peer(&self, index: &[u32], c: u32) -> Option<Value> {
        let (a, []) = address(index, false)? else { return None };
        let p = self.peer_at(a)?;
        let s = p.sess.as_ref();
        let none = Value::IpAddress([0; 4]);
        let load = |x: &AtomicU64| counter(x.load(Relaxed));
        let update = wire::MSG_UPDATE as usize;
        let (hold, keep) = s.map_or((p.conf.hold, p.conf.keepalive), |s| (s.neg.hold, p.conf.keepalive.min(s.neg.hold / 3)));
        Some(match c {
            1 => Value::IpAddress(p.remote_id),
            2 => Self::state_number(p),
            3 => int(if p.conf.shutdown.is_some() { 1 } else { 2 }),
            4 => int(4),
            5 => s.map_or(none, |s| ip4(s.local.ip())),
            6 => int(s.map_or(0, |s| s.local.port())),
            7 => ip4(a),
            8 => int(s.map_or(0, |s| s.remote.port())),
            9 => short_as(p.remote_as),
            10 => load(&p.stats.rx[update]),
            11 => load(&p.stats.tx[update]),
            12 => counter(Stats::total(&p.stats.rx)),
            13 => counter(Stats::total(&p.stats.tx)),
            14 => Value::OctetString(p.last_notify.as_ref().map_or(vec![0, 0], |n| vec![n.1.code, n.1.sub])),
            15 => counter(p.ups as u64),
            16 => gauge(s.map_or(0, |s| s.since.elapsed().as_secs())),
            17 => int(p.conf.connect_retry),
            18 => int(hold),
            19 => int(keep),
            20 => int(p.conf.hold),
            21 => int(p.conf.keepalive),
            23 => int(p.conf.adv_interval),
            24 => Self::since_update(p),
            _ => return None,
        })
    }

    fn bgp4_path_next(&self, after: Option<&[u32]>) -> Option<Index> {
        self.route_after(self.mib_inst()?, Family::V4Unicast, after, |tab, d| {
            self.by_peer(tab, d).into_iter().filter(|x| x.0.is_ipv4() && x.1 == 1).map(|x| index_of(x.0)).collect()
        })
    }

    fn bgp4_path(&self, index: &[u32], c: u32) -> Option<Value> {
        let (net, [len, rest @ ..]) = address(index, false)? else { return None };
        let (from, []) = address(rest, false)? else { return None };
        let tab = self.insts[self.mib_inst()?].tabs[Family::V4Unicast as usize].as_ref()?;
        let d = tab.t.find_prefix(&Prefix::new(net, u8::try_from(*len).ok()?)?)?;
        let n = self.by_peer(tab, d).into_iter().find(|x| x.0 == from)?.2;
        let a = &self.store.get(tab.t.paths(d)[n].attr).attrs;
        Some(match c {
            1 => ip4(from),
            2 => int(*len),
            3 => ip4(net),
            4 => int(a.origin as u32 + 1),
            5 => segments(&a.as_path),
            6 => ip4(a.nexthop),
            // Absent: -1.
            7 => int(if a.has(attr::F_MED) { a.med as i64 } else { -1 }),
            8 => int(if a.has(attr::F_LOCAL_PREF) { a.local_pref as i64 } else { -1 }),
            9 => int(if a.has(attr::F_ATOMIC) { 2 } else { 1 }),
            10 => short_as(a.x().aggregator.map_or(0, |x| x.0)),
            11 => Value::IpAddress(a.x().aggregator.map_or([0; 4], |x| x.1)),
            12 => int(-1),
            13 => int(if tab.t.dest(d).best as usize == n { 2 } else { 1 }),
            _ => return None,
        })
    }

    // ---- BGP4V2-MIB ---------------------------------------------------------

    /// Index: instance (always 1), type of the address, address.
    fn v2_peer_next(&self, after: Option<&[u32]>) -> Option<Index> {
        [false, true].into_iter().find_map(|v6| {
            let head = [1, 1 + v6 as u32];
            let rest = match after {
                Some(a) if a.starts_with(&head) => Some(&a[2..]),
                Some(a) if *a > head[..] => return None,
                _ => None,
            };
            Some([&head[..], &self.peer_after(v6, rest)?].concat())
        })
    }

    fn v2_find(&self, index: &[u32]) -> Option<&Peer> {
        let [1, k @ (1 | 2), rest @ ..] = index else { return None };
        let (a, []) = address(rest, *k == 2)? else { return None };
        self.peer_at(a)
    }

    fn v2_peer(&self, index: &[u32], c: u32) -> Option<Value> {
        let p = self.v2_find(index)?;
        let i = &self.insts[p.inst];
        let (local, port_there) = p.sess.as_ref().map(|s| (s.local, s.remote)).unzip();
        let remote = p.addr.map_or(attr::NO_NEXTHOP, bare);
        let ty = |a: Option<SocketAddr>| int(a.map_or(0, |a| kind(a.ip())));
        let addr = |a: Option<SocketAddr>| octets(a.map_or(attr::NO_NEXTHOP, |a| bare(a.ip())));
        let port = |a: Option<SocketAddr>| gauge(a.map_or(0, |a| a.port()));
        Some(match c {
            1 => gauge(i.vrf.0),
            2 => ty(local),
            3 => addr(local),
            4 => int(kind(remote)),
            5 => octets(remote),
            6 => port(local),
            7 => gauge(self.local_as(p)),
            8 => octets(i.router_id.into()),
            9 => port(port_there),
            10 => gauge(p.remote_as),
            11 => Value::OctetString(p.remote_id.into()),
            12 => int(if p.conf.shutdown.is_some() || p.held.is_some() { 1 } else { 2 }),
            13 => Self::state_number(p),
            14 if !p.conf.description.is_empty() => text(&p.conf.description),
            _ => return None,
        })
    }

    fn v2_errors(&self, index: &[u32], c: u32) -> Option<Value> {
        let p = self.v2_find(index)?;
        // Columns 1 to 5 are about received ones, 6 to 10 about sent ones.
        let n = p.last_notify.as_ref().filter(|n| n.0 == (c > 5)).map(|n| &n.1);
        Some(match (c - 1) % 5 {
            0 => gauge(n.map_or(0, |n| n.code)),
            1 => gauge(n.map_or(0, |n| n.sub)),
            2 => n.and(p.reset_at).map_or(Value::TimeTicks(0), |t| ticks(self.start, t)),
            3 => text(&n.and_then(|n| n.shutdown_text()).unwrap_or_default()),
            _ => Value::OctetString(n.map_or(vec![], |n| n.data.to_vec())),
        })
    }

    fn v2_times(&self, index: &[u32], c: u32) -> Option<Value> {
        let p = self.v2_find(index)?;
        Some(match c {
            1 => gauge(p.sess.as_ref().map_or(0, |s| s.since.elapsed().as_secs())),
            _ => Self::since_update(p),
        })
    }

    /// Index: 1, address family, 1 (unicast), type and address of the prefix,
    /// its length, type and address of the neighbour, number.
    fn v2_path_next(&self, after: Option<&[u32]>) -> Option<Index> {
        let i = self.mib_inst()?;
        [Family::V4Unicast, Family::V6Unicast].into_iter().find_map(|f| {
            let k = 1 + (f == Family::V6Unicast) as u32;
            let head = [1, k, 1, k];
            let rest = match after {
                Some(a) if a.starts_with(&head) => Some(&a[4..]),
                Some(a) if *a > head[..] => return None,
                _ => None,
            };
            let r = self.route_after(i, f, rest, |tab, d| {
                self.by_peer(tab, d).into_iter().map(|x| [typed(x.0), vec![x.1]].concat()).collect()
            });
            Some([&head[..], &r?].concat())
        })
    }

    fn v2_path(&self, index: &[u32], c: u32) -> Option<Value> {
        let [1, k @ (1 | 2), 1, t, rest @ ..] = index else { return None };
        if k != t {
            return None;
        }
        let f = if *k == 1 { Family::V4Unicast } else { Family::V6Unicast };
        let (net, [len, fk @ (1 | 2), rest @ ..]) = address(rest, *k == 2)? else { return None };
        let (from, [number]) = address(rest, *fk == 2)? else { return None };
        let tab = self.insts[self.mib_inst()?].tabs[f as usize].as_ref()?;
        let d = tab.t.find_prefix(&Prefix::new(net, u8::try_from(*len).ok()?)?)?;
        let n = self.by_peer(tab, d).into_iter().find(|x| (x.0, x.1) == (from, *number))?.2;
        let a = &self.store.get(tab.t.paths(d)[n].attr).attrs;
        let when = |f: u8, v: u32| gauge(if a.has(f) { v } else { 0 });
        // The link-local address is used if there is one.
        let hop = a.x().nh_ll.map_or((bare(a.nexthop), kind(a.nexthop)), |l| (bare(IpAddr::from(l)), 4));
        let aggregator = a.x().aggregator;
        Some(match c {
            1 => gauge(*number),
            2 | 4 => int(*k),
            3 => int(1),
            5 => octets(net),
            6 => gauge(*len),
            7 => (tab.t.dest(d).best as usize == n).into(),
            8 | 15 => when(attr::F_LOCAL_PREF, a.local_pref),
            9 => int(a.origin as u32 + 1),
            10 => int(hop.1),
            11 => octets(hop.0),
            14 => a.has(attr::F_LOCAL_PREF).into(),
            16 => a.has(attr::F_MED).into(),
            17 => when(attr::F_MED, a.med),
            18 => a.has(attr::F_ATOMIC).into(),
            19 => aggregator.is_some().into(),
            20 => gauge(aggregator.map_or(0, |x| x.0)),
            21 => Value::OctetString(aggregator.map_or([0; 4], |x| x.1).into()),
            22 => gauge(aspath::length(&a.as_path)),
            23 => text(&aspath::to_text(&a.as_path, self.conf.notation)),
            24 => segments(&a.as_path),
            _ => return None,
        })
    }

    // ---- MPLS-L3VPN-STD-MIB -------------------------------------------------

    fn is_vpn(&self, i: usize) -> bool {
        let c = &self.insts[i].conf;
        c.vrf.is_some() && !c.no_rib && [Family::V4Unicast, Family::V6Unicast].iter().any(|f| {
            let v = &c.af[*f as usize].vpn;
            v.import || v.export
        })
    }

    /// VRFs with VPN routes by name, which is also their index.
    fn vpn_vrfs(&self) -> Vec<(Index, usize)> {
        let name = |i: usize| self.vname(i).bytes().map(u32::from).collect::<Index>();
        let mut v: Vec<_> = (0..self.insts.len()).filter(|i| self.is_vpn(*i)).map(|i| (name(i), i)).collect();
        v.sort();
        v
    }

    /// The VRF that an index begins with, and the rest.
    fn vpn_of<'a>(&self, index: &'a [u32], rest: impl Fn(usize) -> bool) -> Option<(usize, &'a [u32])> {
        self.vpn_vrfs().into_iter().find_map(|(n, i)| Some((i, index.strip_prefix(&n[..]).filter(|r| rest(r.len()))?)))
    }

    /// Interfaces of a VRF, without the device of the VRF itself.
    fn vrf_ifaces(&self, i: usize) -> impl Iterator<Item = &rib_api::InterfaceInfo> {
        let x = &self.insts[i];
        self.ifaces.values().filter(|f| f.vrf == x.vrf && Some(&f.name) != x.conf.vrf.as_ref())
    }
    fn vrf_active(&self, i: usize) -> bool {
        self.insts[i].vrf_ready && self.vrf_ifaces(i).any(|f| f.oper_up)
    }

    fn vpn_scalar(&self, index: &[u32], c: u32) -> Option<Value> {
        let v = self.vpn_vrfs();
        (index == [0]).then_some(())?;
        Some(match c {
            1 => gauge(v.len()),
            2 => gauge(v.iter().filter(|x| self.vrf_active(x.1)).count()),
            3 => gauge(v.iter().map(|x| self.vrf_ifaces(x.1).count()).sum::<usize>()),
            4 => self.conf.traps.l3vpn.into(),
            _ => gauge(0u32),
        })
    }

    /// The smallest of these after `after`.
    fn row_after(after: Option<&[u32]>, all: impl Iterator<Item = Index>) -> Option<Index> {
        all.filter(|x| later(x, after)).min()
    }

    fn vpn_if_next(&self, after: Option<&[u32]>) -> Option<Index> {
        let v = self.vpn_vrfs();
        let rows = v.iter().flat_map(|(n, i)| self.vrf_ifaces(*i).map(|f| [&n[..], &f.ifindex.to_be_bytes().map(u32::from)].concat()));
        Self::row_after(after, rows)
    }

    fn vpn_if(&self, index: &[u32], c: u32) -> Option<Value> {
        let (i, rest) = self.vpn_of(index, |n| n == 4)?;
        self.vrf_ifaces(i).find(|f| f.ifindex.to_be_bytes().map(u32::from) == rest)?;
        match c {
            2 | 4 => Some(int(2)),
            5 => Some(int(1)),
            _ => None,
        }
    }

    fn vpn_vrf_next(&self, after: Option<&[u32]>) -> Option<Index> {
        Self::row_after(after, self.vpn_vrfs().into_iter().map(|x| x.0))
    }

    fn vpn_vrf(&self, index: &[u32], c: u32) -> Option<Value> {
        let (i, _) = self.vpn_of(index, |n| n == 0)?;
        let x = &self.insts[i];
        let rd = || [Family::V4Unicast, Family::V6Unicast].iter().find_map(|f| x.conf.af[*f as usize].vpn.rd);
        Some(match c {
            // No VPN ids.
            2 => text(""),
            3 => text(self.vname(i)),
            4 => text(&rd().map_or(String::new(), |r| r.to_string())),
            5 => ticks(self.start, x.since),
            6 => int(if self.vrf_active(i) { 1 } else { 2 }),
            7 => gauge(self.vrf_ifaces(i).filter(|f| f.oper_up).count()),
            8 => gauge(self.vrf_ifaces(i).count()),
            9..=11 => gauge(0u32),
            12 => ticks(self.start, x.stats.changed),
            13 | 14 => int(1),
            15 => int(2),
            _ => return None,
        })
    }

    /// Route targets of a VRF: (family, 1 import, 2 export, 3 both).
    fn vpn_targets(&self, i: usize) -> Vec<(u32, u32, &[[u8; 8]])> {
        let mut o = vec![];
        for (n, f) in [(1, Family::V4Unicast), (2, Family::V6Unicast)] {
            let v = &self.insts[i].conf.af[f as usize].vpn;
            let (im, ex) = (&v.rt_import[..], &v.rt_export[..]);
            if im == ex && !im.is_empty() {
                o.push((n, 3, im));
            } else {
                o.extend((!im.is_empty()).then_some((n, 1, im)));
                o.extend((!ex.is_empty()).then_some((n, 2, ex)));
            }
        }
        o
    }

    fn vpn_rt_next(&self, after: Option<&[u32]>) -> Option<Index> {
        let v = self.vpn_vrfs();
        let rows = v.iter().flat_map(|(n, i)| self.vpn_targets(*i).into_iter().map(|(k, t, _)| [&n[..], &[0, 0, 0, k, t]].concat()));
        Self::row_after(after, rows)
    }

    fn vpn_rt(&self, index: &[u32], c: u32) -> Option<Value> {
        let (i, rest) = self.vpn_of(index, |n| n == 5)?;
        let (_, t, list) = self.vpn_targets(i).into_iter().find(|(k, t, _)| rest == [0, 0, 0, *k, *t])?;
        Some(match c {
            4 => {
                let a = attr::Attrs { ecomm: crate::blob::Blob::new(&list.concat()), ..Default::default() };
                text(&attr::ecomm_string(&a).replace("RT:", ""))
            }
            5 => text(&format!("RT {} for VRF {}", ["", "import", "export", "both"][t as usize], self.vname(i))),
            6 => int(1),
            7 => int(2),
            _ => return None,
        })
    }

    fn vpn_perf(&self, index: &[u32], c: u32) -> Option<Value> {
        let (i, _) = self.vpn_of(index, |n| n == 0)?;
        let x = &self.insts[i];
        let paths = |f: Family| x.tabs[f as usize].as_ref().map_or(0, |t| t.t.path_count());
        Some(match c {
            1 => Value::Counter32(x.stats.added),
            2 => Value::Counter32(x.stats.deleted),
            _ => gauge(paths(Family::V4Unicast) + paths(Family::V6Unicast)),
        })
    }

    /// Next hop, or nothing if we have the route ourselves.
    fn vpn_hop(&self, p: &Path) -> Option<IpAddr> {
        Some(bare(self.store.get(p.attr).attrs.nexthop)).filter(|a| !a.is_unspecified())
    }

    /// Index: name, type and address of the prefix, length, two numbers that
    /// count the paths, type and address of the next hop.
    fn vpn_route_next(&self, after: Option<&[u32]>) -> Option<Index> {
        for (name, i) in self.vpn_vrfs() {
            for (k, f) in [(1, Family::V4Unicast), (2, Family::V6Unicast)] {
                let head = [&name[..], &[k]].concat();
                let rest = match after {
                    Some(a) if a.starts_with(&head) => Some(&a[head.len()..]),
                    Some(a) if *a > head[..] => continue,
                    _ => None,
                };
                let r = self.route_after(i, f, rest, |tab, d| {
                    let row = |(n, p): (usize, &Path)| [vec![n as u32 >> 8, n as u32 & 255], self.vpn_hop(p).map_or(vec![0], typed)].concat();
                    tab.t.paths(d).iter().enumerate().map(row).collect()
                });
                if let Some(r) = r {
                    return Some([head, r].concat());
                }
            }
        }
        None
    }

    fn vpn_route(&self, index: &[u32], c: u32) -> Option<Value> {
        let (i, [k @ (1 | 2), rest @ ..]) = self.vpn_of(index, |n| n > 8)? else { return None };
        let (net, [len, hi, lo, hop @ ..]) = address(rest, *k == 2)? else { return None };
        let f = if *k == 1 { Family::V4Unicast } else { Family::V6Unicast };
        let tab = self.insts[i].tabs[f as usize].as_ref()?;
        let d = tab.t.find_prefix(&Prefix::new(net, u8::try_from(*len).ok()?)?)?;
        let n = (*hi as usize) << 8 | *lo as usize;
        let p = tab.t.paths(d).get(n)?;
        let via = self.vpn_hop(p);
        if via.map_or(vec![0], typed) != hop {
            return None;
        }
        let e = self.store.get(p.attr);
        let nh = self.nhs.list.get(e.nh as usize).filter(|_| via.is_some());
        // Whose route it was before it was imported.
        let from = if p.peer == LOCAL { tab.origin.get(&(d, p.path_id)).map_or(LOCAL, |o| o.1) } else { p.peer };
        let proto = || match self.insts[i].rib_routes.get(&Prefix { addr: net, len: *len as u8 }) {
            Some(r) if p.path_id == PID_REDIST => match r.0 {
                rib_api::Proto::Connected => 2,
                rib_api::Proto::Static => 3,
                rib_api::Proto::Rip | rib_api::Proto::Ripng => 8,
                rib_api::Proto::Isis => 9,
                rib_api::Proto::Ospf | rib_api::Proto::Ospf6 => 13,
                rib_api::Proto::Eigrp => 16,
                _ => 1,
            },
            _ => 14,
        };
        Some(match c {
            1 => int(*k),
            2 => octets(net),
            3 => gauge(*len),
            4 => Value::ObjectId(vec![*hi, *lo]),
            5 => int(via.map_or(0, kind)),
            6 => via.map_or(text(""), octets),
            7 => int(nh.and_then(|n| n.gates.first()).map_or(0, |g| g.1)),
            // Other, or remote.
            8 => int(if nh.is_some_and(|n| n.ok) { 4 } else { 1 }),
            9 => int(proto()),
            10 => gauge(self.now().saturating_sub(p.time)),
            11 => gauge(self.peers.get(from as usize).and_then(Option::as_ref).map_or(self.insts[i].conf.asn, |p| p.remote_as)),
            12 => int(nh.map_or(0, |n| n.metric)),
            13..=16 => int(-1),
            17 => Value::OctetString(vec![0]),
            18 => int(1),
            _ => return None,
        })
    }

    // ---- notifications ------------------------------------------------------

    /// A session came up or went down.
    pub(super) fn peer_traps(&self, id: PeerId, up: bool) {
        for t in self.peer_trap_list(id, up) {
            trap(t);
        }
    }

    pub(super) fn peer_trap_list(&self, id: PeerId, up: bool) -> Vec<Trap> {
        let a = bare(self.peer(id).ip());
        let (t, kind) = (&self.conf.traps, if up { 1 } else { 2 });
        let make = |root: &[u32], index: &[u32], objects: &[&[u32]]| Trap {
            oid: [root, &[0, kind]].concat(),
            objects: objects.iter().filter_map(|o| self.mib(&[root, o, index].concat(), false)).collect(),
        };
        let mut v = vec![];
        if t.bgp4 && a.is_ipv4() {
            v.push(make(BGP4, &index_of(a), &[&[3, 1, 7], &[3, 1, 14], &[3, 1, 2]]));
        }
        if t.bgp4v2 {
            let o: [&[u32]; 6] = [&[1, 2, 1, 13], &[1, 2, 1, 6], &[1, 2, 1, 9], &[1, 3, 1, 1], &[1, 3, 1, 2], &[1, 3, 1, 4]];
            v.push(make(BGP4V2, &[vec![1], typed(a)].concat(), &o[..if up { 3 } else { 6 }]));
        }
        v
    }

    /// An interface changed, or with 0 the configuration.
    pub(super) fn vrf_check(&mut self, vrf: Option<VrfId>, ifindex: u32) {
        for t in self.vrf_trap_list(vrf, ifindex) {
            trap(t);
        }
    }

    pub(super) fn vrf_trap_list(&mut self, vrf: Option<VrfId>, ifindex: u32) -> Vec<Trap> {
        let mut o = vec![];
        for i in 0..self.insts.len() {
            if vrf.is_some_and(|v| v != self.insts[i].vrf) || !self.is_vpn(i) {
                continue;
            }
            let up = self.vrf_active(i);
            let s = &mut self.insts[i].stats;
            s.changed = Instant::now();
            let was = s.active.replace(up);
            if ifindex == 0 || was == Some(up) || !self.conf.traps.l3vpn {
                continue;
            }
            let name: Index = self.vname(i).bytes().map(u32::from).collect();
            o.push(Trap {
                oid: [L3VPN, &[0, if up { 1 } else { 2 }]].concat(),
                objects: vec![
                    ([L3VPN, &[1, 2, 1, 1, 5], &name[..], &ifindex.to_be_bytes().map(u32::from)].concat(), int(1)),
                    ([L3VPN, &[1, 2, 2, 1, 6], &name[..]].concat(), int(if up { 1 } else { 2 })),
                ],
            });
        }
        o
    }
}
