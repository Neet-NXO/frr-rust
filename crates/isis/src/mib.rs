//! What SNMP shows: ISIS-MIB (RFC 4444), and its notifications. As in FRR there is
//! only one area of the default VRF.

use crate::conf::{Padding, L1, L12, L2};
use crate::engine::*;
use crate::flood::{PAUSE, RETRY};
use crate::tlv::*;
use igp::mib::*;
use igp::timer::Ms;
use module_api::snmp::{Trap, Value};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

const ROOT: [u32; 7] = [1, 3, 6, 1, 2, 1, 138];
/// Notifications of a kind are sent this often at most, so that a broken neighbour
/// does not cause a flood of them.
const QUIET: Ms = 5000;

/// For SNMP only.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Counts {
    /// Number of the circuit, and of its latest adjacency.
    pub num: u32,
    pub adjs: u32,
    pub changes: u32,
    pub up_since: Option<Ms>,
    pub id_len: u32,
    pub max_area: u32,
    pub auth_type: u32,
    pub auth: u32,
}

/// The same for a level.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct LevelCounts {
    pub auth_type: u32,
    pub auth: u32,
    pub overloads: u32,
    pub exceeded: u32,
    pub skips: u32,
    pub id_len: u32,
    pub errors: u32,
}

/// What a notification is about.
mod kind {
    pub const OVERLOAD: u32 = 1;
    pub const EXCEED_MAX: u32 = 4;
    pub const ID_LEN: u32 = 5;
    pub const MAX_AREA: u32 = 6;
    pub const OWN_PURGE: u32 = 7;
    pub const SKIPPED: u32 = 8;
    pub const AUTH_TYPE: u32 = 9;
    pub const AUTH: u32 = 10;
    pub const VERSION: u32 = 11;
    pub const AREA: u32 = 12;
    pub const REJECTED: u32 = 13;
    pub const TOO_LARGE: u32 = 14;
    pub const ADJACENCY: u32 = 17;
    pub const LSP_ERROR: u32 = 18;
}

/// Objects that only notifications have.
mod object {
    pub const LEVEL: u32 = 1;
    pub const IFINDEX: u32 = 2;
    pub const LSP_ID: u32 = 3;
    pub const FRAGMENT: u32 = 4;
    pub const FIELD_LEN: u32 = 5;
    pub const MAX_AREA: u32 = 6;
    pub const VERSION: u32 = 7;
    pub const LSP_SIZE: u32 = 8;
    pub const ADJ_STATE: u32 = 12;
    pub const ERROR_OFFSET: u32 = 13;
    pub const ERROR_TLV: u32 = 14;
}

/// `pick` finds the engine to show.
pub fn mib<P: 'static>(pick: impl Fn(&mut P) -> Option<&Engine> + Copy + Send + Sync + 'static) -> Mib<P> {
    let on = move |f: fn(&Engine, Ms) -> Rows| move |p: &mut P, now: Ms| pick(p).filter(|e| e.running()).map(|e| f(e, now)).unwrap_or_default();
    Mib::new(&ROOT)
        .part(&[1, 1, 1], 1..=13, on(system))
        .part(&[1, 1, 2, 1], [2], on(areas))
        .part(&[1, 1, 6, 1], [3, 4], on(routers))
        .part(&[1, 2, 1, 1], 2..=9, on(levels))
        .part(&[1, 3], [1], |_, _| scalars([gauge(0u32)]))
        .part(&[1, 3, 2, 1], 2..=14, on(circuits))
        .part(&[1, 4, 1, 1], 2..=14, on(circuit_levels))
        .part(&[1, 5, 1, 1], 2..=13, on(level_counters))
        .part(&[1, 5, 2, 1], 2..=10, on(circuit_counters))
        .part(&[1, 6, 1, 1], 2..=11, on(adjacencies))
        .part(&[1, 6, 2, 1], [2], on(adj_areas))
        .part(&[1, 6, 3, 1], [2, 3], on(adj_addresses))
        .part(&[1, 6, 4, 1], [1], on(adj_protocols))
}

/// As part of an index, with the length in front.
fn string(b: &[u8]) -> Vec<u32> {
    [b.len() as u32].into_iter().chain(b.iter().map(|x| *x as u32)).collect()
}

fn system(e: &Engine, _: Ms) -> Rows {
    let c = &e.conf;
    let longest = |x: [u16; 2]| gauge(x[0].max(x[1]));
    let both = |x: &crate::conf::PerLevel<u16>| [x.at(L1), x.at(L2)];
    scalars([
        int(1), int(c.is_type), bytes(&c.sys), gauge(MAX_PATHS), longest(both(&c.refresh)), gauge(3u32), gauge(30u32), int(1), false.into(),
        longest(both(&c.lifetime)), gauge(c.lsp_mtu),
        // A bit for each of CLNS, IPv4 and IPv6, from the left.
        bytes(&[0x60]), true.into(),
    ])
}

fn areas(e: &Engine, _: Ms) -> Rows {
    e.conf.areas.iter().map(|a| (string(a), numbered(2, [int(1)]))).collect()
}

fn routers(e: &Engine, _: Ms) -> Rows {
    let row = |sys: &SysId, name: &str, level: u8| {
        let mut i = string(sys);
        i.push(level as u32);
        (i, numbered(3, [name.into(), gauge(0u32)]))
    };
    let mut out: Rows = e.names.iter().map(|(s, (n, l))| row(s, n, *l)).collect();
    if e.conf.hostname {
        out.extend([row(&e.conf.sys, &e.hostname, if e.conf.is_type == L1 { L1 } else { L2 })]);
    }
    out
}

/// Off, on, or overloaded.
fn state(e: &Engine, l: u8) -> Value {
    int(match e.conf.is_type & l != 0 {
        false => 1,
        true if e.overloaded() => 4,
        true => 2,
    })
}

fn levels(e: &Engine, _: Ms) -> Rows {
    let c = &e.conf;
    let row = |l: u8| {
        let on = c.is_type & l != 0;
        let style = match (c.narrow, c.wide) {
            (true, true) => 3,
            (false, true) => 2,
            _ => 1,
        };
        let row = [
            gauge(c.lsp_mtu),
            // By default changes are announced at once.
            gauge(c.gen_interval.at(l).unwrap_or(1)),
            state(e, l), (on && c.overload).into(), gauge(0u32), int(style), int(3), (on && c.te).into(),
        ];
        (vec![l as u32], numbered(2, row))
    };
    [L1, L2].map(row).into()
}

fn level_counters(e: &Engine, _: Ms) -> Rows {
    let row = |l: u8| {
        let (x, n) = (e.lv(l), &e.lv(l).counts);
        let row = [0, n.auth_type, n.auth, n.overloads, 0, n.exceeded, n.skips, x.purges, n.id_len, 0, x.spf_runs, n.errors];
        (vec![l as u32], numbered(2, row.map(counter)))
    };
    [L1, L2].map(row).into()
}

/// The time on our clock, which starts with us.
fn ticks(e: &Engine, at: Ms) -> Value {
    Value::TimeTicks((at.saturating_sub(e.started) / 10) as u32)
}

fn circuits(e: &Engine, _: Ms) -> Rows {
    let row = |c: &Circuit| {
        let kind = match c.kind {
            Kind::Lan => 1,
            Kind::P2p => 2,
            Kind::Loopback => 3,
        };
        let padded = match c.conf.padding {
            Padding::Always => true,
            Padding::Forming => !c.adjs.values().any(|a| a.up()),
            Padding::Never => false,
        };
        let threeway = c.kind == Kind::P2p && !c.conf.no_threeway;
        let row = [
            int(c.ifindex), int(1), int(1), int(kind), false.into(), int(c.level), c.passive.into(), int(1), gauge(0u32), (!padded).into(),
            ticks(e, c.counts.up_since.unwrap_or(0)), threeway.into(), gauge(if threeway { c.ifindex } else { 0 }),
        ];
        (vec![c.counts.num], numbered(2, row))
    };
    e.circuits.values().map(row).collect()
}

fn circuit_levels(e: &Engine, _: Ms) -> Rows {
    let mut out = Rows::new();
    for c in e.circuits.values() {
        for l in [L1, L2].into_iter().filter(|l| c.level & l != 0) {
            let x = &c.lv[l as usize - 1];
            let peer = c.ups(l).next().filter(|_| c.kind == Kind::P2p);
            let id = match (c.kind, peer) {
                (Kind::P2p, Some(a)) => bytes(&node(&a.sys, 0)),
                (Kind::P2p, None) => bytes(&node(&e.conf.sys, c.id)),
                _ => bytes(b""),
            };
            let hello = gauge(c.conf.hello.at(l) as u32 * 1000);
            let dis_hello = gauge(c.conf.hello.at(l) as u32 * 1000 / 3);
            let row = [
                gauge(e.out_metric(c, l).min(63)), gauge(if e.conf.wide { e.out_metric(c, l) } else { 0 }), gauge(c.conf.priority.at(l)), gauge(c.id), id,
                if x.dis == [0; 7] { bytes(b"") } else { bytes(&x.dis) }, gauge(c.conf.multiplier.at(l)), hello, dis_hello, gauge(PAUSE),
                gauge(RETRY / 1000), gauge(c.conf.csnp.at(l)), gauge(c.conf.psnp.at(l)),
            ];
            out.insert(vec![c.counts.num, l as u32], numbered(2, row));
        }
    }
    out
}

fn circuit_counters(e: &Engine, _: Ms) -> Rows {
    let mut out = Rows::new();
    for c in e.circuits.values() {
        let p2p = c.kind == Kind::P2p;
        for l in [L1, L2].into_iter().filter(|l| c.level & l != 0) {
            let n = &c.counts;
            let adjs = c.adjs.keys().filter(|k| k.0 == 0 || k.0 == l).count();
            let row = [
                counter(n.changes), gauge(adjs), counter(0u32), counter(c.rejected), counter(n.id_len), counter(n.max_area), counter(n.auth_type), counter(n.auth),
                counter(if p2p { 0 } else { c.lv[l as usize - 1].dis_changes }),
            ];
            // A point-to-point circuit counts for both levels together.
            out.insert(vec![n.num, if p2p { 3 } else { l as u32 }], numbered(2, row));
        }
    }
    out
}

fn all(e: &Engine) -> impl Iterator<Item = (&Circuit, u8, &Adj)> {
    e.circuits.values().flat_map(|c| c.adjs.iter().map(move |((l, _), a)| (c, *l, a)))
}

fn adj_state(s: AdjState) -> Value {
    int(match s {
        // Only when it is lost. A neighbour that is not there has no row.
        AdjState::Down => 4,
        AdjState::Initializing => 2,
        AdjState::Up => 3,
    })
}

fn adjacencies(e: &Engine, now: Ms) -> Rows {
    all(e)
        .map(|(c, l, a)| {
            // Unknown is 4.
            let does = match if l == 0 { a.levels } else { l } {
                0 => 4,
                x => x,
            };
            let left = e.timers.get(T::Hold(c.ifindex, l, a.sys)).map_or(0, |t| t.saturating_sub(now).div_ceil(1000));
            let snpa = Mac6(&a.mac).to_string();
            let row = [
                adj_state(a.state), int(if l == 0 { a.threeway } else { 2 }), snpa.as_str().into(), int(does), bytes(&a.sys), gauge(a.ext_circuit.unwrap_or(0)), int(a.levels),
                gauge(left), gauge(a.priority), if a.flaps == 0 { Value::TimeTicks(0) } else { ticks(e, a.last_flap) },
            ];
            (vec![c.counts.num, a.num], numbered(2, row))
        })
        .collect()
}

/// Rows for everything that an adjacency has several of.
fn each(e: &Engine, first: u32, of: impl Fn(&Adj) -> Vec<Vec<Value>>) -> Rows {
    all(e).flat_map(|(c, _, a)| (1..).zip(of(a)).map(move |(n, v)| (vec![c.counts.num, a.num, n], numbered(first, v)))).collect()
}

fn adj_areas(e: &Engine, _: Ms) -> Rows {
    each(e, 2, |a| a.says.areas.iter().map(|x| vec![bytes(x)]).collect())
}

fn adj_addresses(e: &Engine, _: Ms) -> Rows {
    each(e, 2, |a| {
        let v4 = a.says.addrs4.iter().map(|x| IpAddr::V4(*x));
        let v6 = a.says.addrs6.iter().chain(&a.says.globals6).map(|x| IpAddr::V6(*x));
        v4.chain(v6)
            .map(|x| match x {
                IpAddr::V4(x) => vec![int(1), bytes(&x.octets())],
                IpAddr::V6(x) => vec![int(2), bytes(&x.octets())],
            })
            .collect()
    })
}

fn adj_protocols(e: &Engine, _: Ms) -> Rows {
    each(e, 1, |a| a.says.protos.iter().map(|p| vec![int(*p)]).collect())
}

// ---- notifications ----

fn fragment(p: &[u8]) -> (u32, Value) {
    (object::FRAGMENT, bytes(&p[..p.len().min(64)]))
}
fn lsp(id: &LspId) -> (u32, Value) {
    (object::LSP_ID, bytes(id))
}

impl Engine {
    /// Whether anybody is told.
    fn quiet(&mut self, kind: u32) -> bool {
        if self.conf.fabric || self.vrf != rib_api::VrfId::DEFAULT {
            return true;
        }
        if kind != kind::ADJACENCY {
            let now = self.now;
            if self.told.get(&kind).is_some_and(|t| now < t + QUIET) {
                return true;
            }
            self.told.insert(kind, now);
        }
        false
    }

    fn trap(&mut self, kind: u32, objects: impl IntoIterator<Item = (u32, Value)>) {
        let at = |o| [&ROOT[..], &[1, 10, 1, o, 0]].concat();
        let objects = objects.into_iter().map(|(o, v)| (at(o), v)).collect();
        self.out.push(Out::Trap(Trap { oid: [&ROOT[..], &[0, kind]].concat(), objects }));
    }

    /// About a circuit, with its level and interface in front.
    fn circuit_trap(&mut self, kind: u32, i: u32, level: u8, more: impl IntoIterator<Item = (u32, Value)>) {
        if !self.quiet(kind) {
            self.trap(kind, [(object::LEVEL, int(level)), (object::IFINDEX, gauge(i))].into_iter().chain(more));
        }
    }

    /// Something was wrong with a PDU.
    pub(crate) fn refused(&mut self, i: u32, p: &[u8], why: &'static str) {
        let Some(c) = self.circuits.get(&i).filter(|c| c.active()) else { return };
        let pdu = p.get(4).map_or(0, |k| k & 0x1f);
        // Hellos of point-to-point links are for the levels of the circuit.
        let level = match pdu {
            LAN_L1 | LSP_L1 | CSNP_L1 | PSNP_L1 => L1,
            P2P => c.level,
            _ => L2,
        };
        let count = |e: &mut Engine, f: fn(&mut Counts), g: fn(&mut LevelCounts)| {
            if let Some(c) = e.circuits.get_mut(&i) {
                f(&mut c.counts);
            }
            [L1, L2].into_iter().filter(|l| level & l != 0).for_each(|l| g(&mut e.lv_mut(l).counts));
        };
        match why {
            E_VERSION => {
                let v = if p[2] != 1 { p[2] } else { p[5] };
                self.circuit_trap(kind::VERSION, i, level, [(object::VERSION, gauge(v)), fragment(p)]);
            }
            E_ID_LEN => {
                count(self, |c| c.id_len += 1, |l| l.id_len += 1);
                if !self.quiet(kind::ID_LEN) {
                    self.trap(kind::ID_LEN, [(object::LEVEL, int(level)), (object::FIELD_LEN, gauge(p[3])), (object::IFINDEX, gauge(i)), fragment(p)]);
                }
            }
            E_MAX_AREA => {
                count(self, |c| c.max_area += 1, |_| {});
                if !self.quiet(kind::MAX_AREA) {
                    self.trap(kind::MAX_AREA, [(object::LEVEL, int(level)), (object::MAX_AREA, gauge(p[7])), (object::IFINDEX, gauge(i)), fragment(p)]);
                }
            }
            E_NO_AUTH | E_AUTH_TYPE => {
                count(self, |c| c.auth_type += 1, |l| l.auth_type += 1);
                self.circuit_trap(kind::AUTH_TYPE, i, level, [fragment(p)]);
            }
            E_DIGEST | E_PASSWORD => {
                count(self, |c| c.auth += 1, |l| l.auth += 1);
                self.circuit_trap(kind::AUTH, i, level, [fragment(p)]);
            }
            E_CHECKSUM => {
                count(self, |_| {}, |l| l.errors += 1);
                let id: LspId = LspView(p).id();
                if !self.quiet(kind::LSP_ERROR) {
                    let where_ = [(object::ERROR_OFFSET, gauge(0u32)), (object::ERROR_TLV, gauge(0u32))];
                    let what = [(object::LEVEL, int(level)), lsp(&id), (object::IFINDEX, gauge(i)), fragment(p)];
                    self.trap(kind::LSP_ERROR, what.into_iter().chain(where_));
                }
            }
            E_AREA | E_NO_AREA => {
                if !self.quiet(kind::AREA) {
                    self.trap(kind::AREA, [(object::IFINDEX, gauge(i)), fragment(p)]);
                }
            }
            _ if matches!(pdu, LAN_L1 | LAN_L2 | P2P) => self.circuit_trap(kind::REJECTED, i, level, [fragment(p)]),
            _ => {}
        }
    }

    pub(crate) fn adj_changed(&mut self, i: u32, key: (u8, SysId)) {
        let Some(c) = self.circuits.get_mut(&i) else { return };
        c.counts.changes += 1;
        let level = c.level;
        let Some(state) = c.adjs.get(&key).map(|a| a.state) else { return };
        let id = lsp_id(&node(&key.1, 0), 0);
        self.circuit_trap(kind::ADJACENCY, i, if key.0 == 0 { level } else { key.0 }, [lsp(&id), (object::ADJ_STATE, adj_state(state))]);
    }

    /// Somebody purged an LSP of ours, or had a newer one than we.
    pub(crate) fn own_received(&mut self, i: u32, l: u8, id: &LspId, purged: bool) {
        if !purged {
            self.lv_mut(l).counts.skips += 1;
        }
        self.circuit_trap(if purged { kind::OWN_PURGE } else { kind::SKIPPED }, i, l, [lsp(id)]);
    }

    pub(crate) fn numbers_used_up(&mut self, l: u8, id: &LspId) {
        self.lv_mut(l).counts.exceeded += 1;
        if !self.quiet(kind::EXCEED_MAX) {
            self.trap(kind::EXCEED_MAX, [(object::LEVEL, int(l)), lsp(id)]);
        }
    }

    pub(crate) fn too_large(&mut self, i: u32, l: u8, id: &LspId, size: usize) {
        self.circuit_trap(kind::TOO_LARGE, i, l, [(object::LSP_SIZE, gauge(size)), lsp(id)]);
    }

    /// Notice when we begin or cease to be overloaded.
    pub(crate) fn check_overload(&mut self) {
        let is = self.running() && self.overloaded();
        if std::mem::replace(&mut self.was_overloaded, is) == is {
            return;
        }
        let quiet = self.quiet(kind::OVERLOAD);
        for l in self.each_level().collect::<Vec<_>>() {
            self.lv_mut(l).counts.overloads += is as u32;
            if !quiet {
                let state = ([&ROOT[..], &[1, 2, 1, 1, 4, l as u32]].concat(), state(self, l));
                let level = ([&ROOT[..], &[1, 10, 1, object::LEVEL, 0]].concat(), int(l));
                self.out.push(Out::Trap(Trap { oid: [&ROOT[..], &[0, kind::OVERLOAD]].concat(), objects: vec![level, state] }));
            }
        }
    }
}

/// Of a route, as far as the MIB can say.
const MAX_PATHS: u32 = 32;
const _: () = assert!(L12 == 3);
