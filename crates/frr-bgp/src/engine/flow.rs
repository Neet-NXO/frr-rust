//! Flowspec (RFC 8955, RFC 8956): what rules mean, how they are written, and
//! their installation as packet filters.

use super::*;
use crate::debug::{self, dbg_log};
use crate::wire::aspath;
use rib_api::{FlowActions, FlowMatch, FlowRule, FragmentKind, Ranges};
use std::cmp::Ordering;

/// One component of a rule.
#[derive(Clone, Debug, PartialEq)]
pub enum Part {
    /// Destination (1) or source (2) with the bits to skip.
    Prefix(u8, Prefix, u8),
    /// (type, operators with their values).
    Ops(u8, Vec<(u8, u64)>),
}

const TCP_FLAGS: u8 = 9;
const FRAGMENT: u8 = 12;
const FLOW_LABEL: u8 = 13;

const AND: u8 = 0x40;
const LESS: u8 = 4;
const GREATER: u8 = 2;
const EQUAL: u8 = 1;
const NOT: u8 = 2;
const MATCH: u8 = 1;

fn front<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (x, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(x)
}

fn first<'a>(b: &mut &'a [u8]) -> Option<&'a u8> {
    front(b, 1).map(|x| &x[0])
}

impl Part {
    fn kind(&self) -> u8 {
        match self {
            Part::Prefix(t, ..) | Part::Ops(t, _) => *t,
        }
    }

    /// Takes one component off the front.
    fn take(b: &mut &[u8], v6: bool) -> Option<Part> {
        let t = *first(b)?;
        if t <= 2 && t != 0 {
            let len = *first(b)?;
            let skip = if v6 { *first(b)? } else { 0 };
            let max = if v6 { 128 } else { 32 };
            if len > max || skip > len {
                return None;
            }
            let bits = front(b, (len - skip).div_ceil(8) as usize)?;
            // The pattern starts after the bits to skip.
            let mut o = [0u8; 16];
            for i in 0..(len - skip) as usize {
                if bits[i / 8] & 0x80 >> (i % 8) != 0 {
                    let at = i + skip as usize;
                    o[at / 8] |= 0x80 >> (at % 8);
                }
            }
            let addr = if v6 { IpAddr::from(o) } else { IpAddr::from([o[0], o[1], o[2], o[3]]) };
            return Some(Part::Prefix(t, Prefix { addr, len }, skip));
        }
        if !(3..=FLOW_LABEL).contains(&t) || t == FLOW_LABEL && !v6 {
            return None;
        }
        let mut ops = vec![];
        loop {
            let op = *first(b)?;
            let v = front(b, 1 << (op >> 4 & 3))?;
            if op & AND != 0 && ops.is_empty() {
                return None;
            }
            ops.push((op, v.iter().fold(0, |a, x| a << 8 | *x as u64)));
            if op & 0x80 != 0 {
                return Some(Part::Ops(t, ops));
            }
        }
    }
}

/// The components of a rule, or `None` if it is malformed.
pub fn parse(mut b: &[u8], v6: bool) -> Option<Vec<Part>> {
    let mut v = vec![];
    while !b.is_empty() {
        v.push(Part::take(&mut b, v6)?);
    }
    Some(v).filter(|v| !v.is_empty())
}

/// The destination, or else the source, that a rule is about.
pub fn subject(raw: &[u8], v6: bool) -> Option<Prefix> {
    let parts = parse(raw, v6)?;
    let of = |t: u8| parts.iter().find_map(|p| if let Part::Prefix(k, q, _) = p { (*k == t).then_some(*q) } else { None });
    of(1).or_else(|| of(2))
}

/// The destination, if the rule has one with all its leading bits.
fn destination(raw: &[u8], v6: bool) -> Option<Prefix> {
    parse(raw, v6)?.into_iter().find_map(|p| if let Part::Prefix(1, q, 0) = p { Some(q) } else { None })
}

/// The rule that comes first in this order is applied first (RFC 8955, 5.1).
pub fn precedence(mut a: &[u8], mut b: &[u8], v6: bool) -> Ordering {
    loop {
        let (x, y) = (a, b);
        match (a.is_empty(), b.is_empty()) {
            (true, true) => return Ordering::Equal,
            // More conditions first.
            (true, false) => return Ordering::Greater,
            (false, true) => return Ordering::Less,
            _ => {}
        }
        let (Some(p), Some(q)) = (Part::take(&mut a, v6), Part::take(&mut b, v6)) else { return x.cmp(y) };
        let o = p.kind().cmp(&q.kind()).then_with(|| match (&p, &q) {
            (Part::Prefix(_, p, s), Part::Prefix(_, q, r)) => {
                let len = p.len.min(q.len);
                s.cmp(r).then_with(|| {
                    let (m, n) = (Prefix::new(p.addr, len), Prefix::new(q.addr, len));
                    // Of two that overlap the longer one, else the lower one.
                    if m == n { q.len.cmp(&p.len) } else { m.map(|x| x.addr).cmp(&n.map(|x| x.addr)) }
                })
            }
            _ => {
                let (p, q) = (&x[..x.len() - a.len()], &y[..y.len() - b.len()]);
                let n = p.len().min(q.len());
                p[..n].cmp(&q[..n]).then(q.len().cmp(&p.len()))
            }
        });
        if o != Ordering::Equal {
            return o;
        }
    }
}

const LONG: [&str; 13] = [
    "Destination Address", "Source Address", "IP Protocol", "Port", "Destination Port", "Source Port", "ICMP Type", "ICMP Code", "TCP Flags",
    "Packet Length", "DSCP field", "Packet Fragment", "Packet Flow Label",
];
const SHORT: [&str; 13] = ["to", "from", "proto", "port", "dstp", "srcp", "type", "code", "tcp", "pktlen", "dscp", "pktfrag", "flwlbl"];

/// (name, value) of each component, written as FRR does.
pub fn words(raw: &[u8], v6: bool, long: bool) -> Vec<(&'static str, String)> {
    let names = if long { &LONG } else { &SHORT };
    let text = |p: &Part| match p {
        Part::Prefix(_, p, skip) if v6 => format!("{p}/off {skip}"),
        Part::Prefix(_, p, _) => p.to_string(),
        Part::Ops(TCP_FLAGS | FRAGMENT, v) => {
            let mut s = String::new();
            for (i, (op, x)) in v.iter().enumerate() {
                if i > 0 {
                    s += if op & AND != 0 { ",&" } else { ",|" };
                }
                s += if op & MATCH != 0 { "= " } else { "∋ " };
                if op & NOT != 0 {
                    s += "! ";
                }
                s += &x.to_string();
            }
            s
        }
        Part::Ops(_, v) => {
            let one = |(op, x): &(u8, u64)| {
                let c: String = [(LESS, '<'), (GREATER, '>'), (EQUAL, '=')].iter().filter(|(b, _)| op & b != 0).map(|x| x.1).collect();
                format!("{c} {x} ")
            };
            v.iter().map(one).collect::<Vec<_>>().join(", ")
        }
    };
    parse(raw, v6).unwrap_or_default().iter().map(|p| (names[p.kind() as usize - 1], text(p))).collect()
}

/// One line for a rule.
pub fn text(raw: &[u8], v6: bool) -> String {
    words(raw, v6, false).iter().map(|(n, v)| format!("{n} {v}")).collect::<Vec<_>>().join(" ")
}

/// The numbers up to `max` that fulfil the operators.
fn ranges(ops: &[(u8, u64)], max: u16) -> Ranges {
    spans(ops, max as u64).into_iter().map(|(a, b)| (a as u16, b as u16)).collect()
}

fn spans(ops: &[(u8, u64)], max: u64) -> Vec<(u64, u64)> {
    let one = |(op, v): &(u8, u64)| {
        let mut r: Vec<(u64, u64)> = vec![];
        if op & LESS != 0 && *v > 0 {
            r.push((0, v - 1));
        }
        if op & EQUAL != 0 {
            r.push((*v, *v));
        }
        if op & GREATER != 0 && *v < max {
            r.push((v + 1, max));
        }
        r
    };
    let mut all = vec![];
    for g in ops.chunk_by(|_, b| b.0 & AND != 0) {
        let mut r = vec![(0, max)];
        for o in g {
            let o = one(o);
            r = r.iter().flat_map(|a| o.iter().map(move |b| (a.0.max(b.0), a.1.min(b.1)))).filter(|x| x.0 <= x.1).collect();
        }
        all.extend(r);
    }
    all.sort_unstable();
    let mut out: Vec<(u64, u64)> = vec![];
    for (a, b) in all {
        match out.last_mut() {
            Some(l) if a <= l.1 + 1 => l.1 = l.1.max(b),
            _ => out.push((a, b)),
        }
    }
    out
}

/// Do these bits fulfil the operators?
fn bits(ops: &[(u8, u64)], data: u64) -> bool {
    let one = |(op, v): &(u8, u64)| (if op & MATCH != 0 { data & v == *v } else { data & v != 0 }) != (op & NOT != 0);
    ops.chunk_by(|_, b| b.0 & AND != 0).any(|g| g.iter().all(one))
}

fn flags(ops: &[(u8, u64)]) -> Option<FlowMatch> {
    // The second octet of the header field is all that filters can look at.
    if ops.iter().any(|(_, v)| *v > 0xff) {
        return None;
    }
    Some(FlowMatch::TcpFlags(match ops {
        [(op, v)] if op & NOT == 0 && (op & MATCH != 0 || v.count_ones() == 1) => vec![(*v as u8, *v as u8)],
        _ => (0..=255u8).filter(|d| bits(ops, *d as u64)).map(|d| (0xff, d)).collect(),
    }))
}

/// The kinds of fragments that together are what the operators ask for.
/// `Some(None)`: any packet.
fn fragments(ops: &[(u8, u64)], v6: bool) -> Option<Option<FlowMatch>> {
    use FragmentKind::*;
    // Packets that can be told apart: whole, first, middle, last; each without and with "don't fragment".
    let states: Vec<u64> = [0, 4, 2, 2 | 8].iter().flat_map(|k| [*k, k | 1]).filter(|s| !v6 || s & 1 == 0).collect();
    let want: Vec<bool> = states.iter().map(|s| bits(ops, *s)).collect();
    if want.iter().all(|w| *w) {
        return Some(None);
    }
    let kinds: [(FragmentKind, fn(u64) -> bool); 5] =
        [(DontFragment, |s| s & 1 != 0), (IsFragment, |s| s & 2 != 0), (First, |s| s & 4 != 0), (Last, |s| s & 8 != 0), (NotFragment, |s| s & 14 == 0)];
    let mut have = vec![false; states.len()];
    let mut out = vec![];
    for (k, f) in kinds {
        let covers: Vec<bool> = states.iter().map(|s| f(*s)).collect();
        // Nothing unwanted, and something new.
        if covers.iter().zip(&want).all(|(c, w)| !c || *w) && covers.iter().zip(&have).any(|(c, h)| *c && !h) {
            have.iter_mut().zip(&covers).for_each(|(h, c)| *h |= c);
            out.push(k);
        }
    }
    (have == want).then_some(Some(FlowMatch::Fragment(out)))
}

/// The conditions of a rule, or `None` if filters cannot express them.
fn matches(raw: &[u8], v6: bool) -> Option<Vec<FlowMatch>> {
    let mut out = vec![];
    for p in parse(raw, v6)? {
        out.push(match p {
            Part::Prefix(t, p, skip) if skip != 0 => {
                let IpAddr::V6(value) = p.addr else { return None };
                let mask = (u128::MAX.checked_shr(skip as u32).unwrap_or(0) & u128::MAX.checked_shl(128 - p.len as u32).unwrap_or(0)).into();
                if t == 1 { FlowMatch::DestinationBits { mask, value } } else { FlowMatch::SourceBits { mask, value } }
            }
            Part::Prefix(t, p, _) => {
                let p = rib_api::Prefix::new(p.addr, p.len);
                if t == 1 { FlowMatch::Destination(p) } else { FlowMatch::Source(p) }
            }
            Part::Ops(t, v) => match t {
                3 => FlowMatch::Protocol(ranges(&v, 255)),
                4 => FlowMatch::Port(ranges(&v, u16::MAX)),
                5 => FlowMatch::DestinationPort(ranges(&v, u16::MAX)),
                6 => FlowMatch::SourcePort(ranges(&v, u16::MAX)),
                7 => FlowMatch::IcmpType(ranges(&v, 255)),
                8 => FlowMatch::IcmpCode(ranges(&v, 255)),
                TCP_FLAGS => flags(&v)?,
                10 => FlowMatch::Length(ranges(&v, u16::MAX)),
                11 => FlowMatch::Dscp(ranges(&v, 63)),
                FRAGMENT => match fragments(&v, v6)? {
                    Some(m) => m,
                    None => continue,
                },
                _ => FlowMatch::FlowLabel(spans(&v, 0xfffff).into_iter().map(|(a, b)| (a as u32, b as u32)).collect()),
            },
        });
    }
    Some(out)
}

/// What the extended communities ask for. A VRF is named by a route target.
#[derive(Default)]
struct Wish {
    act: FlowActions,
    vrf: Option<Vec<u8>>,
}

fn wish(a: &Attrs, v6: bool) -> Wish {
    let mut w = Wish::default();
    let rate = |c: &[u8]| {
        let r = f32::from_be_bytes([c[4], c[5], c[6], c[7]]);
        // No limit at all, or nothing sensible.
        (r.is_finite()).then_some(r.max(0.0) as u64)
    };
    let least = |x: &mut Option<u64>, r: Option<u64>| *x = x.iter().copied().chain(r).min();
    let mut next_hop = false;
    for c in a.ecomm.chunks_exact(8) {
        let first = w.vrf.is_none();
        match (c[0], c[1]) {
            (0x80, 6) => least(&mut w.act.rate_bytes, rate(c)),
            (0x80, 0xc) => least(&mut w.act.rate_packets, rate(c)),
            (0x80, 7) => w.act.continue_ = c[7] & 1 != 0,
            (0x80 | 0x81 | 0x82, 8) if first => {
                let mut t = c.to_vec();
                (t[0], t[1]) = (c[0] & 0x7f, 2);
                w.vrf = Some(t);
            }
            (0x80, 9) => w.act.set_dscp = Some(c[7] & 63),
            (1, 0xc) if !v6 => w.act.redirect_to = Some(IpAddr::from([c[2], c[3], c[4], c[5]])),
            (8, 0) => next_hop = true,
            _ => {}
        }
    }
    for c in a.other(attr::IPV6_EXT_COMMUNITIES).map_or(&[][..], |b| &b[..]).chunks_exact(20) {
        match (c[0], c[1]) {
            (0, 0xc) if v6 => w.act.redirect_to = <[u8; 16]>::try_from(&c[2..18]).ok().map(IpAddr::from),
            (0 | 0x80, 0xd) if w.vrf.is_none() => {
                let mut t = c.to_vec();
                (t[0], t[1]) = (0, 2);
                w.vrf = Some(t);
            }
            _ => {}
        }
    }
    if next_hop && w.act.redirect_to.is_none() && a.has(attr::F_NEXTHOP) && a.nexthop.is_ipv6() == v6 {
        w.act.redirect_to = Some(a.nexthop);
    }
    w
}

/// Redirection by an IPv6 address specific route target, in words.
pub fn ipv6_targets(a: &Attrs) -> Vec<String> {
    let v = a.other(attr::IPV6_EXT_COMMUNITIES).map_or(&[][..], |b| &b[..]);
    let ip = |c: &[u8]| std::net::Ipv6Addr::from(<[u8; 16]>::try_from(&c[2..18]).unwrap());
    let one = |c: &[u8]| match (c[0], c[1]) {
        (0 | 0x80, 0xd) => Some(format!("FS:redirect VRF RT:{}:{}", ip(c), u16::from_be_bytes([c[18], c[19]]))),
        (0, 0xc) => Some(format!("NH:{}:{}", ip(c), c[19])),
        _ => None,
    };
    v.chunks_exact(20).filter_map(one).collect()
}

impl Engine {
    /// The rule for one route, if it can be installed.
    fn flow_rule(&self, f: Family, raw: &[u8], a: &Attrs) -> Option<FlowRule> {
        let v6 = f == Family::V6Flowspec;
        let matches = matches(raw, v6)?;
        let Wish { mut act, vrf } = wish(a, v6);
        if let Some(rt) = vrf {
            let x = self.insts.iter().find(|x| {
                x.conf.vrf.is_some() && x.vrf_ready && [Family::V4Unicast, Family::V6Unicast].iter().any(|f| x.conf.af[*f as usize].redirect_import.contains(&rt))
            })?;
            act.redirect_vrf = Some(x.vrf);
        }
        Some(FlowRule { ipv6: v6, matches, actions: act, interfaces: vec![] })
    }

    /// Is this route in the packet filters?
    pub(super) fn flow_installed(&self, f: Family, raw: &[u8], a: &Attrs) -> bool {
        matches!(f, Family::V4Flowspec | Family::V6Flowspec) && self.rib.is_some() && self.flow_rule(f, raw, a).is_some()
    }

    /// Who announced a route: ORIGINATOR_ID, or else the address of the neighbour.
    fn originator(&self, from: PeerId, a: &Attrs) -> Option<IpAddr> {
        let p = self.peers[from as usize].as_ref()?;
        let id = a.x().originator.filter(|_| p.kind == PeerKind::Ibgp);
        Some(id.map_or_else(|| p.ip(), IpAddr::from))
    }

    /// Which rules are feasible (RFC 8955, section 6, and RFC 9117): those from our own
    /// domain, and those of a neighbour that has the best route to the destination, as long
    /// as nobody else has routes within it. FRR accepts all.
    ///
    /// Rules of VPNs are only passed on, and not checked.
    pub(super) fn flow_verify(&self, i: usize, f: Family, tab: &mut Tab, dirty: &[DestId]) {
        let (v6, unicast) = match f {
            Family::V4Flowspec => (false, Family::V4Unicast),
            Family::V6Flowspec => (true, Family::V6Unicast),
            _ => return,
        };
        let routes = self.insts[i].tabs[unicast as usize].as_ref();
        let best = |q: Prefix| {
            let t = routes?;
            let d = t.t.find(q.key().as_ref())?;
            let p = t.t.best(d)?;
            // Leaked routes are those of the neighbour in the other VRF.
            let from = t.origin.get(&(d, p.path_id)).filter(|_| p.peer == LOCAL).map_or(p.peer, |o| o.1);
            Some((from, &self.store.get(p.attr).attrs))
        };
        // Those that are feasible if nobody else has a route within the destination.
        let mut within: HashMap<Prefix, Vec<(DestId, usize, u32)>> = HashMap::new();
        for &d in dirty {
            let KeyRef::Raw(raw) = tab.t.key(d) else { continue };
            let to = destination(raw, v6);
            let route = to.and_then(|to| (0..=to.len).rev().find_map(|l| best(Prefix::new(to.addr, l)?)));
            for n in 0..tab.t.paths(d).len() {
                let p = tab.t.paths(d)[n];
                let peer = self.peers[p.peer as usize].as_ref();
                let a = &self.store.get(p.attr).attrs;
                let ours = |p: &Peer| p.kind != PeerKind::Ebgp && aspath::strip_confed(&a.as_path).is_empty();
                let ok = peer.is_none_or(|p| p.af(f).is_some_and(|x| x.any_flow) || ours(p)) || {
                    // From outside, also the last AS must be that of the route (RFC 9117, 5).
                    let same = |(from, r): (PeerId, &Attrs)| {
                        let (x, y) = (aspath::first_as(&a.as_path), aspath::first_as(&r.as_path));
                        let near = peer.is_some_and(|q| q.kind != PeerKind::Ebgp || x == y || x == Some(q.remote_as));
                        near && self.originator(from, r) == self.originator(p.peer, a)
                    };
                    let fits = route.filter(|r| same(*r));
                    if let (Some((_, r)), Some(to)) = (fits, to) {
                        within.entry(to).or_default().push((d, n, aspath::neighbor_as(&r.as_path)));
                    }
                    fits.is_some()
                };
                let x = &mut tab.t.paths_mut(d)[n];
                x.flags = x.flags & !P_INFEASIBLE | if ok { 0 } else { P_INFEASIBLE };
            }
        }
        let Some(routes) = routes.filter(|_| !within.is_empty()) else { return };
        let lens: BTreeSet<u8> = within.keys().map(|q| q.len).collect();
        for r in routes.t.iter() {
            let (Some(q), Some(p)) = (routes.t.key(r).prefix(unicast), routes.t.best(r)) else { continue };
            for l in lens.range(..q.len) {
                let Some(v) = Prefix::new(q.addr, *l).and_then(|to| within.get(&to)) else { continue };
                let from = aspath::neighbor_as(&self.store.get(p.attr).attrs.as_path);
                for (d, n, _) in v.iter().filter(|x| x.2 != from) {
                    tab.t.paths_mut(*d)[*n].flags |= P_INFEASIBLE;
                }
            }
        }
    }

    /// Unicast routes have changed: look again at the rules for these addresses.
    pub(super) fn flow_recheck(&mut self, i: usize) {
        let moved = std::mem::take(&mut self.insts[i].flow_moved);
        if moved.is_empty() {
            return;
        }
        for f in [Family::V4Flowspec, Family::V6Flowspec] {
            let v6 = f == Family::V6Flowspec;
            let Some(tab) = self.insts[i].tabs[f as usize].as_mut() else { continue };
            let affected = |to: Prefix| {
                // Around it, and within.
                (0..to.len).any(|l| Prefix::new(to.addr, l).is_some_and(|q| moved.contains(&q)))
                    || moved.range(to..).take_while(|q| to.contains_addr(q.addr)).any(|q| to.contains(q))
            };
            let all: Vec<DestId> = tab.t.iter().collect();
            for d in all {
                let KeyRef::Raw(raw) = tab.t.key(d) else { continue };
                if destination(raw, v6).is_some_and(affected) {
                    tab.touch(d, false);
                }
            }
        }
    }

    /// Look again at all rules, as the settings of a neighbour may have changed.
    pub(super) fn flow_recheck_all(&mut self) {
        for x in &mut self.insts {
            for f in [Family::V4Flowspec, Family::V6Flowspec] {
                let Some(tab) = x.tabs[f as usize].as_mut() else { continue };
                let all: Vec<DestId> = tab.t.iter().collect();
                all.into_iter().for_each(|d| tab.touch(d, false));
            }
        }
    }

    /// Bring the packet filters in line with the selected routes.
    pub(super) fn flow_update(&mut self) {
        if !std::mem::take(&mut self.flows_dirty) {
            return;
        }
        for i in 0..self.insts.len() {
            let x = &self.insts[i];
            let mut rules = vec![];
            for f in [Family::V4Flowspec, Family::V6Flowspec] {
                let Some(tab) = x.tabs[f as usize].as_ref().filter(|_| x.vrf_ready && !x.conf.no_rib) else { continue };
                let mut all: Vec<(&[u8], &Attrs)> = vec![];
                for d in tab.t.iter() {
                    if let (Some(p), KeyRef::Raw(raw)) = (tab.t.best(d), tab.t.key(d)) {
                        all.push((raw, &self.store.get(p.attr).attrs));
                    }
                }
                all.sort_by(|a, b| precedence(a.0, b.0, f == Family::V6Flowspec));
                let on = &x.conf.af[f as usize].local_install;
                rules.extend(all.iter().filter_map(|(raw, a)| self.flow_rule(f, raw, a)).map(|r| FlowRule { interfaces: on.clone(), ..r }));
            }
            let new = (x.vrf, rules);
            if new == x.flows {
                continue;
            }
            let old = std::mem::replace(&mut self.insts[i].flows, new);
            let Some(r) = &self.rib else { continue };
            // The VRF may have come back with another number.
            if old.0 != self.insts[i].vrf && !old.1.is_empty() {
                let _ = r.set_flows(old.0, vec![]);
            }
            let (vrf, rules) = &self.insts[i].flows;
            dbg_log!(debug::FLOWSPEC | debug::PBR, "flowspec: {} rules for VRF {}", rules.len(), vrf.0);
            if old.0 == *vrf || !rules.is_empty() {
                let _ = r.set_flows(*vrf, rules.clone());
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        assert_eq!(ranges(&[(0x01, 6), (0x81, 17)], 255), [(6, 6), (17, 17)]);
        // >= 1024 and < 2048, or 80
        assert_eq!(ranges(&[(0x13, 1024), (0x54, 2048), (0x81, 80)], u16::MAX), [(80, 80), (1024, 2047)]);
        assert_eq!(ranges(&[(0x86, 80)], u16::MAX), [(0, 79), (81, 65535)]);
        assert_eq!(ranges(&[(0x80, 80)], u16::MAX), []);
        assert_eq!(ranges(&[(0x87, 80)], u16::MAX), [(0, 65535)]);
        assert_eq!(ranges(&[(0xa1, 70000)], u16::MAX), []);
    }

    #[test]
    fn bit_fields() {
        use FragmentKind::*;
        assert_eq!(flags(&[(0x81, 0x12)]), Some(FlowMatch::TcpFlags(vec![(0x12, 0x12)])));
        let Some(FlowMatch::TcpFlags(v)) = flags(&[(0x81, 2), (0xc2, 0x10)]) else { panic!() };
        assert!(v.len() == 64 && v.iter().all(|x| x.0 == 0xff && x.1 & 0x12 == 2));
        assert_eq!(flags(&[(0x91, 0x100)]), None);
        let f = |o: &[(u8, u64)], v6| fragments(o, v6).map(|m| m.map(|m| if let FlowMatch::Fragment(k) = m { k } else { panic!() }));
        assert_eq!(f(&[(0x81, 1)], false), Some(Some(vec![DontFragment])));
        assert_eq!(f(&[(0x80, 6)], false), Some(Some(vec![IsFragment, First])));
        assert_eq!(f(&[(0x82, 2 | 4 | 8)], false), Some(Some(vec![NotFragment])));
        assert_eq!(f(&[(0x82, 1)], false), None);
        assert_eq!(f(&[(0x82, 1)], true), Some(None));
    }

    #[test]
    fn order() {
        // 10.0.0.0/8; 10.1.0.0/16; 10.1.0.0/16 and TCP; 9.0.0.0/8; only TCP; to 11.0.0.0/8 port 80
        let r: [&[u8]; 6] =
            [&[1, 8, 10], &[1, 16, 10, 1], &[1, 16, 10, 1, 3, 0x81, 6], &[1, 8, 9], &[3, 0x81, 6], &[1, 8, 11, 4, 0x81, 80]];
        let mut v: Vec<usize> = (0..6).collect();
        v.sort_by(|a, b| precedence(r[*a], r[*b], false));
        assert_eq!(v, [3, 2, 1, 0, 5, 4]);
        assert_eq!(precedence(&[3, 1, 6, 0x81, 17], &[3, 0x81, 6], false), Ordering::Less);
    }

    #[test]
    fn malformed() {
        for b in [&[][..], &[1, 33, 1, 2, 3, 4, 5], &[1, 24, 1, 2], &[3], &[3, 1, 6], &[3, 0xc1, 6], &[13, 0x81, 1], &[0, 1], &[14, 0x81, 1], &[5, 0x91, 1]] {
            assert_eq!(parse(b, false), None, "{b:?}");
            let mut one = vec![b.len() as u8];
            one.extend(b);
            assert_eq!(crate::wire::nlri::parse(Family::V4Flowspec, false, false, &one, |_| ()), None, "{b:?}");
        }
        // Bits 32 to 48 of an address.
        let p = parse(&[1, 48, 32, 0xab, 0xcd], true).unwrap();
        assert_eq!(p, [Part::Prefix(1, "0:0:abcd::/48".parse().unwrap(), 32)]);
    }
}
