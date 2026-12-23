//! Backup paths that are ready when an interface fails: loop-free alternates
//! (RFC 5286), remote ones (RFC 7490), and those with segments (RFC 9855).

use crate::conf::Tiebreak;
use crate::engine::*;
use crate::spf::*;
use crate::sr::{PrefixSid, P_NODE};
use crate::tlv::*;
use igp::graph::Hop;
use igp::lfa::{alternate, Alternate, Around, Before, Dest, Repair, Seg};
use rib_api::*;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};

/// Flag of an adjacency segment: it is for IPv6.
const A_V6: u8 = 0x80;
const A_BACKUP: u8 = 0x40;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Classic,
    Remote,
    Segments,
}

/// A backup next hop.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way {
    pub nh: Nh,
    /// Labels for the way, the outermost first.
    pub labels: Vec<u32>,
    /// The label that the prefix segment has after those.
    pub inner: Option<u32>,
}

impl Way {
    /// All labels. `segment`: for packets of the prefix segment.
    pub fn stack(&self, segment: bool) -> Option<Labels> {
        if segment && self.inner.is_none() {
            return None;
        }
        let all: Vec<u32> = self.labels.iter().copied().chain(self.inner.filter(|l| *l != Labels::IMPLICIT_NULL)).collect();
        Labels::new(&all)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub kind: Kind,
    pub cost: u32,
    pub ways: Vec<Way>,
}

/// Backups for one topology.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protection {
    pub routes: BTreeMap<Prefix, Backup>,
    /// For the adjacencies themselves, by interface and neighbour.
    pub adjs: BTreeMap<(u32, SysId), Vec<Way>>,
    /// Labels that LDP should find out: which one a remote router has for a prefix.
    pub remote: BTreeSet<(Ipv4Addr, Prefix)>,
}

/// What LDP says about a remote router.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RemoteLabels {
    /// Its label for the prefix.
    pub label: u32,
    /// The labels that our neighbours have for the way to it.
    pub hops: Vec<(IpAddr, u32)>,
}

/// Everything about one tree that does not depend on what fails.
struct Work<'a> {
    e: &'a Engine,
    l: u8,
    t: &'a Tree,
    routes: &'a BTreeMap<Prefix, Route>,
    before: Before<'a>,
    /// Who has each prefix, and what it costs there.
    at: BTreeMap<Prefix, Vec<(u32, u32)>>,
    sids: HashMap<u32, PrefixSid>,
    adj_sids: HashMap<(u32, u32), u32>,
}

/// Prefixes that matter more come first: 0 is critical, 3 low.
pub fn priority(e: &Engine, p: &Prefix) -> u8 {
    let named = e.conf.spf_priority.iter().position(|n| n.as_ref().is_some_and(|n| e.conf.filters.access_list(n, p) == Some(true)));
    named.map_or(if *p == Prefix::host(p.addr()) { 2 } else { 3 }, |i| i as u8)
}

impl Engine {
    /// Backups for the routes of a tree.
    pub(crate) fn protect(&self, l: u8, t: &Tree, frags: &[Frags], routes: &BTreeMap<Prefix, Route>) -> Protection {
        let mut out = Protection::default();
        let i = l as usize - 1;
        let on: Vec<&Circuit> = self.circuits.values().filter(|c| c.active() && c.level & l != 0 && (c.conf.frr[i].lfa || c.conf.frr[i].ti && self.sr_on())).collect();
        if on.is_empty() || t.spt.order.is_empty() {
            return out;
        }
        let w = Work::new(self, l, t, frags, routes, on.iter().any(|c| !c.conf.frr[i].lfa));
        for c in on {
            let f = &c.conf.frr[i];
            if f.lfa {
                w.classic(c, &mut out);
                if f.remote {
                    w.remote(c, &mut out);
                }
                continue;
            }
            if f.node {
                w.segments(c, true, &mut out);
            }
            if !f.node || f.link_fallback {
                w.segments(c, false, &mut out);
            }
        }
        out
    }

    /// Tell LDP which remote labels we need now.
    pub(crate) fn ask_remote(&mut self) {
        let want: BTreeSet<_> = self.levels.iter().flat_map(|l| &l.trees).flat_map(|t| &t.backup.remote).copied().collect();
        if want != self.asked {
            self.remote.retain(|k, _| want.contains(k));
            self.asked.clone_from(&want);
            self.out.push(Out::Remote(want));
        }
    }

    /// An answer from LDP: the labels, or none any more.
    pub fn remote_labels(&mut self, pq: Ipv4Addr, p: Prefix, new: Option<RemoteLabels>) {
        let k = (pq, p);
        if !self.asked.contains(&k) || self.remote.get(&k) == new.as_ref() {
            return;
        }
        match new {
            Some(x) => drop(self.remote.insert(k, x)),
            None => drop(self.remote.remove(&k)),
        }
        self.spf_levels(crate::conf::L12);
    }

    /// LDP has come or gone: it knows of nothing. Returns what to ask it for.
    pub fn remote_reset(&mut self) -> BTreeSet<(Ipv4Addr, Prefix)> {
        if !self.remote.is_empty() {
            self.remote.clear();
            self.spf_levels(crate::conf::L12);
        }
        self.asked.clone()
    }

    /// The tree that a route is from.
    fn tree_of(&self, l: u8, algo: u8, v6: bool) -> Option<&Tree> {
        let x = self.lv(l);
        let trees = if algo == 0 { &x.trees } else { &x.flex.get(&algo)?.trees };
        trees.iter().find(|t| t.v6 == v6)
    }

    pub fn backup(&self, l: u8, algo: u8, p: &Prefix) -> Option<&Backup> {
        self.tree_of(l, algo, p.is_ipv6())?.backup.routes.get(p)
    }

    /// Next hops for when the others of the route fail. `segment`: for packets that
    /// come with the label of the prefix segment.
    pub(crate) fn backups(&self, l: u8, algo: u8, p: &Prefix, segment: bool) -> Vec<NextHop> {
        self.backup(l, algo, p).map_or(vec![], |b| self.next_hops(&b.ways, segment))
    }

    pub(crate) fn next_hops(&self, ways: &[Way], segment: bool) -> Vec<NextHop> {
        let one = |w: &Way| {
            let mut h = self.via(w.nh.ifindex, w.nh.gw);
            let s = w.stack(segment)?;
            if !s.is_empty() {
                h.encap = Encap::Mpls(s);
            }
            h.backup = true;
            Some(h)
        };
        ways.iter().filter_map(one).collect()
    }

    /// How to reach a neighbour when the link to it fails.
    pub(crate) fn adjacency_backup(&self, c: &Circuit, a: &Adj, v6: bool) -> &[Way] {
        let of = |l| self.tree_of(l, 0, v6)?.backup.adjs.get(&(c.ifindex, a.sys));
        self.each_level().find_map(of).map_or(&[], |w| w)
    }
}

impl<'a> Work<'a> {
    fn new(e: &'a Engine, l: u8, t: &'a Tree, frags: &[Frags], routes: &'a BTreeMap<Prefix, Route>, segments: bool) -> Work<'a> {
        let mut w = Work { e, l, t, routes, before: Before::new(&t.graph, &t.spt), at: BTreeMap::new(), sids: HashMap::new(), adj_sids: HashMap::new() };
        for &n in &t.spt.order {
            let f = &frags[n as usize];
            if f.id[6] != 0 || !e.counts(l, t, n, f) {
                continue;
            }
            for (p, r) in e.announced(l, t, f) {
                if routes.get(&p).is_some_and(|x| x.down == r.down) {
                    w.at.entry(p).or_default().push((n, r.metric));
                }
                if let Some(s) = crate::sr::prefix_sid(r.subs, t.algo).filter(|s| s.flags & P_NODE != 0) {
                    w.sids.entry(n).or_insert(s);
                }
            }
            if segments && n != t.spt.root {
                w.links_of(n, f);
            }
        }
        w
    }

    /// Learn the adjacency segments of a router.
    fn links_of(&mut self, n: u32, f: &Frags) {
        for (k, v) in f.list.iter().flat_map(|x| x.tlvs()) {
            let _ = is_reach(k, v, |r| {
                if r.mt != self.t.mt {
                    return;
                }
                for (t, v) in Tlvs(r.subs).filter(|(t, _)| matches!(t, 31 | 32)) {
                    let at = if t == 31 { 2 } else { 8 };
                    let to = if t == 31 { Some(r.node) } else { v.get(2..8).map(|s| node(&sys(s), 0)) };
                    let (Some(to), Some([a, b, c])) = (to.and_then(|n| self.t.index.get(&n)), v.get(at..)) else { continue };
                    if v[0] & A_V6 != 0 && !self.t.v6 || v[0] & A_V6 == 0 && self.t.v6 {
                        continue;
                    }
                    let label = u32::from_be_bytes([0, *a, *b, *c]) & 0xf_ffff;
                    let known = self.adj_sids.entry((n, *to)).or_insert(label);
                    if v[0] & A_BACKUP == 0 {
                        *known = label;
                    }
                }
            });
        }
    }

    /// Routes that need `c` and have no backup yet.
    fn open(&self, c: &Circuit, out: &Protection) -> Vec<(Prefix, &'a Route)> {
        let limit = self.e.conf.lfa[self.l as usize - 1].limit.unwrap_or(3);
        let ok = |p: &Prefix, r: &Route| {
            p.is_ipv6() == self.t.v6 && !r.nhs.is_empty() && r.nhs.iter().all(|n| n.ifindex == c.ifindex) && priority(self.e, p) <= limit && !out.routes.contains_key(p)
        };
        self.routes.iter().filter(|(p, r)| ok(p, r)).map(|(p, r)| (*p, r)).collect()
    }

    /// First hops of a route.
    fn hops(&self, at: &[(u32, u32)], cost: u32) -> Vec<Hop> {
        let s = &self.t.spt;
        let mut v: Vec<Hop> = at.iter().filter(|(n, m)| s.dist[*n as usize].saturating_add(*m) == cost).flat_map(|(n, _)| s.hops(*n)).copied().collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    fn nh(&self, h: Hop) -> Option<Nh> {
        self.e.resolve(self.l, self.t, &[h]).first().copied()
    }

    fn sys(&self, n: u32) -> SysId {
        sys(&self.t.nodes[n as usize])
    }

    /// The label of the prefix segment on packets that are at `n` next.
    fn inner(&self, r: &Route, at: &[(u32, u32)], n: u32) -> Option<u32> {
        self.e.out_label(self.l, r.sid.as_ref()?, &self.sys(n), at.iter().any(|a| a.0 == n), self.t.v6)
    }

    fn put(&self, out: &mut Protection, p: Prefix, kind: Kind, cost: u32, mut ways: Vec<Way>) {
        if self.e.conf.lfa[self.l as usize - 1].no_sharing {
            ways.truncate(1);
        }
        if !ways.is_empty() {
            out.routes.insert(p, Backup { kind, cost, ways });
        }
    }

    // ---- RFC 5286 ----

    fn classic(&self, c: &Circuit, out: &mut Protection) {
        let i = self.l as usize - 1;
        let (g, root) = (&self.t.graph, self.t.spt.root);
        let mut others: Vec<(Hop, u32)> = vec![];
        for e in g.edges(root).iter().filter(|e| e.link != c.ifindex && e.cost < 0xff_ffff) {
            let Some(d) = self.e.circuits.get(&e.link).filter(|d| !c.conf.frr[i].exclude.contains(&d.name)) else { continue };
            let one = |n: u32| (Hop { link: d.ifindex, node: n }, e.cost);
            if g.flags(e.to).pseudo {
                others.extend(g.edges(e.to).iter().filter(|x| x.to != root).map(|x| one(x.to)));
            } else {
                others.push(one(e.to));
            }
        }
        let others: Vec<(Hop, u32, Nh)> = others.into_iter().filter(|(h, _)| !g.flags(h.node).no_transit).filter_map(|(h, c)| Some((h, c, self.nh(h)?))).collect();
        let net = g.edges(root).iter().find(|e| e.link == c.ifindex && g.flags(e.to).pseudo).map(|e| e.to);
        for (p, r) in self.open(c, out) {
            let Some(at) = self.at.get(&p) else { continue };
            let Some(first) = self.hops(at, r.cost).first().copied() else { continue };
            let mut found: Vec<(Alternate, Nh)> = others.iter().filter_map(|(h, cost, nh)| Some((alternate(&self.before, *h, *cost, at, r.cost, first, net)?, *nh))).collect();
            for (_, t) in &self.e.conf.lfa[i].tiebreak {
                let best = found.iter().map(|x| x.0.cost).min();
                let keep = |a: &Alternate| match t {
                    Tiebreak::Downstream => a.downstream,
                    Tiebreak::LowestMetric => Some(a.cost) == best,
                    Tiebreak::NodeProtecting => a.node,
                };
                // A rule that nobody meets does not count.
                if found.iter().any(|x| keep(&x.0)) {
                    found.retain(|x| keep(&x.0));
                }
            }
            let Some(cost) = found.iter().map(|x| x.0.cost).min() else { continue };
            let ways = found.iter().map(|(a, nh)| Way { nh: *nh, labels: vec![], inner: self.inner(r, at, a.hop.node) }).collect();
            self.put(out, p, Kind::Classic, cost, ways);
        }
    }

    /// The repairs for a route, with the cost of the new paths.
    fn repairs(&self, a: &Around, r: &Route, all: &[(u32, u32)]) -> Option<(u32, Vec<Repair>)> {
        let far = |x: &&(u32, u32)| a.spt.dist[x.0 as usize].saturating_add(x.1);
        let cost = all.iter().filter(|x| a.spt.reached(x.0)).map(|x| far(&x)).min()?;
        let at: Vec<(u32, u32)> = all.iter().filter(|x| a.spt.reached(x.0) && far(x) == cost).copied().collect();
        let before = self.hops(all, r.cost);
        let mut hops: Vec<Hop> = at.iter().flat_map(|x| a.spt.hops(x.0)).copied().collect();
        hops.sort_unstable();
        hops.dedup();
        let d = Dest { at: &at, all, cost: r.cost };
        Some((cost, hops.into_iter().filter_map(|h| a.repair(h, &before, &d)).collect()))
    }

    // ---- RFC 7490 ----

    fn remote(&self, c: &Circuit, out: &mut Protection) {
        let i = self.l as usize - 1;
        let conf = &self.e.conf;
        // Tunnels of LDP end at a router's address.
        let id = |n: u32| self.e.lv(self.l).caps.get(&self.sys(n)).map(|c| c.router).filter(|r| !r.is_unspecified());
        let far = |n: u32, d: u32| {
            let ok = |r: Ipv4Addr| conf.lfa[i].remote_list.as_ref().is_none_or(|l| conf.filters.prefix_list(l, &Prefix::host(r.into())) == Some(true));
            c.conf.frr[i].remote_max.is_none_or(|m| d <= m) && id(n).is_some_and(ok)
        };
        let a = Around::new(&self.before, c.ifindex, false, &far, &|_, _| false);
        for (p, r) in self.open(c, out) {
            let Some(at) = self.at.get(&p) else { continue };
            let Some((cost, found)) = self.repairs(&a, r, at) else { continue };
            let mut ways = vec![];
            for x in found {
                let Some(nh) = self.nh(x.hop) else { continue };
                let inner = self.inner(r, at, x.end);
                match x.segs[..] {
                    [] => ways.push(Way { nh, labels: vec![], inner }),
                    [Seg::Node(n)] => {
                        let Some(pq) = id(n) else { continue };
                        out.remote.insert((pq, p));
                        let Some(known) = self.e.remote.get(&(pq, p)) else { continue };
                        let Some(first) = known.hops.iter().find(|h| h.0 == nh.gw).map(|h| h.1) else { continue };
                        // The remote router's label leads to the prefix by itself.
                        let labels = [first, known.label].into_iter().filter(|l| *l != Labels::IMPLICIT_NULL).collect();
                        ways.push(Way { nh, labels, inner: r.sid.map(|_| Labels::IMPLICIT_NULL) });
                    }
                    _ => {}
                }
            }
            self.put(out, p, Kind::Remote, cost, ways);
        }
    }

    // ---- RFC 9855 ----

    fn segments(&self, c: &Circuit, nodes: bool, out: &mut Protection) {
        let caps = &self.e.lv(self.l).caps;
        let can_node = |n: u32, _| self.sids.contains_key(&n) && caps.get(&self.sys(n)).is_some_and(|c| c.srgb.is_some());
        let can_adj = |a: u32, b: u32| self.adj_sids.contains_key(&(a, b));
        let a = Around::new(&self.before, c.ifindex, nodes, &can_node, &can_adj);
        for (p, r) in self.open(c, out) {
            let Some(at) = self.at.get(&p) else { continue };
            let Some((cost, found)) = self.repairs(&a, r, at) else { continue };
            let ways = found.iter().filter_map(|x| self.way(x, self.inner(r, at, x.end))).collect();
            self.put(out, p, Kind::Segments, cost, ways);
        }
        if self.t.algo != 0 {
            return;
        }
        for x in c.ups(self.l) {
            let Some(n) = self.t.index.get(&node(&x.sys, 0)).filter(|n| a.spt.reached(**n)) else { continue };
            if out.adjs.contains_key(&(c.ifindex, x.sys)) {
                continue;
            }
            let ways: Vec<Way> = a.spt.hops(*n).iter().filter_map(|h| self.way(&a.repair_to(*h, *n)?, None)).collect();
            if !ways.is_empty() {
                out.adjs.insert((c.ifindex, x.sys), ways);
            }
        }
    }

    /// A repair in labels.
    fn way(&self, x: &Repair, inner: Option<u32>) -> Option<Way> {
        let mut at = x.hop.node;
        let mut labels = vec![];
        for s in &x.segs {
            match s {
                Seg::Node(n) => {
                    labels.push(self.e.out_label(self.l, self.sids.get(n)?, &self.sys(at), at == *n, self.t.v6)?);
                    at = *n;
                }
                Seg::Adj(a, b) => {
                    labels.push(*self.adj_sids.get(&(*a, *b))?);
                    at = *b;
                }
            }
        }
        let w = Way { nh: self.nh(x.hop)?, labels, inner };
        let max = self.e.conf.sr.msd.filter(|m| *m != 0).map_or(Labels::MAX, |m| m as usize);
        w.stack(false).filter(|s| s.as_slice().len() <= max)?;
        Some(w)
    }
}

/// Numbers for `show isis fast-reroute summary`, by priority: classic, remote,
/// with segments, several next hops, all.
pub fn numbers(e: &Engine, l: u8, v6: bool) -> [[u32; 4]; 5] {
    let mut out = [[0; 4]; 5];
    let Some(t) = e.tree_of(l, 0, v6) else { return out };
    for (p, r) in e.lv(l).routes.iter().filter(|(p, r)| p.is_ipv6() == v6 && !r.nhs.is_empty()) {
        let i = priority(e, p) as usize;
        out[4][i] += 1;
        if r.nhs.len() > 1 {
            out[3][i] += 1;
        }
        if let Some(b) = t.backup.routes.get(p) {
            out[b.kind as usize][i] += 1;
        }
    }
    out
}
