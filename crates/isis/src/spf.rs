//! From the database to routes.

use crate::conf::{L1, L12, L2};
use crate::engine::*;
use crate::tlv::*;
use igp::graph::{Builder, Edge, Graph, Hop, NodeFlags, Spt, NONE};
use igp::timer::Ms;
use rib_api::*;
use crate::sr::{prefix_sid, Caps, Fad, Flex, PrefixSid, P_VALUE};
use std::collections::{BTreeMap, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

pub const DISTANCE: u8 = 115;

/// Shortest paths of one topology at one level.
#[derive(Clone, Debug, Default)]
pub struct Tree {
    pub v6: bool,
    pub mt: u16,
    /// 0, or a flexible algorithm.
    pub algo: u8,
    pub nodes: Vec<NodeId>,
    pub index: HashMap<NodeId, u32>,
    pub graph: Graph,
    pub spt: Spt,
    pub backup: crate::lfa::Protection,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Nh {
    pub ifindex: u32,
    pub gw: IpAddr,
    /// The neighbour.
    pub sys: SysId,
}

#[derive(Clone, Debug)]
pub struct Route {
    pub cost: u32,
    /// None for what we announce ourselves.
    pub nhs: Arc<[Nh]>,
    /// The routers it is from.
    pub from: Vec<SysId>,
    pub down: bool,
    pub external: bool,
    pub subs: Box<[u8]>,
    pub sid: Option<PrefixSid>,
    pub since: Ms,
}

impl PartialEq for Route {
    fn eq(&self, o: &Route) -> bool {
        (self.cost, &self.nhs, &self.from, self.down, self.external, &self.subs, self.sid) == (o.cost, &o.nhs, &o.from, o.down, o.external, &o.subs, o.sid)
    }
}

/// The fragments of one node's LSPs.
pub(crate) struct Frags<'a> {
    pub id: NodeId,
    pub list: Vec<LspView<'a>>,
}

impl Frags<'_> {
    fn overloaded(&self, mt: u16) -> bool {
        if mt == MT_STD {
            return self.list[0].flags() & F_OL != 0;
        }
        self.list[0].tlvs().of(T_MT).flat_map(|v| v.chunks_exact(2)).any(|c| {
            let v = u16::from_be_bytes([c[0], c[1]]);
            v & 0xfff == mt && v & 0x8000 != 0
        })
    }
}

impl Engine {
    pub(crate) fn alive(&self, l: u8) -> Vec<Frags<'_>> {
        let mut out: Vec<Frags> = vec![];
        for (id, x) in self.lv(l).db.iter().filter(|(_, x)| !x.dead()) {
            let n = node_of(id);
            match out.last_mut() {
                Some(f) if f.id == n => f.list.push(x.view()),
                // The others are worth nothing without the first one.
                _ if id[7] == 0 => out.push(Frags { id: n, list: vec![x.view()] }),
                _ => {}
            }
        }
        out
    }

    /// Our own links, as they are now and not as last announced.
    fn root_edges(&self, l: u8, v6: bool, mt: u16, fad: Option<&Fad>, index: &HashMap<NodeId, u32>) -> Vec<Edge> {
        let mut out = vec![];
        for c in self.circuits.values().filter(|c| c.active() && c.level & l != 0) {
            if fad.is_some() && !Engine::link_ok(fad, &self.link_subs(c, l, None)) {
                continue;
            }
            let cost = self.out_metric(c, l);
            let usable = |a: &&Adj| a.mt.contains(&mt) && self.next_hop(c, a, v6).is_some();
            if c.kind == Kind::Lan {
                let dis = &c.lv[l as usize - 1].dis;
                if dis[6] != 0 && c.ups(l).any(|a| usable(&a)) {
                    out.extend(index.get(dis).map(|to| Edge { to: *to, cost, link: c.ifindex }));
                }
            } else {
                out.extend(c.ups(l).filter(usable).filter_map(|a| index.get(&node(&a.sys, 0))).map(|to| Edge { to: *to, cost, link: c.ifindex }));
            }
        }
        out
    }

    pub(crate) fn next_hop(&self, c: &Circuit, a: &Adj, v6: bool) -> Option<IpAddr> {
        if v6 {
            a.addr6().filter(|_| !c.ll6.is_empty()).map(IpAddr::V6)
        } else {
            let ours = self.addrs4(c);
            a.addr4(ours).filter(|_| !ours.is_empty()).map(IpAddr::V4)
        }
    }

    fn tree(&self, l: u8, v6: bool, fad: Option<&Fad>, frags: &[Frags]) -> Tree {
        let mt = if v6 { self.conf.v6_mt() } else { MT_STD };
        let mut t = Tree { v6, mt, algo: fad.map_or(0, |f| f.algo), ..Default::default() };
        let me = node(&self.conf.sys, 0);
        t.nodes = frags.iter().map(|f| f.id).collect();
        t.index = t.nodes.iter().enumerate().map(|(i, n)| (*n, i as u32)).collect();
        let Some(root) = t.index.get(&me).copied() else { return t };
        let mut b = Builder::default();
        for f in frags {
            let pseudo = f.id[6] != 0;
            b.node(NodeFlags { pseudo, no_transit: !pseudo && f.overloaded(mt) });
            if f.id == me {
                self.root_edges(l, v6, mt, fad, &t.index).into_iter().for_each(|e| b.edge(e));
                continue;
            }
            if !pseudo && !speaks(f, v6, mt) {
                continue;
            }
            // Only those who take part in an algorithm know where to send its packets.
            if let Some(x) = fad.filter(|_| !pseudo) {
                if !self.lv(l).caps.get(&sys(&f.id)).is_some_and(|c| c.algos.contains(&x.algo)) {
                    continue;
                }
            }
            // Pseudonodes are the same in all topologies.
            let mt = if pseudo { MT_STD } else { mt };
            for (k, v) in f.list.iter().flat_map(|x| x.tlvs()) {
                let _ = is_reach(k, v, |r| {
                    if let Some(to) = t.index.get(&r.node).filter(|_| r.mt == mt && (pseudo || fad.is_none() || Engine::link_ok(fad, r.subs))) {
                        b.edge(Edge { to: *to, cost: r.metric, link: NONE });
                    }
                });
            }
        }
        t.graph = b.build().two_way();
        t.spt = t.graph.spt(root);
        t
    }

    /// The neighbours that first hops stand for.
    pub(crate) fn resolve(&self, l: u8, t: &Tree, hops: &[Hop]) -> Arc<[Nh]> {
        let one = |h: &Hop| {
            let c = self.circuits.get(&h.link)?;
            let s = sys(t.nodes.get(h.node as usize)?);
            let a = c.ups(l).find(|a| a.sys == s && a.mt.contains(&t.mt))?;
            Some(Nh { ifindex: h.link, gw: self.next_hop(c, a, t.v6)?, sys: s })
        };
        let mut v: Vec<Nh> = hops.iter().filter_map(one).collect();
        v.sort();
        v.dedup();
        v.into()
    }

    pub(crate) fn run_spf(&mut self, l: u8) {
        self.rib_dirty = true;
        if l == 0 || !self.running() || self.conf.is_type & l == 0 {
            return;
        }
        let t0 = std::time::Instant::now();
        if self.compute(l) {
            // Our LSP says in which algorithms we take part.
            self.changed(l);
        }
        self.sr.check = true;
        self.fabric_topology();
        self.ask_remote();
        let now = self.now;
        let x = &mut self.levels[l as usize - 1];
        x.spf.ran(now);
        x.spf_runs += 1;
        x.spf_last = now;
        x.spf_us = t0.elapsed().as_micros() as u64;
    }

    /// Paths and routes from the database as it is. Returns whether there are other
    /// definitions of algorithms now.
    pub(crate) fn compute(&mut self, l: u8) -> bool {
        let now = self.now;
        let caps: BTreeMap<SysId, Caps> = self.alive(l).iter().filter(|f| f.id[6] == 0).map(|f| (sys(&f.id), Caps::parse(f.list.iter().flat_map(|x| x.tlvs().of(T_CAP))))).collect();
        let fads = self.elect_fads(&caps);
        let part = fads != self.lv(l).fads;
        let x = self.lv_mut(l);
        (x.caps, x.fads) = (caps, fads);
        let mut table: BTreeMap<Prefix, Route> = BTreeMap::new();
        let frags = self.alive(l);
        let families = [(false, self.circuits.values().any(|c| c.conf.v4)), (true, self.circuits.values().any(|c| c.conf.v6))];
        let mut trees: Vec<Tree> = families.into_iter().filter(|f| f.1).map(|f| self.tree(l, f.0, None, &frags)).collect();
        for t in &trees {
            self.collect(l, t, &frags, &mut table);
        }
        for t in &mut trees {
            t.backup = self.protect(l, t, &frags, &table);
        }
        let mut flex = BTreeMap::new();
        for (a, (_, fad)) in self.lv(l).fads.iter().filter(|f| f.1 .1.supported() && self.sr_on()) {
            let mut trees: Vec<Tree> = families.into_iter().filter(|f| f.1).map(|f| self.tree(l, f.0, Some(fad), &frags)).collect();
            let mut routes = BTreeMap::new();
            for t in &trees {
                self.collect(l, t, &frags, &mut routes);
            }
            for t in &mut trees {
                t.backup = self.protect(l, t, &frags, &routes);
            }
            flex.insert(*a, Flex { fad: fad.clone(), trees, routes });
        }
        let x = &mut self.levels[l as usize - 1];
        for (p, r) in &mut table {
            r.since = x.routes.get(p).filter(|o| *o == r).map_or(now, |o| o.since);
        }
        x.routes = table;
        x.flex = flex;
        x.trees = trees;
        part
    }

    /// Can the node have prefixes in the tree?
    pub(crate) fn counts(&self, l: u8, t: &Tree, n: u32, f: &Frags) -> bool {
        (n == t.spt.root || speaks(f, t.v6, t.mt)) && (t.algo == 0 || own_or_takes_part(self, l, t, &f.id))
    }

    /// The prefixes of a node, with a default route to level 2 if it leads there.
    pub(crate) fn announced<'a>(&self, l: u8, t: &Tree, f: &Frags<'a>) -> BTreeMap<Prefix, IpReach<'a>> {
        let mut wide: BTreeMap<Prefix, IpReach> = BTreeMap::new();
        let mut narrow: BTreeMap<Prefix, IpReach> = BTreeMap::new();
        for (k, v) in f.list.iter().flat_map(|x| x.tlvs()) {
            let _ = ip_reach(k, v, |r| {
                if r.mt == t.mt && r.prefix.is_ipv6() == t.v6 && r.metric <= MAX_WIDE {
                    let m = if r.narrow { &mut narrow } else { &mut wide };
                    m.entry(r.prefix).and_modify(|o| if r.metric < o.metric { *o = r }).or_insert(r);
                }
            });
        }
        for (p, r) in narrow {
            wide.entry(p).or_insert(r);
        }
        if t.v6 && t.algo == 0 {
            // A locator is usually there as a prefix as well, which then counts.
            for (_, v) in f.list.iter().flat_map(|x| x.tlvs()).filter(|x| x.0 == T_SRV6) {
                let _ = crate::srv6::locators(v, |mt, prefix, metric, down, _| {
                    if mt == t.mt && metric <= MAX_WIDE {
                        wide.entry(prefix).or_insert(IpReach { mt, prefix, metric, down, external: false, subs: &[], narrow: false });
                    }
                });
            }
        }
        let any = if t.v6 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) };
        let to_l2 = t.algo == 0 && l == L1 && f.id != node(&self.conf.sys, 0) && !self.conf.att_ignore && !self.l2_up();
        if to_l2 && f.list[0].flags() & F_ATT != 0 {
            let r = IpReach { mt: t.mt, prefix: any, metric: 0, down: false, external: false, subs: &[], narrow: false };
            wide.entry(any).or_insert(r);
        }
        wide
    }

    fn collect(&self, l: u8, t: &Tree, frags: &[Frags], table: &mut BTreeMap<Prefix, Route>) {
        let mut sets: HashMap<u32, Arc<[Nh]>> = HashMap::new();
        // The first one to use an index keeps it.
        let mut taken: HashMap<(u32, bool), Prefix> = HashMap::new();
        for n in &t.spt.order {
            let f = &frags[*n as usize];
            if f.id[6] != 0 || !self.counts(l, t, *n, f) {
                continue;
            }
            let dist = t.spt.dist[*n as usize];
            let nhs = sets.entry(t.spt.set_id(*n)).or_insert_with(|| self.resolve(l, t, t.spt.hops(*n))).clone();
            let own = *n == t.spt.root;
            if nhs.is_empty() && !own {
                continue;
            }
            let who = sys(&f.id);
            for (p, r) in self.announced(l, t, f) {
                let mut sid = if self.sr_on() { prefix_sid(r.subs, t.algo) } else { None };
                if let Some(s) = sid {
                    let first = *taken.entry((s.value, s.flags & P_VALUE != 0)).or_insert(p);
                    if first != p {
                        module_api::warn!("ISIS {}: {p} and {first} have the same segment {}", self.conf.tag, s.value);
                        sid = None;
                    }
                }
                if t.algo != 0 && sid.is_none() {
                    continue;
                }
                let cost = dist.saturating_add(r.metric);
                match table.get_mut(&p) {
                    Some(o) if (o.down, o.cost) < (r.down, cost) => {}
                    // What we have ourselves needs no way to others.
                    Some(o) if (o.down, o.cost) == (r.down, cost) => {
                        if !o.nhs.is_empty() && !own {
                            let mut v: Vec<Nh> = o.nhs.iter().chain(nhs.iter()).copied().collect();
                            v.sort();
                            v.dedup();
                            o.nhs = v.into();
                        }
                        o.from.push(who);
                    }
                    o => {
                        let new = Route { cost, nhs: nhs.clone(), from: vec![who], down: r.down, external: r.external, subs: r.subs.into(), sid, since: 0 };
                        match o {
                            Some(o) => *o = new,
                            None => drop(table.insert(p, new)),
                        }
                    }
                }
            }
        }
    }

    /// Is the neighbour still there?
    pub(crate) fn alive_nh(&self, n: &Nh) -> bool {
        self.circuits.get(&n.ifindex).is_some_and(|c| c.adjs.values().any(|a| a.sys == n.sys && a.up()))
    }

    /// The best route of the two levels for each prefix.
    pub fn best(&self) -> BTreeMap<Prefix, (u8, &Route)> {
        best_of(self.levels.each_ref().map(|l| &l.routes))
    }

    /// A next hop on one of our links.
    pub(crate) fn via(&self, ifindex: u32, gw: IpAddr) -> NextHop {
        let mut h = NextHop::gateway(gw);
        h.ifindex = ifindex;
        h.onlink = gw.is_ipv4() && self.circuits.get(&ifindex).is_some_and(|c| {
            !c.addrs4.iter().any(|a| Prefix::new(a.addr, a.len).contains(gw) || a.peer == Some(gw))
        });
        h
    }

    pub fn attrs(&self, l: u8, p: &Prefix, r: &Route) -> RouteAttrs {
        let one = |n: &Nh| {
            let mut h = self.via(n.ifindex, n.gw);
            self.sr_encap(l, p, r, n, &mut h);
            h
        };
        let backups = self.backups(l, 0, p, false);
        // Do not wait for new paths when a neighbour is lost.
        let mut hops: Vec<NextHop> = r.nhs.iter().filter(|n| self.alive_nh(n)).map(one).collect();
        if hops.is_empty() && backups.is_empty() {
            hops = r.nhs.iter().map(one).collect();
        }
        hops.extend(backups);
        RouteAttrs::new(NextHopGroup::new(hops, false), DISTANCE).metric(r.cost)
    }

    /// Tell the RIB what is different now.
    pub(crate) fn install(&mut self) {
        let mut b = RouteBatch::new(self.vrf);
        let own = |p: &Prefix| self.links.values().flat_map(|l| &l.addrs).any(|a| *p == Prefix::host(a.addr));
        let mut want = BTreeMap::new();
        if self.running() {
            for (p, (l, r)) in self.best() {
                if !r.nhs.is_empty() && !own(&p) {
                    want.insert(p, self.attrs(l, &p, r));
                }
            }
        }
        let mut refs: HashMap<&RouteAttrs, AttrsRef> = HashMap::new();
        for (p, a) in &want {
            if self.installed.get(p) != Some(a) {
                let h = *refs.entry(a).or_insert_with(|| b.attrs(a.clone()));
                b.add(*p, h);
            }
        }
        for p in self.installed.keys().filter(|p| !want.contains_key(p)) {
            b.withdraw(*p);
        }
        self.installed = want;
        if !b.is_empty() {
            self.out.push(Out::Routes(b));
        }
        self.sr_labels();
    }

    /// Give the RIB everything again.
    pub fn reinstall(&mut self) {
        self.installed.clear();
        self.timers.set_min(T::Spf(0), self.now);
    }

    /// Something that matters at both levels, as whether level 2 is reachable.
    pub(crate) fn spf_levels(&mut self, levels: u8) {
        let also = if levels & L2 != 0 { L12 } else { levels };
        for l in self.each_level().filter(|l| also & l != 0).collect::<Vec<_>>() {
            self.spf_soon(l);
        }
    }
}

/// The best route of level 1 and level 2 for each prefix.
pub fn best_of(levels: [&BTreeMap<Prefix, Route>; 2]) -> BTreeMap<Prefix, (u8, &Route)> {
    let mut out: BTreeMap<Prefix, (u8, &Route)> = BTreeMap::new();
    for (l, routes) in [L1, L2].into_iter().zip(levels) {
        for (p, r) in routes {
            match out.get(p) {
                Some((_, o)) if !o.down => {}
                _ => drop(out.insert(*p, (l, r))),
            }
        }
    }
    out
}

/// Does the router take part in the tree's algorithm?
fn own_or_takes_part(e: &Engine, l: u8, t: &Tree, n: &NodeId) -> bool {
    sys(n) == e.conf.sys || e.lv(l).caps.get(&sys(n)).is_some_and(|c| c.algos.contains(&t.algo))
}

/// Does the router take part in the topology?
fn speaks(f: &Frags, v6: bool, mt: u16) -> bool {
    let want = if v6 { NLPID6 } else { NLPID4 };
    mt != MT_STD || f.list.iter().any(|x| x.tlvs().of(T_PROTO).any(|v| v.contains(&want)))
}
