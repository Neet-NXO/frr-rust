//! From the database to routes: RFC 2328, 16, and RFC 5340, 4.8.

use crate::codec::*;
use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use igp::graph::{Builder, Edge, Graph, Hop, NodeFlags, Spt, NONE};
use rib_api::{NextHop, NextHopGroup, Prefix, RouteAttrs, RouteBatch};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::IpAddr;
use std::sync::Arc;

/// A next hop: over which interface, to which address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Nh {
    pub iface: IfId,
    pub ifindex: u32,
    pub gw: Option<IpAddr>,
    /// Router at the other end, 0 if directly attached.
    pub rid: u32,
}

pub type Nhs = Arc<[Nh]>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Kind {
    Intra,
    Inter,
    E1,
    E2,
    /// Keeps traffic for the holes in an aggregate from going in circles.
    Discard,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route {
    pub kind: Kind,
    pub area: u32,
    pub cost: u32,
    /// Type 2 metric.
    pub cost2: u32,
    pub tag: u32,
    pub nhs: Nhs,
    /// Whose LSA it comes from.
    pub adv: u32,
    /// Where an external route leads to, if not to that router.
    pub fwd: Option<IpAddr>,
    pub since: Since,
}

/// When a route changed last; does not count when comparing routes.
#[derive(Clone, Copy, Debug, Default, Eq)]
pub struct Since(pub igp::timer::Ms);

impl PartialEq for Since {
    fn eq(&self, _: &Since) -> bool {
        true
    }
}

/// The way to a border router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RouterPath {
    pub kind: Kind,
    pub area: u32,
    pub cost: u32,
    pub nhs: Nhs,
    /// B, E, V bits of its router LSA.
    pub flags: u8,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Node {
    Router(u32),
    /// LSA id and advertising router; version 2 goes by the id alone.
    Net(u32, u32),
}

/// Result of the calculation for one area.
#[derive(Default)]
pub struct AreaSpf {
    pub nodes: Vec<Node>,
    pub index: HashMap<Node, u32>,
    pub graph: Graph,
    pub spt: Spt,
    pub root: u32,
    /// Next hops for each set of first hops of `spt`.
    pub nhs: HashMap<u32, Nhs>,
    pub routers: BTreeMap<u32, RouterPath>,
}

#[derive(Serialize, Deserialize, Default)]
#[serde(default)]
pub struct Routes {
    #[serde(skip)]
    pub table: BTreeMap<Prefix, Route>,
    #[serde(skip)]
    pub asbrs: BTreeMap<u32, RouterPath>,
    /// Active ranges of (area, prefix) with the cost to advertise.
    #[serde(skip)]
    pub ranges: BTreeMap<(u32, Prefix), u32>,
    /// Send everything to the RIB, which has nothing of it yet.
    pub force: bool,
    /// Send everything to the RIB again: the settings have changed.
    pub again: bool,
    /// Our own addresses: not in the RIB.
    #[serde(skip)]
    pub local: BTreeSet<Prefix>,
    #[serde(skip)]
    pub backups: crate::lfa::Protection,
    /// Neighbours that are gone, and the routes do not yet know.
    #[serde(skip)]
    pub lost: BTreeSet<(IfId, u32)>,
}

fn merge(a: &Nhs, b: &Nhs) -> Nhs {
    if Arc::ptr_eq(a, b) || a == b {
        return a.clone();
    }
    let mut v = [&a[..], &b[..]].concat();
    v.sort_unstable();
    v.dedup();
    v.into()
}

impl AreaSpf {
    /// Cost and next hops of a node.
    pub fn at(&self, n: &Node) -> Option<(u32, u32)> {
        let i = *self.index.get(n)?;
        self.spt.reached(i).then(|| (self.spt.dist[i as usize], i))
    }
    pub fn nhs(&self, i: u32) -> Nhs {
        self.nhs.get(&self.spt.set_id(i)).cloned().unwrap_or_else(|| Arc::from([]))
    }
}

impl Engine {
    /// Links of every router in the area, ours as they are now.
    pub fn router_links(&self, area: u32) -> BTreeMap<u32, (RouterInfo, Vec<Link>)> {
        let mut out: BTreeMap<u32, (RouterInfo, Vec<Link>)> = BTreeMap::new();
        let Some(a) = self.areas.get(&area) else { return out };
        for (k, l) in a.db.of(if self.v3 { v3::ROUTER } else { v2::ROUTER }) {
            if l.max_aged(self.now) || k.adv == self.rid {
                continue;
            }
            let Some((info, links)) = parse_router(self.v3, l.body()) else { continue };
            // Version 3 routers may use several LSAs.
            match out.get_mut(&k.adv) {
                Some(e) => e.1.extend(links),
                None => drop(out.insert(k.adv, (info, links))),
            }
        }
        let body = if self.restarting {
            // The database remembers what we were.
            let key = LsaKey { kind: if self.v3 { v3::ROUTER } else { v2::ROUTER }, id: if self.v3 { 0 } else { self.rid }, adv: self.rid };
            a.db.get(&key).map(|l| l.body().to_vec())
        } else {
            None
        };
        if let Some(x) = parse_router(self.v3, &body.unwrap_or_else(|| self.router_body(area))) {
            out.insert(self.rid, x);
        }
        out
    }

    fn link_iface(&self, area: u32, l: &Link) -> Option<IfId> {
        self.ifs
            .iter()
            .find(|(_, f)| match l.kind {
                LINK_VIRTUAL => f.vlink.is_some_and(|v| v.1 == l.peer) && f.area == area,
                _ if f.area != area || f.vlink.is_some() => false,
                _ if self.v3 => f.ifindex == l.data,
                _ => f.addr == IpAddr::V4(l.data.into()) || f.ifindex == l.data && f.kind == NetType::P2p,
            })
            .map(|(i, _)| *i)
    }

    fn area_spf(&self, area: u32) -> AreaSpf {
        let v3 = self.v3;
        let routers = self.router_links(area);
        let Some(a) = self.areas.get(&area) else { return AreaSpf::default() };
        let mut nets: BTreeMap<Node, Vec<u32>> = BTreeMap::new();
        for (k, l) in a.db.of(if v3 { v3::NETWORK } else { v2::NETWORK }) {
            if l.max_aged(self.now) {
                continue;
            }
            if let Some((_, r)) = parse_network(v3, l.body()) {
                nets.insert(Node::Net(k.id, if v3 { k.adv } else { 0 }), r);
            }
        }
        let nodes: Vec<Node> = routers.keys().map(|r| Node::Router(*r)).chain(nets.keys().copied()).collect();
        let index: HashMap<Node, u32> = nodes.iter().enumerate().map(|(i, n)| (*n, i as u32)).collect();
        let mut b = Builder::default();
        for (rid, (info, links)) in &routers {
            let mine = *rid == self.rid;
            b.node(NodeFlags { pseudo: false, no_transit: v3 && info.options & v3::O_R == 0 });
            for l in links {
                let to = match l.kind {
                    LINK_P2P | LINK_VIRTUAL => Node::Router(l.peer),
                    LINK_TRANSIT => Node::Net(l.id, if v3 { l.peer } else { 0 }),
                    _ => continue,
                };
                let Some(to) = index.get(&to) else { continue };
                let link = if mine {
                    match self.link_iface(area, l) {
                        Some(i) => i,
                        None => continue,
                    }
                } else {
                    NONE
                };
                b.edge(Edge { to: *to, cost: l.metric, link });
            }
        }
        for r in nets.values() {
            b.node(NodeFlags { pseudo: true, no_transit: false });
            for r in r {
                if let Some(to) = index.get(&Node::Router(*r)) {
                    b.edge(Edge { to: *to, cost: 0, link: NONE });
                }
            }
        }
        let graph = b.build().two_way();
        let Some(&root) = index.get(&Node::Router(self.rid)) else { return AreaSpf::default() };
        let spt = graph.spt(root);
        let mut s = AreaSpf { nodes, index, graph, spt, root, nhs: HashMap::new(), routers: BTreeMap::new() };
        for &n in &s.spt.order {
            let set = s.spt.set_id(n);
            if !s.nhs.contains_key(&set) {
                let mut v: Vec<Nh> = s.spt.hops(n).iter().flat_map(|h| self.resolve(&s, &routers, h)).collect();
                v.sort_unstable();
                v.dedup();
                s.nhs.insert(set, v.into());
            }
            if let Node::Router(rid) = s.nodes[n as usize] {
                if n != root {
                    let p = RouterPath {
                        kind: Kind::Intra, area, cost: s.spt.dist[n as usize], nhs: s.nhs[&set].clone(), flags: routers[&rid].0.flags,
                    };
                    s.routers.insert(rid, p);
                }
            }
        }
        s
    }

    /// A first hop as interface and address.
    pub(crate) fn resolve(&self, s: &AreaSpf, routers: &BTreeMap<u32, (RouterInfo, Vec<Link>)>, h: &Hop) -> Vec<Nh> {
        let Some(f) = self.ifs.get(&h.link) else { return vec![] };
        if let Some((transit, rid)) = f.vlink {
            return self.areas.get(&transit).and_then(|a| a.spf.routers.get(&rid)).map_or(vec![], |p| p.nhs.to_vec());
        }
        let nh = |gw, rid| vec![Nh { iface: h.link, ifindex: f.ifindex, gw, rid }];
        if h.node == NONE {
            return nh(None, 0);
        }
        let Node::Router(rid) = s.nodes[h.node as usize] else { return vec![] };
        if let Some(n) = f.nbrs.values().find(|n| n.rid == rid && n.state >= NbrState::TwoWay || n.rid == rid && n.helper.is_some()) {
            return nh(Some(n.addr), rid);
        }
        if self.v3 {
            // Its link LSA has the link-local address.
            let a = f.db.of(v3::LINK).find(|(k, _)| k.adv == rid).and_then(|(_, l)| l.body().get(4..20).map(|b| b.to_vec()));
            return a.and_then(|a| <[u8; 16]>::try_from(a).ok()).map_or(vec![], |a| nh(Some(IpAddr::from(a)), rid));
        }
        // On a network the router itself says which address it has there.
        let net = f.subnet();
        routers
            .get(&rid)
            .and_then(|(_, l)| l.iter().find(|l| l.kind != LINK_STUB && net.contains(IpAddr::V4(l.data.into()))))
            .map_or(vec![], |l| nh(Some(IpAddr::V4(l.data.into())), rid))
    }

    /// Next hop for something attached to ourselves.
    fn local(&self, p: &Prefix) -> Nhs {
        let hit = self.ifs.iter().find(|(_, f)| {
            f.vlink.is_none() && if self.v3 { f.prefixes.contains(p) } else { f.subnet() == *p || Prefix::host(f.addr) == *p || f.peer.is_some_and(|x| Prefix::host(x.into()) == *p) }
        });
        hit.map_or(Arc::from([]), |(i, f)| Arc::from([Nh { iface: *i, ifindex: f.ifindex, gw: None, rid: 0 }]))
    }

    fn put(table: &mut BTreeMap<Prefix, Route>, p: Prefix, r: Route) {
        if r.nhs.is_empty() {
            return;
        }
        match table.get_mut(&p) {
            None => drop(table.insert(p, r)),
            Some(o) => {
                let rank = |r: &Route| (r.kind, if r.kind == Kind::E2 { r.cost2 } else { 0 }, r.cost);
                match rank(&r).cmp(&rank(o)) {
                    std::cmp::Ordering::Less => *o = r,
                    std::cmp::Ordering::Equal => o.nhs = merge(&o.nhs, &r.nhs),
                    _ => {}
                }
            }
        }
    }

    fn intra(&self, area: u32, table: &mut BTreeMap<Prefix, Route>) {
        let Some(a) = self.areas.get(&area) else { return };
        let s = &a.spf;
        let mut add = |p: Prefix, cost: u32, node: u32, adv: u32| {
            let nhs = if node == s.root { self.local(&p) } else { s.nhs(node) };
            Engine::put(table, p, Route { kind: Kind::Intra, area, cost, cost2: 0, tag: 0, nhs, adv, fwd: None, since: Since(0) });
        };
        if self.v3 {
            for (k, l) in a.db.of(v3::INTRA_PREFIX) {
                if l.max_aged(self.now) {
                    continue;
                }
                let Some((kind, id, adv, list)) = parse_intra(l.body()) else { continue };
                let node = match kind {
                    v3::ROUTER => Node::Router(adv),
                    v3::NETWORK => Node::Net(id, adv),
                    _ => continue,
                };
                let Some((d, n)) = s.at(&node).filter(|_| k.adv == adv) else { continue };
                for (p, opt, m) in list {
                    if opt & v3::P_NU == 0 {
                        add(p, d.saturating_add(m), n, adv);
                    }
                }
            }
            return;
        }
        for (rid, (_, links)) in self.router_links(area) {
            let Some((d, n)) = s.at(&Node::Router(rid)) else { continue };
            for l in links.iter().filter(|l| l.kind == LINK_STUB) {
                let p = Prefix::v4(l.id, l.data.count_ones() as u8);
                add(p, d.saturating_add(l.metric), n, rid);
            }
        }
        for (k, l) in a.db.of(v2::NETWORK) {
            let Some((d, n)) = s.at(&Node::Net(k.id, 0)).filter(|_| !l.max_aged(self.now)) else { continue };
            let Some((mask, _)) = parse_network(false, l.body()) else { continue };
            // The root's own network has an edge from the root: directly attached.
            add(Prefix::v4(k.id, mask.count_ones() as u8), d, n, k.adv);
        }
    }

    /// Virtual links follow the transit area's shortest paths.
    fn update_vlinks(&mut self) {
        let links: Vec<(IfId, (u32, u32))> = self.ifs.iter().filter_map(|(i, f)| Some((*i, f.vlink?))).collect();
        let transit: BTreeSet<u32> = links
            .iter()
            .filter(|(i, _)| self.ifs[i].full().next().is_some())
            .map(|(_, v)| v.0)
            .collect();
        for (id, a) in &mut self.areas {
            a.transit = transit.contains(id);
        }
        for (i, (area, rid)) in links {
            let path = self.areas.get(&area).filter(|a| a.conf.kind == AreaKind::Normal).and_then(|a| a.spf.routers.get(&rid)).filter(|p| p.cost < 0xffff).cloned();
            let set = path.and_then(|p| {
                let nh = p.nhs.first()?;
                let me = self.ifs.get(&nh.iface)?;
                let (_, links) = self.router_links(area).remove(&rid)?;
                let peer = links.iter().find(|l| matches!(l.kind, LINK_P2P | LINK_TRANSIT) && l.data > 0xff_ffff)?.data;
                Some((p.cost, me.addr, nh.ifindex, me.mtu, peer))
            });
            let Some(f) = self.ifs.get_mut(&i) else { continue };
            match set {
                Some((cost, addr, ifindex, mtu, peer)) => {
                    let moved = f.addr != addr || f.peer != Some(peer.into());
                    let down = f.state == IfState::Down;
                    if f.cost != cost {
                        f.cost = cost;
                        self.dirty = true;
                    }
                    (f.addr, f.ifindex, f.mtu, f.peer) = (addr, ifindex, mtu, Some(peer.into()));
                    if down {
                        self.iface_up(i);
                    } else if moved {
                        self.dirty = true;
                    }
                }
                None if f.state != IfState::Down => self.iface_down(i),
                None => {}
            }
        }
    }

    /// Areas whose summaries count, and whether only to improve backbone paths.
    fn summary_areas(&self) -> Vec<(u32, bool)> {
        let all = || self.areas.keys().map(|a| (*a, false)).collect::<Vec<_>>();
        if !self.abr {
            return all();
        }
        let bb = self.areas.contains_key(&0) && match self.conf.abr {
            AbrType::Standard => true,
            _ => self.ifs.values().any(|f| f.area == 0 && f.full().next().is_some()),
        };
        let transit = self.areas.iter().filter(|(i, a)| **i != 0 && a.transit).map(|(i, _)| (*i, true));
        match self.conf.abr {
            _ if bb => [(0, false)].into_iter().chain(transit).collect(),
            AbrType::Standard => vec![],
            _ => all(),
        }
    }

    pub fn run_spf(&mut self) {
        let t0 = std::time::Instant::now();
        self.throttle.ran(self.now);
        self.stats.spf_runs += 1;
        self.stats.spf_last = self.now;
        self.stats.spf_why = std::mem::take(&mut self.why).into_iter().collect::<Vec<_>>().join(", ");
        self.check_abr();
        // The backbone last: its virtual links need the others.
        let order: Vec<u32> = self.areas.keys().copied().filter(|a| *a != 0).chain(self.areas.contains_key(&0).then_some(0)).collect();
        for a in &order {
            if *a == 0 && self.ifs.values().any(|f| f.vlink.is_some()) {
                self.update_vlinks();
                if let Some(x) = self.areas.get_mut(&0) {
                    x.topology = true;
                }
            }
            if self.areas.get(a).is_some_and(|x| x.topology) {
                let s = self.area_spf(*a);
                if let Some(x) = self.areas.get_mut(a) {
                    x.spf = s;
                    x.topology = false;
                    x.spf_runs += 1;
                }
            }
        }
        let mut table = BTreeMap::new();
        for a in &order {
            self.intra(*a, &mut table);
        }
        let ranges = self.active_ranges(&table, None);
        let mut asbrs: BTreeMap<u32, Vec<RouterPath>> = BTreeMap::new();
        for a in self.areas.values() {
            for (r, p) in &a.spf.routers {
                if p.flags & R_E != 0 {
                    asbrs.entry(*r).or_default().push(p.clone());
                }
            }
        }
        for (a, transit) in self.summary_areas() {
            self.inter(a, transit, &ranges, &mut table, &mut asbrs);
        }
        let asbrs: BTreeMap<u32, RouterPath> = asbrs.into_iter().filter_map(|(r, v)| Some((r, self.best_router(v)?))).collect();
        self.external(&mut table, &asbrs);
        for (_, p) in ranges.keys() {
            table.entry(*p).or_insert_with(discard);
        }
        // Else what is missing in an aggregate goes back to where it came from. FRR does
        // so for IPv6 only.
        if self.asbr {
            for (p, _) in self.conf.aggregates.iter().filter(|(p, a)| !a.no_advertise && self.aggregate_active(p)) {
                table.entry(*p).or_insert_with(discard);
            }
        }
        let changed = self.routes.table != table || self.routes.asbrs != asbrs || self.routes.ranges != ranges;
        self.routes.ranges = ranges;
        self.routes.asbrs = asbrs;
        self.install_routes(table);
        self.api_routers();
        self.stats.spf_us = t0.elapsed().as_micros() as u64;
        if changed {
            self.dirty = true;
            self.dirty_ext = true;
        }
    }

    /// RFC 2328, 16.4 (3): which of several paths to an AS boundary router.
    fn best_router(&self, v: Vec<RouterPath>) -> Option<RouterPath> {
        let rank = |p: &RouterPath| {
            let first = !self.conf.rfc1583 && p.kind == Kind::Intra && p.area != 0;
            (!first, if self.conf.rfc1583 { Kind::Intra } else { p.kind }, p.cost, std::cmp::Reverse(p.area))
        };
        let mut best: Option<RouterPath> = None;
        for p in v {
            match &mut best {
                Some(b) if rank(&p) < rank(b) => *b = p,
                Some(b) if rank(&p) == rank(b) => b.nhs = merge(&b.nhs, &p.nhs),
                Some(_) => {}
                None => best = Some(p),
            }
        }
        best
    }

    fn inter(&self, area: u32, transit: bool, ranges: &BTreeMap<(u32, Prefix), u32>, table: &mut BTreeMap<Prefix, Route>, asbrs: &mut BTreeMap<u32, Vec<RouterPath>>) {
        let Some(a) = self.areas.get(&area) else { return };
        let (net, rtr) = if self.v3 { (v3::INTER_PREFIX, v3::INTER_ROUTER) } else { (v2::SUMMARY, v2::ASBR) };
        let own: BTreeSet<&Prefix> = if self.abr { ranges.keys().map(|k| &k.1).collect() } else { BTreeSet::new() };
        for (k, l) in a.db.of(net) {
            let Some(br) = a.spf.routers.get(&k.adv).filter(|p| p.flags & R_B != 0 && !l.max_aged(self.now)) else { continue };
            let Some((p, m)) = parse_summary(self.v3, k, l.body()) else { continue };
            if m >= LS_INFINITY || own.contains(&p) {
                continue;
            }
            let cost = br.cost.saturating_add(m);
            let r = Route { kind: Kind::Inter, area, cost, cost2: 0, tag: 0, nhs: br.nhs.clone(), adv: k.adv, fwd: None, since: Since(0) };
            if transit {
                // Shortcut for a path through the backbone, RFC 2328, 16.3.
                if let Some(o) = table.get_mut(&p).filter(|o| o.area == 0 && matches!(o.kind, Kind::Intra | Kind::Inter)) {
                    if cost < o.cost {
                        (o.cost, o.nhs) = (cost, r.nhs);
                    } else if cost == o.cost {
                        o.nhs = merge(&o.nhs, &r.nhs);
                    }
                }
                continue;
            }
            Engine::put(table, p, r);
        }
        for (k, l) in a.db.of(rtr) {
            let Some(br) = a.spf.routers.get(&k.adv).filter(|p| p.flags & R_B != 0 && !l.max_aged(self.now)) else { continue };
            let Some((rid, m)) = parse_asbr_summary(self.v3, k, l.body()) else { continue };
            if m >= LS_INFINITY || rid == self.rid || transit {
                continue;
            }
            let p = RouterPath { kind: Kind::Inter, area, cost: br.cost.saturating_add(m), nhs: br.nhs.clone(), flags: R_E };
            asbrs.entry(rid).or_default().push(p);
        }
    }

    fn external(&self, table: &mut BTreeMap<Prefix, Route>, asbrs: &BTreeMap<u32, RouterPath>) {
        let internal = |a: IpAddr, area: Option<u32>, t: &BTreeMap<Prefix, Route>| {
            let max = if self.v3 { 128 } else { 32 };
            (0..=max).rev().find_map(|n| t.get(&Prefix::new(a, n))).filter(|r| match area {
                Some(x) => r.kind == Kind::Intra && r.area == x,
                None => r.kind <= Kind::Inter,
            }).cloned()
        };
        let mut best: BTreeMap<Prefix, (Route, u8)> = BTreeMap::new();
        let scopes = std::iter::once((None, &self.as_db)).chain(
            self.areas.iter().filter(|(_, a)| a.conf.kind == AreaKind::Nssa).map(|(i, a)| (Some(*i), &a.db)),
        );
        // Forwarding addresses repeat a lot.
        let mut fwds: HashMap<(IpAddr, Option<u32>), Option<Route>> = HashMap::new();
        for (area, db) in scopes {
            let kind = match (self.v3, area) {
                (false, None) => v2::EXTERNAL,
                (false, _) => v2::NSSA,
                (true, None) => v3::EXTERNAL,
                (true, _) => v3::NSSA,
            };
            for (k, l) in db.of(kind) {
                if k.adv == self.rid || l.max_aged(self.now) {
                    continue;
                }
                let Some(x) = parse_external(self.v3, k, l.hdr().options(), l.body()) else { continue };
                if x.metric >= LS_INFINITY {
                    continue;
                }
                let asbr = match area {
                    Some(a) => self.areas[&a].spf.routers.get(&k.adv).filter(|p| p.flags & (R_E | R_B) != 0),
                    None => asbrs.get(&k.adv),
                };
                let Some(asbr) = asbr else { continue };
                // RFC 3101, 2.5: a border router ignores another's default.
                if area.is_some() && x.prefix.is_default() && self.abr && (!x.p_bit || self.areas[&area.unwrap_or(0)].conf.no_summary) {
                    continue;
                }
                let (cost, nhs, from) = match x.fwd {
                    None => (asbr.cost, asbr.nhs.clone(), asbr.area),
                    Some(a) => {
                        let r = fwds.entry((a, area)).or_insert_with(|| {
                            let mut r = internal(a, area, table)?;
                            // Attached to the same network: go straight there.
                            if r.nhs.iter().any(|n| n.gw.is_none()) {
                                r.nhs = r.nhs.iter().map(|n| Nh { gw: n.gw.or(Some(a)), ..*n }).collect();
                            }
                            Some(r)
                        });
                        let Some(r) = r else { continue };
                        (r.cost, r.nhs.clone(), r.area)
                    }
                };
                let r = Route {
                    kind: if x.type2 { Kind::E2 } else { Kind::E1 },
                    area: from,
                    cost: if x.type2 { cost } else { cost.saturating_add(x.metric) },
                    cost2: if x.type2 { x.metric } else { 0 },
                    tag: x.tag,
                    nhs,
                    adv: k.adv,
                    fwd: x.fwd,
                    since: Since(0),
                };
                if r.nhs.is_empty() {
                    continue;
                }
                // Among equals: type 7 with P bit and address, type 5, other type 7.
                let pref = match area {
                    Some(_) if x.p_bit && x.fwd.is_some() => 0,
                    None => 1,
                    _ => 2,
                };
                match best.get_mut(&x.prefix) {
                    None => drop(best.insert(x.prefix, (r, pref))),
                    Some((o, op)) => {
                        let rank = |r: &Route, p| (r.kind, r.cost2, r.cost, p);
                        match rank(&r, pref).cmp(&rank(o, *op)) {
                            std::cmp::Ordering::Less => (*o, *op) = (r, pref),
                            std::cmp::Ordering::Equal => o.nhs = merge(&o.nhs, &r.nhs),
                            _ => {}
                        }
                    }
                }
            }
        }
        for (p, (r, _)) in best {
            table.entry(p).or_insert(r);
        }
    }

    /// Configured ranges that contain something, with the cost to advertise. What the lists
    /// of the areas do not let pass to `to`, or else to any area, does not count. FRR's
    /// OSPFv3 announces those too.
    pub(crate) fn active_ranges(&self, table: &BTreeMap<Prefix, Route>, to: Option<u32>) -> BTreeMap<(u32, Prefix), u32> {
        let mut out: BTreeMap<(u32, Prefix), u32> = BTreeMap::new();
        if !self.abr || self.areas.values().all(|a| a.conf.ranges.is_empty()) {
            return out;
        }
        for (p, r) in table.iter().filter(|(_, r)| r.kind == Kind::Intra) {
            let Some(rp) = self.range_of(r.area, p) else { continue };
            let passes = |t: u32| t != r.area && self.crosses(r.kind, r.area, t, p);
            if !to.map_or_else(|| self.areas.keys().any(|t| passes(*t)), passes) {
                continue;
            }
            let c = out.entry((r.area, rp)).or_insert(r.cost);
            *c = if self.conf.rfc1583 { (*c).min(r.cost) } else { (*c).max(r.cost) };
        }
        for ((a, p), c) in &mut out {
            if let Some(x) = self.areas[a].conf.ranges[p].cost {
                *c = x;
            }
        }
        out
    }

    /// The most specific range of `area` that covers `p`.
    pub fn range_of(&self, area: u32, p: &Prefix) -> Option<Prefix> {
        let r = &self.areas.get(&area)?.conf.ranges;
        if r.is_empty() {
            return None;
        }
        (0..=p.len()).rev().map(|n| Prefix::new(p.addr(), n)).find(|q| r.contains_key(q))
    }

    fn distance(&self, r: &Route) -> u8 {
        for (p, (d, _)) in &self.conf.distance_for {
            if p.contains(IpAddr::V4(r.adv.into())) {
                return *d;
            }
        }
        let c = &self.conf.distance;
        match r.kind {
            Kind::Intra => c.intra,
            Kind::Inter => c.inter,
            Kind::E1 | Kind::E2 => c.external,
            Kind::Discard => Some(255),
        }
        .or(c.all)
        .unwrap_or(110)
    }

    pub fn attrs(&self, p: &Prefix, r: &Route) -> RouteAttrs {
        let mut hops: Vec<NextHop> = if r.kind == Kind::Discard {
            vec![NextHop::blackhole()]
        } else {
            let one = |n: &Nh| {
                let mut h = self.via(n);
                self.sr_encap(p, r, n, &mut h);
                h
            };
            self.usable(p, r).take(self.conf.max_paths).map(one).collect()
        };
        hops.extend(self.backups(p, false));
        RouteAttrs {
            group: NextHopGroup::new(hops, false),
            distance: self.distance(r),
            metric: if r.kind == Kind::E2 { r.cost2 } else { r.cost },
            tag: r.tag,
            src: None,
            mtu: None,
            learned: None,
        }
    }

    pub(crate) fn via(&self, n: &Nh) -> NextHop {
        let mut h = match n.gw {
            Some(g) => NextHop::gateway(g),
            None => NextHop::interface(n.ifindex),
        };
        h.ifindex = n.ifindex;
        // Unnumbered links have gateways outside of any subnet.
        h.onlink = n.gw.is_some_and(|g| g.is_ipv4()) && self.ifs.get(&n.iface).is_some_and(|f| f.kind == NetType::P2p && !f.subnet().contains(n.gw.unwrap_or(f.addr)));
        h
    }

    fn install_routes(&mut self, table: BTreeMap<Prefix, Route>) {
        let old = std::mem::replace(&mut self.routes.table, table);
        let old_paths = self.sr_paths();
        let new = self.protect();
        // Backup segments of the links come and go.
        if !new.adjs.keys().eq(self.routes.backups.adjs.keys()) {
            self.dirty = true;
        }
        let old_backups = std::mem::replace(&mut self.routes.backups, new).routes;
        let lost = std::mem::take(&mut self.routes.lost);
        let force = std::mem::take(&mut self.routes.force);
        let again = std::mem::take(&mut self.routes.again);
        // Keeps routing on the old paths until the restart is over.
        if self.restarting {
            self.routes.force = true;
            return;
        }
        for (p, r) in &mut self.routes.table {
            r.since = old.get(p).filter(|o| *o == r).map_or(Since(self.now), |o| o.since);
        }
        // The kernel has a route for each of its own addresses.
        let own: BTreeSet<Prefix> = self.links.values().flat_map(|l| &l.addrs).map(|a| Prefix::host(a.addr)).collect();
        let local = self.routes.table.iter().filter(|(p, r)| own.contains(p) && r.nhs.iter().all(|n| n.gw.is_none())).map(|(p, _)| *p).collect();
        let was_local = std::mem::replace(&mut self.routes.local, local);
        // What was found during a restart has not been handed on.
        let old: BTreeMap<Prefix, Route> = old.into_iter().filter(|(p, _)| !force && !was_local.contains(p)).collect();
        let same = |p: &Prefix, r: &Route| {
            !force && !again && old.get(p) == Some(r) && old_backups.get(p) == self.routes.backups.routes.get(p)
                && !r.nhs.iter().any(|n| lost.contains(&(n.iface, n.rid))) && old_paths.get(p) == self.sr.paths.get(p)
        };
        let mut b = self.batch(|p, r| !same(p, r));
        for p in old.keys().filter(|p| !self.routes.table.contains_key(p) || self.routes.local.contains(p)) {
            b.withdraw(*p);
        }
        if !b.is_empty() {
            self.out.push(Out::Routes(b));
        }
        if force && self.timers.active(T::Sweep) {
            self.timers.set(T::Sweep, self.now);
        }
        self.sr_labels();
    }
}

impl Engine {
    /// Routes as the RIB gets them, without those that it is not told.
    pub(crate) fn batch(&self, which: impl Fn(&Prefix, &Route) -> bool) -> RouteBatch {
        let mut b = RouteBatch::new(self.vrf);
        let mut attrs = HashMap::new();
        for (p, r) in self.routes.table.iter().filter(|(p, r)| !self.routes.local.contains(p) && which(p, r)) {
            let h = *attrs.entry(self.attrs(p, r)).or_insert_with_key(|a| b.attrs(a.clone()));
            b.add(*p, h);
        }
        b
    }
}

pub fn discard() -> Route {
    Route { kind: Kind::Discard, area: 0, cost: 0, cost2: 0, tag: 0, nhs: Arc::from([]), adv: 0, fwd: None, since: Since(0) }
}
