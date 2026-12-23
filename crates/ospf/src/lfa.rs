//! Backup paths with segments that are ready when an interface or a neighbour
//! fails (RFC 9855).

use crate::codec::*;
use crate::conf::NetType;
use crate::engine::*;
use crate::lsa::*;
use crate::sr::PrefixSid;
use crate::spf::*;
use igp::graph::Hop;
use igp::lfa::{Around, Before, Dest, Repair, Seg};
use rib_api::*;
use std::collections::{BTreeMap, HashMap};

pub type Way = igp::lfa::Way<Nh>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Protection {
    pub routes: BTreeMap<Prefix, Vec<Way>>,
    /// For the links to the neighbours themselves.
    pub adjs: BTreeMap<(IfId, NbrId), Vec<Way>>,
}

/// Routers, and what something costs there.
type Places = Vec<(u32, u32)>;

/// What the calculations for one area have in common.
struct Work<'a> {
    e: &'a Engine,
    area: u32,
    s: &'a AreaSpf,
    routers: BTreeMap<u32, (RouterInfo, Vec<Link>)>,
    before: Before<'a>,
    intra: HashMap<Prefix, Places>,
    inter: HashMap<Prefix, Places>,
    /// Border routers on the way to one outside of the area.
    asbrs: HashMap<u32, Places>,
    sids: HashMap<u32, PrefixSid>,
    adj_sids: HashMap<(u32, u32), u32>,
}

impl Engine {
    /// Backups for all routes and adjacencies.
    pub(crate) fn protect(&self) -> Protection {
        let mut out = Protection::default();
        let Some(node) = self.conf.ti_lfa.filter(|_| self.sr_on()) else { return out };
        for (area, a) in &self.areas {
            let on: Vec<IfId> = self
                .ifs
                .iter()
                .filter(|(_, f)| f.area == *area && f.vlink.is_none() && f.kind != NetType::Loopback && f.full().next().is_some())
                .map(|(i, _)| *i)
                .collect();
            if on.is_empty() || a.spf.spt.order.is_empty() {
                continue;
            }
            let w = Work::new(self, *area, &a.spf);
            for i in on {
                if node {
                    w.segments(i, true, &mut out);
                }
                // Also for what is at the neighbour itself, or only behind it.
                w.segments(i, false, &mut out);
            }
        }
        out
    }

    /// Next hops of a route without those whose neighbour has gone since the last
    /// calculation, unless there is nothing else.
    pub(crate) fn usable<'a>(&'a self, p: &Prefix, r: &'a Route) -> impl Iterator<Item = &'a Nh> {
        let lives = |n: &Nh| !self.routes.lost.contains(&(n.iface, n.rid));
        let all = !self.routes.backups.routes.contains_key(p) && !r.nhs.iter().any(lives);
        r.nhs.iter().filter(move |n| all || lives(n))
    }

    /// Next hops for when the others of the route fail. `segment`: for packets that
    /// come with the label of the prefix segment.
    pub(crate) fn backups(&self, p: &Prefix, segment: bool) -> Vec<NextHop> {
        self.routes.backups.routes.get(p).map_or(vec![], |w| self.next_hops(w, segment))
    }

    pub(crate) fn next_hops(&self, ways: &[Way], segment: bool) -> Vec<NextHop> {
        let one = |w: &Way| {
            let mut h = self.via(&w.nh);
            let s = w.stack(segment)?;
            if !s.is_empty() {
                h.encap = Encap::Mpls(s);
            }
            h.backup = true;
            Some(h)
        };
        ways.iter().filter_map(one).take(self.conf.max_paths).collect()
    }

    /// The neighbour is lost: do not wait for new paths.
    pub(crate) fn use_backups(&mut self, i: IfId, k: NbrId) {
        let Some(rid) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&k)).map(|n| n.rid) else { return };
        if self.routes.backups == Protection::default() || self.restarting {
            return;
        }
        self.routes.lost.insert((i, rid));
        let mut b = RouteBatch::new(self.vrf);
        for (p, r) in &self.routes.table {
            if !self.routes.local.contains(p) && r.nhs.iter().any(|n| (n.iface, n.rid) == (i, rid)) {
                let h = b.attrs(self.attrs(p, r));
                b.add(*p, h);
            }
        }
        if !b.is_empty() {
            self.out.push(Out::Routes(b));
        }
        self.sr_labels();
    }
}

impl<'a> Work<'a> {
    fn new(e: &'a Engine, area: u32, s: &'a AreaSpf) -> Work<'a> {
        let mut w = Work {
            e, area, s, routers: e.router_links(area), before: Before::new(&s.graph, &s.spt), intra: HashMap::new(), inter: HashMap::new(), asbrs: HashMap::new(),
            sids: HashMap::new(), adj_sids: HashMap::new(),
        };
        let db = &e.areas[&area].db;
        for (rid, (_, links)) in &w.routers {
            let Some((_, n)) = s.at(&Node::Router(*rid)) else { continue };
            for l in links.iter().filter(|l| l.kind == LINK_STUB) {
                w.intra.entry(Prefix::v4(l.id, l.data.count_ones() as u8)).or_default().push((n, l.metric));
            }
        }
        // A network is at every router that is on it.
        for (k, l) in db.of(v2::NETWORK).filter(|(_, l)| !l.max_aged(e.now)) {
            let Some((_, net)) = s.at(&Node::Net(k.id, 0)) else { continue };
            let Some((mask, _)) = parse_network(false, l.body()) else { continue };
            let on = w.intra.entry(Prefix::v4(k.id, mask.count_ones() as u8)).or_default();
            for x in s.graph.edges(net) {
                on.extend(s.graph.edges(x.to).iter().filter(|y| y.to == net).map(|y| (x.to, y.cost)));
            }
        }
        let border = |k: &LsaKey| s.routers.get(&k.adv).filter(|p| p.flags & R_B != 0).and_then(|_| s.at(&Node::Router(k.adv))).map(|x| x.1);
        for (k, l) in db.of(v2::SUMMARY).filter(|(_, l)| !l.max_aged(e.now)) {
            if let Some((n, (p, m))) = border(k).zip(parse_summary(false, k, l.body())).filter(|x| x.1 .1 < LS_INFINITY) {
                w.inter.entry(p).or_default().push((n, m));
            }
        }
        for (k, l) in db.of(v2::ASBR).filter(|(_, l)| !l.max_aged(e.now)) {
            if let Some((n, (rid, m))) = border(k).zip(parse_asbr_summary(false, k, l.body())).filter(|x| x.1 .1 < LS_INFINITY) {
                w.asbrs.entry(rid).or_default().push((n, m));
            }
        }
        for (rid, x) in &e.sr.db {
            let Some((_, n)) = s.at(&Node::Router(*rid)) else { continue };
            // An address that only this router has, and in this area.
            let own = |p: &&PrefixSid| p.prefix == Prefix::host(p.prefix.addr()) && w.intra.get(&p.prefix).is_some_and(|a| a.iter().all(|x| x.0 == n));
            if let Some(p) = x.prefixes.iter().find(own) {
                w.sids.insert(n, *p);
            }
            for l in &x.links {
                let to = if l.rid != 0 { Some(l.rid) } else { db.of(v2::NETWORK).find(|(k, _)| k.id == l.remote).map(|(k, _)| k.adv) };
                let Some((_, to)) = to.and_then(|r| s.at(&Node::Router(r))) else { continue };
                let known = w.adj_sids.entry((n, to)).or_insert(l.sid);
                if !l.backup {
                    *known = l.sid;
                }
            }
        }
        w
    }

    /// Where a route leads to, and whether nobody else in the area has the prefix.
    fn places(&self, p: &Prefix, r: &Route) -> Option<(&[(u32, u32)], bool)> {
        match r.kind {
            Kind::Intra => Some((self.intra.get(p)?, true)),
            Kind::Inter => Some((self.inter.get(p)?, true)),
            Kind::E1 | Kind::E2 | Kind::Discard => None,
        }
    }

    /// The same for an external route. Others may prefer another border router.
    fn exit(&self, r: &Route) -> Option<Places> {
        if let Some(a) = r.fwd {
            let hit = |n| self.e.routes.table.get_key_value(&Prefix::new(a, n)).filter(|(_, r)| r.kind <= Kind::Inter);
            let (p, r) = (0..=32).rev().find_map(hit)?;
            return Some(self.places(p, r).filter(|_| r.area == self.area)?.0.to_vec());
        }
        match self.s.at(&Node::Router(r.adv)) {
            Some((_, n)) => Some(vec![(n, 0)]),
            None => self.asbrs.get(&r.adv).cloned(),
        }
    }

    fn cost(&self, x: &(u32, u32)) -> u32 {
        self.s.spt.dist[x.0 as usize].saturating_add(x.1)
    }

    fn rid(&self, n: u32) -> u32 {
        match self.s.nodes[n as usize] {
            Node::Router(r) => r,
            Node::Net(..) => 0,
        }
    }

    fn nh(&self, h: Hop) -> Option<Nh> {
        // Who sends over a virtual link does not know the way of the packets.
        self.e.ifs.get(&h.link).filter(|f| f.vlink.is_none())?;
        self.e.resolve(self.s, &self.routers, &h).first().copied()
    }

    fn segments(&self, i: IfId, nodes: bool, out: &mut Protection) {
        let f = &self.e.ifs[&i];
        let can_node = |n: u32, _| self.sids.contains_key(&n);
        let can_adj = |a: u32, b: u32| self.adj_sids.contains_key(&(a, b));
        let a = Around::new(&self.before, i, nodes, &can_node, &can_adj);
        for (p, r) in &self.e.routes.table {
            if r.area != self.area || r.nhs.is_empty() || r.nhs.iter().any(|n| n.iface != i) || out.routes.contains_key(p) {
                continue;
            }
            let exit;
            let (all, sure) = match self.places(p, r) {
                Some(x) => x,
                None => {
                    exit = self.exit(r).unwrap_or_default();
                    (&exit[..], false)
                }
            };
            let sid = self.e.sr.paths.get(p).map(|x| &x.sid);
            let ways: Vec<Way> = self.repairs(&a, all, sure).iter().filter_map(|x| self.way(x, i, sid)).collect();
            if !ways.is_empty() {
                out.routes.insert(*p, ways);
            }
        }
        for (k, n) in f.nbrs.iter().filter(|(_, n)| n.state == NbrState::Full) {
            let Some(to) = self.s.index.get(&Node::Router(n.rid)).filter(|n| a.spt.reached(**n)) else { continue };
            if out.adjs.contains_key(&(i, *k)) {
                continue;
            }
            let ways: Vec<Way> = a.spt.hops(*to).iter().filter_map(|h| self.way(&a.repair_to(*h, *to)?, i, None)).collect();
            if !ways.is_empty() {
                out.adjs.insert((i, *k), ways);
            }
        }
    }

    /// The repairs for something at `all`.
    fn repairs(&self, a: &Around, all: &[(u32, u32)], sure: bool) -> Vec<Repair> {
        let Some(cost) = all.iter().filter(|x| self.s.spt.reached(x.0)).map(|x| self.cost(x)).min() else { return vec![] };
        let mut before: Vec<Hop> = all.iter().filter(|x| self.cost(x) == cost).flat_map(|x| self.s.spt.hops(x.0)).copied().collect();
        before.sort_unstable();
        before.dedup();
        if !a.affects(&before) {
            return vec![];
        }
        let far = |x: &(u32, u32)| a.spt.dist[x.0 as usize].saturating_add(x.1);
        let Some(new) = all.iter().filter(|x| a.spt.reached(x.0)).map(far).min() else { return vec![] };
        let at: Places = all.iter().filter(|x| a.spt.reached(x.0) && far(x) == new).copied().collect();
        let mut hops: Vec<Hop> = at.iter().flat_map(|x| a.spt.hops(x.0)).copied().collect();
        hops.sort_unstable();
        hops.dedup();
        let d = Dest { at: &at, all: if sure { all } else { &[] }, cost };
        hops.into_iter().filter_map(|h| a.repair(h, &before, &d)).collect()
    }

    /// A repair in labels, for when the interface `i` fails.
    fn way(&self, x: &Repair, i: IfId, sid: Option<&PrefixSid>) -> Option<Way> {
        let mut at = x.hop.node;
        let mut labels = vec![];
        for s in &x.segs {
            match s {
                Seg::Node(n) => {
                    labels.push(self.e.out_label(self.sids.get(n)?, self.rid(at))?);
                    at = *n;
                }
                Seg::Adj(a, b) => {
                    labels.push(*self.adj_sids.get(&(*a, *b))?);
                    at = *b;
                }
            }
        }
        // Several networks can be on the same interface.
        let nh = self.nh(x.hop).filter(|n| n.ifindex != self.e.ifs[&i].ifindex)?;
        let w = Way { nh, labels, inner: sid.and_then(|s| self.e.out_label(s, self.rid(x.end))) };
        let max = self.e.conf.sr.msd.filter(|m| *m != 0).map_or(Labels::MAX, |m| m as usize);
        w.stack(false).filter(|s| s.as_slice().len() <= max)?;
        Some(w)
    }
}
