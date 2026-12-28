//! What we say about ourselves: computes all LSAs that should exist and brings
//! the database in line.

use crate::codec::*;
use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::spf::Kind;
use filter::MetricType;
use igp::wire::Wr;
use rib_api::{Prefix, Proto};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};

type Wanted = BTreeMap<DbKey, (u8, Vec<u8>)>;

/// An external route we announce.
#[derive(Clone, Debug, PartialEq)]
pub struct Ext {
    pub metric: u32,
    pub type2: bool,
    pub tag: u32,
    pub fwd: Option<IpAddr>,
}

impl Engine {
    /// Are we an area border router (RFC 3509)?
    pub fn check_abr(&mut self) {
        let mut active = BTreeSet::new();
        let mut configured = BTreeSet::new();
        for f in self.ifs.values() {
            configured.insert(f.area);
            // An area counts if traffic can pass: loopbacks and lonely networks do too in FRR.
            if f.state > IfState::Down && (f.vlink.is_none() || f.full().next().is_some()) {
                active.insert(f.area);
            }
        }
        let bb = active.contains(&0);
        let abr = match self.conf.abr {
            AbrType::Cisco => configured.len() > 1 && bb,
            AbrType::Ibm => active.len() > 1 && configured.contains(&0),
            _ => active.len() > 1,
        };
        if abr != self.abr {
            self.abr = abr;
            self.dirty = true;
            self.dirty_ext = true;
            self.schedule_routes("A");
        }
    }

    fn normal(&self, area: u32) -> bool {
        self.areas.get(&area).is_none_or(|a| a.conf.kind == AreaKind::Normal)
    }

    /// The same for an opaque one.
    pub(crate) fn opaque_options(&self, area: u32) -> u8 {
        let nssa = self.areas.get(&area).is_some_and(|a| a.conf.kind == AreaKind::Nssa);
        if nssa { v2::O_NP as u8 } else { self.lsa_options(area) }
    }

    /// Version 2: the options field of an LSA for this area.
    fn lsa_options(&self, area: u32) -> u8 {
        (if self.normal(area) { v2::O_E } else { 0 }) as u8
    }

    /// Version 3 options in router, network and link LSAs.
    fn options6(&self, area: u32) -> u32 {
        let kind = self.areas.get(&area).map_or(AreaKind::Normal, |a| a.conf.kind);
        let mut o = v3::O_V6;
        match kind {
            AreaKind::Normal => o |= v3::O_E,
            AreaKind::Nssa => o |= v3::O_N,
            AreaKind::Stub => {}
        }
        if self.conf.max_metric { o } else { o | v3::O_R }
    }

    fn stub_metric(&self) -> bool {
        !self.v3 && (self.conf.max_metric || self.stub_router)
    }

    /// Our router LSA for an area as it should be now.
    pub fn router_body(&self, area: u32) -> Vec<u8> {
        let kind = self.areas.get(&area).map_or(AreaKind::Normal, |a| a.conf.kind);
        let mut flags = 0;
        if self.abr {
            flags |= R_B;
        }
        if (self.asbr || !self.translating.is_empty()) && kind != AreaKind::Stub || self.abr && kind == AreaKind::Nssa {
            flags |= R_E;
        }
        if self.ifs.values().any(|f| f.vlink.is_some_and(|v| v.0 == area) && f.full().next().is_some()) {
            flags |= R_V;
        }
        if kind == AreaKind::Nssa && self.abr && self.areas.get(&area).is_some_and(|a| a.conf.translate == Translate::Always) {
            flags |= R_NT;
        }
        let mut links = vec![];
        for f in self.ifs.values().filter(|f| f.area == area && f.state != IfState::Down) {
            let metric = if self.stub_metric() { 0xffff } else { f.metric() };
            if self.v3 {
                self.links6(f, metric, &mut links);
            } else {
                self.links4(f, metric, &mut links);
            }
        }
        build_router(self.v3, RouterInfo { flags, options: self.options6(area) }, &links)
    }

    fn links4(&self, f: &Iface, metric: u32, out: &mut Vec<Link>) {
        let IpAddr::V4(a) = f.addr else { return };
        let me = u32::from(a);
        let net = |id: u32, mask: u32, metric| Link { kind: LINK_STUB, peer: id, id, data: mask, metric };
        let hide = f.params.prefix_suppression == Some(true);
        let subnet = match f.peer {
            Some(p) => net(p.into(), u32::MAX, f.cost),
            None => net(rib_api::mask4(me, f.plen), rib_api::mask4(u32::MAX, f.plen), f.cost),
        };
        match f.kind {
            NetType::Loopback => out.push(net(me, u32::MAX, f.cost)),
            NetType::P2p | NetType::P2mp => {
                let data = if f.kind == NetType::P2p && f.plen == 32 && f.peer.is_none() { f.ifindex } else { me };
                for n in f.full() {
                    out.push(Link { kind: LINK_P2P, peer: n.rid, id: n.rid, data, metric });
                }
                if hide {
                } else if f.kind == NetType::P2mp {
                    out.push(net(me, u32::MAX, 0));
                } else {
                    out.push(subnet);
                }
            }
            NetType::Virtual => {
                for n in f.full() {
                    out.push(Link { kind: LINK_VIRTUAL, peer: n.rid, id: n.rid, data: me, metric });
                }
            }
            NetType::Broadcast | NetType::Nbma => {
                if f.transit(false, self.rid) {
                    out.push(Link { kind: LINK_TRANSIT, peer: f.dr, id: f.dr, data: me, metric });
                } else if !hide {
                    out.push(subnet);
                }
            }
        }
    }

    fn links6(&self, f: &Iface, metric: u32, out: &mut Vec<Link>) {
        match f.kind {
            NetType::Loopback | NetType::Virtual => {}
            NetType::P2p | NetType::P2mp => {
                for n in f.full() {
                    let metric = match n.addr {
                        IpAddr::V6(a) => f.params.neighbors.get(&a).and_then(|c| c.cost).unwrap_or(metric),
                        _ => metric,
                    };
                    out.push(Link { kind: LINK_P2P, peer: n.rid, id: n.iface_id, data: f.ifindex, metric });
                }
            }
            _ if f.transit(true, self.rid) => {
                let id = if f.dr == self.rid { f.ifindex } else { f.nbrs.get(&f.dr).map_or(0, |n| n.iface_id) };
                out.push(Link { kind: LINK_TRANSIT, peer: f.dr, id, data: f.ifindex, metric });
            }
            _ => {}
        }
    }

    /// Everything but external routes.
    pub fn originate(&mut self) {
        if self.rid == 0 {
            return;
        }
        self.check_abr();
        let mut want = Wanted::new();
        let areas: Vec<u32> = self.areas.keys().copied().collect();
        for area in areas {
            let scope = Scope::Area(area);
            // Within an NSSA these say so, as in FRR; summaries do not.
            let nssa = self.areas.get(&area).is_some_and(|a| a.conf.kind == AreaKind::Nssa);
            let opt = if nssa { v2::O_NP as u8 } else { self.lsa_options(area) };
            let key = |kind, id| (scope, LsaKey { kind, id, adv: self.rid });
            let body = self.router_body(area);
            if self.v3 {
                want.insert(key(v3::ROUTER, 0), (0, body));
                self.networks6(area, &mut want);
            } else {
                want.insert(key(v2::ROUTER, self.rid), (opt, body));
                for f in self.ifs.values().filter(|f| f.area == area && f.state == IfState::Dr && f.transit(false, self.rid)) {
                    let IpAddr::V4(a) = f.addr else { continue };
                    let mut b = vec![];
                    // Suppressed: a mask that makes it no route (RFC 6860).
                    let len = if f.params.prefix_suppression == Some(true) { 32 } else { f.plen };
                    b.p32(rib_api::mask4(u32::MAX, len));
                    b.p32(self.rid);
                    f.full().for_each(|n| b.p32(n.rid));
                    want.insert(key(v2::NETWORK, a.into()), (opt, b));
                }
            }
            if self.abr {
                self.summaries(area, &mut want);
            }
        }
        self.opaque_lsas(&mut want);
        self.sync_own(want, |v3, k| if v3 { !matches!(k, v3::EXTERNAL | v3::NSSA | v3::GRACE) } else { !matches!(k, v2::EXTERNAL | v2::NSSA) });
    }

    fn networks6(&self, area: u32, want: &mut Wanted) {
        let options = self.options6(area);
        let mine = |s, kind, id| (s, LsaKey { kind, id, adv: self.rid });
        let mut stub: Vec<(Prefix, u8, u32)> = vec![];
        for (i, f) in self.ifs.iter().filter(|(_, f)| f.area == area && f.state != IfState::Down) {
            let IpAddr::V6(ll) = f.addr else { continue };
            if f.kind != NetType::Loopback {
                want.insert(mine(Scope::Link(*i), v3::LINK, f.ifindex), (0, build_link(f.prio(), options, ll, &f.prefixes)));
            }
            if !f.transit(true, self.rid) {
                let connected = match f.kind {
                    NetType::P2mp => f.params.exclude_connected == Some(false),
                    NetType::P2p => f.params.exclude_connected != Some(true),
                    _ => true,
                };
                if connected {
                    let metric = if f.kind == NetType::Loopback { 0 } else { f.cost };
                    let la = if f.kind == NetType::Loopback { v3::P_LA } else { 0 };
                    stub.extend(f.prefixes.iter().map(|p| (*p, la, metric)));
                }
                if matches!(f.kind, NetType::P2mp | NetType::P2p) {
                    let l = self.links.get(&f.ifindex);
                    let host = l.into_iter().flat_map(|l| &l.addrs).filter(|a| matches!(a.addr, IpAddr::V6(x) if !x.is_unicast_link_local()));
                    stub.extend(host.map(|a| (Prefix::host(a.addr), v3::P_LA, 0)));
                }
                continue;
            }
            if f.state != IfState::Dr {
                continue;
            }
            // We speak for the network.
            let mut opts = options;
            let mut prefixes: BTreeSet<Prefix> = f.prefixes.iter().copied().collect();
            for n in f.full() {
                let k = LsaKey { kind: v3::LINK, id: n.iface_id, adv: n.rid };
                if let Some((_, o, _, list)) = f.db.get(&k).and_then(|l| parse_link(l.body())) {
                    opts |= o;
                    prefixes.extend(list.iter().filter(|(p, o)| o & (v3::P_NU | v3::P_LA) == 0 && !matches!(p.addr(), IpAddr::V6(a) if a.is_unicast_link_local())).map(|(p, _)| *p));
                }
            }
            let mut b = vec![];
            b.p32(opts);
            b.p32(self.rid);
            f.full().for_each(|n| b.p32(n.rid));
            want.insert(mine(Scope::Area(area), v3::NETWORK, f.ifindex), (0, b));
            let list: Vec<_> = prefixes.into_iter().map(|p| (p, 0, 0)).collect();
            if !list.is_empty() {
                want.insert(mine(Scope::Area(area), v3::INTRA_PREFIX, f.ifindex), (0, build_intra(v3::NETWORK, f.ifindex, self.rid, &list)));
            }
        }
        stub.sort_unstable();
        stub.dedup_by_key(|x| x.0);
        for (n, c) in stub.chunks(50).enumerate() {
            let id = if n == 0 { 0 } else { 0x8000_0000 + n as u32 };
            want.insert(mine(Scope::Area(area), v3::INTRA_PREFIX, id), (0, build_intra(v3::ROUTER, 0, self.rid, c)));
        }
    }

    /// Link state ids for version 2 prefixes. Those with the same address and
    /// different lengths are told apart by host bits (RFC 2328, appendix E).
    fn lsids<'a>(&self, list: impl Iterator<Item = &'a Prefix>) -> BTreeMap<Prefix, u32> {
        let mut out = BTreeMap::new();
        let mut used = BTreeSet::new();
        let mut v: Vec<&Prefix> = list.collect();
        // The longest first: it cannot give way.
        v.sort_unstable_by_key(|p| (p.addr(), std::cmp::Reverse(p.len())));
        for p in v {
            let IpAddr::V4(a) = p.addr() else { continue };
            let a = u32::from(a);
            let host = !rib_api::mask4(u32::MAX, p.len());
            if let Some(id) = [a, a | host].into_iter().find(|x| used.insert(*x)) {
                out.insert(*p, id);
            }
        }
        out
    }

    /// Do the lists of two areas let a network pass from one to the other? They are about
    /// the networks themselves: a range is not filtered, but what it is made of is.
    pub(crate) fn crosses(&self, kind: Kind, from: u32, to: u32, p: &Prefix) -> bool {
        let pol = &self.conf;
        let src = self.areas.get(&from).filter(|_| kind == Kind::Intra || self.v3).map(|a| &a.conf);
        let dst = self.areas.get(&to).map(|a| &a.conf);
        src.and_then(|s| s.export_list.as_ref()).is_none_or(|l| pol.access_list(l, p))
            && src.and_then(|s| s.filter_out.as_ref()).is_none_or(|l| pol.prefix_list(l, p))
            && dst.and_then(|s| s.import_list.as_ref()).is_none_or(|l| pol.access_list(l, p))
            && dst.and_then(|s| s.filter_in.as_ref()).is_none_or(|l| pol.prefix_list(l, p))
    }

    fn summaries(&mut self, area: u32, want: &mut Wanted) {
        let Some(a) = self.areas.get(&area) else { return };
        let conf = a.conf.clone();
        let transit = a.transit;
        let mut out: BTreeMap<Prefix, u32> = BTreeMap::new();
        let default: Prefix = if self.v3 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) };
        if conf.kind == AreaKind::Stub || conf.kind == AreaKind::Nssa && (conf.no_summary || !self.v3) {
            out.insert(default, conf.default_cost.unwrap_or(1));
        }
        let elsewhere = |nhs: &[crate::spf::Nh]| nhs.iter().any(|n| self.ifs.get(&n.iface).is_none_or(|f| f.area != area));
        if !(conf.no_summary && conf.kind != AreaKind::Normal) {
            for (p, r) in &self.routes.table {
                let ok = match r.kind {
                    Kind::Intra => r.area != area,
                    Kind::Inter => r.area == 0 && area != 0,
                    _ => false,
                };
                if !ok || r.cost >= LS_INFINITY || !elsewhere(&r.nhs) || !self.crosses(r.kind, r.area, area, p) || p.is_default() && conf.kind != AreaKind::Normal {
                    continue;
                }
                // Backbone networks are not condensed into transit areas.
                let ranged = r.kind == Kind::Intra && !(transit && r.area == 0) && self.range_of(r.area, p).is_some();
                if !ranged {
                    out.insert(*p, r.cost);
                }
            }
            for ((from, p), cost) in self.active_ranges(&self.routes.table, Some(area)) {
                let r = &self.areas[&from].conf.ranges[&p];
                if from != area && !r.not_advertise && !(transit && from == 0) {
                    out.insert(r.substitute.unwrap_or(p), cost);
                }
            }
        }
        let asbrs: Vec<(u32, u32)> = if conf.kind == AreaKind::Normal {
            self.routes
                .asbrs
                .iter()
                .filter(|(_, r)| r.area != area && (r.kind == Kind::Intra || r.area == 0) && r.cost < LS_INFINITY && elsewhere(&r.nhs))
                // What those in an NSSA announce comes out as ours.
                .filter(|(_, r)| self.areas.get(&r.area).is_none_or(|a| a.conf.kind != AreaKind::Nssa))
                .map(|(rid, r)| (*rid, r.cost))
                .collect()
        } else {
            vec![]
        };
        let ids = if self.v3 { BTreeMap::new() } else { self.lsids(out.keys()) };
        let (opt, rid) = (self.lsa_options(area), self.rid);
        let (net, rtr) = if self.v3 { (v3::INTER_PREFIX, v3::INTER_ROUTER) } else { (v2::SUMMARY, v2::ASBR) };
        for (p, c) in out {
            let id = if self.v3 { Some(self.ids.get(net, area, p)) } else { ids.get(&p).copied() };
            let Some(id) = id else { continue };
            want.insert((Scope::Area(area), LsaKey { kind: net, id, adv: rid }), (opt, build_summary(self.v3, &p, c)));
        }
        let o6 = self.options6(area);
        for (r, c) in asbrs {
            want.insert((Scope::Area(area), LsaKey { kind: rtr, id: r, adv: rid }), (opt, build_asbr_summary(self.v3, r, o6, c)));
        }
    }

    /// Originate what is missing, withdraw what is no longer wanted.
    fn sync_own(&mut self, want: Wanted, managed: impl Fn(bool, u16) -> bool) {
        if self.restarting {
            return;
        }
        let (v3, now) = (self.v3, self.now);
        let mut gone: Vec<DbKey> = self.pending.keys().filter(|k| managed(v3, k.1.kind) && !want.contains_key(k) && !self.is_grace(&k.1)).copied().collect();
        let mut look = |s: Scope, db: &Db| {
            gone.extend(db.0.iter().filter(|(k, l)| l.own && managed(v3, k.kind) && !self.is_grace(k) && !l.max_aged(now)).map(|(k, _)| (s, *k)).filter(|k| !want.contains_key(k)));
        };
        look(Scope::As, &self.as_db);
        self.areas.iter().for_each(|(a, x)| look(Scope::Area(*a), &x.db));
        self.ifs.iter().for_each(|(i, x)| look(Scope::Link(*i), &x.db));
        for k in gone {
            self.withdraw_own(k);
        }
        for (k, (opt, body)) in want {
            self.put_own(k, opt, body);
        }
    }

    // ---- external routes ----

    pub fn aggregate_of(&self, p: &Prefix) -> Option<Prefix> {
        if self.conf.aggregates.is_empty() {
            return None;
        }
        (0..=p.len()).rev().map(|n| Prefix::new(p.addr(), n)).find(|q| self.conf.aggregates.contains_key(q))
    }

    pub fn aggregate_active(&self, a: &Prefix) -> bool {
        self.redist.range(*a..).take_while(|(p, _)| a.contains(p.addr())).any(|(_, m)| m.keys().any(|x| self.conf.redist.contains_key(x)))
    }

    /// Routes to announce as external, after policy and aggregation.
    pub fn externals(&self) -> BTreeMap<Prefix, Ext> {
        let mut out = BTreeMap::new();
        let mut agg: BTreeMap<Prefix, Ext> = BTreeMap::new();
        for (p, protos) in &self.redist {
            if p.is_default() {
                continue;
            }
            let Some((proto, c, attrs)) = protos.iter().find_map(|(x, a)| Some((*x, self.conf.redist.get(x)?, a))) else { continue };
            // What OSPF runs on is announced as internal.
            if proto == Proto::Connected && self.ifs.values().any(|f| f.vlink.is_none() && if self.v3 { f.prefixes.contains(p) } else { f.subnet() == *p }) {
                continue;
            }
            if self.conf.dist_out.get(&proto).is_some_and(|l| !self.conf.access_list(l, p)) {
                continue;
            }
            let base = self.conf.default_metric.unwrap_or(20);
            let Some(x) = self.apply_redist(p, proto, c, Some(attrs), base) else { continue };
            match self.aggregate_of(p) {
                Some(a) => {
                    let ac = self.conf.aggregates[&a];
                    if ac.no_advertise {
                        continue;
                    }
                    let e = Ext { metric: ac.metric.unwrap_or(if self.v3 { 20 } else { x.metric }), type2: if ac.type1 { false } else { x.type2 }, tag: ac.tag, fwd: None };
                    agg.entry(a).and_modify(|o| o.metric = o.metric.max(e.metric)).or_insert(e);
                }
                None => drop(out.insert(*p, x)),
            }
        }
        out.extend(agg);
        if let Some(d) = &self.conf.default_info {
            let p = if self.v3 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) };
            let have = self.redist.get(&p).and_then(|m| m.iter().find(|(x, _)| !matches!(x, Proto::Ospf | Proto::Ospf6)));
            if d.always || have.is_some() {
                let (proto, attrs) = have.map_or((Proto::Kernel, None), |(x, a)| (*x, Some(a)));
                let base = if d.always { 1 } else { 10 };
                let mut x = self.apply_redist(&p, proto, &d.redist, attrs, base);
                if let Some(x) = &mut x {
                    if d.redist.map.is_none() {
                        x.tag = 0;
                    }
                    x.fwd = x.fwd.filter(|_| d.redist.map.is_some());
                }
                out.extend(x.map(|x| (p, x)));
            }
        }
        out
    }

    fn apply_redist(&self, p: &Prefix, proto: Proto, c: &Redist, a: Option<&rib_api::RouteAttrs>, base: u32) -> Option<Ext> {
        let nh = a.and_then(|a| a.group.nexthops().first());
        let gw = nh.and_then(|n| n.gateway);
        let mut r = filter::Route {
            metric: a.map(|a| a.metric),
            tag: a.map_or(0, |a| a.tag),
            proto: Some(proto),
            nexthop: gw,
            blackhole: nh.is_some_and(|n| n.blackhole),
            ifname: nh.and_then(|n| self.links.get(&n.ifindex)).map_or("", |l| l.name.as_str()),
            ..filter::Route::new(*p)
        };
        let mut metric = c.metric.unwrap_or(base);
        let mut type2 = !c.type1;
        if let Some(m) = &c.map {
            if self.conf.filters.route_map(m, &mut r) != Some(true) {
                return None;
            }
            if r.metric_set {
                metric = r.metric.unwrap_or(metric);
            }
            match r.metric_type {
                Some(MetricType::Type1) => type2 = false,
                Some(MetricType::Type2) => type2 = true,
                _ => {}
            }
        }
        // Straight to a gateway that the others can reach on one of our networks.
        let fwd = r.forward.or(gw.filter(|g| {
            !self.v3
                && self.ifs.values().any(|f| {
                    f.multi_access() && f.state > IfState::Waiting && f.subnet().contains(*g) && f.addr != *g && nh.is_some_and(|n| n.ifindex == 0 || n.ifindex == f.ifindex)
                })
        }));
        Some(Ext { metric: metric.min(LS_INFINITY - 1), type2, tag: r.tag, fwd })
    }

    /// An address of ours inside an NSSA, so that its routers find the way.
    fn nssa_address(&self, area: u32) -> Option<IpAddr> {
        let up = || self.ifs.values().filter(move |f| f.area == area && f.state != IfState::Down && f.vlink.is_none());
        if !self.v3 {
            return up().find(|f| f.kind == NetType::Loopback).or(up().next()).map(|f| f.addr);
        }
        up().find_map(|f| {
            self.links.get(&f.ifindex)?.addrs.iter().map(|a| a.addr).find(|a| matches!(a, IpAddr::V6(x) if !x.is_unicast_link_local() && *x != Ipv6Addr::LOCALHOST))
        })
    }

    pub fn originate_external(&mut self) {
        if self.rid == 0 {
            return;
        }
        let ext = self.externals();
        let nssa: Vec<u32> = self.areas.iter().filter(|(_, a)| a.conf.kind == AreaKind::Nssa).map(|(i, _)| *i).collect();
        let asbr = !self.conf.redist.is_empty() || self.conf.default_info.is_some();
        if asbr != self.asbr {
            self.asbr = asbr;
            self.dirty = true;
        }
        self.translating.retain(|a| nssa.contains(a));
        let mut want = Wanted::new();
        let mut global: BTreeMap<Prefix, Ext> = ext.clone();
        for area in &nssa {
            self.nssa(*area, &ext, &mut want);
            for (p, x) in self.translate(*area) {
                global.entry(p).or_insert(x);
            }
        }
        // With NSSAs or stubs alone there is nobody to tell.
        if self.areas.values().any(|a| a.conf.kind == AreaKind::Normal) {
            let kind = if self.v3 { v3::EXTERNAL } else { v2::EXTERNAL };
            self.ext_lsas(Scope::As, kind, v2::O_E as u8, &global, false, &mut want);
        }
        self.sync_own(want, |v3, k| if v3 { matches!(k, v3::EXTERNAL | v3::NSSA) } else { matches!(k, v2::EXTERNAL | v2::NSSA) });
        self.schedule_aggregates();
    }

    /// Discard routes come and go with the aggregates.
    fn schedule_aggregates(&mut self) {
        let differs = self.conf.aggregates.iter().any(|(p, a)| !a.no_advertise && self.aggregate_active(p) != self.routes.table.contains_key(p));
        if differs {
            self.schedule_routes("C");
        }
    }

    fn ext_lsas(&mut self, scope: Scope, kind: u16, opt: u8, list: &BTreeMap<Prefix, Ext>, p_bit: bool, want: &mut Wanted) {
        let ids = if self.v3 { BTreeMap::new() } else { self.lsids(list.keys()) };
        let area = match scope {
            Scope::Area(a) => a,
            _ => 0,
        };
        for (p, x) in list {
            let id = if self.v3 { Some(self.ids.get(kind, area, *p)) } else { ids.get(p).copied() };
            let Some(id) = id else { continue };
            let p_bit = p_bit && !p.is_default();
            let e = External { prefix: *p, metric: x.metric, type2: x.type2, fwd: x.fwd, tag: x.tag, p_bit };
            let opt = if p_bit { opt | v2::O_NP as u8 } else { opt };
            want.insert((scope, LsaKey { kind, id, adv: self.rid }), (opt, build_external(self.v3, &e)));
        }
    }

    fn nssa(&mut self, area: u32, ext: &BTreeMap<Prefix, Ext>, want: &mut Wanted) {
        let addr = self.nssa_address(area);
        let mut list: BTreeMap<Prefix, Ext> = BTreeMap::new();
        for (p, x) in ext {
            // Without an address nobody outside could use it.
            let fwd = x.fwd.or(addr);
            if fwd.is_some() && !p.is_default() {
                list.insert(*p, Ext { fwd, ..x.clone() });
            }
        }
        let p = if self.v3 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) };
        let c = &self.areas[&area].conf;
        if let Some(d) = c.nssa_default.filter(|_| self.abr) {
            list.insert(p, Ext { metric: d.metric, type2: d.type2, tag: 0, fwd: None });
        } else if let Some(x) = ext.get(&p).filter(|_| !self.abr) {
            list.insert(p, Ext { fwd: x.fwd.or(addr), ..x.clone() });
        }
        let kind = if self.v3 { v3::NSSA } else { v2::NSSA };
        self.ext_lsas(Scope::Area(area), kind, 0, &list, !self.abr, want);
    }

    /// Type 7 to type 5, if that is our job (RFC 3101, 3).
    fn translate(&mut self, area: u32) -> BTreeMap<Prefix, Ext> {
        let mut out: BTreeMap<Prefix, Ext> = BTreeMap::new();
        let elected = self.abr && self.elected(area);
        if elected != self.translating.contains(&area) {
            // It makes us an AS boundary router.
            self.dirty = true;
        }
        if !elected {
            self.translating.remove(&area);
            return out;
        }
        self.translating.insert(area);
        let a = &self.areas[&area];
        let kind = if self.v3 { v3::NSSA } else { v2::NSSA };
        for (k, l) in a.db.of(kind) {
            if k.adv == self.rid || l.max_aged(self.now) {
                continue;
            }
            let Some(x) = parse_external(self.v3, k, l.hdr().options(), l.body()) else { continue };
            if !x.p_bit || x.fwd.is_none() || x.prefix.is_default() || !a.spf.routers.contains_key(&k.adv) {
                continue;
            }
            let range = (0..=x.prefix.len()).rev().map(|n| Prefix::new(x.prefix.addr(), n)).find(|q| a.conf.nssa_ranges.contains_key(q));
            let e = Ext { metric: x.metric, type2: x.type2, tag: x.tag, fwd: x.fwd.filter(|_| !a.conf.suppress_fa) };
            match range {
                Some(p) => {
                    let r = &a.conf.nssa_ranges[&p];
                    if !r.not_advertise {
                        // The worst of the components, type 2 above type 1.
                        let e = Ext { metric: r.cost.unwrap_or(x.metric), tag: 0, fwd: None, ..e };
                        out.entry(p)
                            .and_modify(|o| {
                                if (e.type2, e.metric) > (o.type2, o.metric) {
                                    *o = e.clone();
                                }
                            })
                            .or_insert(e);
                    }
                }
                // Of several for one prefix the best.
                None => {
                    out.entry(x.prefix)
                        .and_modify(|o| {
                            if (e.type2, e.metric) < (o.type2, o.metric) {
                                *o = e.clone();
                            }
                        })
                        .or_insert(e);
                }
            }
        }
        out
    }

    fn elected(&self, area: u32) -> bool {
        let a = &self.areas[&area];
        match a.conf.translate {
            Translate::Never => false,
            Translate::Always => true,
            Translate::Candidate => !self.router_links(area).iter().any(|(rid, (i, _))| {
                *rid != self.rid && i.flags & R_B != 0 && (i.flags & R_NT != 0 || *rid > self.rid) && a.spf.routers.contains_key(rid)
            }),
        }
    }
}
