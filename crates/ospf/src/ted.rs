//! The link state database as others want it: for SR policies, BGP-LS and
//! `show ip ospf mpls-te database`.

use crate::codec::*;
use crate::engine::{Engine, Out, T};
use crate::lsa::*;
use crate::opaque::*;
use igp::wire::be32;
use rib_api::Prefix;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};
use ted_api::*;
use ted_api::Link;

/// Changes come in groups.
const WAIT: igp::timer::Ms = 200;

/// With this metric a router wants no transit traffic (RFC 6987).
const MAX_METRIC: u32 = 0xffff;

fn v4(a: u32) -> Option<IpAddr> {
    Some(IpAddr::V4(a.into()))
}

/// Attributes of RFC 3630, 5392 and 7471.
fn te_link(k: &mut LinkKey, l: &mut Link, v: &[u8]) {
    let mut asn = None;
    let mut asbr = None;
    for (t, v) in Tlvs(v) {
        let n = || (v.len() == 4).then(|| be32(v, 0));
        let low = || n().map(|n| n & 0xff_ffff);
        let bw = || n().map(Bandwidth);
        let all = || v.chunks_exact(4).filter_map(|a| v4(be32(a, 0)));
        match t {
            3 => l.local.extend(all()),
            4 => l.remote.extend(all()),
            5 => l.te_metric = n(),
            6 => l.max_bandwidth = bw(),
            7 => l.reservable = bw(),
            8 if v.len() == 32 => l.unreserved = Some(Unreserved(std::array::from_fn(|i| Bandwidth(be32(v, i * 4))))),
            9 => l.admin_group = n(),
            11 if v.len() == 8 => (k.local_id, k.remote_id) = (be32(v, 0), be32(v, 4)),
            16 => l.srlg = v.chunks_exact(4).map(|g| be32(g, 0)).collect(),
            21 => asn = n(),
            22 => asbr = n().map(Ipv4Addr::from),
            26 => l.ext_admin_group = v.chunks_exact(4).map(|g| be32(g, 0)).collect(),
            27 => l.delay = low().map(|average| Delay { average, range: l.delay.and_then(|d| d.range) }),
            28 if v.len() == 8 => l.delay.get_or_insert_default().range = Some((be32(v, 0) & 0xff_ffff, be32(v, 4) & 0xff_ffff)),
            29 => l.delay_variation = low(),
            30 => l.loss = low(),
            31 => l.residual = bw(),
            32 => l.available = bw(),
            33 => l.used = bw(),
            _ => {}
        }
    }
    if let (Some(n), Some(a)) = (asn, asbr) {
        l.remote_as = Some((n, a));
    }
}

/// The local address that a link's TLV names.
fn te_local(v: &[u8]) -> Option<u32> {
    Tlvs(v).find(|(t, v)| *t == 3 && v.len() >= 4).map(|(_, v)| be32(v, 0))
}

fn ranges(t: u16, b: &[u8]) -> Vec<LabelRange> {
    Tlvs(b).filter(|x| x.0 == t).filter_map(|x| range(x.1)).map(|(size, start)| LabelRange { start, size }).collect()
}

impl Engine {
    /// Version 3 has no command for this: whoever asks gets it.
    fn ted_on(&self) -> bool {
        self.v3 || self.conf.te.on && self.conf.te.export
    }

    /// Somebody wants the database, or nobody any more.
    pub fn set_ted_wanted(&mut self, on: bool) {
        self.ted_wanted = on;
        self.ted_soon(Scope::As);
        if self.timers.active(T::Ted) {
            // This is no change among others.
            self.timers.set(T::Ted, self.now);
        }
    }

    pub(crate) fn ted_soon(&mut self, s: Scope) {
        if !self.ted_wanted {
            return;
        }
        match s {
            Scope::Area(a) => drop(self.ted_dirty.insert(a)),
            Scope::As => self.ted_dirty.extend(self.areas.keys()),
            Scope::Link(_) => return,
        }
        self.timers.set_min(T::Ted, self.now + WAIT);
    }

    pub(crate) fn give_ted(&mut self) {
        for a in std::mem::take(&mut self.ted_dirty) {
            if self.ted_wanted {
                let t = (self.ted_on() && self.areas.contains_key(&a)).then(|| self.topology(a));
                self.out.push(Out::Ted(a, t));
            }
        }
    }

    fn ted_node(&self, rid: u32) -> NodeId {
        if self.v3 { NodeId::Ospf6 { router: rid.into(), network: None } } else { NodeId::Ospf { router: rid.into(), network: None } }
    }

    /// `id` is the address of the designated router, or the number of its interface.
    fn ted_network(&self, rid: u32, id: u32) -> NodeId {
        if self.v3 { NodeId::Ospf6 { router: rid.into(), network: Some(id) } } else { NodeId::Ospf { router: rid.into(), network: Some(id.into()) } }
    }

    /// All that is known in an area.
    pub fn topology(&self, area: u32) -> Topology {
        let mut t = Topology::default();
        let Some(db) = self.areas.get(&area).map(|a| &a.db) else { return t };
        let (router, network, summary, external, nssa) = if self.v3 {
            (v3::ROUTER, v3::NETWORK, v3::INTER_PREFIX, v3::EXTERNAL, v3::NSSA)
        } else {
            (v2::ROUTER, v2::NETWORK, v2::SUMMARY, v2::EXTERNAL, v2::NSSA)
        };
        let live = |db: &'_ Db, kind| -> Vec<(LsaKey, std::sync::Arc<[u8]>)> { db.of(kind).filter(|x| !x.1.max_aged(self.now)).map(|x| (*x.0, x.1.data.clone())).collect() };

        let networks = live(db, network);
        for (k, b) in &networks {
            let Some((mask, routers)) = parse_network(self.v3, &b[HDR..]) else { continue };
            let me = self.ted_network(k.adv, k.id);
            t.nodes.insert(me, Node { local: false, ..Default::default() });
            for r in routers {
                let key = LinkKey { from: me, to: self.ted_node(r), local_id: 0, remote_id: 0, local: None, remote: None };
                t.links.insert(key, Link::default());
            }
            if let Some(len) = mask_len(mask).filter(|_| !self.v3) {
                let prefix = Prefix::v4(rib_api::mask4(k.id, len), len);
                t.prefixes.insert(PrefixKey { node: me, prefix }, Reach::default());
            }
        }

        // Version 3 may have several for one router.
        let mut routers: BTreeMap<u32, (crate::codec::RouterInfo, Vec<crate::codec::Link>)> = BTreeMap::new();
        for (k, b) in live(db, router) {
            let Some((i, l)) = parse_router(self.v3, &b[HDR..]) else { continue };
            let r = routers.entry(k.adv).or_insert((i, vec![]));
            r.0.flags |= i.flags;
            r.1.extend(l);
        }
        for (rid, (info, links)) in &routers {
            let me = self.ted_node(*rid);
            let mut transit = links.iter().filter(|l| l.kind != LINK_STUB).peekable();
            let overload = if self.v3 { info.options & v3::O_R == 0 } else { transit.peek().is_some() && transit.all(|l| l.metric >= MAX_METRIC) };
            t.nodes.insert(me, Node { local: *rid == self.rid, overload, abr: info.flags & R_B != 0, asbr: info.flags & R_E != 0, ..Default::default() });
            for l in links {
                let mut k = LinkKey { from: me, to: self.ted_node(l.peer), local_id: 0, remote_id: 0, local: None, remote: None };
                match l.kind {
                    LINK_STUB if !self.v3 => {
                        if let Some(len) = mask_len(l.data) {
                            t.prefixes.insert(PrefixKey { node: me, prefix: Prefix::v4(l.id, len) }, Reach { metric: l.metric, ..Default::default() });
                        }
                        continue;
                    }
                    LINK_P2P => {}
                    LINK_TRANSIT if self.v3 => k.to = self.ted_network(l.peer, l.id),
                    LINK_TRANSIT => match networks.iter().find(|n| n.0.id == l.id) {
                        Some(n) => k.to = self.ted_network(n.0.adv, l.id),
                        None => continue,
                    },
                    _ => continue,
                }
                if self.v3 {
                    (k.local_id, k.remote_id) = (l.data, l.id);
                } else if l.data >> 24 == 0 {
                    // Without address it is a number.
                    k.local_id = l.data;
                } else {
                    k.local = v4(l.data);
                }
                if let (Some(IpAddr::V4(a)), LINK_P2P) = (k.local, l.kind) {
                    // The nearest address of those that the other side has for links to here.
                    let back = routers.get(&l.peer).into_iter().flat_map(|r| &r.1).filter(|b| b.kind == LINK_P2P && b.peer == *rid && b.data >> 24 != 0);
                    k.remote = back.map(|b| b.data).min_by_key(|b| b ^ u32::from(a)).and_then(v4);
                }
                let v = Link { metric: l.metric, local: k.local.into_iter().collect(), remote: k.remote.into_iter().collect(), ..Default::default() };
                t.links.insert(k, v);
            }
        }

        if self.v3 {
            for (k, b) in live(db, v3::INTRA_PREFIX) {
                let Some((kind, id, adv, list)) = parse_intra(&b[HDR..]) else { continue };
                if adv != k.adv {
                    continue;
                }
                let node = if kind == v3::NETWORK { self.ted_network(adv, id) } else { self.ted_node(adv) };
                for (prefix, o, metric) in list.into_iter().filter(|p| p.1 & v3::P_NU == 0) {
                    let host = o & v3::P_LA != 0;
                    t.prefixes.insert(PrefixKey { node, prefix }, Reach { metric, node: host, ..Default::default() });
                }
            }
        }
        for (k, b) in live(db, summary) {
            if let Some((prefix, metric)) = parse_summary(self.v3, &k, &b[HDR..]).filter(|s| s.1 < LS_INFINITY) {
                t.prefixes.entry(PrefixKey { node: self.ted_node(k.adv), prefix }).or_insert(Reach { metric, inter_area: true, ..Default::default() });
            }
        }
        // Those of the whole system belong where their router is.
        for (k, b) in live(db, nssa).into_iter().chain(live(&self.as_db, external)) {
            if !routers.contains_key(&k.adv) {
                continue;
            }
            if let Some(x) = parse_external(self.v3, &k, b[2], &b[HDR..]).filter(|x| x.metric < LS_INFINITY) {
                let r = Reach { metric: x.metric, external: true, type2: x.type2, nssa: k.kind == nssa, forward: x.fwd, tag: (x.tag != 0).then_some(x.tag), ..Default::default() };
                t.prefixes.entry(PrefixKey { node: self.ted_node(k.adv), prefix: x.prefix }).or_insert(r);
            }
        }
        if !self.v3 {
            for (k, b) in live(db, v2::OPAQUE_AREA).into_iter().chain(live(&self.as_db, v2::OPAQUE_AS)) {
                if routers.contains_key(&k.adv) {
                    self.ted_opaque(&mut t, self.ted_node(k.adv), k.id >> 24, &b[HDR..]);
                }
            }
        }
        t
    }

    fn ted_opaque(&self, t: &mut Topology, me: NodeId, kind: u32, b: &[u8]) {
        match kind {
            TE | INTER_AS => {
                for (n, v) in Tlvs(b) {
                    match n {
                        1 if v.len() == 4 => {
                            if let Some(n) = t.nodes.get_mut(&me) {
                                n.router_v4 = Some(be32(v, 0).into());
                            }
                        }
                        2 if kind == INTER_AS => {
                            let mut l = Link::default();
                            let mut k = LinkKey { from: me, to: me, local_id: 0, remote_id: 0, local: None, remote: None };
                            te_link(&mut k, &mut l, v);
                            let Some((_, peer)) = l.remote_as else { continue };
                            k.to = self.ted_node(peer.into());
                            (k.local, k.remote) = (l.local.first().copied(), l.remote.first().copied());
                            l.metric = l.te_metric.unwrap_or(0);
                            t.links.insert(k, l);
                        }
                        2 => {
                            let Some(a) = te_local(v).and_then(v4) else { continue };
                            change(t, me, |k| k.local == Some(a), |k, l| {
                                let old = (std::mem::take(&mut l.local), std::mem::take(&mut l.remote));
                                te_link(k, l, v);
                                if l.remote.is_empty() {
                                    l.remote = old.1;
                                }
                                k.remote = l.remote.first().copied();
                            });
                        }
                        _ => {}
                    }
                }
            }
            ROUTER_INFO => {
                let Some(n) = t.nodes.get_mut(&me) else { return };
                (n.srgb, n.srlb) = (ranges(9, b), ranges(14, b));
                for (t, v) in Tlvs(b) {
                    match t {
                        7 => n.name = Some(String::from_utf8_lossy(v).into_owned()),
                        8 => n.algorithms = v.to_vec(),
                        12 => n.msd = v.chunks_exact(2).filter(|m| m[0] != 0).map(|m| (m[0], m[1])).collect(),
                        _ => {}
                    }
                }
            }
            EXT_PREFIX => {
                for v in Tlvs(b).filter(|x| x.0 == 1 && x.1.len() >= 8 && x.1[1] <= 32).map(|x| x.1) {
                    let prefix = Prefix::v4(rib_api::mask4(be32(v, 4), v[1]), v[1]);
                    let new = Reach { inter_area: v[0] == 3, external: matches!(v[0], 5 | 7), ..Default::default() };
                    let r = t.prefixes.entry(PrefixKey { node: me, prefix }).or_insert(new);
                    r.node |= v[3] & 0x40 != 0;
                    for s in Tlvs(&v[8..]).filter(|x| x.0 == 2 && x.1.len() >= 7).map(|x| x.1) {
                        let label = s[0] & 0x08 != 0;
                        let Some(n) = sid(&s[4..], label) else { continue };
                        let sid = if label { Sid::Label(n) } else { Sid::Index(n) };
                        r.sids.push(PrefixSid { algorithm: s[3], sid, no_php: s[0] & 0x40 != 0, explicit_null: s[0] & 0x10 != 0, readvertised: v[0] != 1 });
                    }
                }
            }
            EXT_LINK => {
                for v in Tlvs(b).filter(|x| x.0 == 1 && x.1.len() >= 12).map(|x| x.1) {
                    let data = be32(v, 8);
                    let ours = |k: &LinkKey| if data >> 24 == 0 { k.local_id == data } else { k.local == v4(data) };
                    change(t, me, ours, |k, l| {
                        let dr = match k.to {
                            NodeId::Ospf { router, network: Some(_) } => Some(self.ted_node(router.into())),
                            _ => None,
                        };
                        for (n, s) in Tlvs(&v[12..]) {
                            let at = if n == 3 { 8 } else { 4 };
                            if !matches!(n, 2 | 3) || s.len() < at + 3 {
                                continue;
                            }
                            let Some(label) = sid(&s[at..], s[0] & 0x40 != 0).filter(|_| s[0] & 0x40 != 0) else { continue };
                            let to = if n == 3 { Some(self.ted_node(be32(s, 4))) } else { dr };
                            l.adj_sids.push(AdjSid { label, weight: s[3], v6: false, backup: s[0] & 0x80 != 0, set: s[0] & 0x10 != 0, persistent: s[0] & 0x08 != 0, to });
                        }
                    });
                }
            }
            _ => {}
        }
    }

    /// What kind of router each one is.
    pub(crate) fn ted_kinds(&self) -> BTreeMap<NodeId, &'static str> {
        let mut m = BTreeMap::new();
        for a in self.areas.values() {
            for (k, l) in a.db.of(v2::ROUTER) {
                let f = l.body().first().copied().unwrap_or(0);
                m.insert(self.ted_node(k.adv), if f & R_E != 0 { "ASBR" } else if f & R_B != 0 { "ABR" } else { "Standard" });
            }
        }
        m
    }
}

/// Change a link of a router, which may give it another key.
fn change(t: &mut Topology, from: NodeId, which: impl Fn(&LinkKey) -> bool, f: impl FnOnce(&mut LinkKey, &mut Link)) {
    let Some(mut k) = t.links_from(from).map(|l| l.0).find(|k| which(k)).cloned() else { return };
    if let Some(mut l) = t.links.remove(&k) {
        f(&mut k, &mut l);
        t.links.insert(k, l);
    }
}
