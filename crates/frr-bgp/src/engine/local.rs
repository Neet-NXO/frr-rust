//! Routes that originate here: networks, redistribution and aggregates.

use super::*;
use crate::debug;
use crate::blob::Blob;
use crate::config::{Aggregate, Network};
use crate::policy::{Policies, RmCtx};
use crate::wire::aspath;
use super::vpn::UNICAST;

pub struct Agg {
    pub conf: Aggregate,
    pub active: bool,
    count: u32,
    dirty: bool,
}

/// For another process, which has the configuration.
#[derive(serde::Serialize, serde::Deserialize)]
pub(super) struct AggState {
    pub prefix: Prefix,
    active: bool,
    count: u32,
    dirty: bool,
}

impl Agg {
    pub fn new(conf: Aggregate) -> Agg {
        Agg { conf, active: false, count: 0, dirty: true }
    }
    pub(super) fn state(&self) -> AggState {
        AggState { prefix: self.conf.prefix, active: self.active, count: self.count, dirty: self.dirty }
    }
    pub(super) fn restore(&mut self, s: &AggState) {
        (self.active, self.count, self.dirty) = (s.active, s.count, s.dirty);
    }
    /// Number of routes that contribute.
    pub fn count(&self) -> u32 {
        self.count
    }
    fn covers(&self, q: &Prefix) -> bool {
        q.len > self.conf.prefix.len && self.conf.prefix.contains(q)
    }
    /// Is a more specific route hidden by this aggregate?
    pub fn suppresses(&self, q: &Prefix, a: &Attrs, pol: &Policies) -> bool {
        self.active
            && self.covers(q)
            && (self.conf.summary_only
                || self.conf.suppress_map.as_ref().is_some_and(|m| {
                    let mut a = a.clone();
                    pol.run(m, &mut a, &mut RmCtx { prefix: Some(*q), local_route: true, ..Default::default() })
                }))
    }
}

pub fn proto_name(i: &Inst, p: Option<Prefix>) -> &'static str {
    p.and_then(|p| i.rib_routes.get(&p)).map_or("static", |r| r.0.name())
}

impl Tab {
    /// Maintain contributor counts after a decision on `d`.
    pub(super) fn agg_track(&mut self, d: DestId, has: bool, changed: bool) {
        let Some(q) = self.t.key(d).prefix(self.t.family) else { return };
        let was = self.t.dest(d).flags & D_AGG != 0;
        if has != was {
            self.t.dest_mut(d).flags ^= D_AGG;
        } else if !(has && changed) {
            return;
        }
        for a in &mut self.aggs {
            if !a.covers(&q) {
                continue;
            }
            if has && !was {
                a.count += 1;
                a.dirty |= a.count == 1;
            } else if was && !has {
                a.count -= 1;
                a.dirty |= a.count == 0;
            }
            // Merged attributes follow every contributor.
            a.dirty |= a.conf.as_set || a.conf.matching_med;
        }
    }
}

impl Engine {
    fn put_local(&mut self, i: usize, f: Family, p: Prefix, pid: u32, mut a: Attrs) {
        a.scope = i as u16;
        self.tab(i, f);
        let id = self.store.intern_new(a);
        self.upsert(i, f, p.key().as_ref(), Path { attr: id, path_id: pid, peer: LOCAL, flags: 0, time: 0 });
        self.release(id, 1);
        self.insts[i].local.insert((f, p, pid));
    }

    fn drop_local(&mut self, i: usize, f: Family, p: Prefix, pid: u32) {
        if self.insts[i].local.remove(&(f, p, pid)) {
            self.drop_key(i, f, p.key().as_ref(), pid);
        }
    }

    pub(super) fn drop_key(&mut self, i: usize, f: Family, k: KeyRef<'_>, pid: u32) {
        let Some(tab) = self.insts[i].tabs[f as usize].as_ref() else { return };
        let Some(d) = tab.t.find(k) else { return };
        if let Some(x) = tab.t.paths(d).iter().position(|x| x.peer == LOCAL && x.path_id == pid) {
            self.drop_path(i, f, d, x);
            self.mark();
        }
    }

    /// `base`: what the route map gets to see, with the interface of the route. The result says
    /// too whether it has set a next hop.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn local_attrs(&self, i: usize, f: Family, p: Prefix, base: Attrs, map: &Option<String>, proto: &'static str, on: Option<&str>) -> Option<(Attrs, bool)> {
        let mut a = Attrs {
            weight: 32768,
            local_pref: self.insts[i].conf.default_local_pref,
            flags: attr::F_MED | base.flags,
            ..base
        };
        let mut hop = false;
        if let Some(m) = map {
            let mut c = RmCtx { prefix: Some(p), family: Some(f), proto: Some(proto), local_route: true, asn: self.insts[i].conf.asn, local_as: self.insts[i].conf.asn, interface: on.map(Into::into), ..Default::default() };
            if !self.conf.policies.run(m, &mut a, &mut c) {
                return None;
            }
            hop = c.nh_mode == crate::policy::NhMode::Explicit;
        }
        self.shut_down(i, &mut a);
        Some((a, hop))
    }

    /// `bgp graceful-shutdown` marks our own routes too (RFC 8326).
    fn shut_down(&self, i: usize, a: &mut Attrs) {
        if self.insts[i].conf.graceful_shutdown {
            a.set_communities(a.communities().chain([attr::C_GSHUT]).collect());
            a.local_pref = 0;
        }
    }

    /// Attributes of a `network` before its route map.
    fn network_attrs(&self, i: usize, f: Family, n: &Network) -> Option<Attrs> {
        let mut a = Attrs { origin: 0, med: self.insts[i].rib_routes.get(&n.prefix).map_or(0, |r| r.1), ..Default::default() };
        if let Some(x) = n.label_index {
            attr::set_label_index(&mut a, x);
        }
        // It has no source protocol for `match source-protocol`.
        self.local_attrs(i, f, n.prefix, a, &n.route_map, "system", None).map(|x| x.0)
    }

    /// Bring `network` and `redistribute` routes in line with the configuration.
    pub(super) fn sync_local(&mut self, i: usize) {
        let mut want: HashMap<(Family, Prefix, u32), Attrs> = HashMap::new();
        let inst = &self.insts[i];
        for f in FAMILIES {
            let c = &inst.conf.af[f as usize];
            for n in c.networks.iter().filter(|n| !n.backdoor) {
                let p = &n.prefix;
                let known = inst.rib_routes.contains_key(p);
                if inst.conf.import_check && self.rib.is_some() && !known {
                    continue;
                }
                if let Some(a) = self.network_attrs(i, f, n) {
                    want.insert((f, *p, PID_NETWORK), a);
                }
            }
        }
        for p in inst.rib_routes.keys() {
            if let Some((f, a)) = self.redistributed(i, *p) {
                want.insert((f, *p, PID_REDIST), a);
            }
        }
        let old: Vec<_> = inst.local.iter().filter(|x| matches!(x.2, PID_NETWORK | PID_REDIST) && !want.contains_key(x)).copied().collect();
        for (f, p, pid) in old {
            self.drop_local(i, f, p, pid);
        }
        for ((f, p, pid), a) in want {
            self.put_local(i, f, p, pid, a);
        }
    }

    fn redistributed(&self, i: usize, p: Prefix) -> Option<(Family, Attrs)> {
        let inst = &self.insts[i];
        let f = UNICAST[p.addr.is_ipv6() as usize];
        let (proto, metric, gateway, dist) = inst.rib_routes.get(&p)?;
        let (_, m, map) = inst.conf.af[f as usize].redistribute.iter().find(|x| x.0 == proto.name())?;
        let mut a = Attrs { origin: 2, med: m.unwrap_or(*metric), ..Default::default() };
        let own = a.nexthop;
        let (tag, ifindex) = inst.rib_more.get(&p).copied().unwrap_or_default();
        if tag != 0 {
            a.edit_extra(|x| x.tag = tag);
        }
        // The route map sees where the route points to. Neighbours still send packets to us.
        a.nexthop = gateway.map_or(own, crate::scope::bare);
        let on = self.ifaces.get(&ifindex).map(|x| x.name.as_str());
        let (mut a, hop) = self.local_attrs(i, f, p, a, map, proto.name(), on)?;
        if !hop {
            a.nexthop = own;
        }
        if a.x().distance == 0 {
            a.edit_extra(|x| x.distance = *dist);
        }
        Some((f, a))
    }

    /// One RIB route changed.
    pub(super) fn sync_rib_route(&mut self, i: usize, p: Prefix) {
        let f = UNICAST[p.addr.is_ipv6() as usize];
        match self.redistributed(i, p) {
            Some((f, a)) => self.put_local(i, f, p, PID_REDIST, a),
            None => self.drop_local(i, f, p, PID_REDIST),
        }
        if self.insts[i].conf.import_check {
            let net = self.insts[i].conf.af[f as usize].networks.iter().find(|n| n.prefix == p && !n.backdoor).cloned();
            if let Some(n) = net {
                let known = self.insts[i].rib_routes.contains_key(&p);
                match self.network_attrs(i, f, &n).filter(|_| known) {
                    Some(a) => self.put_local(i, f, p, PID_NETWORK, a),
                    None => self.drop_local(i, f, p, PID_NETWORK),
                }
            }
        }
    }

    // ---- aggregates ------------------------------------------------------

    pub(super) fn reset_aggregates(&mut self, i: usize, f: Family) {
        let conf = self.insts[i].conf.af[f as usize].aggregates.clone();
        let old: Vec<_> = self.insts[i].local.iter().filter(|x| x.0 == f && x.2 == PID_AGGREGATE).copied().collect();
        for (f, p, pid) in old {
            self.drop_local(i, f, p, pid);
        }
        let tab = self.insts[i].tabs[f as usize].as_mut().expect("table exists");
        let had = !tab.aggs.is_empty();
        tab.aggs = conf.into_iter().map(Agg::new).collect();
        if !had && tab.aggs.is_empty() {
            return;
        }
        for d in 0..tab.t.slots() as u32 {
            if !tab.t.used(d) {
                continue;
            }
            tab.t.dest_mut(d).flags &= !D_AGG;
            let has = tab.t.best(d).is_some_and(|b| !(b.peer == LOCAL && b.path_id == PID_AGGREGATE));
            tab.agg_track(d, has, true);
            tab.hidden_or_not(d);
        }
        // Until the new aggregates are active they hide nothing.
        if UNICAST.contains(&f) && self.exports(i, f) {
            let all: Vec<_> = self.insts[i].tabs[f as usize].as_ref().unwrap().t.iter().collect();
            self.leak_export(i, f, &all);
        }
        self.mark();
    }

    /// Recompute dirty aggregates. Returns true if any route changed.
    pub(super) fn update_aggregates(&mut self, i: usize) -> bool {
        let mut any = false;
        for f in FAMILIES {
            let n = self.insts[i].tabs[f as usize].as_ref().map_or(0, |t| t.aggs.len());
            for k in 0..n {
                let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                if !std::mem::take(&mut tab.aggs[k].dirty) {
                    continue;
                }
                let was = tab.aggs[k].active;
                let c = tab.aggs[k].conf.clone();
                let attrs = if tab.aggs[k].count > 0 { self.merge(i, f, k) } else { None };
                let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                tab.aggs[k].active = attrs.is_some();
                let mut hidden = vec![];
                if was != attrs.is_some() && (c.summary_only || c.suppress_map.is_some()) {
                    for d in 0..tab.t.slots() as u32 {
                        if tab.t.dest(d).flags & D_AGG != 0 && tab.t.key(d).prefix(f).is_some_and(|q| tab.aggs[k].covers(&q)) {
                            tab.hidden_or_not(d);
                            hidden.push(d);
                        }
                    }
                }
                if !hidden.is_empty() && UNICAST.contains(&f) && self.exports(i, f) {
                    self.leak_export(i, f, &hidden);
                }
                if debug::on(debug::AGGREGATE) && debug::prefix(debug::AGGREGATE, &c.prefix) {
                    module_api::debug!("aggregate {} in {}: {}", c.prefix, self.vname(i), if attrs.is_some() { "announced" } else { "withdrawn" });
                }
                match attrs {
                    Some(a) => self.put_local(i, f, c.prefix, PID_AGGREGATE, a),
                    None => self.drop_local(i, f, c.prefix, PID_AGGREGATE),
                }
                any = true;
            }
        }
        any
    }

    fn merge(&self, i: usize, f: Family, k: usize) -> Option<Attrs> {
        let tab = self.insts[i].tabs[f as usize].as_ref()?;
        let g = &tab.aggs[k];
        let c = &g.conf;
        let mut origin = 0;
        let mut comm: Vec<u32> = vec![];
        let (mut ec, mut lc): (Vec<u8>, Vec<u8>) = (vec![], vec![]);
        let mut head: Option<Vec<u32>> = None;
        let mut seen: Vec<AttrId> = vec![];
        let mut meds: Option<(u32, bool)> = None;
        for d in tab.t.iter().filter(|&d| tab.t.dest(d).flags & D_AGG != 0) {
            if !tab.t.key(d).prefix(f).is_some_and(|q| g.covers(&q)) {
                continue;
            }
            let Some(b) = tab.t.best(d) else { continue };
            seen.push(b.attr);
        }
        seen.sort_unstable();
        seen.dedup();
        for &a in &seen {
            let a = &self.store.get(a).attrs;
            origin = origin.max(a.origin);
            match meds {
                None => meds = Some((a.med, true)),
                Some((m, ok)) => meds = Some((m, ok && m == a.med)),
            }
            if c.as_set {
                comm.extend(a.communities());
                ec.extend_from_slice(&a.ecomm);
                lc.extend_from_slice(&a.lcomm);
                // Common leading sequence of all paths.
                let lead: Vec<u32> = match aspath::segments(&a.as_path).next() {
                    Some((aspath::SEQ, s)) => s.chunks_exact(4).map(|x| u32::from_be_bytes(x.try_into().unwrap())).collect(),
                    _ => vec![],
                };
                head = Some(match head {
                    None => lead,
                    Some(h) => h.iter().zip(&lead).take_while(|(a, b)| a == b).map(|x| *x.0).collect(),
                });
            }
        }
        if c.matching_med && !meds.is_some_and(|m| m.1) {
            return None;
        }
        let inst = &self.insts[i];
        let mut a = Attrs {
            origin: c.origin.unwrap_or(origin),
            weight: 32768,
            local_pref: inst.conf.default_local_pref,
            flags: attr::F_MED,
            ..Default::default()
        };
        if !inst.conf.graceful_shutdown {
            comm.retain(|c| *c != attr::C_GSHUT);
        }
        if c.as_set {
            let head = head.unwrap_or_default();
            let mut rest: Vec<u32> = seen
                .iter()
                .flat_map(|&x| aspath::all_asns(&self.store.get(x).attrs.as_path).collect::<Vec<_>>())
                .filter(|x| !head.contains(x))
                .collect();
            rest.sort_unstable();
            rest.dedup();
            let mut p = aspath::from_seq(&head).to_vec();
            for r in rest.chunks(255) {
                p.push(aspath::SET);
                p.push(r.len() as u8);
                p.extend(r.iter().flat_map(|x| x.to_be_bytes()));
            }
            a.as_path = Blob::new(&p);
            a.set_communities(comm);
            a.ecomm = attr::canon_list(&ec, 8);
            a.lcomm = attr::canon_list(&lc, 12);
        } else {
            a.flags |= attr::F_ATOMIC;
        }
        let who = (inst.conf.public_as(), inst.router_id.octets());
        a.edit_extra(|x| x.aggregator = Some(who));
        self.shut_down(i, &mut a);
        if let Some(m) = &c.route_map {
            let asn = inst.conf.asn;
            let mut x = RmCtx { prefix: Some(c.prefix), family: Some(f), local_route: true, no_default_pref: true, asn, local_as: asn, ..Default::default() };
            if !self.conf.policies.run(m, &mut a, &mut x) {
                return None;
            }
            self.shut_down(i, &mut a);
        }
        Some(a)
    }
}
