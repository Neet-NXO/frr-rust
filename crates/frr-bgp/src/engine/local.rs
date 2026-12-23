//! Routes that originate here: networks, redistribution, aggregates, and
//! leaking between VRFs through the VPN tables.

use super::*;
use crate::blob::Blob;
use crate::config::{Aggregate, Network};
use crate::policy::{Policies, RmCtx};
use crate::wire::aspath;
use crate::wire::nlri::{vpn_key, vpn_key_split, RouteDist};

pub struct Agg {
    pub conf: Aggregate,
    pub active: bool,
    count: u32,
    dirty: bool,
}

impl Agg {
    pub fn new(conf: Aggregate) -> Agg {
        Agg { conf, active: false, count: 0, dirty: true }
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
                    pol.run(m, &mut a, &mut RmCtx { prefix: Some(*q), ..Default::default() })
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

const UNICAST: [Family; 2] = [Family::V4Unicast, Family::V6Unicast];

fn vpn_of(f: Family) -> Family {
    if f.afi_safi().0 == 1 { Family::V4Vpn } else { Family::V6Vpn }
}
fn unicast_of(f: Family) -> Family {
    if f.afi_safi().0 == 1 { Family::V4Unicast } else { Family::V6Unicast }
}

struct Leak {
    rd: RouteDist,
    import: Vec<[u8; 8]>,
    export: Vec<[u8; 8]>,
}

impl Engine {
    fn put_local(&mut self, i: usize, f: Family, p: Prefix, pid: u32, mut a: Attrs) {
        a.scope = i as u16;
        self.tab(i, f);
        let id = self.store.intern_new(a);
        self.upsert(i, f, p.key().as_ref(), Path { attr: id, path_id: pid, peer: LOCAL, flags: 0, time: 0 }, None);
        self.release(id, 1);
        self.insts[i].local.insert((f, p, pid));
    }

    /// Remember where a leaked path came from.
    fn set_origin(&mut self, i: usize, f: Family, k: KeyRef<'_>, pid: u32, from: Option<(AttrId, PeerId)>) {
        let Some(from) = from else { return };
        let tab = self.insts[i].tabs[f as usize].as_mut().expect("table exists");
        let Some(d) = tab.t.find(k) else { return };
        self.store.retain(from.0, 1);
        if let Some(old) = tab.origin.insert((d, pid), from) {
            if old != from {
                tab.touch(d, false);
            }
            self.release(old.0, 1);
        }
    }

    fn drop_local(&mut self, i: usize, f: Family, p: Prefix, pid: u32) {
        if self.insts[i].local.remove(&(f, p, pid)) {
            self.drop_key(i, f, p.key().as_ref(), pid);
        }
    }

    fn drop_key(&mut self, i: usize, f: Family, k: KeyRef<'_>, pid: u32) {
        let Some(tab) = self.insts[i].tabs[f as usize].as_ref() else { return };
        let Some(d) = tab.t.find(k) else { return };
        if let Some(x) = tab.t.paths(d).iter().position(|x| x.peer == LOCAL && x.path_id == pid) {
            self.drop_path(i, f, d, x);
            self.mark();
        }
    }

    fn local_attrs(&self, i: usize, f: Family, p: Prefix, origin: u8, med: Option<u32>, map: &Option<String>, proto: &'static str) -> Option<Attrs> {
        let mut a = Attrs {
            origin,
            weight: 32768,
            local_pref: self.insts[i].conf.default_local_pref,
            med: med.unwrap_or(0),
            flags: if med.is_some() { attr::F_MED } else { 0 },
            ..Default::default()
        };
        if let Some(m) = map {
            let mut c = RmCtx { prefix: Some(p), family: Some(f), proto: Some(proto), local_route: true, asn: self.insts[i].conf.asn, local_as: self.insts[i].conf.asn, ..Default::default() };
            if !self.conf.policies.run(m, &mut a, &mut c) {
                return None;
            }
        }
        Some(a)
    }

    /// Bring `network` and `redistribute` routes in line with the configuration.
    pub(super) fn sync_local(&mut self, i: usize) {
        let mut want: HashMap<(Family, Prefix, u32), Attrs> = HashMap::new();
        let inst = &self.insts[i];
        for f in FAMILIES {
            let c = &inst.conf.af[f as usize];
            for n in c.networks.iter().filter(|n| !n.backdoor) {
                let (p, map) = (&n.prefix, &n.route_map);
                let known = inst.rib_routes.contains_key(p);
                if inst.conf.import_check && self.rib.is_some() && !known {
                    continue;
                }
                let med = inst.rib_routes.get(p).map_or(0, |r| r.1);
                if let Some(mut a) = self.local_attrs(i, f, *p, 0, Some(med), map, "static") {
                    if let Some(x) = n.label_index {
                        attr::set_label_index(&mut a, x);
                    }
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
        let (proto, metric, _, dist) = inst.rib_routes.get(&p)?;
        let (_, m, map) = inst.conf.af[f as usize].redistribute.iter().find(|x| x.0 == proto.name())?;
        let mut a = self.local_attrs(i, f, p, 2, Some(m.unwrap_or(*metric)), map, proto.name())?;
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
            if let Some(Network { route_map: map, label_index, .. }) = net {
                let a = self.insts[i].rib_routes.get(&p).map(|r| self.local_attrs(i, f, p, 0, Some(r.1), &map, "static"));
                match a.flatten() {
                    Some(mut a) => {
                        if let Some(x) = label_index {
                            attr::set_label_index(&mut a, x);
                        }
                        self.put_local(i, f, p, PID_NETWORK, a)
                    }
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
            tab.advertise(d);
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
                if was != attrs.is_some() && (c.summary_only || c.suppress_map.is_some()) {
                    for d in 0..tab.t.slots() as u32 {
                        if tab.t.dest(d).flags & D_AGG != 0 && tab.t.key(d).prefix(f).is_some_and(|q| tab.aggs[k].covers(&q)) {
                            tab.advertise(d);
                        }
                    }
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
        if let Some(m) = &c.route_map {
            let mut x = RmCtx { prefix: Some(c.prefix), family: Some(f), ..Default::default() };
            if !self.conf.policies.run(m, &mut a, &mut x) {
                return None;
            }
        }
        Some(a)
    }

    // ---- VRF route leaking -------------------------------------------------

    fn leak_conf(&self, i: usize, f: Family) -> Leak {
        let auto = |i: usize| {
            let mut o = [0u8; 8];
            o[1] = 1;
            o[2..6].copy_from_slice(&self.insts[0].router_id.octets());
            o[6..].copy_from_slice(&(i as u16 + 1).to_be_bytes());
            o
        };
        let rt = |i: usize| {
            let mut o = auto(i);
            o[0] = 1;
            o[1] = 2;
            o
        };
        let v = &self.insts[i].conf.af[unicast_of(f) as usize].vpn;
        let mut import = v.rt_import.clone();
        for n in &v.import_vrfs {
            let n = if n == "default" { None } else { Some(n.clone()) };
            if let Some(j) = self.insts.iter().position(|x| x.conf.vrf == n) {
                import.push(rt(j));
            }
        }
        let mut export = v.rt_export.clone();
        if self.imported_by_name(i, f) {
            export.push(rt(i));
        }
        Leak { rd: v.rd.unwrap_or(RouteDist(auto(i))), import, export }
    }

    fn vrf_name(&self, scope: u16) -> Option<Arc<str>> {
        self.insts.get(scope as usize).map(|i| i.conf.vrf.as_deref().unwrap_or("default").into())
    }

    fn imported_by_name(&self, i: usize, f: Family) -> bool {
        let me = self.insts[i].conf.vrf.as_deref().unwrap_or("default");
        self.insts.iter().any(|x| x.conf.af[unicast_of(f) as usize].vpn.import_vrfs.iter().any(|n| n == me))
    }

    pub(super) fn exports(&self, i: usize, f: Family) -> bool {
        self.insts[i].conf.af[f as usize].vpn.export || self.imported_by_name(i, f)
    }

    pub(super) fn imports(&self, x: &Inst, vpn: Family) -> bool {
        let v = &x.conf.af[unicast_of(vpn) as usize].vpn;
        v.import || !v.import_vrfs.is_empty()
    }

    fn default_inst(&self) -> Option<usize> {
        self.insts.iter().position(|x| x.conf.vrf.is_none())
    }

    /// Copy best routes of a VRF table to the VPN table.
    pub(super) fn leak_export(&mut self, i: usize, f: Family, dests: &[DestId]) {
        let Some(j) = self.default_inst() else { return };
        let vf = vpn_of(f);
        let l = self.leak_conf(i, f);
        let v = self.insts[i].conf.af[f as usize].vpn.clone();
        let pid = PID_EXPORT + i as u32;
        for &d in dests {
            let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
            if !tab.t.used(d) {
                continue;
            }
            let Some(p) = tab.t.key(d).prefix(f) else { continue };
            let key = vpn_key(l.rd, &p);
            // Imported routes are not exported again.
            let b = tab.t.best(d).filter(|b| !(b.peer == LOCAL && b.path_id >= PID_IMPORT)).copied();
            let a = b.and_then(|b| {
                let mut a = self.store.get(b.attr).attrs.clone();
                if let Some(m) = &v.rmap_export {
                    let mut c = RmCtx { prefix: Some(p), family: Some(f), asn: self.insts[0].conf.asn, source_vrf: self.vrf_name(a.scope), ..Default::default() };
                    if !self.conf.policies.run(m, &mut a, &mut c) {
                        return None;
                    }
                }
                let mut e = a.ecomm.to_vec();
                e.extend(l.export.concat());
                a.ecomm = attr::canon_list(&e, 8);
                a.weight = 0;
                let label = if v.label != 0 { v.label } else { 100_000 + i as u32 };
                a.label = label << 4 | 1;
                if let Some(n) = v.nexthop {
                    a.nexthop = n;
                }
                Some(a)
            });
            match a {
                Some(a) => {
                    self.tab(j, vf);
                    let id = self.store.intern_new(a);
                    self.upsert(j, vf, key.as_ref(), Path { attr: id, path_id: pid, peer: LOCAL, flags: 0, time: 0 }, None);
                    self.set_origin(j, vf, key.as_ref(), pid, b.map(|b| (b.attr, b.peer)));
                    self.release(id, 1);
                }
                None => self.drop_key(j, vf, key.as_ref(), pid),
            }
        }
    }

    /// Copy VPN routes with a matching route target to the importing VRFs.
    pub(super) fn leak_import(&mut self, j: usize, vf: Family, dests: &[DestId]) {
        let f = unicast_of(vf);
        for x in 0..self.insts.len() {
            if !self.imports(&self.insts[x], vf) {
                continue;
            }
            let l = self.leak_conf(x, f);
            let map = self.insts[x].conf.af[f as usize].vpn.rmap_import.clone();
            // Route targets are only an internal detail of `import vrf`.
            let by_name = !self.insts[x].conf.af[f as usize].vpn.import_vrfs.is_empty();
            for &d in dests {
                let tab = self.insts[j].tabs[vf as usize].as_ref().unwrap();
                if !tab.t.used(d) {
                    continue;
                }
                let KeyRef::Raw(raw) = tab.t.key(d) else { continue };
                let Some((_, p)) = vpn_key_split(vf, raw) else { continue };
                let own = PID_EXPORT + x as u32;
                let best = tab.t.best(d).filter(|b| !(b.peer == LOCAL && b.path_id == own)).copied();
                let from = best.map(|b| tab.origin.get(&(d, b.path_id)).copied().filter(|_| b.peer == LOCAL).unwrap_or((b.attr, b.peer)));
                let a = best.and_then(|b| {
                    let mut a = self.store.get(b.attr).attrs.clone();
                    if !a.route_targets().any(|t| l.import.contains(&t)) {
                        return None;
                    }
                    if let Some(m) = &map {
                        let mut c = RmCtx { prefix: Some(p), family: Some(f), asn: self.insts[0].conf.asn, source_vrf: self.vrf_name(a.scope), ..Default::default() };
                        if !self.conf.policies.run(m, &mut a, &mut c) {
                            return None;
                        }
                    }
                    if by_name {
                        let rest: Vec<u8> = a.ecomm.chunks_exact(8).filter(|c| c[1] != 2).flatten().copied().collect();
                        a.ecomm = Blob::new(&rest);
                    }
                    a.weight = 0;
                    a.label = 0;
                    Some(a)
                });
                let pid = PID_IMPORT + d;
                match a {
                    Some(a) => {
                        self.tab(x, f);
                        let id = self.store.intern_new(a);
                        self.upsert(x, f, p.key().as_ref(), Path { attr: id, path_id: pid, peer: LOCAL, flags: 0, time: 0 }, None);
                        self.set_origin(x, f, p.key().as_ref(), pid, from);
                        self.release(id, 1);
                    }
                    None => self.drop_key(x, f, p.key().as_ref(), pid),
                }
            }
        }
    }

    /// Rebuild all leaked routes when the leaking configuration changed.
    pub(super) fn sync_leaks(&mut self) {
        let mut sig = String::new();
        for i in &self.insts {
            for f in UNICAST {
                sig.push_str(&format!("{:?}{:?}", i.conf.vrf, i.conf.af[f as usize].vpn));
            }
            sig.push_str(&i.router_id.to_string());
        }
        let vpn_used = self.insts.iter().any(|i| UNICAST.iter().any(|f| i.conf.af[*f as usize].vpn != Default::default()));
        if vpn_used {
            sig.push_str(&self.conf.policy_text);
        }
        if sig == self.leak_sig {
            return;
        }
        self.leak_sig = sig;
        for i in 0..self.insts.len() {
            for (f, min) in [(Family::V4Unicast, PID_IMPORT), (Family::V6Unicast, PID_IMPORT), (Family::V4Vpn, PID_EXPORT), (Family::V6Vpn, PID_EXPORT)] {
                for d in 0..self.insts[i].tabs[f as usize].as_ref().map_or(0, |t| t.t.slots() as u32) {
                    while let Some(k) = self.insts[i].tabs[f as usize].as_ref().unwrap().t.paths(d).iter()
                        .position(|p| p.peer == LOCAL && p.path_id >= min)
                    {
                        self.drop_path(i, f, d, k);
                    }
                }
            }
        }
        for i in 0..self.insts.len() {
            for f in UNICAST {
                if self.exports(i, f) && self.insts[i].tabs[f as usize].is_some() {
                    let all: Vec<_> = self.insts[i].tabs[f as usize].as_ref().unwrap().t.iter().collect();
                    self.leak_export(i, f, &all);
                }
            }
        }
        if let Some(j) = self.default_inst() {
            for f in [Family::V4Vpn, Family::V6Vpn] {
                if let Some(t) = self.insts[j].tabs[f as usize].as_ref() {
                    let all: Vec<_> = t.t.iter().collect();
                    self.leak_import(j, f, &all);
                }
            }
        }
        self.mark();
    }
}
