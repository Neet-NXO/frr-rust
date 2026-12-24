//! Our own link state PDUs.

use crate::conf::{Redist, Source, L1, L12, L2};
use crate::engine::*;
use crate::tlv::*;
use igp::timer::Ms;
use igp::wire::Wr;
use rib_api::*;
use std::collections::BTreeMap;
use std::net::IpAddr;

/// A piece of an LSP that can be in any fragment.
struct Item {
    tlv: u8,
    head: Vec<u8>,
    /// What it is about: stays the same when only its metric changes.
    name: Vec<u8>,
    entry: Vec<u8>,
}

impl Item {
    fn key(&self) -> Vec<u8> {
        [&[self.tlv], &self.head[..], &self.name[..]].concat()
    }
}

#[derive(Default)]
struct Content {
    /// Only in fragment 0.
    fixed: Vec<u8>,
    items: Vec<Item>,
    flags: u8,
}

fn encode(items: &[&Item]) -> Vec<u8> {
    let mut b = vec![];
    let mut v = items.to_vec();
    v.sort_by(|a, b| (a.tlv, &a.head, &a.name).cmp(&(b.tlv, &b.head, &b.name)));
    for g in v.chunk_by(|a, b| (a.tlv, &a.head) == (b.tlv, &b.head)) {
        put_list(&mut b, g[0].tlv, &g[0].head, g.iter().map(|i| &i.entry));
    }
    b
}

/// A fragment being filled.
#[derive(Default)]
struct Frag<'a> {
    items: Vec<&'a Item>,
    fixed: usize,
    /// At least its length, or its very length.
    size: usize,
    exact: bool,
}

fn put<'a>(frags: &mut Vec<Frag<'a>>, i: &'a Item, n: usize, room: usize) -> bool {
    while frags.len() <= n {
        frags.push(Frag { exact: true, ..Default::default() });
    }
    let f = &mut frags[n];
    if f.exact && f.size + i.entry.len() > room {
        return false;
    }
    f.items.push(i);
    // Whether it needs a new TLV matters only when space gets scarce.
    f.size += i.entry.len() + i.head.len() + 2;
    f.exact = false;
    if f.size <= room {
        return true;
    }
    f.exact = true;
    f.size = f.fixed + encode(&f.items).len();
    if f.size <= room {
        return true;
    }
    f.items.pop();
    f.size = f.fixed + encode(&f.items).len();
    false
}

impl Engine {
    /// The metric to announce for a circuit.
    pub fn out_metric(&self, c: &Circuit, l: u8) -> u32 {
        let max = if self.conf.narrow { 63 } else { 0xff_ffff };
        if self.conf.high_metrics || c.ldp_waiting.is_some() { max } else { c.metric(l).min(max) }
    }

    pub fn overloaded(&self) -> bool {
        self.conf.overload || self.starting
    }

    pub fn l2_up(&self) -> bool {
        self.conf.is_type & L2 != 0 && self.circuits.values().any(|c| c.ups(L2).next().is_some())
    }

    fn flags(&self, l: u8, pn: u8) -> u8 {
        let mut f = if self.conf.is_type == L1 { 1 } else { 3 };
        // RFC 3787: no overload bit in pseudonodes.
        if pn == 0 && self.overloaded() {
            f |= F_OL;
        }
        if l == L1 && self.conf.is_type == L12 && !self.conf.no_att_send && self.l2_up() {
            f |= F_ATT;
        }
        f
    }

    fn neighbor(&self, out: &mut Content, n: &NodeId, metric: u32, id: &[u8], subs: &[u8], mts: &[u16]) {
        let name = [&n[..], id].concat();
        if self.conf.narrow && mts.contains(&MT_STD) {
            let m = metric.min(63) as u8;
            out.items.push(Item { tlv: T_IS_NARROW, head: vec![0], name: name.clone(), entry: [&[m, 0x80, 0x80, 0x80][..], n].concat() });
        }
        if self.conf.wide {
            for mt in mts {
                let (tlv, head) = if *mt == MT_STD { (T_IS, vec![]) } else { (T_IS_MT, mt.to_be_bytes().to_vec()) };
                // Segments that send IPv6 packets are of use only to its topology.
                let entry = if *mt == self.conf.v6_mt() { is_entry(n, metric, subs) } else { is_entry(n, metric, &crate::srv6::without(subs)) };
                out.items.push(Item { tlv, head, name: name.clone(), entry });
            }
        }
    }

    fn prefix(&self, out: &mut Content, p: &Prefix, metric: u32, external: bool) {
        let mut name = vec![p.len()];
        put_prefix(&mut name, p);
        if p.is_ipv6() {
            let mt = self.conf.v6_mt();
            let (tlv, head) = if mt == MT_STD { (T_IP6, vec![]) } else { (T_IP6_MT, mt.to_be_bytes().to_vec()) };
            // Without the external bit, as FRR: to it, a prefix that is external in one
            // LSP and internal in another is two, of which the farther one wins.
            let entry = ip_entry(p, metric, false, &self.prefix_subs(p, external));
            out.items.push(Item { tlv, head, name, entry });
            return;
        }
        if self.conf.narrow {
            let mut entry = vec![metric.min(63) as u8, 0x80, 0x80, 0x80];
            if let IpAddr::V4(a) = p.addr() {
                entry.put(&a.octets());
            }
            entry.p32(rib_api::mask4(u32::MAX, p.len()));
            out.items.push(Item { tlv: T_IP_INT, head: vec![], name: name.clone(), entry });
        }
        if self.conf.wide {
            out.items.push(Item { tlv: T_IP, head: vec![], name, entry: ip_entry(p, metric, external, &self.prefix_subs(p, external)) });
        }
    }

    /// Links to other systems (RFC 9346): ours, and those that are meant for the whole
    /// domain and that we know from the other level.
    fn inter_as(&self, l: u8) -> Vec<Vec<u8>> {
        let mut out = vec![];
        let levels = match self.conf.te_inter_as.filter(|_| self.conf.te) {
            Some(0) => if self.conf.is_type & L2 != 0 { L2 } else { L1 },
            x => x.unwrap_or(0),
        };
        let router = self.conf.te_router.or(self.rid);
        for c in self.circuits.values().filter(|c| c.up && levels & l != 0) {
            let (Some(router), Some(_)) = (router, c.conf.link.as_ref().and_then(|l| l.neighbor)) else { continue };
            let subs = self.link_subs(c, l, None);
            out.push(InterAs { router, metric: self.out_metric(c, l), domain: levels == L12, down: false, subs: &subs }.entry());
        }
        if self.conf.is_type != L12 || self.conf.fabric {
            return out;
        }
        let me = sys(&node(&self.conf.sys, 0));
        // What those who announce a link say themselves at this level needs no copy.
        let mut here: Vec<(SysId, Vec<u8>)> = vec![];
        for x in self.alive(l) {
            let from = sys(&x.id);
            inter_as(x.list.iter().flat_map(|v| v.tlvs()), |a| if !a.down { here.push((from, InterAs { down: l == L1, ..a }.entry())) });
        }
        for x in self.alive(L12 & !l).iter().filter(|x| sys(&x.id) != me) {
            let from = sys(&x.id);
            inter_as(x.list.iter().flat_map(|v| v.tlvs()), |a| {
                // Never back to where it came from.
                if !a.domain || a.down {
                    return;
                }
                let e = InterAs { down: l == L1, ..a }.entry();
                let known = here.iter().any(|h| h.1 == e && (l == L1 || h.0 == from));
                if !known && !out.contains(&e) {
                    out.push(e);
                }
            });
        }
        out
    }

    fn content(&self, l: u8, pn: u8) -> Content {
        let mut out = Content { flags: self.flags(l, pn), ..Default::default() };
        let me = node(&self.conf.sys, 0);
        if pn != 0 {
            let Some(c) = self.circuits.values().find(|c| c.id == pn && c.lv[l as usize - 1].is_dis) else { return out };
            self.neighbor(&mut out, &me, 0, &[], &[], &[MT_STD]);
            for a in c.ups(l) {
                self.neighbor(&mut out, &node(&a.sys, 0), 0, &[], &[], &[MT_STD]);
            }
            return out;
        }
        let b = &mut out.fixed;
        put_list(b, T_AREA, &[], self.conf.areas.iter().map(|a| [&[a.len() as u8], &a[..]].concat()));
        let mut protos = vec![];
        if self.circuits.values().any(|c| c.conf.v4) {
            protos.push(NLPID4);
        }
        if self.circuits.values().any(|c| c.conf.v6) {
            protos.push(NLPID6);
        }
        put_tlv(b, T_PROTO, &protos);
        if self.multi_topology() {
            let all = [(&MT_STD, &false)].into_iter().chain(&self.conf.topologies);
            put_list(b, T_MT, &[], all.map(|(m, ol)| (m | if *ol { 0x8000 } else { 0 }).to_be_bytes()));
        }
        if self.conf.hostname && !self.hostname.is_empty() {
            put_tlv(b, T_HOST, &self.hostname.as_bytes()[..self.hostname.len().min(255)]);
        }
        if let Some(r) = self.rid {
            for subs in self.capability_subs() {
                put_tlv(b, T_CAP, &[&r.octets()[..], &[0], &subs].concat());
            }
            put_tlv(b, T_ADDR4, &r.octets());
            if self.conf.wide {
                put_tlv(b, T_TE_ID, &self.conf.te_router.filter(|_| self.conf.te).unwrap_or(r).octets());
            }
        }
        if let Some(r) = self.conf.te_router6.filter(|_| self.conf.te) {
            put_tlv(b, T_TE_ID6, &r.octets());
        }
        if self.conf.fabric {
            let tier = self.tier();
            // T bit: the tier is given.
            put_tlv(b, T_SPINE, &[tier << 4, 8]);
        }
        let mut have: BTreeMap<Prefix, u32> = BTreeMap::new();
        for c in self.circuits.values().filter(|c| c.up) {
            let metric = self.out_metric(c, l);
            if !self.conf.passive_only || c.conf.passive || c.kind == Kind::Loopback {
                for a in c.addrs4.iter().chain(&c.addrs6) {
                    let p = Prefix::new(a.peer.unwrap_or(a.addr), a.len);
                    have.entry(p).and_modify(|m| *m = (*m).min(metric)).or_insert(metric);
                }
            }
            if c.level & l == 0 || !c.active() {
                continue;
            }
            if c.kind == Kind::Lan {
                let x = &c.lv[l as usize - 1];
                if x.dis[6] != 0 && c.ups(l).next().is_some() {
                    let mut mts: Vec<u16> = c.ups(l).flat_map(|a| a.mt.iter().copied()).collect();
                    mts.sort();
                    mts.dedup();
                    self.neighbor(&mut out, &x.dis, metric, &[], &self.link_subs(c, l, None), &mts);
                }
            } else {
                for a in c.ups(l) {
                    let m = if self.conf.fabric && self.tier() == 0 { 0xffe } else { metric };
                    self.neighbor(&mut out, &node(&a.sys, 0), m, &c.ifindex.to_be_bytes(), &self.link_subs(c, l, Some(a)), &a.mt);
                }
            }
        }
        for entry in self.inter_as(l) {
            out.items.push(Item { tlv: T_INTER_AS, head: vec![], name: entry.clone(), entry });
        }
        if let Some((tlv, head, entry)) = self.locator_tlv() {
            out.items.push(Item { tlv, head, name: vec![], entry });
        }
        have.extend(self.srv6.locator.iter().map(|l| (l.prefix, 0)));
        for (p, m) in &self.lv(l).ext {
            if !have.contains_key(p) {
                self.prefix(&mut out, p, (*m).min(MAX_WIDE), true);
            }
        }
        for (p, m) in have {
            self.prefix(&mut out, &p, m, false);
        }
        out
    }

    /// Bring our LSPs up to date; with `refresh` all of them get a new life.
    pub(crate) fn generate(&mut self, l: u8, pn: u8, refresh: bool) {
        if !self.running() || self.conf.is_type & l == 0 {
            return;
        }
        let n = node(&self.conf.sys, pn);
        let c = self.content(l, pn);
        let auth = self.conf.auth[l as usize - 1].password.clone();
        let room = (self.conf.lsp_mtu as usize).saturating_sub(LSP_HDR + auth.len());
        let mut places = self.lv_mut(l).places.remove(&pn).unwrap_or_default();
        let mut frags = vec![Frag { items: vec![], fixed: c.fixed.len(), size: c.fixed.len(), exact: true }];
        let mut fresh = vec![];
        let mut keep = std::collections::HashMap::new();
        for i in &c.items {
            let k = i.key();
            match places.remove(&k) {
                Some(f) if put(&mut frags, i, f as usize, room) => drop(keep.insert(k, f)),
                _ => fresh.push((k, i)),
            }
        }
        let mut full = 0;
        let mut lost = 0;
        for (k, i) in fresh {
            let mut f = full;
            loop {
                if f > 255 {
                    lost += 1;
                    break;
                }
                if put(&mut frags, i, f, room) {
                    keep.insert(k, f as u8);
                    break;
                }
                f += 1;
                // Little can still go into the ones before.
                full = full.max(f.saturating_sub(4));
            }
        }
        if lost > 0 {
            module_api::warn!("ISIS {}: too much information for 256 fragments, {lost} entries are missing", self.conf.tag);
        }
        let lifetime = self.conf.lifetime.at(l);
        let (now, mut changed) = (self.now, false);
        let count = frags.len();
        let bodies: Vec<Vec<u8>> = frags
            .iter()
            .enumerate()
            .map(|(f, v)| [if f == 0 { &c.fixed[..] } else { &[] }, &encode(&v.items)].concat())
            .collect();
        self.lv_mut(l).places.insert(pn, keep);
        for (f, body) in bodies.iter().enumerate() {
            let id = lsp_id(&n, f as u8);
            // An empty fragment in the middle keeps its number, but need not exist.
            if body.is_empty() && f > 0 {
                self.drop_own(l, id);
                continue;
            }
            let old = self.lv(l).db.get(&id);
            let seq = old.map_or(0, |o| o.view().seq());
            if let Some(o) = old.filter(|o| o.own && !o.dead() && !refresh) {
                if build_lsp(l, &id, seq, o.view().lifetime(), c.flags, body, &auth)[..] == o.pdu[..] {
                    continue;
                }
            }
            changed = true;
            if seq == u32::MAX {
                self.numbers_used_up(l, &id);
            }
            let pdu = build_lsp(l, &id, seq.saturating_add(1), lifetime, c.flags, body, &auth);
            self.store(l, pdu, None, true);
        }
        let more: Vec<LspId> = self.lv(l).db.range(lsp_id(&n, 0)..=lsp_id(&n, 255)).filter(|(k, _)| k[7] as usize >= count).map(|(k, _)| *k).collect();
        for id in more {
            self.drop_own(l, id);
        }
        if changed {
            let x = self.lv_mut(l);
            x.gen_count += 1;
            if pn == 0 {
                x.gen.ran(now);
            }
        }
        if changed || !self.timers.active(T::Refresh(l, pn)) {
            let every = (self.conf.refresh.at(l) as Ms).min(lifetime as Ms - 300) * 1000;
            let at = now + self.rng.reduce(every.max(1000), 5);
            self.timers.set_min(T::Refresh(l, pn), at);
        }
    }

    fn drop_own(&mut self, l: u8, id: LspId) {
        if self.lv(l).db.get(&id).is_some_and(|x| !x.dead()) {
            self.purge(l, id, None);
        }
    }

    /// Somebody has an LSP of ours with a higher sequence number.
    pub(crate) fn outbid(&mut self, l: u8, id: LspId, seq: u32) {
        let auth = self.conf.auth[l as usize - 1].password.clone();
        let lifetime = self.conf.lifetime.at(l);
        let Some(x) = self.lv(l).db.get(&id) else { return };
        let body = x.pdu[LSP_HDR + auth.len()..].to_vec();
        let last = seq.max(x.view().seq());
        let pdu = build_lsp(l, &id, last.saturating_add(1), lifetime, x.pdu[26], &body, &auth);
        if last == u32::MAX {
            self.numbers_used_up(l, &id);
        }
        self.store(l, pdu, None, true);
    }

    // ---- routes from elsewhere ----

    pub fn redistributed(&mut self, routes: Vec<RedistributedRoute>) {
        let want = self.redist_protos();
        for r in routes {
            match r.route.filter(|_| want.contains(&r.proto)) {
                Some(a) => drop(self.redist.entry(r.prefix).or_default().insert(r.proto, a)),
                None => {
                    if let Some(m) = self.redist.get_mut(&r.prefix) {
                        m.remove(&r.proto);
                        if m.is_empty() {
                            self.redist.remove(&r.prefix);
                        }
                    }
                }
            }
        }
        // They come one by one, but often many of them.
        self.timers.set_min(T::Ext, self.now + 20);
    }

    /// Protocols whose routes are needed.
    pub fn redist_protos(&self) -> std::collections::BTreeSet<Proto> {
        let mut s: std::collections::BTreeSet<Proto> = self.conf.redist.keys().filter_map(|k| if let Source::Proto(p) = k.1 { Some(p) } else { None }).collect();
        if self.conf.default_info.values().any(|d| !d.always) {
            let own = self.conf.proto();
            s.extend(Proto::ALL.iter().copied().filter(|p| *p != own));
        }
        s
    }

    pub(crate) fn sync_ext(&mut self) {
        let own = self.conf.proto();
        for l in [L1, L2] {
            let mut ext = BTreeMap::new();
            for (p, m) in &self.redist {
                if p.is_default() {
                    continue;
                }
                let hit = m.iter().find_map(|(x, a)| Some((*x, a, self.conf.redist.get(&(p.is_ipv6(), Source::Proto(*x), l))?)));
                if let Some(metric) = hit.and_then(|(x, a, c)| self.external(p, x, Some(a), c)) {
                    ext.insert(*p, metric);
                }
            }
            for ((v6, _), d) in self.conf.default_info.iter().filter(|(k, _)| k.1 == l) {
                let p = if *v6 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) };
                let have = self.redist.get(&p).and_then(|m| m.iter().find(|(x, _)| **x != own));
                if d.always || have.is_some() {
                    let (x, a) = have.map_or((Proto::Kernel, None), |(x, a)| (*x, Some(a)));
                    ext.extend(self.external(&p, x, a, d).map(|m| (p, m)));
                }
            }
            if self.lv(l).ext != ext {
                self.lv_mut(l).ext = ext;
                self.changed(l);
            }
        }
    }

    fn external(&self, p: &Prefix, proto: Proto, a: Option<&RouteAttrs>, c: &Redist) -> Option<u32> {
        let Some(m) = &c.map else { return Some(c.metric) };
        let nh = a.and_then(|a| a.group.nexthops().first());
        let mut r = filter::Route {
            metric: Some(c.metric),
            tag: a.map_or(0, |a| a.tag),
            proto: Some(proto),
            nexthop: nh.and_then(|n| n.gateway),
            ifname: nh.and_then(|n| self.links.get(&n.ifindex)).map_or("", |l| l.name.as_str()),
            ..filter::Route::new(*p)
        };
        (self.conf.filters.route_map(m, &mut r) == Some(true)).then(|| r.metric.unwrap_or(c.metric))
    }
}
