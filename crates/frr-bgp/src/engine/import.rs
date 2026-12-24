//! Inbound processing: from parsed UPDATEs to paths in the table.

use super::*;
use crate::debug::{self, dbg_log, dbg_peer};
use crate::config::Damp;
use crate::policy::{BwStyle, PrefixList, RmCtx};
use crate::store::hash_of;
use crate::wire::aspath;
use crate::wire::nlri::{evpn_key, Key, Nlri};
use crate::wire::open::Role;
use crate::wire::update::Run;

fn unicast_like(f: Family) -> bool {
    matches!(f, Family::V4Unicast | Family::V6Unicast | Family::V4Labeled | Family::V6Labeled)
}

/// Outcome of import policy.
enum Verdict {
    Accept(Attrs),
    /// Not usable; kept only with soft-reconfiguration. Contains the reason.
    Reject(usize),
}

impl Engine {
    pub(super) fn updates(&mut self, id: PeerId, b: Batch) {
        let p = self.peer_mut(id);
        p.errors += b.errors as u64;
        if let Some(e) = b.last_error {
            module_api::info!("{}: malformed UPDATE treated as withdraw: {e}", p.name());
        }
        for r in b.runs {
            match r {
                Run::Announce(f, a, h, range) => {
                    self.announce(id, f, *a, h, &b.nlri[range.start as usize..range.end as usize])
                }
                Run::Withdraw(f, range) => {
                    for n in &b.nlri[range.start as usize..range.end as usize] {
                        self.withdraw(id, f, n);
                    }
                }
                Run::EndOfRib(f) => {
                    dbg_peer!(debug::UPDATE_IN | debug::GR, self.peer(id).name(), "rcvd End-of-RIB for {} from {}", f.name(), self.peer(id).name());
                    self.peer_mut(id).count[f as usize].eor = true;
                    self.purge(id, Some(f), |x| x.flags & P_STALE != 0);
                    self.peer_mut(id).llgr[f as usize] = None;
                    let p = self.peer(id);
                    if p.sess.as_ref().is_some_and(|s| s.neg.families.iter().all(|f| p.count[*f as usize].eor)) {
                        self.peer_mut(id).gr_until = None;
                    }
                }
                Run::Refresh(f, 0) if self.orf_done(id, f) => {}
                Run::Refresh(f, 0) => self.resend(id, f),
                // Enhanced route refresh (RFC 7313): mark, then sweep.
                Run::Refresh(f, 1) => self.flag_paths(id, f, P_STALE, 0),
                Run::Refresh(f, _) => self.purge(id, Some(f), |x| x.flags & P_STALE != 0),
            }
            if self.peer(id).sess.is_none() {
                return; // closed by maximum-prefix
            }
        }
        self.mark();
    }

    /// Checks and policy that depend only on the attributes.
    fn import_common(&self, id: PeerId, f: Family, mut a: Attrs) -> Verdict {
        let p = self.peer(id);
        let inst = &self.insts[p.inst];
        let conf = &inst.conf;
        let Some(af) = p.af(f) else { return Verdict::Reject(FILTERED) };
        let ebgp = p.kind == PeerKind::Ebgp;
        let accept_own = af.accept_own && a.has_community(attr::C_ACCEPT_OWN);
        if ebgp && !p.conf.oad && conf.ebgp_requires_policy && !af.has_in_policy() {
            return Verdict::Reject(FILTERED);
        }
        if f.vpn() && !af.encap_allows(attr::srv6_service(&a).is_some()) {
            return Verdict::Reject(FILTERED);
        }
        if self.unwanted(p.inst, f, &a) {
            return Verdict::Reject(FILTERED);
        }
        if !attr::node_target_ok(&a, inst.router_id.octets()) {
            return Verdict::Reject(FILTERED);
        }
        if conf.reject_as_sets && aspath::has_set(&a.as_path) {
            return Verdict::Reject(FILTERED);
        }
        if p.kind != PeerKind::Ibgp && p.conf.enforce_first_as && aspath::first_as(&a.as_path) != Some(p.remote_as) {
            return Verdict::Reject(FILTERED);
        }
        // With a map, `allowas-in` depends on the prefix; see `import_prefix`.
        if af.allowas_map.is_none() && self.own_as(id, f, &a, true) {
            return Verdict::Reject(AS_LOOP);
        }
        let x = a.x();
        let rid = inst.router_id.octets();
        if !accept_own && x.originator == Some(rid) {
            return Verdict::Reject(ORIGINATOR_LOOP);
        }
        if x.cluster.chunks_exact(4).any(|c| c == conf.cluster_id.unwrap_or(rid)) {
            return Verdict::Reject(CLUSTER_LOOP);
        }
        // RFC 9234 ingress rules. The configured role is the local one.
        if let (Some(role), true) = (p.conf.role, ebgp && matches!(f, Family::V4Unicast | Family::V6Unicast)) {
            match (role, x.otc) {
                (Role::Provider | Role::RsServer, Some(_)) => return Verdict::Reject(FILTERED),
                (Role::Peer, Some(o)) if o != p.remote_as => return Verdict::Reject(FILTERED),
                (Role::Customer | Role::Peer | Role::RsClient, None) => {
                    let asn = p.remote_as;
                    a.edit_extra(|x| x.otc = Some(asn));
                }
                _ => {}
            }
        }
        a.scope = p.inst as u16;
        // A link-local next hop means something only with its interface.
        if let Some(n) = p.sess.as_ref().map(|s| s.ifindex).filter(|n| *n != 0) {
            a.nexthop = scope::with(a.nexthop, n);
            if let Some(l) = a.x().nh_ll {
                if let IpAddr::V6(l) = scope::with(IpAddr::V6(l.into()), n) {
                    a.edit_extra(|x| x.nh_ll = Some(l.octets()));
                }
            }
        }
        if !a.has(attr::F_LOCAL_PREF) {
            a.local_pref = conf.default_local_pref;
        }
        if let Some(l) = p.local_as(conf) {
            if ebgp && !l.no_prepend && l.asn != conf.public_as() {
                a.as_path = crate::blob::Blob::new(&aspath::prepend(&a.as_path, l.asn, 1, aspath::SEQ));
            }
        }
        if let Some(w) = af.weight {
            a.weight = w;
        }
        if let Some(l) = &af.flist_in {
            if !self.conf.policies.as_path_permitted(l, &a) {
                return Verdict::Reject(FILTERED);
            }
        }
        Verdict::Accept(a)
    }

    /// Is one of our AS numbers in the path more often than allowed?
    /// `allow`: `allowas-in` applies to the route.
    fn own_as(&self, id: PeerId, f: Family, a: &Attrs, allow: bool) -> bool {
        let p = self.peer(id);
        let conf = &self.insts[p.inst].conf;
        let Some(af) = p.af(f) else { return true };
        let own = |asn: u32| {
            let n = aspath::count(&a.as_path, asn);
            let origin_only = allow && af.allowas_origin && n > 0 && aspath::origin_as(&a.as_path) == Some(asn) && {
                let others = aspath::all_asns(&a.as_path).filter(|x| *x == asn).count();
                others == n
            };
            n > af.allowas_in.filter(|_| allow).unwrap_or(0) as usize && !origin_only
        };
        own(conf.asn)
            || conf.confed_id.is_some_and(own)
            || p.kind == PeerKind::Ebgp && p.conf.local_as.as_ref().is_some_and(|l| own(l.asn))
    }

    /// Is this an address of ours, in the VRF of a neighbour?
    fn own_address(&self, id: PeerId, a: IpAddr) -> bool {
        let vrf = self.insts[self.peer(id).inst].vrf;
        !scope::is_link_local(a) && self.ifaces.values().any(|i| i.vrf == vrf && i.addrs.iter().any(|x| x.addr == a))
    }

    /// The next hop is checked after the route map, which can replace it.
    fn bad_nexthop(&self, id: PeerId, f: Family, a: &Attrs, chosen: bool) -> bool {
        let p = self.peer(id);
        if p.af(f).is_some_and(|x| x.accept_own) && a.has_community(attr::C_ACCEPT_OWN) {
            return false;
        }
        let n = scope::bare(a.nexthop);
        let ours = a.has(attr::F_NEXTHOP) && p.sess.as_ref().is_some_and(|s| s.local.ip() == n);
        // Received ones have been checked while parsing.
        let special = chosen && !self.insts[p.inst].conf.martian && (n.is_unspecified() || n.is_multicast() || n.is_loopback());
        ours || special || self.own_address(id, n)
    }

    /// What applies to received routes after policy.
    fn finish_import(&self, id: PeerId, f: Family, a: &mut Attrs) {
        let p = self.peer(id);
        if !a.comm.is_empty() && a.has_community(attr::C_BLACKHOLE) && !a.has_community(attr::C_NO_EXPORT) {
            a.set_communities(a.communities().chain([attr::C_NO_EXPORT]).collect()); // RFC 7999
        }
        if p.kind == PeerKind::Ebgp {
            // RFC 8326
            if a.has_community(attr::C_GSHUT) {
                a.local_pref = 0;
            } else if self.insts[p.inst].conf.graceful_shutdown || p.conf.graceful_shutdown {
                a.set_communities(a.communities().chain([attr::C_GSHUT]).collect());
                a.local_pref = 0;
            }
        }
        let Some(af) = p.af(f) else { return };
        if let Some(s) = af.soo {
            a.ecomm = attr::canon_list(&[&a.ecomm[..], &s].concat(), 8);
        }
        if self.insts[p.inst].conf.af[f as usize].prefer_global && a.x().nh_ll.is_some() {
            a.edit_extra(|x| x.nh_ll = None);
        }
    }

    pub(super) fn rm_ctx(&self, id: PeerId, f: Family, k: KeyRef<'_>, a: &Attrs) -> RmCtx {
        let p = self.peer(id);
        let conf = &self.insts[p.inst].conf;
        let mut c = RmCtx {
            peer: Some(p.names.clone()),
            ebgp: p.kind == PeerKind::Ebgp,
            no_default_pref: true,
            asn: conf.asn,
            local_as: self.local_as(p),
            rtt: p.stats.rtt.load(Relaxed),
            multipath: (attr::bandwidth(a, p.conf.no_ieee_bw).unwrap_or(0), 1),
            reference_bw: conf.reference_bw,
            bw_style: BwStyle { extended: p.conf.ext_link_bw, integer: p.conf.no_ieee_bw },
            interface: p.iface.clone(),
            ..Default::default()
        };
        c.set_key(f, k);
        c.rpki = c.prefix.map_or(0, |q| self.vrps(p.inst).validate(&q, aspath::origin_as(&a.as_path)));
        c
    }

    /// Does import need to look at each prefix separately?
    fn import_per_prefix(&self, id: PeerId, f: Family) -> bool {
        let Some(af) = self.peer(id).af(f) else { return false };
        af.plist_in.is_some()
            || af.dlist_in.is_some()
            || af.allowas_map.is_some()
            || af.rmap_in.as_ref().is_some_and(|m| self.conf.policies.per_prefix(m))
    }

    fn import_prefix(&self, id: PeerId, f: Family, k: KeyRef<'_>, a: &Attrs) -> Verdict {
        let af = self.peer(id).af(f).expect("checked in import_common");
        let pol = &self.conf.policies;
        if let Some(m) = &af.allowas_map {
            let allow = pol.run(m, &mut a.clone(), &mut self.rm_ctx(id, f, k, a));
            if self.own_as(id, f, a, allow) {
                return Verdict::Reject(AS_LOOP);
            }
        }
        let prefix = k.prefix(f);
        if prefix.is_some_and(|p| self.own_host(id, f, &p)) || !pol.key_permitted([&af.dlist_in, &af.plist_in], prefix) {
            return Verdict::Reject(FILTERED);
        }
        let mut a = a.clone();
        let mut chosen = false;
        if let Some(m) = &af.rmap_in {
            let mut c = self.rm_ctx(id, f, k, &a);
            if !pol.run(m, &mut a, &mut c) {
                return Verdict::Reject(FILTERED);
            }
            if c.nh_mode == crate::policy::NhMode::PeerAddress {
                a.nexthop = self.peer(id).ip();
            }
            chosen = c.nh_mode == crate::policy::NhMode::Explicit;
        }
        if self.bad_nexthop(id, f, &a, chosen) {
            return Verdict::Reject(OWN_NEXTHOP);
        }
        Verdict::Accept(a)
    }

    /// A route to the very address of one of our interfaces.
    fn own_host(&self, id: PeerId, f: Family, p: &Prefix) -> bool {
        unicast_like(f) && p.len == f.max_plen() && self.own_address(id, p.addr)
    }

    /// Would `finish_import` leave the attributes alone?
    fn unchanged(&self, id: PeerId, f: Family, a: &Attrs) -> bool {
        let mut b = a.clone();
        self.finish_import(id, f, &mut b);
        b == *a
    }

    /// Intern accepted attributes.
    fn keep(&mut self, id: PeerId, f: Family, mut a: Attrs) -> AttrId {
        self.finish_import(id, f, &mut a);
        let inst = self.peer(id).inst;
        if !self.insts[inst].saw_bandwidth && attr::bandwidth(&a, false).is_some() {
            self.insts[inst].saw_bandwidth = true;
        }
        let i = self.store.intern_new(a);
        self.attach_nh(i);
        i
    }

    /// Log what a neighbour sent (`debug bgp updates in`).
    fn log_update(&self, id: PeerId, f: Family, k: KeyRef<'_>, what: std::fmt::Arguments<'_>) {
        let name = self.peer(id).name();
        if !self.logged(debug::UPDATE_IN, &name, k.prefix(f)) {
            return;
        }
        module_api::debug!("{name} rcvd {} {} {what}", k.display(f), f.name());
    }

    /// Is the topic on for this neighbour and prefix?
    pub(super) fn logged(&self, t: debug::Topic, name: &str, p: Option<Prefix>) -> bool {
        if !debug::peer(t, name) || p.is_some_and(|p| !debug::update_prefix(&p)) {
            return false;
        }
        let list = debug::list(t, name);
        list.is_none_or(|l| p.is_some_and(|p| self.conf.policies.prefix_lists.get(&(p.addr.is_ipv6(), l)).is_some_and(|l| l.permits(&p))))
    }

    fn announce(&mut self, id: PeerId, f: Family, raw: Attrs, hash: u64, nlri: &[Nlri]) {
        let Some(af) = self.peer(id).af(f) else { return };
        let soft = af.soft_reconfig;
        let has_rmap = af.rmap_in.is_some();
        let per_nlri_attrs = f.labeled() || f == Family::Evpn;
        let own = |n: &Nlri| n.key.as_ref().prefix(f).is_some_and(|p| self.own_host(id, f, &p));
        let per_prefix = self.import_per_prefix(id, f) || unicast_like(f) && nlri.iter().any(own);
        let common = self.import_common(id, f, raw.clone());
        // Fast path: one evaluation and one interned set for the whole run.
        if !per_nlri_attrs && !per_prefix {
            let v = match common {
                Verdict::Accept(a) if has_rmap => self.import_prefix(id, f, nlri[0].key.as_ref(), &a),
                Verdict::Accept(a) if self.bad_nexthop(id, f, &a, false) => Verdict::Reject(OWN_NEXTHOP),
                r => r,
            };
            let raw_id = match (&v, soft) {
                (Verdict::Accept(a), true) if *a == raw && self.unchanged(id, f, a) => None,
                (_, true) => Some(self.store.intern(raw, hash)),
                _ => None,
            };
            let acc = match v {
                Verdict::Accept(a) => Some(self.keep(id, f, a)),
                Verdict::Reject(w) => {
                    self.count(id, w, nlri.len());
                    None
                }
            };
            for n in nlri {
                self.place(id, f, n.key.as_ref(), n.path_id, acc, raw_id);
            }
            for i in [acc, raw_id].into_iter().flatten() {
                self.release(i, 1);
            }
            return;
        }
        for n in nlri {
            let own_key;
            let mut one = raw.clone();
            one.label = n.label;
            let key = match (&n.key, f) {
                (Key::Raw(b), Family::Evpn) => {
                    one.edit_extra(|x| x.nlri = crate::blob::Blob::new(b));
                    own_key = Key::Raw(evpn_key(b));
                    own_key.as_ref()
                }
                (k, _) => k.as_ref(),
            };
            let v = match &common {
                Verdict::Accept(_) if f == Family::Evpn && evpn::malformed(&one.x().nlri, &one) => Verdict::Reject(MALFORMED),
                Verdict::Accept(a) => {
                    let mut a = a.clone();
                    a.label = one.label;
                    if f == Family::Evpn {
                        let raw_nlri = one.x().nlri.clone();
                        a.edit_extra(|x| x.nlri = raw_nlri);
                    }
                    self.import_prefix(id, f, key, &a)
                }
                Verdict::Reject(w) => Verdict::Reject(*w),
            };
            let raw_id = match (&v, soft) {
                (Verdict::Accept(a), true) if *a == one && self.unchanged(id, f, a) => None,
                (_, true) => {
                    let h = hash_of(&one);
                    Some(self.store.intern(one, h))
                }
                _ => None,
            };
            let acc = match v {
                Verdict::Accept(a) => Some(self.keep(id, f, a)),
                Verdict::Reject(w) => {
                    self.count(id, w, 1);
                    None
                }
            };
            self.place(id, f, key, n.path_id, acc, raw_id);
            for i in [acc, raw_id].into_iter().flatten() {
                self.release(i, 1);
            }
        }
    }

    fn count(&self, id: PeerId, why: usize, n: usize) {
        self.peer(id).stats.rejects[why].fetch_add(n as u32, Relaxed);
    }

    /// Store the result of import for one NLRI. `raw` is set when received
    /// attributes must be remembered in addition to (or instead of) `acc`.
    fn place(&mut self, id: PeerId, f: Family, k: KeyRef<'_>, path_id: u32, acc: Option<AttrId>, raw: Option<AttrId>) {
        if debug::on(debug::UPDATE_IN) {
            let text = match acc {
                Some(a) => {
                    let a = &self.store.get(a).attrs;
                    format!("nexthop {}, path {}{}", a.nexthop, self.path_text(a), if debug::on(debug::UPDATE_DETAIL) { format!(", metric {}, localpref {}, community {}, extcommunity {}", a.med, a.local_pref, attr::comm_string(a), attr::ecomm_string(a)) } else { String::new() })
                }
                None => "-- DENIED due to policy or a loop".into(),
            };
            self.log_update(id, f, k, format_args!("{text}"));
        }
        let inst = self.peer(id).inst;
        let (attr, flags) = match (acc, raw) {
            (Some(a), _) => (a, 0),
            (None, Some(r)) => (r, P_FILTERED),
            (None, None) => {
                // Rejected and not kept: same as a withdrawal.
                let n = self.tab(inst, f).t.find(k);
                if let Some(d) = n {
                    self.remove_from(id, f, d, path_id);
                }
                return;
            }
        };
        let pre = if acc.is_some() { raw } else { None };
        self.upsert(inst, f, k, Path { attr, path_id, peer: id, flags, time: 0 }, pre);
    }

    /// Add or replace a path, taking a reference on its attributes.
    pub(super) fn upsert(&mut self, inst: usize, f: Family, k: KeyRef<'_>, mut p: Path, pre: Option<AttrId>) {
        p.time = self.now();
        let t = f.table() as usize;
        let tab = self.insts[inst].tabs[t].as_mut().expect("table exists");
        let d = tab.t.find_or_insert(k);
        let pos = tab.t.paths(d).iter().position(|x| x.peer == p.peer && x.path_id == p.path_id);
        self.store.retain(p.attr, 1);
        // Remember, replace or forget the received attributes.
        let pre_key = (d, p.peer, p.path_id);
        let old_pre = match pre {
            Some(a) => {
                self.store.retain(a, 1);
                tab.pre.insert(pre_key, a)
            }
            None if tab.pre.is_empty() => None,
            None => tab.pre.remove(&pre_key),
        };
        let mut damp_event = false;
        match pos {
            Some(i) => {
                let best = tab.t.dest(d).best as usize == i;
                let old = tab.t.paths(d)[i];
                let keep = old.flags & (P_DAMPED | P_INFEASIBLE);
                let same = old.attr == p.attr && old.flags & !(P_MULTIPATH | P_DAMPED | P_INFEASIBLE) == p.flags;
                p.flags |= keep | old.flags & P_MULTIPATH;
                if same {
                    p.time = old.time;
                }
                tab.t.paths_mut(d)[i] = p;
                if !same || pre != old_pre {
                    tab.note(d, &p);
                }
                if !same {
                    damp_event = old.attr != p.attr;
                    // Only staleness went away: no new advertisement needed.
                    tab.touch(d, best && old.attr != p.attr || best && (old.flags ^ p.flags) & P_LLGR != 0);
                }
                if p.peer != LOCAL && (old.flags ^ p.flags) & P_FILTERED != 0 {
                    let c = &mut self.peers[p.peer as usize].as_mut().expect("live peer").count[t];
                    if p.flags & P_FILTERED != 0 { c.filtered += 1 } else { c.filtered -= 1 }
                }
                self.release(old.attr, 1);
            }
            None => {
                if tab.t.push_path(d, p).is_err() {
                    self.release(p.attr, 1);
                } else {
                    tab.touch(d, false);
                    tab.note(d, &p);
                    if t < 2 {
                        self.insts[inst].stats.added += 1;
                    }
                    if p.peer != LOCAL {
                        let c = &mut self.peers[p.peer as usize].as_mut().expect("live peer").count[t];
                        c.paths += 1;
                        c.filtered += (p.flags & P_FILTERED != 0) as u32;
                        self.check_max_prefix(p.peer, f);
                    }
                }
            }
        }
        if let Some(a) = old_pre {
            self.release(a, 1);
        }
        self.mark();
        if p.peer != LOCAL {
            if let Some(c) = self.damp_conf(p.peer, f) {
                self.damp_check(inst, f, d, p.peer, p.path_id, if damp_event { 500.0 } else { 0.0 }, c);
            }
        }
    }

    fn withdraw(&mut self, id: PeerId, f: Family, n: &Nlri) {
        let inst = self.peer(id).inst;
        let own;
        let k = match (&n.key, f) {
            (Key::Raw(b), Family::Evpn) => {
                own = Key::Raw(evpn_key(b));
                own.as_ref()
            }
            (k, _) => k.as_ref(),
        };
        if debug::on(debug::UPDATE_IN) {
            self.log_update(id, f, k, format_args!("-- withdrawn"));
        }
        let Some(d) = self.insts[inst].tabs[f.table() as usize].as_ref().and_then(|t| t.t.find(k)) else {
            return self.count(id, UNKNOWN_WITHDRAW, 1);
        };
        self.remove_from(id, f, d, n.path_id);
    }

    fn remove_from(&mut self, id: PeerId, f: Family, d: DestId, path_id: u32) {
        let inst = self.peer(id).inst;
        let tab = self.insts[inst].tabs[f.table() as usize].as_ref().expect("table exists");
        if let Some(i) = tab.t.paths(d).iter().position(|x| x.peer == id && x.path_id == path_id) {
            if let Some(c) = self.damp_conf(id, f) {
                self.damp_check(inst, f, d, id, path_id, 1000.0, c);
            }
            self.drop_path(inst, f, d, i);
            self.mark();
        }
    }

    fn check_max_prefix(&mut self, id: PeerId, f: Family) {
        let p = self.peer(id);
        let Some(m) = p.af(f).and_then(|a| a.max_prefix.clone()) else { return };
        let c = p.count[f.table() as usize];
        let n = if m.force { c.paths } else { c.paths - c.filtered };
        if n > m.max {
            if m.warning_only {
                if !p.warned {
                    module_api::info!("{}: {} prefixes exceed the limit of {}", p.name(), n, m.max);
                    self.peer_mut(id).warned = true;
                }
                return;
            }
            if p.sess.is_none() {
                return;
            }
            let (afi, safi) = f.afi_safi();
            let mut data = afi.to_be_bytes().to_vec();
            data.push(safi);
            data.extend_from_slice(&m.max.to_be_bytes());
            let retry = m.restart.map(|r| Instant::now() + Duration::from_secs(r as u64 * 60));
            self.peer_mut(id).held = Some(retry);
            let why = Notification { code: 6, sub: 1, data };
            self.down(id, Down::Sent(why.clone()));
            if self.peers[id as usize].is_some() {
                let _ = self.ctl.send(Ctl::Stop { peer: id, why, remove: false });
            }
        } else if n as u64 * 100 > m.max as u64 * m.threshold as u64 && !p.warned {
            module_api::info!("{}: {} prefixes, limit is {}", p.name(), n, m.max);
            self.peer_mut(id).warned = true;
        }
    }

    /// Apply changed import policy: from memory if possible, otherwise by
    /// asking the neighbour to send its routes again.
    pub(super) fn soft_in(&mut self, id: PeerId, f: Family) {
        let p = self.peer(id);
        let Some(s) = &p.sess else { return };
        if !s.neg.families.contains(&f) {
            return;
        }
        let stored = p.af(f).is_some_and(|a| a.soft_reconfig) && p.count[f.table() as usize].paths > 0;
        if !stored {
            if s.neg.refresh {
                self.send_refresh(id, f);
            }
            return;
        }
        let inst = p.inst;
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() else { return };
        let mut work: Vec<(Key, u32, AttrId)> = vec![];
        for d in tab.t.iter() {
            for x in tab.t.paths(d).iter().filter(|x| x.peer == id) {
                let a = tab.pre.get(&(d, id, x.path_id)).copied().unwrap_or(x.attr);
                work.push((tab.t.key(d).to_key(), x.path_id, a));
            }
        }
        // Hold references so that ids stay valid while paths are replaced.
        for w in &work {
            self.store.retain(w.2, 1);
        }
        for (key, path_id, a) in work {
            let raw = self.store.get(a).attrs.clone();
            let label = raw.label;
            let key = if f == Family::Evpn { Key::Raw((*raw.x().nlri).into()) } else { key };
            let h = hash_of(&raw);
            self.announce(id, f, raw, h, &[Nlri { key, path_id, label }]);
            self.release(a, 1);
        }
        self.mark();
    }

    // ---- outbound route filtering (RFC 5291/5292) ------------------------

    pub(super) fn orf(&mut self, id: PeerId, f: Family, ops: Vec<OrfOp>) {
        if !self.peer(id).af(f).is_some_and(|a| a.orf_recv) {
            return;
        }
        let l = self.peer_mut(id).orf[f as usize].get_or_insert_with(PrefixList::default);
        for o in ops {
            match o {
                OrfOp::Clear => l.0.clear(),
                OrfOp::Add { seq, rule } => {
                    l.0.insert(seq, rule);
                }
                OrfOp::Remove { seq } => {
                    l.0.remove(&seq);
                }
            }
        }
        if l.0.is_empty() {
            self.peer_mut(id).orf[f as usize] = None;
        }
        // The peer gets an update group of its own with the filter applied.
        if !self.orf_done(id, f) {
            self.regroup(&Default::default());
        }
        self.mark();
    }

    /// The neighbour's filter (or a refresh without one) has arrived.
    fn orf_done(&mut self, id: PeerId, f: Family) -> bool {
        let w = &mut self.peer_mut(id).orf_wait;
        let Some(i) = w.iter().position(|x| *x == f) else { return false };
        w.swap_remove(i);
        self.join_group(id, f);
        true
    }

    pub(super) fn send_orf(&self, id: PeerId, f: Family, first: bool) {
        let p = self.peer(id);
        let Some(s) = &p.sess else { return };
        if !s.neg.orf_tx.contains(&f) {
            return;
        }
        let v6 = f.afi_safi().0 == 2;
        let name = p.af(f).and_then(|a| a.plist_in.clone());
        let list = name.and_then(|n| self.conf.policies.prefix_lists.get(&(v6, n)));
        // Later filters replace the earlier one ("remove all").
        let mut body = if first { vec![] } else { vec![0x80] };
        for (seq, r) in list.iter().flat_map(|l| &l.0) {
            body.push(if r.permit { 0 } else { 0x20 });
            body.extend_from_slice(&seq.to_be_bytes());
            let (min, max) = if r.any {
                (0, if v6 { 128 } else { 32 })
            } else {
                (if r.ge == r.prefix.len { 0 } else { r.ge }, if r.le == r.prefix.len { 0 } else { r.le })
            };
            body.push(min);
            body.push(max);
            body.push(r.prefix.len);
            let n = (r.prefix.len as usize).div_ceil(8);
            match r.prefix.addr {
                IpAddr::V4(a) => body.extend_from_slice(&a.octets()[..n]),
                IpAddr::V6(a) => body.extend_from_slice(&a.octets()[..n]),
            }
        }
        let mut m = wire::route_refresh(f, 0);
        if body.is_empty() {
            // The neighbour waits for a filter or a refresh.
            return self.send(id, Out::Own(m));
        }
        m.push(1); // immediate
        m.push(64);
        m.extend_from_slice(&(body.len() as u16).to_be_bytes());
        m.extend_from_slice(&body);
        if m.len() <= wire::MAX_MSG {
            wire::finish(&mut m, 0);
            self.send(id, Out::Own(m));
        }
    }

    // ---- route flap damping (RFC 2439) -----------------------------------

    pub(super) fn damp_conf(&self, id: PeerId, f: Family) -> Option<Damp> {
        let p = self.peers[id as usize].as_ref()?;
        if p.kind != PeerKind::Ebgp {
            return None;
        }
        p.af(f)?.damp.or(self.insts[p.inst].conf.af[f.table() as usize].damp)
    }

    #[allow(clippy::too_many_arguments)]
    fn damp_check(&mut self, inst: usize, f: Family, d: DestId, id: PeerId, path_id: u32, add: f32, c: Damp) {
        let now = self.now();
        let tab = self.insts[inst].tabs[f.table() as usize].as_mut().expect("table exists");
        let key = (d, id, path_id);
        if add == 0.0 && !tab.damp.contains_key(&key) {
            return;
        }
        let e = tab.damp.entry(key).or_insert(Flap { penalty: 0.0, time: now, start: now, flaps: 0 });
        let v = (e.at(&c, now) + add).min(c.ceiling());
        (e.penalty, e.time) = (v, now);
        e.flaps += (add > 0.0) as u32;
        if let Some(p) = tab.t.paths_mut(d).iter_mut().find(|p| p.peer == id && p.path_id == path_id) {
            let was = p.flags & P_DAMPED != 0;
            let is = if was { v >= c.reuse as f32 } else { v >= c.suppress as f32 };
            if was != is {
                p.flags ^= P_DAMPED;
                tab.touch(d, false);
            }
        }
    }

    pub(super) fn damp_tick(&mut self) {
        for i in 0..self.insts.len() {
            for f in FAMILIES {
                let Some(tab) = self.insts[i].tabs[f as usize].as_ref() else { continue };
                if tab.damp.is_empty() {
                    continue;
                }
                let keys: Vec<_> = tab.damp.keys().copied().collect();
                for (d, id, pid) in keys {
                    match self.damp_conf(id, self.peers[id as usize].as_ref().map_or(f, |p| p.fam(f))) {
                        Some(c) => {
                            self.damp_check(i, f, d, id, pid, 0.0, c);
                            let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                            if tab.damp[&(d, id, pid)].penalty < c.reuse as f32 / 2.0 {
                                tab.damp.remove(&(d, id, pid));
                            }
                        }
                        None => {
                            let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                            tab.damp.remove(&(d, id, pid));
                            if let Some(p) = tab.t.paths_mut(d).iter_mut().find(|p| p.peer == id && p.path_id == pid) {
                                p.flags &= !P_DAMPED;
                                tab.touch(d, false);
                            }
                        }
                    }
                    self.mark();
                }
            }
        }
    }

    pub fn vrps(&self, inst: usize) -> &crate::rpki::Vrps {
        self.rpki.get(&self.insts[inst].conf.vrf).map_or(&NO_VRPS, |r| &r.vrps)
    }

    /// Start with the configured servers and without data.
    pub(super) fn rpki_start(&mut self, vrf: &Option<String>) {
        let Some(conf) = self.conf.rpki.iter().find(|r| r.vrf == *vrf).cloned() else { return };
        self.rpki_run += 1;
        let run = self.rpki_run;
        self.rpki.insert(vrf.clone(), Rpki { vrps: crate::rpki::Vrps::new(&conf), conf: conf.clone(), run });
        let _ = self.ctl.send(Ctl::Rpki { run, conf });
    }

    /// `rpki <start|stop|reset>`
    pub(super) fn rpki_command(&mut self, what: &str, vrf: Option<String>) -> String {
        let Some(r) = self.rpki.get_mut(&vrf) else { return "% RPKI is not configured\n".into() };
        match what {
            "start" if r.run != 0 => return String::new(),
            "stop" => {
                r.run = 0;
                r.vrps = Default::default();
                let _ = self.ctl.send(Ctl::Rpki { run: 0, conf: crate::rpki::Rpki::new(vrf.clone()) });
            }
            _ => self.rpki_start(&vrf),
        }
        self.revalidate(&vrf);
        String::new()
    }

    pub(super) fn rpki_update(&mut self, u: crate::rpki::Update) {
        let Some(r) = self.rpki.get_mut(&u.vrf).filter(|r| r.run == u.run && u.run != 0) else { return };
        let before = r.vrps.connected();
        let changed = r.vrps.apply(u.server, u.what);
        dbg_log!(debug::RPKI, "rpki: update from cache {}, data changed: {changed:?}, connected: {}", u.server, r.vrps.connected());
        if !before && r.vrps.connected() {
            // Neighbours with `rpki strict` waited for this.
            let ids: Vec<PeerId> = self
                .live_peers()
                .filter(|p| p.conf.rpki_strict && p.sess.is_none() && self.insts[p.inst].conf.vrf == u.vrf)
                .map(|p| p.id)
                .collect();
            for id in ids {
                self.start_peer(id);
            }
        }
        if changed {
            self.revalidate(&u.vrf);
        }
    }

    /// The data changed: apply policies that use it again.
    pub(super) fn revalidate(&mut self, vrf: &Option<String>) {
        let Some(i) = self.insts.iter().position(|i| i.conf.vrf == *vrf) else { return };
        let pol = self.conf.policies.clone();
        let uses = |m: &String| pol.uses(m, &|m| matches!(m, crate::policy::Match::Rpki(_)));
        for g in self.insts[i].tabs.iter_mut().flatten().flat_map(|t| t.groups.iter_mut()).filter(|g| g.uses_rpki()) {
            g.mark_all();
        }
        self.mark();
        let mut todo = vec![];
        for p in self.live_peers().filter(|p| p.inst == i) {
            for f in [Family::V4Unicast, Family::V6Unicast] {
                if p.af(f).and_then(|a| a.rmap_in.as_ref()).is_some_and(uses) {
                    todo.push((p.id, f));
                }
            }
        }
        for (id, f) in todo {
            self.soft_in(id, f);
        }
    }
}
