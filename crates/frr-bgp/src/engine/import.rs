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
                Run::Announce(f, a, range) => {
                    self.announce(id, f, *a, &b.nlri[range.start as usize..range.end as usize], None);
                    if self.over_limit(id, f) {
                        return;
                    }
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
                Run::Refresh(f, 0) => {
                    // A filter may have waited for this.
                    let next = self.peer_mut(id).orf_next[f as usize].take();
                    let new = next.map(|l| self.set_orf(id, f, l)).is_some();
                    if !self.orf_done(id, f) {
                        if new {
                            self.regroup(&Default::default());
                        }
                        self.resend(id, f);
                    }
                }
                // Enhanced route refresh (RFC 7313): mark, then sweep.
                Run::Refresh(f, 1) => self.flag_paths(id, f, P_STALE, 0),
                Run::Refresh(f, _) => self.purge(id, Some(f), |x| x.flags & P_STALE != 0),
            }
        }
        self.mark();
    }

    /// Complete what was received with what it means here, whatever the policy.
    fn localize(&self, id: PeerId, a: &mut Attrs) {
        let p = self.peer(id);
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
            a.local_pref = self.insts[p.inst].conf.default_local_pref;
        }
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

    /// Intern the result of import for `n` prefixes. Returns the attributes and the flags of the
    /// paths; `None` if they are not kept. `kept`: flags of paths that were there before.
    fn keep(&mut self, id: PeerId, f: Family, raw: Attrs, v: Verdict, kept: u16, n: usize) -> Option<(AttrId, u16)> {
        let mut a = match v {
            Verdict::Accept(a) => a,
            Verdict::Reject(why) => {
                self.peer(id).stats.rejects[why].fetch_add(n as u32, Relaxed);
                if self.peer(id).af(f).is_some_and(|a| a.soft_reconfig) {
                    return Some((self.store.intern_new(raw), kept | P_FILTERED));
                }
                self.peer_mut(id).count[f as usize].refused = true;
                return None;
            }
        };
        self.finish_import(id, f, &mut a);
        if kept & P_LLGR != 0 {
            a.set_communities(a.communities().chain([attr::C_LLGR_STALE]).collect());
        }
        let inst = self.peer(id).inst;
        if !self.insts[inst].saw_bandwidth && attr::bandwidth(&a, false).is_some() {
            self.insts[inst].saw_bandwidth = true;
        }
        let i = if a == raw {
            self.store.intern_new(raw)
        } else {
            let r = self.store.intern_new(raw);
            let h = hash_of(&a);
            let i = self.store.intern_from(a, h, r);
            self.release(r, 1);
            i
        };
        self.attach_nh(i);
        Some((i, kept))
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
        list.is_none_or(|l| p.is_some_and(|p| self.conf.policies.prefix_list(p.addr.is_ipv6(), &l).is_some_and(|l| l.permits(&p))))
    }

    /// Apply import policy to routes and store the result. `kept`: they are in the table
    /// already, with these flags; otherwise they were just received.
    fn announce(&mut self, id: PeerId, f: Family, mut raw: Attrs, nlri: &[Nlri], kept: Option<u16>) {
        let Some(af) = self.peer(id).af(f) else { return };
        let has_rmap = af.rmap_in.is_some();
        let per_nlri_attrs = f.labeled() || f == Family::Evpn;
        let own = |n: &Nlri| n.key.as_ref().prefix(f).is_some_and(|p| self.own_host(id, f, &p));
        let per_prefix = self.import_per_prefix(id, f) || unicast_like(f) && nlri.iter().any(own);
        self.localize(id, &mut raw);
        let common = self.import_common(id, f, raw.clone());
        let (flags, new) = (kept.unwrap_or(0), kept.is_none());
        // Fast path: one evaluation and one interned set for the whole run.
        if !per_nlri_attrs && !per_prefix {
            let v = match common {
                Verdict::Accept(a) if has_rmap => self.import_prefix(id, f, nlri[0].key.as_ref(), &a),
                Verdict::Accept(a) if self.bad_nexthop(id, f, &a, false) => Verdict::Reject(OWN_NEXTHOP),
                r => r,
            };
            let r = self.keep(id, f, raw, v, flags, nlri.len());
            for n in nlri {
                self.place(id, f, n.key.as_ref(), n.path_id, r, new);
            }
            if let Some((a, _)) = r {
                self.release(a, 1);
            }
            return;
        }
        // What became of the last prefix: mostly the next one fares alike.
        let mut last: Option<(Attrs, (AttrId, u16))> = None;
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
            let accepted = match &v {
                Verdict::Accept(a) if !per_nlri_attrs => Some(a.clone()),
                _ => None,
            };
            if let Some((_, r)) = last.as_ref().filter(|l| accepted.as_ref() == Some(&l.0)) {
                self.place(id, f, key, n.path_id, Some(*r), new);
                continue;
            }
            let r = self.keep(id, f, one, v, flags, 1);
            self.place(id, f, key, n.path_id, r, new);
            let next = accepted.zip(r);
            if next.is_none() {
                r.into_iter().for_each(|(a, _)| self.release(a, 1));
            } else if let Some((_, (a, _))) = std::mem::replace(&mut last, next) {
                self.release(a, 1);
            }
        }
        if let Some((_, (a, _))) = last {
            self.release(a, 1);
        }
    }

    /// Store the result of import for one NLRI. `new`: it was just received.
    fn place(&mut self, id: PeerId, f: Family, k: KeyRef<'_>, path_id: u32, r: Option<(AttrId, u16)>, new: bool) {
        if new && debug::on(debug::UPDATE_IN) {
            let text = match r {
                Some((a, 0)) => {
                    let a = &self.store.get(a).attrs;
                    format!("nexthop {}, path {}{}", a.nexthop, self.path_text(a), if debug::on(debug::UPDATE_DETAIL) { format!(", metric {}, localpref {}, community {}, extcommunity {}", a.med, a.local_pref, attr::comm_string(a), attr::ecomm_string(a)) } else { String::new() })
                }
                _ => "-- DENIED due to policy or a loop".into(),
            };
            self.log_update(id, f, k, format_args!("{text}"));
        }
        let inst = self.peer(id).inst;
        if let Some((attr, flags)) = r {
            return self.store_path(inst, f, k, Path { attr, path_id, peer: id, flags, time: 0 }, new);
        }
        // Rejected and not kept: same as a withdrawal.
        if let Some(d) = self.tab(inst, f).t.find(k) {
            self.remove_from(id, f, d, path_id, new);
        }
    }

    /// Add or replace a path, taking a reference on its attributes.
    pub(super) fn upsert(&mut self, inst: usize, f: Family, k: KeyRef<'_>, p: Path) {
        self.store_path(inst, f, k, p, true);
    }

    /// `new`: the neighbour sent it, which counts for damping.
    fn store_path(&mut self, inst: usize, f: Family, k: KeyRef<'_>, mut p: Path, new: bool) {
        p.time = self.now();
        let t = f.table() as usize;
        let tab = self.insts[inst].tabs[t].as_mut().expect("table exists");
        let d = tab.t.find_or_insert(k);
        let pos = tab.t.paths(d).iter().position(|x| x.peer == p.peer && x.path_id == p.path_id);
        self.store.retain(p.attr, 1);
        let mut damp_event = false;
        match pos {
            Some(i) => {
                let best = tab.t.dest(d).best as usize == i;
                let old = tab.t.paths(d)[i];
                let keep = old.flags & (P_DAMPED | P_INFEASIBLE);
                let alike = self.store.alike(old.attr, p.attr);
                let same = alike && old.flags & !(P_MULTIPATH | P_DAMPED | P_INFEASIBLE) == p.flags;
                p.flags |= keep | old.flags & P_MULTIPATH;
                if same {
                    p.time = old.time;
                }
                tab.t.paths_mut(d)[i] = p;
                if !same || old.attr != p.attr {
                    tab.note(d, &p);
                }
                if !same {
                    damp_event = !alike;
                    // Only staleness went away: no new advertisement needed.
                    tab.touch(d, best && !alike || best && (old.flags ^ p.flags) & P_LLGR != 0);
                }
                if p.peer != LOCAL && (old.flags ^ p.flags) & P_FILTERED != 0 {
                    let c = &mut self.peers[p.peer as usize].as_mut().expect("live peer").count[t];
                    if p.flags & P_FILTERED != 0 { c.filtered += 1 } else { c.filtered -= 1 }
                }
                self.release(old.attr, 1);
            }
            None => {
                if tab.t.push_path(d, p).is_err() {
                    static LOGGED: std::sync::Once = std::sync::Once::new();
                    LOGGED.call_once(|| module_api::warn!("{}: there is no room for more paths than 65535; the others are ignored", k.display(f)));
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
                    }
                }
            }
        }
        self.mark();
        if p.peer != LOCAL && new {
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
            self.peer(id).stats.rejects[UNKNOWN_WITHDRAW].fetch_add(1, Relaxed);
            return;
        };
        self.remove_from(id, f, d, n.path_id, true);
    }

    fn remove_from(&mut self, id: PeerId, f: Family, d: DestId, path_id: u32, damp: bool) {
        let inst = self.peer(id).inst;
        let tab = self.insts[inst].tabs[f.table() as usize].as_ref().expect("table exists");
        if let Some(i) = tab.t.paths(d).iter().position(|x| x.peer == id && x.path_id == path_id) {
            if let Some(c) = self.damp_conf(id, f).filter(|_| damp) {
                self.damp_check(inst, f, d, id, path_id, 1000.0, c);
            }
            self.drop_path(inst, f, d, i);
            self.mark();
        }
    }

    /// To call after routes of a neighbour have changed. Returns true if maximum-prefix has
    /// ended the session; a dynamic neighbour does not exist any more then.
    pub(super) fn over_limit(&mut self, id: PeerId, f: Family) -> bool {
        let p = self.peer(id);
        let Some(m) = p.af(f).and_then(|a| a.max_prefix.clone()) else { return false };
        let c = p.count[f.table() as usize];
        let n = if m.force { c.paths } else { c.paths - c.filtered };
        if n > m.max {
            if m.warning_only {
                if !p.warned[f.table() as usize] {
                    module_api::info!("{}: {} prefixes exceed the limit of {}", p.name(), n, m.max);
                    self.peer_mut(id).warned[f.table() as usize] = true;
                }
                return false;
            }
            if p.sess.is_none() {
                return false;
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
                self.peer_mut(id).given = None;
            }
            return true;
        }
        if n as u64 * 100 > m.max as u64 * m.threshold as u64 && !p.warned[f.table() as usize] {
            module_api::info!("{}: {} prefixes, limit is {}", p.name(), n, m.max);
            self.peer_mut(id).warned[f.table() as usize] = true;
        }
        false
    }

    /// Apply changed import policy. What is in the table obeys it at once, also without a
    /// session; what was refused so far and not kept has to be sent again.
    pub(super) fn soft_in(&mut self, id: PeerId, f: Family) {
        let refused = self.peer(id).count[f as usize].refused;
        self.rules_moved = true;
        self.reapply(id, f);
        let Some(s) = self.peer(id).sess.as_ref().filter(|s| s.neg.families.contains(&f)) else { return };
        if s.neg.orf_tx.contains(&f) {
            self.send_orf(id, f, false);
        } else if refused {
            self.request_routes(id, f);
        }
    }

    /// Ask a neighbour for all its routes.
    pub(super) fn request_routes(&mut self, id: PeerId, f: Family) {
        if self.peer(id).sess.as_ref().is_some_and(|s| s.neg.refresh) {
            self.send_refresh(id, f);
            self.peer_mut(id).count[f as usize].refused = false;
        }
    }

    /// Apply import policy to what a neighbour has sent before.
    fn reapply(&mut self, id: PeerId, f: Family) {
        /// Destinations at a time, so that this needs little memory.
        const STEP: u32 = 8192;
        let p = self.peer(id);
        let (inst, t) = (p.inst, f.table() as usize);
        if p.fam(f.table()) != f || p.count[t].paths == 0 {
            return;
        }
        let slots = self.insts[inst].tabs[t].as_ref().map_or(0, |t| t.t.slots() as u32);
        let mut work: Vec<(AttrId, u16, DestId, u32)> = vec![];
        for from in (0..slots).step_by(STEP as usize) {
            let tab = self.insts[inst].tabs[t].as_ref().expect("table exists");
            for d in from..slots.min(from + STEP) {
                let paths = tab.t.paths(d).iter().filter(|x| x.peer == id);
                work.extend(paths.map(|x| (self.store.raw(x.attr), x.flags & (P_STALE | P_LLGR), d, x.path_id)));
            }
            work.sort_unstable();
            // The ids stay valid while paths are replaced.
            for w in &work {
                self.store.retain(w.0, 1);
            }
            for run in work.chunk_by(|a, b| (a.0, a.1) == (b.0, b.1)) {
                let raw = self.store.get(run[0].0).attrs.clone();
                let tab = self.insts[inst].tabs[t].as_ref().expect("table exists");
                let nlri: Vec<Nlri> = run
                    .iter()
                    .map(|w| Nlri {
                        key: if f == Family::Evpn { Key::Raw((*raw.x().nlri).into()) } else { tab.t.key(w.2).to_key() },
                        path_id: w.3,
                        label: raw.label,
                    })
                    .collect();
                self.announce(id, f, raw, &nlri, Some(run[0].1));
                self.release(run[0].0, run.len() as u32);
            }
            work.clear();
        }
        self.mark();
    }

    // ---- outbound route filtering (RFC 5291/5292) ------------------------

    /// `defer`: do not send anything yet.
    pub(super) fn orf(&mut self, id: PeerId, f: Family, ops: Vec<OrfOp>, defer: bool) {
        if !self.peer(id).af(f).is_some_and(|a| a.orf_recv) {
            return;
        }
        let p = self.peer_mut(id);
        let mut l = p.orf_next[f as usize].take().or_else(|| p.orf[f as usize].clone()).unwrap_or_default();
        for o in ops {
            match o {
                OrfOp::Clear => l.rules_mut().clear(),
                OrfOp::Add { seq, rule } => {
                    l.rules_mut().insert(seq, rule);
                }
                OrfOp::Remove { seq } => {
                    l.rules_mut().remove(&seq);
                }
            }
        }
        if defer {
            self.peer_mut(id).orf_next[f as usize] = Some(l);
            return;
        }
        self.set_orf(id, f, l);
        // The peer gets an update group of its own with the filter applied.
        if !self.orf_done(id, f) {
            self.regroup(&Default::default());
        }
        self.mark();
    }

    fn set_orf(&mut self, id: PeerId, f: Family, l: PrefixList) {
        self.peer_mut(id).orf[f as usize] = Some(l).filter(|l| !l.rules().is_empty());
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
        let list = name.and_then(|n| self.conf.policies.prefix_list(v6, &n));
        const ROOM: usize = wire::MAX_MSG - wire::HEADER_LEN - 8;
        // Later filters replace the earlier one ("remove all").
        let mut parts = vec![if first { vec![] } else { vec![0x80] }];
        for (seq, r) in list.iter().flat_map(|l| l.rules()) {
            let mut body = Vec::with_capacity(24);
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
            match parts.last_mut() {
                Some(p) if p.len() + body.len() <= ROOM => p.extend_from_slice(&body),
                _ => parts.push(body),
            }
        }
        let last = parts.len() - 1;
        for (i, body) in parts.into_iter().enumerate() {
            let mut m = wire::route_refresh(f, 0);
            // Without a filter, the neighbour waits for this.
            if !body.is_empty() {
                // The rules of the following messages can only add routes to what these permit,
                // so that it does no harm if the neighbour begins at once.
                m.push(if i == last { wire::ORF_IMMEDIATE } else { wire::ORF_DEFER });
                m.push(64);
                m.extend_from_slice(&(body.len() as u16).to_be_bytes());
                m.extend_from_slice(&body);
                wire::finish(&mut m, 0);
            }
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
        self.rpki.get(&self.insts[inst].conf.device().cloned()).map_or(&NO_VRPS, |r| &r.vrps)
    }

    /// Start with the configured servers and without data.
    pub(super) fn rpki_start(&mut self, vrf: &Option<String>) {
        let Some(conf) = self.conf.rpki.iter().find(|r| r.vrf == *vrf).cloned() else { return };
        self.rpki_run += 1;
        let run = self.rpki_run;
        self.rpki.insert(vrf.clone(), Rpki { vrps: crate::rpki::Vrps::new(&conf), conf: conf.clone(), run });
        let _ = self.ctl.send(Ctl::Rpki { run, conf, before: vec![] });
    }

    /// `rpki <start|stop|reset>`
    pub(super) fn rpki_command(&mut self, what: &str, vrf: Option<String>) -> String {
        let Some(r) = self.rpki.get_mut(&vrf) else { return "% RPKI is not configured\n".into() };
        match what {
            "start" if r.run != 0 => return String::new(),
            "stop" => {
                r.run = 0;
                r.vrps = Default::default();
                let _ = self.ctl.send(Ctl::Rpki { run: 0, conf: crate::rpki::Rpki::new(vrf.clone()), before: vec![] });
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
                .filter(|p| p.conf.rpki_strict && p.sess.is_none() && self.insts[p.inst].conf.device() == u.vrf.as_ref())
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
        for i in (0..self.insts.len()).filter(|i| self.insts[*i].conf.device() == vrf.as_ref()).collect::<Vec<_>>() {
            self.revalidate_in(i);
        }
    }

    fn revalidate_in(&mut self, i: usize) {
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
