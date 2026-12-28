//! Routes between VRFs and the VPN tables of the default instance, and the
//! labels that go with them.

use super::*;
use crate::debug::{self, dbg_log};
use crate::blob::Blob;
use crate::config::{VpnConf, VpnLabel};
use crate::policy::RmCtx;
use crate::wire::aspath;
use crate::wire::nlri::{vpn_key, vpn_key_split, RouteDist};
use rib_api::LabelAction;
use serde::{Deserialize, Serialize};

pub(super) const UNICAST: [Family; 2] = [Family::V4Unicast, Family::V6Unicast];
/// Paths of one destination that are copied at most.
const MAX_COPIES: usize = 64;
/// Path ids of copies: number of the path, then what it is a copy of.
pub(super) const NTH: u32 = 24;

pub(super) fn vpn_of(f: Family) -> Family {
    if f.afi_safi().0 == 1 { Family::V4Vpn } else { Family::V6Vpn }
}
pub(super) fn unicast_of(f: Family) -> Family {
    if f.afi_safi().0 == 1 { Family::V4Unicast } else { Family::V6Unicast }
}

struct Leak {
    rd: RouteDist,
    import: Vec<[u8; 8]>,
    /// `import vrf`: base path ids of routes from these instances.
    vrfs: Vec<u32>,
    export: Vec<[u8; 8]>,
}

/// Label on which packets are looked up in a VRF. Its fields are a format: see `handover`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Serialize, Deserialize)]
pub struct VrfLabel {
    label: u32,
    auto: bool,
    vrf: VrfId,
    installed: bool,
}

impl VrfLabel {
    /// Not one with a special meaning.
    pub(super) fn ordinary(&self) -> bool {
        rib_api::Labels::DYNAMIC.contains(&self.label)
    }
    pub(super) fn auto(&self) -> bool {
        self.auto
    }
    pub(super) fn value(&self) -> u32 {
        self.label
    }
}

/// Its fields are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct VpnState {
    sig: String,
    /// Route targets that some VRF imports, for `no bgp retain route-target all`.
    #[serde(with = "handover::two_sets")]
    wanted: [HashSet<[u8; 8]>; 2],
    /// Labels for one next hop in a VRF. `None`: not there yet.
    #[serde(with = "handover::map")]
    per_nexthop: HashMap<(usize, IpAddr), Option<u32>>,
    /// Labels exchanged for those of another domain, by next hop and label field.
    #[serde(with = "handover::map")]
    pub switched: HashMap<(IpAddr, u32), Option<u32>>,
    #[serde(with = "handover::maybe_time")]
    sweep: Option<Instant>,
}

impl VpnState {
    /// Labels for single next hops of an instance.
    pub(super) fn nexthop_labels(&self, inst: usize) -> impl Iterator<Item = (IpAddr, Option<u32>)> + '_ {
        self.per_nexthop.iter().filter(move |x| x.0 .0 == inst).map(|(k, l)| (k.1, *l))
    }
}

/// One route of a source table with what it is going to be in the target.
pub(super) struct Copied {
    pub attrs: Attrs,
    pub from: Option<(AttrId, PeerId)>,
}

impl Engine {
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

    /// Make the copies of one source destination exactly `list`.
    pub(super) fn place_copies(&mut self, i: usize, f: Family, k: KeyRef<'_>, base: u32, list: Vec<Copied>) {
        let n = list.len() as u32;
        for (nth, c) in list.into_iter().enumerate() {
            let pid = base | (nth as u32) << NTH;
            self.tab(i, f);
            // Usually the original has the next hop that counts.
            let own_hop = base >= PID_IMPORT_EVPN && c.attrs.x().overlay.is_none();
            let id = self.store.intern_new(c.attrs);
            if own_hop {
                self.attach_nh(id);
            }
            self.upsert(i, f, k, Path { attr: id, path_id: pid, peer: LOCAL, flags: 0, time: 0 });
            self.set_origin(i, f, k, pid, c.from);
            self.release(id, 1);
        }
        let Some(tab) = self.insts[i].tabs[f as usize].as_ref() else { return };
        let Some(d) = tab.t.find(k) else { return };
        let own = |p: &Path| p.peer == LOCAL && p.path_id & !(0x3f << NTH) == base && (p.path_id >> NTH & 0x3f) >= n;
        while let Some(x) = self.insts[i].tabs[f as usize].as_ref().unwrap().t.paths(d).iter().position(own) {
            self.drop_path(i, f, d, x);
            self.mark();
        }
    }

    fn leak_conf(&self, i: usize, f: Family) -> Leak {
        let v = &self.insts[i].conf.af[unicast_of(f) as usize].vpn;
        let rd = v.rd.unwrap_or_else(|| {
            let mut o = [0u8; 8];
            o[1] = 1;
            o[2..6].copy_from_slice(&self.insts[0].router_id.octets());
            o[6..].copy_from_slice(&self.rd_number(i).to_be_bytes());
            RouteDist(o)
        });
        let find = |n: &String| self.insts.iter().position(|x| x.conf.vrf.as_deref().unwrap_or("default") == n);
        let vrfs = v.import_vrfs.iter().filter_map(find).map(|j| PID_EXPORT + j as u32).collect();
        Leak { rd, import: v.rt_import.clone(), vrfs, export: v.rt_export.clone() }
    }

    fn vrf_name(&self, scope: u16) -> Option<Arc<str>> {
        self.insts.get(scope as usize).map(|i| i.conf.vrf.as_deref().unwrap_or("default").into())
    }

    fn vpn_conf(&self, i: usize, f: Family) -> &VpnConf {
        &self.insts[i].conf.af[unicast_of(f) as usize].vpn
    }

    fn imported_by_name(&self, i: usize, f: Family) -> bool {
        let me = self.insts[i].conf.vrf.as_deref().unwrap_or("default");
        self.insts.iter().any(|x| x.conf.af[unicast_of(f) as usize].vpn.import_vrfs.iter().any(|n| n == me))
    }

    /// `export vpn` with everything it needs.
    fn exports_vpn(&self, i: usize, f: Family) -> bool {
        let v = self.vpn_conf(i, f);
        v.export && v.rd.is_some() && (!v.rt_export.is_empty() || v.rmap_export.is_some())
    }

    pub(super) fn exports(&self, i: usize, f: Family) -> bool {
        self.exports_vpn(i, f) || self.imported_by_name(i, f)
    }

    pub(super) fn imports(&self, x: &Inst, vpn: Family) -> bool {
        let v = &x.conf.af[unicast_of(vpn) as usize].vpn;
        v.import || !v.import_vrfs.is_empty()
    }

    fn default_inst(&self) -> Option<usize> {
        self.insts.iter().position(|x| x.conf.vrf.is_none())
    }

    /// Does no VRF want this VPN route, and are such routes not kept?
    pub(super) fn unwanted(&self, i: usize, f: Family, a: &Attrs) -> bool {
        f.vpn()
            && self.insts[i].conf.vrf.is_none()
            && self.insts[i].conf.af[f as usize].drop_unwanted
            && !a.route_targets().any(|t| self.vpn.wanted[(f == Family::V6Vpn) as usize].contains(&t))
    }

    /// Indexes of the paths to copy, the selected one first.
    pub(super) fn candidates(tab: &Tab, d: DestId, skip: impl Fn(&Path) -> bool) -> Vec<Path> {
        let best = tab.t.dest(d).best as usize;
        let mut v: Vec<(bool, Path)> = tab
            .t
            .paths(d)
            .iter()
            .enumerate()
            .filter(|(_, p)| p.flags & (P_FILTERED | P_DAMPED) == 0 && !skip(p))
            .map(|(i, p)| (i != best, *p))
            .collect();
        v.sort_by_key(|x| (x.0, x.1.peer, x.1.path_id));
        v.truncate(MAX_COPIES);
        v.into_iter().map(|x| x.1).collect()
    }

    /// What a route map for a copied route sees: it is still that of its neighbour.
    /// `asn` is that of the instance to which the map belongs.
    pub(super) fn copy_ctx(&self, f: Family, k: KeyRef<'_>, src: PeerId, a: &Attrs, asn: u32) -> RmCtx {
        let known = src != LOCAL && self.peers[src as usize].is_some();
        let mut c = if known { self.rm_ctx(src, f, k, a) } else { RmCtx { local_as: asn, ..Default::default() } };
        c.asn = asn;
        c.set_key(f, k);
        c
    }

    /// Copy routes of a VRF table to the VPN table.
    pub(super) fn leak_export(&mut self, i: usize, f: Family, dests: &[DestId]) {
        let Some(j) = self.default_inst() else { return };
        let vf = vpn_of(f);
        let l = self.leak_conf(i, f);
        let v = self.vpn_conf(i, f).clone();
        let to_vpn = self.exports_vpn(i, f);
        let by_name = self.imported_by_name(i, f);
        let service = self.vpn_sid(i, f).map(|s| s.service(true));
        let mpls = to_vpn && !self.srv6_only(i);
        let unlabeled = v.label == VpnLabel::None && !v.per_nexthop;
        for &d in dests {
            let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
            if !tab.t.used(d) {
                continue;
            }
            let Some(p) = tab.t.key(d).prefix(f) else { continue };
            // Imported routes are not exported again, except those from EVPN.
            let paths = Self::candidates(tab, d, |b| b.peer == LOCAL && (PID_IMPORT..PID_IMPORT_EVPN).contains(&b.path_id));
            let mut list = vec![];
            for b in paths {
                let attrs = &self.store.get(b.attr).attrs;
                let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
                if tab.aggs.iter().any(|x| x.suppresses(&p, attrs, &self.conf.policies)) {
                    continue;
                }
                let label = if mpls { self.export_label(i, f, &v, &b) } else { Some(0) };
                let Some(label) = label else { continue };
                let mut a = self.store.get(b.attr).attrs.clone();
                a.ecomm = attr::canon_list(&[&a.ecomm[..], &l.export.concat()].concat(), 8);
                a.weight = 0;
                if let Some(m) = &v.rmap_export {
                    let mut c = self.copy_ctx(f, p.key().as_ref(), b.peer, &a, self.insts[i].conf.asn);
                    c.source_vrf = self.vrf_name(a.scope);
                    if b.peer == LOCAL && b.path_id == PID_REDIST {
                        c.proto = Some(local::proto_name(&self.insts[i], Some(p)));
                    }
                    let nh = a.nexthop;
                    let ok = self.conf.policies.run(m, &mut a, &mut c);
                    dbg_log!(debug::VPN_MAP, "vpn: route-map {m} for {p}: {}", if ok { "permit" } else { "deny" });
                    if !ok {
                        continue;
                    }
                    // Not decided here but by `nexthop vpn export`, as in FRR.
                    a.nexthop = nh;
                }
                if a.has_community(attr::C_ACCEPT_OWN) {
                    a.set_communities(a.communities().filter(|c| *c != attr::C_ACCEPT_OWN).collect());
                }
                match v.nexthop {
                    Some(n) => (a.nexthop, a.flags) = (n, a.flags & !attr::F_SELF),
                    None => a.flags |= attr::F_SELF,
                }
                let from = Some((b.attr, b.peer));
                // A label that only this VRF understands does not go further.
                a.label = 0;
                a.set_other(0xc0, attr::PREFIX_SID, None);
                let targets = a.route_targets().next().is_some();
                let n = list.len();
                if let Some((tlv, label)) = service.as_ref().filter(|_| to_vpn && targets) {
                    let mut a = a.clone();
                    a.label = *label;
                    a.set_other(0xc0, attr::PREFIX_SID, Some(tlv));
                    a.flags |= attr::F_OWN_SID;
                    list.push(Copied { attrs: a, from });
                }
                // With both, neighbours choose.
                if mpls && targets && !(unlabeled && service.is_some()) {
                    list.push(Copied { attrs: Attrs { label, ..a.clone() }, from });
                }
                if list.len() == n && by_name {
                    list.push(Copied { attrs: a, from });
                }
            }
            dbg_log!(debug::LEAK_FROM, "vpn: {p} from {} to vpn with {}: {} paths", self.vname(i), l.rd, list.len());
            self.place_copies(j, vf, vpn_key(l.rd, &p).as_ref(), PID_EXPORT + i as u32, list);
        }
    }

    /// Label field for an exported route; `None` while there is none yet.
    fn export_label(&mut self, i: usize, f: Family, v: &VpnConf, b: &Path) -> Option<u32> {
        if v.per_nexthop && b.peer != LOCAL {
            let e = self.store.get(b.attr);
            if !e.attrs.nexthop.is_unspecified() {
                if let Some(n) = self.nhs.list.get(e.nh as usize) {
                    // Wait instead of announcing twice.
                    if !n.ok {
                        return None;
                    }
                    if n.hops <= 1 {
                        let a = n.addr;
                        return self.nexthop_label(i, a).map(labels::field);
                    }
                }
            }
        }
        match v.label {
            VpnLabel::None => Some(labels::field(rib_api::Labels::IMPLICIT_NULL)),
            VpnLabel::Fixed(_) | VpnLabel::Auto => self.insts[i].vpn_label[(f == Family::V6Unicast) as usize].map(|l| labels::field(l.label)),
        }
    }

    fn nexthop_label(&mut self, i: usize, a: IpAddr) -> Option<u32> {
        if let Some(Some(l)) = self.vpn.per_nexthop.get(&(i, a)) {
            return Some(*l);
        }
        let l = self.take_label();
        self.vpn.per_nexthop.insert((i, a), l);
        if let Some(l) = l {
            let to = self.to_nexthop(i, a);
            self.set_label(l, Some(to));
        }
        l
    }

    /// Packets for a next hop in a VRF.
    fn to_nexthop(&self, i: usize, a: IpAddr) -> LabelAction {
        let mut n = NextHop::gateway(scope::bare(a));
        n.ifindex = scope::of(a);
        n.vrf = Some(self.insts[i].vrf);
        LabelAction::Forward(NextHopGroup::new(vec![n], true))
    }

    /// Packets go on with another label.
    fn exchange(nh: IpAddr, label: u32) -> LabelAction {
        let mut h = NextHop::gateway(scope::bare(nh)).with_encap(labels::encap(label));
        h.ifindex = scope::of(nh);
        LabelAction::Forward(NextHopGroup::new(vec![h], true))
    }

    /// Where the labels of VPN routes lead.
    pub(super) fn vpn_label_actions(&self) -> Vec<(u32, LabelAction)> {
        let vrfs = self.insts.iter().flat_map(|x| x.vpn_label.iter().flatten()).filter(|l| l.installed && l.ordinary());
        let mut all: Vec<_> = vrfs.map(|l| (l.label, LabelAction::PopToVrf(l.vrf))).collect();
        all.extend(self.vpn.per_nexthop.iter().filter_map(|((i, a), l)| Some(((*l)?, self.to_nexthop(*i, *a)))));
        all.extend(self.vpn.switched.iter().filter_map(|((nh, f), l)| Some(((*l)?, Self::exchange(*nh, *f)))));
        all
    }

    /// Copy VPN routes with a matching route target to the importing VRFs.
    pub(super) fn leak_import(&mut self, j: usize, vf: Family, dests: &[DestId]) {
        let f = unicast_of(vf);
        for x in 0..self.insts.len() {
            if !self.imports(&self.insts[x], vf) {
                continue;
            }
            let l = self.leak_conf(x, f);
            let map = self.vpn_conf(x, f).rmap_import.clone();
            // Route targets are only an internal detail of `import vrf`.
            let by_name = !self.vpn_conf(x, f).import_vrfs.is_empty();
            for &d in dests {
                let tab = self.insts[j].tabs[vf as usize].as_ref().unwrap();
                if !tab.t.used(d) {
                    continue;
                }
                if d >> NTH != 0 {
                    module_api::info!("too many VPN routes, some are not imported");
                    break;
                }
                let KeyRef::Raw(raw) = tab.t.key(d) else { continue };
                let Some((rd, p)) = vpn_key_split(vf, raw) else { continue };
                let own = PID_EXPORT + x as u32;
                let mut list = vec![];
                for b in Self::candidates(tab, d, |b| b.peer == LOCAL && b.path_id & !(0x3f << NTH) == own) {
                    let tab = self.insts[j].tabs[vf as usize].as_ref().unwrap();
                    let from = if b.peer == LOCAL { tab.origin.get(&(d, b.path_id)).copied() } else { Some((b.attr, b.peer)) };
                    if let Some(a) = self.import_vpn(x, vf, p, rd, &b, from, &l, &map, by_name) {
                        list.push(Copied { attrs: a, from });
                    }
                }
                dbg_log!(debug::LEAK_TO, "vpn: {p} from vpn to {}: {} paths", self.vname(x), list.len());
                self.place_copies(x, f, p.key().as_ref(), PID_IMPORT + d, list);
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn import_vpn(&self, x: usize, vf: Family, p: Prefix, rd: RouteDist, b: &Path, from: Option<(AttrId, PeerId)>, l: &Leak, map: &Option<String>, by_name: bool) -> Option<Attrs> {
        let f = unicast_of(vf);
        let mut a = self.store.get(b.attr).attrs.clone();
        let named = b.peer == LOCAL && l.vrfs.contains(&(b.path_id & !(0x3f << NTH)));
        if !named && !a.route_targets().any(|t| l.import.contains(&t)) {
            return None;
        }
        let me = &self.insts[x].conf;
        // The VRF's AS where it differs, which helps to find loops.
        let mut asn_before = None;
        if b.peer == LOCAL {
            // Hairpin through this router: no label, original next hop.
            if let Some((o, _)) = from {
                let o = &self.store.get(o).attrs;
                a.nexthop = o.nexthop;
                a.scope = o.scope;
            }
            a.label = 0;
            a.set_other(0xc0, attr::PREFIX_SID, None);
            a.flags &= !(attr::F_SELF | attr::F_OWN_SID);
            let src = PID_EXPORT..PID_EXPORT + self.insts.len() as u32;
            let base = b.path_id & !(0x3f << NTH);
            if src.contains(&base) {
                let asn = self.insts[(base - PID_EXPORT) as usize].conf.asn;
                asn_before = (asn != me.asn).then_some(asn);
            }
        } else if a.has_community(attr::C_ACCEPT_OWN) {
            // A route of ours that a reflector sent back with other targets.
            let source = (0..self.insts.len()).find(|&i| self.vpn_conf(i, f).rd == Some(rd));
            if source == Some(x) {
                return None;
            }
            if let Some(s) = source {
                a.scope = s as u16;
                a.nexthop = if f == Family::V4Unicast { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
                a.label = 0;
            }
            a.set_communities(a.communities().filter(|c| *c != attr::C_ACCEPT_OWN).collect());
        }
        let peer = |id: PeerId| self.peers[id as usize].as_ref();
        let allowed = from.filter(|o| o.1 != LOCAL).and_then(|o| {
            let p = peer(o.1)?;
            p.af(if b.peer == LOCAL { p.fam(f) } else { vf })?.allowas_in
        });
        if aspath::count(&a.as_path, me.asn) > allowed.unwrap_or(0) as usize {
            return None;
        }
        if by_name {
            let rest: Vec<u8> = a.ecomm.chunks_exact(8).filter(|c| c[1] != 2).flatten().copied().collect();
            a.ecomm = Blob::new(&rest);
        }
        a.weight = 0;
        if let Some(m) = map {
            let mut c = self.copy_ctx(f, p.key().as_ref(), from.map_or(LOCAL, |o| o.1), &a, me.asn);
            c.source_vrf = self.vrf_name(a.scope);
            let ok = self.conf.policies.run(m, &mut a, &mut c);
            dbg_log!(debug::VPN_MAP, "vpn: route-map {m} for {p}: {}", if ok { "permit" } else { "deny" });
            if !ok {
                return None;
            }
            if c.nh_mode == crate::policy::NhMode::Explicit {
                a.edit_extra(|x| x.chosen_nh = true);
            }
            if c.accept_gre {
                a.flags |= attr::F_GRE;
            }
        }
        if let Some(asn) = asn_before {
            a.as_path = Blob::new(&aspath::prepend(&a.as_path, asn, 1, aspath::SEQ));
        }
        Some(a)
    }

    /// May packets with a label be sent to this next hop?
    pub(super) fn label_path(&self, n: &Nh, from: PeerId, gre: bool) -> bool {
        if self.rib.is_none() || n.labeled {
            return true;
        }
        let Some(i) = self.ifaces.get(&n.ifindex) else { return false };
        let single_hop = self.peers[from as usize].as_ref().is_some_and(|p| {
            p.kind == PeerKind::Ebgp && p.conf.ebgp_multihop.is_none() && !p.conf.disable_connected_check && !self.insts[p.inst].conf.no_connected_check
        });
        single_hop && self.conf.mpls_forwarding.contains(&i.name) || gre && matches!(i.kind.as_str(), "gre" | "gretap" | "ip6gre" | "ip6gretap")
    }

    /// Allocate and install the labels of all exporting VRFs.
    pub(super) fn sync_vrf_labels(&mut self) {
        let mut changed = false;
        for i in 0..self.insts.len() {
            for (k, f) in UNICAST.into_iter().enumerate() {
                let old = self.insts[i].vpn_label[k];
                let v = self.vpn_conf(i, f);
                let want = if self.exports_vpn(i, f) && !(v.per_nexthop && v.label == VpnLabel::None) { v.label } else { VpnLabel::None };
                let label = match (want, old) {
                    (VpnLabel::None, _) => None,
                    (VpnLabel::Fixed(l), _) => Some((l, false)),
                    (VpnLabel::Auto, Some(o)) if o.auto => Some((o.label, true)),
                    (VpnLabel::Auto, _) => self.take_label().map(|l| (l, true)),
                };
                let (vrf, installed) = (self.insts[i].vrf, self.insts[i].vrf_ready);
                let new = label.map(|(label, auto)| VrfLabel { label, auto, vrf, installed });
                if new == old {
                    continue;
                }
                changed = true;
                dbg_log!(debug::VPN_LABEL, "vpn: label for {} of {}: {:?}", f.name(), self.vname(i), new.map(|l| l.label));
                self.insts[i].vpn_label[k] = new;
                if let Some(o) = old.filter(|o| new.is_none_or(|n| n.label != o.label)) {
                    if o.ordinary() {
                        self.set_label(o.label, None);
                    }
                    if o.auto {
                        self.give_label(o.label);
                    } else if let (Some(r), true) = (&self.rib, o.ordinary()) {
                        let _ = r.release_labels(o.label, 1);
                    }
                }
                if let Some(n) = new.filter(VrfLabel::ordinary) {
                    if let (Some(r), false) = (self.rib.clone(), n.auto || old.is_some_and(|o| o.label == n.label)) {
                        self.reserve(&*r, n.label, 1);
                    }
                    self.set_label(n.label, n.installed.then_some(LabelAction::PopToVrf(n.vrf)));
                }
            }
        }
        self.send_labels();
        // Routes that wait for a label of their next hop.
        let waiting = self.vpn.per_nexthop.values().any(|l| l.is_none());
        if waiting {
            self.vpn.per_nexthop.retain(|_, l| l.is_some());
        }
        if (changed || waiting) && !self.vpn.sig.is_empty() {
            self.vpn.sig.push('!');
            self.sync_leaks();
        }
    }

    /// A VPN route was selected: does its label have to be exchanged when it is
    /// passed on with our next hop?
    pub(super) fn switch_label(&mut self, f: Family, tab: &mut Tab, d: DestId) {
        if self.conf.mpls_switching.is_empty() {
            return;
        }
        let Some(b) = tab.t.best(d).filter(|b| b.peer != LOCAL) else { return };
        let e = self.store.get(b.attr);
        let (nh, label) = (e.attrs.nexthop, e.attrs.label);
        if label >> 4 <= rib_api::Labels::IMPLICIT_NULL || attr::srv6_service(&e.attrs).is_some() {
            return;
        }
        let Some(n) = self.nhs.list.get(e.nh as usize).filter(|n| n.ok) else { return };
        if !self.ifaces.get(&n.ifindex).is_some_and(|i| self.conf.mpls_switching.contains(&i.name)) {
            return;
        }
        if matches!(self.vpn.switched.get(&(nh, label)), Some(Some(_))) {
            return;
        }
        let new = self.take_label();
        self.vpn.switched.insert((nh, label), new);
        match new {
            Some(l) => self.set_label(l, Some(Self::exchange(nh, label))),
            None => self.labels.wait(self.default_inst().unwrap_or(0), f, d),
        }
        for g in &mut tab.groups {
            g.mark_force(d);
        }
    }

    /// Give back labels that no route uses any more.
    pub(super) fn sweep_labels(&mut self) {
        let now = Instant::now();
        if self.vpn.per_nexthop.is_empty() && self.vpn.switched.is_empty() || self.vpn.sweep.is_some_and(|t| now < t) {
            return;
        }
        self.vpn.sweep = Some(now + Duration::from_secs(60));
        let mut used: HashSet<u32> = HashSet::new();
        let mut swapped: HashSet<(IpAddr, u32)> = HashSet::new();
        if let Some(j) = self.default_inst().filter(|_| !self.conf.mpls_switching.is_empty() || !self.vpn.per_nexthop.is_empty()) {
            for tab in [Family::V4Vpn, Family::V6Vpn].into_iter().filter_map(|f| self.insts[j].tabs[f as usize].as_ref()) {
                for p in tab.t.iter().flat_map(|d| tab.t.paths(d)) {
                    let a = &self.store.get(p.attr).attrs;
                    if p.peer == LOCAL {
                        used.insert(a.label >> 4);
                    } else if !self.conf.mpls_switching.is_empty() {
                        swapped.insert((a.nexthop, a.label));
                    }
                }
            }
        }
        let mut free = vec![];
        self.vpn.per_nexthop.retain(|_, l| l.is_none_or(|l| used.contains(&l) || {
            free.push(l);
            false
        }));
        self.vpn.switched.retain(|k, l| swapped.contains(k) || {
            free.extend(*l);
            false
        });
        for l in free {
            self.set_label(l, None);
            self.give_label(l);
        }
        self.send_labels();
    }

    /// Rebuild all leaked routes when the leaking configuration changed.
    pub(super) fn sync_leaks(&mut self) {
        let mut sig = String::new();
        for i in &self.insts {
            for f in UNICAST {
                sig.push_str(&format!("{:?}{:?}{:?}", i.conf.vrf, i.conf.af[f as usize].vpn, i.conf.af[vpn_of(f) as usize].vpn_networks));
            }
            sig.push_str(&format!("{}{:?}", i.router_id, i.vpn_label));
        }
        for i in 0..self.insts.len() {
            sig.push_str(&format!("{}{:?}", self.srv6_only(i), UNICAST.map(|f| self.vpn_sid(i, f))));
        }
        let vpn_used = self.insts.iter().any(|i| UNICAST.iter().any(|f| {
            i.conf.af[*f as usize].vpn != Default::default() || !i.conf.af[vpn_of(*f) as usize].vpn_networks.is_empty()
        }));
        if vpn_used {
            sig.push_str(&self.conf.policy_text);
        }
        if sig == self.vpn.sig {
            return;
        }
        self.vpn.sig = sig;
        for (k, vf) in [Family::V4Vpn, Family::V6Vpn].into_iter().enumerate() {
            let w = (0..self.insts.len()).filter(|&x| self.imports(&self.insts[x], vf)).flat_map(|x| self.leak_conf(x, vf).import).collect();
            let was = std::mem::replace(&mut self.vpn.wanted[k], w);
            // Routes that were thrown away may be needed now.
            if self.vpn.wanted[k].difference(&was).next().is_some() {
                let ids: Vec<PeerId> = self.live_peers().filter(|p| p.active(vf) && self.insts[p.inst].conf.af[vf as usize].drop_unwanted).map(|p| p.id).collect();
                for id in ids {
                    self.soft_in(id, vf);
                }
            }
        }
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
                self.vpn_networks(j, f);
                if let Some(t) = self.insts[j].tabs[f as usize].as_ref() {
                    let all: Vec<_> = t.t.iter().collect();
                    self.leak_import(j, f, &all);
                }
            }
        }
        self.mark();
    }

    /// `network P rd RD label N` of the VPN families.
    fn vpn_networks(&mut self, j: usize, f: Family) {
        for n in self.insts[j].conf.af[f as usize].vpn_networks.clone() {
            let Some((mut a, _)) = self.local_attrs(j, f, n.prefix, Attrs { origin: 0, ..Default::default() }, &n.route_map, "system", None) else { continue };
            a.label = labels::field(n.label);
            a.scope = j as u16;
            self.place_copies(j, f, vpn_key(n.rd, &n.prefix).as_ref(), PID_VPN_NETWORK, vec![Copied { attrs: a, from: None }]);
        }
    }
}
