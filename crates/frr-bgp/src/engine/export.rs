//! Update groups: export policy, Adj-RIB-Out and building of UPDATEs.
//!
//! Neighbours with the same export behaviour form a group. A group stores 8
//! bytes per advertised route (which attribute set was advertised, learned
//! from whom) and builds each UPDATE once. Only next-hop-self differs
//! between members; sessions patch it while writing.

use super::*;
use crate::debug::{self, dbg_log};
use crate::blob::Blob;
use crate::config::AddPathTx;
use crate::policy::{BwStyle, Match, NhMode, PeerNames, Policies, RmCtx};
use crate::wire::attr::EncodeCtx;
use crate::wire::nlri;
use crate::wire::open::Role;
use crate::columns::Column;
use crate::wire::{aspath, update};

/// Adj-RIB-Out entry; `attr` 0 = not advertised.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default, Hash)]
pub struct Entry {
    pub attr: AttrId,
    pub src: PeerId,
}

/// Who gets a run of messages.
#[derive(Clone, Copy, PartialEq, Eq, Debug, PartialOrd, Ord)]
enum To {
    All,
    Except(PeerId),
    Only(PeerId),
}

pub struct Member {
    pub id: PeerId,
    /// Bytes that replace the next hop placeholder for this session.
    pub patch: Arc<[u8]>,
    /// Announcements that wait for the neighbour are void when this is set.
    pub(super) stop: Arc<AtomicBool>,
}

/// Everything export depends on. Equal `key` = same group.
#[derive(Clone)]
pub struct Params {
    /// As negotiated; the table is that of `fam.table()`.
    pub fam: Family,
    pub key: String,
    pub pol: Arc<Policies>,
    kind: PeerKind,
    af: PeerAf,
    /// AS prepended towards eBGP peers, and the real one if both are sent.
    local_as: u32,
    also_as: Option<u32>,
    remote_as: u32,
    names: Option<Arc<PeerNames>>,
    oad: bool,
    aigp: bool,
    bw_style: BwStyle,
    /// Send next hop characteristics, with this address as our next hop.
    nhc: Option<IpAddr>,
    max_med: Option<u32>,
    rtt: u32,
    paths_limit: usize,
    role: Option<Role>,
    enc: EncodeCtx,
    max: usize,
    addpath: bool,
    /// Length of the self next hop: 4, 16 or 32.
    nh_len: usize,
    enhe: bool,
    llgr: bool,
    /// Subnet shared with the neighbours (third-party next hops are kept).
    lan: Option<Prefix>,
    orf: Option<crate::policy::PrefixList>,
    loop_check: bool,
    interval: Duration,
    /// ebgp-requires-policy is on and there is no outbound policy.
    closed: bool,
    client_to_client: bool,
    rr_outbound_policy: bool,
    graceful_shutdown: bool,
    reject_as_sets: bool,
}

impl Params {
    pub(super) fn max_message(&self) -> usize {
        self.max
    }
    /// Does the neighbour want segments with unicast routes?
    pub fn srv6(&self) -> bool {
        self.af.encap_srv6 || self.af.encap_srv6_relax
    }
}

pub struct Group {
    pub p: Params,
    /// Parameters the current Adj-RIB-Out was built with, if they changed.
    prev: Option<Params>,
    pub members: Vec<Member>,
    pub out: Vec<Entry>,
    /// Add-path: advertised (tx id, entry) per destination.
    pub multi: HashMap<DestId, Vec<(u32, Entry)>>,
    dirty: Vec<DestId>,
    bits: Vec<u64>,
    full: bool,
    eor: Vec<PeerId>,
    pub(super) next: Option<Instant>,
    pub(super) paused: Option<Instant>,
    default_attr: Option<AttrId>,
    default_version: u64,
    default_next: Option<Instant>,
    cond_ok: bool,
    cond_version: u64,
    pub advertised: usize,
    /// Destinations to send although the selected path stayed the same.
    pub(super) force: HashSet<DestId>,
    pub(super) force_all: bool,
    /// It was logged that a route cannot be sent.
    long: AtomicBool,
    /// No other group has the same.
    pub(super) since: Instant,
}

/// An update group for another process, which finds out itself what its members have in common.
#[derive(Serialize, Deserialize)]
pub(super) struct GroupState {
    /// The family of the table is that of the record.
    pub fam: Family,
    pub members: Vec<PeerId>,
    pub eor: Vec<PeerId>,
    dirty: Column,
    force: Column,
    full: bool,
    force_all: bool,
    /// What was sent does not follow from the rules of today.
    moved: bool,
    #[serde(with = "handover::maybe_time")]
    next: Option<Instant>,
    #[serde(with = "handover::maybe_time")]
    paused: Option<Instant>,
    default_attr: AttrId,
    default_version: u64,
    #[serde(with = "handover::maybe_time")]
    default_next: Option<Instant>,
    cond_ok: bool,
    cond_version: u64,
    #[serde(with = "handover::time")]
    since: Instant,
    /// A slow neighbour that was taken out of another group.
    alone: bool,
}

/// What a part of the destinations was advertised with: the Adj-RIB-Out.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Sent {
    /// With add-path the destination and transmit id of every entry; otherwise there is one for
    /// each destination from this one on.
    first: DestId,
    dest: Column,
    tx: Column,
    attr: Column,
    src: Column,
}

impl Sent {
    fn put(&mut self, e: Entry) {
        self.attr.u32(e.attr);
        self.src.u16(e.src);
    }
    fn entries(&self) -> impl Iterator<Item = Entry> + '_ {
        self.attr.u32s().zip(self.src.u16s()).map(|(attr, src)| Entry { attr, src })
    }
}

impl To {
    fn includes(self, id: PeerId) -> bool {
        match self {
            To::All => true,
            To::Except(x) => x != id,
            To::Only(x) => x == id,
        }
    }
}

impl Group {
    /// Destinations with a change that was not sent yet.
    pub(super) fn waiting(&self) -> usize {
        self.bits.iter().map(|b| b.count_ones() as usize).sum()
    }
    pub(super) fn sends_default(&self) -> bool {
        self.default_attr.is_some()
    }
    /// Are the routes of the advertise map sent?
    pub(super) fn condition_holds(&self) -> bool {
        self.cond_ok
    }
    fn new(p: Params) -> Group {
        // Hold back until the condition has been looked at.
        let cond_ok = p.af.advertise.is_none();
        Group {
            p,
            prev: None,
            members: vec![],
            out: vec![],
            multi: HashMap::new(),
            dirty: vec![],
            bits: vec![],
            full: true,
            eor: vec![],
            next: None,
            paused: None,
            default_attr: None,
            default_version: u64::MAX,
            default_next: None,
            cond_ok,
            cond_version: u64::MAX,
            advertised: 0,
            force: HashSet::new(),
            force_all: false,
            long: false.into(),
            since: Instant::now(),
        }
    }

    /// `now`: whether its members have the parameters of the group.
    pub(super) fn state(&self, now: bool) -> GroupState {
        GroupState {
            fam: self.p.fam,
            members: self.members.iter().map(|m| m.id).collect(),
            eor: self.eor.clone(),
            dirty: if self.full { Column::default() } else { self.dirty.iter().copied().collect() },
            force: self.force.iter().copied().collect::<BTreeSet<_>>().into_iter().collect(),
            full: self.full,
            force_all: self.force_all,
            moved: !now || self.prev.is_some(),
            next: self.next,
            paused: self.paused,
            default_attr: self.default_attr.unwrap_or(0),
            default_version: self.default_version,
            default_next: self.default_next,
            cond_ok: self.cond_ok,
            cond_version: self.cond_version,
            since: self.since,
            alone: self.p.key.ends_with(&self.slow_key()),
        }
    }

    fn slow_key(&self) -> String {
        format!("slow{}", self.members.first().map_or(0, |m| m.id))
    }

    /// What was sent, in parts of about `n`.
    pub(super) fn sent(&self, n: usize) -> impl Iterator<Item = Sent> + '_ {
        let mut multi: Vec<DestId> = self.multi.keys().copied().collect();
        multi.sort_unstable();
        let one = self.out.chunks(n).enumerate().map(move |(k, part)| {
            let mut s = Sent { first: (k * n) as DestId, ..Default::default() };
            part.iter().for_each(|e| s.put(*e));
            s
        });
        let many = (0..multi.len()).step_by(n).map(move |k| {
            let mut s = Sent::default();
            for d in &multi[k..multi.len().min(k + n)] {
                for (tx, e) in &self.multi[d] {
                    s.dest.u32(*d);
                    s.tx.u32(*tx);
                    s.put(*e);
                }
            }
            s
        });
        one.chain(many)
    }

    /// The reverse of `state`, for members with the same parameters.
    fn restore(p: Params, members: Vec<Member>, s: &GroupState) -> Group {
        let mut g = Group::new(p);
        g.eor = s.eor.iter().copied().filter(|id| members.iter().any(|m| m.id == *id)).collect();
        g.members = members;
        if s.alone {
            g.p.key.push_str(&g.slow_key());
        }
        g.full = false;
        s.dirty.u32s().for_each(|d| g.mark(d));
        g.force = s.force.u32s().collect();
        g.full = s.full;
        g.force_all = s.force_all;
        if s.moved {
            g.mark_all();
        }
        (g.next, g.paused, g.default_next, g.since) = (s.next, s.paused, s.default_next, s.since);
        g.default_attr = Some(s.default_attr).filter(|a| *a != 0);
        (g.default_version, g.cond_ok, g.cond_version) = (s.default_version, s.cond_ok, s.cond_version);
        g
    }

    /// The reverse of `sent`.
    pub(super) fn restore_sent(&mut self, s: &Sent) {
        if !self.p.addpath {
            self.out.resize(s.first as usize, Entry::default());
            self.out.extend(s.entries());
            self.advertised += s.attr.u32s().filter(|a| *a != 0).count();
            return;
        }
        for ((d, tx), e) in s.dest.u32s().zip(s.tx.u32s()).zip(s.entries()) {
            self.multi.entry(d).or_default().push((tx, e));
            self.advertised += 1;
        }
    }

    /// Are all its destinations below this one?
    pub(super) fn fits(&self, slots: u32) -> bool {
        self.out.len() <= slots as usize && self.multi.keys().chain(&self.dirty).chain(&self.force).all(|d| *d < slots)
    }

    /// The attributes that it holds, once for each reference.
    pub(super) fn held(&self) -> impl Iterator<Item = AttrId> + '_ {
        let sent = self.out.iter().chain(self.multi.values().flatten().map(|x| &x.1)).map(|e| e.attr);
        sent.chain(self.default_attr).filter(|a| *a != 0)
    }

    #[inline]
    pub(super) fn mark(&mut self, d: DestId) {
        if self.full {
            return;
        }
        let (w, b) = (d as usize / 64, 1u64 << (d % 64));
        if w >= self.bits.len() {
            self.bits.resize(w + 1 + w / 8, 0);
        }
        if self.bits[w] & b == 0 {
            self.bits[w] |= b;
            self.dirty.push(d);
        }
    }
    /// Something besides the best path changed that is part of the message.
    pub(super) fn mark_force(&mut self, d: DestId) {
        self.mark(d);
        self.force.insert(d);
    }
    pub(super) fn mark_all(&mut self) {
        self.full = true;
        self.force_all = true;
        self.dirty.clear();
    }
    /// Rules have changed. What was announced by the old ones and has not left yet must not
    /// leave any more, and what they allowed has to be withdrawn without delay.
    fn start_over(&mut self, peers: &[Option<Peer>]) {
        self.next = None;
        self.default_next = None;
        for m in &mut self.members {
            let sess = peers[m.id as usize].as_ref().and_then(|p| p.sess.as_ref());
            if sess.is_some_and(|s| s.out.queued.load(Relaxed) > 0) {
                std::mem::take(&mut m.stop).store(true, Relaxed);
                self.full = true;
                self.force_all = true;
                self.dirty.clear();
            }
        }
    }
    pub(super) fn uses_rpki(&self) -> bool {
        let map = |m: &String| self.p.pol.uses(m, &|m| matches!(m, Match::Rpki(_)));
        self.p.af.send_ecomm_rpki || self.p.af.rmap_out.as_ref().is_some_and(map)
    }
    pub(super) fn unsuppresses(&self) -> bool {
        self.p.af.unsuppress.is_some()
    }
    pub(super) fn all_paths(&self) -> bool {
        self.p.addpath
    }
    pub(super) fn pending(&self) -> bool {
        self.full || !self.dirty.is_empty()
    }
    fn is_marked(&self, d: DestId) -> bool {
        self.bits.get(d as usize / 64).is_some_and(|w| w >> (d % 64) & 1 == 1)
    }
    fn holds(&self, d: DestId) -> bool {
        self.out.get(d as usize).is_some_and(|e| e.attr != 0) || self.multi.contains_key(&d)
    }
    fn has(&self, id: PeerId) -> bool {
        self.members.iter().any(|m| m.id == id)
    }
    pub fn memory(&self) -> usize {
        self.out.capacity() * 8
            + self.bits.capacity() * 8
            + self.dirty.capacity() * 4
            + self.multi.values().map(|v| 48 + v.capacity() * 12).sum::<usize>()
    }
    /// Entries advertised for a destination.
    pub fn entries(&self, d: DestId) -> Vec<(u32, Entry)> {
        if self.p.addpath {
            return self.multi.get(&d).cloned().unwrap_or_default();
        }
        self.out.get(d as usize).filter(|e| e.attr != 0).map(|e| (0, *e)).into_iter().collect()
    }
}

/// Read-only view of the engine used while groups are flushed in parallel.
pub struct View<'a> {
    pub fam: Family,
    pub index: usize,
    pub inst: &'a Inst,
    pub store: &'a AttrStore,
    pub peers: &'a [Option<Peer>],
    pub nhs: &'a [Nh],
    pub t: &'a Table,
    pub aggs: &'a [local::Agg],
    pub labels: Option<&'a labels::PerPrefix>,
    pub vrps: &'a crate::rpki::Vrps,
    pub insts: &'a [Inst],
    pub switched: &'a HashMap<(IpAddr, u32), Option<u32>>,
    pub origins: &'a HashMap<(DestId, u32), (AttrId, PeerId)>,
    pub srv6: &'a [Option<srv6::UnicastSid>; 2],
    pub tx_ids: &'a TxIds,
}

fn unicast_table(f: Family) -> bool {
    matches!(f, Family::V4Unicast | Family::V6Unicast)
}

impl View<'_> {
    fn src_kind(&self, src: PeerId) -> Option<PeerKind> {
        if src == LOCAL {
            return None;
        }
        self.peers[src as usize].as_ref().map(|p| p.kind)
    }

    /// Does the result of `export` depend on the prefix?
    fn per_prefix(&self, g: &Group, p: &Params) -> bool {
        let a = &p.af;
        a.plist_out.is_some()
            || a.dlist_out.is_some()
            || p.orf.is_some()
            || a.rmap_out.as_ref().is_some_and(|m| p.pol.per_prefix(m))
            || a.unsuppress.is_some()
            || a.advertise.is_some()
            || g.default_attr.is_some()
            || self.aggs.iter().any(|a| a.active && (a.conf.summary_only || a.conf.suppress_map.is_some()))
            || self.inst.conf.suppress_fib_pending
            || p.nhc.is_some()
            || unicast_table(self.fam) && p.srv6()
            || p.fam != self.fam
            || a.send_ecomm_rpki
            || a.accept_own
            || self.inst.saw_bandwidth && self.multipath()
    }

    fn multipath(&self) -> bool {
        let (e, i) = self.inst.conf.af[self.fam as usize].paths();
        e > 1 || i > 1
    }

    /// The selected paths, best first.
    fn chosen(&self, d: DestId) -> impl Iterator<Item = &Path> {
        self.t.best(d).into_iter().chain(self.t.paths(d).iter().filter(|p| p.flags & P_MULTIPATH != 0))
    }

    /// Sum of the link bandwidths, number of selected paths, and whether all
    /// of them have a bandwidth.
    fn cumulative(&self, d: DestId) -> (u64, u16, bool) {
        let (mut sum, mut n, mut all) = (0u64, 0, true);
        for p in self.chosen(d) {
            let int = self.peers[p.peer as usize].as_ref().is_some_and(|p| p.conf.no_ieee_bw);
            let bw = attr::bandwidth(&self.store.get(p.attr).attrs, int);
            sum = sum.saturating_add(bw.unwrap_or(0));
            all &= bw.is_some();
            n += 1;
        }
        (sum, n, all)
    }

    /// Policy context for a route sent to a group.
    pub(super) fn rm_ctx(&self, p: &Params, d: DestId, e: Entry, a: &Attrs) -> RmCtx {
        let conf = &self.inst.conf;
        let ent = self.store.get(e.attr);
        let nh = self.nhs.get(ent.nh as usize);
        let (sum, n, _) = if self.multipath() { self.cumulative(d) } else { (0, 1, false) };
        let mut c = RmCtx {
            peer: p.names.clone(),
            src_peer: self.peers[e.src as usize].as_ref().map(|p| p.names.clone()),
            ebgp: p.kind == PeerKind::Ebgp,
            asn: conf.asn,
            local_as: p.local_as,
            rtt: p.rtt,
            multipath: (sum, n),
            reference_bw: conf.reference_bw,
            bw_style: p.bw_style,
            source_vrf: self.insts.get(a.scope as usize).map(|i| i.conf.vrf.as_deref().unwrap_or("default").into()),
            interface: self.peers[e.src as usize].as_ref().and_then(|p| p.iface.clone()),
            no_default_pref: e.src != LOCAL || self.t.best(d).is_some_and(|p| p.path_id == PID_AGGREGATE),
            igp_metric: nh.map_or(0, |n| n.metric),
            ..Default::default()
        };
        c.set_key(self.fam, self.t.key(d));
        c.rpki = c.prefix.map_or(0, |q| self.vrps.validate(&q, aspath::origin_as(&a.as_path)));
        if e.src == LOCAL {
            // Routes by `network` and aggregates are BGP's own.
            c.proto = self.t.best(d).filter(|p| p.path_id == PID_REDIST).map(|_| local::proto_name(self.inst, c.prefix));
        }
        c
    }

    /// Outbound attributes of a route towards a group, or `None` if it must
    /// not be advertised. An unspecified next hop stands for "self".
    pub fn export(&self, g: &Group, p: &Params, d: DestId, e: Entry) -> Option<Attrs> {
        let fam = self.fam;
        let ent = self.store.get(e.attr);
        let a = &ent.attrs;
        let af = &p.af;
        let conf = &self.inst.conf;
        let key = self.t.key(d);
        let src = self.src_kind(e.src);
        if g.default_attr == Some(e.attr) && e.src == LOCAL {
            // default-originate: only its own route map applies, and it is a policy by
            // itself in the sense of RFC 8212.
            let mut a = a.clone();
            if p.graceful_shutdown {
                a.set_communities(a.communities().chain([attr::C_GSHUT]).collect());
                a.local_pref = 0;
            }
            if p.kind == PeerKind::Ebgp {
                self.ebgp_path(p, &mut a, None);
            }
            a.nexthop = self_nh(p.nh_len);
            if p.nh_len == 32 {
                a.edit_extra(|x| x.nh_ll = Some([0; 16]));
            }
            if p.fam != fam {
                a.label = labels::field(labels::explicit_null(fam));
            }
            return Some(a);
        }
        if p.closed || e.src != LOCAL && src.is_none() {
            return None;
        }
        // The order from here on is that of FRR. Everything that looks at attributes the
        // route map can change comes after it, or else before it where FRR has it so.
        // Between two route server clients nothing is changed or held back.
        let transparent = af.rs_client
            && self.peers.get(e.src as usize).and_then(|x| x.as_ref()).and_then(|x| x.af(x.fam(fam))).is_some_and(|x| x.rs_client);
        // Well-known communities.
        let ebgp = p.kind == PeerKind::Ebgp;
        // Neighbours in our administrative domain get what stays inside an AS.
        let outside = ebgp && !p.oad;
        if !a.comm.is_empty() {
            for c in a.communities() {
                match c {
                    attr::C_NO_ADVERTISE if !transparent => return None,
                    attr::C_NO_EXPORT if outside && !transparent => return None,
                    attr::C_LOCAL_AS if (outside || p.kind == PeerKind::Confed) && !transparent => return None,
                    _ => {}
                }
            }
        }
        if conf.suppress_fib_pending
            && e.src != LOCAL
            && matches!(fam, Family::V4Unicast | Family::V6Unicast)
            && self.t.dest(d).flags & D_INSTALLED == 0
        {
            return None;
        }
        // iBGP split horizon and route reflection.
        let mut reflect = false;
        if src == Some(PeerKind::Ibgp) && p.kind == PeerKind::Ibgp {
            let from_client = self.peers[e.src as usize].as_ref().and_then(|x| x.af(x.fam(fam))).is_some_and(|x| x.rr_client);
            if !from_client && !af.rr_client || from_client && af.rr_client && !p.client_to_client {
                return None;
            }
            reflect = true;
        }
        // RFC 9234 egress.
        let unicast = unicast_table(fam);
        if ebgp && unicast && a.x().otc.is_some() && matches!(p.role, Some(Role::Customer | Role::Peer | Role::RsClient)) {
            return None;
        }
        if p.loop_check && aspath::count(&a.as_path, p.remote_as) > 0 {
            return None;
        }
        // Routes hidden by an aggregate need the unsuppress map, which then
        // takes the place of the outbound route map.
        let mut map = af.rmap_out.as_ref();
        let prefix = key.prefix(fam);
        if prefix.is_some_and(|q| self.aggs.iter().any(|x| x.suppresses(&q, a, &p.pol))) {
            map = Some(af.unsuppress.as_ref()?);
        }
        if p.orf.as_ref().is_some_and(|l| !prefix.is_some_and(|q| l.permits(&q))) || !p.pol.key_permitted([&af.dlist_out, &af.plist_out], prefix) {
            return None;
        }
        if let Some(l) = &af.flist_out {
            if !p.pol.as_path_permitted(l, a) {
                return None;
            }
        }
        let mut o = a.clone();
        // While the condition holds, what the advertise map permits goes out as that map
        // leaves it, and the outbound route map is not asked.
        if let Some(adv) = &af.advertise {
            let mut c = self.rm_ctx(p, d, e, a);
            c.peer = c.src_peer.take();
            if p.pol.run(&adv.map, &mut o, &mut c) {
                if !g.cond_ok {
                    return None;
                }
                map = None;
            } else {
                o = a.clone();
            }
        }
        o.weight = 0;
        o.flags &= !(attr::F_SELF | attr::F_GRE | attr::F_OWN_SID);
        if outside {
            if o.has(attr::F_MED) && e.src != LOCAL && !transparent && !af.med_unchanged {
                o.flags &= !attr::F_MED;
                o.med = 0;
            }
        } else {
            o.flags |= attr::F_LOCAL_PREF;
        }
        // Next hop.
        let evpn = fam == Family::Evpn;
        let unspecified = o.nexthop.is_unspecified();
        let third_party = p.lan.is_some_and(|l| l.contains_addr(o.nexthop));
        // Next hops of leaked routes live in another VRF.
        let foreign = matches!(fam, Family::V4Unicast | Family::V6Unicast) && a.scope as usize != self.index && !a.x().chosen_nh;
        let mut own = unspecified
            || a.has(attr::F_SELF)
            || foreign
            || !transparent
                && !af.nh_unchanged
                && if af.nh_self || af.nh_self_force { !reflect || af.nh_self_force } else { ebgp && !third_party && !evpn };
        // Route map.
        let mut bw_set = false;
        if let Some(m) = map {
            // A reflector filters, but does not change what it reflects, unless allowed to.
            let mut kept = (reflect && !p.rr_outbound_policy).then(|| o.clone());
            let mut c = self.rm_ctx(p, d, e, a);
            if !p.pol.run(m, kept.as_mut().unwrap_or(&mut o), &mut c) {
                return None;
            }
            if kept.is_none() {
                bw_set = c.bw_set;
                match c.nh_mode {
                    NhMode::Default => {}
                    NhMode::Explicit => own = false,
                    NhMode::PeerAddress => own = true,
                    NhMode::Unchanged => own = unspecified,
                }
            }
        }
        // The route map may have added these.
        if af.soo.is_some_and(|s| o.ecomm.chunks_exact(8).any(|c| c == s)) {
            return None;
        }
        // RFC 9494: only to peers that understand it.
        if !p.llgr && o.has_community(attr::C_LLGR_STALE) {
            return None;
        }
        // A next hop the peer cannot parse is replaced as well, and one that
        // is not valid beyond its link.
        if !own && (fam == Family::V4Unicast && o.nexthop.is_ipv6() && !p.enhe || scope::is_link_local(o.nexthop)) {
            own = true;
        }
        if own {
            o.nexthop = self_nh(p.nh_len);
            let ll = (p.nh_len == 32).then_some([0u8; 16]);
            if o.x().nh_ll != ll {
                o.edit_extra(|x| x.nh_ll = ll);
            }
        } else if let Some(l) = o.x().nh_ll {
            let keep = third_party || af.nh_local_unchanged;
            let bare = match scope::bare(IpAddr::V6(l.into())) {
                IpAddr::V6(l) => l.octets(),
                _ => l,
            };
            if !keep || bare != l {
                o.edit_extra(|x| x.nh_ll = keep.then_some(bare));
            }
        }
        // AS path.
        if ebgp {
            self.replace_as(p, &mut o, af);
        }
        if p.reject_as_sets && aspath::has_set(&o.as_path) {
            // RFC 9774: advertise a consistent brief aggregate instead.
            if e.src == LOCAL && aspath::count(&o.as_path, p.remote_as) > 0 {
                return None;
            }
            o.as_path = Blob::new(&aspath::drop_sets(&o.as_path));
            o.flags |= attr::F_ATOMIC;
        }
        if ebgp {
            self.ebgp_path(p, &mut o, Some(af));
            if unicast && o.x().otc.is_none() && matches!(p.role, Some(Role::Provider | Role::Peer | Role::RsServer)) {
                let asn = p.local_as;
                o.edit_extra(|x| x.otc = Some(asn));
            }
            let x = o.x();
            if x.originator.is_some() || !x.cluster.is_empty() {
                o.edit_extra(|x| {
                    x.originator = None;
                    x.cluster = Blob::EMPTY;
                });
            }
        } else if p.kind == PeerKind::Confed {
            o.as_path = Blob::new(&aspath::prepend(&o.as_path, conf.asn, 1, aspath::CONFED_SEQ));
        } else if reflect {
            let from = self.peers[e.src as usize].as_ref().expect("live source").remote_id;
            let cid = conf.cluster_id.unwrap_or(self.inst.router_id.octets());
            o.edit_extra(|x| {
                x.originator.get_or_insert(from);
                x.cluster = Blob::new(&[&cid[..], &x.cluster].concat());
            });
        }
        if let Some(m) = o.x().aigp {
            // The metric to our own next hop starts here.
            let new = match (p.aigp, own) {
                (false, _) => None,
                (true, false) => Some(m),
                (true, true) => Some(m.saturating_add(self.nhs.get(ent.nh as usize).map_or(0, |n| n.metric) as u64)),
            };
            if new != Some(m) {
                o.edit_extra(|x| x.aigp = new);
            }
        }
        if af.send_ecomm_rpki && !outside && p.kind != PeerKind::Confed {
            let state = key.prefix(fam).map_or(0, |q| self.vrps.validate(&q, aspath::origin_as(&a.as_path)));
            if state != crate::rpki::NOT_CHECKED {
                let mut v: Vec<u8> = o.ecomm.chunks_exact(8).filter(|c| c[..2] != [0x43, 0]).flatten().copied().collect();
                v.extend_from_slice(&[0x43, 0, 0, 0, 0, 0, 0, state - 1]);
                o.ecomm = attr::canon_list(&v, 8);
            }
        }
        if own && !bw_set && self.inst.saw_bandwidth && self.multipath() && conf.bandwidth != crate::config::Bandwidth::Ignore {
            let (sum, n, all) = self.cumulative(d);
            if sum > 0 && n > 1 && (all || conf.bandwidth != crate::config::Bandwidth::All) {
                attr::set_bandwidth(&mut o, conf.asn, sum, false, p.bw_style);
            }
        }
        let from_outside = self.peers[e.src as usize].as_ref().is_some_and(|x| x.kind == PeerKind::Ebgp && !x.conf.oad);
        if outside && from_outside {
            // Non-transitive extended communities do not cross our AS.
            let strip = |b: &Blob, n: usize| {
                b.chunks_exact(n).any(|c| c[0] & 0x40 != 0).then(|| b.chunks_exact(n).filter(|c| c[0] & 0x40 == 0).collect::<Vec<_>>().concat())
            };
            if let Some(v) = strip(&o.ecomm, 8) {
                o.ecomm = Blob::new(&v);
            }
            if let Some(v) = o.other(attr::IPV6_EXT_COMMUNITIES).and_then(|b| strip(b, 20)) {
                o.set_other(0xc0, attr::IPV6_EXT_COMMUNITIES, (!v.is_empty()).then_some(&v[..]));
            }
        }
        if p.nhc.is_some() || o.other(attr::NHC).is_some() {
            let v = p.nhc.and_then(|me| self.characteristics(d, if own { me } else { o.nexthop }, a));
            o.set_other(0xc0, attr::NHC, v.as_deref());
        }
        if let Some(m) = p.max_med {
            o.med = m;
            o.flags |= attr::F_MED;
        }
        if p.graceful_shutdown {
            if outside {
                let mut c: Vec<u32> = o.communities().collect();
                c.push(attr::C_GSHUT);
                o.set_communities(c);
            } else {
                o.local_pref = 0;
            }
        }
        if af.no_send_comm {
            o.comm = Blob::EMPTY;
        }
        if af.no_send_ecomm {
            o.ecomm = Blob::EMPTY;
        }
        if af.no_send_lcomm {
            o.lcomm = Blob::EMPTY;
        }
        if fam.vpn() && !af.encap_allows(attr::srv6_service(a).is_some()) {
            return None;
        }
        if unicast && (p.srv6() || a.other(attr::PREFIX_SID).is_some()) {
            // Segments go only to those who want them, a label index only
            // along with labels.
            let index = attr::label_index(a).filter(|_| p.fam != fam);
            let service = if p.srv6() { self.segment(p, d, e, a) } else { None };
            if af.encap_srv6 && service.is_none() {
                return None;
            }
            o.set_other(0xc0, attr::PREFIX_SID, service.as_deref());
            if let Some(x) = index {
                attr::set_label_index(&mut o, x);
            }
        }
        if p.fam != fam {
            // Our own label, unless the next hop stays that of the source.
            let theirs = reflect && !af.nh_self_force || af.nh_unchanged;
            o.label = if theirs { a.label } else { self.labels?.get(self.t, self.store, d)? };
            if o.label == 0 {
                return None;
            }
        } else if fam.vpn() {
            // Leaked only between our own VRFs.
            if a.label == 0 {
                return None;
            }
            if own && e.src != LOCAL {
                if let Some(l) = self.switched.get(&(a.nexthop, a.label)) {
                    o.label = labels::field((*l)?);
                }
            }
        } else {
            o.label = 0;
        }
        // Local-only values must not split otherwise equal updates.
        o.scope = 0;
        let x = o.x();
        if (x.tag, x.table, x.color, x.distance, x.chosen_nh) != (0, 0, 0, 0, false) {
            o.edit_extra(|x| (x.tag, x.table, x.color, x.distance, x.chosen_nh) = (0, 0, 0, 0, false));
        }
        if outside {
            o.local_pref = 0;
            o.flags &= !attr::F_LOCAL_PREF;
        }
        Some(o)
    }

    /// The segment for a unicast route: the one received, or else ours.
    fn segment(&self, p: &Params, d: DestId, e: Entry, a: &Attrs) -> Option<Vec<u8>> {
        if let Some((t, v)) = attr::srv6_service(a) {
            return Some([&[t][..], &(v.len() as u16).to_be_bytes(), v].concat());
        }
        let s = self.srv6[(self.fam == Family::V6Unicast) as usize].as_ref().filter(|_| self.inst.conf.vrf.is_none())?;
        if let Some(m) = &s.route_map {
            let mut c = self.rm_ctx(p, d, e, a);
            if !p.pol.run(m, &mut a.clone(), &mut c) {
                return None;
            }
        }
        Some(s.tlv.clone())
    }

    /// Next hop dependent characteristics: the neighbours behind us, plus what
    /// we received ourselves (draft-ietf-idr-entropy-label, -nnhn).
    fn characteristics(&self, d: DestId, nh: IpAddr, a: &Attrs) -> Option<Vec<u8>> {
        let ids: Vec<[u8; 4]> = self.chosen(d).filter_map(|p| Some(self.peers[p.peer as usize].as_ref()?.remote_id)).collect();
        let old = a.other(attr::NHC);
        if ids.len() < 2 && old.is_none() {
            return None;
        }
        let (afi, safi) = self.fam.afi_safi();
        let mut v = afi.to_be_bytes().to_vec();
        v.push(safi);
        match nh {
            IpAddr::V4(n) => {
                v.push(4);
                v.extend_from_slice(&n.octets());
            }
            IpAddr::V6(n) => {
                v.push(16);
                v.extend_from_slice(&n.octets());
            }
        }
        let mut tlv = |code: u16, b: &[u8]| {
            v.extend_from_slice(&code.to_be_bytes());
            v.extend_from_slice(&(b.len() as u16).to_be_bytes());
            v.extend_from_slice(b);
        };
        if ids.len() > 1 {
            tlv(attr::NHC_NNHN, &[&self.inst.router_id.octets()[..], &ids.concat()].concat());
        }
        for (code, b) in old.iter().flat_map(|o| attr::nhc_tlvs(o)) {
            if code != attr::NHC_NNHN || ids.len() < 2 {
                tlv(code, b);
            }
        }
        Some(v)
    }

    /// `remove-private-AS` and `as-override`.
    fn replace_as(&self, p: &Params, o: &mut Attrs, af: &PeerAf) {
        if af.remove_private || af.as_override {
            let mut path = aspath::strip_confed(&o.as_path);
            if af.remove_private && (af.remove_private_all || aspath::all_asns(&path).all(aspath::is_private)) {
                path = aspath::map(&path, |x| {
                    if !aspath::is_private(x) || x == p.remote_as {
                        Some(x)
                    } else if af.remove_private_replace {
                        Some(p.local_as)
                    } else {
                        None
                    }
                });
            }
            if af.as_override {
                path = aspath::map(&path, |x| Some(if x == p.remote_as { p.local_as } else { x }));
            }
            o.as_path = Blob::new(&path);
        }
    }

    fn ebgp_path(&self, p: &Params, o: &mut Attrs, af: Option<&PeerAf>) {
        let mut path = aspath::strip_confed(&o.as_path);
        if let Some(af) = af {
            if af.rs_client || af.as_unchanged && !path.is_empty() {
                o.as_path = Blob::new(&path);
                return;
            }
        }
        if let Some(real) = p.also_as {
            path = aspath::prepend(&path, real, 1, aspath::SEQ);
        }
        o.as_path = Blob::new(&aspath::prepend(&path, p.local_as, 1, aspath::SEQ));
    }

    fn usable(&self, p: &Path) -> bool {
        p.flags & (P_FILTERED | P_DAMPED | P_INFEASIBLE) == 0
            && (p.peer == LOCAL || {
                let n = self.store.get(p.attr).nh;
                self.nhs.get(n as usize).is_none_or(|n| n.ok)
            })
    }

    /// Paths to advertise with add-path, as (tx id, entry).
    fn tx_paths(&self, mode: AddPathTx, d: DestId) -> Vec<(u32, Entry)> {
        let all: Vec<Path> = self.t.paths(d).iter().filter(|p| self.usable(p)).copied().collect();
        let best = self.t.best(d).copied();
        let keep: Vec<Path> = match mode {
            AddPathTx::None => best.into_iter().collect(),
            AddPathTx::All => all,
            AddPathTx::BestPerAs | AddPathTx::BestSelected(_) => {
                let peers = |p: PeerId| self.peers[p as usize].as_ref().map_or(decision::LOCAL_PEER, |p| p.info());
                let nh = |_: &Path, e: &crate::store::Entry, _: PeerId| (true, self.nhs.get(e.nh as usize).map_or(0, |n| n.metric));
                let origin = |p: &Path| self.origins.get(&(d, p.path_id)).copied();
                let distance = |p: &Path| match self.store.get(p.attr).attrs.x().distance {
                    0 if self.src_kind(p.peer) == Some(PeerKind::Ebgp) => 20,
                    0 => 200,
                    n => n,
                };
                let cx = decision::Ctx {
                    conf: &self.inst.conf,
                    store: self.store,
                    peers: &peers,
                    nexthop: &nh,
                    origin: &origin,
                    distance: &distance,
                    equal_cluster: false,
                    mac: (self.fam == Family::Evpn).then_some(&|a: &Attrs| evpn::rank(a, &|_| false)),
                };
                let mut left = all;
                let mut out: Vec<Path> = vec![];
                let mut m = vec![];
                let limit = if let AddPathTx::BestSelected(n) = mode { n as usize } else { usize::MAX };
                while out.len() < limit {
                    let Some(i) = decision::select(&cx, &left, None, (1, 1), &mut m).best else { break };
                    let p = left.swap_remove(i);
                    if mode == AddPathTx::BestPerAs {
                        let asn = self.store.get(p.attr).neighbor_as;
                        left.retain(|x| self.store.get(x.attr).neighbor_as != asn);
                    }
                    out.push(p);
                }
                if let Some(b) = best {
                    if !out.iter().any(|p| (p.peer, p.path_id) == (b.peer, b.path_id)) {
                        out.push(b);
                    }
                }
                out
            }
        };
        keep.iter().map(|p| (self.tx_ids.get(p.peer, p.path_id), Entry { attr: p.attr, src: p.peer })).collect()
    }
}

/// Add-path transmit ids: unique per source path and stable.
#[derive(Default)]
pub struct TxIds(std::sync::Mutex<Ids>);

/// Those that do not follow from the source path itself.
#[derive(Default)]
struct Ids {
    ids: HashMap<(PeerId, u32), u32>,
    /// Never used, counted from [`TX_IDS`].
    next: u32,
    free: Vec<u32>,
    /// Look for unused ones when there are more than this.
    limit: usize,
}

const TX_IDS: u32 = 0xf000_0000;

/// Does a path get its id from the path itself?
fn plain_id(peer: PeerId, path_id: u32) -> Option<u32> {
    (path_id < 0x1_0000 && peer < 0xf000).then_some((peer as u32) << 16 | path_id)
}

impl TxIds {
    fn ids(&self) -> std::sync::MutexGuard<'_, Ids> {
        self.0.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn get(&self, peer: PeerId, path_id: u32) -> u32 {
        if let Some(n) = plain_id(peer, path_id) {
            return n;
        }
        let Ids { ids, next, free, .. } = &mut *self.ids();
        *ids.entry((peer, path_id)).or_insert_with(|| free.pop().unwrap_or_else(|| {
            *next += 1;
            TX_IDS + *next - 1
        }))
    }

    pub(super) fn all(&self) -> Vec<(PeerId, u32, u32)> {
        let mut v: Vec<_> = self.ids().ids.iter().map(|((p, i), t)| (*p, *i, *t)).collect();
        v.sort_unstable();
        v
    }

    pub(super) fn restore(&self, all: Vec<(PeerId, u32, u32)>) {
        let next = all.iter().map(|x| x.2.saturating_sub(TX_IDS) + 1).max().unwrap_or(0);
        let used: HashSet<u32> = all.iter().map(|x| x.2).collect();
        let free = (0..next).map(|n| TX_IDS + n).filter(|n| !used.contains(n)).collect();
        *self.ids() = Ids { ids: all.into_iter().map(|(p, i, t)| ((p, i), t)).collect(), next, free, limit: 0 };
    }
}

impl Engine {
    /// Forget transmit ids of paths that do not exist any more. Neighbours choose the ids of
    /// their paths, and can always choose new ones.
    pub(super) fn sweep_tx_ids(&self) {
        let mut m = self.tx_ids.ids();
        if m.ids.len() <= m.limit.max(1024) {
            return;
        }
        let mut used = HashSet::new();
        for t in self.insts.iter().flat_map(|i| i.tabs.iter().flatten()) {
            for d in 0..t.t.slots() as u32 {
                used.extend(t.t.paths(d).iter().filter(|p| plain_id(p.peer, p.path_id).is_none()).filter_map(|p| m.ids.get(&(p.peer, p.path_id))));
            }
            // The neighbours know these.
            used.extend(t.groups.iter().flat_map(|g| g.multi.values().flatten()).map(|x| x.0).filter(|n| *n >= TX_IDS));
        }
        let Ids { ids, free, limit, .. } = &mut *m;
        ids.retain(|_, n| used.contains(n) || {
            free.push(*n);
            false
        });
        *limit = 2 * ids.len();
    }
}

fn self_nh(len: usize) -> IpAddr {
    if len == 4 { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) }
}

struct Item {
    /// Index into the outgoing attribute sets; `u32::MAX` = withdraw.
    set: u32,
    label: u32,
    to: To,
    d: DestId,
    tx: u32,
}

const WITHDRAW: u32 = u32::MAX;
/// Size at which packed messages are handed to the sessions.
const CHUNK: usize = 256 << 10;

/// Distinct outgoing attribute sets of one flush.
#[derive(Default)]
struct OutSets {
    sets: Vec<Attrs>,
    index: hashbrown::HashTable<u32>,
}

impl OutSets {
    /// Index and label: routes that differ only in the label share messages.
    fn add(&mut self, mut a: Attrs) -> (u32, u32) {
        let label = std::mem::take(&mut a.label);
        (self.find(a), label)
    }

    fn find(&mut self, a: Attrs) -> u32 {
        let h = crate::store::hash_of(&a);
        if let Some(i) = self.index.find(h, |&i| self.sets[i as usize] == a) {
            return *i;
        }
        self.sets.push(a);
        let i = self.sets.len() as u32 - 1;
        let sets = &self.sets;
        self.index.insert_unique(h, i, |&i| crate::store::hash_of(&sets[i as usize]));
        i
    }
}

impl Group {
    /// Evaluate dirty destinations and send the difference. Returns
    /// references to release.
    fn flush(&mut self, v: &View) -> Vec<AttrId> {
        let full = std::mem::take(&mut self.full);
        let mut dirty = std::mem::take(&mut self.dirty);
        if full {
            self.bits.clear();
            dirty = (0..v.t.slots() as u32)
                .filter(|&d| v.t.used(d) && (v.t.dest(d).best != NO_BEST || self.holds(d) || self.default_attr.is_some()))
                .collect();
        } else {
            for &d in &dirty {
                self.bits[d as usize / 64] &= !(1u64 << (d % 64));
            }
        }
        let prev = self.prev.take();
        let per_prefix = v.per_prefix(self, &self.p) || prev.as_ref().is_some_and(|p| v.per_prefix(self, p));
        // Whether a route is suppressed can change while the route does not.
        let again = prev.is_some() || per_prefix;
        let force = std::mem::take(&mut self.force);
        let force_all = std::mem::take(&mut self.force_all);
        let mut drop_refs = vec![];
        let mut items: Vec<Item> = Vec::with_capacity(dirty.len());
        let mut sets = OutSets::default();
        let solo = if self.members.len() == 1 { Some(self.members[0].id) } else { None };

        // (new, old, destination, tx id), ordered by attributes so that each
        // set is evaluated once.
        let mut work: Vec<(Entry, Entry, DestId, u32)> = Vec::with_capacity(dirty.len());
        let default_key = |d: DestId| v.t.key(d).prefix(v.fam).is_some_and(|p| p.len == 0);
        if self.p.addpath {
            for d in dirty {
                let mut new = v.tx_paths(self.p.af.addpath_tx, d);
                new.truncate(self.p.paths_limit);
                if let (Some(a), true) = (self.default_attr, default_key(d)) {
                    new = vec![(1, Entry { attr: a, src: LOCAL })];
                }
                if let Some(s) = solo {
                    new.retain(|x| x.1.src != s);
                }
                let old = self.multi.get(&d).cloned().unwrap_or_default();
                for (id, e) in &new {
                    let o = old.iter().find(|x| x.0 == *id).map_or(Entry::default(), |x| x.1);
                    if o != *e || again || force_all || force.contains(&d) {
                        work.push((*e, o, d, *id));
                    }
                }
                for (id, o) in old {
                    if !new.iter().any(|x| x.0 == id) {
                        work.push((Entry::default(), o, d, id));
                    }
                }
            }
        } else {
            if self.out.len() < v.t.slots() {
                self.out.resize(v.t.slots(), Entry::default());
            }
            for d in dirty {
                let mut new = v.t.best(d).map_or(Entry::default(), |b| Entry { attr: b.attr, src: b.peer });
                if let Some(a) = self.default_attr {
                    if default_key(d) {
                        new = Entry { attr: a, src: LOCAL };
                    }
                }
                if solo.is_some_and(|s| s == new.src) {
                    new = Entry::default();
                }
                let old = self.out[d as usize];
                if new != old || (again || force_all || force.contains(&d)) && new.attr != 0 {
                    work.push((new, old, d, 0));
                }
            }
        }
        work.sort_unstable_by_key(|w| ((w.0.attr as u64) << 16 | w.0.src as u64, w.2));

        let suppress = v.inst.conf.suppress_duplicates || prev.is_some();
        let mut memo: (Entry, Option<(u32, u32)>) = (Entry::default(), None);
        let mut old_memo: HashMap<Entry, Option<(u32, u32)>> = HashMap::new();
        for (new, old, d, tx) in work {
            let set = if new.attr == 0 {
                None
            } else if !per_prefix && memo.0 == new {
                memo.1
            } else {
                let s = v.export(self, &self.p, d, new).map(|a| sets.add(a));
                memo = (new, s);
                s
            };
            let had = old.attr != 0;
            let room = had || self.p.af.max_prefix_out.is_none_or(|n| self.advertised < n as usize);
            let Some(set) = set.filter(|_| room) else {
                if had {
                    // The source never had it.
                    let to = if self.has(old.src) { To::Except(old.src) } else { To::All };
                    items.push(Item { set: WITHDRAW, label: 0, to, d, tx });
                    drop_refs.push(old.attr);
                    self.store_entry(d, tx, Entry::default());
                }
                continue;
            };
            let same = !force_all && !force.contains(&d) && (new == old && prev.is_none() || had && suppress && self.default_attr != Some(new.attr) && {
                let q = prev.as_ref().unwrap_or(&self.p);
                let o = if per_prefix {
                    v.export(self, q, d, old).map(|a| sets.add(a))
                } else {
                    *old_memo.entry(old).or_insert_with(|| v.export(self, q, d, old).map(|a| sets.add(a)))
                };
                o == Some(set)
            });
            let new_in = self.has(new.src);
            if same {
                if old.src != new.src {
                    if had && self.has(old.src) {
                        items.push(Item { set: set.0, label: set.1, to: To::Only(old.src), d, tx });
                    }
                    if new_in {
                        items.push(Item { set: WITHDRAW, label: 0, to: To::Only(new.src), d, tx });
                    }
                }
            } else {
                items.push(Item { set: set.0, label: set.1, to: if new_in { To::Except(new.src) } else { To::All }, d, tx });
                if new_in && had && old.src != new.src {
                    items.push(Item { set: WITHDRAW, label: 0, to: To::Only(new.src), d, tx });
                }
            }
            if old != new {
                v.store.retain(new.attr, 1);
                if had {
                    drop_refs.push(old.attr);
                }
                self.store_entry(d, tx, new);
            }
        }
        self.emit(v, items, &sets.sets);
        for id in std::mem::take(&mut self.eor) {
            if let Some(s) = v.peers[id as usize].as_ref().and_then(|p| p.sess.as_ref()) {
                if !v.inst.conf.gr_no_eor {
                    s.out.send(Out::Own(end_of_rib(self.p.fam)));
                }
            }
        }
        drop_refs
    }

    fn store_entry(&mut self, d: DestId, tx: u32, e: Entry) {
        if !self.p.addpath {
            let was = std::mem::replace(&mut self.out[d as usize], e);
            self.advertised += (e.attr != 0) as usize;
            self.advertised -= (was.attr != 0) as usize;
            return;
        }
        let l = self.multi.entry(d).or_default();
        let n = l.len();
        l.retain(|x| x.0 != tx);
        self.advertised -= n - l.len();
        if e.attr != 0 {
            l.push((tx, e));
            self.advertised += 1;
        }
        if l.is_empty() {
            self.multi.remove(&d);
        }
    }

    /// Pack items into messages and queue them.
    fn emit(&self, v: &View, mut items: Vec<Item>, sets: &[Attrs]) {
        // Withdrawals first; they are the largest set index otherwise.
        items.sort_unstable_by_key(|i| (i.to, i.set.wrapping_add(1), i.d));
        let mut pk = Packed::default();
        let mut i = 0;
        while i < items.len() {
            let (to, set) = (items[i].to, items[i].set);
            let n = items[i..].iter().take_while(|x| x.to == to && x.set == set).count();
            let run = &items[i..i + n];
            i += n;
            let addpath = self.p.addpath;
            let tx = |x: &Item| addpath.then_some(x.tx);
            let fam = self.p.fam;
            let gone = |x: &Item, o: &mut Vec<u8>| nlri::encode(fam, v.t.key(x.d), tx(x), 0x800000, None, o);
            // Not possible to announce; the neighbour must not keep what it had instead.
            let mut long = Packed::default();
            if set == WITHDRAW {
                update::build_withdraw(self.p.fam, self.p.max, run, gone, &mut pk);
            } else {
                let a = &sets[set as usize];
                let raw = (!a.x().nlri.is_empty()).then(|| &a.x().nlri[..]);
                let own = a.nexthop.is_unspecified();
                let w = |x: &Item, o: &mut Vec<u8>| nlri::encode(self.p.fam, v.t.key(x.d), tx(x), x.label, raw, o);
                let left: Vec<&Item> = update::build_announce(a, self.p.fam, self.p.enc, self.p.max, own, run, w, &mut pk).into_iter().map(|i| &run[i]).collect();
                update::build_withdraw(self.p.fam, self.p.max, &left, |x, o| gone(x, o), &mut long);
                if let Some(x) = left.first().filter(|_| !self.long.swap(true, Relaxed)) {
                    let to = self.members.iter().find(|m| to.includes(m.id)).and_then(|m| v.peers[m.id as usize].as_ref()).map(|p| p.name()).unwrap_or_default();
                    module_api::warn!("{to}: {} is not sent: its attributes are too long for a message of {} octets", v.t.key(x.d).display(self.p.fam), self.p.max);
                }
            }
            if debug::on(debug::UPDATE_OUT) {
                self.log_sent(v, to, run, (set != WITHDRAW).then(|| &sets[set as usize]));
            }
            let last = i == items.len() || items[i].to != to;
            // Withdrawals must arrive even if the rest does not.
            let ends = last || set == WITHDRAW && items[i].set != WITHDRAW;
            if pk.data.len() >= CHUNK || ends {
                self.deliver(v, to, std::mem::take(&mut pk), set != WITHDRAW);
            }
            self.deliver(v, to, long, false);
        }
    }

    /// `debug bgp updates out`
    fn log_sent(&self, v: &View, to: To, run: &[Item], a: Option<&Attrs>) {
        let f = self.p.fam;
        for m in self.members.iter().filter(|m| to.includes(m.id)) {
            let Some(name) = v.peers[m.id as usize].as_ref().map(|p| p.name()).filter(|n| debug::peer(debug::UPDATE_OUT, n)) else { continue };
            let list = debug::list(debug::UPDATE_OUT, &name);
            for x in run {
                let k = v.t.key(x.d);
                let p = k.prefix(f);
                let wanted = p.is_none_or(|p| debug::update_prefix(&p));
                let listed = list.as_ref().is_none_or(|l| p.is_some_and(|p| self.p.pol.prefix_lists.get(&(p.addr.is_ipv6(), l.clone())).is_some_and(|l| l.permits(&p))));
                if wanted && listed {
                    match a {
                        Some(a) => module_api::debug!("{name} send UPDATE {} {} nexthop {}, path {}", k.display(f), f.name(), a.nexthop, aspath::to_string(&a.as_path)),
                        None => module_api::debug!("{name} send UPDATE {} {} -- unreachable", k.display(f), f.name()),
                    }
                }
            }
        }
    }

    fn deliver(&self, v: &View, to: To, pk: Packed, routes: bool) {
        if pk.data.is_empty() {
            return;
        }
        let pk = Arc::new(pk);
        for m in &self.members {
            if !to.includes(m.id) {
                continue;
            }
            if let Some(s) = v.peers[m.id as usize].as_ref().and_then(|p| p.sess.as_ref()) {
                s.out.send(Out::Shared(pk.clone(), m.patch.clone(), routes.then(|| m.stop.clone())));
            }
        }
    }

    /// Send the whole current Adj-RIB-Out to one member.
    fn replay(&self, v: &View, id: PeerId) {
        let mut work: Vec<(Entry, DestId, u32)> = vec![];
        if self.p.addpath {
            for (d, l) in &self.multi {
                work.extend(l.iter().map(|(t, e)| (*e, *d, *t)));
            }
        } else {
            work.extend(self.out.iter().enumerate().filter(|x| x.1.attr != 0).map(|(d, e)| (*e, d as u32, 0)));
        }
        work.retain(|w| w.0.src != id);
        work.sort_unstable_by_key(|w| ((w.0.attr as u64) << 16 | w.0.src as u64, w.1));
        let p = self.prev.as_ref().unwrap_or(&self.p);
        let per_prefix = v.per_prefix(self, p);
        let mut sets = OutSets::default();
        let mut memo: (Entry, Option<(u32, u32)>) = (Entry::default(), None);
        let mut items = Vec::with_capacity(work.len());
        for (e, d, tx) in work {
            if per_prefix || memo.0 != e {
                memo = (e, v.export(self, p, d, e).map(|a| sets.add(a)));
            }
            if let Some(set) = memo.1 {
                items.push(Item { set: set.0, label: set.1, to: To::Only(id), d, tx });
            }
        }
        self.emit(v, items, &sets.sets);
    }
}

impl Engine {
    fn params(&self, id: PeerId, f: Family) -> Option<(Params, Arc<[u8]>)> {
        let p = self.peer(id);
        let s = p.sess.as_ref()?;
        let af = p.af(f)?;
        let inst = &self.insts[p.inst];
        let conf = &inst.conf;
        let ebgp = p.kind == PeerKind::Ebgp;
        let enhe = s.neg.enhe.contains(&f) || f == Family::V4Unicast && s.local.is_ipv6() && s.neg.enhe.contains(&Family::V4Unicast);
        let patch = self.self_nexthop(s, f, enhe);
        let iface = self.session_iface(s);
        let lan = iface
            .and_then(|i| i.addrs.iter().find(|a| a.addr == s.local.ip()))
            .and_then(|a| Prefix::new(a.addr, a.len))
            .filter(|n| n.contains_addr(s.remote.ip()) && ebgp && !matches!(f, Family::Evpn | Family::LinkState) && !f.flowspec());
        // Keep only settings that influence export.
        let mut out_af = af.clone();
        out_af.rmap_in = None;
        out_af.plist_in = None;
        out_af.flist_in = None;
        out_af.dlist_in = None;
        out_af.soft_reconfig = false;
        out_af.any_flow = false;
        out_af.max_prefix = None;
        out_af.weight = None;
        out_af.allowas_in = None;
        out_af.allowas_origin = false;
        out_af.allowas_map = None;
        out_af.addpath_limit = 0;
        out_af.no_addpath_rx = false;
        out_af.damp = None;
        let (local_as, also_as) = match p.local_as(conf) {
            Some(l) if ebgp => (l.asn, (!l.replace_as && l.asn != conf.public_as()).then_some(conf.public_as())),
            _ => (conf.public_as(), None),
        };
        // An AS_SET is only built for aggregates, which must not go to the
        // neighbours they were made from.
        let sets = conf.reject_as_sets && conf.af[f.table() as usize].aggregates.iter().any(|a| a.as_set);
        let needs_as = af.as_override || af.remove_private || p.conf.as_loop_detection || sets;
        let peer_match = |m: &Match| matches!(m, Match::Peer(_) | Match::PeerName(_) | Match::RouteSource(..));
        let maps = [&af.rmap_out, &af.unsuppress];
        let uses_peer = maps.into_iter().flatten().any(|m| self.conf.policies.uses(m, &peer_match));
        let uses_rtt = maps.into_iter().flatten().any(|m| self.conf.policies.uses_rtt(m));
        let own_nh = match patch.len() {
            4 => IpAddr::V4(<[u8; 4]>::try_from(&patch[..]).unwrap().into()),
            _ => IpAddr::V6(<[u8; 16]>::try_from(&patch[..16]).unwrap().into()),
        };
        let orf = p.orf[f as usize].clone();
        let mut q = Params {
            fam: f,
            key: String::new(),
            pol: self.conf.policies.clone(),
            kind: p.kind,
            closed: ebgp && !p.conf.oad && conf.ebgp_requires_policy && !af.has_out_policy(),
            af: out_af,
            local_as,
            also_as,
            remote_as: if needs_as { p.remote_as } else { 0 },
            names: uses_peer.then(|| p.names.clone()),
            oad: p.conf.oad,
            aigp: p.conf.aigp || p.conf.oad || !ebgp,
            bw_style: BwStyle { extended: p.conf.ext_link_bw, integer: p.conf.no_ieee_bw },
            nhc: p.conf.send_nhc.then_some(own_nh),
            max_med: conf.max_med.or(conf.max_med_startup.filter(|_| inst.max_med_until.is_some()).map(|m| m.1)),
            rtt: if uses_rtt { p.stats.rtt.load(Relaxed) } else { 0 },
            paths_limit: s.neg.paths_limit.iter().find(|x| x.0 == f).map_or(usize::MAX, |x| x.1 as usize),
            role: p.conf.role.filter(|_| ebgp),
            enc: EncodeCtx { as4: s.neg.as4, ibgp: !ebgp || p.conf.oad },
            max: if s.neg.ext_msg { wire::MAX_EXT_MSG } else { wire::MAX_MSG },
            addpath: s.neg.addpath_tx.contains(&f) && af.addpath_tx != AddPathTx::None,
            nh_len: patch.len(),
            enhe,
            llgr: s.neg.llgr.iter().any(|x| x.0 == f),
            lan,
            loop_check: p.conf.as_loop_detection,
            interval: Duration::from_secs(p.conf.adv_interval as u64),
            orf,
            client_to_client: conf.client_to_client,
            rr_outbound_policy: conf.rr_outbound_policy,
            graceful_shutdown: conf.graceful_shutdown || p.conf.graceful_shutdown,
            reject_as_sets: conf.reject_as_sets,
        };
        // The peer may expect path ids even if we advertise only the best path.
        q.addpath = s.neg.addpath_tx.contains(&f);
        let solo = p.conf.solo || q.orf.is_some();
        q.key = format!(
            "{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}{:?}",
            q.fam, q.kind, q.af, q.local_as, q.also_as, q.remote_as, q.names, q.role, q.enc, q.max, q.addpath, q.nh_len, q.enhe,
            q.llgr, q.lan, q.loop_check, q.interval, q.closed,
            (q.client_to_client, q.rr_outbound_policy, q.graceful_shutdown, q.reject_as_sets, q.oad, q.aigp, q.bw_style, q.nhc, q.max_med, q.rtt, q.paths_limit),
            solo.then_some((id, &q.orf))
        );
        Some((q, patch))
    }

    /// Do the members of a group still belong together, and is it what they get?
    pub(super) fn group_is_current(&self, g: &Group) -> bool {
        g.members.iter().all(|m| self.params(m.id, g.p.fam).is_some_and(|(q, patch)| patch == m.patch && g.p.key.strip_prefix(&q.key).is_some_and(|x| x.is_empty() || x == g.slow_key())))
    }

    /// Update groups as another process had them. There can be more than before if this
    /// version tells more neighbours apart.
    pub(super) fn restore_group(&self, s: &GroupState) -> Result<Vec<Group>, String> {
        let mut parts: Vec<(Params, Vec<Member>)> = vec![];
        for id in &s.members {
            let known = self.peers.get(*id as usize).is_some_and(|p| p.is_some());
            let (q, patch) = known.then(|| self.params(*id, s.fam)).flatten().ok_or_else(|| format!("neighbour {id} has no session for {}", s.fam.name()))?;
            let m = Member { id: *id, patch, stop: Default::default() };
            match parts.iter_mut().find(|x| x.0.key == q.key) {
                Some(x) => x.1.push(m),
                None => parts.push((q, vec![m])),
            }
        }
        let one = |(i, (q, members))| {
            let mut g = Group::restore(q, members, s);
            // No two have the same beginning: a command that shows one of them knows it by that.
            g.since += Duration::from_nanos(i as u64);
            g
        };
        Ok(parts.into_iter().enumerate().map(one).collect())
    }

    /// Our next hop towards a session, as encoded.
    fn self_nexthop(&self, s: &Session, f: Family, enhe: bool) -> Arc<[u8]> {
        let me = s.local.ip();
        let on: Vec<IpAddr> = self
            .session_iface(s)
            .map(|i| i.addrs.iter().map(|a| a.addr).filter(|a| !a.is_loopback()).collect())
            .unwrap_or_default();
        let is_ll = |a: &Ipv6Addr| a.segments()[0] & 0xffc0 == 0xfe80;
        let v6 = || -> Vec<u8> {
            let global = match me {
                IpAddr::V6(a) if !is_ll(&a) => Some(a),
                _ => on.iter().find_map(|a| if let IpAddr::V6(a) = a { (!is_ll(a)).then_some(*a) } else { None }),
            };
            let ll = match me {
                IpAddr::V6(a) if is_ll(&a) => Some(a),
                _ => on.iter().find_map(|a| if let IpAddr::V6(a) = a { is_ll(a).then_some(*a) } else { None }),
            };
            let shared = s.remote.is_ipv6();
            match (global, ll.filter(|_| shared), me) {
                (Some(g), Some(l), _) => [g.octets(), l.octets()].concat(),
                (Some(g), None, _) => g.octets().to_vec(),
                // RFC draft: alone if the neighbour understands it.
                (None, Some(l), _) if s.neg.link_local => l.octets().to_vec(),
                (None, Some(l), _) => [l.octets(), l.octets()].concat(),
                (None, None, IpAddr::V4(a)) => a.to_ipv6_mapped().octets().to_vec(),
                (None, None, IpAddr::V6(a)) => a.octets().to_vec(),
            }
        };
        let vpn_or_v4 = f.afi_safi().0 != 2;
        match me {
            IpAddr::V4(a) if vpn_or_v4 => a.octets().to_vec().into(),
            IpAddr::V6(_) if vpn_or_v4 && !enhe && f != Family::Evpn => on
                .iter()
                .find_map(|a| if let IpAddr::V4(a) = a { Some(a.octets().to_vec()) } else { None })
                .unwrap_or_else(|| self.insts[0].router_id.octets().to_vec())
                .into(),
            _ => {
                let mut b = v6();
                if f.vpn() || f == Family::Evpn {
                    b.truncate(16);
                }
                b.into()
            }
        }
    }

    pub(super) fn join_group(&mut self, id: PeerId, f: Family) {
        let Some((q, patch)) = self.params(id, f) else { return };
        let inst = self.peer(id).inst;
        let def = self.default_originate(id, f);
        let t = f.table() as usize;
        let mut tab = self.insts[inst].tabs[t].take().expect("table exists");
        let m = Member { id, patch, stop: Default::default() };
        match tab.groups.iter().position(|g| g.p.key == q.key && g.prev.is_none()) {
            Some(i) => {
                if let Some(a) = def {
                    self.release(a, 1);
                }
                tab.groups[i].members.push(m);
                // Also if all are to be looked at: only what has changed since is sent then.
                tab.groups[i].replay(&self.view(inst, f.table(), &tab), id);
                let g = &mut tab.groups[i];
                // The routes of the only member until now are not in `out`.
                if g.full || g.members.len() == 2 {
                    g.full = true;
                    g.dirty.clear();
                    g.eor.push(id);
                } else {
                    self.send_eor(id, f);
                }
            }
            None => {
                let mut g = Group::new(q);
                g.members.push(m);
                g.eor.push(id);
                g.default_attr = def;
                dbg_log!(debug::GROUPS, "create update group for {}, {}", f.name(), self.peer(id).name());
                tab.groups.push(g);
            }
        }
        self.insts[inst].tabs[t] = Some(tab);
    }

    pub(super) fn view<'a>(&'a self, inst: usize, fam: Family, tab: &'a Tab) -> View<'a> {
        View { fam, index: inst, inst: &self.insts[inst], store: &self.store, peers: &self.peers, nhs: &self.nhs.list, t: &tab.t, aggs: &tab.aggs, labels: tab.labels.as_ref(), vrps: self.vrps(inst), insts: &self.insts, switched: &self.vpn.switched, origins: &tab.origin, srv6: &self.srv6.unicast, tx_ids: &self.tx_ids }
    }

    pub(super) fn leave_groups(&mut self, id: PeerId, f: Family) {
        let inst = self.peer(id).inst;
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_mut() else { return };
        let mut dead = vec![];
        tab.groups.retain_mut(|g| {
            g.members.retain(|m| m.id != id);
            g.eor.retain(|x| *x != id);
            if !g.members.is_empty() {
                return true;
            }
            dead.push(std::mem::replace(g, Group::new(g.p.clone())));
            false
        });
        if dead.iter().any(|g| g.default_attr.is_some()) {
            // Perhaps there only for the default route that was made for this group.
            let zero = if f.afi_safi().0 == 1 { IpAddr::V4(Ipv4Addr::UNSPECIFIED) } else { IpAddr::V6(Ipv6Addr::UNSPECIFIED) };
            let d = Prefix::new(zero, 0).and_then(|z| tab.t.find(z.key().as_ref()));
            tab.reap.extend(d);
        }
        for g in dead {
            self.release_group(g);
        }
    }

    fn release_group(&mut self, g: Group) {
        for e in &g.out {
            if e.attr != 0 {
                self.release(e.attr, 1);
            }
        }
        for (_, e) in g.multi.values().flatten() {
            self.release(e.attr, 1);
        }
        if let Some(a) = g.default_attr {
            self.release(a, 1);
        }
    }

    /// Route refresh: advertise everything to one neighbour again.
    pub(super) fn resend(&mut self, id: PeerId, f: Family) {
        let enhanced = match &self.peer(id).sess {
            Some(s) if s.neg.families.contains(&f) => s.neg.enhanced_refresh,
            _ => return,
        };
        let inst = self.peer(id).inst;
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() else { return };
        let Some(g) = tab.groups.iter().find(|g| g.has(id)) else { return };
        if enhanced {
            self.send(id, Out::Own(wire::route_refresh(f, 1)));
        }
        g.replay(&self.view(inst, f.table(), tab), id);
        if enhanced {
            self.send(id, Out::Own(wire::route_refresh(f, 2)));
        }
    }

    /// Our own next hop for the neighbours on this interface may be another one now.
    pub(super) fn readdressed(&mut self, ifindex: u32) {
        let here = |m: &Member| self.peer(m.id).sess.as_ref().is_some_and(|s| s.ifindex == ifindex);
        let mut groups = self.insts.iter().flat_map(|i| i.tabs.iter().flatten()).flat_map(|t| &t.groups);
        if groups.any(|g| g.members.iter().any(here) && !self.group_is_current(g)) {
            self.regroup(&Changes::default());
            self.mark();
        }
    }

    /// Re-derive group membership after a configuration change. Only actual
    /// differences in the resulting advertisements are sent.
    pub(super) fn regroup(&mut self, changed: &Changes) {
        for i in 0..self.insts.len() {
            for f in FAMILIES {
                let Some(tab) = self.insts[i].tabs[f as usize].as_ref() else { continue };
                // Needs the table in place, so it comes first.
                let ids: Vec<(PeerId, Family)> = tab.groups.iter().flat_map(|g| g.members.iter().map(|m| (m.id, g.p.fam))).collect();
                let mut defaults: HashMap<PeerId, AttrId> =
                    ids.into_iter().filter_map(|(id, f)| Some((id, self.default_originate(id, f)?))).collect();
                let mut tab = self.insts[i].tabs[f as usize].take().expect("table exists");
                let mut out: Vec<Group> = vec![];
                for mut g in std::mem::take(&mut tab.groups) {
                    // Partition the members by their new parameters.
                    let mut parts: Vec<(Params, Vec<Member>, bool)> = vec![];
                    for m in g.members.drain(..) {
                        let Some((q, patch)) = self.params(m.id, g.p.fam) else { continue };
                        let moved = patch != m.patch;
                        let m = Member { id: m.id, patch, stop: m.stop };
                        match parts.iter_mut().find(|x| x.0.key == q.key) {
                            Some(x) => {
                                x.1.push(m);
                                x.2 |= moved;
                            }
                            None => parts.push((q, vec![m], moved)),
                        }
                    }
                    let n = parts.len();
                    let mut whole = Some(g);
                    for (k, (q, members, moved)) in parts.into_iter().enumerate() {
                        let mut h = if k + 1 == n {
                            whole.take().unwrap()
                        } else {
                            let g = whole.as_ref().unwrap();
                            let mut h = Group::new(g.p.clone());
                            h.out = g.out.clone();
                            h.multi = g.multi.clone();
                            h.advertised = g.advertised;
                            h.full = g.full;
                            h.dirty = g.dirty.clone();
                            h.bits = g.bits.clone();
                            h.prev = g.prev.clone();
                            h.cond_ok = g.cond_ok;
                            h.force = g.force.clone();
                            h.force_all = g.force_all;
                            for e in &h.out {
                                if e.attr != 0 {
                                    self.store.retain(e.attr, 1);
                                }
                            }
                            for (_, e) in h.multi.values().flatten() {
                                self.store.retain(e.attr, 1);
                            }
                            h
                        };
                        h.members = members;
                        let def = defaults.remove(&h.members[0].id);
                        let def_changed = def != h.default_attr;
                        if let Some(a) = std::mem::replace(&mut h.default_attr, def) {
                            self.release(a, 1);
                        }
                        let pol = changed.outbound(&q.af);
                        self.rules_moved |= h.p.key != q.key || pol;
                        if h.p.key != q.key || pol || def_changed || !tab.aggs.is_empty() {
                            let old = std::mem::replace(&mut h.p, q);
                            h.prev.get_or_insert(old);
                            h.full = true;
                            h.dirty.clear();
                            h.cond_version = u64::MAX;
                        } else {
                            h.p = q;
                        }
                        if self.rules_moved {
                            h.start_over(&self.peers);
                        }
                        if moved {
                            h.mark_all();
                        }
                        out.push(h);
                    }
                    if let Some(g) = whole {
                        self.release_group(g);
                    }
                }
                tab.groups = out;
                self.insts[i].tabs[f as usize] = Some(tab);
                for a in defaults.into_values() {
                    self.release(a, 1);
                }
            }
        }
    }

    pub(super) fn flush_groups(&mut self, idle: bool) {
        let now = Instant::now();
        let mut later = false;
        // Take the tables out so that groups can be borrowed mutably while the
        // rest of the engine is shared between the flushing threads.
        let mut taken: Vec<(usize, Family, Box<Tab>)> = vec![];
        for i in 0..self.insts.len() {
            let held = self.holding(i) || self.insts[i].adv_until.is_some();
            for f in FAMILIES {
                let Some(t) = self.insts[i].tabs[f as usize].as_ref() else { continue };
                // The rules themselves are not held, or two that start would wait for each other.
                if (held || !self.gate.open && !f.flowspec()) && t.groups.iter().any(|g| g.pending()) {
                    continue;
                }
                if t.groups.iter().any(|g| g.pending()) || !t.reap.is_empty() {
                    taken.push((i, f, self.insts[i].tabs[f as usize].take().unwrap()));
                }
            }
        }
        let mut split: Vec<(usize, Family, PeerId)> = vec![];
        let mut refs: Vec<AttrId> = vec![];
        {
            let mut jobs: Vec<(View, &mut Group)> = vec![];
            for (i, f, tab) in taken.iter_mut() {
                let Tab { t, groups, aggs, origin, labels, .. } = &mut **tab;
                for g in groups.iter_mut().filter(|g| g.pending()) {
                    if g.next.is_some_and(|t| t > now) {
                        later = true;
                        continue;
                    }
                    // Back-pressure: keep changes in the dirty set, where they
                    // merge, instead of queueing messages without bound.
                    let queue = |id: PeerId| self.peers[id as usize].as_ref().and_then(|p| p.sess.as_ref()).map_or(0, |s| s.out.queued.load(Relaxed));
                    if let Some(slow) = g.members.iter().find(|m| queue(m.id) > HIGH_WATER) {
                        let since = *g.paused.get_or_insert(now);
                        if now - since > Duration::from_secs(10) && g.members.len() > 1 {
                            split.push((*i, *f, slow.id));
                        }
                        continue;
                    }
                    g.paused = None;
                    if !g.p.interval.is_zero() {
                        g.next = Some(now + g.p.interval);
                    }
                    let v = View { fam: *f, index: *i, inst: &self.insts[*i], store: &self.store, peers: &self.peers, nhs: &self.nhs.list, t, aggs, labels: labels.as_ref(), vrps: self.vrps(*i), insts: &self.insts, switched: &self.vpn.switched, origins: origin, srv6: &self.srv6.unicast, tx_ids: &self.tx_ids };
                    jobs.push((v, g));
                }
            }
            let work: usize = jobs.iter().map(|(v, g)| if g.full { v.t.len() } else { g.dirty.len() }).sum();
            if jobs.len() > 1 && work > 20_000 {
                let n = std::thread::available_parallelism().map_or(1, |n| n.get());
                let jobs: Vec<_> = jobs.into_iter().map(|j| std::sync::Mutex::new(Some(j))).collect();
                let next = AtomicUsize::new(0);
                std::thread::scope(|s| {
                    let run = || {
                        let mut out = vec![];
                        while let Some(j) = jobs.get(next.fetch_add(1, Relaxed)) {
                            let (v, g) = j.lock().unwrap().take().unwrap();
                            out.extend(g.flush(&v));
                        }
                        out
                    };
                    let h: Vec<_> = (0..n.min(jobs.len())).map(|_| s.spawn(run)).collect();
                    for h in h {
                        refs.extend(h.join().expect("flush"));
                    }
                });
            } else {
                for (v, g) in jobs {
                    refs.extend(g.flush(&v));
                }
            }
        }
        for a in refs {
            self.release(a, 1);
        }
        for (i, f, mut tab) in taken {
            let damped: HashSet<DestId> = tab.damp.keys().map(|k| k.0).collect();
            let reap = std::mem::take(&mut tab.reap);
            for d in reap {
                if !tab.t.used(d) || !tab.t.paths(d).is_empty() || tab.t.dest(d).flags & D_DIRTY != 0 {
                    continue;
                }
                let fib = tab.t.dest(d).fib;
                if tab.groups.iter().any(|g| g.holds(d) || g.is_marked(d) || g.full) || damped.contains(&d) || fib != 0 {
                    if !damped.contains(&d) || tab.t.dest(d).flags & D_AGG == 0 {
                        tab.reap.push(d);
                    }
                } else {
                    tab.t.remove(d);
                }
            }
            if tab.t.is_empty() && tab.t.slots() > 0 && tab.groups.is_empty() {
                tab.t = Table::new(f);
            }
            self.insts[i].tabs[f as usize] = Some(tab);
        }
        for (i, f, id) in split {
            self.split_slow(i, f, id);
        }
        if later && idle {
            self.mark();
        }
    }

    /// Move a slow neighbour to a group of its own so that it does not hold
    /// back the others.
    fn split_slow(&mut self, i: usize, f: Family, id: PeerId) {
        let Some(tab) = self.insts[i].tabs[f as usize].as_mut() else { return };
        let Some(g) = tab.groups.iter_mut().find(|g| g.has(id) && g.members.len() > 1) else { return };
        let k = g.members.iter().position(|m| m.id == id).unwrap();
        let mut h = Group::new(g.p.clone());
        h.members.push(g.members.remove(k));
        h.p.key.push_str(&h.slow_key());
        h.out = g.out.clone();
        h.multi = g.multi.clone();
        h.advertised = g.advertised;
        h.full = g.full;
        h.dirty = g.dirty.clone();
        h.bits = g.bits.clone();
        h.prev = g.prev.clone();
        h.default_attr = g.default_attr;
        h.cond_ok = g.cond_ok;
        h.force = g.force.clone();
        h.force_all = g.force_all;
        g.paused = None;
        for a in h.out.iter().map(|e| e.attr).chain(h.multi.values().flatten().map(|x| x.1.attr)).chain(h.default_attr) {
            if a != 0 {
                self.store.retain(a, 1);
            }
        }
        tab.groups.push(h);
        module_api::info!("{}: slow neighbour, moved to its own update group", self.peer(id).name());
    }

    /// Interned attributes of the default route for `default-originate`.
    fn default_originate(&mut self, id: PeerId, f: Family) -> Option<AttrId> {
        let inst = self.peer(id).inst;
        let map = self.peer(id).af(f)?.default_originate.clone()?;
        let f = f.table();
        let zero: Prefix = match f {
            Family::V4Unicast => "0.0.0.0/0",
            Family::V6Unicast => "::/0",
            _ => return None,
        }
        .parse()
        .unwrap();
        let mut a = Attrs { origin: 0, local_pref: self.insts[inst].conf.default_local_pref, flags: attr::F_MED, ..Default::default() };
        if !map.is_empty() {
            a = self.conditional_default(inst, f, &map, &a)?;
        }
        // The destination must exist to have an Adj-RIB-Out slot.
        let k = zero.key();
        let tab = self.tab(inst, f);
        tab.t.find_or_insert(k.as_ref());
        Some(self.store.intern_new(a))
    }

    /// `default-originate route-map`: the default route exists while the map
    /// permits any route of the table. The lowest matching entry provides the
    /// attributes.
    fn conditional_default(&self, inst: usize, f: Family, map: &str, base: &Attrs) -> Option<Attrs> {
        let tab = self.insts[inst].tabs[f as usize].as_ref()?;
        let pol = &self.conf.policies;
        let first = *pol.route_maps.get(map)?.keys().next()?;
        let mut best: Option<(u32, Attrs)> = None;
        for d in tab.t.iter() {
            for p in tab.t.paths(d).iter().filter(|p| p.flags & P_FILTERED == 0) {
                let mut a = base.clone();
                // The default route is ours, whatever it depends on.
                let mut c = RmCtx { view: Some(self.store.get(p.attr).attrs.clone()), local_route: true, no_default_pref: p.peer != LOCAL, ..Default::default() };
                c.set_key(f, tab.t.key(d));
                if !pol.run(map, &mut a, &mut c) {
                    continue;
                }
                let seq = c.seq.unwrap_or(0);
                if best.as_ref().is_none_or(|b| seq < b.0) {
                    best = Some((seq, a));
                }
                if seq == first {
                    return best.map(|b| b.1);
                }
            }
        }
        best.map(|b| b.1)
    }

    /// Re-evaluate `default-originate route-map` after table changes.
    pub(super) fn default_tick(&mut self) {
        let now = Instant::now();
        let mut hit = false;
        for i in 0..self.insts.len() {
            for f in [Family::V4Unicast, Family::V6Unicast] {
                let n = self.insts[i].tabs[f as usize].as_ref().map_or(0, |t| t.groups.len());
                for k in 0..n {
                    let delay = self.insts[i].conf.default_timer as u64;
                    let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                    let (version, large) = (tab.version, tab.t.len() > 100_000);
                    let g = &mut tab.groups[k];
                    let mapped = g.p.af.default_originate.as_ref().is_some_and(|m| !m.is_empty());
                    if !mapped || g.default_version == version || g.default_next.is_some_and(|t| t > now) {
                        continue;
                    }
                    g.default_version = version;
                    // Scanning a full table is not free.
                    g.default_next = large.then(|| now + Duration::from_secs(delay));
                    let Some(id) = g.members.first().map(|m| m.id) else { continue };
                    let fam = g.p.fam;
                    let new = self.default_originate(id, fam);
                    let zero = Prefix::new(if f == Family::V4Unicast { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() }, 0);
                    let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                    let d = zero.and_then(|z| tab.t.find(z.key().as_ref()));
                    let g = &mut tab.groups[k];
                    let old = std::mem::replace(&mut g.default_attr, new);
                    if old != new {
                        if let Some(d) = d {
                            g.mark(d);
                        }
                        hit = true;
                    }
                    if let Some(a) = old {
                        self.release(a, 1);
                    }
                }
            }
        }
        if hit {
            self.mark();
        }
    }

    /// Conditional advertisement (advertise-map with exist/non-exist-map).
    pub(super) fn conditional_tick(&mut self) {
        let pol = self.conf.policies.clone();
        let mut hit = false;
        for i in 0..self.insts.len() {
            for f in FAMILIES {
                let Some(tab) = self.insts[i].tabs[f as usize].as_mut() else { continue };
                let Tab { t, groups, version, .. } = &mut **tab;
                for g in groups {
                    let Some(adv) = g.p.af.advertise.clone() else { continue };
                    if g.cond_version == *version {
                        continue;
                    }
                    g.cond_version = *version;
                    let mut left = t.iter().flat_map(|d| t.paths(d).iter().map(move |b| (d, b))).filter(|x| x.1.flags & P_FILTERED == 0);
                    let exists = left.any(|(d, b)| {
                        let mut a = self.store.get(b.attr).attrs.clone();
                        let peer = self.peers.get(b.peer as usize).and_then(|p| p.as_ref());
                        let mut c = RmCtx { peer: peer.map(|p| p.names.clone()), no_default_pref: b.peer != LOCAL, ..Default::default() };
                        c.set_key(f, t.key(d));
                        pol.run(&adv.cond, &mut a, &mut c)
                    });
                    let ok = exists == adv.exist;
                    if ok != g.cond_ok {
                        dbg_log!(debug::CONDITION, "conditional advertisement in {}: now {}", g.p.fam.name(), if ok { "advertised" } else { "withdrawn" });
                        g.cond_ok = ok;
                        g.full = true;
                        g.dirty.clear();
                        // Entries were built with the old condition; force comparison.
                        hit = true;
                        let p = g.p.clone();
                        g.prev.get_or_insert(p);
                    }
                }
            }
        }
        if hit {
            self.mark();
        }
    }
}
