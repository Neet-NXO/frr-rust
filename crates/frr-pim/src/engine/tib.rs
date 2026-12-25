//! The tree information base: state per group and source, and the macros of
//! RFC 7761, 4.1.6.

use super::assert::Assert;
use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Kind {
    #[default]
    Asm,
    Ssm,
    Dense,
}

/// A downstream router's interest on an interface.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Down {
    pub vif: u8,
    pub expires: Ms,
    /// When a Prune received takes effect. 0: none was.
    pub prune_at: Ms,
    pub since: Ms,
    /// Holdtime of the last Prune (dense mode).
    pub hold: u16,
}

/// A local member's interest.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Member {
    None,
    Include,
    /// Everything of the group but this source.
    Exclude,
}

/// What (*,G) and (S,G) have in common.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Entry {
    pub joins: Vec<Down>,
    pub asserts: Vec<Assert>,
    /// Interfaces with local members.
    pub include: VifSet,
    /// JoinDesired: what we tell the upstream neighbor.
    pub joined: bool,
    /// The neighbor that was told.
    pub joined_to: Option<(u8, IpAddr)>,
    pub join_at: Ms,
    /// Last change of `joined`.
    pub changed: Ms,
    pub since: Ms,
    /// As installed in the kernel: incoming interface and outgoing ones.
    pub mfc: Option<(u8, VifSet)>,
    #[serde(skip)]
    pub(super) queued: Ms,
    #[serde(skip)]
    dirty: bool,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Star {
    pub e: Entry,
    // Computed.
    pub joins: VifSet,
    pub include: VifSet,
    pub lost: VifSet,
    /// immediate_olist(*,G)
    pub olist: VifSet,
    /// Links that the other router of an MLAG pair serves.
    pub mute: VifSet,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum Reg {
    #[default]
    NoInfo,
    /// Packets are sent to the RP in Registers.
    Join,
    /// Stopped by the RP.
    Prune,
    /// Asked with a Null-Register whether to go on.
    JoinPending,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sg {
    pub e: Entry,
    pub rpf: Rpf,
    /// Interfaces with members that do not want this source.
    pub exclude: VifSet,
    /// Prunes of this source from the RP tree. `prune_at` != 0: pending.
    pub rpt: Vec<Down>,
    /// We have pruned it from the RP tree upstream.
    pub rpt_pruned: bool,
    /// Override timer for that.
    rpt_at: Ms,
    /// Keepalive timer: when the source counts as gone. 0: it was not there.
    pub kat: Ms,
    /// Keeps an entry without any interest, so that the kernel stops asking.
    pub idle: Ms,
    pub(super) poll_at: Ms,
    pub counters: Counters,
    /// SPTbit: packets are taken from the shortest path tree.
    pub spt: bool,
    /// Packets were seen on the interface to the source.
    native: bool,
    pub reg: Reg,
    pub reg_at: Ms,
    /// We are the RP and forward packets from Registers.
    pub(super) tunneled: bool,
    /// While Registers for it arrive.
    pub(super) registered: Ms,
    /// Dense mode.
    pub dm: Option<Box<Dense>>,
    /// Known from MSDP.
    pub msdp: bool,
    /// The other router of an MLAG pair has it.
    pub(super) peer: bool,
    // Computed.
    /// inherited_olist(S,G,rpt) and inherited_olist(S,G)
    pub olist_rpt: VifSet,
    pub olist: VifSet,
    pub mute: VifSet,
}

#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub kind: Kind,
    pub rp: Option<IpAddr>,
    pub rp_is_me: bool,
    /// The RP is part of the group's address.
    pub embedded: bool,
    /// The way to the RP.
    pub rpf: Rpf,
    /// Interfaces that the configuration forbids for the group.
    pub blocked: VifSet,
    pub star: Option<Box<Star>>,
    pub sources: BTreeMap<IpAddr, Box<Sg>>,
}

impl Entry {
    fn new(now: Ms) -> Entry {
        Entry { since: now, changed: now, ..Entry::default() }
    }
    pub fn join_set(&self) -> VifSet {
        self.joins.iter().fold(0, |s, d| s | bit(d.vif))
    }
    /// Interfaces where an Assert was lost.
    pub fn losers(&self) -> VifSet {
        self.asserts.iter().filter(|a| !a.won).fold(0, |s, a| s | bit(a.vif))
    }
    fn winners(&self) -> VifSet {
        self.asserts.iter().filter(|a| a.won).fold(0, |s, a| s | bit(a.vif))
    }
    pub(super) fn assert_winner(&self, v: Option<u8>) -> Option<IpAddr> {
        self.asserts.iter().find(|a| Some(a.vif) == v && !a.won).map(|a| a.winner)
    }
    /// Where local members are ours to serve.
    pub fn responsible(&self, dr: VifSet) -> VifSet {
        dr & !self.losers() | self.winners()
    }
    fn deadline(&self) -> Ms {
        let d = self.joins.iter().map(down_deadline);
        d.chain(self.asserts.iter().map(|a| a.at)).chain([self.join_at]).filter(|t| *t != 0).min().unwrap_or(0)
    }
    fn is_empty(&self) -> bool {
        self.joins.is_empty() && self.asserts.is_empty() && self.include == 0
    }
}

fn down_deadline(d: &Down) -> Ms {
    match (d.expires, d.prune_at) {
        (0, p) => p,
        (e, 0) => e,
        (e, p) => e.min(p),
    }
}

impl Group {
    pub(super) fn mark_star(&mut self, g: IpAddr, dirty: &mut Vec<Dirty>) {
        // Also without a star: the way to the RP matters to sources.
        match &mut self.star {
            Some(s) if s.e.dirty => {}
            s => {
                if let Some(s) = s {
                    s.e.dirty = true;
                }
                dirty.push(Dirty::Star(g));
            }
        }
    }
    /// RPF'(*,G)
    pub fn upstream(&self) -> Option<(u8, IpAddr)> {
        let v = self.rpf.vif?;
        let lost = self.star.as_ref().and_then(|s| s.e.assert_winner(Some(v)));
        Some((v, lost.or(self.rpf.neighbor)?))
    }
}

impl Sg {
    pub(super) fn mark(&mut self, s: IpAddr, g: IpAddr, dirty: &mut Vec<Dirty>) {
        if !self.e.dirty {
            self.e.dirty = true;
            dirty.push(Dirty::Sg(s, g));
        }
    }
    /// RPF'(S,G)
    pub fn upstream(&self) -> Option<(u8, IpAddr)> {
        let v = self.rpf.vif?;
        // The source itself is no upstream router.
        let n = if self.rpf.connected { None } else { self.rpf.neighbor };
        Some((v, self.e.assert_winner(Some(v)).or(n)?))
    }
    /// prunes(S,G,rpt)
    pub fn rpt_set(&self) -> VifSet {
        self.rpt.iter().filter(|d| d.prune_at == 0).fold(0, |s, d| s | bit(d.vif))
    }
    fn deadline(&self) -> Ms {
        let d = self.rpt.iter().map(down_deadline);
        d.chain([self.e.deadline(), self.rpt_at, self.kat, self.idle, self.poll_at, self.reg_at, self.registered]).chain(self.dm.iter().flat_map(|d| d.deadline())).filter(|t| *t != 0 && *t != Ms::MAX).min().unwrap_or(0)
    }
    /// As if the source had never sent.
    pub(super) fn forget(&mut self) {
        (self.kat, self.idle, self.registered, self.native, self.spt) = (0, 0, 0, false, false);
    }
    pub(super) fn is_empty(&self) -> bool {
        self.e.is_empty() && self.exclude == 0 && self.rpt.is_empty() && self.kat == 0 && self.idle == 0 && !self.msdp && !self.peer
    }
}

/// How often the kernel is asked if a source still sends.
pub(super) const POLL: Ms = 30_000;

impl Engine {
    /// The state of a group, made if necessary.
    pub(super) fn group(&mut self, g: IpAddr) -> &mut Group {
        if !self.groups.contains_key(&g) {
            self.groups.insert(g, Group::default());
            self.update_rp(g);
        }
        self.groups.get_mut(&g).expect("just made")
    }
    pub(super) fn star(&mut self, g: IpAddr) -> &mut Star {
        let now = self.now;
        self.group(g).star.get_or_insert_with(|| Box::new(Star { e: Entry::new(now), ..Star::default() }))
    }
    pub(super) fn sg(&mut self, s: IpAddr, g: IpAddr) -> &mut Sg {
        if !self.group(g).sources.contains_key(&s) {
            self.track(s);
            let x = Sg { e: Entry::new(self.now), ..Sg::default() };
            self.group(g).sources.insert(s, Box::new(x));
        }
        self.groups.get_mut(&g).and_then(|e| e.sources.get_mut(&s)).expect("just made")
    }
    pub fn find(&self, s: IpAddr, g: IpAddr) -> Option<&Sg> {
        self.groups.get(&g)?.sources.get(&s).map(|b| &**b)
    }
    pub(super) fn find_mut(&mut self, s: IpAddr, g: IpAddr) -> Option<&mut Sg> {
        self.groups.get_mut(&g)?.sources.get_mut(&s).map(|b| &mut **b)
    }
    pub fn find_star(&self, g: IpAddr) -> Option<&Star> {
        self.groups.get(&g)?.star.as_deref()
    }
    /// All (*,G) and (S,G), by group.
    pub(super) fn entries(&self) -> Vec<(IpAddr, Option<IpAddr>)> {
        self.groups.iter().flat_map(|(g, e)| e.star.iter().map(|_| (*g, None)).chain(e.sources.keys().map(|s| (*g, Some(*s))))).collect()
    }
    pub(super) fn find_star_mut(&mut self, g: IpAddr) -> Option<&mut Star> {
        self.groups.get_mut(&g)?.star.as_deref_mut()
    }
    pub(super) fn touch_star(&mut self, g: IpAddr) {
        if let Some(e) = self.groups.get_mut(&g) {
            e.mark_star(g, &mut self.dirty);
        }
    }
    pub(super) fn touch(&mut self, s: IpAddr, g: IpAddr) {
        if let Some(x) = self.groups.get_mut(&g).and_then(|e| e.sources.get_mut(&s)) {
            x.mark(s, g, &mut self.dirty);
        }
    }

    /// Local membership, as found by IGMP or MLD or configured. `s` of `None` is
    /// the whole group.
    pub fn member(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr, m: Member) {
        let b = bit(v);
        let set = |x: &mut VifSet, on: bool| {
            let old = *x;
            *x = if on { *x | b } else { *x & !b };
            *x != old
        };
        match s {
            None => {
                if m == Member::None && self.find_star(g).is_none() {
                    return;
                }
                if set(&mut self.star(g).e.include, m == Member::Include) {
                    self.touch_star(g);
                }
            }
            Some(s) => {
                if m == Member::None && self.find(s, g).is_none() {
                    return;
                }
                let x = self.sg(s, g);
                if set(&mut x.e.include, m == Member::Include) | set(&mut x.exclude, m == Member::Exclude) {
                    self.touch(s, g);
                }
            }
        }
    }

    /// An interface is gone, with all state on it.
    pub(super) fn forget_vif(&mut self, v: u8) {
        fn entry(e: &mut Entry, v: u8) {
            e.joins.retain(|d| d.vif != v);
            e.asserts.retain(|a| a.vif != v);
            e.include &= !bit(v);
            if e.joined_to.is_some_and(|t| t.0 == v) {
                e.joined_to = None;
            }
        }
        for e in self.groups.values_mut() {
            if let Some(s) = &mut e.star {
                entry(&mut s.e, v);
            }
            for x in e.sources.values_mut() {
                entry(&mut x.e, v);
                x.exclude &= !bit(v);
                x.rpt.retain(|d| d.vif != v);
            }
        }
        self.out.forget(v);
    }

    /// Bring everything up to date with what has changed, and send the messages
    /// that follow from it.
    pub fn settle(&mut self) {
        loop {
            self.bsr_route();
            if std::mem::take(&mut self.rps_changed) {
                self.update_all_rps();
            }
            self.scan_rpf();
            self.msdp_groups();
            // Stars first: their sources depend on them.
            let list = std::mem::take(&mut self.dirty);
            if list.is_empty() && self.msdp.groups.is_empty() {
                break;
            }
            for d in &list {
                if let Dirty::Star(g) = d {
                    self.recompute_star(*g);
                }
            }
            for d in &list {
                if let Dirty::Sg(s, g) = d {
                    self.recompute_sg(*s, *g);
                }
            }
        }
        self.flush_jp();
        self.proxy_sync();
    }

    pub(super) fn join_period(&self, v: u8) -> Ms {
        self.vif(v).and_then(|x| x.conf.join_prune).unwrap_or(self.conf.join_prune) as Ms * 1000
    }
    /// Rounded, so that Joins of different entries fall together and share packets.
    pub(super) fn next_join(&self, v: u8) -> Ms {
        (self.now + self.join_period(v)).div_ceil(1000) * 1000
    }

    /// Has the interface's designated router (we) to move this group's
    /// traffic to the shortest path tree?
    pub(super) fn spt_desired(&self, g: IpAddr) -> bool {
        match &self.conf.spt {
            Spt::Immediate => true,
            Spt::Never => false,
            Spt::NeverFor(l) => !self.permits(l, g),
        }
    }

    /// The upstream state machine of an entry: compare what is desired with what
    /// the neighbors know.
    pub(super) fn upstream(&mut self, s: Option<IpAddr>, g: IpAddr, desired: bool, to: Option<(u8, IpAddr)>) {
        let next = to.map_or(0, |t| self.next_join(t.0));
        let now = self.now;
        let soon = match to {
            Some(t) => now + self.t_override(t.0),
            None => 0,
        };
        let Some(e) = self.entry_mut(s, g) else { return };
        let (old, was) = (e.joined_to, e.joined);
        e.joined = desired;
        if was != desired {
            e.changed = now;
        }
        if !desired {
            e.joined_to = None;
            e.join_at = 0;
            if let Some(o) = old {
                self.send_jp(o, s, g, false);
            }
            return;
        }
        if old == to {
            return;
        }
        e.joined_to = to;
        match (old, to) {
            // The other router on the link has won the Assert (or no longer has):
            // it need not be told at once, others may do so.
            (Some(o), Some(t)) if o.0 == t.0 && was && e.asserts.iter().any(|a| a.vif == t.0 && !a.won) => {
                e.join_at = if e.join_at == 0 { soon } else { e.join_at.min(soon) };
            }
            _ => {
                e.join_at = next;
                if let Some(t) = to {
                    self.send_jp(t, s, g, true);
                }
                if let Some(o) = old {
                    self.send_jp(o, s, g, false);
                }
            }
        }
    }

    pub(super) fn entry_mut(&mut self, s: Option<IpAddr>, g: IpAddr) -> Option<&mut Entry> {
        match s {
            None => self.find_star_mut(g).map(|x| &mut x.e),
            Some(s) => self.find_mut(s, g).map(|x| &mut x.e),
        }
    }

    pub(super) fn install(&mut self, s: Option<IpAddr>, g: IpAddr, mfc: Option<(u8, VifSet)>) {
        let src = s.unwrap_or(self.any());
        let Some(e) = self.entry_mut(s, g) else { return };
        if e.mfc == mfc {
            return;
        }
        e.mfc = mfc;
        let (n, at) = if mfc.is_some() { (&mut self.ops.mfc_adds, &mut self.ops.mfc_add_at) } else { (&mut self.ops.mfc_dels, &mut self.ops.mfc_del_at) };
        *n += 1;
        *at = self.now;
        if self.fixed.contains_key(&(src, g)) {
            return;
        }
        match mfc {
            Some((iif, oifs)) => {
                if let Err(x) = self.io.mfc_set(src, g, iif, oifs) {
                    self.last_error = Some(format!("({src},{g}): {x}"));
                    if let Some(e) = self.entry_mut(s, g) {
                        e.mfc = None;
                    }
                }
            }
            None => self.io.mfc_del(src, g),
        }
    }

    /// Put an entry into the timer queue, unless it already is there early enough.
    pub(super) fn arm(&mut self, s: Option<IpAddr>, g: IpAddr) {
        let Some(x) = self.groups.get_mut(&g) else { return };
        let (e, at) = match s {
            None => match &mut x.star {
                Some(x) => {
                    let t = x.e.deadline();
                    (&mut x.e, t)
                }
                None => return,
            },
            Some(s) => match x.sources.get_mut(&s) {
                Some(x) => {
                    let t = x.deadline();
                    (&mut x.e, t)
                }
                None => return,
            },
        };
        if at != 0 && (e.queued == 0 || at < e.queued) {
            e.queued = at;
            self.at(at, s.map_or(Key::Star(g), |s| Key::Sg(s, g)));
        }
    }

    fn recompute_star(&mut self, g: IpAddr) {
        let (shared, term) = (self.mlag.shared, self.mlag.term);
        let Some(e) = self.groups.get(&g) else { return };
        let old_up = e.upstream();
        let rpf = match e.rp {
            Some(rp) if !e.rp_is_me => self.rpf(rp, g, &e.rpf),
            _ => Rpf::default(),
        };
        self.ops.lookups += 1;
        let e = self.groups.get_mut(&g).expect("exists");
        let mut changed = e.rpf != rpf;
        e.rpf = rpf;
        let (me, kind, rp, blocked) = (e.rp_is_me, e.kind, e.rp, e.blocked);
        if e.star.is_some() {
            self.check_asserts(None, g);
        }
        let e = self.groups.get_mut(&g).expect("exists");
        let up = e.upstream();
        changed |= up != old_up;
        if let Some(s) = &mut e.star {
            s.e.dirty = false;
            let old = (s.joins, s.include, s.lost, s.olist, s.mute, s.e.joined);
            s.joins = s.e.join_set() & !blocked;
            s.include = s.e.include & (s.e.responsible(self.dr_set) | shared) & !blocked;
            s.lost = s.e.losers() & !rpf.set();
            s.olist = (s.joins | s.include) & !s.lost;
            let olist = s.olist;
            let desired = olist != 0 && rp.is_some() && kind == Kind::Asm;
            let gone = s.e.is_empty();
            // Only groups of tunnels have members at the end of tunnels.
            let pair = !gone && olist & (shared | term) != 0;
            let cost = if pair { Some(self.mlag_cost(&rpf, me)) } else { None };
            let df = self.mlag_elect(None, g, cost);
            let s = self.find_star_mut(g).expect("exists");
            s.mute = if df { 0 } else { shared | term };
            let mute = s.mute;
            let new = (s.joins, s.include, s.lost, s.olist, mute, desired);
            // Sources of which only the last hop router sees packets.
            let lhr = s.include & !s.lost != 0;
            changed |= old != new;
            if old != new && !self.msdp.sources.is_empty() {
                self.msdp.groups.insert(g);
            }
            self.upstream(None, g, desired, up);
            let iif = if me { Some(REG_VIF) } else { rpf.vif };
            let reg = if lhr && !me && self.spt_desired(g) { bit(REG_VIF) } else { 0 };
            // The kernel uses a (*,G) entry only for packets from interfaces in it.
            self.install(None, g, iif.filter(|_| desired).map(|i| (i, olist & !mute | bit(i) | reg)));
            if gone {
                self.msdp.groups.insert(g);
                self.groups.get_mut(&g).expect("exists").star = None;
            } else {
                self.arm(None, g);
            }
        }
        if changed || kind == Kind::Dense {
            let (e, dirty) = (self.groups.get_mut(&g).expect("exists"), &mut self.dirty);
            e.sources.iter_mut().for_each(|(s, x)| x.mark(*s, g, dirty));
        }
        self.drop_group_if_empty(g);
    }

    fn drop_group_if_empty(&mut self, g: IpAddr) {
        if self.groups.get(&g).is_some_and(|e| e.star.is_none() && e.sources.is_empty()) {
            let e = self.groups.remove(&g).expect("exists");
            if let Some(rp) = e.rp {
                if e.embedded {
                    self.count_embedded(Some(rp), None);
                }
                self.untrack(rp);
            }
        }
    }

    fn recompute_sg(&mut self, s: IpAddr, g: IpAddr) {
        let Some(x) = self.find(s, g) else { return };
        let rpf = self.way(s, g, &x.rpf);
        self.ops.lookups += 1;
        let (dr, shared, term, origin) = (self.dr_set, self.mlag.shared, self.mlag.term, self.mlag_origin(s, g));
        let x = self.find_mut(s, g).expect("exists");
        if x.rpf.vif != rpf.vif {
            x.spt = false;
            x.native = false;
        }
        x.rpf = rpf;
        self.find_mut(s, g).expect("exists").e.dirty = false;
        self.check_asserts(Some(s), g);
        if self.groups[&g].kind == Kind::Dense {
            return self.recompute_dense(s, g);
        }

        // Members can come when the source is known already. Its next packet is to switch over, as
        // that of a new source does by way of (*,G).
        let ask = self.wants_spt(s, g);
        let e = self.groups.get_mut(&g).expect("exists");
        let (rp, me, kind, blocked, rp_rpf, star_up) = (e.rp, e.rp_is_me, e.kind, e.blocked, e.rpf, e.upstream());
        let none = Star::default();
        let star = e.star.as_deref().filter(|_| kind == Kind::Asm).unwrap_or(&none);
        let x = e.sources.get_mut(&s).expect("exists");
        x.e.dirty = false;
        if x.dm.take().is_some() && x.rpf.connected && x.kat == 0 {
            // It was dense until now. The source sends, others have to know.
            x.kat = x.idle;
        }

        let losers = x.e.losers();
        let ours = x.e.responsible(dr) | shared;
        let sg_set = (x.e.join_set() | x.e.include & ours) & !blocked & !(losers & !rpf.set());
        let from_star = star.joins & !x.rpt_set() | star.include & !(x.exclude & ours);
        let inherited = |spt: bool| {
            let lost = losers & !rp_rpf.set() & !(if spt { rpf.set() } else { 0 });
            from_star & !(star.lost | lost)
        };
        let kat = x.kat != 0;
        let desired = sg_set != 0 || (kat || x.msdp) && (inherited(x.spt) | sg_set) != 0;
        let up = x.upstream();
        x.spt = match kind {
            _ if !desired => false,
            Kind::Ssm => true,
            _ => {
                x.spt || rpf.connected || x.native || me && !x.tunneled || inherited(false) == 0
                    || up.is_some() && up == star_up || losers & rpf.set() != 0
            }
        } && rpf.vif.is_some();
        x.olist_rpt = inherited(x.spt);
        x.olist = x.olist_rpt | sg_set;

        // Registering is for the DR of the source's subnet.
        let could = kind == Kind::Asm && rp.is_some() && !me && kat && rpf.connected && (rpf.set() & dr != 0 || origin.is_some());
        match (could, x.reg) {
            (false, _) => (x.reg, x.reg_at) = (Reg::NoInfo, 0),
            (true, Reg::NoInfo) => x.reg = Reg::Join,
            _ => {}
        }

        let from_s = x.spt || kind != Kind::Asm || rp.is_none() || rpf.connected && kat;
        let iif = if from_s { rpf.vif } else if me { Some(REG_VIF) } else { rp_rpf.vif };
        // Somebody can join a source of ours before it sends. Its first packet makes us register it.
        let ask = ask || from_s && kind == Kind::Asm && rpf.connected && rpf.set() & dr != 0;
        let mut oifs = if from_s { x.olist } else { x.olist_rpt };
        if let Some(i) = iif {
            oifs &= !bit(i);
        }
        match origin {
            // The other router of an MLAG pair gets a copy, and accepts ours. Both sending
            // Registers with data would give the RP two copies.
            Some(v) => oifs |= bit(v),
            None if x.reg == Reg::Join || ask && !kat => oifs |= bit(REG_VIF),
            None => {}
        }

        // PruneDesired(S,G,rpt). What we have on the shortest path only as others joined it, perhaps
        // the RP itself for our (*,G), can end with this: we would join and prune in turns.
        let prune = star.e.joined && !me && (x.olist_rpt == 0 || x.spt && kat && star_up != up);
        let was = std::mem::replace(&mut x.rpt_pruned, prune);
        let tell = (prune != was && star.e.joined).then(|| {
            // RPF'(S,G,rpt)
            let v = rp_rpf.vif?;
            Some((v, x.e.assert_winner(Some(v)).or(star_up.map(|u| u.1))?))
        });
        if prune || !star.e.joined {
            x.rpt_at = 0;
        }
        let (all, star_mute) = (x.olist | x.olist_rpt, star.mute);
        let gone = x.is_empty();
        if gone {
            // Nothing is left to be desired.
            x.reg = Reg::NoInfo;
        } else if x.poll_at == 0 {
            x.poll_at = self.now + POLL;
        }
        // MSDP: tell other RPs about the sources that are ours.
        let announce = me && kat && kind == Kind::Asm && !gone && (x.registered != 0 || rpf.connected && rpf.set() & dr != 0);
        if !self.msdp.peers.is_empty() && !self.conf.msdp.shutdown {
            self.msdp_local(s, g, announce);
        }
        // What a source has on the shared links it has mostly from (*,G), but it is
        // decided for the source, which can have another way.
        let own = !gone && kind != Kind::Dense && all & shared != 0;
        let cost = if own { Some(self.mlag_cost(&rpf, false)) } else { None };
        let df = self.mlag_elect(Some(s), g, cost);
        let mut mute = star_mute & term | if own { if df { 0 } else { shared } } else { star_mute & shared };
        if self.vxlan.contains_key(&(s, g)) {
            // Our own packets are not for us.
            mute |= term;
        }
        self.find_mut(s, g).expect("exists").mute = mute;
        oifs &= !mute;
        self.upstream(Some(s), g, desired, up);
        if let Some(Some(to)) = tell {
            self.send_rpt(to, s, g, !prune);
        }
        self.install(Some(s), g, iif.filter(|_| !gone).map(|i| (i, oifs)));
        if gone {
            self.remove_sg(s, g);
        } else {
            self.arm(Some(s), g);
        }
    }

    pub(super) fn remove_sg(&mut self, s: IpAddr, g: IpAddr) {
        self.groups.get_mut(&g).expect("exists").sources.remove(&s);
        self.untrack(s);
        self.drop_group_if_empty(g);
    }

    // ---- Timers ----

    /// Expire downstream state. Returns the interfaces where a Prune took effect.
    fn expire_joins(l: &mut Vec<Down>, now: Ms) -> (bool, Vec<u8>) {
        let (n, mut pruned) = (l.len(), vec![]);
        l.retain(|d| {
            if d.prune_at != 0 && d.prune_at <= now {
                pruned.push(d.vif);
                return false;
            }
            d.expires == 0 || d.expires > now
        });
        (l.len() != n, pruned)
    }

    pub(super) fn star_timer(&mut self, g: IpAddr) {
        let now = self.now;
        let Some(x) = self.find_star_mut(g) else { return };
        x.e.queued = 0;
        let (changed, pruned) = Self::expire_joins(&mut x.e.joins, now);
        let due = x.e.join_at != 0 && x.e.join_at <= now;
        pruned.into_iter().for_each(|v| self.prune_echo(v, None, g));
        self.assert_timers(None, g);
        if due {
            self.refresh_join(None, g);
        }
        if changed {
            self.touch_star(g);
        }
        self.arm(None, g);
    }

    fn refresh_join(&mut self, s: Option<IpAddr>, g: IpAddr) {
        let Some(to) = self.entry_mut(s, g).and_then(|e| e.joined_to) else {
            if let Some(e) = self.entry_mut(s, g) {
                e.join_at = 0;
            }
            return;
        };
        let next = self.next_join(to.0);
        self.entry_mut(s, g).expect("exists").join_at = next;
        self.send_jp(to, s, g, true);
    }

    pub(super) fn sg_timer(&mut self, s: IpAddr, g: IpAddr) {
        let now = self.now;
        let Some(x) = self.find_mut(s, g) else { return };
        x.e.queued = 0;
        let (mut changed, pruned) = Self::expire_joins(&mut x.e.joins, now);
        let due = x.e.join_at != 0 && x.e.join_at <= now;
        let mut in_effect = vec![];
        // A pending prune becomes one, the others expire.
        for d in &mut x.rpt {
            if d.prune_at != 0 && d.prune_at <= now {
                d.prune_at = 0;
                changed = true;
                in_effect.push(d.vif);
            }
        }
        let n = x.rpt.len();
        x.rpt.retain(|d| d.expires > now);
        changed |= x.rpt.len() != n;
        let rpt_due = x.rpt_at != 0 && x.rpt_at <= now;
        if rpt_due {
            x.rpt_at = 0;
        }
        let over = |t: Ms| t != 0 && t <= now;
        if over(x.poll_at) || over(x.kat) || over(x.idle) {
            self.poll(s, g);
            let x = self.find_mut(s, g).expect("exists");
            if over(x.kat) {
                x.kat = 0;
                changed = true;
            }
            if over(x.idle) {
                x.idle = 0;
                changed = true;
            }
        }
        pruned.into_iter().for_each(|v| self.prune_echo(v, Some(s), g));
        if self.groups[&g].kind == Kind::Dense {
            in_effect.into_iter().for_each(|v| self.prune_echo(v, Some(s), g));
            self.dense_timer(s, g);
        }
        self.assert_timers(Some(s), g);
        if due {
            self.refresh_join(Some(s), g);
        }
        if rpt_due {
            self.override_rpt(s, g);
        }
        if let Some(x) = self.find_mut(s, g).filter(|x| over(x.registered)) {
            x.registered = 0;
            changed = true;
        }
        self.register_timer(s, g);
        if changed {
            self.touch(s, g);
        }
        self.arm(Some(s), g);
    }

    /// Send now what is due during a pause of ours and is of no use after it: what we say against
    /// a Prune of somebody else, and that we still forward to a link.
    pub fn before_pause(&mut self, pause: Ms) {
        let end = self.now + pause;
        let soon = |t: Ms| t != 0 && t <= end;
        for (g, s) in self.entries() {
            let e = self.entry_mut(s, g).expect("listed");
            let won: Vec<u8> = e.asserts.iter().filter(|a| a.won && soon(a.at)).map(|a| a.vif).collect();
            if soon(e.join_at) {
                self.refresh_join(s, g);
            }
            for v in won {
                let m = self.conditions(s, g).metric;
                self.win(v, s, g, m);
            }
            let Some(s) = s else { continue };
            let x = self.find_mut(s, g).expect("listed");
            let dense = x.dm.as_mut().filter(|d| d.to.is_some() && soon(d.join_at)).and_then(|d| {
                d.join_at = 0;
                d.to
            });
            if soon(x.rpt_at) {
                x.rpt_at = 0;
                self.override_rpt(s, g);
            }
            if let Some(to) = dense {
                self.send_jp(to, Some(s), g, true);
            }
        }
        self.settle();
    }

    /// Ask the kernel whether the source has sent since the last time.
    fn poll(&mut self, s: IpAddr, g: IpAddr) {
        let now = self.now;
        let wanted = self.wants_spt(s, g) || self.joined_for_others(s, g) && self.find(s, g).is_some_and(|x| x.spt);
        let Some(x) = self.find(s, g) else { return };
        let c = if x.e.mfc.is_some() { self.io.mfc_count(s, g) } else { None };
        let life = self.kat_time(g);
        let x = self.find_mut(s, g).expect("exists");
        x.poll_at = now + POLL;
        let Some(c) = c else { return };
        let active = c.packets > x.counters.packets;
        x.counters = c;
        if !active {
            return;
        }
        let dense = x.dm.is_some();
        if x.kat != 0 {
            x.kat = x.kat.max(now + life);
        } else if wanted || x.rpf.connected && !dense {
            x.kat = now + life;
            self.touch(s, g);
        } else if x.idle != 0 {
            x.idle = x.idle.max(now + life);
        }
        if dense {
            self.dense_active(s, g);
        }
    }

    fn kat_time(&self, _g: IpAddr) -> Ms {
        self.conf.keep_alive as Ms * 1000
    }

    /// Start or restart the keepalive timer: the source is sending.
    pub(super) fn keep_alive(&mut self, s: IpAddr, g: IpAddr, time: Ms) {
        let now = self.now;
        let x = self.sg(s, g);
        let new = x.kat == 0;
        x.kat = x.kat.max(now + time);
        if new {
            self.touch(s, g);
        }
    }

    /// Do we have members that should get this source over the shortest path?
    /// (CheckSwitchToSpt)
    fn wants_spt(&self, s: IpAddr, g: IpAddr) -> bool {
        let Some(e) = self.groups.get(&g).filter(|e| e.kind == Kind::Asm && !e.rp_is_me) else { return false };
        let Some(st) = &e.star else { return false };
        let exc = e.sources.get(&s).map_or(0, |x| x.exclude);
        st.include & !st.lost & !exc != 0 && self.spt_desired(g)
    }

    /// Is it on the shortest path as others have joined it, and (*,G) wants it, too? Then it stays
    /// there when they leave.
    fn joined_for_others(&self, s: IpAddr, g: IpAddr) -> bool {
        let e = self.groups.get(&g).filter(|e| !e.rp_is_me);
        e.and_then(|e| e.sources.get(&s)).is_some_and(|x| x.e.joined && x.olist_rpt != 0)
    }

    // ---- What the kernel tells ----

    pub(super) fn routable(&self, s: IpAddr, g: IpAddr) -> bool {
        g.is_multicast() && !is_link_scope(&g) && !s.is_unspecified() && !s.is_multicast() && !(self.v6 && is_link_local(&s))
    }

    /// A packet for which the kernel has no entry.
    pub fn no_cache(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        if self.vif(v).is_none() || !self.routable(s, g) || self.filtered(v, s, g) {
            return;
        }
        if self.vif(v).is_some_and(|x| x.conf.mode == Mode::Ssm) && !self.is_ssm(g) {
            return;
        }
        let life = self.conf.keep_alive as Ms * 1000;
        let now = self.now;
        self.sg(s, g).idle = now + life;
        self.data(v, s, g);
        // The kernel holds the packet back until there is an entry.
        self.touch(s, g);
        self.settle();
    }

    /// A packet came in on another interface than that of the kernel's entry.
    pub fn wrong_vif(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        if self.vif(v).is_none() || !self.routable(s, g) || self.filtered(v, s, g) {
            return;
        }
        self.data(v, s, g);
        self.settle();
        if self.kind_of(g) == Kind::Dense {
            self.dense_wrong_vif(v, s, g);
        }
        self.data_on_oif(v, s, g);
        self.settle();
    }

    /// Update_SPTbit and the rest of RFC 7761, 4.2.
    fn data(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        let life = self.conf.keep_alive as Ms * 1000;
        let old = self.find(s, g).map(|x| x.rpf).unwrap_or_default();
        let rpf = self.way(s, g, &old);
        if rpf.vif == Some(v) {
            if let Some(x) = self.find_mut(s, g) {
                if !x.native {
                    x.native = true;
                    self.touch(s, g);
                }
            }
            if rpf.connected || self.joined_for_others(s, g) {
                self.keep_alive(s, g, life);
            }
        }
        if self.wants_spt(s, g) {
            self.keep_alive(s, g, life);
        }
    }

    /// The kernel sends a whole packet to the Register interface: it is to be
    /// registered, or it came down the RP tree to a last hop router.
    pub fn whole_packet(&mut self, packet: &[u8]) {
        let Some((s, g)) = pim::inner_header(packet) else { return };
        if !self.routable(s, g) {
            return;
        }
        let registers = |e: &Engine| e.find(s, g).is_some_and(|x| x.reg == Reg::Join);
        if !registers(self) && (self.wants_spt(s, g) || self.find(s, g).is_some_and(|x| x.rpf.connected)) {
            let life = self.conf.keep_alive as Ms * 1000;
            self.keep_alive(s, g, life);
            self.settle();
        }
        if registers(self) {
            self.send_register(s, g, packet);
        }
    }
}

impl Sg {
    pub(super) fn set_rpt_at(&mut self, t: Ms) {
        self.rpt_at = t;
    }
}
