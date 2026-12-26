//! What OpenFabric does otherwise than IS-IS (draft-white-openfabric): the first exchange
//! with one neighbour alone, the place in the fabric, and flooding along few links.

use crate::conf::L2;
use crate::engine::*;
use crate::tlv::*;
use igp::timer::Ms;
use rib_api::InterfaceAddr;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashSet};

/// Between CSNPs after a change, in milliseconds.
const CSNP_DELAY: u16 = 500;
/// The first exchange takes at least this long.
const SYNC_MIN: Ms = 5000;
/// The tier is not known.
pub const NO_TIER: u8 = 15;

/// The database comes from one neighbour first, before there are others.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) enum Sync {
    #[default]
    Pending,
    /// On this circuit, since when, and until when at most.
    Running(u32, Ms, Ms),
    Complete,
}

/// What became of an LSP, for `show openfabric flooding`.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Flooding {
    pub from: Option<String>,
    pub at: Ms,
    /// It was not to be sent on.
    pub scoped: bool,
    /// Who got it to send it on, and who for itself.
    pub normal: Vec<SysId>,
    pub quiet: Vec<SysId>,
}

/// Routers by hops from one, with the neighbours that the shortest paths begin with.
type Hops = BTreeMap<SysId, (u32, BTreeSet<SysId>)>;

#[derive(Debug, Default)]
pub struct Fabric {
    pub(crate) sync: Sync,
    pub(crate) hops: Hops,
    /// The computed tier; second, one that waits until it has proved stable.
    pub(crate) tier: Option<u8>,
    pub(crate) waiting: Option<u8>,
    pub log: BTreeMap<LspId, Flooding>,
}

impl Engine {
    /// 0 for the leaves.
    pub fn tier(&self) -> u8 {
        self.conf.tier.or(self.fabric.tier).unwrap_or(NO_TIER)
    }

    /// Our IPv4 addresses on a circuit. In a fabric those of the loopback will do.
    pub(crate) fn addrs4<'a>(&'a self, c: &'a Circuit) -> &'a [InterfaceAddr] {
        if !c.addrs4.is_empty() || !self.conf.fabric || !c.conf.v4 {
            return &c.addrs4;
        }
        self.circuits.values().find(|c| c.kind == Kind::Loopback).map_or(&[], |c| &c.addrs4)
    }

    // ---- the first exchange ----

    /// Is another circuit to come first?
    pub(crate) fn sync_elsewhere(&self, i: u32) -> bool {
        matches!(self.fabric.sync, Sync::Running(c, ..) if c != i)
    }

    /// A neighbour has seen us.
    pub(crate) fn sync_start(&mut self, i: u32) {
        if !self.conf.fabric || self.fabric.sync != Sync::Pending {
            return;
        }
        let Some(c) = self.circuits.get(&i) else { return };
        let most = 2000 * c.conf.hello.at(L2) as Ms * c.conf.multiplier.at(L2) as Ms;
        self.fabric.sync = Sync::Running(i, self.now, self.now + most);
        self.timers.set(T::Sync, self.now + 1000);
    }

    pub(crate) fn sync_lost(&mut self, i: u32) {
        if matches!(self.fabric.sync, Sync::Running(c, ..) if c == i) {
            self.fabric.sync = Sync::Pending;
            self.timers.cancel(T::Sync);
        }
    }

    /// Is there anything left to exchange?
    pub(crate) fn sync_check(&mut self) {
        let Sync::Running(i, since, until) = self.fabric.sync else { return };
        let x = self.circuits.get(&i).map(|c| &c.lv[L2 as usize - 1]);
        if x.is_some_and(|x| x.srm.is_empty() && x.ssn.is_empty()) && self.now >= since + SYNC_MIN {
            self.fabric.sync = Sync::Complete;
            // The others can come now.
            self.hello_all();
        } else if self.now >= until {
            self.fabric.sync = Sync::Pending;
        } else {
            self.timers.set(T::Sync, self.now + 1000);
        }
    }

    // ---- hops ----

    /// Links between routers that both ends announce.
    pub(crate) fn fabric_links(&self) -> BTreeMap<SysId, BTreeSet<SysId>> {
        let mut m: BTreeMap<SysId, BTreeSet<SysId>> = BTreeMap::new();
        for f in self.alive(L2).iter().filter(|f| f.id[6] == 0) {
            let to = m.entry(sys(&f.id)).or_default();
            for (k, v) in f.list.iter().flat_map(|x| x.tlvs()) {
                let _ = is_reach(k, v, |r| {
                    if !r.narrow && r.mt == MT_STD && r.node[6] == 0 {
                        to.insert(sys(&r.node));
                    }
                });
            }
        }
        // We know our own ones better.
        m.insert(self.conf.sys, self.circuits.values().flat_map(|c| c.ups(L2)).map(|a| a.sys).collect());
        let both = |a: &SysId, b: &SysId| *a == self.conf.sys || m.get(b).is_some_and(|l| l.contains(a));
        m.iter().map(|(a, l)| (*a, l.iter().filter(|b| both(a, b)).copied().collect())).collect()
    }

    /// Those that want no transit traffic are ends.
    fn hops_from(&self, links: &BTreeMap<SysId, BTreeSet<SysId>>, root: SysId) -> Hops {
        let full = |s: &SysId| self.lv(L2).db.get(&lsp_id(&node(s, 0), 0)).is_some_and(|x| x.view().flags() & 4 != 0);
        let mut all: Hops = [(root, (0, BTreeSet::new()))].into();
        let mut edge = vec![root];
        for dist in 1.. {
            let mut next: Hops = BTreeMap::new();
            for a in edge.iter().filter(|a| **a == root || !full(a)) {
                for b in links.get(a).into_iter().flatten().filter(|b| !all.contains_key(*b)) {
                    let first = if *a == root { [*b].into() } else { all[a].1.clone() };
                    next.entry(*b).or_insert((dist, BTreeSet::new())).1.extend(first);
                }
            }
            if next.is_empty() {
                break;
            }
            edge = next.keys().copied().collect();
            all.extend(next);
        }
        all
    }

    pub(crate) fn fabric_hops(&mut self) {
        if self.conf.fabric {
            self.fabric.hops = self.hops_from(&self.fabric_links(), self.conf.sys);
        }
    }

    /// After each computation of the routes.
    pub(crate) fn fabric_topology(&mut self) {
        if !self.conf.fabric {
            return;
        }
        self.fabric_hops();
        if self.tier() == NO_TIER && self.fabric.waiting.is_none() {
            // When the topology has settled.
            self.timers.set(T::Tier, self.now + 2 * self.tier_wait());
        }
    }

    fn tier_wait(&self) -> Ms {
        self.conf.gen_interval.at(L2).unwrap_or(30) as Ms * 1000
    }

    pub(crate) fn tier_due(&mut self) {
        if self.conf.tier.is_some() {
            return;
        }
        if let Some(t) = self.fabric.waiting.take() {
            module_api::info!("OpenFabric {}: we are in tier {t}", self.conf.tag);
            self.fabric.tier = Some(t);
            self.changed(L2);
        } else if let Some(t) = self.compute_tier() {
            self.fabric.waiting = Some(t);
            self.timers.set(T::Tier, self.now + self.tier_wait());
        }
    }

    /// Seen from the furthest leaf, the furthest router is another leaf: we are as many
    /// tiers above it as we are nearer. Needs two leaves that say what they are.
    fn compute_tier(&self) -> Option<u8> {
        let leaf = |s: &SysId| {
            let x = self.lv(L2).db.get(&lsp_id(&node(s, 0), 0)).filter(|x| !x.dead())?;
            let v = x.view().tlvs().of(T_SPINE).next().filter(|v| v.len() >= 2)?;
            (v[1] & 8 != 0 && v[0] >> 4 == 0).then_some(())
        };
        let mut leaves: Vec<(u32, SysId)> = self.fabric.hops.iter().filter(|(s, _)| leaf(s).is_some()).map(|(s, h)| (h.0, *s)).collect();
        leaves.sort();
        let (near, far) = (leaves.pop().filter(|_| !leaves.is_empty())?, |s| self.hops_from(&self.fabric_links(), s));
        let most = far(near.1).values().map(|h| h.0).max()?;
        most.checked_sub(near.0).and_then(|t| u8::try_from(t).ok()).filter(|t| *t < NO_TIER)
    }

    // ---- flooding ----

    /// Send an LSP to all neighbours that may not have it: normally to as few as reach
    /// everybody two hops away, and to the others with the note to keep it.
    pub(crate) fn fabric_flood(&mut self, id: LspId, except: Option<u32>, scoped: bool) {
        let mut log = Flooding { from: except.and_then(|i| self.circuits.get(&i)).map(|c| c.name.clone()), at: self.now, scoped, ..Default::default() };
        if scoped {
            self.fabric.log.insert(id, log);
            return;
        }
        // On the shortest paths to where it is from they have it already.
        let back = self.fabric.hops.get(&sys(&id)).map(|h| h.1.clone()).unwrap_or_default();
        let mut far: HashSet<SysId> = self.fabric.hops.iter().filter(|(s, h)| h.0 == 2 && !back.contains(*s)).map(|h| *h.0).collect();
        let mut near: BTreeMap<SysId, u32> = BTreeMap::new();
        for c in self.circuits.values().filter(|c| c.active()) {
            for a in c.ups(L2) {
                // The circuit that it came in on stands for the neighbour.
                if Some(c.ifindex) == except || !near.contains_key(&a.sys) {
                    near.insert(a.sys, c.ifindex);
                }
            }
        }
        let mut to = vec![];
        for (s, i) in near.into_iter().rev().filter(|(s, _)| !back.contains(s)) {
            let mut on = false;
            for x in self.lv(L2).db.range(lsp_id(&node(&s, 0), 0)..=lsp_id(&node(&s, 0), 255)).map(|x| x.1).filter(|x| !x.dead()) {
                for (k, v) in x.view().tlvs() {
                    let _ = is_reach(k, v, |r| on |= !r.narrow && far.remove(&sys(&r.node)));
                }
            }
            if Some(i) != except {
                if on { &mut log.normal } else { &mut log.quiet }.push(s);
                to.push((i, on));
            }
        }
        self.fabric.log.insert(id, log);
        for (i, on) in to {
            self.want_send(i, L2, id);
            if let Some(c) = self.circuits.get_mut(&i).filter(|_| !on) {
                c.lv(L2).quiet.insert(id);
            }
        }
        if let Some(i) = except {
            self.sent_is_known(i, L2, &id);
        }
    }

    /// Compare databases soon, as this is not certain to reach everybody.
    pub(crate) fn soon_csnp(&mut self, scoped: bool) {
        if !self.conf.fabric {
            return;
        }
        let (delay, always) = self.conf.csnp_delay.unwrap_or((CSNP_DELAY, false));
        if !scoped && !always {
            return;
        }
        for i in self.circuits.keys().copied().collect::<Vec<_>>() {
            if self.timers.active(T::Csnp(i, L2)) {
                let at = self.now + self.rng.reduce(delay as Ms, 10);
                self.timers.set(T::Csnp(i, L2), at);
            }
        }
    }
}
