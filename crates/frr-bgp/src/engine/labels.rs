//! MPLS labels of our own: the pool, and one label per prefix for labeled
//! unicast.

use super::*;
use crate::debug::{self, dbg_log};
use rib_api::{Encap, LabelAction, Labels};
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;

/// Label field of an NLRI for a label at the bottom of the stack.
pub fn field(label: u32) -> u32 {
    label << 4 | 1
}

/// What to put on a packet for a route received with this label field.
pub fn encap(field: u32) -> Encap {
    match field >> 4 {
        _ if field == 0 => Encap::None,
        Labels::IMPLICIT_NULL => Encap::None,
        l => Labels::new(&[l]).map_or(Encap::None, Encap::Mpls),
    }
}

/// Labels come from the RIB in ranges, on demand. Its fields are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Pool {
    fresh: VecDeque<(u32, u32)>,
    /// Returned ones, oldest first.
    used: VecDeque<u32>,
    asked: bool,
    size: u32,
    /// Without a RIB: the next one.
    next: u32,
    /// Changes for the RIB.
    ops: Vec<(u32, Option<LabelAction>)>,
    /// Destinations that got no label yet.
    waiting: Vec<(usize, Family, DestId)>,
    pub taken: usize,
    /// All ranges we got: (first, size).
    pub(super) chunks: Vec<(u32, u32)>,
    /// Ranges that we asked for by number: first and size.
    #[serde(with = "handover::map")]
    pub(super) reserved: HashMap<u32, u32>,
    /// `mpls label bind`: labels for labeled unicast routes of the default VRF.
    #[serde(with = "handover::map")]
    pub(super) bound: HashMap<rib_api::Prefix, u32>,
}

impl Pool {
    pub(super) fn waiting(&self) -> &[(usize, Family, DestId)] {
        &self.waiting
    }
    /// Labels asked for that did not come yet.
    pub(super) fn pending(&self) -> u32 {
        if self.asked { self.size } else { 0 }
    }
    pub(super) fn free_in(&self, first: u32, size: u32) -> usize {
        let fresh = self.fresh.iter().filter(|r| (first..first + size).contains(&r.0)).map(|r| r.1 as usize).sum::<usize>();
        fresh + self.used.iter().filter(|l| (first..first + size).contains(l)).count()
    }

    pub(super) fn wait(&mut self, i: usize, f: Family, d: DestId) {
        self.waiting.push((i, f, d));
    }

    fn pick(&mut self) -> Option<u32> {
        if let Some(r) = self.fresh.front_mut() {
            let l = r.0;
            r.0 += 1;
            r.1 -= 1;
            if r.1 == 0 {
                self.fresh.pop_front();
            }
            return Some(l);
        }
        self.used.pop_front()
    }
}

/// Local labels of a table with labeled unicast neighbours. Its fields are a format, too.
#[derive(Clone, Serialize, Deserialize)]
pub struct PerPrefix {
    /// For routes that end here: implicit or explicit null.
    pub null: u32,
    #[serde(with = "handover::map")]
    map: HashMap<DestId, Local>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Local {
    label: u32,
    /// From the global block or the configuration rather than from the pool.
    index: bool,
    /// Next hops it is installed with, an index into `FibSets`.
    fib: u32,
}

impl PerPrefix {
    /// Labels from the pool.
    pub(super) fn iter(&self) -> impl Iterator<Item = (DestId, u32)> + '_ {
        self.map.iter().filter(|l| !l.1.index).map(|(d, l)| (*d, l.label))
    }
    /// Label field that neighbours should use for the selected route.
    pub fn get(&self, t: &Table, store: &AttrStore, d: DestId) -> Option<u32> {
        let b = t.best(d)?;
        if ends_here(b, &store.get(b.attr).attrs) {
            return Some(field(self.null));
        }
        self.map.get(&d).map(|l| field(l.label))
    }
}

fn ends_here(b: &Path, a: &Attrs) -> bool {
    b.peer == LOCAL && b.path_id < PID_IMPORT || a.label == 0
}

impl Engine {
    pub(super) fn take_label(&mut self) -> Option<u32> {
        let l = self.labels.pick().or_else(|| {
            let Some(r) = &self.rib else {
                self.labels.next = self.labels.next.max(*Labels::DYNAMIC.start()) + 1;
                return Some(self.labels.next - 1);
            };
            if !self.labels.asked {
                self.labels.asked = true;
                self.labels.size = (self.labels.size * 2).clamp(64, 65536);
                let _ = r.allocate_labels(self.labels.size);
            }
            None
        })?;
        self.labels.taken += 1;
        dbg_log!(debug::LABELPOOL, "labelpool: label {l} taken, {} in use", self.labels.taken);
        Some(l)
    }

    pub(super) fn give_label(&mut self, label: u32) {
        self.labels.taken -= 1;
        self.labels.used.push_back(label);
        dbg_log!(debug::LABELPOOL, "labelpool: label {label} returned, {} in use", self.labels.taken);
    }

    /// Reserve this range. The answer is known by its first label.
    pub(super) fn reserve(&mut self, r: &dyn RibClient, first: u32, size: u32) {
        self.labels.reserved.insert(first, size);
        let _ = r.reserve_labels(first, size);
    }

    /// The RIB forgot our request.
    pub(super) fn ask_again(&self, r: &dyn RibClient) {
        if self.labels.asked {
            let _ = r.allocate_labels(self.labels.size);
        }
    }

    /// Packets with a label for a route go where the route leads.
    fn follow(&self, vrf: VrfId, fib: u32) -> Option<LabelAction> {
        let a = &self.fibs.list.get(fib as usize)?.0.as_ref()?.0;
        let hops = a.group.nexthops().iter().map(|h| NextHop { vrf: h.vrf.or((vrf != VrfId::DEFAULT).then_some(vrf)), ..*h });
        Some(LabelAction::Forward(NextHopGroup::new(hops.collect(), a.group.recursive)))
    }

    /// Where all our labels lead, for a new RIB.
    pub(super) fn resend_labels(&mut self) {
        let mut all = self.vpn_label_actions();
        for x in &self.insts {
            for p in x.tabs.iter().flatten().filter_map(|t| t.labels.as_ref()) {
                all.extend(p.map.values().filter(|l| l.label >= *Labels::DYNAMIC.start()).filter_map(|l| Some((l.label, self.follow(x.vrf, l.fib)?))));
            }
        }
        self.labels.ops = all.into_iter().map(|(l, a)| (l, Some(a))).collect();
        self.send_labels();
    }

    pub(super) fn set_label(&mut self, label: u32, a: Option<LabelAction>) {
        self.labels.ops.push((label, a));
    }

    pub(super) fn send_labels(&mut self) {
        let ops = std::mem::take(&mut self.labels.ops);
        if let Some(r) = self.rib.as_ref().filter(|_| !ops.is_empty()) {
            let _ = r.set_labels(ops);
        }
    }

    /// The RIB answered with a range of labels.
    pub(super) fn labels_event(&mut self, start: u32, size: u32) {
        if let Some(n) = self.labels.reserved.remove(&start) {
            if size == 0 && self.labels.chunks.contains(&(start, n)) {
                // Neighbours use labels that somebody else has now. Only
                // possible if the RIB has restarted.
                panic!("the MPLS labels {start} to {} were taken by another protocol", start + n - 1);
            } else if size == 0 {
                module_api::info!("the MPLS labels {start} to {} are in use by another protocol", start + n - 1);
            }
            return;
        }
        self.labels.asked = false;
        if size == 0 {
            module_api::info!("no MPLS labels left");
            return;
        }
        dbg_log!(debug::LABELPOOL, "labelpool: got labels {start} to {}", start + size - 1);
        self.labels.chunks.push((start, size));
        self.labels.fresh.push_back((start, size));
        for (i, f, d) in std::mem::take(&mut self.labels.waiting) {
            if let Some(t) = self.insts[i].tabs[f as usize].as_mut().filter(|t| t.t.used(d)) {
                t.touch(d, true);
            }
        }
        self.sync_vrf_labels();
    }

    /// Keep local labels in every table with labeled unicast neighbours.
    pub(super) fn configure_labels(&mut self, srgb: Option<(u32, u32)>) {
        let block = |b: (u32, u32)| (b.0, b.1 - b.0 + 1);
        let moved = srgb != self.conf.srgb;
        if let (Some(r), true) = (&self.rib, moved) {
            if let Some((a, n)) = srgb.map(block) {
                let _ = r.release_labels(a, n);
            }
            if let Some((a, n)) = self.conf.srgb.map(block) {
                let r = r.clone();
                self.reserve(&*r, a, n);
            }
        }
        for i in 0..self.insts.len() {
            for l in [Family::V4Labeled, Family::V6Labeled] {
                let f = l.table();
                let conf = &self.insts[i].conf;
                let on = conf.peers.values().chain(conf.groups.values()).any(|p| p.af[l as usize].is_some());
                let null = match conf.explicit_null.as_deref() {
                    Some("explicit-null") => true,
                    Some("ipv4-explicit-null") => f == Family::V4Unicast,
                    Some("ipv6-explicit-null") => f == Family::V6Unicast,
                    _ => false,
                };
                let null = if null { explicit_null(f) } else { Labels::IMPLICIT_NULL };
                if on {
                    self.tab(i, f);
                }
                let Some(tab) = self.insts[i].tabs[f as usize].as_mut() else { continue };
                match (&mut tab.labels, on) {
                    (None, false) => continue,
                    (Some(p), true) if p.null == null && !moved => continue,
                    (Some(p), true) => p.null = null,
                    (None, true) => tab.labels = Some(PerPrefix { null, map: HashMap::new() }),
                    (Some(_), false) => {
                        for l in tab.labels.take().unwrap().map.into_values() {
                            self.drop_local_label(l);
                        }
                        continue;
                    }
                }
                let tab = self.insts[i].tabs[f as usize].as_mut().unwrap();
                for g in tab.groups.iter_mut().filter(|g| g.p.fam == l) {
                    g.force_all = true;
                    g.mark_all();
                }
                self.redecide(i);
            }
        }
        self.send_labels();
    }

    /// The configuration gives labels to prefixes; these are all.
    pub(super) fn label_bindings(&mut self, l: Vec<(rib_api::Prefix, u32)>) {
        let new: HashMap<_, _> = l.into_iter().collect();
        let old = std::mem::take(&mut self.labels.bound);
        let changed: Vec<rib_api::Prefix> = old.keys().chain(new.keys()).filter(|p| old.get(p) != new.get(p)).copied().collect();
        self.labels.bound = new;
        let Some(i) = self.insts.iter().position(|x| x.vrf == VrfId::DEFAULT && !x.conf.view) else { return };
        for p in changed {
            let f = if p.is_ipv6() { Family::V6Unicast } else { Family::V4Unicast };
            let Some(tab) = self.insts[i].tabs[f as usize].as_mut().filter(|t| t.labels.is_some()) else { continue };
            if let Some(d) = Prefix::new(p.addr(), p.len()).and_then(|p| tab.t.find_prefix(&p)) {
                tab.touch(d, true);
            }
        }
    }

    fn drop_local_label(&mut self, l: Local) {
        // The null labels lead nowhere.
        if l.label >= *Labels::DYNAMIC.start() {
            self.set_label(l.label, None);
        }
        if !l.index {
            self.give_label(l.label);
        }
    }

    /// After a decision: does the destination need a local label, and where
    /// should packets with it go?
    pub(super) fn label_update(&mut self, i: usize, f: Family, tab: &mut Tab, d: DestId) {
        let Some(old) = tab.labels.as_ref().map(|p| p.map.get(&d).copied()) else { return };
        // `Some(Some(x))`: by index.
        let want = tab.t.best(d).and_then(|b| {
            let a = &self.store.get(b.attr).attrs;
            (!ends_here(b, a)).then(|| attr::label_index(a))
        });
        let bound = want.is_some() && !self.labels.bound.is_empty() && self.insts[i].vrf == VrfId::DEFAULT && !self.insts[i].conf.view;
        let bound = tab.t.key(d).prefix(f).filter(|_| bound).and_then(|p| self.labels.bound.get(&rib_api::Prefix::new(p.addr, p.len)));
        let new = match want {
            None => None,
            Some(_) if bound.is_some() => bound.map(|l| (*l, true)),
            Some(Some(x)) => self.conf.srgb.and_then(|(a, b)| a.checked_add(x).filter(|l| *l <= b)).map(|l| (l, true)),
            Some(None) => match old {
                Some(l) if !l.index => Some((l.label, false)),
                _ => {
                    let l = self.take_label();
                    if l.is_none() {
                        self.labels.wait(i, f, d);
                    }
                    l.map(|l| (l, false))
                }
            },
        };
        let fib = tab.t.dest(d).fib;
        let new = new.map(|(label, index)| Local { label, index, fib });
        if new == old {
            return;
        }
        let moved = new.map(|n| (n.label, n.index)) != old.map(|o| (o.label, o.index));
        if let (Some(o), true) = (old, moved) {
            self.drop_local_label(o);
        }
        if let Some(n) = new.filter(|n| n.label >= *Labels::DYNAMIC.start()) {
            let vrf = self.insts[i].vrf;
            let action = self.follow(vrf, n.fib);
            self.set_label(n.label, action);
        }
        let map = &mut tab.labels.as_mut().unwrap().map;
        match new {
            Some(n) => map.insert(d, n),
            None => map.remove(&d),
        };
        if moved {
            for g in tab.groups.iter_mut().filter(|g| g.p.fam != f) {
                g.mark_force(d);
            }
        }
    }
}

pub fn explicit_null(f: Family) -> u32 {
    if f.afi_safi().0 == 2 { 2 } else { 0 }
}
