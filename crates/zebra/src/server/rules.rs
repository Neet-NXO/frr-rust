//! Rules come before routes. Filters and policy routing have to be complete in the kernel
//! before a route is written there, at the start as well as after a change.
//!
//! What a previous run has left is replaced as a whole. The filters from Flowspec come from
//! the neighbours of BGP, so the old ones stay until BGP says that it has them all.

use super::pbr::{Rule, MARK_RULE};
use super::*;

/// How long routes wait for rules that change all the time before it is their turn.
const PATIENCE: Duration = Duration::from_secs(5);
/// And how long that lasts at most.
const TURN: Duration = Duration::from_secs(1);
/// `nft` should not need as long as this.
const LATE: Duration = Duration::from_secs(30);
/// For BGP to connect, after all have their configuration.
const CONNECT: Duration = Duration::from_secs(1);
/// How long to wait for BGP if it does not say.
const LIMIT: Duration = Duration::from_secs(120);

#[derive(Default)]
pub(super) struct Rules {
    /// When our configuration was complete, and that of the others.
    pub loaded: Option<Instant>,
    pub all_loaded: Option<Instant>,
    /// When the first routes were allowed.
    pub open: Option<Instant>,
    /// Who wants to know that.
    told: Vec<Sender<()>>,
    blocked: Option<Instant>,
    late: bool,
    /// The filters have been written, or are being written.
    pub asked: bool,
    turn: Turn,
    old: Option<OldFlows>,
}

/// Rules that change all the time would keep the routes waiting for ever. They never go
/// without them, though: further changes wait instead, until the kernel has all rules so far
/// and then the routes.
#[derive(Clone, Copy, Default, PartialEq)]
enum Turn {
    #[default]
    Rules,
    /// The next changes wait, but the kernel does not have the last ones yet.
    Soon,
    Routes(Instant),
}

/// What the Flowspec filters of a previous run refer to.
#[derive(Default)]
struct OldFlows {
    since: Option<Instant>,
    limit: Option<Duration>,
    /// The new filters are being written.
    replaced: bool,
    marks: Vec<u32>,
    tables: BTreeSet<u32>,
    nexthops: HashSet<u32>,
}

impl Rules {
    /// The filters stay as they are for now.
    pub fn locked(&self) -> bool {
        self.turn != Turn::Rules
    }
    /// Filters of a previous run are still in effect.
    pub fn has_old(&self) -> bool {
        self.old.is_some()
    }
    pub fn old_marks(&self) -> impl Iterator<Item = &u32> {
        self.old.iter().flat_map(|o| &o.marks)
    }
    pub fn old_tables(&self) -> impl Iterator<Item = u32> + '_ {
        self.old.iter().flat_map(|o| o.tables.iter().copied())
    }
    /// Does an old filter need this rule of the kernel?
    pub fn needs(&self, r: &Rule) -> bool {
        r.priority == MARK_RULE && r.mark.is_some_and(|(m, _)| self.old_marks().any(|o| *o == m))
    }
    /// The next hops that the old filters need, of `all`.
    pub fn needed_nexthops(&self, all: &[KNexthop]) -> HashSet<u32> {
        let Some(o) = &self.old else { return HashSet::new() };
        let used = all.iter().filter(|n| o.nexthops.contains(&n.id));
        used.flat_map(|n| n.group.iter().map(|m| m.0).chain([n.id])).collect()
    }
    /// Note a route of a previous run.
    pub fn old_route(&mut self, table: u32, nhid: u32) {
        if let Some(o) = self.old.as_mut().filter(|o| o.tables.contains(&table)) {
            o.nexthops.insert(nhid);
        }
    }
}

impl Server {
    /// Keep the old Flowspec filters and what they need.
    pub(super) fn keep_old_flows(&mut self) {
        let mut o = OldFlows { since: Some(now()), ..Default::default() };
        for r in net::dump_rules(&mut self.ctl).into_iter().filter(|r| r.priority == MARK_RULE) {
            o.marks.extend(r.mark.map(|m| m.0));
            o.tables.insert(r.table);
        }
        // Those of VRFs belong to others.
        o.tables.remove(&(libc::RT_TABLE_MAIN as u32));
        for l in self.net.links.values().filter(|l| l.is_vrf()) {
            o.tables.remove(&l.table);
        }
        self.rules.old = Some(o);
    }

    /// Our configuration is complete; `all`: so is that of the protocols.
    pub(super) fn loaded(&mut self, all: bool, tell: Option<Sender<()>>) {
        if all {
            self.rules.all_loaded.get_or_insert_with(now);
        }
        if self.rules.loaded.is_none() {
            self.rules.loaded = Some(now());
            self.net_dirty = true;
            self.filters_dirty = true;
        }
        match tell {
            Some(t) if self.rules.open.is_none() => self.rules.told.push(t),
            Some(t) => {
                let _ = t.send(());
            }
            None => {}
        }
    }

    /// Whether routes may be written: the kernel has all rules. There is no other way, however
    /// long it takes.
    pub(super) fn rules_first(&mut self) -> bool {
        if self.rules.loaded.is_none() {
            return false;
        }
        let pending = self.filters.pending();
        if matches!(self.rules.turn, Turn::Routes(end) if end <= now() || self.rib.is_idle()) {
            self.rules.turn = Turn::Rules;
        }
        if self.rules.turn == Turn::Rules && self.rules.asked && self.rules.blocked.is_some_and(|t| now() >= t + PATIENCE) {
            self.rules.turn = Turn::Soon;
        }
        if self.rules.turn == Turn::Soon && !pending {
            self.rules.turn = Turn::Routes(now() + TURN);
        }
        let busy = self.net_dirty || self.filters_dirty || pending || self.pbr.unfinished;
        if busy && !matches!(self.rules.turn, Turn::Routes(_)) {
            let t = *self.rules.blocked.get_or_insert_with(now);
            if !self.rules.late && now() >= t + LATE {
                self.rules.late = true;
                crate::log!("the packet filters are not complete after {} s; the routes are still waiting for them", LATE.as_secs());
            }
            return false;
        }
        self.rules.blocked = None;
        self.rules.late = false;
        if self.rules.open.is_none() {
            self.rules.open = Some(now());
            for t in self.rules.told.drain(..) {
                let _ = t.send(());
            }
            // What a previous run has left can go now.
            self.sweep_at = Some(now());
        }
        true
    }

    pub(super) fn rules_next(&self) -> Option<Instant> {
        let r = &self.rules;
        let patience = r.blocked.filter(|_| r.turn == Turn::Rules && r.asked).map(|t| t + PATIENCE);
        let late = r.blocked.filter(|_| !r.late).map(|t| t + LATE);
        let end = if let Turn::Routes(t) = r.turn { Some(t) } else { None };
        [patience, late, end, self.old_flows_end()].into_iter().flatten().min()
    }

    pub(super) fn limit_old_flows(&mut self, limit: Option<Duration>) {
        if let Some(o) = &mut self.rules.old {
            o.limit = limit;
        }
    }

    /// It is there, or will be back.
    pub(super) fn has_bgp(&self) -> bool {
        self.holds.contains_key(&Proto::Bgp) || self.clients.values().any(|c| c.proto == Proto::Bgp)
    }

    /// When the old Flowspec filters go at the latest.
    fn old_flows_end(&self) -> Option<Instant> {
        let o = self.rules.old.as_ref().filter(|o| !o.replaced)?;
        if self.has_bgp() {
            // BGP itself goes on without neighbours that do not answer. This is for when it hangs.
            return Some(o.since? + o.limit.unwrap_or(LIMIT) + Duration::from_secs(5));
        }
        self.rules.all_loaded.map(|t| t + CONNECT)
    }

    /// BGP has all rules, or there will be none.
    pub(super) fn flows_complete(&mut self) {
        let g = self.rib.generation(Proto::Bgp);
        self.net_dirty |= !self.own.flows.purge(|o| o.0 == Proto::Bgp && o.1 != g).is_empty();
        if let Some(o) = self.rules.old.as_mut().filter(|o| !o.replaced) {
            o.replaced = true;
            self.filters.release(&[filter::FLOWS]);
            self.filters_dirty = true;
        }
    }

    pub(super) fn rules_timer(&mut self) {
        if self.old_flows_end().is_some_and(|t| t <= now()) {
            self.flows_complete();
        }
        // With the routes of the previous run, if those are still there.
        let written = !self.net_dirty && !self.filters_dirty && !self.filters.pending();
        if written && self.rules.loaded.is_some() && self.rules.old.as_ref().is_some_and(|o| o.replaced) {
            self.rules.old = None;
            if self.restart.is_none() {
                self.sweep_kernel();
            }
        }
    }
}
