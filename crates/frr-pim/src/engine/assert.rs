//! Asserts: which of several routers on a link forwards (RFC 7761, 4.6).

use super::*;
use crate::wire::pim::{Assert as Message, Metric};

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Assert {
    pub vif: u8,
    /// We are the one who forwards.
    pub won: bool,
    pub winner: IpAddr,
    pub metric: Metric,
    pub at: Ms,
    pub since: Ms,
}

/// Which interfaces the conditions of the state machine hold for.
pub struct Conditions {
    /// CouldAssert
    pub could: VifSet,
    /// AssertTrackingDesired
    pub tracking: VifSet,
    /// Our metric where `could` holds.
    pub metric: Metric,
}

impl Engine {
    pub fn conditions(&self, s: Option<IpAddr>, g: IpAddr) -> Conditions {
        let none = Conditions { could: 0, tracking: 0, metric: Metric::INFINITE };
        let Some(e) = self.groups.get(&g) else { return none };
        if let (Kind::Dense, Some(s)) = (e.kind, s) {
            let Some(x) = e.sources.get(&s) else { return none };
            let metric = Metric { rpt: false, pref: x.rpf.distance as u32, metric: x.rpf.metric };
            // Without a route, or as long as we do not know it yet, we forward nothing, and the metric
            // would be the best of all.
            let could = if x.rpf.vif.is_some() { (self.dense_set | self.dense_wanted(s, g)) & !x.rpf.set() } else { 0 };
            return Conditions { could, tracking: self.dense_set, metric };
        }
        let empty = Star::default();
        let st = e.star.as_deref().unwrap_or(&empty);
        let rpf_rp = e.rpf.set();
        // Who forwards to the links of an MLAG pair is decided between the two.
        let dr = self.dr_set | self.mlag.shared;
        let (joins, members) = (st.e.join_set(), st.e.include & (dr | st.e.asserts.iter().filter(|a| a.won).fold(0, |s, a| s | bit(a.vif))));
        let star = joins | members;
        let Some(s) = s else {
            let metric = Metric { rpt: true, pref: e.rpf.distance as u32, metric: e.rpf.metric };
            let could = if e.rp_is_me || e.rpf.vif.is_some() { star & !rpf_rp & !st.mute } else { 0 };
            return Conditions { could, tracking: star | if st.e.joined { rpf_rp } else { 0 }, metric };
        };
        let old = e.sources.get(&s).map(|x| x.rpf).unwrap_or_default();
        let rpf = self.way(s, g, &old);
        let no = Sg::default();
        let x = e.sources.get(&s).map_or(&no, |b| &**b);
        let own = x.e.join_set() | x.e.include & (dr | x.e.asserts.iter().filter(|a| a.won).fold(0, |s, a| s | bit(a.vif)));
        // Who has lost the Assert for the group does not serve its members, even next to the RP.
        let members = members & !st.e.losers();
        let wanted = joins & !x.rpt_set() & !(st.e.losers() & !rpf_rp) | members & !(x.exclude & self.dr_set) | own;
        let could = if rpf.vif.is_some() && (x.spt || e.kind != Kind::Asm || rpf.connected) { wanted & !rpf.set() & !x.mute } else { 0 };
        let mut tracking = wanted;
        if x.e.joined {
            tracking |= rpf.set();
        }
        if st.e.joined && !x.spt {
            tracking |= rpf_rp;
        }
        Conditions { could, tracking, metric: Metric { rpt: false, pref: rpf.distance as u32, metric: rpf.metric } }
    }

    fn asserts(&mut self, s: Option<IpAddr>, g: IpAddr) -> &mut Vec<Assert> {
        match s {
            None => &mut self.star(g).e.asserts,
            Some(s) => &mut self.sg(s, g).e.asserts,
        }
    }
    fn assert_on(&self, v: u8, s: Option<IpAddr>, g: IpAddr) -> Option<Assert> {
        let e = match s {
            None => &self.find_star(g)?.e,
            Some(s) => &self.find(s, g)?.e,
        };
        e.asserts.iter().find(|a| a.vif == v).copied()
    }
    fn changed(&mut self, s: Option<IpAddr>, g: IpAddr) {
        match s {
            None => self.touch_star(g),
            Some(s) => self.touch(s, g),
        }
    }

    fn send_assert(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr, metric: Metric) {
        let m = Message { group: g, source: s.unwrap_or(self.any()), metric };
        self.send_pim(v, pim::ASSERT, |b| m.encode(b));
        if let Some(x) = self.vif_mut(v) {
            x.stats.assert_tx += 1;
        }
    }

    pub(super) fn win(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr, metric: Metric) {
        let Some(x) = self.vif(v) else { return };
        let at = self.now + x.conf.assert_interval.saturating_sub(x.conf.assert_override()).max(100) as Ms;
        self.set_assert(s, g, Assert { vif: v, won: true, winner: x.addr, metric, at, since: self.now });
        self.send_assert(v, s, g, metric);
    }
    fn lose(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr, winner: IpAddr, metric: Metric) {
        let Some(x) = self.vif(v) else { return };
        let at = self.now + x.conf.assert_interval as Ms;
        self.set_assert(s, g, Assert { vif: v, won: false, winner, metric, at, since: self.now });
        if let (Some(s), Some(Kind::Dense)) = (s, self.groups.get(&g).map(|e| e.kind)) {
            self.dense_lost(v, winner, s, g);
        }
    }
    fn set_assert(&mut self, s: Option<IpAddr>, g: IpAddr, a: Assert) {
        let l = self.asserts(s, g);
        match l.iter_mut().find(|x| x.vif == a.vif) {
            Some(x) => *x = Assert { since: if x.won == a.won { x.since } else { a.since }, ..a },
            None => l.push(a),
        }
        self.changed(s, g);
    }
    fn end_assert(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr) {
        self.asserts(s, g).retain(|a| a.vif != v);
        self.changed(s, g);
    }

    /// The state machine for a message. True if there is state afterwards, or was.
    fn assert_event(&mut self, v: u8, from: IpAddr, s: Option<IpAddr>, g: IpAddr, m: Metric) -> bool {
        let c = self.conditions(s, g);
        let Some(me) = self.vif(v).map(|x| x.addr) else { return false };
        let mine = if c.could & bit(v) != 0 { c.metric } else { Metric::INFINITE };
        // For (S,G), a message about the RP tree is always the worse one.
        let foreign = s.is_some() && m.rpt;
        let worse = foreign || mine.better(me, &m, from);
        match self.assert_on(v, s, g) {
            None if worse => {
                if c.could & bit(v) == 0 {
                    return false;
                }
                self.win(v, s, g, mine);
            }
            None => {
                if c.tracking & bit(v) == 0 {
                    return false;
                }
                self.lose(v, s, g, from, m);
            }
            Some(a) if a.won => {
                if worse { self.win(v, s, g, mine) } else { self.lose(v, s, g, from, m) }
            }
            Some(a) => {
                if from == a.winner {
                    if worse { self.end_assert(v, s, g) } else { self.lose(v, s, g, from, m) }
                } else if !foreign && m.better(from, &a.metric, a.winner) {
                    self.lose(v, s, g, from, m);
                }
            }
        }
        true
    }

    pub(super) fn assert_received(&mut self, v: u8, from: IpAddr, m: Message) {
        self.vif_mut(v).expect("exists").stats.assert_rx += 1;
        // For a moment both may forward, for example when the link between them is repaired.
        // Who goes on is not decided here.
        if self.mlag.shared & bit(v) != 0 && self.mlag.pair.as_ref().is_some_and(|p| p.others.contains(&from)) {
            return;
        }
        let s = Some(m.source).filter(|s| !s.is_unspecified());
        let kind = self.kind_of(m.group);
        if let Some(s) = s {
            let had = self.assert_on(v, Some(s), m.group).is_some();
            if self.assert_event(v, from, Some(s), m.group, m.metric) && (had || !m.metric.rpt) {
                return;
            }
        }
        if m.metric.rpt && kind == Kind::Asm && self.find_star(m.group).is_some() {
            self.assert_event(v, from, None, m.group, m.metric);
        }
    }

    /// A packet came in where we send it out: somebody else forwards it too.
    pub(super) fn data_on_oif(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        if self.vif(v).is_none_or(|x| x.neighbors.is_empty()) {
            return;
        }
        for s in [Some(s), None] {
            let c = self.conditions(s, g);
            if c.could & bit(v) != 0 {
                if self.assert_on(v, s, g).is_none_or(|a| a.won) {
                    self.win(v, s, g, c.metric);
                }
                return;
            }
        }
    }

    /// End what the conditions no longer allow.
    pub(super) fn check_asserts(&mut self, s: Option<IpAddr>, g: IpAddr) {
        let Some(e) = self.entry_mut(s, g) else { return };
        if e.asserts.is_empty() {
            return;
        }
        let list = e.asserts.clone();
        let c = self.conditions(s, g);
        for a in list {
            let b = bit(a.vif);
            let me = self.vif(a.vif).map_or(self.any(), |x| x.addr);
            let end = if a.won { c.could & b == 0 } else { c.tracking & b == 0 || c.could & b != 0 && c.metric.better(me, &a.metric, a.winner) };
            if end {
                if a.won {
                    // AssertCancel
                    self.send_assert(a.vif, s, g, Metric::INFINITE);
                }
                if let Some(e) = self.entry_mut(s, g) {
                    e.asserts.retain(|x| x.vif != a.vif);
                }
            }
        }
    }

    pub(super) fn assert_timers(&mut self, s: Option<IpAddr>, g: IpAddr) {
        let now = self.now;
        let Some(e) = self.entry_mut(s, g) else { return };
        let due: Vec<Assert> = e.asserts.iter().filter(|a| a.at <= now).copied().collect();
        for a in due {
            if a.won {
                let m = self.conditions(s, g).metric;
                self.win(a.vif, s, g, m);
            } else {
                self.end_assert(a.vif, s, g);
            }
        }
    }

    /// The winner is gone or has restarted.
    pub(super) fn assert_winner_gone(&mut self, v: u8, winner: IpAddr) {
        let lost = |e: &mut Entry| {
            let n = e.asserts.len();
            e.asserts.retain(|a| a.won || a.vif != v || a.winner != winner);
            e.asserts.len() != n
        };
        for (g, e) in &mut self.groups {
            if e.star.as_mut().is_some_and(|x| lost(&mut x.e)) {
                e.mark_star(*g, &mut self.dirty);
            }
            for (s, x) in &mut e.sources {
                if lost(&mut x.e) {
                    x.mark(*s, *g, &mut self.dirty);
                }
            }
        }
    }

    /// Someone downstream chose us in spite of a lost Assert.
    pub(super) fn join_seen_by_winner(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr) {
        if self.assert_on(v, s, g).is_some_and(|a| !a.won) {
            self.end_assert(v, s, g);
        }
    }
}
