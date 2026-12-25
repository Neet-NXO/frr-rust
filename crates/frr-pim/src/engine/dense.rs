//! Dense mode (RFC 3973): packets go everywhere, and who does not want them
//! says so. For groups without an RP on interfaces that allow it.

use super::jp::holdtime;
use super::*;
use crate::wire::pim::{JoinPrune, StateRefresh};

/// How long to wait for the answer to a Graft.
const GRAFT_RETRY: Ms = 3000;
/// Prunes are repeated for as long as packets come nevertheless.
const PRUNE_AGAIN: Ms = 59_000;
/// The first may come before the other router knows of the source.
const PRUNE_FIRST: Ms = 4_000;
const REFRESH: Ms = 60_000;
const REFRESH_TTL: u8 = 16;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum DenseState {
    #[default]
    Forwarding,
    Pruned,
    /// A Graft is on its way.
    AckPending,
}

/// What we have told the router towards the source.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Dense {
    pub state: DenseState,
    pub to: Option<(u8, IpAddr)>,
    pub graft_at: Ms,
    /// No other Prune before this.
    pub prune_at: Ms,
    prune_gap: Ms,
    /// To object to a Prune of somebody else. The highest time: as soon as the way is known.
    pub(super) join_at: Ms,
    /// We are next to the source and send State Refreshes.
    pub refresh_at: Ms,
    round: u8,
}

impl Dense {
    pub(super) fn deadline(&self) -> [Ms; 3] {
        [self.graft_at, self.join_at, self.refresh_at]
    }
}

impl Engine {
    /// Is it a group for dense mode? With an RP only if no interface does sparse mode.
    pub(super) fn is_dense(&self, g: IpAddr) -> bool {
        if self.dense_set == 0 || !self.dm_list_permits(g) {
            return false;
        }
        let sparse = self.active().any(|x| x.conf.pim && matches!(x.conf.mode, Mode::Sparse | Mode::SparseDense) && !x.link.loopback);
        !sparse || self.rp_for(g).is_none()
    }
    fn dm_list_permits(&self, g: IpAddr) -> bool {
        self.conf.dm_list.as_ref().is_none_or(|l| self.filters.prefix_list(l, rib_api::Prefix::host(g)) != Match::Deny)
    }

    /// Interfaces that get everything until somebody prunes it.
    fn flooded(&self) -> VifSet {
        self.active().filter(|x| self.dense_set & bit(x.vif) != 0 && !x.neighbors.is_empty()).fold(0, |s, x| s | bit(x.vif))
    }

    /// Where the packets are wanted, before Asserts.
    pub(super) fn dense_wanted(&self, s: IpAddr, g: IpAddr) -> VifSet {
        let Some(e) = self.groups.get(&g) else { return 0 };
        let group = e.star.as_ref().map_or(0, |x| x.e.include);
        let (pruned, members) = e.sources.get(&s).map_or((0, group), |x| (x.rpt_set(), group & !x.exclude | x.e.include));
        let all = (self.flooded() & !pruned | members) & !e.blocked;
        vifs(all).filter(|v| !self.filtered(*v, s, g)).fold(0, |s, v| s | bit(v))
    }

    pub(super) fn recompute_dense(&mut self, s: IpAddr, g: IpAddr) {
        let wanted = self.dense_wanted(s, g);
        let now = self.now;
        let x = self.find_mut(s, g).expect("exists");
        // Leave the state of sparse mode behind. A Prune would be taken for one of
        // dense mode.
        x.e.joins.clear();
        (x.e.joined, x.e.joined_to, x.e.join_at) = (false, None, 0);
        x.rpt_pruned = false;
        (x.reg, x.reg_at) = (Reg::NoInfo, 0);
        if x.idle == 0 && x.kat == 0 {
            // No packets for a long time.
            x.rpt.clear();
            x.e.asserts.clear();
        }
        let gone = x.is_empty();
        let olist = if gone { 0 } else { wanted & !x.rpf.set() & !(x.e.losers() & !x.rpf.set()) };
        x.spt = x.rpf.vif.is_some();
        (x.olist, x.olist_rpt) = (olist, 0);
        let (rpf, up) = (x.rpf, x.upstream());
        let mut d = x.dm.take().unwrap_or_default();
        if x.poll_at == 0 && !gone {
            x.poll_at = now + POLL;
        }
        d.refresh_at = match (rpf.connected && !gone, d.refresh_at) {
            (false, _) => 0,
            (true, 0) => now + REFRESH,
            (true, t) => t,
        };
        let mut graft = false;
        if d.to != up {
            // Whatever the old one knew, the new one does not. It may have a Prune of ours from
            // before, also if there was no way for some time.
            graft = (d.to.is_some() || d.state == DenseState::Pruned) && up.is_some() && olist != 0;
            let state = if up.is_none() { DenseState::Pruned } else { DenseState::Forwarding };
            let join_at = match (d.to, d.join_at) {
                (None, Ms::MAX) => now,
                (None, t) => t,
                _ => 0,
            };
            d = Box::new(Dense { state, to: up, refresh_at: d.refresh_at, join_at, ..Dense::default() });
        }
        if let Some(to) = up.filter(|_| !gone) {
            let prune = olist == 0 && d.state != DenseState::Pruned;
            graft |= olist != 0 && d.state == DenseState::Pruned;
            if prune {
                (d.state, d.graft_at, d.join_at, d.prune_at, d.prune_gap) = (DenseState::Pruned, 0, 0, now + PRUNE_FIRST, PRUNE_FIRST);
                self.find_mut(s, g).expect("exists").poll_at = now + PRUNE_FIRST;
                self.dense_send_prune(to, s, g);
            } else if graft {
                (d.state, d.graft_at) = (DenseState::AckPending, now + GRAFT_RETRY);
            }
        }
        self.find_mut(s, g).expect("exists").dm = Some(d);
        if let (true, Some(to)) = (graft, up) {
            self.send_graft(to, s, g);
        }
        self.install(Some(s), g, rpf.vif.filter(|_| !gone).map(|i| (i, olist)));
        if gone {
            self.remove_sg(s, g);
        } else {
            self.arm(Some(s), g);
        }
    }

    /// For as long as a Prune of ours holds on `v`, only we can take it back.
    fn dense_life(&self, v: u8) -> Ms {
        self.conf.keep_alive.max(holdtime(self.join_period(v))) as Ms * 1000
    }
    fn dense_send_prune(&mut self, to: (u8, IpAddr), s: IpAddr, g: IpAddr) {
        let until = self.now + self.dense_life(to.0);
        let x = self.find_mut(s, g).expect("exists");
        x.idle = x.idle.max(until);
        self.send_jp(to, Some(s), g, false);
    }

    fn send_graft(&mut self, to: (u8, IpAddr), s: IpAddr, g: IpAddr) {
        let m = JoinPrune { upstream: to.1, holdtime: 0, groups: vec![pim::JpGroup { group: g, joins: vec![pim::JpSource { addr: s, flags: 0 }], prunes: vec![] }] };
        self.send_unicast(to, pim::GRAFT, |b| m.encode(b));
        self.vif_mut(to.0).expect("exists").stats.graft_tx += 1;
    }
    fn send_unicast(&mut self, to: (u8, IpAddr), ty: u8, f: impl FnOnce(&mut Vec<u8>)) {
        let x = self.vif(to.0).expect("exists");
        let to = SendTo { ifindex: x.link.ifindex, src: x.addr, dst: to.1, proto: pim::PROTO, ttl: 1 };
        let m = pim::message(ty, 0, to.src, to.dst, f);
        self.io.send(to, &m);
    }

    pub(super) fn graft_received(&mut self, v: u8, src: IpAddr, body: &[u8]) {
        let x = self.vif_mut(v).expect("exists");
        x.stats.graft_rx += 1;
        let Some(m) = JoinPrune::decode(body).filter(|m| x.is_mine(m.upstream)) else { return };
        for (j, g) in m.groups.iter().flat_map(|g| g.joins.iter().map(move |j| (j.addr, g.group))) {
            self.dense_join(v, j, g);
        }
        x_stats(self, v, |s| s.graft_ack_tx += 1);
        self.send_unicast((v, src), pim::GRAFT_ACK, |b| b.extend_from_slice(body));
    }

    pub(super) fn graft_ack_received(&mut self, v: u8, src: IpAddr, body: &[u8]) {
        x_stats(self, v, |s| s.graft_ack_rx += 1);
        let Some(m) = JoinPrune::decode(body) else { return };
        for (s, g) in m.groups.iter().flat_map(|g| g.joins.iter().map(move |j| (j.addr, g.group))) {
            if let Some(d) = self.find_mut(s, g).and_then(|x| x.dm.as_mut()) {
                if d.to == Some((v, src)) && d.state == DenseState::AckPending {
                    (d.state, d.graft_at) = (DenseState::Forwarding, 0);
                }
            }
        }
    }

    /// A router on the interface wants the packets after all.
    pub(super) fn dense_join(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        if let Some(x) = self.find_mut(s, g) {
            let n = x.rpt.len();
            x.rpt.retain(|d| d.vif != v);
            if x.rpt.len() != n {
                self.touch(s, g);
            }
            self.join_seen_by_winner(v, Some(s), g);
        }
    }

    pub(super) fn dense_prune(&mut self, v: u8, s: IpAddr, g: IpAddr, hold: u16, wait: Ms) {
        let now = self.now;
        let Some(x) = self.find_mut(s, g).filter(|x| x.rpf.vif != Some(v)) else { return };
        let expires = if hold == 0xffff { Ms::MAX } else { now + hold as Ms * 1000 };
        match x.rpt.iter_mut().find(|d| d.vif == v) {
            Some(d) => (d.expires, d.hold) = (d.expires.max(expires), hold),
            None => x.rpt.push(Down { vif: v, expires, prune_at: if wait == 0 { 0 } else { now + wait }, since: now, hold }),
        }
        self.touch(s, g);
    }

    /// Another router on the link has told `to` that it does (not) want the packets.
    pub(super) fn dense_overheard(&mut self, to: (u8, IpAddr), s: IpAddr, g: IpAddr, join: bool) {
        let soon = self.now + self.t_override(to.0);
        let Some(x) = self.find_mut(s, g) else { return };
        let Some(d) = x.dm.as_mut().filter(|d| d.to.is_none_or(|t| t == to) && x.olist != 0) else { return };
        d.join_at = match (join, d.join_at) {
            (true, _) => 0,
            (false, 0) => soon,
            (false, t) => t.min(soon),
        };
        self.arm(Some(s), g);
    }

    /// A packet came in where it should not.
    pub(super) fn dense_wrong_vif(&mut self, v: u8, s: IpAddr, g: IpAddr) {
        let Some(x) = self.vif(v) else { return };
        // Elsewhere an Assert decides. With only one other end it is clear who has
        // to know that the packets are not needed.
        let rpf = self.find(s, g).is_some_and(|y| y.rpf.vif == Some(v));
        if self.dense_set & bit(v) != 0 && !rpf && x.link.pointopoint {
            for a in x.neighbors.keys().copied().collect::<Vec<_>>() {
                self.send_jp((v, a), Some(s), g, false);
            }
        }
    }

    /// We need not forward to an interface, because another router does. If we do
    /// not need the packets there either, it should know.
    pub(super) fn dense_lost(&mut self, v: u8, winner: IpAddr, s: IpAddr, g: IpAddr) {
        let Some(e) = self.groups.get(&g) else { return };
        let member = e.star.as_ref().map_or(0, |x| x.e.include) | e.sources.get(&s).map_or(0, |x| x.e.include | x.rpf.set());
        if member & bit(v) == 0 {
            self.send_jp((v, winner), Some(s), g, false);
        }
    }

    pub(super) fn dense_timer(&mut self, s: IpAddr, g: IpAddr) {
        let now = self.now;
        let due = |t: Ms| t != 0 && t <= now;
        let Some(d) = self.find(s, g).and_then(|x| x.dm.as_deref()).cloned() else { return };
        let get = |e: &mut Engine, f: &dyn Fn(&mut Dense)| f(e.find_mut(s, g).and_then(|x| x.dm.as_deref_mut()).expect("exists"));
        if due(d.graft_at) {
            get(self, &|d| d.graft_at = now + GRAFT_RETRY);
            if let Some(to) = d.to {
                self.send_graft(to, s, g);
            }
        }
        if due(d.join_at) {
            // It cannot be told before the way is known.
            get(self, &|d| d.join_at = if d.to.is_some() { 0 } else { Ms::MAX });
            if let Some(to) = d.to {
                self.send_jp(to, Some(s), g, true);
            }
        }
        if due(d.refresh_at) {
            get(self, &|d| (d.refresh_at, d.round) = (now + REFRESH, (d.round + 1) % 3));
            if let Some(x) = self.find(s, g).filter(|x| x.kat != 0 || x.idle != 0) {
                let m = StateRefresh {
                    group: g, source: s, originator: self.any(), metric: pim::Metric { rpt: false, pref: x.rpf.distance as u32, metric: x.rpf.metric },
                    masklen: if self.v6 { 128 } else { 32 }, ttl: REFRESH_TTL,
                    prune_indicator: false, prune_now: d.round == 2, assert_override: false, interval: (REFRESH / 1000) as u8,
                };
                self.refresh_out(m);
            }
        }
    }

    /// Packets still come although we have sent a Prune.
    pub(super) fn dense_active(&mut self, s: IpAddr, g: IpAddr) {
        let now = self.now;
        let Some(x) = self.find_mut(s, g) else { return };
        let Some(d) = x.dm.as_mut() else { return };
        if let (DenseState::Pruned, Some(to), true) = (d.state, d.to, d.prune_at <= now) {
            d.prune_gap = (d.prune_gap * 2).min(PRUNE_AGAIN);
            d.prune_at = now + d.prune_gap;
            x.poll_at = x.poll_at.min(d.prune_at);
            self.dense_send_prune(to, s, g);
        }
    }

    fn refresh_out(&mut self, m: StateRefresh) {
        let (now, s, g) = (self.now, m.source, m.group);
        let to = self.flooded();
        let Some(x) = self.find_mut(s, g) else { return };
        let to = to & !x.rpf.set() & !x.e.losers();
        let (pruned, asserting) = (x.rpt_set(), x.e.asserts.iter().fold(0, |s, a| s | bit(a.vif)));
        // Prunes stay for as long as they are refreshed.
        for d in x.rpt.iter_mut().filter(|d| to & bit(d.vif) != 0 && d.hold != 0xffff) {
            d.expires = now + d.hold as Ms * 1000;
        }
        let own = m.originator.is_unspecified();
        for v in vifs(to) {
            let Some(x) = self.vif(v) else { continue };
            let originator = if own { x.addr } else { m.originator };
            let m = StateRefresh { originator, prune_indicator: pruned & bit(v) != 0, assert_override: asserting & bit(v) == 0, ..m };
            self.send_pim(v, pim::STATE_REFRESH, |b| m.encode(b));
            x_stats(self, v, |s| s.state_refresh_tx += 1);
        }
    }

    pub(super) fn state_refresh_received(&mut self, v: u8, src: IpAddr, m: StateRefresh) {
        x_stats(self, v, |s| s.state_refresh_rx += 1);
        let (now, s, g) = (self.now, m.source, m.group);
        if self.dense_set & bit(v) == 0 || self.kind_of(g) != Kind::Dense {
            return;
        }
        let life = self.dense_life(v);
        if m.prune_indicator && self.find(s, g).is_none() && self.routable(s, g) && !self.filtered(v, s, g) {
            // Pruned by somebody, and we did not object. That is made up for as soon as the way is known.
            let x = self.sg(s, g);
            (x.idle, x.dm) = (now + life, Some(Box::new(Dense { join_at: Ms::MAX, ..Dense::default() })));
            return self.touch(s, g);
        }
        let Some(x) = self.find_mut(s, g) else { return };
        if x.rpf.vif != Some(v) || x.upstream() != Some((v, src)) {
            // It says who forwards here, as an Assert does.
            self.assert_received(v, src, pim::Assert { group: g, source: s, metric: m.metric });
            return;
        }
        // The source sends, even if we see nothing of it.
        x.idle = x.idle.max(now + life);
        let wait = self.t_override(v);
        let x = self.find_mut(s, g).expect("exists");
        let wants = x.olist != 0;
        let mut again = false;
        if let Some(d) = &mut x.dm {
            match (d.state, m.prune_indicator) {
                (DenseState::Pruned, true) => {
                    d.prune_at = now + PRUNE_AGAIN;
                    again = m.prune_now;
                }
                (DenseState::Pruned, false) => again = d.prune_at <= now || m.prune_now,
                (DenseState::Forwarding, true) if wants => d.join_at = now + wait,
                (DenseState::AckPending, false) => (d.state, d.graft_at) = (DenseState::Forwarding, 0),
                _ => {}
            }
        }
        if again {
            if let Some(d) = &mut x.dm {
                d.prune_at = now + PRUNE_AGAIN;
            }
            self.dense_send_prune((v, src), s, g);
        }
        self.arm(Some(s), g);
        if m.ttl > 1 {
            let metric = self.find(s, g).map(|x| pim::Metric { rpt: false, pref: x.rpf.distance as u32, metric: x.rpf.metric }).expect("exists");
            self.refresh_out(StateRefresh { ttl: m.ttl - 1, metric, ..m });
        }
    }

    /// A router has appeared: it gets everything first.
    pub(super) fn dense_neighbor(&mut self, v: u8) {
        if self.dense_set & bit(v) == 0 {
            return;
        }
        for (g, e) in self.groups.iter_mut().filter(|e| e.1.kind == Kind::Dense) {
            for (s, x) in &mut e.sources {
                let n = x.rpt.len();
                x.rpt.retain(|d| d.vif != v);
                if x.rpt.len() != n {
                    x.mark(*s, *g, &mut self.dirty);
                }
            }
        }
    }
}

fn x_stats(e: &mut Engine, v: u8, f: impl FnOnce(&mut IfStats)) {
    if let Some(x) = e.vif_mut(v) {
        f(&mut x.stats);
    }
}
