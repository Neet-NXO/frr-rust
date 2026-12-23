//! Join/Prune messages (RFC 7761, 4.5).

use super::*;
use crate::wire::pim::{JoinPrune, JpGroup, JpSource, RPT, SPARSE, WC};

#[derive(Default)]
struct Pending {
    /// Join or Prune, and the RP. The group may be gone when it is sent.
    star: Option<(bool, IpAddr)>,
    sg: BTreeMap<IpAddr, bool>,
    rpt: BTreeMap<IpAddr, bool>,
}

/// Messages to be sent when the current event has been dealt with, so that what
/// belongs together shares packets.
#[derive(Default)]
pub struct Queue {
    to: BTreeMap<(u8, IpAddr), BTreeMap<IpAddr, Pending>>,
}

impl Queue {
    pub(super) fn forget(&mut self, v: u8) {
        self.to.retain(|k, _| k.0 != v);
    }
    fn group(&mut self, to: (u8, IpAddr), g: IpAddr) -> &mut Pending {
        self.to.entry(to).or_default().entry(g).or_default()
    }
}

fn holdtime(period: Ms) -> u16 {
    (period / 1000 * 7 / 2).min(0xfffe) as u16
}

impl Engine {
    /// Queue a Join (or Prune) for (S,G), or for (*,G) without `s`.
    pub(super) fn send_jp(&mut self, to: (u8, IpAddr), s: Option<IpAddr>, g: IpAddr, join: bool) {
        if self.vif(to.0).is_none() || self.pim_set & bit(to.0) == 0 {
            return;
        }
        let rp = self.groups.get(&g).and_then(|e| e.rp);
        let p = self.out.group(to, g);
        if let Some(s) = s {
            p.sg.insert(s, join);
        } else {
            p.star = rp.map(|r| (join, r));
        }
    }
    pub(super) fn send_rpt(&mut self, to: (u8, IpAddr), s: IpAddr, g: IpAddr, join: bool) {
        if self.vif(to.0).is_some() {
            self.out.group(to, g).rpt.insert(s, join);
        }
    }

    pub(super) fn flush_jp(&mut self) {
        for ((v, to), groups) in std::mem::take(&mut self.out.to) {
            let mut l = vec![];
            for (g, p) in groups {
                l.push(self.jp_group(g, p));
            }
            self.send_groups(v, to, l);
        }
    }

    fn jp_group(&self, g: IpAddr, mut p: Pending) -> JpGroup {
        let e = self.groups.get(&g);
        if let Some((true, _)) = p.star {
            // A Join(*,G) cancels all Prunes from the RP tree that are not in the
            // same message.
            if let Some(e) = e {
                p.rpt.extend(e.sources.iter().filter(|x| x.1.rpt_pruned).map(|(s, _)| (*s, false)));
            }
            p.rpt.retain(|_, join| !*join);
        }
        let mut m = JpGroup { group: g, joins: vec![], prunes: vec![] };
        let mut add = |join: bool, addr: IpAddr, flags: u8| if join { &mut m.joins } else { &mut m.prunes }.push(JpSource { addr, flags });
        if let Some((j, rp)) = p.star {
            add(j, rp, SPARSE | WC | RPT);
        }
        let sparse = if e.is_some_and(|e| e.kind == Kind::Dense) { 0 } else { SPARSE };
        p.sg.iter().for_each(|(s, j)| add(*j, *s, sparse));
        p.rpt.iter().for_each(|(s, j)| add(*j, *s, SPARSE | RPT));
        m
    }

    /// Send, in as many packets as the MTU requires.
    fn send_groups(&mut self, v: u8, to: IpAddr, list: Vec<JpGroup>) {
        let Some(x) = self.vif(v) else { return };
        let a = if self.v6 { 16 } else { 4 };
        let max = (x.link.mtu.clamp(576, 9000) as usize) - if self.v6 { 40 } else { 24 } - 4 - (a + 2) - 4;
        let hold = holdtime(self.join_period(v));
        let (group, source) = (a + 4 + 4, a + 4);
        let mut msg: Vec<JpGroup> = vec![];
        let mut len = 0;
        let mut out = vec![];
        for g in list {
            let mut rest = g;
            loop {
                if len + group + source > max || msg.len() == 255 {
                    out.push(std::mem::take(&mut msg));
                    len = 0;
                }
                let room = ((max - len - group) / source).min(60_000);
                let all = rest.joins.len() + rest.prunes.len();
                if all <= room {
                    len += group + all * source;
                    msg.push(rest);
                    break;
                }
                // The Join(*,G) must have its Prunes with it, as many as fit.
                if !msg.is_empty() && all * source + group <= max {
                    out.push(std::mem::take(&mut msg));
                    len = 0;
                    continue;
                }
                let j = rest.joins.len().min(room);
                let p = room - j;
                let more = JpGroup { group: rest.group, joins: rest.joins.split_off(j), prunes: rest.prunes.split_off(p) };
                msg.push(std::mem::replace(&mut rest, more));
                out.push(std::mem::take(&mut msg));
                len = 0;
            }
        }
        if !msg.is_empty() {
            out.push(msg);
        }
        for groups in out {
            let (j, p) = groups.iter().fold((0, 0), |n, g| (n.0 + g.joins.len() as u32, n.1 + g.prunes.len() as u32));
            let m = JoinPrune { upstream: to, holdtime: hold, groups };
            self.send_pim(v, pim::JOIN_PRUNE, |b| m.encode(b));
            let st = &mut self.vif_mut(v).expect("exists").stats;
            st.join_tx += j;
            st.prune_tx += p;
        }
    }

    /// With several routers on the link, repeat a Prune that has taken effect: who
    /// has not heard it can still object.
    pub(super) fn prune_echo(&mut self, v: u8, s: Option<IpAddr>, g: IpAddr) {
        if let Some(x) = self.vif(v).filter(|x| x.neighbors.len() > 1) {
            let me = x.addr;
            self.send_jp((v, me), s, g, false);
        }
    }

    // ---- Receiving ----

    pub(super) fn jp_received(&mut self, v: u8, _src: IpAddr, m: JoinPrune) {
        let x = self.vif_mut(v).expect("exists");
        for g in &m.groups {
            x.stats.join_rx += g.joins.len() as u32;
            x.stats.prune_rx += g.prunes.len() as u32;
        }
        let mine = x.is_mine(m.upstream);
        for g in m.groups {
            if is_link_scope(&g.group) {
                continue;
            }
            if mine {
                self.jp_for_me(v, m.holdtime, g);
            } else {
                self.jp_for_other(v, m.upstream, m.holdtime, g);
            }
        }
    }

    /// Does the RP in a (*,G) entry agree with ours?
    fn rp_matches(&self, v: u8, g: IpAddr, rp: IpAddr) -> bool {
        if self.rp_for(g).is_some_and(|r| r == rp) {
            return true;
        }
        match self.vif(v).and_then(|x| x.conf.allow_rp.as_ref()) {
            Some(None) => true,
            Some(Some(l)) => self.permits(l, rp),
            None => false,
        }
    }

    fn jp_for_me(&mut self, v: u8, hold: u16, m: JpGroup) {
        let (now, g) = (self.now, m.group);
        let wait = match self.vif(v) {
            Some(x) if x.neighbors.len() > 1 => self.override_interval(v),
            _ => 0,
        };
        let expires = if hold == 0xffff { Ms::MAX } else { now + hold as Ms * 1000 };
        let kind = self.kind_of(g);
        let ifname = self.vif_name(v).to_string();
        let filter = self.conf.join_filter.clone();
        let allowed = |e: &Engine, s: IpAddr| {
            filter.as_ref().is_none_or(|f| e.filters.route_map(f, s, g, &ifname).unwrap_or(false))
                && !e.filtered(v, s, g)
        };
        if kind == Kind::Dense {
            m.joins.iter().filter(|j| j.flags & (WC | RPT) == 0).for_each(|j| self.dense_join(v, j.addr, g));
            m.prunes.iter().filter(|p| p.flags & (WC | RPT) == 0).for_each(|p| self.dense_prune(v, p.addr, g, hold, wait));
            return;
        }
        // RFC 7761, 4.5.3: a Join(*,G) ends all (S,G,rpt) state that the message
        // does not renew.
        let star_join = m.joins.iter().any(|s| s.flags & WC != 0 && self.rp_matches(v, g, s.addr));
        if star_join && kind == Kind::Asm {
            let renewed: HashSet<IpAddr> = m.prunes.iter().filter(|p| p.flags & (WC | RPT) == RPT).map(|p| p.addr).collect();
            if let Some(e) = self.groups.get_mut(&g) {
                for (s, x) in &mut e.sources {
                    let n = x.rpt.len();
                    x.rpt.retain(|d| d.vif != v || renewed.contains(s));
                    if x.rpt.len() != n {
                        x.mark(*s, g, &mut self.dirty);
                    }
                }
            }
        }
        for j in &m.joins {
            match j.flags & (WC | RPT) {
                f if f & WC != 0 => {
                    let any = self.any();
                    if kind == Kind::Asm && self.rp_matches(v, g, j.addr) && allowed(self, any) {
                        let l = &mut self.star(g).e.joins;
                        if join(l, v, expires, now) {
                            self.touch_star(g);
                        }
                        self.rearm(None, g);
                        self.join_seen_by_winner(v, None, g);
                    }
                }
                RPT => {
                    if let Some(x) = self.find_mut(j.addr, g) {
                        let n = x.rpt.len();
                        x.rpt.retain(|d| d.vif != v);
                        if x.rpt.len() != n {
                            self.touch(j.addr, g);
                        }
                    }
                }
                _ => {
                    if allowed(self, j.addr) && self.valid_source(j.addr) {
                        let l = &mut self.sg(j.addr, g).e.joins;
                        if join(l, v, expires, now) {
                            self.touch(j.addr, g);
                        }
                        self.rearm(Some(j.addr), g);
                        self.join_seen_by_winner(v, Some(j.addr), g);
                    }
                }
            }
        }
        fn prune(l: &mut Vec<Down>, v: u8, at: Ms, now: Ms) -> bool {
            let Some(i) = l.iter().position(|d| d.vif == v) else { return false };
            if at <= now {
                l.remove(i);
                return true;
            }
            if l[i].prune_at == 0 {
                l[i].prune_at = at;
            }
            false
        }
        for p in &m.prunes {
            match p.flags & (WC | RPT) {
                f if f & WC != 0 => {
                    if let Some(x) = self.find_star_mut(g) {
                        if prune(&mut x.e.joins, v, now + wait, now) {
                            self.touch_star(g);
                        }
                        self.rearm(None, g);
                    }
                }
                RPT => {
                    if kind != Kind::Asm || !self.valid_source(p.addr) {
                        continue;
                    }
                    let x = self.sg(p.addr, g);
                    match x.rpt.iter_mut().find(|d| d.vif == v) {
                        Some(d) => d.expires = d.expires.max(expires),
                        None => x.rpt.push(Down { vif: v, expires, prune_at: if wait == 0 { 0 } else { now + wait }, since: now, hold }),
                    }
                    self.touch(p.addr, g);
                }
                _ => {
                    if let Some(x) = self.find_mut(p.addr, g) {
                        if prune(&mut x.e.joins, v, now + wait, now) {
                            self.touch(p.addr, g);
                        }
                        self.rearm(Some(p.addr), g);
                    }
                }
            }
        }
    }

    pub(super) fn valid_source(&self, s: IpAddr) -> bool {
        !s.is_unspecified() && !s.is_multicast() && s.is_ipv6() == self.v6
    }

    fn rearm(&mut self, s: Option<IpAddr>, g: IpAddr) {
        // Recomputing is cheap and also queues the timer.
        match s {
            None => self.touch_star(g),
            Some(s) => self.touch(s, g),
        }
    }

    /// A message between others on the link: if it is about something we want from
    /// the same router, ours can wait, or has to come soon.
    fn jp_for_other(&mut self, v: u8, to: IpAddr, hold: u16, m: JpGroup) {
        let (now, g) = (self.now, m.group);
        let Some(to) = self.neighbor_with(v, to) else { return };
        if self.kind_of(g) == Kind::Dense {
            m.prunes.iter().for_each(|p| self.dense_overheard((v, to), p.addr, g, false));
            m.joins.iter().for_each(|j| self.dense_overheard((v, to), j.addr, g, true));
            return;
        }
        let period = self.join_period(v);
        let suppress = (period + period * (100 + self.random(301)) / 1000).min(hold as Ms * 1000);
        let each = |e: &mut Engine, l: &[JpSource], joins: bool| {
            for j in l {
                let s = match j.flags & (WC | RPT) {
                    f if f & WC != 0 => None,
                    RPT => {
                        // Somebody prunes a source from the RP tree that we want.
                        let soon = now + e.t_override(v);
                        let Some(x) = e.groups.get_mut(&g) else { continue };
                        let up = x.upstream() == Some((v, to));
                        let star = x.star.as_ref().is_some_and(|s| s.e.joined);
                        if joins || !up || !star {
                            continue;
                        }
                        let x = e.sg(j.addr, g);
                        if !x.rpt_pruned {
                            if x.idle == 0 {
                                x.idle = soon + 1;
                            }
                            x.set_rpt_at(soon);
                            e.at(soon, Key::Sg(j.addr, g));
                        }
                        continue;
                    }
                    _ => Some(j.addr),
                };
                let soon = now + e.t_override(v);
                let Some(x) = e.entry_mut(s, g) else { continue };
                if !x.joined || x.joined_to != Some((v, to)) {
                    continue;
                }
                if joins {
                    x.join_at = x.join_at.max(now + suppress);
                } else if x.join_at > soon {
                    x.join_at = soon;
                    let k = s.map_or(Key::Star(g), |s| Key::Sg(s, g));
                    e.at(soon, k);
                }
            }
        };
        each(self, &m.joins, true);
        each(self, &m.prunes, false);
    }

    /// The override timer has run out: tell upstream that we want the source.
    pub(super) fn override_rpt(&mut self, s: IpAddr, g: IpAddr) {
        let Some(e) = self.groups.get(&g) else { return };
        let (Some(up), Some(x)) = (e.upstream(), e.sources.get(&s)) else { return };
        if !x.rpt_pruned && e.star.as_ref().is_some_and(|s| s.e.joined) {
            self.send_rpt(up, s, g, true);
        }
    }

    /// A neighbor has lost its state: Joins to it have to come again soon.
    pub(super) fn neighbor_restarted(&mut self, v: u8, a: IpAddr) {
        let list: Vec<(Option<IpAddr>, IpAddr)> = self
            .groups
            .iter()
            .flat_map(|(g, e)| {
                let star = e.star.iter().map(|x| (None, &x.e));
                star.chain(e.sources.iter().map(|(s, x)| (Some(*s), &x.e))).filter(|x| x.1.joined_to == Some((v, a))).map(|x| (x.0, *g))
            })
            .collect();
        let many = self.vif(v).is_some_and(|x| x.neighbors.len() > 1);
        for (s, g) in list {
            let at = self.now + if many { self.t_override(v) } else { 0 };
            if let Some(e) = self.entry_mut(s, g) {
                e.join_at = e.join_at.min(at);
            }
            self.at(at, s.map_or(Key::Star(g), |s| Key::Sg(s, g)));
        }
        self.assert_winner_gone(v, a);
    }
}

/// Take in a Join. True if this is news.
fn join(l: &mut Vec<Down>, v: u8, expires: Ms, now: Ms) -> bool {
    match l.iter_mut().find(|d| d.vif == v) {
        Some(d) => {
            d.expires = d.expires.max(expires);
            d.prune_at = 0;
            false
        }
        None => {
            l.push(Down { vif: v, expires, prune_at: 0, since: now, hold: 0 });
            true
        }
    }
}
