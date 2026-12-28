//! Graceful restart (RFC 3623 and 5187): announcing it, coming back, and helping.

use crate::codec::{parse_external, parse_router, parse_summary, Link};
use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::packet::To;
use igp::timer::Ms;
use igp::wire::{Rd, Wr};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub const UNKNOWN: u8 = 0;
pub const SOFTWARE: u8 = 1;

/// Why helping ended, and why it did not begin.
pub const COMPLETED: &str = "Successful graceful restart";
pub const TIMEOUT: &str = "Grace timer expiry";
pub const TOPOLOGY: &str = "Topology Change";

/// Our own restart.
#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub struct Restart {
    pub until: Ms,
    /// In seconds.
    pub period: u32,
    pub reason: u8,
}

/// What a grace LSA says.
struct Grace {
    period: u32,
    reason: u8,
}

fn parse(b: &[u8]) -> Option<Grace> {
    let mut r = Rd(b);
    let mut g = Grace { period: 0, reason: UNKNOWN };
    while !r.is_empty() {
        let (t, len) = (r.u16()?, r.u16()? as usize);
        let mut v = Rd(r.take(len)?);
        // The padding of the last one may be missing.
        r.take((4 - len % 4) % 4 * !r.is_empty() as usize)?;
        match t {
            1 => g.period = v.u32()?,
            2 => g.reason = v.u8()?,
            _ => {}
        }
    }
    ((1..=1800).contains(&g.period) && g.reason < 4).then_some(g)
}

impl Engine {
    pub fn is_grace(&self, k: &LsaKey) -> bool {
        if self.v3 { k.kind == v3::GRACE } else { k.kind == v2::OPAQUE_LINK && k.id >> 24 == 3 }
    }

    fn grace_key(&self, i: IfId) -> DbKey {
        let (kind, id) = if self.v3 { (v3::GRACE, self.ifs.get(&i).map_or(0, |f| f.ifindex)) } else { (v2::OPAQUE_LINK, 3 << 24) };
        (Scope::Link(i), LsaKey { kind, id, adv: self.rid })
    }

    fn grace_body(&self, i: IfId, period: u32, reason: u8) -> Vec<u8> {
        let mut b = vec![];
        b.p16(1);
        b.p16(4);
        b.p32(period);
        b.p16(2);
        b.p16(1);
        b.p32((reason as u32) << 24);
        if let Some((IpAddr::V4(a), false)) = self.ifs.get(&i).filter(|f| !matches!(f.kind, NetType::P2p | NetType::Virtual)).map(|f| (f.addr, self.v3)) {
            b.p16(3);
            b.p16(4);
            b.p32(a.into());
        }
        b
    }

    /// Greater than what the neighbors may still have from an earlier restart.
    fn grace_seq(&self) -> i32 {
        INITIAL_SEQ + (self.unix() - 1_600_000_000).clamp(0, 0x7000_0000) as i32
    }

    fn grace_options(&self, i: IfId) -> u8 {
        let Some(f) = self.ifs.get(&i).filter(|_| !self.v3) else { return 0 };
        (self.options(f) | v2::O_O) as u8
    }

    /// Without opaque LSAs version 2 cannot tell its neighbors.
    pub fn can_restart(&self) -> bool {
        self.v3 || self.conf.opaque
    }

    // ---- before ----

    /// Tell all neighbors that we will be away. Our LSAs stay when we stop.
    pub fn prepare_restart(&mut self) {
        let Some(period) = self.conf.gr.restart.filter(|_| self.can_restart() && !self.is_prepared()) else { return };
        let ids: Vec<IfId> = self
            .ifs
            .iter()
            .filter(|(_, f)| f.state > IfState::Loopback && !f.passive && !f.nbrs.is_empty() && (self.v3 || f.params.no_opaque != Some(true)))
            .map(|(i, _)| *i)
            .collect();
        for i in ids {
            let body = self.grace_body(i, period, SOFTWARE);
            let k = self.grace_key(i);
            self.install(k, build(self.v3, k.1, self.grace_options(i), self.grace_seq(), 0, &body), true);
            self.flood(k, None);
        }
        self.send_floods();
        self.prepared = Some(Restart { until: self.now + period as Ms * 1000, period, reason: SOFTWARE });
    }

    /// Neighbors expect us to restart.
    pub fn is_prepared(&self) -> bool {
        self.prepared.is_some_and(|p| self.now < p.until)
    }

    // ---- after ----

    /// To be called before the first configuration: our predecessor's neighbors may
    /// still count on us, for `left` milliseconds.
    pub fn enter_restart(&mut self, period: u32, left: Ms, reason: u8) {
        self.restarting = true;
        self.routes.force = true;
        self.restart = Some(Restart { until: self.now + left, period, reason });
        self.timers.set(T::GrEnd, self.now + left);
    }

    /// A new interface: first the grace LSA, so that the hello, which does not know
    /// the neighbors, does no harm. Returns when to send that.
    pub fn restart_iface(&mut self, i: IfId) -> Ms {
        let Some(r) = self.restart.filter(|_| self.restarting) else { return self.now };
        self.send_grace(i);
        self.timers.set(T::GrCheck, self.now + self.ifs[&i].dead() + 1000);
        if r.reason != UNKNOWN {
            // They know already, unless a packet was lost.
            return self.now;
        }
        self.timers.set(T::Grace(i), self.now + 1000);
        self.now + self.ifs[&i].params.hello_delay.unwrap_or(10) as Ms * 1000
    }

    pub fn grace_timer(&mut self, i: IfId) {
        if self.restarting && self.timers.get(T::Hello(i)).is_some_and(|t| t > self.now) {
            self.send_grace(i);
            self.timers.set(T::Grace(i), self.now + 1000);
        }
    }

    /// Not through the database: there are no neighbors yet.
    fn send_grace(&mut self, i: IfId) {
        let Some(r) = self.restart else { return };
        let Some(f) = self.ifs.get(&i).filter(|f| f.vlink.is_none()) else { return };
        let to: Vec<To> = if f.kind == NetType::Nbma && !self.v3 {
            self.conf.neighbors.keys().filter(|a| f.subnet().contains(**a)).map(|a| To::Addr(*a)).collect()
        } else {
            vec![To::AllSpf]
        };
        let lsa = build(self.v3, self.grace_key(i).1, self.grace_options(i), self.grace_seq(), 0, &self.grace_body(i, r.period, r.reason));
        for t in to {
            self.send_update(i, vec![(lsa.clone(), 0)], t);
        }
    }

    pub fn restart_end(&mut self, why: &str) {
        if !std::mem::take(&mut self.restarting) {
            return;
        }
        module_api::info!("graceful restart ends: {why}");
        self.restart = None;
        self.timers.cancel(T::GrEnd);
        self.timers.cancel(T::GrCheck);
        for i in self.ifs.keys().copied().collect::<Vec<_>>() {
            if self.timers.active(T::Grace(i)) {
                self.timers.cancel(T::Grace(i));
                self.timers.set_min(T::Hello(i), self.now);
            }
            if self.ifs[&i].state <= IfState::Loopback || self.ifs[&i].passive {
                continue;
            }
            // It takes the place of the one that announced the restart.
            let k = self.grace_key(i);
            if self.lsa(&k).is_none() {
                let body = self.grace_body(i, 1, UNKNOWN);
                let old = build(self.v3, k.1, self.grace_options(i), self.grace_seq(), MAX_AGE, &body);
                self.install(k, old, true);
                self.flood(k, None);
            } else {
                self.flush(k);
            }
        }
        // Whatever we no longer originate is withdrawn, also from the RIB.
        self.dirty = true;
        self.dirty_ext = true;
        self.schedule_spf("GR");
    }

    /// A number that our predecessor used for a prefix.
    pub fn learn_id(&mut self, k: &DbKey, b: &[u8]) {
        if !self.v3 {
            return;
        }
        let area = match k.0 {
            Scope::Area(a) => a,
            _ => 0,
        };
        let p = match k.1.kind {
            v3::INTER_PREFIX => parse_summary(true, &k.1, &b[HDR..]).map(|x| x.0),
            v3::EXTERNAL | v3::NSSA => parse_external(true, &k.1, 0, &b[HDR..]).map(|x| x.prefix),
            _ => None,
        };
        if let Some(p) = p {
            self.ids.put(k.1.kind, area, p, k.1.id);
        }
    }

    fn links_of(&self, area: u32, rid: u32) -> Option<Vec<Link>> {
        let a = self.areas.get(&area)?;
        let kind = if self.v3 { v3::ROUTER } else { v2::ROUTER };
        let mut out = None;
        for (_, l) in a.db.of(kind).filter(|(k, l)| k.adv == rid && !l.max_aged(self.now)) {
            out.get_or_insert_with(Vec::new).extend(parse_router(self.v3, l.body()).map_or(vec![], |x| x.1));
        }
        out
    }

    /// Have the neighbors been true to what we were? A neighbor that does not help
    /// has withdrawn its link to us.
    pub fn check_consistency(&mut self, area: u32) {
        if !self.restarting {
            return;
        }
        let Some(mine) = self.links_of(area, self.rid) else { return };
        let lists = |l: &[Link], rid| l.iter().any(|x| x.kind == 1 && x.peer == rid);
        let Some(a) = self.areas.get(&area) else { return };
        let others: Vec<u32> = a.db.of(if self.v3 { v3::ROUTER } else { v2::ROUTER }).map(|(k, _)| k.adv).filter(|r| *r != self.rid).collect();
        for r in others {
            let Some(l) = self.links_of(area, r) else { continue };
            if lists(&l, self.rid) != lists(&mine, r) {
                return self.restart_end(&format!("router {} knows of a change", igp::wire::ip4(r)));
            }
        }
    }

    /// Done when all adjacencies of old are back.
    fn check_adjacencies(&mut self, late: bool) {
        if !self.restarting {
            return;
        }
        let full = |area: u32, f: &dyn Fn(&Iface, &Nbr) -> bool| {
            self.ifs.values().filter(|x| x.area == area).any(|x| x.nbrs.values().any(|n| n.state == NbrState::Full && f(x, n)))
        };
        for (id, a) in &self.areas {
            let Some(links) = self.links_of(*id, self.rid) else {
                // Nobody has our LSA. Either nobody was there or it is lost.
                let heard = self.ifs.values().filter(|f| f.area == *id).any(|f| !f.nbrs.is_empty());
                if full(*id, &|_, _| true) || late && !heard {
                    continue;
                }
                return;
            };
            for l in links {
                let back = match l.kind {
                    1 => full(*id, &|_, n| n.rid == l.peer),
                    2 => {
                        let we = if self.v3 { l.peer == self.rid } else { self.ifs.values().any(|f| u32_of(f.addr) == l.id) };
                        if we {
                            let key = LsaKey { kind: if self.v3 { v3::NETWORK } else { v2::NETWORK }, id: l.id, adv: self.rid };
                            let Some(net) = a.db.get(&key) else { return };
                            // Options or netmask, then router ids.
                            net.body().get(4..).unwrap_or(&[]).chunks_exact(4).map(|c| u32::from_be_bytes(c.try_into().unwrap_or([0; 4]))).filter(|r| *r != self.rid).all(|r| full(*id, &|_, n| n.rid == r))
                        } else {
                            full(*id, &|_, n| if self.v3 { n.rid == l.peer } else { u32_of(n.addr) == l.id })
                        }
                    }
                    _ => true,
                };
                if !back {
                    return;
                }
            }
        }
        self.restart_end("all adjacencies are back");
    }

    pub fn nbr_full(&mut self, _i: IfId, _n: NbrId) {
        self.check_adjacencies(false);
    }

    /// Whoever has not been heard by now is not there.
    pub fn late_check(&mut self) {
        self.check_adjacencies(true);
        if self.restarting {
            self.timers.set(T::GrCheck, self.now + 1000);
        }
    }

    // ---- helping others ----

    /// A grace LSA that is newer than what we have. Returns false if it is to be ignored.
    pub fn rx_grace(&mut self, i: IfId, k: &LsaKey, b: &[u8]) -> bool {
        let Some(g) = parse(&b[HDR..]) else { return false };
        // It may come from the designated router, on behalf of the one that restarts.
        let n = self.ifs.get(&i).and_then(|f| f.nbrs.iter().find(|(_, x)| x.rid == k.adv)).map(|(n, _)| *n);
        let Some(n) = n else { return false };
        let age = Hdr(b).age();
        if is_max_age(age) {
            self.helper_end(i, n, COMPLETED);
            return self.ifs.get(&i).is_some_and(|f| f.nbrs.contains_key(&n));
        }
        let refused = self.refuse(i, n, &g, age);
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return false };
        x.refused = refused;
        if refused.is_some() {
            return false;
        }
        let actual = g.period.min(self.conf.gr.max_grace);
        let until = self.now + actual as Ms * 1000;
        x.helper = Some(Helper { until, period: g.period, actual, reason: g.reason });
        let rid = x.rid;
        self.timers.set(T::Helper(i, n), until);
        module_api::info!("helping {} to restart, for up to {actual} seconds", igp::wire::ip4(rid));
        true
    }

    fn refuse(&self, i: IfId, n: NbrId, g: &Grace, age: u16) -> Option<&'static str> {
        let c = &self.conf.gr;
        let x = &self.ifs[&i].nbrs[&n];
        let changes = || x.rxmt.keys().any(|k| self.is_topology(&k.1) && self.lsa(k).is_some_and(|l| l.new));
        if !c.helper && !c.helper_only.contains(&x.rid) {
            Some("Helper support disabled")
        } else if x.state != NbrState::Full && x.helper.is_none() {
            Some("Neighbour is not in FULL state")
        } else if c.planned_only && !matches!(g.reason, 1 | 2) {
            Some(if self.v3 { "Supports only planned restart but received for unplanned" } else { "Supports only planned restart but received unplanned" })
        } else if c.strict && x.helper.is_none() && changes() {
            Some("Topo change due to change in lsa rxmt list")
        } else if age as u32 >= g.period {
            Some("LSA age is more than Grace interval")
        } else if self.restarting {
            Some("Router is in the process of graceful restart")
        } else {
            None
        }
    }

    pub fn helper_end(&mut self, i: IfId, n: NbrId, why: &'static str) {
        let Some(f) = self.ifs.get_mut(&i) else { return };
        let Some(x) = f.nbrs.get_mut(&n) else { return };
        if x.helper.take().is_none() {
            return;
        }
        x.helped = Some(why);
        module_api::info!("no longer helping {}: {why}", igp::wire::ip4(x.rid));
        self.last_helped = Some(why);
        self.timers.cancel(T::Helper(i, n));
        let elect = f.multi_access() && f.state > IfState::Waiting;
        if !self.timers.active(T::Inactive(i, n)) {
            // It has been silent for too long.
            self.nbr_down(i, n, "inactivity timer");
        }
        if elect {
            self.elect(i);
        }
        self.dirty = true;
        self.schedule_spf("GR");
    }

    /// Whether the configuration still lets us help.
    pub fn check_helpers(&mut self) {
        let c = &self.conf.gr;
        for (i, n) in self.helping(|_, n| !c.helper && !c.helper_only.contains(&n.rid)) {
            self.helper_end(i, n, TOPOLOGY);
        }
    }

    fn helping(&self, f: impl Fn(&Iface, &Nbr) -> bool) -> Vec<(IfId, NbrId)> {
        self.ifs.iter().flat_map(|(i, x)| x.nbrs.iter().map(move |(n, y)| (*i, *n, x, y))).filter(|(_, _, x, y)| y.helper.is_some() && f(x, y)).map(|(i, n, _, _)| (i, n)).collect()
    }

    fn is_topology(&self, k: &LsaKey) -> bool {
        if self.v3 {
            matches!(k.kind, v3::ROUTER | v3::NETWORK | v3::INTER_PREFIX | v3::INTER_ROUTER | v3::EXTERNAL | v3::NSSA | v3::INTRA_PREFIX)
        } else {
            matches!(k.kind, 1..=5 | v2::NSSA)
        }
    }

    /// RFC 3623, 3.2 (3): with a new topology the restarting router's old routes may loop.
    pub fn gr_topology_change(&mut self, k: &DbKey) {
        if !self.conf.gr.strict || !self.is_topology(&k.1) {
            return;
        }
        // Only what would be flooded to it.
        let hit = self.helping(|f, _| match k.0 {
            Scope::Area(a) => a == f.area,
            Scope::As => f.vlink.is_none() && self.type_allowed(f.area, k.1.kind),
            Scope::Link(_) => false,
        });
        for (i, n) in hit {
            self.helper_end(i, n, TOPOLOGY);
        }
    }
}

fn u32_of(a: IpAddr) -> u32 {
    match a {
        IpAddr::V4(a) => a.into(),
        _ => 0,
    }
}
