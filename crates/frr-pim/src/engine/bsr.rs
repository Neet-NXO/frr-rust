//! The bootstrap router (RFC 5059): how all routers learn the same set of
//! rendezvous points.

use super::*;
use crate::wire::pim::{Bootstrap, BsmGroup, BsmRp, CandidateRp};
use rib_api::Prefix;

const PERIOD: Ms = 60_000;
const TIMEOUT: Ms = 130_000;
/// Smallest time between two messages that changes trigger.
const TRIGGER: Ms = 5_000;
/// RPs for one range that the elected router announces.
const RPS_PER_GROUP: usize = 2;
const MAX_RPS: usize = 1024;
/// The No-Forward bit in the PIM header.
const NO_FORWARD: u8 = 0x80;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum BsrState {
    #[default]
    NoInfo,
    /// The last one is gone.
    AcceptAny,
    AcceptPreferred,
    /// Candidate that waits for a better one to speak up.
    Pending,
    Elected,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct LearnedRp {
    pub addr: IpAddr,
    pub prio: u8,
    pub hash: u32,
    pub holdtime: u16,
    pub since: Ms,
    /// 0: never.
    pub expires: Ms,
}

impl LearnedRp {
    /// Smaller is better.
    fn rank(&self) -> (u8, std::cmp::Reverse<(u32, IpAddr)>) {
        (self.prio, std::cmp::Reverse((self.hash, self.addr)))
    }
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct BsrGroup {
    /// The best first.
    pub rps: Vec<LearnedRp>,
    /// Being collected from fragments: how many there are to be.
    pub pending: Vec<LearnedRp>,
    pub expected: u8,
    pub tag: u16,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Candidate {
    pub prio: u8,
    pub holdtime: u16,
    pub expires: Ms,
    pub since: Ms,
    pub groups: BTreeSet<Prefix>,
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Bsr {
    pub state: BsrState,
    pub addr: Option<IpAddr>,
    pub prio: u8,
    pub tag: u16,
    pub hash_len: u8,
    pub since: Ms,
    pub last: Ms,
    /// The Bootstrap Timer, with a meaning for each state.
    pub timer: Ms,
    /// The way to `addr` for checking messages. Tracked.
    tracked: Option<IpAddr>,
    /// A message whose sender could not be checked yet.
    waiting: Option<(u8, IpAddr, Bootstrap)>,
    /// Fragments of the last message, for new neighbors.
    pub messages: Vec<Bootstrap>,
    /// A copy without forwarding is good enough: we have just started.
    fresh: bool,
    pub groups: BTreeMap<Prefix, BsrGroup>,
    expire_at: Ms,
    pub received: u64,
    pub sent: u64,
    pub dropped: u64,

    /// Our address as candidate BSR.
    pub me: Option<IpAddr>,
    /// Candidate RPs that have told the elected BSR (us).
    pub candidates: BTreeMap<IpAddr, Candidate>,
    /// RPs that are to be withdrawn: ranges to announce as empty, and how often.
    pub dead: BTreeMap<Prefix, u8>,
    /// Extra messages after a change.
    triggers: u8,

    /// Our address as candidate RP.
    pub rp: Option<IpAddr>,
    pub adv_at: Ms,
    adv_triggers: u8,
}

pub(super) fn hash(range: Prefix, rp: IpAddr, len: u8) -> u32 {
    let fold = |a: IpAddr| match a {
        IpAddr::V4(a) => u32::from(a),
        IpAddr::V6(a) => a.octets().chunks(4).fold(0, |x, c| x ^ u32::from_be_bytes(c.try_into().expect("4 bytes"))),
    };
    let g = fold(Prefix::new(range.addr(), len).addr()) as u64;
    let x = 1_103_515_245u64.wrapping_mul(g).wrapping_add(12345) ^ fold(rp) as u64;
    (1_103_515_245u64.wrapping_mul(x).wrapping_add(12345) & 0x7fff_ffff) as u32
}

impl Engine {
    /// The address that a candidate uses.
    pub(super) fn select_addr(&self, a: &AddrSelect) -> Option<IpAddr> {
        let usable = |l: &&Link| l.up;
        let highest = |l: &Link| l.addrs.iter().map(|a| a.0).filter(|a| a.is_ipv6() == self.v6 && !is_link_local(a) && !a.is_loopback()).max();
        match a {
            AddrSelect::Address(a) => self.links.values().filter(usable).any(|l| l.addrs.iter().any(|x| x.0 == *a)).then_some(*a),
            AddrSelect::Interface(n) => self.links.values().filter(usable).find(|l| l.name == *n).and_then(highest),
            AddrSelect::Loopback => self.links.values().filter(usable).filter(|l| l.loopback).filter_map(highest).max(),
            AddrSelect::Any => self.links.values().filter(usable).filter_map(highest).max(),
        }
    }

    /// Follow the configuration and addresses of ours.
    pub fn candidates_changed(&mut self) {
        let me = self.conf.cand_bsr.as_ref().and_then(|c| self.select_addr(&c.source));
        if me != self.bsr.me {
            let was = std::mem::replace(&mut self.bsr.me, me);
            if self.bsr.state == BsrState::Elected || self.bsr.state == BsrState::Pending {
                if let (BsrState::Elected, Some(was), None) = (self.bsr.state, was, me) {
                    // Let another one take over at once.
                    let bye = Bootstrap { prio: 0, groups: vec![], ..self.our_header(was) };
                    self.flood(None, &bye);
                }
                self.bsr.state = BsrState::AcceptAny;
                self.bsr.addr = None;
                self.bsr.prio = 0;
                self.bsr.timer = 0;
                self.drop_candidates();
            }
        }
        self.contend();
        let rp = self.conf.cand_rp.as_ref().and_then(|c| self.select_addr(&c.source));
        if rp != self.bsr.rp {
            if let (Some(old), Some(bsr)) = (self.bsr.rp, self.bsr.addr) {
                self.send_candidate(old, bsr, CandidateRp { prio: 255, holdtime: 0, rp: old, groups: vec![] });
            }
            self.bsr.rp = rp;
        }
        self.advertise_soon();
    }

    /// Try to become the elected router, unless there is a better one.
    fn contend(&mut self) {
        let (Some(me), Some(c)) = (self.bsr.me, self.conf.cand_bsr.as_ref()) else { return };
        let prio = c.prio;
        match self.bsr.addr {
            Some(a) if a == me => {
                if self.bsr.state == BsrState::Elected && self.bsr.prio != prio {
                    self.bsr.prio = prio;
                    self.originate();
                }
                return;
            }
            Some(a) if (self.bsr.prio, a) > (prio, me) => return,
            _ if self.bsr.state == BsrState::Pending => return,
            _ => {}
        }
        // RFC 5059, 5: the best candidate waits the shortest time.
        let best = prio.max(self.bsr.prio);
        let high = self.bsr.addr.map_or(me, |a| a.max(me));
        let log2 = |x: f64| x.log2();
        let bits = if self.v6 { 128 } else { 32 };
        let num = |a: IpAddr| match a {
            IpAddr::V4(a) => u32::from(a) as f64,
            IpAddr::V6(a) => u128::from(a) as f64,
        };
        let delay = if prio == best {
            log2(1.0 + (num(high) - num(me)).max(0.0)) / (bits as f64 / 2.0)
        } else {
            2.0 * log2(1.0 + (best - prio) as f64) + 2.0 - num(me) / 2f64.powi(bits - 1)
        };
        self.bsr.state = BsrState::Pending;
        self.bsr_timer_in(5000 + (delay * 1000.0) as Ms);
    }

    fn bsr_timer_in(&mut self, t: Ms) {
        self.bsr.timer = self.now + t;
        self.at(self.now + t, Key::Bsr);
    }

    /// Queue all timers.
    pub(super) fn bsr_arm(&mut self) {
        for t in [self.bsr.timer, self.bsr.expire_at, self.bsr.adv_at].into_iter().filter(|t| *t != 0) {
            self.at(t, Key::Bsr);
        }
    }

    pub(super) fn bsr_timer(&mut self) {
        let now = self.now;
        if self.bsr.expire_at != 0 && self.bsr.expire_at <= now {
            self.expire_rps();
        }
        if self.bsr.adv_at != 0 && self.bsr.adv_at <= now {
            self.advertise();
        }
        if self.bsr.timer == 0 || self.bsr.timer > now {
            return;
        }
        self.bsr.timer = 0;
        match self.bsr.state {
            BsrState::Pending => {
                self.bsr.state = BsrState::Elected;
                self.bsr.addr = self.bsr.me;
                self.bsr.prio = self.conf.cand_bsr.as_ref().map_or(0, |c| c.prio);
                self.bsr.since = now;
                self.bsr.tag = self.random(1 << 16) as u16;
                self.originate();
                self.advertise_soon();
            }
            BsrState::Elected => self.originate(),
            _ => {
                // Its RPs stay until their own time is up.
                self.bsr.state = BsrState::AcceptAny;
                self.bsr.addr = None;
                self.bsr.prio = 0;
                self.bsr.messages.clear();
                self.track_bsr(None);
                self.contend();
            }
        }
    }

    fn drop_candidates(&mut self) {
        let old: Vec<IpAddr> = std::mem::take(&mut self.bsr.candidates).into_keys().collect();
        old.into_iter().for_each(|a| self.untrack(a));
    }

    fn track_bsr(&mut self, a: Option<IpAddr>) {
        if self.bsr.tracked != a {
            if let Some(a) = a {
                self.track(a);
            }
            if let Some(o) = std::mem::replace(&mut self.bsr.tracked, a) {
                self.untrack(o);
            }
        }
    }

    // ---- Messages ----

    /// `dst` and the No-Forward flag tell how the message came.
    pub(super) fn bsm_received(&mut self, v: u8, src: IpAddr, dst: IpAddr, flags: u8, m: Bootstrap) {
        let x = self.vif_mut(v).expect("exists");
        x.stats.bsm_rx += 1;
        let (on, unicast) = (x.conf.bsm, x.conf.unicast_bsm);
        let no_forward = flags & NO_FORWARD != 0;
        let refused = if !on {
            Some(0)
        } else if !dst.is_multicast() && !unicast {
            Some(1)
        } else if m.groups.iter().any(|g| g.flags & 1 != 0) {
            // For an administrative scope, which FRR does not support either.
            Some(2)
        } else {
            None
        };
        if let Some(i) = refused {
            x.stats.bsm_refused[i] += 1;
        }
        self.bsr.received += 1;
        if refused.is_some() || m.bsr.is_unspecified() || self.is_me(m.bsr) {
            self.bsr.dropped += 1;
            return;
        }
        if dst.is_multicast() && !no_forward {
            // Only from the neighbor on the way to its origin.
            if self.routes.get(&m.bsr).is_none_or(|r| r.route.is_none()) {
                self.track_bsr(Some(m.bsr));
                self.bsr.waiting = Some((v, src, m));
                return;
            }
            let r = self.rpf_all(m.bsr);
            if !r.iter().any(|r| r.vif == Some(v) && (r.neighbor == Some(src) || r.neighbor.is_none() && r.connected)) {
                self.bsr.dropped += 1;
                return;
            }
        }
        self.bsm_checked(v, no_forward || !dst.is_multicast(), m);
    }

    /// The route to a BSR has become known.
    pub(super) fn bsr_route(&mut self) {
        let Some((_, _, m)) = &self.bsr.waiting else { return };
        if self.routes.get(&m.bsr).is_some_and(|r| r.route.is_some()) {
            let (v, src, m) = self.bsr.waiting.take().expect("checked");
            if self.vif(v).is_some_and(|x| x.neighbors.contains_key(&src)) {
                let dst = self.all_routers();
                self.bsm_received(v, src, dst, 0, m);
                self.vif_mut(v).expect("exists").stats.bsm_rx -= 1;
                self.bsr.received -= 1;
            }
        }
    }

    /// All ways to an address that could be used.
    fn rpf_all(&self, a: IpAddr) -> Vec<Rpf> {
        let Some(r) = self.routes.get(&a).and_then(|t| t.route.as_ref()) else { return vec![] };
        let one = |n: &NextHop| {
            let v = self.vif_by_index(n.ifindex)?.vif;
            Some(Rpf { vif: Some(v), neighbor: self.neighbor_with(v, n.gateway.unwrap_or(a)), gateway: n.gateway, connected: r.connected, ..Rpf::default() })
        };
        r.nexthops.iter().filter_map(one).collect()
    }

    fn bsm_checked(&mut self, v: u8, no_forward: bool, m: Bootstrap) {
        let now = self.now;
        let mine = (self.bsr.state == BsrState::Pending || self.bsr.state == BsrState::Elected)
            .then(|| Some((self.conf.cand_bsr.as_ref()?.prio, self.bsr.me?)))
            .flatten();
        let current = self.bsr.addr.map(|a| (self.bsr.prio, a));
        let known = current.max(mine);
        // The current one may also lower its priority.
        let same = self.bsr.addr == Some(m.bsr) && self.bsr.state == BsrState::AcceptPreferred;
        if known.is_some_and(|k| (m.prio, m.bsr) < k) && !same {
            match self.bsr.state {
                BsrState::Pending if !no_forward => self.flood(Some(v), &m),
                // It has not heard of us.
                BsrState::Elected => self.originate_soon(),
                _ => self.bsr.dropped += 1,
            }
            return;
        }
        if no_forward && !self.bsr.fresh && self.bsr.tag != m.tag {
            self.bsr.dropped += 1;
            return;
        }
        self.bsr.fresh = false;
        if self.bsr.addr != Some(m.bsr) {
            self.bsr.since = now;
            self.drop_candidates();
        }
        let first = self.bsr.addr != Some(m.bsr) || self.bsr.state != BsrState::AcceptPreferred;
        self.bsr.state = BsrState::AcceptPreferred;
        self.bsr.addr = Some(m.bsr);
        self.bsr.prio = m.prio;
        self.bsr.last = now;
        self.track_bsr(Some(m.bsr));
        self.bsr_timer_in(TIMEOUT);
        if self.bsr.tag != m.tag || first {
            self.bsr.messages.clear();
            self.bsr.tag = m.tag;
        }
        self.bsr.hash_len = m.hash_len;
        self.learn(&m);
        if !no_forward {
            self.flood(Some(v), &m);
        }
        self.bsr.messages.push(m);
        if first {
            self.contend();
            self.advertise_soon();
        }
    }

    /// Take the RPs of a message in. A range changes when all of its RPs are known.
    fn learn(&mut self, m: &Bootstrap) {
        let now = self.now;
        for g in &m.groups {
            if g.flags & 0x80 != 0 {
                // Bidirectional groups are not supported.
                continue;
            }
            let total: usize = self.bsr.groups.values().map(|g| g.rps.len()).sum();
            if total + g.rps.len() > MAX_RPS && !self.bsr.groups.contains_key(&g.range) {
                continue;
            }
            let e = self.bsr.groups.entry(g.range).or_default();
            if e.tag != m.tag || e.expected != g.rp_count {
                e.pending.clear();
                (e.tag, e.expected) = (m.tag, g.rp_count);
            }
            for r in &g.rps {
                let old = e.rps.iter().find(|x| x.addr == r.addr);
                let x = LearnedRp {
                    addr: r.addr,
                    prio: r.prio,
                    hash: hash(g.range, r.addr, m.hash_len),
                    holdtime: r.holdtime,
                    since: old.map_or(now, |o| o.since),
                    expires: now + r.holdtime as Ms * 1000,
                };
                e.pending.retain(|p| p.addr != r.addr);
                e.pending.push(x);
            }
            if e.pending.len() >= g.rp_count as usize {
                e.rps = std::mem::take(&mut e.pending);
                e.rps.retain(|r| r.holdtime != 0);
                e.rps.sort_by_key(|r| r.rank());
                if e.rps.is_empty() {
                    self.bsr.groups.remove(&g.range);
                }
            }
        }
        self.rp_expiry();
        self.bsr_installed();
    }

    fn rp_expiry(&mut self) {
        let rps = self.bsr.groups.values().flat_map(|g| &g.rps).map(|r| r.expires);
        let t = rps.chain(self.bsr.candidates.values().map(|c| c.expires)).filter(|t| *t != 0).min().unwrap_or(0);
        self.bsr.expire_at = t;
        if t != 0 {
            self.at(t, Key::Bsr);
        }
    }

    fn expire_rps(&mut self) {
        let now = self.now;
        self.bsr.groups.retain(|_, g| {
            g.rps.retain(|r| r.expires == 0 || r.expires > now);
            !g.rps.is_empty()
        });
        let gone: Vec<IpAddr> = self.bsr.candidates.iter().filter(|c| c.1.expires <= now).map(|c| *c.0).collect();
        for a in &gone {
            self.bsr.candidates.remove(a);
            self.untrack(*a);
        }
        if !gone.is_empty() {
            self.originate_soon();
        }
        self.rp_expiry();
        self.bsr_installed();
    }

    /// Use the best RP of each range.
    fn bsr_installed(&mut self) {
        let new: BTreeMap<Prefix, IpAddr> = self.bsr.groups.iter().filter_map(|(p, g)| Some((*p, g.rps.first()?.addr))).collect();
        if new != self.rps.bsr {
            self.rps.bsr = new;
            self.rps_changed = true;
        }
    }

    /// Send a message to all interfaces but one.
    fn flood(&mut self, except: Option<u8>, m: &Bootstrap) {
        let to: Vec<u8> = self.active().filter(|x| Some(x.vif) != except && x.conf.pim && !x.conf.passive && x.conf.bsm && !x.neighbors.is_empty()).map(|x| x.vif).collect();
        let dst = self.all_routers();
        to.into_iter().for_each(|v| self.send_bsm(v, dst, 0, m));
    }

    fn send_bsm(&mut self, v: u8, dst: IpAddr, flags: u8, m: &Bootstrap) {
        let ip = if self.v6 { 40 } else { 20 };
        let x = self.vif_mut(v).expect("exists");
        let to = SendTo { ifindex: x.link.ifindex, src: x.addr, dst, proto: pim::PROTO, ttl: 1 };
        let parts = m.fragments((x.link.mtu.clamp(576, 9000) as usize) - ip - 4);
        x.stats.bsm_tx += parts.len() as u32;
        self.bsr.sent += parts.len() as u64;
        for f in parts {
            let b = pim::message(pim::BOOTSTRAP, flags, to.src, dst, |b| f.encode(b));
            self.io.send(to, &b);
        }
    }

    /// A router has appeared on a link: tell it what we know, so that it does not
    /// have to wait for the next regular message.
    pub(super) fn bsm_to_neighbor(&mut self, v: u8, a: IpAddr) {
        let x = self.vif(v).expect("exists");
        if !x.conf.bsm || !x.is_dr() && x.neighbors.len() > 1 || self.bsr.messages.is_empty() {
            return;
        }
        let dst = if x.conf.unicast_bsm { a } else { self.all_routers() };
        for m in self.bsr.messages.clone() {
            self.send_bsm(v, dst, NO_FORWARD, &m);
        }
    }

    // ---- The elected router ----

    fn our_header(&self, me: IpAddr) -> Bootstrap {
        Bootstrap { tag: self.bsr.tag, hash_len: if self.v6 { 126 } else { 30 }, prio: self.bsr.prio, bsr: me, groups: vec![] }
    }

    fn originate_soon(&mut self) {
        if self.bsr.state != BsrState::Elected {
            return;
        }
        self.bsr.triggers = 2;
        let at = self.bsr.last + TRIGGER;
        if self.bsr.timer > at {
            self.bsr_timer_in(at.saturating_sub(self.now));
        }
    }

    fn originate(&mut self) {
        let Some(me) = self.bsr.me else { return };
        self.bsr.tag = self.bsr.tag.wrapping_add(1);
        self.bsr.last = self.now;
        let mut m = self.our_header(me);
        let mut ranges: BTreeMap<Prefix, Vec<LearnedRp>> = BTreeMap::new();
        for (rp, c) in &self.bsr.candidates {
            // One that cannot be reached is of no use to anybody.
            if !self.is_me(*rp) && self.routes.get(rp).and_then(|r| r.route.as_ref()).is_some_and(|r| r.nexthops.is_empty()) {
                continue;
            }
            for g in &c.groups {
                let x = LearnedRp { addr: *rp, prio: c.prio, hash: 0, holdtime: c.holdtime, since: c.since, expires: 0 };
                ranges.entry(*g).or_default().push(x);
            }
        }
        for p in self.bsr.groups.keys().filter(|p| !ranges.contains_key(p)) {
            self.bsr.dead.entry(*p).or_insert(3);
        }
        self.bsr.dead.retain(|p, _| !ranges.contains_key(p));
        for (range, mut l) in ranges {
            // The oldest are preferred, so that the set is stable.
            l.sort_by_key(|r| (r.prio, r.since, r.addr));
            l.truncate(RPS_PER_GROUP);
            let rps: Vec<BsmRp> = l.iter().map(|r| BsmRp { addr: r.addr, holdtime: r.holdtime, prio: r.prio }).collect();
            m.groups.push(BsmGroup { range, flags: 0, rp_count: rps.len() as u8, rps });
        }
        for (range, n) in &mut self.bsr.dead {
            *n -= 1;
            m.groups.push(BsmGroup { range: *range, flags: 0, rp_count: 0, rps: vec![] });
        }
        self.bsr.dead.retain(|_, n| *n > 0);
        self.bsr.hash_len = m.hash_len;
        self.learn(&m);
        self.flood(None, &m);
        self.bsr.messages = vec![m];
        let next = if self.bsr.triggers > 0 {
            self.bsr.triggers -= 1;
            TRIGGER
        } else {
            PERIOD
        };
        self.bsr_timer_in(next);
    }

    pub(super) fn candidate_received(&mut self, m: CandidateRp) {
        if self.bsr.state != BsrState::Elected || m.rp.is_unspecified() || m.rp.is_multicast() {
            return;
        }
        let now = self.now;
        if m.holdtime == 0 {
            if self.bsr.candidates.remove(&m.rp).is_some() {
                self.untrack(m.rp);
                self.originate_soon();
            }
            return;
        }
        let all: Prefix = if self.v6 { Prefix::v6(0xff << 120, 8) } else { Prefix::v4(0xe000_0000, 4) };
        let groups: BTreeSet<Prefix> = if m.groups.is_empty() { [all].into() } else { m.groups.into_iter().collect() };
        let old = self.bsr.candidates.get(&m.rp);
        if old.is_none() && self.bsr.candidates.len() >= MAX_RPS {
            return;
        }
        let (new, news) = (old.is_none(), old.is_none_or(|o| o.groups != groups || o.prio != m.prio));
        let c = Candidate { prio: m.prio, holdtime: m.holdtime, expires: now + m.holdtime as Ms * 1000, since: old.map_or(now, |o| o.since), groups };
        self.bsr.candidates.insert(m.rp, c);
        if new {
            self.track(m.rp);
        }
        if news {
            self.originate_soon();
        }
        self.rp_expiry();
    }

    // ---- Candidate RP ----

    fn advertise_soon(&mut self) {
        self.bsr.adv_triggers = 3;
        self.bsr.adv_at = self.now;
        self.at(self.now, Key::Bsr);
    }

    fn advertise(&mut self) {
        self.bsr.adv_at = 0;
        let (Some(me), Some(c), Some(bsr)) = (self.bsr.rp, self.conf.cand_rp.clone(), self.bsr.addr) else { return };
        if !matches!(self.bsr.state, BsrState::AcceptPreferred | BsrState::Elected) {
            return;
        }
        let holdtime = (c.interval as u64 * 5).div_ceil(2).clamp(151, 65535) as u16;
        self.send_candidate(me, bsr, CandidateRp { prio: c.prio, holdtime, rp: me, groups: self.conf.cand_rp_groups.iter().copied().collect() });
        let base = if self.bsr.adv_triggers > 0 {
            self.bsr.adv_triggers -= 1;
            2000
        } else {
            c.interval as Ms * 1000
        };
        self.bsr.adv_at = (self.now + base + self.random(2048)).saturating_sub(1024).max(self.now + 1);
        let t = self.bsr.adv_at;
        self.at(t, Key::Bsr);
    }

    fn send_candidate(&mut self, src: IpAddr, bsr: IpAddr, m: CandidateRp) {
        if self.is_me(bsr) || self.bsr.me == Some(bsr) {
            return self.candidate_received(m);
        }
        let b = pim::message(pim::CANDIDATE_RP, 0, src, bsr, |b| m.encode(b));
        self.io.send(SendTo { ifindex: 0, src, dst: bsr, proto: pim::PROTO, ttl: 64 }, &b);
    }

    /// `clear ip pim bsr-data`
    pub fn bsr_clear(&mut self) {
        self.bsr.groups.clear();
        self.bsr.messages.clear();
        self.bsr.addr = None;
        self.bsr.prio = 0;
        self.bsr.state = BsrState::AcceptAny;
        self.bsr.timer = 0;
        self.bsr.fresh = true;
        self.drop_candidates();
        self.track_bsr(None);
        self.bsr_installed();
        self.contend();
        self.settle();
    }
}

impl Bsr {
    pub(super) fn new() -> Bsr {
        Bsr { fresh: true, ..Bsr::default() }
    }
}
