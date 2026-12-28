//! Designated router election, neighbor states and database exchange.

use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::packet::*;
use igp::timer::Ms;
use igp::wire::{Rd, Wr};
use std::collections::BTreeMap;
use std::net::IpAddr;

impl Engine {
    // ---- interfaces ----

    /// RFC 2328, 9.4.
    pub fn elect(&mut self, i: IfId) {
        let (v3, rid) = (self.v3, self.rid);
        let Some(f) = self.ifs.get_mut(&i) else { return };
        if !f.multi_access() || f.state < IfState::Waiting || f.passive {
            return;
        }
        self.timers.cancel(T::Wait(i));
        // A restarting DR stays DR in our eyes.
        if f.nbrs.values().any(|n| n.helper.is_some() && n.ident(v3) == f.dr) {
            return;
        }
        let me = f.ident(v3, rid);
        let old = (f.dr, f.bdr, f.state);
        // Identity, priority, router id, claims DR, claims BDR.
        let mut c: Vec<(u32, u8, u32, bool, bool)> = f
            .nbrs
            .values()
            .filter(|n| n.state >= NbrState::TwoWay && n.prio > 0)
            .map(|n| (n.ident(v3), n.prio, n.rid, n.dr == n.ident(v3), n.bdr == n.ident(v3)))
            .collect();
        if f.prio() > 0 {
            c.push((me, f.prio(), rid, f.dr == me, f.bdr == me));
        }
        let run = |c: &[(u32, u8, u32, bool, bool)]| {
            let best = |f: &dyn Fn(&&(u32, u8, u32, bool, bool)) -> bool| c.iter().filter(f).max_by_key(|x| (x.1, x.2)).map(|x| x.0);
            let bdr = best(&|x| !x.3 && x.4).or_else(|| best(&|x| !x.3));
            match best(&|x| x.3) {
                Some(d) => (d, bdr.unwrap_or(0)),
                // The backup moves up; who follows it is decided in the next round.
                None => (bdr.unwrap_or(0), bdr.unwrap_or(0)),
            }
        };
        let (mut dr, mut bdr) = run(&c);
        // Our own role changed: once more with the new claims.
        if (dr == me) != (old.0 == me) || (bdr == me) != (old.1 == me) || dr == bdr {
            for x in &mut c {
                if x.0 == me {
                    x.3 = dr == me;
                    x.4 = bdr == me && dr != me;
                }
            }
            (dr, bdr) = run(&c);
        }
        if dr == bdr {
            bdr = 0;
        }
        let state = if dr == me {
            IfState::Dr
        } else if bdr == me {
            IfState::Backup
        } else {
            IfState::DrOther
        };
        (f.dr, f.bdr, f.state) = (dr, bdr, state);
        if (dr, bdr, state) == old {
            return;
        }
        f.changes += 1;
        self.if_changed(i, old.2);
        if (dr, bdr) != (old.0, old.1) || self.restarting {
            for n in self.ifs[&i].nbrs.keys().copied().collect::<Vec<_>>() {
                self.adj_ok(i, n);
            }
        }
        self.update_groups(i);
        self.timers.set_min(T::Hello(i), self.now);
        self.dirty = true;
    }

    pub fn hello_timer(&mut self, i: IfId) {
        let Some(f) = self.ifs.get(&i) else { return };
        if f.passive || f.state <= IfState::Loopback {
            return;
        }
        let every = f.hello();
        let body = self.hello_body(f);
        let unicast = f.kind == NetType::Nbma || f.kind == NetType::P2mp && f.params.no_multicast == Some(true);
        if unicast {
            let mut to: Vec<IpAddr> = f.nbrs.values().filter(|n| n.state >= NbrState::Init).map(|n| n.addr).collect();
            if self.v3 {
                to.extend(f.params.neighbors.keys().map(|a| IpAddr::V6(*a)));
            } else if f.kind == NetType::P2mp {
                to.extend(self.conf.neighbors.keys().filter(|a| f.subnet().contains(**a)));
            }
            to.sort_unstable();
            to.dedup();
            for a in to {
                self.send(i, HELLO, &body, To::Addr(a));
            }
        } else if f.vlink.is_some() {
            let Some(peer) = f.peer else { return };
            self.send(i, HELLO, &body, To::Addr(peer.into()));
        } else {
            self.send(i, HELLO, &body, To::AllSpf);
        }
        let at = self.now + self.rng.reduce(every, 5);
        self.timers.set(T::Hello(i), at);
    }

    /// Only the hellos that are due, and nothing else.
    pub fn greet(&mut self, now: Ms) {
        self.now = now;
        while let Some((i, _)) = self.next_hello().filter(|h| h.1 <= now) {
            self.timers.cancel(T::Hello(i));
            self.hello_timer(i);
        }
    }

    pub fn next_hello(&self) -> Option<(IfId, Ms)> {
        self.timers.iter().find_map(|(t, at)| if let T::Hello(i) = t { Some((i, at)) } else { None })
    }

    /// Create the configured neighbors of a non-broadcast network.
    pub fn sync_nbma(&mut self, i: IfId) {
        let Some(f) = self.ifs.get_mut(&i) else { return };
        if f.kind != NetType::Nbma || self.v3 {
            return;
        }
        let net = f.subnet();
        for (a, c) in self.conf.neighbors.iter().filter(|(a, _)| net.contains(**a) && **a != f.addr) {
            let IpAddr::V4(k) = a else { continue };
            let k = u32::from(*k);
            let n = f.nbrs.entry(k).or_insert_with(|| {
                let mut n = Nbr::new(0, *a);
                n.state = NbrState::Attempt;
                n.prio = c.priority.unwrap_or(0);
                n
            });
            n.conf = Some(*c);
            if n.state <= NbrState::Attempt {
                self.timers.set_min(T::Poll(i, k), self.now);
            }
        }
        let gone: Vec<NbrId> = f.nbrs.iter().filter(|(_, n)| n.conf.is_some() && !self.conf.neighbors.contains_key(&n.addr)).map(|(k, _)| *k).collect();
        for n in gone {
            if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
                x.conf = None;
            }
            self.nbr_down(i, n, "no longer configured");
        }
    }

    /// Greet a neighbor of which nothing is heard.
    pub fn poll_timer(&mut self, i: IfId, n: NbrId) {
        let Some(f) = self.ifs.get(&i) else { return };
        let Some(x) = f.nbrs.get(&n).filter(|x| x.state <= NbrState::Attempt) else { return };
        let every = x.conf.and_then(|c| c.poll).unwrap_or(60) as u64 * 1000;
        let (body, to) = (self.hello_body(f), To::Addr(x.addr));
        // More often at first.
        let every = if self.now < self.started + f.dead() { f.hello() } else { every };
        self.send(i, HELLO, &body, to);
        self.timers.set(T::Poll(i, n), self.now + every);
    }

    // ---- neighbors ----

    pub fn set_state(&mut self, i: IfId, n: NbrId, s: NbrState, why: &str) {
        let Some(f) = self.ifs.get_mut(&i) else { return };
        let Some(x) = f.nbrs.get_mut(&n) else { return };
        let old = x.state;
        if old == s {
            return;
        }
        x.state = s;
        x.changes += 1;
        x.last_change = self.now;
        if s < old {
            x.regressed = Some((why.into(), self.now));
        }
        if s == NbrState::Full {
            x.full_since = self.now;
        }
        let helped = x.helper.is_some();
        self.log_nbr(i, n, old, s, why);
        self.nbr_changed(i, n, old);
        if (old == NbrState::Full) != (s == NbrState::Full) && !helped {
            self.dirty = true;
            self.schedule_spf("R*");
            if s < old {
                self.use_backups(i, n);
            }
        }
        if s == NbrState::Full {
            self.nbr_full(i, n);
        }
        if (old >= NbrState::TwoWay) != (s >= NbrState::TwoWay) {
            let f = &self.ifs[&i];
            if f.params.bfd.is_some() {
                self.update_bfd(i);
            }
            let f = &self.ifs[&i];
            if s < NbrState::TwoWay && f.multi_access() && f.state > IfState::Waiting && !helped {
                self.elect(i);
            }
        }
    }

    /// Forget the exchange and what is waiting for the neighbor.
    fn clear_exchange(&mut self, i: IfId, n: NbrId) {
        for t in [T::Dd(i, n), T::Req(i, n), T::Rxmt(i, n)] {
            self.timers.cancel(t);
        }
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            x.requests.clear();
            x.asked = None;
            x.rxmt.clear();
            x.summary = vec![];
            x.dd_sent = vec![];
            x.peer_more = true;
        }
        self.timers.set_min(T::Purge, self.now);
    }

    pub fn nbr_down(&mut self, i: IfId, n: NbrId, why: &str) {
        let Some(x) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)) else { return };
        if x.helper.is_some() {
            return;
        }
        self.nbr_kill(i, n, why);
        // Configured neighbors are looked for again.
        if self.ifs[&i].kind == NetType::Nbma {
            self.sync_nbma(i);
        }
    }

    pub fn nbr_kill(&mut self, i: IfId, n: NbrId, why: &str) {
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            x.helper = None;
        }
        self.timers.cancel(T::Inactive(i, n));
        self.timers.cancel(T::Poll(i, n));
        self.timers.cancel(T::Helper(i, n));
        self.clear_exchange(i, n);
        self.set_state(i, n, NbrState::Down, why);
        if let Some(f) = self.ifs.get_mut(&i) {
            if let Some(x) = f.nbrs.remove(&n) {
                if x.bfd && !self.quick.contains_key(&(f.ifindex, x.addr)) {
                    self.out.push(Out::Bfd { ifindex: f.ifindex, local: f.addr, peer: x.addr, conf: None });
                }
            }
        }
    }

    fn should_be_adjacent(&self, i: IfId, n: NbrId) -> bool {
        let f = &self.ifs[&i];
        let Some(x) = f.nbrs.get(&n) else { return false };
        !f.multi_access() || matches!(f.state, IfState::Dr | IfState::Backup) || x.ident(self.v3) == f.dr || x.ident(self.v3) == f.bdr
    }

    /// The neighbor hears us.
    pub fn two_way(&mut self, i: IfId, n: NbrId) {
        self.set_state(i, n, NbrState::TwoWay, "two-way communication");
        let f = &self.ifs[&i];
        if f.multi_access() && (f.state > IfState::Waiting || f.state == IfState::Waiting && self.quick_complete(i)) {
            self.elect(i);
        }
        let f = &self.ifs[&i];
        if f.state != IfState::Waiting || !f.multi_access() {
            self.adj_ok(i, n);
        }
    }

    pub fn one_way(&mut self, i: IfId, n: NbrId) {
        self.clear_exchange(i, n);
        self.set_state(i, n, NbrState::Init, "neighbor no longer hears us");
    }

    /// Start or give up an adjacency after the election.
    pub fn adj_ok(&mut self, i: IfId, n: NbrId) {
        let Some(x) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)) else { return };
        let state = x.state;
        if state < NbrState::TwoWay {
            return;
        }
        let want = self.should_be_adjacent(i, n);
        if want && state == NbrState::TwoWay {
            self.exstart(i, n, "forming adjacency");
        } else if !want && state > NbrState::TwoWay {
            self.clear_exchange(i, n);
            self.set_state(i, n, NbrState::TwoWay, "no adjacency needed");
        }
    }

    fn exstart(&mut self, i: IfId, n: NbrId, why: &str) {
        self.clear_exchange(i, n);
        let seq = self.rng.u32() >> 1;
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return };
        x.dd_seq = if x.dd_seq == 0 { seq } else { x.dd_seq.wrapping_add(1) };
        x.master = true;
        x.last_dd = (0, 0, 0);
        self.set_state(i, n, NbrState::ExStart, why);
        self.send_dd(i, n, DD_I | DD_M | DD_MS);
    }

    pub fn mismatch(&mut self, i: IfId, n: NbrId, why: &str) {
        self.exstart(i, n, why);
    }

    /// Describe the next part of the database.
    /// Whether we tell our neighbors that we understand opaque LSAs. Only database descriptions
    /// say so.
    pub(crate) fn says_opaque(&self, f: &Iface) -> bool {
        !self.v3 && self.conf.opaque && f.params.no_opaque != Some(true)
    }

    fn send_dd(&mut self, i: IfId, n: NbrId, mut flags: u8) {
        let Some(f) = self.ifs.get(&i) else { return };
        let fixed = if self.v3 { 12 } else { 8 };
        let fit = (self.room(i) - fixed) / HDR;
        let mut opt = self.options(f);
        if self.says_opaque(f) {
            opt |= v2::O_O;
        }
        let mtu = if f.vlink.is_some() { 0 } else { f.mtu as u16 };
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return };
        let mut hdrs = vec![];
        if flags & DD_I == 0 {
            let at = x.summary.len() - x.summary.len().min(fit);
            hdrs = x.summary.split_off(at);
            if !x.summary.is_empty() {
                flags |= DD_M;
            }
        }
        let mut b = Vec::with_capacity(fixed + hdrs.len() * HDR);
        if self.v3 {
            b.p32(opt);
            b.p16(mtu);
            b.p8(0);
        } else {
            b.p16(mtu);
            b.p8(opt as u8);
        }
        b.p8(flags);
        b.p32(x.dd_seq);
        for k in hdrs.iter().rev() {
            if let Some(l) = self.lsa(k) {
                let age = l.age(self.now);
                b.p16(age);
                b.put(&l.data[2..HDR]);
            }
        }
        self.send_dd_body(i, n, b);
    }

    fn send_dd_body(&mut self, i: IfId, n: NbrId, b: Vec<u8>) {
        let Some(f) = self.ifs.get(&i) else { return };
        let Some(x) = f.nbrs.get(&n) else { return };
        // On point-to-point links RFC 2328 has everything multicast.
        let to = if f.kind == NetType::P2p { To::AllSpf } else { To::Addr(x.addr) };
        if x.master {
            self.timers.set(T::Dd(i, n), self.now + f.retransmit());
        } else {
            self.timers.cancel(T::Dd(i, n));
        }
        self.send(i, DD, &b, to);
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            x.dd_sent = b;
        }
    }

    pub fn dd_timer(&mut self, i: IfId, n: NbrId) {
        let Some(x) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)) else { return };
        if matches!(x.state, NbrState::ExStart | NbrState::Exchange) {
            let b = x.dd_sent.clone();
            self.send_dd_body(i, n, b);
        }
    }

    pub fn rx_dd(&mut self, i: IfId, n: NbrId, body: &[u8]) -> Result<(), &'static str> {
        let mut r = Rd(body);
        let short = "too short";
        let (options, mtu, flags);
        if self.v3 {
            options = r.u32().ok_or(short)? & 0xff_ffff;
            mtu = r.u16().ok_or(short)?;
            flags = r.u16().ok_or(short)? as u8;
        } else {
            mtu = r.u16().ok_or(short)?;
            options = r.u8().ok_or(short)? as u32;
            flags = r.u8().ok_or(short)?;
        }
        let seq = r.u32().ok_or(short)?;
        let f = &self.ifs[&i];
        if mtu as u32 > f.mtu && f.params.mtu_ignore != Some(true) && f.vlink.is_none() {
            return Err("neighbor has a larger MTU");
        }
        if f.nbrs[&n].state == NbrState::Init {
            // It must have heard us to send this.
            self.two_way(i, n);
        }
        let me = self.rid;
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return Ok(()) };
        let this = (flags, options, seq);
        match x.state {
            NbrState::ExStart => {
                if flags == DD_I | DD_M | DD_MS && r.is_empty() && x.rid > me {
                    x.master = false;
                    x.dd_seq = seq;
                } else if flags & (DD_I | DD_MS) == 0 && seq == x.dd_seq && x.rid < me {
                    x.master = true;
                } else {
                    return Ok(());
                }
                x.options = options;
                self.start_exchange(i, n);
            }
            NbrState::Exchange => {
                if this == x.last_dd {
                    if !x.master {
                        let b = x.dd_sent.clone();
                        self.send_dd_body(i, n, b);
                    }
                    return Ok(());
                }
                let expected = if x.master { x.dd_seq } else { x.dd_seq.wrapping_add(1) };
                if (flags & DD_MS != 0) == x.master || flags & DD_I != 0 || options != x.last_dd.1 || seq != expected {
                    self.mismatch(i, n, "unexpected database description");
                    return Ok(());
                }
            }
            NbrState::Loading | NbrState::Full => {
                if this == x.last_dd {
                    if !x.master {
                        let b = x.dd_sent.clone();
                        self.send_dd_body(i, n, b);
                    }
                } else {
                    self.mismatch(i, n, "new database description");
                }
                return Ok(());
            }
            _ => return Err("neighbor state too low"),
        }
        // Accepted.
        let area = self.ifs[&i].area;
        let mut want = vec![];
        while let Some(h) = r.take(HDR) {
            let h = Hdr(h);
            let k = h.key(self.v3);
            let Some(s) = self.scope_of(i, area, k.kind).filter(|_| self.type_allowed(area, k.kind)) else {
                if self.known_type(k.kind) {
                    self.mismatch(i, n, "LSA that does not belong in this area");
                    return Ok(());
                }
                continue;
            };
            let inst = (h.seq(), h.cksum(), h.age());
            if self.lsa(&(s, k)).is_none_or(|l| compare(inst, l.instance(self.now)).is_gt()) {
                want.push((k, inst));
            }
        }
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return Ok(()) };
        x.last_dd = this;
        x.requests.extend(want);
        x.peer_more = flags & DD_M != 0;
        let sent_more = x.dd_sent.get(if self.v3 { 7 } else { 3 }).is_none_or(|f| f & DD_M != 0);
        if x.master {
            x.dd_seq = x.dd_seq.wrapping_add(1);
            if !x.peer_more && !sent_more {
                self.exchange_done(i, n);
                return Ok(());
            }
            self.send_dd(i, n, DD_MS);
        } else {
            x.dd_seq = seq;
            self.send_dd(i, n, 0);
            let x = &self.ifs[&i].nbrs[&n];
            let more = x.dd_sent.get(if self.v3 { 7 } else { 3 }).is_some_and(|f| f & DD_M != 0);
            if !x.peer_more && !more {
                self.exchange_done(i, n);
                return Ok(());
            }
        }
        if !self.timers.active(T::Req(i, n)) {
            self.send_requests(i, n);
        }
        Ok(())
    }

    fn start_exchange(&mut self, i: IfId, n: NbrId) {
        let f = &self.ifs[&i];
        let opaque = self.v3 || f.nbrs[&n].options & v2::O_O != 0;
        let mut keys: Vec<DbKey> = f.db.0.keys().map(|k| (Scope::Link(i), *k)).collect();
        if let Some(a) = self.areas.get(&f.area) {
            keys.extend(a.db.0.keys().map(|k| (Scope::Area(f.area), *k)));
        }
        keys.extend(self.as_db.0.keys().filter(|k| self.type_allowed(f.area, k.kind) && f.vlink.is_none()).map(|k| (Scope::As, *k)));
        let mut aged = vec![];
        keys.retain(|k| {
            if !opaque && (9..=11).contains(&k.1.kind) {
                return false;
            }
            let old = self.lsa(k).is_none_or(|l| l.max_aged(self.now));
            if old {
                aged.push(*k);
            }
            !old
        });
        keys.reverse();
        // From here on the neighbor takes part in flooding.
        self.set_state(i, n, NbrState::Exchange, "negotiation done");
        let old: Vec<_> = aged.into_iter().filter_map(|k| Some((k, self.lsa(&k)?.data.clone()))).collect();
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            x.summary = keys;
            // The slave's first description answers the master's empty one.
            if !old.is_empty() {
                x.rxmt.extend(old);
                self.timers.set_min(T::Rxmt(i, n), self.now);
            }
        }
    }

    fn exchange_done(&mut self, i: IfId, n: NbrId) {
        self.timers.cancel(T::Dd(i, n));
        if self.ifs[&i].nbrs[&n].requests.is_empty() {
            self.set_state(i, n, NbrState::Full, "exchange done");
        } else {
            self.set_state(i, n, NbrState::Loading, "exchange done");
            if !self.timers.active(T::Req(i, n)) {
                self.send_requests(i, n);
            }
        }
    }

    /// Ask for the next LSAs, or once more for the same.
    pub fn send_requests(&mut self, i: IfId, n: NbrId) {
        let fit = self.room(i) / 12;
        let Some(f) = self.ifs.get_mut(&i) else { return };
        let (every, p2p) = (f.retransmit(), f.kind == NetType::P2p);
        let Some(x) = f.nbrs.get_mut(&n) else { return };
        if x.requests.is_empty() {
            return;
        }
        let mut b = vec![];
        for k in x.requests.keys().take(fit) {
            b.p32(k.kind as u32);
            b.p32(k.id);
            b.p32(k.adv);
            x.asked = Some(*k);
        }
        let to = if p2p { To::AllSpf } else { To::Addr(x.addr) };
        self.timers.set(T::Req(i, n), self.now + every);
        self.send(i, REQUEST, &b, to);
    }

    /// After an update: go on, or be done.
    pub fn check_requests(&mut self, i: IfId, n: NbrId) {
        let Some(x) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)) else { return };
        if x.state < NbrState::Exchange || x.state == NbrState::Full {
            return;
        }
        match x.requests.keys().next() {
            None => {
                self.timers.cancel(T::Req(i, n));
                if x.state == NbrState::Loading {
                    self.set_state(i, n, NbrState::Full, "loading done");
                }
            }
            Some(k) if x.asked.is_none_or(|a| *k > a) => self.send_requests(i, n),
            _ => {}
        }
    }

    pub fn update_bfd(&mut self, i: IfId) {
        let Some(f) = self.ifs.get_mut(&i) else { return };
        for x in f.nbrs.values_mut() {
            let want = f.params.bfd.clone().filter(|b| b.quick || x.state >= NbrState::TwoWay);
            // Announced again after a change of the settings too.
            if want.is_some() || x.bfd {
                x.bfd = want.is_some();
                self.out.push(Out::Bfd { ifindex: f.ifindex, local: f.addr, peer: x.addr, conf: want });
            }
        }
    }

    /// All sessions that there are.
    pub(crate) fn bfd_sessions(&self) -> Vec<Out> {
        let mut all = BTreeMap::new();
        for (k, q) in &self.quick {
            let IpAddr::V4(local) = q.local else { continue };
            all.insert(*k, (q.local, self.conf.if_params(&q.name, Some(local)).bfd));
        }
        for f in self.ifs.values() {
            all.extend(f.nbrs.values().filter(|n| n.bfd).map(|n| ((f.ifindex, n.addr), (f.addr, f.params.bfd.clone()))));
        }
        all.into_iter().filter(|x| x.1 .1.is_some()).map(|((ifindex, peer), (local, conf))| Out::Bfd { ifindex, local, peer, conf }).collect()
    }

    // ---- BFD that goes on without a neighbor ----

    /// A neighbor has said hello: remember it.
    pub fn quick_seen(&mut self, i: IfId, n: NbrId) {
        let Some(f) = self.ifs.get(&i).filter(|f| f.vlink.is_none() && f.params.bfd.as_ref().is_some_and(|b| b.quick)) else { return };
        let Some(x) = f.nbrs.get(&n) else { return };
        let mut q = Quick::new(f, n, x);
        let k = (f.ifindex, x.addr);
        let old = self.quick.get(&k);
        q.up = old.is_some_and(|o| o.up && o.local == q.local);
        if old == Some(&q) {
            return;
        }
        let start = old.is_none_or(|o| o.local != q.local);
        self.quick.insert(k, q);
        if start {
            self.update_bfd(i);
        }
    }

    /// Stop looking for neighbors where that is no longer wanted.
    pub fn quick_sync(&mut self) {
        if self.quick.is_empty() {
            return;
        }
        let wanted = |k: &(u32, IpAddr), q: &Quick| {
            let IpAddr::V4(local) = q.local else { return false };
            let on = self.conf.if_params(&q.name, Some(local)).bfd.is_some_and(|b| b.quick);
            // An interface can come back, but not with another address.
            on && self.links.get(&k.0).is_some_and(|l| l.addrs.iter().any(|a| a.addr == q.local))
        };
        let gone: Vec<(u32, IpAddr)> = self.quick.iter().filter(|(k, q)| !wanted(k, q)).map(|(k, _)| *k).collect();
        for k in gone {
            let Some(q) = self.quick.remove(&k) else { continue };
            // A neighbor that is there has its session in the usual way.
            let kept = self.ifs.values().any(|f| f.ifindex == k.0 && f.addr == q.local && f.nbrs.values().any(|n| n.addr == k.1 && n.bfd));
            if !kept {
                self.out.push(Out::Bfd { ifindex: k.0, local: q.local, peer: k.1, conf: None });
            }
        }
    }

    /// BFD hears a neighbor again.
    pub fn bfd_up(&mut self, ifindex: u32, peer: IpAddr) {
        let Some(q) = self.quick.get_mut(&(ifindex, peer)) else { return };
        q.up = true;
        let i = self.ifs.iter().find(|(_, f)| f.ifindex == ifindex && f.addr == q.local).map(|(i, _)| *i);
        i.into_iter().for_each(|i| self.quick_all(i));
    }

    /// Greet the neighbors on this interface that BFD hears and that we have not heard yet:
    /// they are known from before. In our hello they find themselves, so that one round
    /// trip is enough, whatever the hello interval.
    pub fn quick_all(&mut self, i: IfId) {
        let Some(f) = self.ifs.get(&i).filter(|f| !f.passive && f.state > IfState::Loopback) else { return };
        let new: Vec<(IpAddr, Quick)> = self.quick.iter().filter(|(k, q)| k.0 == f.ifindex && q.up && q.local == f.addr && !f.nbrs.contains_key(&q.id)).map(|(k, q)| (k.1, q.clone())).collect();
        let dead = f.dead();
        // On such a link a new neighbor replaces the old one.
        if f.kind == NetType::P2p && !f.nbrs.is_empty() {
            return;
        }
        for (addr, q) in new {
            let Some(f) = self.ifs.get_mut(&i) else { return };
            let mut x = Nbr::new(q.rid, addr);
            x.prio = q.prio;
            x.bfd = true;
            f.nbrs.insert(q.id, x);
            self.timers.set(T::Inactive(i, q.id), self.now + dead);
            self.set_state(i, q.id, NbrState::Init, "BFD session up");
            self.timers.set_min(T::Hello(i), self.now);
        }
    }

    /// All neighbors that are to be expected have been heard: no need to wait for others
    /// before the election.
    fn quick_complete(&self, i: IfId) -> bool {
        let Some(f) = self.ifs.get(&i) else { return false };
        let mut known = self.quick.iter().filter(|(k, q)| k.0 == f.ifindex && q.local == f.addr).peekable();
        known.peek().is_some() && known.all(|(_, q)| !q.up || f.nbrs.get(&q.id).is_some_and(|n| n.state >= NbrState::TwoWay))
    }

    /// BFD says that the path to this neighbor is broken.
    pub fn bfd_down(&mut self, ifindex: u32, peer: IpAddr) {
        if let Some(q) = self.quick.get_mut(&(ifindex, peer)) {
            q.up = false;
        }
        let hit: Vec<(IfId, NbrId)> = self
            .ifs
            .iter()
            .filter(|(_, f)| f.ifindex == ifindex)
            .flat_map(|(i, f)| f.nbrs.iter().filter(|(_, n)| n.addr == peer && n.bfd).map(|(n, _)| (*i, *n)))
            .collect();
        for (i, n) in hit {
            self.nbr_down(i, n, "BFD session down");
        }
    }
}
