//! Flooding, acknowledgment, aging, and the life of our own LSAs.

use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::packet::*;
use igp::timer::Ms;
use igp::wire::{Rd, Wr};
use std::net::IpAddr;
use std::sync::Arc;

impl Engine {
    pub fn known_type(&self, kind: u16) -> bool {
        if self.v3 {
            matches!(kind, 0x2001..=0x2004 | 0x4005 | 0x2007 | 0x0008 | 0x2009 | 0x000b)
        } else {
            matches!(kind, 1..=5 | 7 | 9..=11)
        }
    }

    /// The flooding scope of a type received on interface `i`.
    pub fn scope_of(&self, i: IfId, area: u32, kind: u16) -> Option<Scope> {
        if !self.v3 {
            return match kind {
                1..=4 | v2::NSSA | v2::OPAQUE_AREA => Some(Scope::Area(area)),
                v2::EXTERNAL | v2::OPAQUE_AS => Some(Scope::As),
                v2::OPAQUE_LINK => Some(Scope::Link(i)),
                _ => None,
            };
        }
        // Unknown without the U bit: as if it were link-local.
        if !self.known_type(kind) && kind & 0x8000 == 0 {
            return Some(Scope::Link(i));
        }
        match kind & 0x6000 {
            0 => Some(Scope::Link(i)),
            0x2000 => Some(Scope::Area(area)),
            0x4000 => Some(Scope::As),
            _ => None,
        }
    }

    pub fn type_allowed(&self, area: u32, kind: u16) -> bool {
        let a = self.areas.get(&area).map_or(AreaKind::Normal, |a| a.conf.kind);
        if self.v3 {
            match kind {
                v3::NSSA => a == AreaKind::Nssa,
                v3::INTER_ROUTER => a == AreaKind::Normal,
                _ => kind & 0x6000 != 0x4000 || a == AreaKind::Normal,
            }
        } else {
            match kind {
                v2::NSSA => a == AreaKind::Nssa,
                v2::ASBR | v2::EXTERNAL | v2::OPAQUE_AS => a == AreaKind::Normal,
                _ => true,
            }
        }
    }

    /// An LSA as it goes out on interface `i`: data and age.
    pub fn wire_lsa(&self, k: &DbKey, i: IfId) -> Option<(Arc<[u8]>, u16)> {
        let l = self.lsa(k)?;
        let age = l.age(self.now);
        let delay = self.ifs.get(&i).map_or(1, |f| f.delay());
        Some((l.data.clone(), if age & DO_NOT_AGE != 0 { age } else { (age + delay).min(MAX_AGE) }))
    }

    pub fn send_update(&mut self, i: IfId, list: Vec<(Arc<[u8]>, u16)>, to: To) {
        let room = self.room(i) - 4;
        let mut at = 0;
        while at < list.len() {
            let mut b = vec![0; 4];
            let mut n = 0u32;
            while at < list.len() && (n == 0 || b.len() - 4 + list[at].0.len() <= room) {
                b.p16(list[at].1);
                b.put(&list[at].0[2..]);
                at += 1;
                n += 1;
            }
            b[..4].copy_from_slice(&n.to_be_bytes());
            self.send(i, UPDATE, &b, to);
        }
    }

    pub fn send_ack_list(&mut self, i: IfId, acks: &[[u8; HDR]], to: To) {
        let fit = self.room(i) / HDR;
        for c in acks.chunks(fit) {
            self.send(i, ACK, &c.concat(), to);
        }
    }

    /// Delayed acknowledgments.
    pub fn send_acks(&mut self, i: IfId) {
        let Some(f) = self.ifs.get_mut(&i) else { return };
        let acks = std::mem::take(&mut f.acks);
        if acks.is_empty() {
            return;
        }
        for to in self.flood_to(i) {
            self.send_ack_list(i, &acks, to);
        }
    }

    /// Where updates and delayed acknowledgments go.
    fn flood_to(&self, i: IfId) -> Vec<To> {
        let f = &self.ifs[&i];
        match f.kind {
            NetType::Broadcast if matches!(f.state, IfState::Dr | IfState::Backup) => vec![To::AllSpf],
            NetType::Broadcast => vec![To::AllDr],
            NetType::P2p => vec![To::AllSpf],
            NetType::P2mp if f.params.no_multicast != Some(true) => vec![To::AllSpf],
            _ => f.nbrs.values().filter(|n| n.state >= NbrState::Exchange).map(|n| To::Addr(n.addr)).collect(),
        }
    }

    /// Send what was gathered for flooding.
    pub fn send_floods(&mut self) {
        let ids: Vec<IfId> = self.ifs.iter().filter(|(_, f)| !f.flood.is_empty()).map(|(i, _)| *i).collect();
        for i in ids {
            let keys = self.ifs.get_mut(&i).map(|f| std::mem::take(&mut f.flood)).unwrap_or_default();
            let list: Vec<_> = keys.iter().filter_map(|k| self.wire_lsa(k, i)).collect();
            for to in self.flood_to(i) {
                self.send_update(i, list.clone(), to);
            }
        }
    }

    pub fn retransmit(&mut self, i: IfId, n: NbrId) {
        let Some(f) = self.ifs.get(&i) else { return };
        let Some(x) = f.nbrs.get(&n) else { return };
        if x.rxmt.is_empty() {
            return;
        }
        let to = To::Addr(x.addr);
        let every = f.retransmit();
        // A few packets at a time: the neighbor is slow or the link is lossy.
        let mut size = self.room(i) * 20;
        let mut list = vec![];
        let mut gone = vec![];
        for (k, data) in &x.rxmt {
            if size < data.len() {
                break;
            }
            match self.wire_lsa(k, i) {
                Some(l) => {
                    size -= l.0.len();
                    list.push(l);
                }
                None => gone.push(*k),
            }
        }
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            gone.iter().for_each(|k| drop(x.rxmt.remove(k)));
            x.resent += !list.is_empty() as u32;
        }
        self.send_update(i, list, to);
        self.timers.set(T::Rxmt(i, n), self.now + every);
    }

    pub fn rx_update(&mut self, i: IfId, n: NbrId, _src: IpAddr, _dst: IpAddr, body: &[u8]) -> Result<(), &'static str> {
        let mut r = Rd(body);
        let count = r.u32().ok_or("too short")?;
        let mut direct: Vec<[u8; HDR]> = vec![];
        let mut back = vec![];
        for _ in 0..count {
            let Some(len) = r.0.get(18..20).map(|b| u16::from_be_bytes([b[0], b[1]]) as usize) else { break };
            let Some(b) = r.take(len) else { break };
            if !valid(b) {
                *self.stats.errors.entry("LSA with bad checksum").or_default() += 1;
                continue;
            }
            self.stats.received += 1;
            if self.rx_lsa(i, n, b, &mut direct, &mut back) {
                self.mismatch(i, n, "LSA older than described");
                break;
            }
        }
        let Some(x) = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)) else { return Ok(()) };
        let to = To::Addr(x.addr);
        self.send_ack_list(i, &direct, to);
        if !back.is_empty() {
            self.send_update(i, back, to);
        }
        self.check_requests(i, n);
        Ok(())
    }

    /// RFC 2328, 13. Returns true if the exchange must start again.
    fn rx_lsa(&mut self, i: IfId, n: NbrId, b: &[u8], direct: &mut Vec<[u8; HDR]>, back: &mut Vec<(Arc<[u8]>, u16)>) -> bool {
        let h = Hdr(b);
        let k = h.key(self.v3);
        let area = self.ifs[&i].area;
        let Some(s) = self.scope_of(i, area, k.kind) else { return false };
        if !self.type_allowed(area, k.kind) || s == Scope::As && self.ifs[&i].vlink.is_some() {
            return false;
        }
        let key = (s, k);
        let hdr: [u8; HDR] = b[..HDR].try_into().unwrap_or([0; HDR]);
        let inst = (h.seq(), h.cksum(), h.age().min(if h.age() & DO_NOT_AGE != 0 { u16::MAX } else { MAX_AGE }));
        let have = self.lsa(&key).map(|l| (l.instance(self.now), l.since, l.own));
        if have.is_none() && is_max_age(h.age()) {
            let busy = self.ifs.values().flat_map(|f| f.nbrs.values()).any(|n| matches!(n.state, NbrState::Exchange | NbrState::Loading));
            if !busy {
                direct.push(hdr);
                return false;
            }
        }
        let order = have.map_or(std::cmp::Ordering::Greater, |(o, _, _)| compare(inst, o));
        if order.is_gt() {
            if let Some((_, since, own)) = have {
                if self.now < since + self.conf.min_arrival && !own {
                    return false;
                }
            }
            // Ours, from before a restart or changed by somebody.
            if k.adv == self.rid || self.is_our_network(&k) {
                self.rx_own(key, b);
                self.check_consistency(area);
                direct.push(hdr);
                if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
                    x.requests.remove(&k);
                }
                return false;
            }
            if self.is_grace(&k) && !self.rx_grace(i, &k, b) {
                self.delay_ack(i, hdr);
                return false;
            }
            self.install(key, b.into(), false);
            let flooded_back = self.flood(key, Some((i, n)));
            self.check_consistency(area);
            let f = &self.ifs[&i];
            let from_dr = f.nbrs.get(&n).is_some_and(|x| x.ident(self.v3) == f.dr);
            if !flooded_back && (f.state != IfState::Backup || from_dr) {
                self.delay_ack(i, hdr);
            }
            return false;
        }
        let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { return false };
        if order.is_eq() {
            x.requests.remove(&k);
            if x.rxmt.remove(&key).is_some() {
                // It counts as an acknowledgment.
                let f = &self.ifs[&i];
                if f.state == IfState::Backup && f.nbrs[&n].ident(self.v3) == f.dr {
                    self.delay_ack(i, hdr);
                }
            } else {
                direct.push(hdr);
            }
            return false;
        }
        if x.requests.contains_key(&k) {
            return true;
        }
        // Ours is newer: tell.
        if let Some((inst, since, _)) = have {
            if !(is_max_age(inst.2) && inst.0 == MAX_SEQ) && self.now >= since + self.conf.min_arrival {
                back.extend(self.wire_lsa(&key, i));
            }
        }
        false
    }

    fn delay_ack(&mut self, i: IfId, h: [u8; HDR]) {
        if let Some(f) = self.ifs.get_mut(&i) {
            f.acks.push(h);
            self.timers.set_min(T::Ack(i), self.now + 1000.min(f.retransmit() / 2));
        }
    }

    pub fn rx_ack(&mut self, i: IfId, n: NbrId, body: &[u8]) -> Result<(), &'static str> {
        let area = self.ifs[&i].area;
        for h in body.chunks_exact(HDR) {
            let h = Hdr(h);
            let k = h.key(self.v3);
            let Some(s) = self.scope_of(i, area, k.kind) else { continue };
            let key = (s, k);
            let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) else { break };
            let Some(sent) = x.rxmt.get(&key) else { continue };
            let o = Hdr(sent);
            if (o.seq(), o.cksum()) == (h.seq(), h.cksum()) && is_max_age(o.age()) == is_max_age(h.age()) {
                x.rxmt.remove(&key);
            }
        }
        let empty = self.ifs.get(&i).and_then(|f| f.nbrs.get(&n)).is_some_and(|x| x.rxmt.is_empty());
        if empty {
            self.timers.cancel(T::Rxmt(i, n));
            if !self.aged.is_empty() {
                self.timers.set_min(T::Purge, self.now);
            }
        }
        Ok(())
    }

    /// Put an LSA into the database and have done whatever depends on it.
    pub fn install(&mut self, k: DbKey, data: Arc<[u8]>, own: bool) {
        let age = Hdr(&data).age();
        let aged = is_max_age(age);
        let l = Lsa { data, since: self.now, own, new: false };
        let now = self.now;
        let Some(db) = self.db_mut(k.0) else { return };
        let new_body = l.data.clone();
        let old = db.0.insert(k.1, l);
        let same = old.as_ref().is_some_and(|o| {
            o.data[HDR..] == new_body[HDR..] && o.data[2] == new_body[2] && o.max_aged(now) == aged
        });
        if age & DO_NOT_AGE != 0 && !aged {
            self.timers.cancel(T::Lsa(k));
        } else {
            let left = (MAX_AGE - age.min(MAX_AGE)) as Ms * 1000;
            let refresh = self.conf.refresh.saturating_sub(age as Ms * 1000);
            let at = if own { self.rng.reduce(refresh, 10) } else { left };
            if aged {
                self.timers.cancel(T::Lsa(k));
            } else {
                self.timers.set(T::Lsa(k), self.now + at.max(1));
            }
        }
        if aged {
            self.aged.insert(k);
            self.timers.set_min(T::Purge, self.now + 1000);
        } else {
            self.aged.remove(&k);
        }
        if !(aged && old.as_ref().is_some_and(|o| o.max_aged(now))) {
            self.api_lsa(&k, aged);
        }
        // Newer than what neighbors have been sent.
        if old.is_some() {
            self.drop_rxmt(&k);
        }
        if !same {
            if let Some(l) = self.db_mut(k.0).and_then(|d| d.0.get_mut(&k.1)) {
                l.new = true;
            }
            self.changed(&k);
        }
    }

    fn drop_rxmt(&mut self, k: &DbKey) {
        for f in self.ifs.values_mut() {
            for x in f.nbrs.values_mut() {
                x.rxmt.remove(k);
            }
        }
    }

    /// The content of an LSA is new: what must be computed again?
    fn changed(&mut self, k: &DbKey) {
        self.ted_soon(k.0);
        let topology = if self.v3 { matches!(k.1.kind, v3::ROUTER | v3::NETWORK) } else { matches!(k.1.kind, v2::ROUTER | v2::NETWORK) };
        if let (true, Scope::Area(a)) = (topology, k.0) {
            if let Some(a) = self.areas.get_mut(&a) {
                a.topology = true;
            }
        }
        if self.v3 && k.1.kind == v3::LINK {
            // The designated router advertises its prefixes.
            self.dirty = true;
        }
        self.gr_topology_change(k);
        let gone = self.lsa(k).is_none_or(|l| l.max_aged(self.now));
        let pick = |names: [Why; 2]| names[gone as usize];
        let why = match (self.v3, k.1.kind) {
            (true, v3::ROUTER) | (false, v2::ROUTER) => pick(["R+", "R-"]),
            (true, v3::NETWORK) | (false, v2::NETWORK) => pick(["N+", "N-"]),
            (true, v3::LINK) => pick(["L+", "L-"]),
            (true, v3::EXTERNAL | v3::NSSA) | (false, v2::EXTERNAL | v2::NSSA) => "E",
            _ => "S",
        };
        if !self.v3 && k.1.kind >= v2::OPAQUE_LINK {
            self.opaque_changed(k);
            return;
        }
        self.schedule_routes(why);
    }

    /// RFC 2328, 13.3. Returns whether it goes out where it came in.
    pub fn flood(&mut self, k: DbKey, from: Option<(IfId, NbrId)>) -> bool {
        let Some(l) = self.lsa(&k) else { return false };
        let data = l.data.clone();
        let inst = l.instance(self.now);
        let v3 = self.v3;
        let opaque = !v3 && (9..=11).contains(&k.1.kind);
        let mut back = false;
        let ids: Vec<IfId> = self
            .ifs
            .iter()
            .filter(|(i, f)| match k.0 {
                Scope::Link(l) => l == **i,
                Scope::Area(a) => a == f.area,
                Scope::As => f.vlink.is_none() && self.type_allowed(f.area, k.1.kind),
            })
            .map(|(i, _)| *i)
            .collect();
        for i in ids {
            let Some(f) = self.ifs.get_mut(&i) else { continue };
            let every = f.retransmit();
            let mut added = false;
            for (nid, x) in &mut f.nbrs {
                if x.state < NbrState::Exchange || opaque && x.options & v2::O_O == 0 {
                    continue;
                }
                if x.state != NbrState::Full {
                    if let Some(want) = x.requests.get(&k.1) {
                        match compare(inst, *want) {
                            std::cmp::Ordering::Less => continue,
                            std::cmp::Ordering::Equal => {
                                x.requests.remove(&k.1);
                                continue;
                            }
                            std::cmp::Ordering::Greater => drop(x.requests.remove(&k.1)),
                        }
                    }
                }
                if from == Some((i, *nid)) {
                    continue;
                }
                x.rxmt.insert(k, data.clone());
                added = true;
                self.timers.set_min(T::Rxmt(i, *nid), self.now + every);
            }
            if !added {
                continue;
            }
            if let Some((fi, fnbr)) = from.filter(|x| x.0 == i) {
                let x = &f.nbrs[&fnbr];
                let id = x.ident(v3);
                if f.multi_access() && (id == f.dr || id == f.bdr) || f.state == IfState::Backup {
                    continue;
                }
                if f.kind == NetType::P2mp && f.params.delay_reflood == Some(true) {
                    // Left to retransmission: most neighbors have heard it already.
                    continue;
                }
                back |= fi == i;
            }
            f.flood.insert(k);
        }
        back
    }

    // ---- our own ----

    /// Version 2: a network LSA for one of our addresses, of a former router id.
    fn is_our_network(&self, k: &LsaKey) -> bool {
        !self.v3 && k.kind == v2::NETWORK && self.ifs.values().any(|f| f.addr == IpAddr::V4(k.id.into()) && f.vlink.is_none())
    }

    /// Somebody has a newer version of an LSA of ours.
    fn rx_own(&mut self, k: DbKey, b: &[u8]) {
        let h = Hdr(b);
        if self.restarting {
            // Kept, and used, until the restart is over.
            self.learn_id(&k, b);
            self.install(k, b.into(), k.1.adv == self.rid);
            self.flood(k, None);
            return;
        }
        let ours = self.lsa(&k).filter(|l| l.own && !l.max_aged(self.now)).map(|l| (l.hdr().options(), l.body().to_vec()));
        self.install(k, b.into(), true);
        match ours {
            Some((opt, body)) if h.seq() < MAX_SEQ => self.originate_now(k, opt, &body),
            Some((opt, body)) => {
                self.pending.insert(k, (opt, body));
                self.flush(k);
            }
            None => {
                self.flush(k);
                // It may be one we are about to originate.
                self.dirty = true;
                self.dirty_ext = true;
            }
        }
    }

    fn originate_now(&mut self, k: DbKey, opt: u8, body: &[u8]) {
        let seq = match self.lsa(&k) {
            Some(l) if l.hdr().seq() == MAX_SEQ => {
                // The number wraps: the old one has to vanish everywhere first.
                self.pending.insert(k, (opt, body.to_vec()));
                self.flush(k);
                return;
            }
            Some(l) => l.hdr().seq() + 1,
            None => INITIAL_SEQ,
        };
        self.stats.originated += 1;
        self.install(k, build(self.v3, k.1, opt, seq, 0, body), true);
        self.flood(k, None);
    }

    /// Originate, unless it is already out with this content.
    pub fn put_own(&mut self, k: DbKey, opt: u8, body: Vec<u8>) {
        if self.db(k.0).is_none() || self.stopping {
            return;
        }
        let mut wait = None;
        if let Some(l) = self.lsa(&k) {
            let aged = l.max_aged(self.now);
            if !aged && l.own && l.body() == body && (self.v3 || l.hdr().options() == opt) {
                if self.pending.remove(&k).is_some() {
                    self.timers.cancel(T::Pending(k));
                    // The routes can be from the time in between: we go by our links as they are.
                    self.schedule_spf("R*");
                }
                return;
            }
            if aged && l.hdr().seq() == MAX_SEQ {
                self.pending.insert(k, (opt, body));
                return;
            }
            let hold = if aged { self.conf.min_arrival } else { self.conf.min_interval };
            if self.now < l.since + hold {
                wait = Some(l.since + hold);
            }
        }
        if let Some(at) = wait {
            self.pending.insert(k, (opt, body));
            self.timers.set(T::Pending(k), at);
            return;
        }
        self.pending.remove(&k);
        self.timers.cancel(T::Pending(k));
        self.originate_now(k, opt, &body);
    }

    /// Withdraw: flood it at the maximum age.
    pub fn flush(&mut self, k: DbKey) {
        let Some(l) = self.lsa(&k) else { return };
        if l.max_aged(self.now) && is_max_age(l.hdr().age()) {
            return;
        }
        let mut b = l.data.to_vec();
        b[..2].copy_from_slice(&MAX_AGE.to_be_bytes());
        let own = l.own;
        self.install(k, b.into(), own);
        self.flood(k, None);
    }

    pub fn withdraw_own(&mut self, k: DbKey) {
        self.pending.remove(&k);
        self.timers.cancel(T::Pending(k));
        self.flush(k);
    }

    fn all_keys(&self, f: impl Fn(&Lsa) -> bool) -> Vec<DbKey> {
        let mut v: Vec<DbKey> = self.as_db.0.iter().filter(|(_, l)| f(l)).map(|(k, _)| (Scope::As, *k)).collect();
        for (a, x) in &self.areas {
            v.extend(x.db.0.iter().filter(|(_, l)| f(l)).map(|(k, _)| (Scope::Area(*a), *k)));
        }
        for (i, x) in &self.ifs {
            v.extend(x.db.0.iter().filter(|(_, l)| f(l)).map(|(k, _)| (Scope::Link(*i), *k)));
        }
        v
    }

    pub fn flush_all(&mut self) {
        for k in self.all_keys(|l| l.own) {
            self.flush(k);
        }
        self.send_floods();
    }

    pub fn lsa_timer(&mut self, k: DbKey) {
        let Some(l) = self.lsa(&k) else { return };
        if !l.own {
            return self.flush(k);
        }
        if self.restarting {
            self.timers.set(T::Lsa(k), self.now + 60_000);
            return;
        }
        let (opt, body) = (l.hdr().options(), l.body().to_vec());
        self.originate_now(k, opt, &body);
    }

    /// Remove LSAs at their maximum age once nobody needs them any more.
    pub fn purge(&mut self) {
        if self.aged.is_empty() {
            return;
        }
        let nbrs = || self.ifs.values().flat_map(|f| f.nbrs.values());
        let busy = nbrs().any(|n| matches!(n.state, NbrState::Exchange | NbrState::Loading));
        let done: Vec<DbKey> =
            if busy { vec![] } else { self.aged.iter().filter(|k| !nbrs().any(|n| n.rxmt.contains_key(k))).copied().collect() };
        for k in done {
            self.aged.remove(&k);
            // Not yet sent in this round.
            if self.ifs.values().any(|f| f.flood.contains(&k)) {
                self.send_floods();
            }
            if let Some(db) = self.db_mut(k.0) {
                db.0.remove(&k.1);
            }
            self.ted_soon(k.0);
            if let Some((opt, body)) = self.pending.remove(&k) {
                self.timers.cancel(T::Pending(k));
                self.put_own(k, opt, body);
            }
        }
        if !self.aged.is_empty() {
            self.timers.set(T::Purge, self.now + 1000);
        }
    }
}
