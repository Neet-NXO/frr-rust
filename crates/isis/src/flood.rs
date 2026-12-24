//! The database and its exchange with the neighbours.

use crate::conf::{SnpAuth, L12};
use crate::engine::*;
use crate::tlv::*;
use igp::cksum::fletcher_ok;
use igp::timer::Ms;
use igp::wire::Wr;

/// How long a dead LSP is kept, so that everybody hears of its death.
const ZERO_AGE: Ms = 60_000;
/// So many LSPs are acknowledged at once, not after the interval (RFC 9681, LPP).
const ACKS: usize = 15;
/// Until an LSP that was not acknowledged is sent again.
pub(crate) const RETRY: Ms = 5000;
/// LSPs sent in one go, and the pause after them.
const BURST: usize = 50;
pub(crate) const PAUSE: Ms = 20;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Is {
    Newer,
    Same,
    Older,
}

/// Is `a` newer than what we have?
fn compare(a: &Entry, have: &Entry) -> Is {
    let dead = |e: &Entry| e.lifetime == 0;
    match a.seq.cmp(&have.seq) {
        std::cmp::Ordering::Greater => Is::Newer,
        std::cmp::Ordering::Less => Is::Older,
        _ => match (dead(a), dead(have)) {
            (true, false) => Is::Newer,
            (false, true) => Is::Older,
            (true, true) => Is::Same,
            _ if a.cksum != have.cksum => Is::Newer,
            _ => Is::Same,
        },
    }
}

impl Engine {
    fn is_neighbor(&self, i: u32, l: u8, src: &[u8; 6]) -> bool {
        self.circuits.get(&i).is_some_and(|c| c.ups(l).any(|a| c.kind == Kind::P2p || a.mac == *src))
    }

    /// Send this LSP on a circuit, on all others not.
    pub(crate) fn want_send(&mut self, i: u32, l: u8, id: LspId) {
        let at = self.now + 1;
        if let Some(c) = self.circuits.get_mut(&i) {
            let x = c.lv(l);
            x.srm.insert(id, (at, false));
            x.quiet.remove(&id);
            x.ssn.remove(&id);
            self.timers.set_min(T::Tx(i, l), at);
        }
    }

    pub(crate) fn sent_is_known(&mut self, i: u32, l: u8, id: &LspId) {
        if let Some(c) = self.circuits.get_mut(&i) {
            c.lv(l).srm.remove(id);
        }
    }

    /// Acknowledge or ask for an LSP.
    fn want_psnp(&mut self, i: u32, l: u8, id: LspId, soon: bool) {
        let Some(c) = self.circuits.get_mut(&i) else { return };
        c.lv(l).ssn.insert(id);
        // Many at once: the sender may wait for them before it goes on.
        let wait = if soon || c.lv(l).ssn.len() >= ACKS { 50 } else { c.conf.psnp.at(l) as Ms * 1000 };
        let at = self.now + self.rng.reduce(wait, 10);
        self.timers.set_min(T::Psnp(i, l), at);
    }

    /// Put an LSP into the database and send it to all neighbours but those on `except`.
    pub(crate) fn store(&mut self, l: u8, pdu: Vec<u8>, except: Option<u32>, own: bool) {
        self.keep(l, pdu, except, own, false);
    }

    /// `scoped`: it is not to be sent on.
    fn keep(&mut self, l: u8, pdu: Vec<u8>, except: Option<u32>, own: bool, scoped: bool) {
        let v = LspView(&pdu);
        let (id, lifetime) = (v.id(), v.lifetime());
        let now = self.now;
        let dead = lifetime == 0;
        let old = self.lv(l).db.get(&id);
        let relevant = old.is_none_or(|o| o.dead() != dead || o.pdu[26] != pdu[26] || o.pdu[LSP_HDR..] != pdu[LSP_HDR..]);
        let links_out = |p: &[u8]| LspView(p).tlvs().any(|t| t.0 == T_INTER_AS);
        let leak = relevant && !own && self.conf.is_type == L12 && (links_out(&pdu) || old.is_some_and(|o| links_out(&o.pdu)));
        if id[6] == 0 && id[7] == 0 && !own {
            let name = v.tlvs().of(T_HOST).next().filter(|_| !dead).map(|n| String::from_utf8_lossy(n).into_owned());
            match name {
                Some(n) => drop(self.names.insert(sys(&id), (n, if v.flags() & 3 == 3 { 2 } else { 1 }))),
                None if !dead => drop(self.names.remove(&sys(&id))),
                None => {}
            }
        }
        let expires = now + lifetime as Ms * 1000;
        let gone_at = dead.then_some(now + ZERO_AGE);
        self.timers.set(T::Expire(l, id), gone_at.unwrap_or(expires));
        self.lv_mut(l).db.insert(id, Lsp { pdu: pdu.into(), expires, gone_at, installed: now, own });
        let on: Vec<u32> = self.circuits.values().filter(|c| c.active() && c.ups(l).next().is_some()).map(|c| c.ifindex).collect();
        if self.conf.fabric {
            self.fabric_flood(id, except, scoped);
        }
        for i in if self.conf.fabric { vec![] } else { on } {
            if Some(i) == except {
                self.sent_is_known(i, l, &id);
            } else {
                self.want_send(i, l, id);
            }
        }
        if relevant {
            self.spf_soon(l);
            self.ted_soon(l);
        }
        if leak {
            self.gen_soon(L12 & !l, 0);
        }
    }

    /// Declare an LSP dead.
    pub(crate) fn purge(&mut self, l: u8, id: LspId, sender: Option<SysId>) {
        let Some(x) = self.lv(l).db.get(&id) else { return };
        let v = x.view();
        self.purge_as(l, id, v.seq(), v.flags(), sender);
    }

    fn purge_as(&mut self, l: u8, id: LspId, seq: u32, flags: u8, sender: Option<SysId>) {
        let mut t = vec![];
        if self.conf.purge_originator {
            let mut v = vec![1 + sender.is_some() as u8];
            v.put(&self.conf.sys);
            v.put(sender.as_ref().map_or(&[][..], |s| &s[..]));
            put_tlv(&mut t, T_PURGE, &v);
            if self.conf.hostname {
                put_tlv(&mut t, T_HOST, self.hostname.as_bytes());
            }
        }
        let pdu = build_lsp(l, &id, seq, 0, flags, &t, &self.conf.auth[l as usize - 1].password);
        self.lv_mut(l).purges += 1;
        self.store(l, pdu, None, false);
    }

    pub(crate) fn expire(&mut self, l: u8, id: LspId) {
        let Some(x) = self.lv(l).db.get(&id) else { return };
        if x.dead() {
            self.lv_mut(l).db.remove(&id);
            self.fabric.log.remove(&id);
            for c in self.circuits.values_mut() {
                c.lv(l).srm.remove(&id);
                c.lv(l).ssn.remove(&id);
            }
        } else {
            self.purge(l, id, None);
        }
    }

    pub(crate) fn rx_lsp(&mut self, i: u32, src: [u8; 6], l: u8, p: &[u8], scoped: bool) -> Result<(), &'static str> {
        let r = self.rx_new(i, src, l, p, scoped);
        self.soon_csnp(scoped);
        r
    }

    fn rx_new(&mut self, i: u32, src: [u8; 6], l: u8, p: &[u8], scoped: bool) -> Result<(), &'static str> {
        let v = LspView(p);
        let id = v.id();
        let e = Entry { lifetime: v.lifetime(), id, seq: v.seq(), cksum: v.cksum() };
        if (e.lifetime != 0 || e.cksum != 0) && !fletcher_ok(&p[12..]) {
            return Err(E_CHECKSUM);
        }
        if e.seq == 0 {
            return Err("LSP with sequence number 0");
        }
        self.conf.auth[l as usize - 1].password.check(p, LSP_HDR, true)?;
        if !self.is_neighbor(i, l, &src) {
            return Err("LSP from a router that is no neighbor");
        }
        let p2p = self.circuits[&i].kind == Kind::P2p;
        let mine = id[..6] == self.conf.sys;
        let have = self.lv(l).db.get(&id).map(|x| (x.entry(self.now), x.own));
        let is = have.map_or(Is::Newer, |(h, _)| compare(&e, &h));
        let confused = have.is_some_and(|(h, _)| h.seq == e.seq && h.cksum != e.cksum && h.lifetime != 0 && e.lifetime != 0);
        match is {
            Is::Newer if mine => {
                if have.is_some_and(|h| h.1) {
                    self.own_received(i, l, &id, e.lifetime == 0);
                    // A remnant from before our restart, or somebody purged it.
                    self.sent_is_known(i, l, &id);
                    self.outbid(l, id, e.seq);
                } else if e.lifetime == 0 {
                    if have.is_some() {
                        self.store(l, p.to_vec(), Some(i), false);
                    }
                    self.ack(i, l, e, p2p);
                } else {
                    self.purge_as(l, id, e.seq, v.flags(), Some(self.sender(i, &src)));
                }
            }
            Is::Newer if confused => {
                module_api::warn!("ISIS {}: two different LSPs {} with sequence number {:#010x}", self.conf.tag, Id(&id), e.seq);
                self.purge(l, id, Some(self.sender(i, &src)));
            }
            Is::Newer if e.lifetime == 0 && have.is_none() => self.ack(i, l, e, p2p),
            Is::Newer => {
                self.keep(l, p.to_vec(), Some(i), false, scoped);
                if p2p {
                    self.want_psnp(i, l, id, false);
                } else if let Some(c) = self.circuits.get_mut(&i) {
                    c.lv(l).ssn.remove(&id);
                }
            }
            Is::Same => {
                self.sent_is_known(i, l, &id);
                if p2p {
                    self.want_psnp(i, l, id, false);
                }
            }
            Is::Older => self.want_send(i, l, id),
        }
        Ok(())
    }

    /// Which neighbour a PDU came from.
    fn sender(&self, i: u32, src: &[u8; 6]) -> SysId {
        let c = self.circuits.get(&i);
        c.and_then(|c| c.adjs.values().find(|a| c.kind == Kind::P2p || a.mac == *src)).map_or([0; 6], |a| a.sys)
    }

    /// Acknowledge an LSP that we do not keep.
    fn ack(&mut self, i: u32, l: u8, e: Entry, p2p: bool) {
        if p2p {
            self.psnp(i, l, &[e]);
        }
    }

    // ---- sequence number PDUs ----

    fn snp_password(&self, l: u8) -> Password {
        let a = &self.conf.auth[l as usize - 1];
        if a.snp == SnpAuth::None { Password::None } else { a.password.clone() }
    }

    fn put_entries(&self, b: &mut Vec<u8>, l: u8, list: &[Entry]) {
        let pw = self.snp_password(l);
        let at = pw.put(b);
        put_list(b, T_ENTRIES, &[], list.iter().map(|e| e.bytes()));
        let n = b.len() as u16;
        b[8..10].copy_from_slice(&n.to_be_bytes());
        pw.seal(b, at);
    }

    /// Entries that fit into one PDU.
    fn capacity(&self, i: u32, l: u8) -> usize {
        let mtu = self.circuits.get(&i).map_or(1492, |c| c.mtu).min(self.conf.lsp_mtu.max(512) as usize);
        (mtu.saturating_sub(33 + self.snp_password(l).len()) / 242 * 15).max(1)
    }

    fn psnp(&mut self, i: u32, l: u8, list: &[Entry]) {
        let Some(c) = self.circuits.get(&i) else { return };
        let dst = self.dest(c, l);
        for part in list.chunks(self.capacity(i, l)) {
            let mut b = header(if l == 1 { PSNP_L1 } else { PSNP_L2 });
            b.p16(0);
            b.put(&node(&self.conf.sys, 0));
            self.put_entries(&mut b, l, part);
            self.emit(i, dst, b);
        }
    }

    pub(crate) fn send_psnp(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get_mut(&i) else { return };
        let ids = std::mem::take(&mut c.lv(l).ssn);
        let now = self.now;
        let have = |id: LspId| self.lv(l).db.get(&id).map_or(Entry { lifetime: 0, id, seq: 0, cksum: 0 }, |x| x.entry(now));
        let list: Vec<Entry> = ids.into_iter().map(have).collect();
        if !list.is_empty() {
            self.psnp(i, l, &list);
        }
    }

    pub(crate) fn csnp_due(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get(&i) else { return };
        let every = c.conf.csnp.at(l) as Ms * 1000;
        if self.conf.fabric || c.kind == Kind::Lan && c.lv[l as usize - 1].is_dis {
            self.send_csnp(i, l);
        }
        let at = self.now + self.rng.reduce(every, 10);
        self.timers.set(T::Csnp(i, l), at);
    }

    /// List the whole database.
    pub(crate) fn send_csnp(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get(&i).filter(|c| c.active()) else { return };
        let dst = self.dest(c, l);
        let all: Vec<Entry> = self.lv(l).db.values().map(|x| x.entry(self.now)).collect();
        let n = self.capacity(i, l);
        let parts: Vec<&[Entry]> = if all.is_empty() { vec![&[]] } else { all.chunks(n).collect() };
        let mut start = [0; 8];
        for (k, part) in parts.iter().enumerate() {
            let end = part.last().filter(|_| k + 1 < parts.len()).map_or([255; 8], |e| e.id);
            let mut b = header(if l == 1 { CSNP_L1 } else { CSNP_L2 });
            b.p16(0);
            b.put(&node(&self.conf.sys, 0));
            b.put(&start);
            b.put(&end);
            self.put_entries(&mut b, l, part);
            self.emit(i, dst, b);
            start = u64::from_be_bytes(end).wrapping_add(1).to_be_bytes();
        }
    }

    pub(crate) fn rx_snp(&mut self, i: u32, src: [u8; 6], l: u8, p: &[u8], hl: usize, complete: bool) -> Result<(), &'static str> {
        if !self.is_neighbor(i, l, &src) {
            return Err("SNP from a router that is no neighbor");
        }
        let a = &self.conf.auth[l as usize - 1];
        if a.snp == SnpAuth::Validate {
            a.password.check(p, hl, false)?;
        }
        let c = &self.circuits[&i];
        let p2p = c.kind == Kind::P2p;
        if !complete && !p2p && !c.lv[l as usize - 1].is_dis {
            return Ok(());
        }
        let list = entries(Tlvs(&p[hl..]));
        for e in &list {
            let Some(h) = self.lv(l).db.get(&e.id).map(|x| x.entry(self.now)) else {
                if e.seq != 0 && e.lifetime != 0 && e.cksum != 0 {
                    self.want_psnp(i, l, e.id, true);
                }
                continue;
            };
            match compare(e, &h) {
                Is::Same => {
                    if p2p {
                        self.sent_is_known(i, l, &e.id);
                    }
                }
                Is::Older => self.want_send(i, l, e.id),
                Is::Newer => {
                    self.sent_is_known(i, l, &e.id);
                    self.want_psnp(i, l, e.id, true);
                }
            }
        }
        if complete {
            let start: LspId = p[17..25].try_into().unwrap_or_default();
            let end: LspId = p[25..33].try_into().unwrap_or_default();
            if start > end {
                return Err("CSNP with an empty range");
            }
            let listed: std::collections::HashSet<LspId> = list.iter().map(|e| e.id).collect();
            let missing: Vec<LspId> = self.lv(l).db.range(start..=end).filter(|(k, x)| !x.dead() && !listed.contains(*k)).map(|(k, _)| *k).collect();
            for id in missing {
                self.want_send(i, l, id);
            }
            if p2p {
                // They know now what we have; no need to wait with the rest.
                let now = self.now;
                if let Some(c) = self.circuits.get_mut(&i) {
                    c.lv(l).srm.range_mut(start..=end).for_each(|(_, x)| x.0 = x.0.min(now + 1));
                    self.timers.set_min(T::Tx(i, l), now + 1);
                }
            }
        }
        Ok(())
    }

    /// Send what is due on a circuit.
    pub(crate) fn send_lsps(&mut self, i: u32, l: u8) {
        let now = self.now;
        let Some(c) = self.circuits.get_mut(&i) else { return };
        let (mtu, p2p) = (c.mtu, c.kind == Kind::P2p);
        if c.ups(l).next().is_none() {
            c.lv(l).srm.clear();
            return;
        }
        let due: Vec<(LspId, bool)> = c.lv(l).srm.iter().filter(|(_, x)| x.0 <= now).map(|(k, x)| (*k, x.1)).take(BURST + 1).collect();
        for (id, again) in due.iter().take(BURST) {
            let srm = &mut self.circuits.get_mut(&i).expect("exists").lv(l).srm;
            if p2p {
                srm.insert(*id, (now + RETRY, true));
            } else {
                srm.remove(id);
            }
            let Some(x) = self.levels[l as usize - 1].db.get(id) else {
                srm.remove(id);
                continue;
            };
            let mut pdu = x.pdu.to_vec();
            pdu[10..12].copy_from_slice(&x.lifetime(now).to_be_bytes());
            if pdu.len() > mtu {
                srm.remove(id);
                self.too_large(i, l, id, pdu.len());
                self.error("LSP longer than the MTU of a circuit");
                continue;
            }
            let dst = self.dest(&self.circuits[&i], l);
            if self.circuits[&i].lv[l as usize - 1].quiet.contains(id) {
                (pdu[4], pdu[7]) = (LSP_CIRCUIT, SCOPE_L2);
            }
            self.stats.resent += *again as u64;
            self.emit(i, dst, pdu);
        }
        let next = self.circuits[&i].lv[l as usize - 1].srm.values().map(|x| x.0).min();
        if due.len() > BURST {
            self.timers.set(T::Tx(i, l), now + PAUSE);
        } else if let Some(at) = next {
            self.timers.set(T::Tx(i, l), at.max(now + 1));
        }
    }
}
