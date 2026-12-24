//! Hellos, adjacencies and the election of designated routers.

use crate::conf::{Padding, L1, L12, L2};
use crate::engine::*;
use crate::tlv::*;
use igp::timer::Ms;
use igp::wire::{be16, Wr};
use std::net::IpAddr;

const UP: u8 = 0;
const INIT: u8 = 1;
const DOWN: u8 = 2;

impl Engine {
    /// Routers that take part in several topologies say so.
    pub fn multi_topology(&self) -> bool {
        !self.conf.topologies.is_empty() || self.circuits.values().any(|c| c.conf.no_mt.contains(&MT_STD))
    }

    pub fn circuit_mts(&self, c: &Circuit) -> Vec<u16> {
        [MT_STD].iter().chain(self.conf.topologies.keys()).copied().filter(|m| !c.conf.no_mt.contains(m)).collect()
    }

    /// The level whose settings a circuit's hellos have.
    fn hello_level(&self, c: &Circuit, l: u8) -> u8 {
        match l {
            0 if c.level & L1 != 0 => L1,
            0 => L2,
            l => l,
        }
    }

    fn hello_interval(&self, c: &Circuit, l: u8) -> Ms {
        let i = c.conf.hello.at(self.hello_level(c, l)) as Ms * 1000;
        // The loss of the designated router should be noticed sooner.
        if l != 0 && c.lv[l as usize - 1].is_dis { i / 3 } else { i }
    }

    pub(crate) fn hello_now(&mut self, i: u32) {
        let Some(c) = self.circuits.get(&i).filter(|c| c.active()) else { return };
        let levels: Vec<u8> = if c.kind == Kind::P2p { vec![0] } else { [L1, L2].into_iter().filter(|l| c.level & l != 0).collect() };
        for l in levels {
            self.timers.set_min(T::Hello(i, l), self.now + 5);
        }
    }

    pub(crate) fn hello_all(&mut self) {
        for i in self.circuits.keys().copied().collect::<Vec<_>>() {
            self.hello_now(i);
        }
    }

    pub(crate) fn send_hello(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get(&i).filter(|c| c.active()) else { return };
        let interval = self.hello_interval(c, l);
        let s = self.hello_level(c, l);
        let hold = (c.conf.hello.at(s) as u32 * c.conf.multiplier.at(s) as u32).min(65535) as u16;
        let mut b = header(match l {
            0 => P2P,
            L1 => LAN_L1,
            _ => LAN_L2,
        });
        b.p8(c.level);
        b.put(&self.conf.sys);
        b.p16(hold);
        b.p16(0);
        if l == 0 {
            b.p8(c.id);
        } else {
            b.p8(c.conf.priority.at(l));
            b.put(&c.lv[l as usize - 1].dis);
        }
        let at = c.conf.password.put(&mut b);
        put_list(&mut b, T_AREA, &[], self.conf.areas.iter().map(|a| [&[a.len() as u8], &a[..]].concat()));
        if l != 0 {
            put_list(&mut b, T_LAN, &[], c.adjs.iter().filter(|((x, _), _)| *x == l).map(|(_, a)| a.mac));
        } else if !c.conf.no_threeway {
            let mut v = vec![DOWN];
            v.p32(c.ifindex);
            if let Some(a) = c.adjs.values().next() {
                v[0] = if self.sync_elsewhere(i) { DOWN } else { a.threeway };
                v.put(&a.sys);
                v.p32(a.ext_circuit.unwrap_or(0));
            }
            put_tlv(&mut b, T_THREEWAY, &v);
        }
        let mut protos = vec![];
        if c.conf.v4 {
            protos.push(NLPID4);
        }
        if c.conf.v6 {
            protos.push(NLPID6);
        }
        put_tlv(&mut b, T_PROTO, &protos);
        let mts = self.circuit_mts(c);
        if mts.is_empty() && self.multi_topology() {
            b.put(&[T_MT, 0]);
        } else if mts.len() > 1 || mts.first().is_some_and(|m| *m != MT_STD) {
            put_list(&mut b, T_MT, &[], mts.iter().map(|m| m.to_be_bytes()));
        }
        let v4 = |a: &rib_api::InterfaceAddr| match a.addr {
            IpAddr::V4(x) => Some(x.octets()),
            IpAddr::V6(_) => None,
        };
        // One TLV of each is all that some receivers look at.
        put_list(&mut b, T_ADDR4, &[], self.addrs4(c).iter().filter_map(v4).take(63));
        put_list(&mut b, T_ADDR6, &[], c.ll6.iter().map(|a| a.octets()).take(15));
        let global = |a: &rib_api::InterfaceAddr| match a.addr {
            IpAddr::V6(x) => Some(x.octets()),
            IpAddr::V4(_) => None,
        };
        put_list(&mut b, T_GLOBAL6, &[], c.addrs6.iter().filter_map(global).take(15));
        let pad = match c.conf.padding {
            Padding::Always => true,
            Padding::Forming => !c.adjs.values().any(|a| a.up()),
            Padding::Never => false,
        };
        while pad && b.len() + 2 <= c.mtu {
            let n = (c.mtu - b.len() - 2).min(255);
            b.put(&[T_PAD, n as u8]);
            b.resize(b.len() + n, 0);
        }
        let n = b.len() as u16;
        b[17..19].copy_from_slice(&n.to_be_bytes());
        c.conf.password.seal(&mut b, at);
        let dst = self.dest(c, l);
        let next = self.now + self.rng.reduce(interval, 10);
        self.timers.set(T::Hello(i, l), next);
        self.emit(i, dst, b);
    }

    pub(crate) fn rx_hello(&mut self, i: u32, src: [u8; 6], l: u8, p: &[u8], hl: usize) -> Result<(), &'static str> {
        let Some(c) = self.circuits.get(&i) else { return Err("circuit is not enabled") };
        match (c.kind, l) {
            (Kind::P2p, 0) | (Kind::Lan, L1 | L2) => {}
            (Kind::P2p, _) => return Err("LAN hello on a point-to-point circuit"),
            _ => return Err("point-to-point hello on a LAN circuit"),
        }
        let theirs = p[8] & 3;
        let who = sys(&p[9..15]);
        let hold = be16(p, 15);
        if l != 0 && theirs & l == 0 {
            return Err("LAN hello of another level than its circuit type");
        }
        let h = hello(Tlvs(&p[hl..])).ok_or("malformed TLVs")?;
        if h.areas.is_empty() {
            return Err(E_NO_AREA);
        }
        if h.protos.is_empty() {
            return Err("no supported protocols");
        }
        c.conf.password.check(p, hl, false)?;
        if who == self.conf.sys {
            module_api::warn!("ISIS {}: another router on {} has our system id", self.conf.tag, c.name);
            return Err("our own system id");
        }
        let same_area = h.areas.iter().any(|a| self.conf.areas.contains(a));
        let v4 = !self.addrs4(c).is_empty() && !h.addrs4.is_empty();
        let v6 = !c.ll6.is_empty() && !h.addrs6.is_empty();
        if !v4 && !v6 {
            return Err("no common network protocol");
        }
        let mut levels = if l == 0 { c.level & theirs } else { l };
        if !same_area {
            levels &= L2;
        }
        let ours = self.circuit_mts(c);
        let usable = |m: &u16| match m {
            0 if h.mt.is_none() => true,
            0 | 1 | 3 => v4,
            2 | 4 | 5 => v6,
            _ => true,
        };
        let mt: Vec<u16> = ours.into_iter().filter(|m| h.mt.as_ref().map_or(*m == MT_STD, |t| t.contains(m)) && usable(m)).collect();
        // The other end of a point-to-point link has been replaced.
        let other: Vec<(u8, SysId)> = if l == 0 { c.adjs.keys().copied().filter(|k| k.1 != who).collect() } else { vec![] };
        let key = (l, who);
        if levels == 0 {
            if c.adjs.contains_key(&key) {
                self.adj_down(i, key, "Area mismatch");
            }
            return Err(if same_area { "wrong level" } else { E_AREA });
        }
        let old = c.adjs.get(&key).cloned();
        let mut threeway = UP;
        if l == 0 && !c.conf.no_threeway {
            if let Some(t) = &h.threeway {
                if t.state > DOWN {
                    return Err("invalid three-way state");
                }
                if t.neighbor.is_some_and(|n| n != (self.conf.sys, i)) {
                    // Another router on what should be a point-to-point link, or an old hello.
                    return Err("hello for another neighbor");
                }
                let mine = old.as_ref().map_or(DOWN, |a| a.threeway);
                threeway = match (t.state, mine) {
                    (DOWN, _) => INIT,
                    (UP, DOWN) => DOWN,
                    _ => UP,
                };
            }
        }
        for k in other {
            self.adj_down(i, k, "Neighbor replaced");
        }
        if self.sync_elsewhere(i) {
            // Not yet; but it is alive.
            if old.is_some() {
                self.timers.set(T::Hold(i, l, who), self.now + hold as Ms * 1000);
                return Ok(());
            }
            threeway = DOWN;
        }
        if threeway != DOWN {
            self.sync_start(i);
        }
        let c = &self.circuits[&i];
        let up = if l == 0 { threeway == UP } else { h.macs.contains(&c.mac) };
        if old.as_ref().is_some_and(|o| o.up() && o.levels != levels) {
            self.adj_down(i, key, "Wrong system");
            self.hello_now(i);
            return Ok(());
        }
        let (now, state) = (self.now, if up { AdjState::Up } else { AdjState::Initializing });
        let mut a = old.clone().unwrap_or_else(|| Adj {
            num: 0, sys: who, mac: src, state: AdjState::Down, levels, circuit: theirs, hold, since: now, priority: 0, lan_id: [0; 7], threeway: DOWN, ext_circuit: None,
            says: Hello::default(), mt: vec![], flaps: 0, last_flap: now, reason: "", bfd: None, dis_changes: 0, is_dis: false, dis_since: now, sids: [None; 4],
        });
        a.mac = src;
        a.levels = levels;
        a.circuit = theirs;
        a.hold = hold;
        a.threeway = threeway;
        a.ext_circuit = h.threeway.as_ref().map(|t| t.circuit);
        a.says = h;
        a.mt = mt;
        let mut vote = false;
        if l != 0 {
            let lan_id: NodeId = p[20..27].try_into().unwrap_or_default();
            let pr = p[19] & 0x7f;
            vote = a.priority != pr || a.lan_id != lan_id || old.as_ref().is_none_or(|o| o.mac != src);
            a.priority = pr;
            a.lan_id = lan_id;
        }
        let before = old.as_ref().map_or(AdjState::Down, |o| o.state);
        if before != state {
            a.state = state;
            a.since = now;
            if up {
                a.last_flap = now;
                a.flaps += 1;
            }
        }
        let differs = |o: &Adj| o.says.addrs4 != a.says.addrs4 || o.says.addrs6 != a.says.addrs6 || o.says.globals6 != a.says.globals6 || o.mt != a.mt || o.mac != a.mac;
        let changed = up && old.as_ref().is_some_and(differs);
        self.timers.set(T::Hold(i, l, who), now + hold as Ms * 1000);
        if let Some(c) = self.circuits.get_mut(&i) {
            if a.num == 0 {
                c.counts.adjs += 1;
                a.num = c.counts.adjs;
            }
            c.adjs.insert(key, a);
        }
        if before != state {
            self.adj_changed(i, key);
        }
        if before == AdjState::Up && !up {
            self.adj_lost(i, key, if l == 0 { "Neighbor restarted" } else { "own SNPA not found in LAN Neighbours TLV" });
            self.hello_now(i);
            return Ok(());
        }
        if before != state {
            // A quick answer shortens the handshake.
            self.hello_now(i);
        }
        if before != AdjState::Up && up {
            self.adj_up(i, key);
        } else if up && l != 0 && vote {
            self.elect(i, l);
        }
        if changed {
            self.sync_bfd(i);
            self.changed(levels);
            self.spf_levels(levels);
        }
        Ok(())
    }

    fn log_adj(&self, i: u32, who: &SysId, l: u8, state: &str, why: &str) {
        if self.conf.log_adj {
            let c = self.circuits.get(&i).map_or("", |c| c.name.as_str());
            module_api::info!("%ADJCHANGE: Adjacency to {} ({c}) for {} changed to {state}, {why}", self.name_of(who), level_name(l));
        }
    }

    fn adj_up(&mut self, i: u32, key: (u8, SysId)) {
        let Some(levels) = self.circuits.get(&i).and_then(|c| c.adjs.get(&key)).map(|a| a.levels) else { return };
        self.log_adj(i, &key.1, levels, "Up", "");
        self.sync_bfd(i);
        // Backups take over until there are new paths.
        self.rib_dirty = true;
        // The attached bit at level 1 depends on level 2.
        self.changed(if levels & L2 != 0 { L12 } else { levels });
        self.spf_levels(levels);
        for l in [L1, L2] {
            if levels & l == 0 {
                continue;
            }
            if key.0 == 0 {
                // Their list of LSPs may spare us sending most of ours.
                self.send_csnp(i, l);
                let at = self.now + 500;
                let ids: Vec<LspId> = self.lv(l).db.keys().copied().collect();
                if let Some(c) = self.circuits.get_mut(&i) {
                    c.lv(l).srm.extend(ids.into_iter().map(|k| (k, (at, false))));
                }
                self.timers.set_min(T::Tx(i, l), at);
            } else {
                self.elect(i, l);
                self.pseudonode_changed(i, l);
                if self.circuits[&i].lv[l as usize - 1].is_dis {
                    self.timers.set_min(T::Csnp(i, l), self.now + 100);
                }
            }
        }
    }

    /// What follows when an adjacency is no longer up.
    fn adj_lost(&mut self, i: u32, key: (u8, SysId), why: &'static str) {
        let Some(levels) = self.circuits.get(&i).and_then(|c| c.adjs.get(&key)).map(|a| a.levels) else { return };
        self.log_adj(i, &key.1, levels, "Down", why);
        self.sync_bfd(i);
        self.sync_lost(i);
        // Backups take over until there are new paths.
        self.rib_dirty = true;
        // The attached bit at level 1 depends on level 2.
        self.changed(if levels & L2 != 0 { L12 } else { levels });
        self.spf_levels(levels);
        for l in [L1, L2] {
            if levels & l == 0 {
                continue;
            }
            if key.0 != 0 {
                self.elect(i, l);
                self.pseudonode_changed(i, l);
            }
        }
    }

    pub(crate) fn adj_down(&mut self, i: u32, key: (u8, SysId), why: &'static str) {
        self.timers.cancel(T::Hold(i, key.0, key.1));
        let Some(a) = self.circuits.get_mut(&i).and_then(|c| c.adjs.get_mut(&key)) else { return };
        let was = a.state;
        a.state = AdjState::Down;
        self.adj_changed(i, key);
        if was == AdjState::Up {
            self.adj_lost(i, key, why);
        }
        if let Some(c) = self.circuits.get_mut(&i) {
            c.adjs.remove(&key);
        }
        self.hello_now(i);
    }

    /// Clear adjacencies with this system, or with all.
    pub fn clear_neighbors(&mut self, who: Option<SysId>) {
        let all: Vec<_> = self.circuits.iter().flat_map(|(i, c)| c.adjs.keys().map(|k| (*i, *k))).filter(|(_, k)| who.is_none_or(|w| w == k.1)).collect();
        for (i, k) in all {
            self.adj_down(i, k, "clear isis neighbor");
        }
    }

    // ---- BFD ----

    pub(crate) fn sync_bfd(&mut self, i: u32) {
        let Some(c) = self.circuits.get(&i) else { return };
        let ours = self.addrs4(c).to_vec();
        let Some(c) = self.circuits.get_mut(&i) else { return };
        let mut out = vec![];
        let mut used = vec![];
        for a in c.adjs.values_mut() {
            let six = a.addr6().zip(c.ll6.first()).filter(|_| c.conf.v6).map(|(p, l)| (IpAddr::V6(*l), IpAddr::V6(p)));
            let four = a.addr4(&ours).zip(ours.first()).map(|(p, l)| (l.addr, IpAddr::V4(p)));
            let want = if a.up() && c.conf.bfd { six.or(four) } else { None };
            // The two levels of a LAN share a session.
            used.extend(want);
            if let Some((local, peer)) = want.filter(|_| a.bfd != want) {
                out.push(Out::Bfd { ifindex: i, local, peer, conf: Some(c.conf.bfd_profile.clone()) });
            }
            if let Some((local, peer)) = a.bfd.filter(|_| a.bfd != want) {
                out.insert(0, Out::Bfd { ifindex: i, local, peer, conf: None });
            }
            a.bfd = want;
        }
        out.retain(|o| !matches!(o, Out::Bfd { local, peer, conf: None, .. } if used.contains(&(*local, *peer))));
        self.out.extend(out);
    }

    pub fn bfd_down(&mut self, i: u32, peer: IpAddr) {
        let Some(c) = self.circuits.get(&i) else { return };
        let gone: Vec<_> = c.adjs.iter().filter(|(_, a)| a.bfd.is_some_and(|b| b.1 == peer)).map(|(k, _)| *k).collect();
        for k in gone {
            self.adj_down(i, k, "bfd session went down");
        }
    }

    // ---- designated router ----

    pub(crate) fn elect(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get(&i).filter(|c| c.kind == Kind::Lan && c.active() && c.level & l != 0) else { return };
        if !c.lv[l as usize - 1].elect {
            return;
        }
        let best = c.ups(l).max_by_key(|a| (a.priority, a.mac)).map(|a| ((a.priority, a.mac), a.sys, a.lan_id));
        let (me, dis, who) = match best {
            None => (false, [0; 7], None),
            Some((b, ..)) if (c.conf.priority.at(l), c.mac) > b => (true, node(&self.conf.sys, c.id), None),
            // Until it says so itself, it has no pseudonode.
            Some((_, s, id)) => (false, if id[..6] == s && id[6] != 0 { id } else { [0; 7] }, Some(s)),
        };
        let now = self.now;
        let was = c.lv[l as usize - 1].is_dis;
        if was && !me {
            self.resign(i, l);
        }
        let Some(c) = self.circuits.get_mut(&i) else { return };
        for a in c.adjs.iter_mut().filter(|(k, _)| k.0 == l).map(|x| x.1) {
            if a.is_dis != (Some(a.sys) == who) {
                a.is_dis = !a.is_dis;
                a.dis_changes += 1;
                a.dis_since = now;
            }
        }
        let id = c.id;
        let x = c.lv(l);
        x.is_dis = me;
        let changed = x.dis != dis;
        x.dis = dis;
        if me && !was {
            x.dis_changes += 1;
            self.gen_soon(l, id);
            self.timers.set(T::Csnp(i, l), now + 100);
        }
        if changed {
            self.changed(l);
            self.spf_soon(l);
            self.hello_now(i);
        }
    }

    pub(crate) fn resign(&mut self, i: u32, l: u8) {
        let Some(c) = self.circuits.get_mut(&i) else { return };
        let id = c.id;
        let x = c.lv(l);
        if !std::mem::take(&mut x.is_dis) {
            return;
        }
        x.dis = [0; 7];
        x.dis_changes += 1;
        self.timers.cancel(T::Gen(l, id));
        self.timers.cancel(T::Refresh(l, id));
        self.lv_mut(l).places.remove(&id);
        let n = node(&self.conf.sys, id);
        let own: Vec<LspId> = self.lv(l).db.range(lsp_id(&n, 0)..=lsp_id(&n, 255)).filter(|(_, x)| !x.dead()).map(|(k, _)| *k).collect();
        for k in own {
            self.purge(l, k, None);
        }
    }

    fn pseudonode_changed(&mut self, i: u32, l: u8) {
        if let Some(id) = self.circuits.get(&i).filter(|c| c.lv[l as usize - 1].is_dis).map(|c| c.id) {
            self.gen_soon(l, id);
        }
    }
}

pub fn level_name(l: u8) -> &'static str {
    match l {
        L1 => "L1",
        L2 => "L2",
        3 => "L1L2",
        _ => "??",
    }
}
