//! Packets: headers, authentication, and what to do with what arrives.

use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use igp::auth::{apad, same, Algo};
use igp::cksum::inet;
use igp::timer::Ms;
use igp::wire::{be16, be32, ip4, Rd, Wr};
use std::net::IpAddr;

pub const HELLO: u8 = 1;
pub const DD: u8 = 2;
pub const REQUEST: u8 = 3;
pub const UPDATE: u8 = 4;
pub const ACK: u8 = 5;

pub const DD_I: u8 = 4;
pub const DD_M: u8 = 2;
pub const DD_MS: u8 = 1;

/// Destination of a packet.
#[derive(Clone, Copy, Debug)]
pub enum To {
    AllSpf,
    AllDr,
    Addr(IpAddr),
}

/// How packets are authenticated on an interface.
enum Auth {
    None,
    Simple([u8; 8]),
    /// Key id, algorithm, key.
    Crypto(u16, Algo, String),
}

impl Engine {
    pub fn header_len(&self) -> usize {
        if self.v3 { 16 } else { 24 }
    }

    /// Bytes that fit behind the OSPF header in a packet that is not fragmented.
    pub fn room(&self, i: IfId) -> usize {
        let Some(f) = self.ifs.get(&i) else { return 500 };
        let ip = if self.v3 { 40 } else { 20 };
        let trailer = match self.send_auth(f) {
            Auth::Crypto(_, a, _) => a.len() + if self.v3 { 16 } else { 0 },
            _ => 0,
        };
        (f.mtu as usize).clamp(576, 65535).saturating_sub(ip + self.header_len() + trailer)
    }

    fn auth_kind<'a>(&'a self, f: &'a Iface) -> &'a AuthKind {
        let area = || self.areas.get(&f.area).and_then(|a| a.conf.auth.as_ref());
        f.params.auth.as_ref().or_else(area).unwrap_or(&AuthKind::Null)
    }

    fn send_auth(&self, f: &Iface) -> Auth {
        let chain = |n: &String| {
            let k = self.conf.filters.key_chains.get(n)?.send(self.unix())?;
            Some(Auth::Crypto(k.id as u16, k.algo.and_then(Algo::of)?, k.secret.clone()))
        };
        if self.v3 {
            if let Some((id, a, k)) = &f.params.manual_key {
                return Auth::Crypto(*id, *a, k.clone());
            }
            return match &f.params.auth {
                Some(AuthKind::KeyChain(n)) => chain(n).unwrap_or(Auth::None),
                _ => Auth::None,
            };
        }
        match self.auth_kind(f) {
            AuthKind::Null => Auth::None,
            AuthKind::Simple => {
                let mut b = [0; 8];
                let k = f.params.auth_key.as_deref().unwrap_or("").as_bytes();
                let n = k.len().min(8);
                b[..n].copy_from_slice(&k[..n]);
                Auth::Simple(b)
            }
            // The key configured last, as FRR has it; ours are sorted.
            AuthKind::Digest => match f.params.md5.iter().next_back() {
                Some((id, k)) => Auth::Crypto(*id as u16, Algo::Md5, k.clone()),
                None => Auth::Crypto(0, Algo::Md5, String::new()),
            },
            AuthKind::KeyChain(n) => chain(n).unwrap_or(Auth::Crypto(0, Algo::Md5, String::new())),
        }
    }

    /// Sequence numbers go by the clock, so that ours are greater than those of any process
    /// before. Those of version 2 are of 32 bits, and may repeat (RFC 2328, D.3).
    fn next_seq(&self) -> u64 {
        self.seq_at(self.now).max(self.crypt_seq + self.v3 as u64)
    }

    /// Not less than any until then.
    pub(crate) fn seq_at(&self, t: Ms) -> u64 {
        let unix = self.wall.saturating_add_unsigned(t).max(0) as u64;
        self.crypt_seq.max(if self.v3 { unix * 1000 } else { unix / 1000 })
    }

    pub fn send(&mut self, i: IfId, kind: u8, body: &[u8], to: To) {
        let Some(f) = self.ifs.get(&i) else { return };
        if f.passive || f.state <= IfState::Loopback || self.rid == 0 {
            return;
        }
        let dst = match (f.vlink, to) {
            (_, To::Addr(a)) => a,
            (Some(_), _) => match f.nbrs.values().next() {
                Some(n) => n.addr,
                None => return,
            },
            (None, To::AllSpf) => all_spf(self.v3),
            (None, To::AllDr) => all_dr(self.v3),
        };
        let mut p = Vec::with_capacity(self.header_len() + body.len() + 32);
        p.p8(if self.v3 { 3 } else { 2 });
        p.p8(kind);
        p.p16((self.header_len() + body.len()) as u16);
        p.p32(self.rid);
        p.p32(f.area);
        p.p16(0);
        let auth = self.send_auth(f);
        if self.v3 {
            p.p8(f.params.instance_id.unwrap_or(0));
            p.p8(0);
            p.put(body);
            if let Auth::Crypto(id, a, k) = auth {
                self.crypt_seq = self.next_seq();
                let mut t = vec![];
                t.p16(1);
                t.p16(16 + a.len() as u16);
                t.p16(0);
                t.p16(id);
                t.put(&self.crypt_seq.to_be_bytes());
                let d = digest3(&p, &t, f.addr, a, &k);
                p.put(&t);
                p.put(&d);
            } else {
                let c = inet(&[&pseudo(f.addr, dst, p.len()), &p]);
                p[12..14].copy_from_slice(&c.to_be_bytes());
            }
        } else {
            let (kind, field) = match &auth {
                Auth::None => (0, [0; 8]),
                Auth::Simple(k) => (1, *k),
                Auth::Crypto(id, a, _) => {
                    self.crypt_seq = self.next_seq();
                    let mut b = [0; 8];
                    b[2] = *id as u8;
                    b[3] = a.len() as u8;
                    b[4..].copy_from_slice(&(self.crypt_seq as u32).to_be_bytes());
                    (2, b)
                }
            };
            p.p16(kind);
            p.put(&field);
            p.put(body);
            match auth {
                Auth::Crypto(_, a, k) => {
                    let d = digest2(&p, a, &k);
                    p.put(&d);
                }
                _ => {
                    let c = inet(&[&p[..16], &p[24..]]);
                    p[12..14].copy_from_slice(&c.to_be_bytes());
                }
            }
        }
        self.out.push(Out::Send { ifindex: f.ifindex, src: Some(f.addr), dst, pkt: p });
        self.stats.tx[kind as usize - 1] += 1;
        if let Some(f) = self.ifs.get_mut(&i) {
            f.tx[kind as usize - 1] += 1;
        }
    }

    fn error(&mut self, what: &'static str) {
        *self.stats.errors.entry(what).or_default() += 1;
        module_api::debug!("packet dropped: {what}");
    }

    /// Check the authentication of a version 2 packet; returns its sequence number.
    fn check2(&self, f: &Iface, pkt: &[u8], len: usize) -> Result<u64, &'static str> {
        let kind = be16(pkt, 14);
        let want = match self.auth_kind(f) {
            AuthKind::Null => 0,
            AuthKind::Simple => 1,
            _ => 2,
        };
        if kind != want {
            return Err("authentication type mismatch");
        }
        if kind != 2 {
            if inet(&[&pkt[..16], &pkt[24..len]]) != 0 {
                return Err("bad checksum");
            }
            if let Auth::Simple(k) = self.send_auth(f) {
                if !same(&k, &pkt[16..24]) {
                    return Err("wrong password");
                }
            }
            return Ok(0);
        }
        let (id, alen) = (pkt[18], pkt[19] as usize);
        let (algo, key) = match self.auth_kind(f) {
            AuthKind::KeyChain(n) => {
                let k = self.conf.filters.key_chains.get(n).and_then(|c| c.accept(id as u32, self.unix())).ok_or("unknown key id")?;
                (k.algo.and_then(Algo::of).ok_or("key without algorithm")?, k.secret.as_str())
            }
            _ => (Algo::Md5, f.params.md5.get(&id).ok_or("unknown key id")?.as_str()),
        };
        let have = pkt.get(len..len + alen).ok_or("too short")?;
        if !same(&digest2(&pkt[..len], algo, key), have) {
            return Err("wrong digest");
        }
        Ok(be32(pkt, 20) as u64)
    }

    fn check3(&self, f: &Iface, (src, dst): (IpAddr, IpAddr), pkt: &[u8], len: usize, options: Option<u32>) -> Result<u64, &'static str> {
        let auth = self.send_auth(f);
        if matches!(auth, Auth::None) {
            if options.is_some_and(|o| o & v3::O_AT != 0) {
                return Err("authentication type mismatch");
            }
            // With authentication there is no checksum.
            if inet(&[&pseudo(src, dst, pkt.len()), pkt]) != 0 {
                return Err("bad checksum");
            }
            return Ok(0);
        }
        let t = &pkt[len..];
        if t.len() < 16 {
            return Err("no authentication trailer");
        }
        let (id, n) = (be16(t, 6), be16(t, 2) as usize);
        let (algo, key) = match &f.params.auth {
            Some(AuthKind::KeyChain(n)) if f.params.manual_key.is_none() => {
                let k = self.conf.filters.key_chains.get(n).and_then(|c| c.accept(id as u32, self.unix())).ok_or("unknown key id")?;
                (k.algo.and_then(Algo::of).ok_or("key without algorithm")?, k.secret.clone())
            }
            _ => match auth {
                Auth::Crypto(i, a, k) if i == id => (a, k),
                _ => return Err("unknown key id"),
            },
        };
        if be16(t, 0) != 1 || n != 16 + algo.len() || t.len() < n {
            return Err("bad authentication trailer");
        }
        if !same(&digest3(&pkt[..len], &t[..16], src, algo, &key), &t[16..n]) {
            return Err("wrong digest");
        }
        Ok(u64::from_be_bytes(t[8..16].try_into().unwrap_or_default()))
    }

    /// A packet has arrived.
    pub fn rx(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, pkt: &[u8]) {
        if let Err(e) = self.rx_packet(ifindex, src, dst, pkt) {
            self.error(e);
        }
    }

    fn rx_packet(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, pkt: &[u8]) -> Result<(), &'static str> {
        let hl = self.header_len();
        if pkt.len() < hl {
            return Err("too short");
        }
        if pkt[0] != if self.v3 { 3 } else { 2 } {
            return Err("wrong version");
        }
        let (kind, len, rid, area) = (pkt[1], be16(pkt, 2) as usize, be32(pkt, 4), be32(pkt, 8));
        if len < hl || len > pkt.len() {
            return Err("bad length");
        }
        if self.links.values().any(|l| l.addrs.iter().any(|a| a.addr == src) && (!self.v3 || l.ifindex == ifindex)) {
            return Ok(());
        }
        let candidate = |f: &Iface| {
            f.ifindex == ifindex && f.vlink.is_none()
                && (self.v3 || f.kind == NetType::P2p || f.subnet().contains(src) || f.peer.is_some_and(|p| src == IpAddr::V4(p)))
        };
        let mut any = None;
        let mut found = None;
        for (i, f) in &self.ifs {
            if candidate(f) {
                any = Some(f.area);
                if f.area == area && (!self.v3 || f.params.instance_id.unwrap_or(0) == pkt[14]) {
                    // The exact subnet before any point-to-point link.
                    if found.is_none() || f.subnet().contains(src) {
                        found = Some(*i);
                    }
                }
            }
        }
        if found.is_none() && area == 0 && !self.v3 {
            // For a virtual link it comes through the transit area.
            found = self.ifs.iter().find(|(_, f)| {
                f.vlink.is_some_and(|v| v.1 == rid && any.is_none_or(|a| a == v.0)) && f.state != IfState::Down
            }).map(|(i, _)| *i);
        }
        let Some(i) = found else { return Err(if any.is_some() { "area mismatch" } else { "no such network" }) };
        let f = &self.ifs[&i];
        if f.passive || f.state <= IfState::Loopback {
            return Err("interface is passive");
        }
        if dst == all_dr(self.v3) && !matches!(f.state, IfState::Dr | IfState::Backup) {
            return Err("not a designated router");
        }
        if rid == self.rid {
            module_api::warn!("{src} on {} uses our router id {}", f.name, ip4(rid));
            return Err("duplicate router id");
        }
        let body = &pkt[hl..len];
        let seq = if self.v3 {
            let o = match kind {
                HELLO if body.len() >= 8 => Some(be32(body, 4) & 0xff_ffff),
                DD if body.len() >= 4 => Some(be32(body, 0) & 0xff_ffff),
                _ => None,
            };
            self.check3(f, (src, dst), pkt, len, o)?
        } else {
            self.check2(f, pkt, len)?
        };
        let by_addr = !self.v3 && !matches!(f.kind, NetType::P2p | NetType::Virtual);
        let n = match src {
            IpAddr::V4(a) if by_addr => u32::from(a),
            _ => rid,
        };
        let known = f.nbrs.get(&n);
        if let Some(x) = known {
            if seq != 0 && seq < x.crypt_seq && x.state >= NbrState::Init {
                return Err("replayed packet");
            }
        }
        if !(1..=5).contains(&kind) {
            return Err("unknown packet type");
        }
        let state = known.filter(|x| x.rid == rid).map(|x| x.state);
        let reset = (f.params.reset_any == Some(true)).then(|| f.dead());
        self.stats.rx[kind as usize - 1] += 1;
        if let Some(f) = self.ifs.get_mut(&i) {
            f.rx[kind as usize - 1] += 1;
        }
        if kind == HELLO {
            self.rx_hello(i, n, rid, src, body)?;
        } else {
            let Some(state) = state.filter(|s| *s >= NbrState::Init) else { return Err("not a neighbor") };
            if kind != DD && state < NbrState::Exchange {
                return Err("neighbor state too low");
            }
            if let Some(t) = reset {
                self.timers.set(T::Inactive(i, n), self.now + t);
            }
            match kind {
                DD => self.rx_dd(i, n, body)?,
                REQUEST => self.rx_request(i, n, body)?,
                UPDATE => self.rx_update(i, n, src, dst, body)?,
                _ => self.rx_ack(i, n, body)?,
            }
        }
        if let Some(x) = self.ifs.get_mut(&i).and_then(|f| f.nbrs.get_mut(&n)) {
            x.crypt_seq = x.crypt_seq.max(seq);
        }
        Ok(())
    }

    /// Our options in hellos and database descriptions.
    pub fn options(&self, f: &Iface) -> u32 {
        let kind = self.areas.get(&f.area).map_or(AreaKind::Normal, |a| a.conf.kind);
        let e = if kind == AreaKind::Normal { 2 } else { 0 };
        let n = if kind == AreaKind::Nssa { 8 } else { 0 };
        if self.v3 {
            let at = if matches!(self.send_auth(f), Auth::None) { 0 } else { v3::O_AT };
            e | n | v3::O_V6 | v3::O_R | at
        } else {
            e | n
        }
    }

    pub fn hello_body(&self, f: &Iface) -> Vec<u8> {
        let mut b = Vec::with_capacity(24);
        let opt = self.options(f);
        let (hello, dead) = (if f.params.hello_multiplier.is_some() { 0 } else { f.params.hello.unwrap_or(10) }, (f.dead() / 1000) as u32);
        if self.v3 {
            b.p32(f.ifindex);
            b.p8(f.prio());
            b.p24(opt);
            b.p16(hello);
            b.p16(dead as u16);
        } else {
            let plen = if f.kind == NetType::Virtual || f.kind == NetType::P2p && f.plen == 32 { 0 } else { f.plen };
            b.p32(rib_api::mask4(u32::MAX, plen));
            b.p16(hello);
            b.p8(opt as u8);
            b.p8(f.prio());
            b.p32(dead);
        }
        b.p32(f.dr);
        b.p32(f.bdr);
        for n in f.nbrs.values().filter(|n| n.state >= NbrState::Init) {
            b.p32(n.rid);
        }
        b
    }

    fn rx_hello(&mut self, i: IfId, n: NbrId, rid: u32, src: IpAddr, body: &[u8]) -> Result<(), &'static str> {
        let f = &self.ifs[&i];
        let mut r = Rd(body);
        let short = "too short";
        let (iface_id, options, prio, hello, dead);
        if self.v3 {
            iface_id = r.u32().ok_or(short)?;
            prio = r.u8().ok_or(short)?;
            options = r.u24().ok_or(short)?;
            hello = r.u16().ok_or(short)?;
            dead = r.u16().ok_or(short)? as u32;
        } else {
            iface_id = 0;
            let mask = r.u32().ok_or(short)?;
            hello = r.u16().ok_or(short)?;
            options = r.u8().ok_or(short)? as u32;
            prio = r.u8().ok_or(short)?;
            dead = r.u32().ok_or(short)?;
            if !matches!(f.kind, NetType::P2p | NetType::Virtual | NetType::P2mp) && mask != rib_api::mask4(u32::MAX, f.plen) {
                return Err("netmask mismatch");
            }
        }
        let (dr, bdr) = (r.u32().ok_or(short)?, r.u32().ok_or(short)?);
        // With fast hellos the interval is given as 0 and not compared.
        if f.params.hello_multiplier.is_none() && hello != f.params.hello.unwrap_or(10) {
            return Err("hello interval mismatch");
        }
        if dead as u64 != f.dead() / 1000 {
            return Err("dead interval mismatch");
        }
        let opt_mask = if self.v3 { v3::O_E | v3::O_N } else { v2::O_E | v2::O_NP };
        if (options ^ self.options(f)) & opt_mask != 0 {
            return Err("area type mismatch");
        }
        if f.params.neighbor_filter.as_ref().is_some_and(|l| !self.conf.prefix_list(l, &rib_api::Prefix::host(src))) {
            return Err("filtered neighbor");
        }
        if self.v3 && f.params.only_configured == Some(true) && !matches!(src, IpAddr::V6(a) if f.params.neighbors.contains_key(&a)) {
            return Err("neighbor is not configured");
        }
        let seen = std::iter::from_fn(|| r.u32()).any(|x| x == self.rid);
        let dead = f.dead();
        let v3 = self.v3;
        let Some(f) = self.ifs.get_mut(&i) else { return Ok(()) };
        // On a point-to-point link a neighbor that comes back with another id replaces the old one.
        if f.kind == NetType::P2p && !f.nbrs.contains_key(&n) && !f.nbrs.is_empty() {
            for old in f.nbrs.keys().copied().collect::<Vec<_>>() {
                self.nbr_down(i, old, "replaced by another router");
            }
            return self.rx_hello(i, n, rid, src, body);
        }
        let x = f.nbrs.entry(n).or_insert_with(|| Nbr::new(rid, src));
        if x.rid != rid && x.state > NbrState::Attempt {
            self.nbr_down(i, n, "router id changed");
            return self.rx_hello(i, n, rid, src, body);
        }
        let first = x.state < NbrState::Init;
        let was_two_way = x.state >= NbrState::TwoWay;
        let old = (x.prio, x.dr, x.bdr, x.ident(v3));
        x.rid = rid;
        if x.addr != src {
            x.addr = src;
            self.schedule_spf("R*");
        }
        let Some(f) = self.ifs.get_mut(&i) else { return Ok(()) };
        let Some(x) = f.nbrs.get_mut(&n) else { return Ok(()) };
        (x.prio, x.dr, x.bdr) = (prio, dr, bdr);
        x.options = x.options & 0x40 | options;
        if x.iface_id != iface_id {
            x.iface_id = iface_id;
            self.dirty = true;
        }
        let ident = x.ident(v3);
        self.timers.set(T::Inactive(i, n), self.now + dead);
        self.quick_seen(i, n);
        if first {
            self.set_state(i, n, NbrState::Init, "hello received");
            // Answer at once instead of at the next interval.
            if matches!(self.ifs[&i].kind, NetType::P2p | NetType::P2mp | NetType::Nbma) {
                self.timers.set_min(T::Hello(i), self.now);
            }
        }
        let Some(x) = self.ifs[&i].nbrs.get(&n) else { return Ok(()) };
        if seen {
            if x.state == NbrState::Init {
                self.two_way(i, n);
            }
        } else if x.state >= NbrState::TwoWay && x.helper.is_none() {
            self.one_way(i, n);
        }
        let (me, restarting) = (self.rid, self.restarting);
        let Some(f) = self.ifs.get_mut(&i) else { return Ok(()) };
        // No elections because of a neighbor that restarts.
        if !f.multi_access() || f.nbrs.get(&n).is_none_or(|x| x.helper.is_some()) {
            return Ok(());
        }
        if f.state == IfState::Waiting {
            if restarting && dr != 0 && dr == f.ident(v3, me) {
                // So we were before the restart.
                f.dr = dr;
            }
            // Somebody has already elected, or the time is over.
            if seen && (bdr == ident || dr == ident && bdr == 0) {
                self.elect(i);
            }
            return Ok(());
        }
        let claims = |dr: u32, bdr: u32| (dr == ident, bdr == ident);
        if seen && was_two_way && (old.0 != prio || claims(old.1, old.2) != claims(dr, bdr)) {
            self.elect(i);
        }
        Ok(())
    }

    fn rx_request(&mut self, i: IfId, n: NbrId, body: &[u8]) -> Result<(), &'static str> {
        let f = &self.ifs[&i];
        let mut r = Rd(body);
        let mut keys = vec![];
        while let (Some(kind), Some(id), Some(adv)) = (r.u32(), r.u32(), r.u32()) {
            let k = LsaKey { kind: kind as u16, id, adv };
            let Some(s) = self.scope_of(i, f.area, k.kind) else { continue };
            if self.lsa(&(s, k)).is_none() {
                self.mismatch(i, n, "request for an unknown LSA");
                return Ok(());
            }
            keys.push((s, k));
        }
        let to = To::Addr(f.nbrs[&n].addr);
        let list = keys.iter().filter_map(|k| self.wire_lsa(k, i)).collect::<Vec<_>>();
        self.send_update(i, list, to);
        Ok(())
    }
}

fn digest2(pkt: &[u8], a: Algo, key: &str) -> Vec<u8> {
    if a == Algo::Md5 {
        let mut k = [0; 16];
        let n = key.len().min(16);
        k[..n].copy_from_slice(&key.as_bytes()[..n]);
        a.hash(&[pkt, &k])
    } else {
        a.mac(key.as_bytes(), &[pkt, &apad(a.len())])
    }
}

/// What the checksum covers besides an OSPFv3 packet.
fn pseudo(src: IpAddr, dst: IpAddr, len: usize) -> [u8; 40] {
    let mut b = [0; 40];
    if let (IpAddr::V6(s), IpAddr::V6(d)) = (src, dst) {
        b[..16].copy_from_slice(&s.octets());
        b[16..32].copy_from_slice(&d.octets());
    }
    b[32..36].copy_from_slice(&(len as u32).to_be_bytes());
    b[39] = 89;
    b
}

/// RFC 7166; `trailer` is its first 16 bytes.
fn digest3(pkt: &[u8], trailer: &[u8], src: IpAddr, a: Algo, key: &str) -> Vec<u8> {
    let mut ks = key.as_bytes().to_vec();
    // Protocol id of OSPFv3.
    ks.p16(1);
    if ks.len() > a.len() {
        ks = a.hash(&[&ks]);
    }
    let mut pad = match src {
        IpAddr::V6(s) => s.octets().to_vec(),
        IpAddr::V4(_) => vec![0; 16],
    };
    pad.extend(apad(a.len() - 16));
    a.mac(&ks, &[pkt, trailer, &pad])
}
