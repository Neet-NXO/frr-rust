//! PIM version 2 (RFC 7761, 3973, 5059).

use super::*;
use rib_api::Prefix;
use serde::{Deserialize, Serialize};

pub const PROTO: u8 = 103;
pub const HELLO: u8 = 0;
pub const REGISTER: u8 = 1;
pub const REGISTER_STOP: u8 = 2;
pub const JOIN_PRUNE: u8 = 3;
pub const BOOTSTRAP: u8 = 4;
pub const ASSERT: u8 = 5;
pub const GRAFT: u8 = 6;
pub const GRAFT_ACK: u8 = 7;
pub const CANDIDATE_RP: u8 = 8;
pub const STATE_REFRESH: u8 = 9;

/// Flags of an encoded source address.
pub const SPARSE: u8 = 4;
pub const WC: u8 = 2;
pub const RPT: u8 = 1;

pub fn put_ucast(b: &mut Vec<u8>, a: IpAddr) {
    b.extend_from_slice(&[if a.is_ipv4() { 1 } else { 2 }, 0]);
    put_ip(b, a);
}

pub fn put_group(b: &mut Vec<u8>, g: Prefix, flags: u8) {
    b.extend_from_slice(&[if g.is_ipv6() { 2 } else { 1 }, 0, flags, g.len()]);
    put_ip(b, g.addr());
}

pub fn put_source(b: &mut Vec<u8>, a: IpAddr, flags: u8) {
    b.extend_from_slice(&[if a.is_ipv4() { 1 } else { 2 }, 0, flags, if a.is_ipv4() { 32 } else { 128 }]);
    put_ip(b, a);
}

impl Reader<'_> {
    fn family(&mut self, f: u8) -> Option<IpAddr> {
        match f {
            1 => self.v4(),
            2 => self.v6(),
            _ => None,
        }
    }
    pub fn ucast(&mut self) -> Option<IpAddr> {
        let h = self.take(2)?;
        if h[1] != 0 { None } else { self.family(h[0]) }
    }
    /// The prefix, and the flags with B (bidirectional, 0x80) and Z (scope, 1).
    pub fn group(&mut self) -> Option<(Prefix, u8)> {
        let h = self.take(4)?;
        let a = self.family(h[0])?;
        if h[1] != 0 || h[3] > if a.is_ipv4() { 32 } else { 128 } {
            return None;
        }
        Some((Prefix::new(a, h[3]), h[2]))
    }
    pub fn source(&mut self) -> Option<(Prefix, u8)> {
        self.group()
    }
}

/// Build a message: header, then what `f` writes, then the checksum. In a
/// Register only the first 8 bytes are covered.
pub fn message(ty: u8, flags: u8, src: IpAddr, dst: IpAddr, f: impl FnOnce(&mut Vec<u8>)) -> Vec<u8> {
    let mut b = vec![0x20 | ty, flags, 0, 0];
    f(&mut b);
    let n = if ty == REGISTER { 8.min(b.len()) } else { b.len() };
    let c = checksum_ph(src, dst, PROTO, n, &b[..n]);
    b[2..4].copy_from_slice(&c.to_be_bytes());
    b
}

/// Check version and checksum. Returns type, flags byte and body.
pub fn open(src: IpAddr, dst: IpAddr, b: &[u8]) -> Option<(u8, u8, &[u8])> {
    if b.len() < 4 || b[0] >> 4 != 2 {
        return None;
    }
    let ty = b[0] & 15;
    let ok = |n: usize| checksum_ph(src, dst, PROTO, n, &b[..n]) == 0;
    // Some implementations cover the whole Register; the RFC says to accept that.
    if !(ty == REGISTER && b.len() >= 8 && ok(8)) && !ok(b.len()) {
        return None;
    }
    Some((ty, b[1], &b[4..]))
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Hello {
    pub holdtime: Option<u16>,
    /// Propagation delay, override interval, and the T bit (can disable join suppression).
    pub lan_delay: Option<(u16, u16, bool)>,
    pub dr_priority: Option<u32>,
    pub gen_id: Option<u32>,
    pub state_refresh: Option<u8>,
    pub addresses: Vec<IpAddr>,
}

/// An attacker controls the length of the address list.
const MAX_ADDRESSES: usize = 512;

impl Hello {
    pub fn encode(&self, b: &mut Vec<u8>) {
        fn opt(b: &mut Vec<u8>, ty: u16, len: u16) {
            put16(b, ty);
            put16(b, len);
        }
        if let Some(h) = self.holdtime {
            opt(b, 1, 2);
            put16(b, h);
        }
        if let Some((p, o, t)) = self.lan_delay {
            opt(b, 2, 4);
            put16(b, p & 0x7fff | (t as u16) << 15);
            put16(b, o);
        }
        if let Some(p) = self.dr_priority {
            opt(b, 19, 4);
            put32(b, p);
        }
        if let Some(g) = self.gen_id {
            opt(b, 20, 4);
            put32(b, g);
        }
        if let Some(i) = self.state_refresh {
            opt(b, 21, 4);
            b.extend_from_slice(&[1, i, 0, 0]);
        }
        if !self.addresses.is_empty() {
            let mut l = vec![];
            self.addresses.iter().for_each(|a| put_ucast(&mut l, *a));
            opt(b, 24, l.len() as u16);
            b.extend(l);
        }
    }

    pub fn decode(b: &[u8]) -> Option<Hello> {
        let mut r = Reader(b);
        let mut h = Hello::default();
        while !r.is_empty() {
            let (ty, len) = (r.u16()?, r.u16()?);
            let mut v = Reader(r.take(len as usize)?);
            match (ty, len) {
                (1, 2) => h.holdtime = v.u16(),
                (2, 4) => {
                    let (p, o) = (v.u16()?, v.u16()?);
                    h.lan_delay = Some((p & 0x7fff, o, p & 0x8000 != 0));
                }
                (19, 4) => h.dr_priority = v.u32(),
                (20, 4) => h.gen_id = v.u32(),
                (21, 4) => h.state_refresh = Some(v.take(2)?[1]),
                (24, _) => {
                    while !v.is_empty() {
                        let a = v.ucast()?;
                        if h.addresses.len() < MAX_ADDRESSES {
                            h.addresses.push(a);
                        }
                    }
                }
                (1 | 2 | 19 | 20 | 21, _) => return None,
                _ => {}
            }
        }
        Some(h)
    }
}

/// One source of a Join/Prune message.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct JpSource {
    pub addr: IpAddr,
    /// `SPARSE`, `WC`, `RPT`.
    pub flags: u8,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JpGroup {
    pub group: IpAddr,
    pub joins: Vec<JpSource>,
    pub prunes: Vec<JpSource>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JoinPrune {
    pub upstream: IpAddr,
    pub holdtime: u16,
    pub groups: Vec<JpGroup>,
}

impl JoinPrune {
    pub fn encode(&self, b: &mut Vec<u8>) {
        put_ucast(b, self.upstream);
        b.extend_from_slice(&[0, self.groups.len() as u8]);
        put16(b, self.holdtime);
        for g in &self.groups {
            put_group(b, Prefix::host(g.group), 0);
            put16(b, g.joins.len() as u16);
            put16(b, g.prunes.len() as u16);
            g.joins.iter().chain(&g.prunes).for_each(|s| put_source(b, s.addr, s.flags));
        }
    }
    pub fn decode(b: &[u8]) -> Option<JoinPrune> {
        let mut r = Reader(b);
        let upstream = r.ucast()?;
        r.u8()?;
        let n = r.u8()?;
        let holdtime = r.u16()?;
        let mut groups = vec![];
        for _ in 0..n {
            let (p, _) = r.group()?;
            let (nj, np) = (r.u16()?, r.u16()?);
            let host = if p.is_ipv6() { 128 } else { 32 };
            let mut list = |n: u16| -> Option<Vec<JpSource>> {
                let mut v = vec![];
                for _ in 0..n {
                    let (s, flags) = r.source()?;
                    if s.len() == host && s.is_ipv6() == p.is_ipv6() {
                        v.push(JpSource { addr: s.addr(), flags });
                    }
                }
                Some(v)
            };
            let (joins, prunes) = (list(nj)?, list(np)?);
            // Ranges, as in (*,*,RP), are obsolete.
            if p.len() == host && p.addr().is_multicast() {
                groups.push(JpGroup { group: p.addr(), joins, prunes });
            }
        }
        Some(JoinPrune { upstream, holdtime, groups })
    }
}

/// How good an Assert is. Smaller wins, and among equals the higher address.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Metric {
    pub rpt: bool,
    pub pref: u32,
    pub metric: u32,
}

impl Metric {
    pub const INFINITE: Metric = Metric { rpt: true, pref: 0x7fff_ffff, metric: u32::MAX };
    pub fn better(&self, me: IpAddr, other: &Metric, them: IpAddr) -> bool {
        let k = |m: &Metric| (m.rpt, m.pref, m.metric);
        match k(self).cmp(&k(other)) {
            std::cmp::Ordering::Equal => me > them,
            o => o.is_lt(),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Assert {
    pub group: IpAddr,
    /// Unspecified in an Assert for (*,G).
    pub source: IpAddr,
    pub metric: Metric,
}

impl Assert {
    pub fn encode(&self, b: &mut Vec<u8>) {
        put_group(b, Prefix::host(self.group), 0);
        put_ucast(b, self.source);
        put32(b, self.metric.pref & 0x7fff_ffff | (self.metric.rpt as u32) << 31);
        put32(b, self.metric.metric);
    }
    pub fn decode(b: &[u8]) -> Option<Assert> {
        let mut r = Reader(b);
        let group = r.group()?.0.addr();
        let source = r.ucast()?;
        let p = r.u32()?;
        let metric = Metric { rpt: p >> 31 != 0, pref: p & 0x7fff_ffff, metric: r.u32()? };
        (group.is_multicast() && source.is_ipv4() == group.is_ipv4()).then_some(Assert { group, source, metric })
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct StateRefresh {
    pub group: IpAddr,
    pub source: IpAddr,
    pub originator: IpAddr,
    pub metric: Metric,
    pub masklen: u8,
    pub ttl: u8,
    pub prune_indicator: bool,
    pub prune_now: bool,
    pub assert_override: bool,
    pub interval: u8,
}

impl StateRefresh {
    pub fn encode(&self, b: &mut Vec<u8>) {
        put_group(b, Prefix::host(self.group), 0);
        put_ucast(b, self.source);
        put_ucast(b, self.originator);
        put32(b, self.metric.pref & 0x7fff_ffff | (self.metric.rpt as u32) << 31);
        put32(b, self.metric.metric);
        let f = (self.prune_indicator as u8) << 7 | (self.prune_now as u8) << 6 | (self.assert_override as u8) << 5;
        b.extend_from_slice(&[self.masklen, self.ttl, f, self.interval]);
    }
    pub fn decode(b: &[u8]) -> Option<StateRefresh> {
        let mut r = Reader(b);
        let group = r.group()?.0.addr();
        let (source, originator) = (r.ucast()?, r.ucast()?);
        let p = r.u32()?;
        let metric = Metric { rpt: p >> 31 != 0, pref: p & 0x7fff_ffff, metric: r.u32()? };
        let t = r.take(4)?;
        let bit = |n: u8| t[2] & n != 0;
        (group.is_multicast() && source.is_ipv4() == group.is_ipv4()).then_some(StateRefresh {
            group, source, originator, metric, masklen: t[0], ttl: t[1],
            prune_indicator: bit(0x80), prune_now: bit(0x40), assert_override: bit(0x20), interval: t[3],
        })
    }
}

/// The header of the packet inside a Register: source and group.
pub fn inner_header(b: &[u8]) -> Option<(IpAddr, IpAddr)> {
    let mut r = Reader(b);
    let (s, g) = match b.first()? >> 4 {
        4 => {
            r.take(12)?;
            (r.v4()?, r.v4()?)
        }
        6 => {
            r.take(8)?;
            (r.v6()?, r.v6()?)
        }
        _ => return None,
    };
    g.is_multicast().then_some((s, g))
}

/// The dummy packet of a Null-Register.
pub fn null_packet(s: IpAddr, g: IpAddr) -> Vec<u8> {
    match (s, g) {
        (IpAddr::V4(_), _) => {
            let mut b = vec![0x45, 0, 0, 20, 0, 0, 0, 0, 0, PROTO, 0, 0];
            put_ip(&mut b, s);
            put_ip(&mut b, g);
            let c = checksum(&b);
            b[10..12].copy_from_slice(&c.to_be_bytes());
            b
        }
        _ => {
            // RFC 7761, 4.9.3: with a dummy PIM header whose checksum is over
            // the pseudo header.
            let mut b = vec![0x60, 0, 0, 0, 0, 4, PROTO, 255];
            put_ip(&mut b, s);
            put_ip(&mut b, g);
            let c = checksum_ph(s, g, PROTO, 4, &[0; 4]);
            b.extend_from_slice(&[0, 0]);
            put16(&mut b, c);
            b
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BsmRp {
    pub addr: IpAddr,
    pub holdtime: u16,
    pub prio: u8,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BsmGroup {
    pub range: Prefix,
    /// B and Z.
    pub flags: u8,
    /// In all fragments together.
    pub rp_count: u8,
    pub rps: Vec<BsmRp>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bootstrap {
    pub tag: u16,
    pub hash_len: u8,
    pub prio: u8,
    pub bsr: IpAddr,
    pub groups: Vec<BsmGroup>,
}

impl Bootstrap {
    pub fn encode(&self, b: &mut Vec<u8>) {
        put16(b, self.tag);
        b.extend_from_slice(&[self.hash_len, self.prio]);
        put_ucast(b, self.bsr);
        for g in &self.groups {
            put_group(b, g.range, g.flags);
            b.extend_from_slice(&[g.rp_count, g.rps.len() as u8, 0, 0]);
            for r in &g.rps {
                put_ucast(b, r.addr);
                put16(b, r.holdtime);
                b.extend_from_slice(&[r.prio, 0]);
            }
        }
    }
    pub fn decode(b: &[u8]) -> Option<Bootstrap> {
        let mut r = Reader(b);
        let (tag, hash_len, prio, bsr) = (r.u16()?, r.u8()?, r.u8()?, r.ucast()?);
        if hash_len > if bsr.is_ipv4() { 32 } else { 128 } {
            return None;
        }
        let mut groups = vec![];
        while !r.is_empty() {
            let (range, flags) = r.group()?;
            let (rp_count, n) = (r.u8()?, r.u8()?);
            r.u16()?;
            if n > rp_count || !range.addr().is_multicast() || range.is_ipv6() != bsr.is_ipv6() {
                return None;
            }
            let mut rps = vec![];
            for _ in 0..n {
                let (addr, holdtime, prio) = (r.ucast()?, r.u16()?, r.u8()?);
                r.u8()?;
                rps.push(BsmRp { addr, holdtime, prio });
            }
            groups.push(BsmGroup { range, flags, rp_count, rps });
        }
        Some(Bootstrap { tag, hash_len, prio, bsr, groups })
    }

    /// Split into messages of at most `max` bytes (without the PIM header).
    pub fn fragments(&self, max: usize) -> Vec<Bootstrap> {
        let a = if self.bsr.is_ipv4() { 4 } else { 16 };
        let (head, group, rp) = (6 + a, 8 + a, 6 + a);
        let new = || Bootstrap { groups: vec![], ..self.clone() };
        let (mut out, mut cur, mut len) = (vec![], new(), head);
        for g in &self.groups {
            let mut rest = &g.rps[..];
            loop {
                if len + group + rp > max && !cur.groups.is_empty() {
                    out.push(std::mem::replace(&mut cur, new()));
                    len = head;
                }
                let n = (max.saturating_sub(len + group) / rp).max(1).min(rest.len());
                cur.groups.push(BsmGroup { rps: rest[..n].to_vec(), ..g.clone() });
                len += group + n * rp;
                rest = &rest[n..];
                if rest.is_empty() {
                    break;
                }
            }
        }
        out.push(cur);
        out
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CandidateRp {
    pub prio: u8,
    pub holdtime: u16,
    pub rp: IpAddr,
    pub groups: Vec<Prefix>,
}

impl CandidateRp {
    pub fn encode(&self, b: &mut Vec<u8>) {
        b.extend_from_slice(&[self.groups.len() as u8, self.prio]);
        put16(b, self.holdtime);
        put_ucast(b, self.rp);
        self.groups.iter().for_each(|g| put_group(b, *g, 0));
    }
    pub fn decode(b: &[u8]) -> Option<CandidateRp> {
        let mut r = Reader(b);
        let (n, prio, holdtime, rp) = (r.u8()?, r.u8()?, r.u16()?, r.ucast()?);
        let mut groups = vec![];
        for _ in 0..n {
            let (g, flags) = r.group()?;
            if flags & 0x80 == 0 && g.addr().is_multicast() && g.is_ipv6() == rp.is_ipv6() {
                groups.push(g);
            }
        }
        Some(CandidateRp { prio, holdtime, rp, groups })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Encode, decode, and check that no truncation makes the decoder panic.
    fn round<T: PartialEq + std::fmt::Debug>(v: T, e: impl Fn(&T, &mut Vec<u8>), d: impl Fn(&[u8]) -> Option<T>) {
        let mut b = vec![];
        e(&v, &mut b);
        assert_eq!(d(&b).as_ref(), Some(&v));
        for n in 0..b.len() {
            d(&b[..n]);
        }
        for n in 0..b.len() {
            let mut c = b.clone();
            c[n] ^= 0xff;
            d(&c);
        }
    }

    #[test]
    fn round_trips() {
        for (s, g, p) in [("10.0.0.1", "239.1.1.1", "239.0.0.0/8"), ("2001:db8::1", "ff3e::1", "ff00::/8")] {
            let (s, g, p): (IpAddr, IpAddr, Prefix) = (ip(s), ip(g), p.parse().unwrap());
            round(
                Hello { holdtime: Some(105), lan_delay: Some((500, 2500, true)), dr_priority: Some(7), gen_id: Some(9), state_refresh: Some(60), addresses: vec![s] },
                Hello::encode, Hello::decode,
            );
            let src = |flags| JpSource { addr: s, flags };
            round(
                JoinPrune { upstream: s, holdtime: 210, groups: vec![JpGroup { group: g, joins: vec![src(7), src(4)], prunes: vec![src(5)] }] },
                JoinPrune::encode, JoinPrune::decode,
            );
            let metric = Metric { rpt: true, pref: 110, metric: 20 };
            round(Assert { group: g, source: s, metric }, Assert::encode, Assert::decode);
            round(
                StateRefresh { group: g, source: s, originator: s, metric, masklen: 32, ttl: 16, prune_indicator: true, prune_now: false, assert_override: true, interval: 60 },
                StateRefresh::encode, StateRefresh::decode,
            );
            let rp = BsmRp { addr: s, holdtime: 150, prio: 192 };
            round(
                Bootstrap { tag: 5, hash_len: 30, prio: 64, bsr: s, groups: vec![BsmGroup { range: p, flags: 0, rp_count: 2, rps: vec![rp, rp] }] },
                Bootstrap::encode, Bootstrap::decode,
            );
            round(CandidateRp { prio: 1, holdtime: 150, rp: s, groups: vec![p] }, CandidateRp::encode, CandidateRp::decode);
        }
    }

    #[test]
    fn fragments_fit_and_lose_nothing() {
        let rps: Vec<_> = (1..=40).map(|i| BsmRp { addr: IpAddr::V4(Ipv4Addr::from(0x0a000000 + i)), holdtime: 150, prio: 0 }).collect();
        let groups = (0..10).map(|i| BsmGroup { range: Prefix::v4(0xe0000000 + (i << 20), 12), flags: 0, rp_count: 40, rps: rps.clone() }).collect();
        let m = Bootstrap { tag: 1, hash_len: 30, prio: 0, bsr: ip("1.1.1.1"), groups };
        let f = m.fragments(300);
        let mut n = 0;
        for x in &f {
            let mut b = vec![];
            x.encode(&mut b);
            assert!(b.len() <= 300, "{}", b.len());
            n += x.groups.iter().map(|g| g.rps.len()).sum::<usize>();
        }
        assert_eq!(n, 400);
    }

    #[test]
    fn metrics() {
        let m = |rpt, pref, metric| Metric { rpt, pref, metric };
        let (a, b) = (ip("10.0.0.1"), ip("10.0.0.2"));
        assert!(m(false, 200, 9).better(a, &m(true, 1, 1), b));
        assert!(m(false, 1, 9).better(a, &m(false, 2, 1), b));
        assert!(m(false, 1, 1).better(b, &m(false, 1, 1), a));
        assert!(!m(false, 1, 1).better(a, &m(false, 1, 1), b));
    }

    #[test]
    fn null_register() {
        let (s, g) = (ip("10.0.0.1"), ip("239.1.1.1"));
        assert_eq!(inner_header(&null_packet(s, g)), Some((s, g)));
        let (s, g) = (ip("2001:db8::1"), ip("ff0e::1"));
        let p = null_packet(s, g);
        assert_eq!(inner_header(&p), Some((s, g)));
        assert_eq!(checksum_ph(s, g, PROTO, 4, &p[40..]), 0);
    }
}
