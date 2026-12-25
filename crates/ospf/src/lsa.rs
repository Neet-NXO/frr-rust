//! Link state advertisements and the database.
//!
//! OSPFv2 and OSPFv3 headers have the same layout but for one field: version 2
//! has options and an 8 bit type where version 3 has a 16 bit type.

use igp::timer::Ms;
use igp::wire::{be16, be32};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::sync::Arc;

pub const MAX_AGE: u16 = 3600;
pub const MAX_AGE_DIFF: u16 = 900;
pub const REFRESH: Ms = 1_800_000;
pub const INITIAL_SEQ: i32 = i32::MIN + 1;
pub const MAX_SEQ: i32 = i32::MAX;
pub const DO_NOT_AGE: u16 = 0x8000;
pub const HDR: usize = 20;
/// "Infinity" of a 24 bit metric.
pub const LS_INFINITY: u32 = 0xff_ffff;

/// Version 2 types.
pub mod v2 {
    pub const ROUTER: u16 = 1;
    pub const NETWORK: u16 = 2;
    pub const SUMMARY: u16 = 3;
    pub const ASBR: u16 = 4;
    pub const EXTERNAL: u16 = 5;
    pub const NSSA: u16 = 7;
    pub const OPAQUE_LINK: u16 = 9;
    pub const OPAQUE_AREA: u16 = 10;
    pub const OPAQUE_AS: u16 = 11;
    /// Options.
    pub const O_E: u32 = 0x02;
    pub const O_NP: u32 = 0x08;
    pub const O_DC: u32 = 0x20;
    pub const O_O: u32 = 0x40;
    pub const O_DN: u32 = 0x80;
}

/// Version 3 types.
pub mod v3 {
    pub const ROUTER: u16 = 0x2001;
    pub const NETWORK: u16 = 0x2002;
    pub const INTER_PREFIX: u16 = 0x2003;
    pub const INTER_ROUTER: u16 = 0x2004;
    pub const EXTERNAL: u16 = 0x4005;
    pub const NSSA: u16 = 0x2007;
    pub const LINK: u16 = 0x0008;
    pub const INTRA_PREFIX: u16 = 0x2009;
    pub const GRACE: u16 = 0x000b;
    /// Options.
    pub const O_V6: u32 = 0x01;
    pub const O_E: u32 = 0x02;
    pub const O_N: u32 = 0x08;
    pub const O_R: u32 = 0x10;
    pub const O_DC: u32 = 0x20;
    pub const O_AT: u32 = 0x400;
    /// Prefix options.
    pub const P_NU: u8 = 0x01;
    pub const P_LA: u8 = 0x02;
    pub const P_P: u8 = 0x08;
    pub const P_DN: u8 = 0x10;
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct LsaKey {
    pub kind: u16,
    pub id: u32,
    pub adv: u32,
}

/// Where an LSA is known.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Scope {
    /// On one interface, by its number in the engine.
    Link(u32),
    Area(u32),
    As,
}

pub type DbKey = (Scope, LsaKey);

/// Accessors for the 20 byte header at the start of `b`.
#[derive(Clone, Copy)]
pub struct Hdr<'a>(pub &'a [u8]);

impl Hdr<'_> {
    pub fn age(&self) -> u16 {
        be16(self.0, 0)
    }
    pub fn key(&self, v3: bool) -> LsaKey {
        let kind = if v3 { be16(self.0, 2) } else { self.0[3] as u16 };
        LsaKey { kind, id: be32(self.0, 4), adv: be32(self.0, 8) }
    }
    /// Version 2 only.
    pub fn options(&self) -> u8 {
        self.0[2]
    }
    pub fn seq(&self) -> i32 {
        be32(self.0, 12) as i32
    }
    pub fn cksum(&self) -> u16 {
        be16(self.0, 16)
    }
    pub fn len(&self) -> usize {
        be16(self.0, 18) as usize
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

pub fn is_max_age(age: u16) -> bool {
    age & !DO_NOT_AGE >= MAX_AGE
}

/// Which instance of an LSA is newer (RFC 2328, 13.1)? Compares sequence number,
/// checksum and age.
pub fn compare(a: (i32, u16, u16), b: (i32, u16, u16)) -> std::cmp::Ordering {
    use std::cmp::Ordering::*;
    let o = a.0.cmp(&b.0).then(a.1.cmp(&b.1));
    if o != Equal {
        return o;
    }
    let (x, y) = (a.2 & !DO_NOT_AGE, b.2 & !DO_NOT_AGE);
    match (x >= MAX_AGE, y >= MAX_AGE) {
        (true, false) => Greater,
        (false, true) => Less,
        (true, true) => Equal,
        _ if x.abs_diff(y) > MAX_AGE_DIFF => y.cmp(&x),
        _ => Equal,
    }
}

#[derive(Clone, Debug)]
pub struct Lsa {
    /// With header. The age in it is the one at `since`.
    pub data: Arc<[u8]>,
    pub since: Ms,
    /// We have originated it, in this run or before.
    pub own: bool,
    /// It differed from the instance before it.
    pub new: bool,
}

impl Lsa {
    pub fn hdr(&self) -> Hdr<'_> {
        Hdr(&self.data)
    }
    pub fn body(&self) -> &[u8] {
        &self.data[HDR..]
    }
    pub fn age(&self, now: Ms) -> u16 {
        let a = self.hdr().age();
        if a & DO_NOT_AGE != 0 {
            return a;
        }
        (a as u64 + now.saturating_sub(self.since) / 1000).min(MAX_AGE as u64) as u16
    }
    pub fn instance(&self, now: Ms) -> (i32, u16, u16) {
        let h = self.hdr();
        (h.seq(), h.cksum(), self.age(now))
    }
    pub fn max_aged(&self, now: Ms) -> bool {
        is_max_age(self.age(now))
    }
}

#[derive(Default)]
pub struct Db(pub BTreeMap<LsaKey, Lsa>);

impl Db {
    pub fn get(&self, k: &LsaKey) -> Option<&Lsa> {
        self.0.get(k)
    }
    /// LSAs of one type.
    pub fn of(&self, kind: u16) -> impl Iterator<Item = (&LsaKey, &Lsa)> {
        let k = |id, adv| LsaKey { kind, id, adv };
        self.0.range(k(0, 0)..=k(u32::MAX, u32::MAX))
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    /// Sum of the checksums, as `show ip ospf` prints it.
    pub fn cksum(&self, kind: Option<u16>) -> (usize, u32) {
        self.0.iter().filter(|(k, _)| kind.is_none_or(|t| t == k.kind)).fold((0, 0), |(n, s), (_, l)| {
            (n + 1, s.wrapping_add(l.hdr().cksum() as u32))
        })
    }
}

/// Put a header before `body` and compute the checksum.
pub fn build(v3: bool, key: LsaKey, options: u8, seq: i32, age: u16, body: &[u8]) -> Arc<[u8]> {
    let mut b = Vec::with_capacity(HDR + body.len());
    b.extend_from_slice(&age.to_be_bytes());
    if v3 {
        b.extend_from_slice(&key.kind.to_be_bytes());
    } else {
        b.extend_from_slice(&[options, key.kind as u8]);
    }
    b.extend_from_slice(&key.id.to_be_bytes());
    b.extend_from_slice(&key.adv.to_be_bytes());
    b.extend_from_slice(&seq.to_be_bytes());
    b.extend_from_slice(&[0, 0]);
    b.extend_from_slice(&((HDR + body.len()) as u16).to_be_bytes());
    b.extend_from_slice(body);
    // The age does not take part.
    let c = igp::cksum::fletcher(&b[2..], 14);
    b[16..18].copy_from_slice(&c.to_be_bytes());
    b.into()
}

/// Is `b` a whole LSA with a correct checksum?
pub fn valid(b: &[u8]) -> bool {
    b.len() >= HDR && Hdr(b).len() == b.len() && Hdr(b).cksum() != 0 && igp::cksum::fletcher_ok(&b[2..])
}

pub fn type_name(v3: bool, kind: u16) -> &'static str {
    if v3 {
        match kind {
            v3::ROUTER => "Router",
            v3::NETWORK => "Network",
            v3::INTER_PREFIX => "Inter-Prefix",
            v3::INTER_ROUTER => "Inter-Router",
            v3::EXTERNAL => "AS-External",
            v3::NSSA => "Type-7",
            v3::LINK => "Link",
            v3::INTRA_PREFIX => "Intra-Prefix",
            v3::GRACE => "GR",
            _ => "Unknown",
        }
    } else {
        match kind {
            v2::ROUTER => "router-LSA",
            v2::NETWORK => "network-LSA",
            v2::SUMMARY => "summary-LSA",
            v2::ASBR => "summary-LSA",
            v2::EXTERNAL => "AS-external-LSA",
            v2::NSSA => "NSSA-LSA",
            v2::OPAQUE_LINK => "Link-Local Opaque-LSA",
            v2::OPAQUE_AREA => "Area-Local Opaque-LSA",
            v2::OPAQUE_AS => "AS-external Opaque-LSA",
            _ => "Unknown",
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::cmp::Ordering::*;

    #[test]
    fn instances() {
        assert_eq!(compare((INITIAL_SEQ, 1, 0), (INITIAL_SEQ + 1, 0, 0)), Less);
        assert_eq!(compare((5, 2, 0), (5, 1, 0)), Greater);
        assert_eq!(compare((5, 1, MAX_AGE), (5, 1, 10)), Greater);
        assert_eq!(compare((5, 1, 1000), (5, 1, 10)), Less);
        assert_eq!(compare((5, 1, 300), (5, 1, 10)), Equal);
    }

    #[test]
    fn build_and_check() {
        for v3 in [false, true] {
            let k = LsaKey { kind: 5, id: 0x0a000000, adv: 7 };
            let b = build(v3, k, 2, INITIAL_SEQ, 0, &[1, 2, 3, 4]);
            assert!(valid(&b));
            assert_eq!(Hdr(&b).key(v3), k);
            assert_eq!(Hdr(&b).seq(), INITIAL_SEQ);
            assert!(!valid(&b[..22]));
        }
    }
}
