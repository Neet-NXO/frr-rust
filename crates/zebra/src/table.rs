//! Prefix tables for millions of routes.
//!
//! One hash table per prefix length, so the length is not stored and a key is
//! just the significant part of the address: 12 bytes per IPv4 route and 16 per
//! IPv6 route up to /64, plus one byte of hash metadata. Longest prefix match
//! probes the non-empty lengths from long to short; it is only needed for next
//! hops, not for forwarding.

use rib_api::{mask4, mask6, Prefix};
use std::collections::hash_map::{Entry, HashMap};
use std::hash::{BuildHasher, Hash, Hasher};
use std::net::IpAddr;
use std::sync::OnceLock;

/// Fast hasher for small integer keys, randomly seeded because prefixes come
/// from the network.
#[derive(Clone, Copy)]
pub struct Seeded(u64);

impl Default for Seeded {
    fn default() -> Seeded {
        static SEED: OnceLock<u64> = OnceLock::new();
        Seeded(*SEED.get_or_init(|| std::collections::hash_map::RandomState::new().hash_one(0u8)))
    }
}

pub struct Fold(u64);

impl BuildHasher for Seeded {
    type Hasher = Fold;
    #[inline]
    fn build_hasher(&self) -> Fold {
        Fold(self.0)
    }
}

impl Hasher for Fold {
    #[inline]
    fn write_u64(&mut self, v: u64) {
        let m = (self.0 ^ v) as u128 * 0xF39C_C060_5CED_C835u64 as u128;
        self.0 = (m as u64) ^ ((m >> 64) as u64) ^ self.0.rotate_left(23);
    }
    #[inline]
    fn write_u32(&mut self, v: u32) {
        self.write_u64(v as u64);
    }
    #[inline]
    fn write_u8(&mut self, v: u8) {
        self.write_u64(v as u64);
    }
    fn write(&mut self, b: &[u8]) {
        for c in b.chunks(8) {
            let mut w = [0; 8];
            w[..c.len()].copy_from_slice(c);
            self.write_u64(u64::from_le_bytes(w));
        }
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub type FastMap<K, V> = HashMap<K, V, Seeded>;

/// 64 bits with 4 byte alignment.
#[derive(Clone, Copy, PartialEq, Eq)]
struct K64([u32; 2]);
#[derive(Clone, Copy, PartialEq, Eq)]
struct K128([u32; 4]);

impl Hash for K64 {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write_u64((self.0[0] as u64) << 32 | self.0[1] as u64);
    }
}
impl Hash for K128 {
    #[inline]
    fn hash<H: Hasher>(&self, h: &mut H) {
        h.write_u64((self.0[0] as u64) << 32 | self.0[1] as u64);
        h.write_u64((self.0[2] as u64) << 32 | self.0[3] as u64);
    }
}

#[inline]
fn k64(a: u128) -> K64 {
    K64([(a >> 96) as u32, (a >> 64) as u32])
}
#[inline]
fn k128(a: u128) -> K128 {
    K128([(a >> 96) as u32, (a >> 64) as u32, (a >> 32) as u32, a as u32])
}
fn u64k(k: K64) -> u128 {
    (k.0[0] as u128) << 96 | (k.0[1] as u128) << 64
}
fn u128k(k: K128) -> u128 {
    u64k(K64([k.0[0], k.0[1]])) | (k.0[2] as u128) << 32 | k.0[3] as u128
}

/// The value of a prefix, and a time that goes with it.
type Slot = (u32, u32);

/// Maps prefixes of both families to a `u32` and the time of the last change.
pub struct PrefixTable {
    v4: Vec<FastMap<u32, Slot>>,
    /// Lengths 0 to 64.
    v6: Vec<FastMap<K64, Slot>>,
    /// Lengths 65 to 128.
    v6l: Vec<FastMap<K128, Slot>>,
}

macro_rules! on_map {
    ($t:expr, $p:expr, |$m:ident, $k:ident| $body:expr) => {
        match $p.addr() {
            IpAddr::V4(a) => {
                let ($m, $k) = (&mut $t.v4[$p.len() as usize], u32::from(a));
                $body
            }
            IpAddr::V6(a) if $p.len() <= 64 => {
                let ($m, $k) = (&mut $t.v6[$p.len() as usize], k64(u128::from(a)));
                $body
            }
            IpAddr::V6(a) => {
                let ($m, $k) = (&mut $t.v6l[$p.len() as usize - 65], k128(u128::from(a)));
                $body
            }
        }
    };
}

fn shrink<K: Eq + Hash>(m: &mut FastMap<K, Slot>) {
    if m.capacity() > 1024 && m.len() < m.capacity() / 8 {
        m.shrink_to(m.len() * 2);
    }
}

impl Default for PrefixTable {
    fn default() -> PrefixTable {
        PrefixTable::new()
    }
}

impl PrefixTable {
    pub fn new() -> PrefixTable {
        PrefixTable::seeded(Seeded::default().0)
    }

    /// Like another one, with its [seed](Self::seed): to fill it in the order of that one is
    /// much faster, because neighbors are in the cache.
    pub fn seeded(seed: u64) -> PrefixTable {
        PrefixTable {
            v4: (0..=32).map(|_| FastMap::with_hasher(Seeded(seed))).collect(),
            v6: (0..=64).map(|_| FastMap::with_hasher(Seeded(seed))).collect(),
            v6l: (65..=128).map(|_| FastMap::with_hasher(Seeded(seed))).collect(),
        }
    }
    pub fn seed(&self) -> u64 {
        self.v4[0].hasher().0
    }

    pub fn get(&self, p: &Prefix) -> Option<u32> {
        let l = p.len() as usize;
        match p.addr() {
            IpAddr::V4(a) => self.v4[l].get(&u32::from(a)),
            IpAddr::V6(a) if l <= 64 => self.v6[l].get(&k64(u128::from(a))),
            IpAddr::V6(a) => self.v6l[l - 65].get(&k128(u128::from(a))),
        }.map(|v| v.0)
    }

    /// Change the value of `p`, where `None` stands for "not in the table". The time stays.
    #[inline]
    pub fn update<R>(&mut self, p: &Prefix, f: impl FnOnce(&mut Option<u32>) -> R) -> R {
        self.update_at(p, |v, _| f(v))
    }

    /// The same with the time.
    #[inline]
    pub fn update_at<R>(&mut self, p: &Prefix, f: impl FnOnce(&mut Option<u32>, &mut u32) -> R) -> R {
        on_map!(self, p, |m, k| match m.entry(k) {
            Entry::Occupied(mut e) => {
                let (v, mut t) = *e.get();
                let mut v = Some(v);
                let r = f(&mut v, &mut t);
                match v {
                    Some(v) => *e.get_mut() = (v, t),
                    None => {
                        e.remove();
                        shrink(m);
                    }
                }
                r
            }
            Entry::Vacant(e) => {
                let (mut v, mut t) = (None, 0);
                let r = f(&mut v, &mut t);
                if let Some(v) = v {
                    e.insert((v, t));
                }
                r
            }
        })
    }

    /// All prefixes containing `a`, longest first, until `f` returns something.
    pub fn lookup<R>(&self, a: IpAddr, mut f: impl FnMut(Prefix, u32) -> Option<R>) -> Option<R> {
        match a {
            IpAddr::V4(a) => {
                let a = u32::from(a);
                (0..=32u8).rev().find_map(|l| {
                    let m = &self.v4[l as usize];
                    if m.is_empty() {
                        return None;
                    }
                    let k = mask4(a, l);
                    m.get(&k).and_then(|v| f(Prefix::v4(k, l), v.0))
                })
            }
            IpAddr::V6(a) => {
                let a = u128::from(a);
                (0..=128u8).rev().find_map(|l| {
                    let k = mask6(a, l);
                    let v = if l <= 64 {
                        let m = &self.v6[l as usize];
                        if m.is_empty() { None } else { m.get(&k64(k)) }
                    } else {
                        let m = &self.v6l[l as usize - 65];
                        if m.is_empty() { None } else { m.get(&k128(k)) }
                    };
                    v.and_then(|v| f(Prefix::v6(k, l), v.0))
                })
            }
        }
    }

    /// Visit everything, in no particular order.
    pub fn for_each_mut(&mut self, mut f: impl FnMut(Prefix, &mut u32)) {
        self.for_each_mut_at(|p, v, _| f(p, v));
    }
    /// The same with the times.
    pub fn for_each_mut_at(&mut self, mut f: impl FnMut(Prefix, &mut u32, &mut u32)) {
        for (l, m) in self.v4.iter_mut().enumerate() {
            m.iter_mut().for_each(|(k, v)| f(Prefix::v4(*k, l as u8), &mut v.0, &mut v.1));
        }
        for (l, m) in self.v6.iter_mut().enumerate() {
            m.iter_mut().for_each(|(k, v)| f(Prefix::v6(u64k(*k), l as u8), &mut v.0, &mut v.1));
        }
        for (l, m) in self.v6l.iter_mut().enumerate() {
            m.iter_mut().for_each(|(k, v)| f(Prefix::v6(u128k(*k), l as u8 + 65), &mut v.0, &mut v.1));
        }
    }
    pub fn for_each(&self, mut f: impl FnMut(Prefix, u32)) {
        self.for_each_at(|p, v, _| f(p, v));
    }
    /// The same with the times.
    pub fn for_each_at(&self, mut f: impl FnMut(Prefix, u32, u32)) {
        for (l, m) in self.v4.iter().enumerate() {
            m.iter().for_each(|(k, v)| f(Prefix::v4(*k, l as u8), v.0, v.1));
        }
        for (l, m) in self.v6.iter().enumerate() {
            m.iter().for_each(|(k, v)| f(Prefix::v6(u64k(*k), l as u8), v.0, v.1));
        }
        for (l, m) in self.v6l.iter().enumerate() {
            m.iter().for_each(|(k, v)| f(Prefix::v6(u128k(*k), l as u8 + 65), v.0, v.1));
        }
    }

    pub fn len(&self) -> (usize, usize) {
        let v4 = self.v4.iter().map(|m| m.len()).sum();
        let v6 = self.v6.iter().map(|m| m.len()).sum::<usize>() + self.v6l.iter().map(|m| m.len()).sum::<usize>();
        (v4, v6)
    }

    /// The number of prefixes by family (true: IPv6) and length, where there are any.
    pub fn sizes(&self) -> Vec<(bool, u8, usize)> {
        let v4 = self.v4.iter().map(|m| m.len()).zip(0..).map(|(n, l)| (false, l, n));
        let v6 = self.v6.iter().map(|m| m.len()).chain(self.v6l.iter().map(|m| m.len())).zip(0..).map(|(n, l)| (true, l, n));
        v4.chain(v6).filter(|s| s.2 != 0).collect()
    }

    /// Make room for so many.
    pub fn reserve(&mut self, sizes: &[(bool, u8, usize)]) {
        for (v6, l, n) in sizes {
            // A wrong number only costs memory, so not too much of that.
            let (l, n) = (*l as usize, (*n).min(1 << 24));
            match v6 {
                false => self.v4.get_mut(l).into_iter().for_each(|m| m.reserve(n)),
                true if l <= 64 => self.v6[l].reserve(n),
                true => self.v6l.get_mut(l - 65).into_iter().for_each(|m| m.reserve(n)),
            }
        }
    }

    /// Bytes held by the hash tables.
    pub fn memory(&self) -> usize {
        fn one<K>(m: &FastMap<K, Slot>) -> usize {
            match m.capacity() {
                0 => 0,
                c => (c * 8 / 7).next_power_of_two() * (std::mem::size_of::<(K, Slot)>() + 1),
            }
        }
        self.v4.iter().map(one).sum::<usize>() + self.v6.iter().map(one).sum::<usize>() + self.v6l.iter().map(one).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn insert_lookup_remove() {
        let mut t = PrefixTable::new();
        let ps = ["0.0.0.0/0", "10.0.0.0/8", "10.1.0.0/16", "10.1.1.1/32", "::/0", "2001:db8::/32", "2001:db8::/64", "2001:db8::/65", "2001:db8::1/128"];
        for (i, s) in ps.iter().enumerate() {
            t.update(&s.parse().unwrap(), |v| *v = Some(i as u32));
        }
        assert_eq!(t.len(), (4, 5));
        let chain = |t: &PrefixTable, a: &str| {
            let mut v = vec![];
            t.lookup(a.parse().unwrap(), |p, x| -> Option<()> {
                assert_eq!(p.to_string(), ps[x as usize]);
                v.push(x);
                None
            });
            v
        };
        assert_eq!(chain(&t, "10.1.1.1"), [3, 2, 1, 0]);
        assert_eq!(chain(&t, "10.1.1.2"), [2, 1, 0]);
        assert_eq!(chain(&t, "2001:db8::1"), [8, 7, 6, 5, 4]);
        assert_eq!(chain(&t, "2001:db8:0:0:8000::"), [6, 5, 4]);
        t.update(&"10.1.0.0/16".parse().unwrap(), |v| *v = None);
        assert_eq!(chain(&t, "10.1.1.2"), [1, 0]);
        let mut n = 0;
        t.for_each(|p, x| {
            assert_eq!(p.to_string(), ps[x as usize]);
            assert_eq!(t.get(&p), Some(x));
            n += 1;
        });
        assert_eq!(n, 8);
    }

    #[test]
    fn entries_are_small() {
        assert_eq!(std::mem::size_of::<(u32, Slot)>(), 12);
        assert_eq!(std::mem::size_of::<(K64, Slot)>(), 16);
        assert_eq!(std::mem::size_of::<(K128, Slot)>(), 24);
    }
}
