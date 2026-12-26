//! Routing table storage for one address family.
//!
//! * Destinations are named by a dense 32-bit index. Per-destination state is
//!   an array element, both here and in the update groups (Adj-RIB-Out).
//! * Lookup is a hash table of indices; keys live in packed arrays. IPv4
//!   costs 4 bytes of key per destination, IPv6 16.
//! * All paths of a destination are stored next to each other in an arena of
//!   16-byte records with size-class free lists. There is no allocation and
//!   no pointer per path.

use crate::columns::{Column, Strings};
use crate::store::hash_of;
use crate::wire::nlri::{mask4, mask6, Family, Key, KeyRef, Kind, Prefix};
use hashbrown::HashTable;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

pub type DestId = u32;

/// One path. 16 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(C)]
pub struct Path {
    pub attr: u32,
    pub path_id: u32,
    pub peer: u16,
    pub flags: u16,
    /// Seconds since the daemon started.
    pub time: u32,
}

pub const P_STALE: u16 = 1;
/// Kept only for soft reconfiguration; not usable.
pub const P_FILTERED: u16 = 2;
pub const P_MULTIPATH: u16 = 4;
pub const P_LLGR: u16 = 8;
/// Locally originated aggregate / route suppressed by one.
/// Damped (RFC 2439).
pub const P_DAMPED: u16 = 0x20;
/// A Flowspec rule about addresses that belong to somebody else (RFC 8955, section 6).
pub const P_INFEASIBLE: u16 = 0x100;
/// RPKI state in bits 6-7: 0 = not checked, 1 valid, 2 not found, 3 invalid.
pub const P_RPKI_SHIFT: u16 = 6;

pub const NO_BEST: u16 = u16::MAX;

pub const D_USED: u8 = 1;
/// Waiting for the decision process.
pub const D_DIRTY: u8 = 2;
/// The best path was replaced or modified since the last decision.
pub const D_BESTMOD: u8 = 4;
/// Counted as a contributor of an aggregate.
pub const D_AGG: u8 = 8;
/// The kernel confirmed the route (suppress-fib-pending).
pub const D_INSTALLED: u8 = 0x10;
/// A path that was used besides the best one is gone.
pub const D_MULTIMOD: u8 = 0x20;

#[derive(Clone, Copy, Debug)]
#[repr(C)]
pub struct Dest {
    off: u32,
    /// Next hop set id currently in the RIB, 0 = not installed.
    pub fib: u32,
    n: u16,
    /// Index of the best path within the run.
    pub best: u16,
    class: u8,
    plen: u8,
    pub flags: u8,
    _pad: u8,
}

const CLASS: [u16; 20] = [0, 1, 2, 3, 4, 5, 6, 8, 10, 12, 16, 24, 32, 48, 64, 128, 256, 1024, 8192, 65535];

enum Keys {
    V4(Vec<[u8; 4]>),
    V6(Vec<[u8; 16]>),
    Raw(Vec<Box<[u8]>>),
}

/// Destinations in the order of their keys as they were at some time. The table can change
/// meanwhile.
pub enum Order {
    V4(Vec<([u8; 4], u8, DestId)>),
    V6(Vec<([u8; 16], u8, DestId)>),
    Raw(Vec<(Box<[u8]>, u8, DestId)>),
}

impl Default for Order {
    fn default() -> Self {
        Order::Raw(vec![])
    }
}

impl Order {
    pub fn len(&self) -> usize {
        match self {
            Order::V4(v) => v.len(),
            Order::V6(v) => v.len(),
            Order::Raw(v) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    fn at(&self, i: usize) -> (KeyRef<'_>, DestId) {
        match self {
            Order::V4(v) => (KeyRef::V4(v[i].0, v[i].1), v[i].2),
            Order::V6(v) => (KeyRef::V6(&v[i].0, v[i].1), v[i].2),
            Order::Raw(v) => (KeyRef::Raw(&v[i].0), v[i].2),
        }
    }
    /// The destination at a place of the list, if it still exists.
    pub fn get(&self, t: &Table, i: usize) -> Option<DestId> {
        let (k, d) = self.at(i);
        // Its number can have become that of another one.
        if t.used(d) && key_eq(t.key(d), k) { Some(d) } else { t.find(k) }
    }
}

pub struct Table {
    pub family: Family,
    index: HashTable<u32>,
    dests: Vec<Dest>,
    keys: Keys,
    free: Vec<u32>,
    arena: Vec<Path>,
    runs: [Vec<u32>; CLASS.len()],
    npaths: usize,
}

/// Many destinations with their paths for another process. Free ones have no flags.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Rows {
    first: DestId,
    flags: Column,
    plen: Column,
    /// Of 4 or 16 octets each, or `raw`.
    key: Column,
    raw: Strings,
    fib: Column,
    best: Column,
    n: Column,
    // For all paths of the first destination, then those of the second, and so on.
    attr: Column,
    path_id: Column,
    peer: Column,
    path_flags: Column,
    time: Column,
}

fn key_hash(k: KeyRef<'_>) -> u64 {
    match k {
        KeyRef::V4(a, l) => hash_of(&((u32::from_ne_bytes(a) as u64) << 8 | l as u64)),
        KeyRef::V6(a, l) => hash_of(&(u128::from_ne_bytes(*a), l)),
        KeyRef::Raw(b) => hash_of(b),
    }
}

fn key_at<'a>(keys: &'a Keys, dests: &[Dest], i: DestId) -> KeyRef<'a> {
    let i = i as usize;
    match keys {
        Keys::V4(v) => KeyRef::V4(v[i], dests[i].plen),
        Keys::V6(v) => KeyRef::V6(&v[i], dests[i].plen),
        Keys::Raw(v) => KeyRef::Raw(&v[i]),
    }
}

fn key_eq(a: KeyRef<'_>, b: KeyRef<'_>) -> bool {
    match (a, b) {
        (KeyRef::V4(a, l), KeyRef::V4(b, m)) => a == b && l == m,
        (KeyRef::V6(a, l), KeyRef::V6(b, m)) => a == b && l == m,
        (KeyRef::Raw(a), KeyRef::Raw(b)) => a == b,
        _ => false,
    }
}

impl Table {
    pub fn new(family: Family) -> Table {
        Table {
            family,
            index: HashTable::new(),
            dests: Vec::new(),
            keys: match family.kind() {
                Kind::V4 => Keys::V4(Vec::new()),
                Kind::V6 => Keys::V6(Vec::new()),
                Kind::Raw => Keys::Raw(Vec::new()),
            },
            free: Vec::new(),
            arena: Vec::new(),
            runs: Default::default(),
            npaths: 0,
        }
    }

    /// Everything, for another process that uses the same indices: about `n` destinations.
    pub fn export(&self, n: usize) -> impl Iterator<Item = Rows> + '_ {
        (0..self.dests.len()).step_by(n).map(move |first| {
            let mut r = Rows { first: first as u32, ..Default::default() };
            for i in first..self.dests.len().min(first + n) {
                let x = &self.dests[i];
                r.flags.put([x.flags]);
                r.plen.put([x.plen]);
                match &self.keys {
                    Keys::V4(v) => r.key.put(v[i]),
                    Keys::V6(v) => r.key.put(v[i]),
                    Keys::Raw(v) => r.raw.put(&v[i]),
                }
                r.fib.u32(x.fib);
                r.best.u16(x.best);
                r.n.u16(x.n);
                for p in self.paths(i as u32) {
                    r.attr.u32(p.attr);
                    r.path_id.u32(p.path_id);
                    r.peer.u16(p.peer);
                    r.path_flags.u16(p.flags);
                    r.time.u32(p.time);
                }
            }
            r
        })
    }

    /// Take over what [`Table::export`] has written, in the same order. In the end comes
    /// [`Table::restored`].
    pub fn restore(&mut self, r: Rows) -> Result<(), &'static str> {
        const BAD: &str = "routes are missing";
        let n = r.flags.0.len();
        if r.first as usize != self.dests.len() || [r.plen.0.len(), r.fib.0.len() / 4, r.best.0.len() / 2, r.n.0.len() / 2].iter().any(|x| *x != n) {
            return Err(BAD);
        }
        match &mut self.keys {
            Keys::V4(v) => v.extend(r.key.rows::<4>()),
            Keys::V6(v) => v.extend(r.key.rows::<16>()),
            Keys::Raw(v) => v.extend(r.raw.iter().map(Box::from)),
        }
        let paths = r.attr.u32s().zip(r.path_id.u32s()).zip(r.peer.u16s()).zip(r.path_flags.u16s()).zip(r.time.u32s());
        let mut paths = paths.map(|((((attr, path_id), peer), flags), time)| Path { attr, path_id, peer, flags, time });
        for (i, count) in r.n.u16s().enumerate() {
            let class = CLASS.iter().position(|s| *s >= count).expect("the largest");
            let off = self.arena.len();
            self.arena.extend(paths.by_ref().take(count as usize));
            let best = r.best.u16_at(i);
            if self.arena.len() != off + count as usize || best != NO_BEST && best >= count {
                return Err(BAD);
            }
            self.arena.resize(off + CLASS[class] as usize, Path { attr: 0, path_id: 0, peer: 0, flags: 0, time: 0 });
            let [plen] = r.plen.at(i);
            let [flags] = r.flags.at(i);
            self.dests.push(Dest { off: if count == 0 { 0 } else { off as u32 }, fib: r.fib.u32_at(i), n: count, best, class: class as u8, plen, flags, _pad: 0 });
            self.npaths += count as usize;
        }
        let keys = match &self.keys {
            Keys::V4(v) => v.len(),
            Keys::V6(v) => v.len(),
            Keys::Raw(v) => v.len(),
        };
        if keys != self.dests.len() || paths.next().is_some() { Err(BAD) } else { Ok(()) }
    }

    pub fn restored(&mut self) {
        let (keys, dests) = (&self.keys, &self.dests);
        self.free = (0..dests.len() as u32).rev().filter(|d| dests[*d as usize].flags & D_USED == 0).collect();
        let hash = |i: &u32| key_hash(key_at(keys, dests, *i));
        self.index.reserve(dests.len() - self.free.len(), hash);
        for i in (0..dests.len() as u32).filter(|i| dests[*i as usize].flags & D_USED != 0) {
            self.index.insert_unique(hash(&i), i, hash);
        }
    }

    /// Number of destination slots; indices are below this.
    pub fn slots(&self) -> usize {
        self.dests.len()
    }
    pub fn len(&self) -> usize {
        self.index.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn path_count(&self) -> usize {
        self.npaths
    }

    #[inline]
    pub fn key(&self, d: DestId) -> KeyRef<'_> {
        key_at(&self.keys, &self.dests, d)
    }
    #[inline]
    pub fn dest(&self, d: DestId) -> &Dest {
        &self.dests[d as usize]
    }
    #[inline]
    pub fn dest_mut(&mut self, d: DestId) -> &mut Dest {
        &mut self.dests[d as usize]
    }
    pub fn used(&self, d: DestId) -> bool {
        self.dests.get(d as usize).is_some_and(|x| x.flags & D_USED != 0)
    }

    pub fn find(&self, k: KeyRef<'_>) -> Option<DestId> {
        self.index.find(key_hash(k), |&i| key_eq(self.key(i), k)).copied()
    }

    pub fn find_or_insert(&mut self, k: KeyRef<'_>) -> DestId {
        let h = key_hash(k);
        let (keys, dests) = (&self.keys, &self.dests);
        if let Some(&i) = self.index.find(h, |&i| key_eq(key_at(keys, dests, i), k)) {
            return i;
        }
        let plen = match k {
            KeyRef::V4(_, l) | KeyRef::V6(_, l) => l,
            KeyRef::Raw(_) => 0,
        };
        let d = Dest { off: 0, fib: 0, n: 0, best: NO_BEST, class: 0, plen, flags: D_USED, _pad: 0 };
        fn put<T>(v: &mut Vec<T>, i: usize, x: T) {
            if i == v.len() { v.push(x) } else { v[i] = x }
        }
        let i = match self.free.pop() {
            Some(i) => i,
            None => u32::try_from(self.dests.len()).expect("too many destinations"),
        };
        put(&mut self.dests, i as usize, d);
        match (&mut self.keys, k) {
            (Keys::V4(v), KeyRef::V4(a, _)) => put(v, i as usize, a),
            (Keys::V6(v), KeyRef::V6(a, _)) => put(v, i as usize, *a),
            (Keys::Raw(v), KeyRef::Raw(b)) => put(v, i as usize, b.into()),
            _ => unreachable!("key kind does not match family"),
        }
        let (keys, dests) = (&self.keys, &self.dests);
        self.index.insert_unique(h, i, |&i| key_hash(key_at(keys, dests, i)));
        i
    }

    /// Free a destination without paths.
    pub fn remove(&mut self, d: DestId) {
        debug_assert_eq!(self.dests[d as usize].n, 0);
        let h = key_hash(self.key(d));
        if let Ok(e) = self.index.find_entry(h, |&i| i == d) {
            e.remove();
        }
        let x = self.dests[d as usize];
        if x.class > 0 {
            self.runs[x.class as usize].push(x.off);
        }
        self.dests[d as usize] = Dest { off: 0, fib: 0, n: 0, best: NO_BEST, class: 0, plen: 0, flags: 0, _pad: 0 };
        if let Keys::Raw(v) = &mut self.keys {
            v[d as usize] = Box::default();
        }
        self.free.push(d);
    }

    #[inline]
    pub fn paths(&self, d: DestId) -> &[Path] {
        let x = &self.dests[d as usize];
        &self.arena[x.off as usize..x.off as usize + x.n as usize]
    }
    #[inline]
    pub fn paths_mut(&mut self, d: DestId) -> &mut [Path] {
        let x = &self.dests[d as usize];
        &mut self.arena[x.off as usize..x.off as usize + x.n as usize]
    }
    #[inline]
    pub fn best(&self, d: DestId) -> Option<&Path> {
        let x = &self.dests[d as usize];
        (x.best != NO_BEST).then(|| &self.arena[x.off as usize + x.best as usize])
    }

    /// Append a path. The best index stays valid.
    pub fn push_path(&mut self, d: DestId, p: Path) -> Result<(), ()> {
        let x = self.dests[d as usize];
        if x.n == CLASS[x.class as usize] {
            let c = x.class as usize + 1;
            if c == CLASS.len() {
                return Err(());
            }
            let off = match self.runs[c].pop() {
                Some(o) => o as usize,
                None => {
                    let o = self.arena.len();
                    assert!(o + CLASS[c] as usize <= u32::MAX as usize, "path arena full");
                    self.arena.resize(o + CLASS[c] as usize, Path { attr: 0, path_id: 0, peer: 0, flags: 0, time: 0 });
                    o
                }
            };
            self.arena.copy_within(x.off as usize..x.off as usize + x.n as usize, off);
            if x.class > 0 {
                self.runs[x.class as usize].push(x.off);
            }
            let y = &mut self.dests[d as usize];
            y.off = off as u32;
            y.class = c as u8;
        }
        let y = &mut self.dests[d as usize];
        self.arena[y.off as usize + y.n as usize] = p;
        y.n += 1;
        self.npaths += 1;
        Ok(())
    }

    /// Remove path `i` (order is not preserved); fixes up the best index.
    pub fn remove_path(&mut self, d: DestId, i: usize) -> Path {
        let x = &mut self.dests[d as usize];
        let last = x.n as usize - 1;
        let p = self.arena[x.off as usize + i];
        self.arena[x.off as usize + i] = self.arena[x.off as usize + last];
        x.n -= 1;
        if x.best as usize == i {
            x.best = NO_BEST;
        } else if x.best as usize == last {
            x.best = i as u16;
        }
        self.npaths -= 1;
        // Give clearly oversized runs back.
        let (class, n) = (x.class as usize, x.n);
        if n == 0 {
            self.runs[class].push(x.off);
            x.class = 0;
            x.off = 0;
        } else if class > 6 && n <= CLASS[class] / 4 {
            let c = CLASS.iter().position(|&s| s >= n).unwrap();
            if let Some(o) = self.runs[c].pop() {
                let from = x.off as usize;
                self.runs[class].push(x.off);
                x.off = o;
                x.class = c as u8;
                self.arena.copy_within(from..from + n as usize, o as usize);
            }
        }
        p
    }

    pub fn iter(&self) -> impl Iterator<Item = DestId> + '_ {
        (0..self.dests.len() as u32).filter(|&i| self.dests[i as usize].flags & D_USED != 0)
    }

    /// Destinations in key order (for display).
    pub fn order(&self) -> Order {
        // The keys are in the list that is sorted: to look at them elsewhere takes twice as long.
        fn sort<K: Ord>(v: impl Iterator<Item = (K, u8, DestId)>) -> Vec<(K, u8, DestId)> {
            let mut v: Vec<_> = v.collect();
            v.sort_unstable();
            v
        }
        let len = |d: DestId| self.dests[d as usize].plen;
        match &self.keys {
            Keys::V4(k) => Order::V4(sort(self.iter().map(|d| (k[d as usize], len(d), d)))),
            Keys::V6(k) => Order::V6(sort(self.iter().map(|d| (k[d as usize], len(d), d)))),
            Keys::Raw(k) => Order::Raw(sort(self.iter().map(|d| (k[d as usize].clone(), 0, d)))),
        }
    }
    pub fn sorted(&self) -> Vec<DestId> {
        let o = self.order();
        (0..o.len()).map(|i| o.at(i).1).collect()
    }

    /// Longest match; `ok` can skip entries (for example those without a best path).
    pub fn lookup(&self, a: IpAddr, max: u8, ok: impl Fn(DestId) -> bool) -> Option<DestId> {
        (0..=max).rev().find_map(|l| {
            let d = match (a, &self.keys) {
                (IpAddr::V4(a), Keys::V4(_)) if l <= 32 => self.find(KeyRef::V4(mask4(a.octets(), l), l)),
                (IpAddr::V6(a), Keys::V6(_)) => self.find(KeyRef::V6(&mask6(a.octets(), l), l)),
                _ => None,
            };
            d.filter(|&d| ok(d))
        })
    }

    pub fn find_prefix(&self, p: &Prefix) -> Option<DestId> {
        let k: Key = p.key();
        match (&k, &self.keys) {
            (Key::V4(..), Keys::V4(_)) | (Key::V6(..), Keys::V6(_)) => self.find(k.as_ref()),
            _ => None,
        }
    }

    pub fn memory(&self) -> usize {
        self.index.allocation_size()
            + self.dests.capacity() * std::mem::size_of::<Dest>()
            + self.free.capacity() * 4
            + self.arena.len() * std::mem::size_of::<Path>()
            + self.runs.iter().map(|r| r.capacity() * 4).sum::<usize>()
            + match &self.keys {
                Keys::V4(v) => v.capacity() * 4,
                Keys::V6(v) => v.capacity() * 16,
                Keys::Raw(v) => v.capacity() * 16 + v.iter().map(|b| b.len()).sum::<usize>(),
            }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    #[test]
    fn record_sizes() {
        assert_eq!(std::mem::size_of::<Path>(), 16);
        assert_eq!(std::mem::size_of::<Dest>(), 16);
    }

    /// Random operations against a straightforward model.
    #[test]
    fn matches_model() {
        let mut t = Table::new(Family::V4Unicast);
        let mut m: BTreeMap<Key, Vec<(u16, u32)>> = BTreeMap::new();
        let mut s = 88172645463325252u64;
        let mut rnd = |n: u64| {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s % n
        };
        for step in 0..300_000u32 {
            let k = Key::V4([10, 0, rnd(200) as u8, 0], 24 + rnd(2) as u8);
            let peer = rnd(30) as u16;
            if rnd(5) < 3 {
                let d = t.find_or_insert(k.as_ref());
                let v = m.entry(k).or_default();
                let p = Path { attr: step, path_id: 0, peer, flags: 0, time: 0 };
                match t.paths(d).iter().position(|x| x.peer == peer) {
                    Some(i) => {
                        t.paths_mut(d)[i] = p;
                        v.iter_mut().find(|x| x.0 == peer).unwrap().1 = step;
                    }
                    None => {
                        t.push_path(d, p).unwrap();
                        v.push((peer, step));
                    }
                }
            } else if let Some(d) = t.find(k.as_ref()) {
                if let Some(i) = t.paths(d).iter().position(|x| x.peer == peer) {
                    t.remove_path(d, i);
                    let v = m.get_mut(&k).unwrap();
                    v.retain(|x| x.0 != peer);
                    if v.is_empty() {
                        m.remove(&k);
                        t.remove(d);
                    }
                }
            }
        }
        assert_eq!(t.len(), m.len());
        assert_eq!(t.path_count(), m.values().map(|v| v.len()).sum::<usize>());
        let order = t.order();
        for (d, (k, v)) in t.sorted().into_iter().zip(&m) {
            assert_eq!(&t.key(d).to_key(), k);
            let mut a: Vec<_> = t.paths(d).iter().map(|p| (p.peer, p.attr)).collect();
            let mut b = v.clone();
            a.sort();
            b.sort();
            assert_eq!(a, b);
        }
        // Every other destination goes, and others get their numbers.
        for k in m.keys().step_by(2) {
            let d = t.find(k.as_ref()).unwrap();
            while !t.paths(d).is_empty() {
                t.remove_path(d, 0);
            }
            t.remove(d);
        }
        for i in 0..m.len() as u32 {
            t.find_or_insert(KeyRef::V4((0xf000_0000 | i).to_be_bytes(), 32));
        }
        for (i, k) in m.keys().enumerate() {
            let d = order.get(&t, i);
            assert_eq!(d, t.find(k.as_ref()));
            assert_eq!(d.is_none(), i % 2 == 0);
        }
    }

    #[test]
    fn longest_match() {
        let mut t = Table::new(Family::V6Unicast);
        for p in ["::/0", "2001:db8::/32", "2001:db8:1::/48"] {
            t.find_or_insert(p.parse::<Prefix>().unwrap().key().as_ref());
        }
        let f = |a: &str| t.lookup(a.parse().unwrap(), 128, |_| true).map(|d| t.key(d).display(t.family));
        assert_eq!(f("2001:db8:1::5").unwrap(), "2001:db8:1::/48");
        assert_eq!(f("2001:db8:2::5").unwrap(), "2001:db8::/32");
        assert_eq!(f("9::").unwrap(), "::/0");
    }
}
