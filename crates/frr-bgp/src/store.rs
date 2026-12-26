//! Attribute store: every distinct attribute set exists once and is named by
//! a 32-bit id, so a path costs 4 bytes for its attributes instead of a
//! pointer to a private copy.

use crate::blob::Blob;
use crate::columns::{Column, Strings};
use crate::wire::{aspath, attr::Attrs, attr::Extra};
use hashbrown::HashTable;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::atomic::{AtomicU32, Ordering::Relaxed};
use std::sync::{Arc, OnceLock};

pub type AttrId = u32;

/// Randomly seeded per process, so peers cannot aim for collisions.
pub fn hasher() -> &'static foldhash::fast::FixedState {
    static S: OnceLock<foldhash::fast::FixedState> = OnceLock::new();
    S.get_or_init(|| {
        let r = std::collections::hash_map::RandomState::new().build_hasher().finish();
        foldhash::fast::FixedState::with_seed(r)
    })
}

pub fn hash_of<T: Hash + ?Sized>(t: &T) -> u64 {
    hasher().hash_one(t)
}

/// One stored attribute set plus values the decision process needs often.
pub struct Entry {
    pub attrs: Attrs,
    refs: AtomicU32,
    hash: u32,
    pub neighbor_as: u32,
    pub path_len: u16,
    /// Index into the engine's next hop table, assigned by the engine.
    pub nh: u32,
    /// What a neighbour sent, if policy has made this of it; otherwise 0. That way other
    /// rules can be applied at any time.
    raw: AttrId,
}

fn mixed(hash: u64, raw: AttrId) -> u32 {
    (hash ^ hash >> 32) as u32 ^ raw.wrapping_mul(0x9e37_79b9)
}

impl Entry {
    fn new(attrs: Attrs, hash: u64, raw: AttrId) -> Entry {
        Entry {
            neighbor_as: aspath::neighbor_as(&attrs.as_path),
            path_len: aspath::length(&attrs.as_path).min(u16::MAX as u32) as u16,
            attrs,
            refs: AtomicU32::new(1),
            hash: mixed(hash, raw),
            nh: NO_NH,
            raw,
        }
    }

    /// How many hold this set.
    pub fn uses(&self) -> u32 {
        self.refs.load(std::sync::atomic::Ordering::Relaxed)
    }
}

#[derive(Default)]
pub struct AttrStore {
    entries: Vec<Option<Entry>>,
    free: Vec<u32>,
    table: HashTable<u32>,
    paths: HashTable<Blob>,
    /// Those that are new since another process has got all, see `export`.
    changed: Option<Vec<AttrId>>,
}

pub const NO_NH: u32 = u32::MAX;

/// Many attribute sets for another process.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Sets {
    id: Column,
    flags: Column,
    origin: Column,
    scope: Column,
    /// The version of IP, then 16 octets.
    nexthop: Column,
    med: Column,
    local_pref: Column,
    weight: Column,
    label: Column,
    as_path: Strings,
    comm: Strings,
    ecomm: Strings,
    lcomm: Strings,
    nh: Column,
    raw: Column,
    /// By id.
    extra: Vec<(AttrId, Extra)>,
}

impl Sets {
    fn put(&mut self, id: AttrId, e: &Entry) {
        let a = &e.attrs;
        self.id.u32(id);
        self.flags.put([a.flags]);
        self.origin.put([a.origin]);
        self.scope.u16(a.scope);
        let mut n = [0; 17];
        match a.nexthop {
            IpAddr::V4(a) => {
                n[0] = 4;
                n[1..5].copy_from_slice(&a.octets());
            }
            IpAddr::V6(a) => {
                n[0] = 6;
                n[1..].copy_from_slice(&a.octets());
            }
        }
        self.nexthop.put(n);
        self.med.u32(a.med);
        self.local_pref.u32(a.local_pref);
        self.weight.u32(a.weight);
        self.label.u32(a.label);
        self.as_path.put(&a.as_path);
        self.comm.put(&a.comm);
        self.ecomm.put(&a.ecomm);
        self.lcomm.put(&a.lcomm);
        self.nh.u32(e.nh);
        self.raw.u32(e.raw);
        self.extra.extend(a.extra.as_ref().map(|x| (id, (**x).clone())));
    }
}

// hashbrown takes the group index from the low bits and the tag from the top
// 7 bits, so a 32-bit hash has to be spread out again.
fn spread(h: u32) -> u64 {
    (h as u64) << 32 | h as u64
}

impl AttrStore {
    pub fn new() -> Self {
        // Id 0 is reserved for "none".
        AttrStore { entries: vec![None], ..Default::default() }
    }

    /// Whether the next `export` is to have only what is new from now on.
    pub fn follow(&mut self, on: bool) {
        self.changed = on.then(Vec::new);
    }

    /// What there is, for another process that uses the same ids: about `n` sets.
    pub fn export(&self, n: usize) -> impl Iterator<Item = Sets> + '_ {
        let mut ids = self.changed.clone().unwrap_or_else(|| (1..self.entries.len() as u32).collect());
        ids.sort_unstable();
        ids.dedup();
        ids.retain(|i| self.find(*i).is_some());
        (0..ids.len()).step_by(n).map(move |k| {
            let mut s = Sets::default();
            ids[k..].iter().take(n).for_each(|i| s.put(*i, self.get(*i)));
            s
        })
    }

    /// Take over what [`AttrStore::export`] has written; what comes later replaces the earlier
    /// one with the same id. Nobody has a reference yet but those that are made of another one.
    /// In the end comes [`AttrStore::restored`].
    pub fn restore(&mut self, s: Sets) -> Result<(), &'static str> {
        let mut text = [&s.as_path, &s.comm, &s.ecomm, &s.lcomm].map(|t| t.iter());
        let mut extra = s.extra.into_iter().peekable();
        for (i, id) in s.id.u32s().enumerate() {
            let mut a = Attrs {
                flags: s.flags.at::<1>(i)[0],
                origin: s.origin.at::<1>(i)[0],
                scope: s.scope.u16_at(i),
                nexthop: match s.nexthop.at::<17>(i) {
                    [4, a, b, c, d, ..] => IpAddr::from([a, b, c, d]),
                    [_, a @ ..] => IpAddr::from(a),
                },
                med: s.med.u32_at(i),
                local_pref: s.local_pref.u32_at(i),
                weight: s.weight.u32_at(i),
                label: s.label.u32_at(i),
                extra: extra.next_if(|x| x.0 == id).map(|x| Arc::new(x.1)),
                ..Default::default()
            };
            for (to, from) in [&mut a.as_path, &mut a.comm, &mut a.ecomm, &mut a.lcomm].into_iter().zip(&mut text) {
                *to = Blob::new(from.next().ok_or("attributes are missing")?);
            }
            self.share(&mut a);
            let hash = hash_of(&a);
            let e = Entry { nh: s.nh.u32_at(i), refs: AtomicU32::new(0), ..Entry::new(a, hash, s.raw.u32_at(i)) };
            let i = id as usize;
            if self.entries.len() <= i {
                self.entries.resize_with(i + 1, || None);
            }
            if id == 0 {
                return Err("attributes that cannot be");
            }
            if let Some(old) = self.entries[i].replace(e) {
                self.unshare(&old);
            }
        }
        Ok(())
    }

    /// All have been restored.
    pub fn restored(&mut self) -> Result<(), &'static str> {
        self.free = (1..self.entries.len() as u32).rev().filter(|i| self.entries[*i as usize].is_none()).collect();
        let entries = &self.entries;
        let hash = |i: &u32| spread(entries[*i as usize].as_ref().expect("live attribute id").hash);
        self.table.reserve(entries.len(), hash);
        for (i, e) in entries.iter().enumerate().filter_map(|(i, e)| Some((i as u32, e.as_ref()?))) {
            if e.raw != 0 {
                let raw = entries.get(e.raw as usize).and_then(|e| e.as_ref()).ok_or("attributes are missing")?;
                raw.refs.fetch_add(1, Relaxed);
            }
            self.table.insert_unique(hash(&i), i, hash);
        }
        Ok(())
    }

    /// Remove the sets that nobody refers to.
    pub fn sweep(&mut self) {
        let unused: Vec<AttrId> = self.iter().filter(|x| x.1.uses() == 0).map(|x| x.0).collect();
        for id in unused {
            self.retain(id, 1);
            let mut next = id;
            while let Some((_, raw @ 1..)) = self.release(next, 1) {
                next = raw;
            }
        }
    }

    pub fn refs(&self, id: AttrId) -> u32 {
        self.find(id).map_or(0, |e| e.refs.load(Relaxed))
    }

    /// Those with this id, if there are any.
    pub fn find(&self, id: AttrId) -> Option<&Entry> {
        self.entries.get(id as usize)?.as_ref()
    }

    /// Use the AS path that others have already.
    fn share(&mut self, a: &mut Attrs) {
        if a.as_path.is_empty() {
            return;
        }
        let ph = hash_of(&*a.as_path);
        match self.paths.find(ph, |b| *b == a.as_path) {
            Some(b) => a.as_path = b.clone(),
            None => {
                self.paths.insert_unique(ph, a.as_path.clone(), |b| hash_of(&**b));
            }
        }
    }

    /// Forget the AS path of one that is gone if nobody else has it.
    fn unshare(&mut self, e: &Entry) {
        // Two references left: the table's and this one.
        if e.attrs.as_path.ref_count() == 2 {
            let ph = hash_of(&*e.attrs.as_path);
            if let Ok(o) = self.paths.find_entry(ph, |b| b.ptr_eq(&e.attrs.as_path)) {
                o.remove();
            }
        }
    }

    /// Intern `a`. The returned id carries one reference.
    pub fn intern(&mut self, a: Attrs, hash: u64) -> AttrId {
        self.intern_from(a, hash, 0)
    }

    /// The same for what policy has made of the set `raw`, which is kept as long.
    pub fn intern_from(&mut self, mut a: Attrs, hash: u64, raw: AttrId) -> AttrId {
        let h = mixed(hash, raw);
        let entries = &self.entries;
        if let Some(&id) = self.table.find(spread(h), |&i| {
            let e = entries[i as usize].as_ref().unwrap();
            e.hash == h && e.raw == raw && e.attrs == a
        }) {
            self.retain(id, 1);
            return id;
        }
        self.share(&mut a);
        let e = Entry::new(a, hash, raw);
        if raw != 0 {
            self.retain(raw, 1);
        }
        let id = match self.free.pop() {
            Some(i) => {
                self.entries[i as usize] = Some(e);
                i
            }
            None => {
                self.entries.push(Some(e));
                (self.entries.len() - 1) as u32
            }
        };
        let entries = &self.entries;
        self.table.insert_unique(spread(h), id, |&i| spread(entries[i as usize].as_ref().unwrap().hash));
        self.changed.iter_mut().for_each(|c| c.push(id));
        id
    }

    pub fn intern_new(&mut self, a: Attrs) -> AttrId {
        let h = hash_of(&a);
        self.intern(a, h)
    }

    #[inline]
    pub fn get(&self, id: AttrId) -> &Entry {
        self.entries[id as usize].as_ref().expect("live attribute id")
    }
    /// The set as it was received.
    #[inline]
    pub fn raw(&self, id: AttrId) -> AttrId {
        match self.get(id).raw {
            0 => id,
            r => r,
        }
    }
    /// Is it the same for everybody but the neighbour that sent it?
    pub fn alike(&self, a: AttrId, b: AttrId) -> bool {
        let (x, y) = (self.get(a), self.get(b));
        a == b || (x.raw != 0 || y.raw != 0) && x.attrs == y.attrs
    }
    pub fn set_nh(&mut self, id: AttrId, nh: u32) {
        self.entries[id as usize].as_mut().expect("live attribute id").nh = nh;
        self.changed.iter_mut().for_each(|c| c.push(id));
    }

    /// Reference counts are atomic so that update groups can take references
    /// in parallel. Releasing needs `&mut self`.
    #[inline]
    pub fn retain(&self, id: AttrId, n: u32) {
        self.get(id).refs.fetch_add(n, Relaxed);
    }

    /// Drop `n` references. When the entry was freed, returns its next hop index and the set
    /// it was made of, or 0: the caller releases both.
    pub fn release(&mut self, id: AttrId, n: u32) -> Option<(u32, AttrId)> {
        let e = self.entries[id as usize].as_mut().expect("live attribute id");
        let r = e.refs.get_mut();
        debug_assert!(*r >= n);
        *r -= n;
        if *r > 0 {
            return None;
        }
        let e = self.entries[id as usize].take().unwrap();
        self.free.push(id);
        if let Ok(o) = self.table.find_entry(spread(e.hash), |&i| i == id) {
            o.remove();
        }
        self.unshare(&e);
        Some((e.nh, e.raw))
    }

    pub fn len(&self) -> usize {
        self.entries.len() - 1 - self.free.len()
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
    pub fn as_paths(&self) -> usize {
        self.paths.len()
    }

    pub fn iter(&self) -> impl Iterator<Item = (AttrId, &Entry)> {
        self.entries.iter().enumerate().filter_map(|(i, e)| e.as_ref().map(|e| (i as u32, e)))
    }

    /// Return memory after a large withdrawal.
    pub fn shrink(&mut self) {
        while matches!(self.entries.last(), Some(None)) && self.entries.len() > 1 {
            self.entries.pop();
        }
        let n = self.entries.len() as u32;
        self.free.retain(|&i| i < n);
        if self.entries.capacity() > 2 * self.entries.len() + 1024 {
            self.entries.shrink_to_fit();
            self.free.shrink_to_fit();
            let entries = &self.entries;
            self.table.shrink_to_fit(|&i| spread(entries[i as usize].as_ref().unwrap().hash));
            self.paths.shrink_to_fit(|b| hash_of(&**b));
        }
    }

    pub fn memory(&self) -> usize {
        self.entries.capacity() * std::mem::size_of::<Option<Entry>>()
            + self.free.capacity() * 4
            + self.table.allocation_size()
            + self.paths.allocation_size()
            + self.paths.iter().map(|b| b.heap_size()).sum::<usize>()
            + self.iter().map(|(_, e)| e.attrs.heap_size()).sum::<usize>()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn intern_dedup_release() {
        println!("Entry {} Attrs {}", std::mem::size_of::<Option<Entry>>(), std::mem::size_of::<Attrs>());
        assert!(std::mem::size_of::<Option<Entry>>() <= 104);
        let mut s = AttrStore::new();
        let mk = |x: u32| Attrs { as_path: aspath::from_seq(&[1, 2, 3]), med: x, ..Default::default() };
        let a = s.intern_new(mk(1));
        let b = s.intern_new(mk(1));
        let c = s.intern_new(mk(2));
        assert_eq!(a, b);
        assert_ne!(a, c);
        assert_eq!((s.len(), s.as_paths()), (2, 1));
        assert!(s.release(a, 1).is_none());
        assert!(s.release(a, 1).is_some());
        assert_eq!((s.len(), s.as_paths()), (1, 1));
        s.release(c, 1);
        assert_eq!((s.len(), s.as_paths()), (0, 0));
        let ids: Vec<_> = (0..10000).map(|i| s.intern_new(mk(i))).collect();
        assert_eq!(s.len(), 10000);
        for i in ids {
            s.release(i, 1);
        }
        s.shrink();
        assert_eq!((s.len(), s.as_paths()), (0, 0));
    }

    #[test]
    fn made_by_policy() {
        let mut s = AttrStore::new();
        let mk = |x: u32| Attrs { med: x, ..Default::default() };
        let raw = [1, 2].map(|x| s.intern_new(mk(x)));
        let made = raw.map(|r| s.intern_from(mk(9), hash_of(&mk(9)), r));
        assert!(made[0] != made[1] && s.alike(made[0], made[1]) && !s.alike(raw[0], raw[1]));
        assert_eq!(made.map(|m| s.raw(m)), raw);
        assert_eq!(s.raw(raw[0]), raw[0]);
        for r in raw {
            s.release(r, 1);
        }
        assert_eq!(s.len(), 4);
        for (m, r) in made.into_iter().zip(raw) {
            assert_eq!(s.release(m, 1), Some((NO_NH, r)));
            assert!(s.release(r, 1).is_some());
        }
        assert_eq!(s.len(), 0);
    }
}
