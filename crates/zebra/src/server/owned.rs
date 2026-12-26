//! What the protocols have asked for, and who asked.

use rib_api::{Labels, Proto};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// A protocol and one of its two generations, see `Rib::new_generation`.
pub type Owner = (Proto, bool);

/// Settings by key. If several protocols set the same, the first in the order
/// of [`Proto`] wins.
pub struct Owned<K, V>(BTreeMap<K, Vec<(Owner, V)>>);

impl<K, V> Default for Owned<K, V> {
    fn default() -> Self {
        Owned(BTreeMap::new())
    }
}

impl<K: Ord + Clone, V: Clone + PartialEq> Owned<K, V> {
    /// `None` removes. True if this changes the setting that applies.
    pub fn set(&mut self, who: Owner, k: &K, v: Option<V>) -> bool {
        let old = self.get(k).cloned();
        let e = self.0.entry(k.clone()).or_default();
        e.retain(|o| o.0 .0 != who.0);
        if let Some(v) = v {
            e.push((who, v));
            e.sort_by_key(|o| o.0 .0);
        }
        if e.is_empty() {
            self.0.remove(k);
        }
        self.get(k) != old.as_ref()
    }
    /// Remove what the `doomed` own. The keys whose setting has changed by that.
    pub fn purge(&mut self, doomed: impl Fn(Owner) -> bool) -> Vec<K> {
        let mut changed = vec![];
        self.0.retain(|k, e| {
            let first = e.first().map(|o| o.0);
            e.retain(|o| !doomed(o.0));
            if first != e.first().map(|o| o.0) {
                changed.push(k.clone());
            }
            !e.is_empty()
        });
        changed
    }
    /// The object of these settings no longer exists.
    pub fn forget(&mut self, k: &K) {
        self.0.remove(k);
    }
    /// Everything, for [`Owned::adopt`].
    pub fn all(&self) -> &BTreeMap<K, Vec<(Owner, V)>> {
        &self.0
    }
    pub fn adopt(&mut self, some: Vec<(K, Vec<(Owner, V)>)>) {
        self.0.extend(some);
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        self.0.get(k)?.first().map(|o| &o.1)
    }
    pub fn owners(&self, k: &K) -> Vec<Proto> {
        self.0.get(k).map_or(vec![], |e| e.iter().map(|o| o.0 .0).collect())
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> {
        self.0.iter().filter_map(|(k, e)| Some((k, &e.first()?.1)))
    }
    pub fn range(&self, r: impl std::ops::RangeBounds<K>) -> impl Iterator<Item = (&K, &V)> {
        self.0.range(r).filter_map(|(k, e)| Some((k, &e.first()?.1)))
    }
}

/// Hands out ranges of MPLS labels.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct LabelPool {
    /// By first label: size and owner.
    blocks: BTreeMap<u32, (u32, Owner)>,
    /// For labels that nobody cares about the value of. Above the usual
    /// segment routing blocks by default.
    pub dynamic: (u32, u32),
}

pub const DYNAMIC: (u32, u32) = (24_000, *Labels::DYNAMIC.end());

impl Default for LabelPool {
    fn default() -> LabelPool {
        LabelPool { blocks: BTreeMap::new(), dynamic: DYNAMIC }
    }
}

impl LabelPool {
    pub fn allocate(&mut self, who: Owner, size: u32) -> Option<u32> {
        if size == 0 {
            return None;
        }
        let mut at = self.dynamic.0;
        for (s, (n, _)) in &self.blocks {
            if *s >= at && s - at >= size {
                break;
            }
            at = at.max(s + n);
        }
        if at.checked_add(size - 1)? > self.dynamic.1 {
            return None;
        }
        self.blocks.insert(at, (size, who));
        Some(at)
    }
    /// False: (partly) in use by someone else.
    pub fn reserve(&mut self, who: Owner, start: u32, size: u32) -> bool {
        let Some(end) = start.checked_add(size) else { return false };
        if size == 0 || start < *Labels::DYNAMIC.start() || end > *Labels::DYNAMIC.end() + 1 {
            return false;
        }
        let hit: Vec<(u32, u32, Owner)> = self.blocks.range(..end).map(|(s, (n, o))| (*s, *n, *o)).filter(|(s, n, _)| s + n > start).collect();
        // A range from before a restart may be claimed again.
        if hit.iter().any(|(s, n, o)| o.0 != who.0 || o.1 == who.1 && (*s, *n) != (start, size)) {
            return false;
        }
        for h in hit {
            self.blocks.remove(&h.0);
        }
        self.blocks.insert(start, (size, who));
        true
    }
    pub fn release(&mut self, proto: Proto, start: u32, size: u32) {
        if self.blocks.get(&start).is_some_and(|(n, o)| *n == size && o.0 == proto) {
            self.blocks.remove(&start);
        }
    }
    pub fn purge(&mut self, doomed: impl Fn(Owner) -> bool) {
        self.blocks.retain(|_, (_, o)| !doomed(*o));
    }
    pub fn iter(&self) -> impl Iterator<Item = (u32, u32, Proto)> + '_ {
        self.blocks.iter().map(|(s, (n, o))| (*s, s + n - 1, o.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Owner = (Proto::Bgp, false);
    const B: Owner = (Proto::Ldp, false);

    #[test]
    fn labels() {
        let mut p = LabelPool::default();
        assert_eq!(p.allocate(A, 100), Some(24_000));
        assert_eq!(p.allocate(B, 1), Some(24_100));
        assert_eq!(p.allocate(A, 50), Some(24_101));
        p.release(Proto::Bgp, 24_000, 100);
        assert_eq!(p.allocate(B, 101), Some(24_151));
        assert_eq!(p.allocate(B, 100), Some(24_000));
        assert!(p.reserve(A, 16_000, 8_000));
        assert!(!p.reserve(B, 16_100, 1));
        assert!(p.reserve(A, 16_000, 8_000), "the same again");
        assert!(!p.reserve(A, 16_000, 9_000));
        assert!(p.reserve((Proto::Bgp, true), 16_500, 100), "after a restart");
        assert!(!p.reserve(A, 15, 1));
        assert!(!p.reserve(A, 1_048_575, 2));
        assert_eq!(p.allocate(A, 0xf_ffff), None);
        p.purge(|o| o.0 == Proto::Ldp);
        assert_eq!(p.allocate(A, 100), Some(24_000));
    }

    #[test]
    fn first_protocol_wins() {
        let mut o = Owned::default();
        assert!(o.set(B, &1, Some("ldp")));
        assert!(o.set(A, &1, Some("bgp")));
        assert!(!o.set(B, &1, Some("other")));
        assert_eq!(o.get(&1), Some(&"bgp"));
        assert_eq!(o.purge(|w| w == A), [1]);
        assert_eq!(o.get(&1), Some(&"other"));
        assert!(!o.set(A, &2, None));
        assert!(o.set(B, &1, None));
        assert!(o.0.is_empty());
    }
}
