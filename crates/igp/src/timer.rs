//! Timers of an engine, in milliseconds since an arbitrary start, which is the same for all
//! processes: see [`crate::rt::now`].

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

pub use proto_rt::Rng;

pub type Ms = u64;

/// At most one deadline for each key.
pub struct Timers<K> {
    at: HashMap<K, Ms>,
    queue: BTreeSet<(Ms, K)>,
}

impl<K> Default for Timers<K> {
    fn default() -> Self {
        Timers { at: HashMap::new(), queue: BTreeSet::new() }
    }
}

impl<K: Copy + Ord + Hash> Timers<K> {
    /// Set or move.
    pub fn set(&mut self, k: K, at: Ms) {
        if let Some(old) = self.at.insert(k, at) {
            self.queue.remove(&(old, k));
        }
        self.queue.insert((at, k));
    }
    /// Set unless it is already due earlier.
    pub fn set_min(&mut self, k: K, at: Ms) {
        if self.at.get(&k).is_none_or(|o| *o > at) {
            self.set(k, at);
        }
    }
    pub fn cancel(&mut self, k: K) {
        if let Some(old) = self.at.remove(&k) {
            self.queue.remove(&(old, k));
        }
    }
    pub fn cancel_if(&mut self, f: impl Fn(&K) -> bool) {
        self.at.retain(|k, _| !f(k));
        self.queue.retain(|(_, k)| !f(k));
    }
    pub fn get(&self, k: K) -> Option<Ms> {
        self.at.get(&k).copied()
    }
    pub fn active(&self, k: K) -> bool {
        self.at.contains_key(&k)
    }
    /// All that are set, the next one first.
    pub fn iter(&self) -> impl Iterator<Item = (K, Ms)> + '_ {
        self.queue.iter().map(|(t, k)| (*k, *t))
    }
    pub fn next(&self) -> Option<Ms> {
        self.queue.first().map(|x| x.0)
    }
    /// Take one timer that is due.
    pub fn pop(&mut self, now: Ms) -> Option<K> {
        let (at, k) = *self.queue.first()?;
        if at > now {
            return None;
        }
        self.queue.pop_first();
        self.at.remove(&k);
        Some(k)
    }
}

impl<K: Copy + Ord + Hash> FromIterator<(K, Ms)> for Timers<K> {
    fn from_iter<I: IntoIterator<Item = (K, Ms)>>(i: I) -> Timers<K> {
        let at: HashMap<K, Ms> = i.into_iter().collect();
        Timers { queue: at.iter().map(|(k, t)| (*t, *k)).collect(), at }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn timers() {
        let mut t = Timers::default();
        t.set('a', 10);
        t.set('b', 5);
        t.set('a', 3);
        t.set_min('b', 7);
        assert_eq!(t.next(), Some(3));
        assert_eq!(t.iter().collect::<Vec<_>>(), [('a', 3), ('b', 5)]);
        assert_eq!(t.iter().collect::<Timers<_>>().queue, t.queue);
        assert_eq!(t.pop(2), None);
        assert_eq!(t.pop(9), Some('a'));
        t.cancel('b');
        assert_eq!(t.pop(99), None);
    }
}
