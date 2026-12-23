//! Timers of an engine, in milliseconds since an arbitrary start.

use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;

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

/// Small deterministic generator for jitter and initial sequence numbers.
#[derive(Clone)]
pub struct Rng(u64);

impl Rng {
    pub fn new(seed: u64) -> Rng {
        Rng(seed | 1)
    }
    pub fn u32(&mut self) -> u32 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0.wrapping_mul(0x2545_F491_4F6C_DD1D) >> 32) as u32
    }
    /// `v` reduced by up to `percent` percent.
    pub fn jitter(&mut self, v: Ms, percent: u64) -> Ms {
        let span = v * percent / 100;
        if span == 0 { v } else { v - self.u32() as u64 % (span + 1) }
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
        assert_eq!(t.pop(2), None);
        assert_eq!(t.pop(9), Some('a'));
        t.cancel('b');
        assert_eq!(t.pop(99), None);
    }
}
