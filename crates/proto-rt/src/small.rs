//! A map for the few neighbors that know a destination.

use std::ops::Index;

/// Like `BTreeMap`, but with room only for what is there: that one allocates 11 places
/// for the first entry, which counts if there is one map per route.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SmallMap<K, V>(Vec<(K, V)>);

/// As any other map.
impl<K: serde::Serialize, V: serde::Serialize> serde::Serialize for SmallMap<K, V> {
    fn serialize<S: serde::Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|e| (&e.0, &e.1)))
    }
}
impl<'a, K: serde::Deserialize<'a> + Ord, V: serde::Deserialize<'a>> serde::Deserialize<'a> for SmallMap<K, V> {
    fn deserialize<D: serde::Deserializer<'a>>(d: D) -> Result<Self, D::Error> {
        let mut m = SmallMap::default();
        for (k, v) in std::collections::BTreeMap::deserialize(d)? {
            m.insert(k, v);
        }
        Ok(m)
    }
}

impl<K, V> Default for SmallMap<K, V> {
    fn default() -> Self {
        SmallMap(Vec::new())
    }
}

impl<K: Ord, V> SmallMap<K, V> {
    pub fn new() -> Self {
        Self::default()
    }
    fn find(&self, k: &K) -> Result<usize, usize> {
        self.0.binary_search_by(|e| e.0.cmp(k))
    }
    pub fn len(&self) -> usize {
        self.0.len()
    }
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
    pub fn contains_key(&self, k: &K) -> bool {
        self.find(k).is_ok()
    }
    pub fn get(&self, k: &K) -> Option<&V> {
        self.find(k).ok().map(|i| &self.0[i].1)
    }
    pub fn get_mut(&mut self, k: &K) -> Option<&mut V> {
        self.find(k).ok().map(|i| &mut self.0[i].1)
    }
    pub fn insert(&mut self, k: K, v: V) -> Option<V> {
        match self.find(&k) {
            Ok(i) => Some(std::mem::replace(&mut self.0[i].1, v)),
            Err(i) => {
                // By one while it is small; twice as much later, so that many do not take long.
                if self.0.len() == self.0.capacity() {
                    self.0.reserve_exact(if self.0.len() < 4 { 1 } else { self.0.len() });
                }
                self.0.insert(i, (k, v));
                None
            }
        }
    }
    pub fn get_or_insert(&mut self, k: K, v: V) -> &mut V {
        let i = match self.find(&k) {
            Ok(i) => i,
            Err(i) => {
                self.insert(k, v);
                i
            }
        };
        &mut self.0[i].1
    }
    pub fn remove(&mut self, k: &K) -> Option<V> {
        let v = self.find(k).ok().map(|i| self.0.remove(i).1);
        if self.0.is_empty() {
            self.0 = Vec::new();
        }
        v
    }
    pub fn clear(&mut self) {
        self.0 = Vec::new();
    }
    pub fn retain(&mut self, mut f: impl FnMut(&K, &mut V) -> bool) {
        self.0.retain_mut(|e| f(&e.0, &mut e.1));
    }
    pub fn iter(&self) -> impl DoubleEndedIterator<Item = (&K, &V)> {
        self.0.iter().map(|e| (&e.0, &e.1))
    }
    pub fn iter_mut(&mut self) -> impl Iterator<Item = (&K, &mut V)> {
        self.0.iter_mut().map(|e| (&e.0, &mut e.1))
    }
    pub fn keys(&self) -> impl DoubleEndedIterator<Item = &K> {
        self.0.iter().map(|e| &e.0)
    }
    pub fn values(&self) -> impl DoubleEndedIterator<Item = &V> {
        self.0.iter().map(|e| &e.1)
    }
    pub fn values_mut(&mut self) -> impl Iterator<Item = &mut V> {
        self.0.iter_mut().map(|e| &mut e.1)
    }
}

impl<K: Ord, V> Index<&K> for SmallMap<K, V> {
    type Output = V;
    fn index(&self, k: &K) -> &V {
        self.get(k).expect("no such key")
    }
}

impl<K: Ord, V> FromIterator<(K, V)> for SmallMap<K, V> {
    fn from_iter<T: IntoIterator<Item = (K, V)>>(it: T) -> Self {
        let mut m = Self::new();
        it.into_iter().for_each(|(k, v)| drop(m.insert(k, v)));
        m
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn like_a_map() {
        let mut m = SmallMap::new();
        let mut b = std::collections::BTreeMap::new();
        for i in 0..2000u32 {
            let k = i * 7919 % 23;
            if i % 3 == 0 {
                assert_eq!(m.remove(&k), b.remove(&k));
            } else {
                assert_eq!(m.insert(k, i), b.insert(k, i));
            }
            assert!(m.iter().eq(b.iter()) && m.len() == b.len() && m.get(&k) == b.get(&k));
        }
        m.retain(|k, _| k % 2 == 0);
        assert!(m.keys().all(|k| k % 2 == 0) && !m.is_empty());
        assert_eq!(SmallMap::from_iter([(2, 'b'), (1, 'a')])[&1], 'a');
    }
}
