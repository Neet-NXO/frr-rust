use module_api::handover::time;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeSet, HashMap};
use std::hash::Hash;
use std::time::{Duration, Instant};

/// Named one-shot timers.
#[derive(Debug, Clone)]
pub struct Timers<K> {
    when: HashMap<K, Instant>,
    queue: BTreeSet<(Instant, K)>,
}

impl<K> Default for Timers<K> {
    fn default() -> Timers<K> {
        Timers {
            when: HashMap::new(),
            queue: BTreeSet::new(),
        }
    }
}

impl<K: Clone + Ord + Hash> Timers<K> {
    /// Start the timer, or restart it with a new time.
    pub fn set(&mut self, k: K, at: Instant) {
        if let Some(old) = self.when.insert(k.clone(), at) {
            self.queue.remove(&(old, k.clone()));
        }
        self.queue.insert((at, k));
    }
    /// Start the timer unless it runs already.
    pub fn set_if_idle(&mut self, k: K, at: Instant) {
        if !self.when.contains_key(&k) {
            self.set(k, at);
        }
    }
    pub fn cancel(&mut self, k: &K) {
        if let Some(t) = self.when.remove(k) {
            self.queue.remove(&(t, k.clone()));
        }
    }
    pub fn cancel_if(&mut self, mut f: impl FnMut(&K) -> bool) {
        let gone: Vec<K> = self.when.keys().filter(|k| f(k)).cloned().collect();
        gone.iter().for_each(|k| self.cancel(k));
    }
    pub fn get(&self, k: &K) -> Option<Instant> {
        self.when.get(k).copied()
    }
    /// All that run, the next one first.
    pub fn iter(&self) -> impl Iterator<Item = (&K, Instant)> {
        self.queue.iter().map(|(t, k)| (k, *t))
    }
    pub fn next(&self) -> Option<Instant> {
        self.queue.first().map(|e| e.0)
    }
    /// Take one timer that has expired by `now`.
    pub fn pop(&mut self, now: Instant) -> Option<K> {
        if self.next()? > now {
            return None;
        }
        let (_, k) = self.queue.pop_first()?;
        self.when.remove(&k);
        Some(k)
    }
}

impl<K: Clone + Ord + Hash> FromIterator<(K, Instant)> for Timers<K> {
    fn from_iter<I: IntoIterator<Item = (K, Instant)>>(i: I) -> Timers<K> {
        let mut t = Timers::default();
        i.into_iter().for_each(|(k, at)| t.set(k, at));
        t
    }
}

/// Each with its time.
impl<K: Serialize> Serialize for Timers<K> {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(self.queue.iter().map(|(t, k)| (k, time::to_duration(*t).as_nanos() as u64)))
    }
}
impl<'a, K: Deserialize<'a> + Clone + Ord + Hash> Deserialize<'a> for Timers<K> {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Self, D::Error> {
        let v = Vec::<(K, u64)>::deserialize(d)?;
        Ok(v.into_iter().map(|(k, t)| (k, time::from_duration(Duration::from_nanos(t)))).collect())
    }
}

#[test]
fn timers() {
    let t = Instant::now();
    let s = Duration::from_secs(1);
    let mut q = Timers::default();
    q.set("a", t + s);
    q.set("b", t + s * 2);
    q.set("a", t + s * 3);
    q.set_if_idle("b", t);
    assert_eq!(q.next(), Some(t + s * 2));
    assert_eq!(q.iter().collect::<Vec<_>>(), [(&"b", t + s * 2), (&"a", t + s * 3)]);
    assert_eq!(q.iter().map(|(k, t)| (*k, t)).collect::<Timers<_>>().queue, q.queue);
    let json = serde_json::to_string(&q).unwrap();
    assert_eq!(serde_json::from_str::<Timers<String>>(&json).unwrap().iter().map(|(_, t)| t).collect::<Vec<_>>(), [t + s * 2, t + s * 3]);
    assert_eq!(q.pop(t + s), None);
    assert_eq!(q.pop(t + s * 5), Some("b"));
    q.cancel(&"a");
    assert_eq!(q.pop(t + s * 5), None);
}
