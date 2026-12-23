//! What a protocol shows to SNMP: all of it at once, taken on the protocol's
//! thread and kept for a second, so that a walk is not a storm of questions.

use crate::service::Rows;
use module_api::snmp::{Mib, Value};
use std::ops::Bound;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

const KEEP: Duration = Duration::from_secs(1);

/// The objects by their number below [`crate::Protocol::MIB`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Objects(pub Rows);

impl Objects {
    /// A scalar. Its instance, 0, is added.
    pub fn scalar(&mut self, at: &[u32], v: impl Into<Value>) {
        self.0.insert([at, &[0]].concat(), v.into());
    }
    /// A row of a table; `at` is the number of its entry.
    pub fn row(&mut self, at: &[u32], index: &[u32], cells: impl IntoIterator<Item = (u32, Value)>) {
        for (c, v) in cells {
            self.0.insert([at, &[c], index].concat(), v);
        }
    }
}

type Taken = Option<(Instant, Arc<Rows>)>;

pub(crate) struct Snapshot<F> {
    pub root: &'static [u32],
    pub take: F,
    pub last: Mutex<Taken>,
}

impl<F: Fn() -> Rows + Send + Sync> Snapshot<F> {
    fn rows(&self) -> Arc<Rows> {
        let mut l = self.last.lock().unwrap_or_else(PoisonError::into_inner);
        match &*l {
            Some((t, r)) if t.elapsed() < KEEP => r.clone(),
            _ => {
                let r = Arc::new((self.take)());
                *l = Some((Instant::now(), r.clone()));
                r
            }
        }
    }
}

impl<F: Fn() -> Rows + Send + Sync> Mib for Snapshot<F> {
    fn roots(&self) -> Vec<Vec<u32>> {
        vec![self.root.into()]
    }
    fn get(&self, oid: &[u32]) -> Option<Value> {
        self.rows().get(oid.strip_prefix(self.root)?).cloned()
    }
    fn next(&self, oid: &[u32]) -> Option<(Vec<u32>, Value)> {
        let from = match oid.strip_prefix(self.root) {
            Some(r) => Bound::Excluded(r),
            None if oid < self.root => Bound::Unbounded,
            None => return None,
        };
        let rows = self.rows();
        let (at, v) = rows.range::<[u32], _>((from, Bound::Unbounded)).next()?;
        Some(([self.root, at].concat(), v.clone()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU32, Ordering};

    #[test]
    fn walk() {
        let asked = Arc::new(AtomicU32::new(0));
        let n = asked.clone();
        let take = move || {
            n.fetch_add(1, Ordering::Relaxed);
            let mut o = Objects::default();
            o.row(&[2, 1], &[10, 1], [(1, 5.into()), (3, "x".into())]);
            o.row(&[2, 1], &[9], [(1, 4.into())]);
            o.scalar(&[1], true);
            o.0
        };
        let m = Snapshot { root: &[1, 3], take, last: Mutex::default() };
        let mut at = vec![1, 2, 9];
        let mut seen = vec![];
        while let Some((o, v)) = m.next(&at) {
            assert_eq!(m.get(&o), Some(v));
            seen.push(o.clone());
            at = o;
        }
        assert_eq!(seen, [vec![1, 3, 1, 0], vec![1, 3, 2, 1, 1, 9], vec![1, 3, 2, 1, 1, 10, 1], vec![1, 3, 2, 1, 3, 10, 1]]);
        assert_eq!((m.next(&[1, 4]), m.get(&[1, 3, 1])), (None, None));
        assert_eq!(asked.load(Ordering::Relaxed), 1);
    }
}
