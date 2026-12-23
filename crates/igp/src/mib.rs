//! SNMP objects of an engine. The engine's thread copies one table at a time, which
//! then answers the requests of a walk through it.

use crate::rt::{Engine, Handle};
use crate::timer::Ms;
use module_api::snmp::{self, Objects, Value};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// By index: the columns that a row has.
pub type Rows = BTreeMap<Vec<u32>, Vec<(u32, Value)>>;

type Read<E> = Arc<dyn Fn(&mut E, Ms) -> Rows + Send + Sync>;

/// One table. Scalars are one too: that of all columns with the index 0.
pub struct Part<E> {
    /// Of the entry, relative to the root.
    pub at: Vec<u32>,
    pub columns: Vec<u32>,
    pub read: Read<E>,
}

/// Everything below one root.
pub struct Mib<E> {
    pub root: Vec<u32>,
    pub parts: Vec<Part<E>>,
}

impl<E> Mib<E> {
    pub fn new(root: &[u32]) -> Mib<E> {
        Mib { root: root.into(), parts: vec![] }
    }

    pub fn part(mut self, at: &[u32], columns: impl IntoIterator<Item = u32>, read: impl Fn(&mut E, Ms) -> Rows + Send + Sync + 'static) -> Mib<E> {
        self.parts.push(Part { at: at.into(), columns: columns.into_iter().collect(), read: Arc::new(read) });
        self
    }
}

/// The row of scalars numbered from 1.
pub fn scalars(v: impl IntoIterator<Item = Value>) -> Rows {
    [(vec![0], numbered(1, v))].into()
}

/// Columns in a row, from `first`.
pub fn numbered(first: u32, v: impl IntoIterator<Item = Value>) -> Vec<(u32, Value)> {
    (first..).zip(v).collect()
}

/// Where the engine is, if it runs.
pub type Slot<E> = Arc<Mutex<Option<Handle<E>>>>;

struct Cached<E: Engine> {
    engine: Slot<E>,
    columns: Vec<u32>,
    read: Read<E>,
    copy: Mutex<Option<(Instant, Arc<Rows>)>>,
}

impl<E: Engine> Cached<E> {
    fn rows(&self) -> Arc<Rows> {
        let mut copy = self.copy.lock().unwrap_or_else(PoisonError::into_inner);
        let start = Instant::now();
        if let Some((until, r)) = &*copy {
            if *until > start {
                return r.clone();
            }
        }
        // Free the old one first.
        *copy = None;
        let engine = self.engine.lock().unwrap_or_else(PoisonError::into_inner).clone();
        let read = self.read.clone();
        let rows = engine.and_then(|h| h.call(move |e, now| read(e, now)).ok()).unwrap_or_default();
        let rows = Arc::new(rows);
        // Reading may take the engine at most a twentieth of its time.
        let keep = (start.elapsed() * 20).clamp(Duration::from_secs(1), Duration::from_secs(60));
        *copy = Some((start + keep, rows.clone()));
        rows
    }
}

impl<E: Engine> snmp::Table for Cached<E> {
    fn columns(&self) -> &[u32] {
        &self.columns
    }
    fn next(&self, after: Option<&[u32]>) -> Option<Vec<u32>> {
        use std::ops::Bound::*;
        let from = after.map_or(Unbounded, Excluded);
        self.rows().range::<[u32], _>((from, Unbounded)).next().map(|r| r.0.clone())
    }
    fn value(&self, index: &[u32], column: u32) -> Option<Value> {
        self.rows().get(index)?.iter().find(|c| c.0 == column).map(|c| c.1.clone())
    }
}

/// For the host.
pub fn serve<E: Engine>(mibs: Vec<Mib<E>>, engine: &Slot<E>) -> Option<Arc<dyn snmp::Mib>> {
    if mibs.is_empty() {
        return None;
    }
    let all = mibs.into_iter().map(|m| {
        let mut o = Objects::new(&m.root);
        for p in m.parts {
            o.table(&p.at, Cached { engine: engine.clone(), columns: p.columns, read: p.read, copy: Mutex::new(None) });
        }
        o
    });
    Some(Arc::new(all.collect::<Vec<_>>()))
}

/// All objects of an engine, for tests.
pub fn dump<E>(m: &Mib<E>, e: &mut E, now: Ms) -> BTreeMap<Vec<u32>, Value> {
    let mut out = BTreeMap::new();
    for p in &m.parts {
        for (index, row) in (p.read)(e, now) {
            for (c, v) in row {
                assert!(p.columns.contains(&c), "column {c} of {:?} is not declared", p.at);
                assert!(out.insert([&p.at[..], &[c], &index].concat(), v).is_none());
            }
        }
    }
    out
}

pub fn bytes(b: &[u8]) -> Value {
    Value::OctetString(b.into())
}
/// A number that the MIB calls INTEGER.
pub fn int(n: impl TryInto<i32>) -> Value {
    Value::Integer(n.try_into().unwrap_or(i32::MAX))
}
pub fn gauge(n: impl TryInto<u32>) -> Value {
    Value::Gauge32(n.try_into().unwrap_or(u32::MAX))
}
/// Counters start again when they are full.
pub fn counter(n: impl Into<u64>) -> Value {
    Value::Counter32(n.into() as u32)
}
pub fn ip(a: u32) -> Value {
    Value::IpAddress(a.to_be_bytes())
}
/// The numbers of an address in an index.
pub fn octets(a: u32) -> [u32; 4] {
    a.to_be_bytes().map(u32::from)
}
