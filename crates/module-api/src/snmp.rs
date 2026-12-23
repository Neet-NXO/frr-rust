//! What a module shows to SNMP, and the notifications (traps) that it sends.
//!
//! A module returns its [`Mib`] from [`crate::Instance::mib`]. The host speaks AgentX
//! to the SNMP agent of the system. Everything is read-only.
//!
//! [`Objects`] does the work for most: it holds scalars and tables, answers
//! requests for one object, and finds the next one.
//!
//! ```
//! use module_api::snmp::*;
//! struct Neighbors;
//! impl Table for Neighbors {
//!     fn columns(&self) -> &[u32] { &[1, 2] }
//!     fn next(&self, after: Option<&[u32]>) -> Option<Vec<u32>> {
//!         let all = [vec![10, 0, 0, 1], vec![10, 0, 0, 2]];
//!         all.into_iter().find(|i| after.is_none_or(|a| i.as_slice() > a))
//!     }
//!     fn value(&self, index: &[u32], column: u32) -> Option<Value> {
//!         (index.len() == 4 && index[3] < 3).then(|| match column {
//!             1 => address(index),
//!             _ => Value::Integer(8),
//!         })
//!     }
//! }
//! let mut o = Objects::new(&[1, 3, 6, 1, 2, 1, 14]);
//! o.scalar(&[1, 1], || Some(Value::Gauge32(7)));
//! o.table(&[10, 1], Neighbors);
//! assert_eq!(o.get(&[1, 3, 6, 1, 2, 1, 14, 1, 1, 0]), Some(Value::Gauge32(7)));
//! let (oid, v) = o.next(&[1, 3, 6, 1, 2, 1, 14, 1, 1, 0]).unwrap();
//! assert_eq!((&oid[7..], v), (&[10, 1, 1, 10, 0, 0, 1][..], Value::IpAddress([10, 0, 0, 1])));
//! ```

use std::net::{IpAddr, Ipv4Addr};
use std::sync::OnceLock;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Value {
    Integer(i32),
    OctetString(Vec<u8>),
    ObjectId(Vec<u32>),
    IpAddress([u8; 4]),
    Counter32(u32),
    Gauge32(u32),
    /// Hundredths of a second.
    TimeTicks(u32),
    Counter64(u64),
}

impl From<Ipv4Addr> for Value {
    fn from(a: Ipv4Addr) -> Value {
        Value::IpAddress(a.octets())
    }
}
impl From<&str> for Value {
    fn from(s: &str) -> Value {
        Value::OctetString(s.into())
    }
}
impl From<i32> for Value {
    fn from(n: i32) -> Value {
        Value::Integer(n)
    }
}
/// TruthValue: true is 1, false is 2.
impl From<bool> for Value {
    fn from(b: bool) -> Value {
        Value::Integer(if b { 1 } else { 2 })
    }
}

/// The address in the first four numbers of an index.
pub fn address(index: &[u32]) -> Value {
    Value::IpAddress(std::array::from_fn(|i| index.get(i).copied().unwrap_or(0) as u8))
}

/// An address as part of an index, without its length.
pub fn index_of(a: IpAddr) -> Vec<u32> {
    match a {
        IpAddr::V4(a) => a.octets().map(u32::from).to_vec(),
        IpAddr::V6(a) => a.octets().map(u32::from).to_vec(),
    }
}

/// Read by one thread at a time, which may take a while but should not hold locks
/// that routing needs.
pub trait Mib: Send + Sync {
    /// The subtrees to register, for example `1.3.6.1.2.1.14`.
    fn roots(&self) -> Vec<Vec<u32>>;
    fn get(&self, oid: &[u32]) -> Option<Value>;
    /// The first object after `oid`.
    fn next(&self, oid: &[u32]) -> Option<(Vec<u32>, Value)>;
}

/// Rows with an index, in the order of the index.
pub trait Table: Send + Sync {
    /// Those that can be read, ascending.
    fn columns(&self) -> &[u32];
    /// Index of the first row, or of the first one after `after`, which need not exist.
    fn next(&self, after: Option<&[u32]>) -> Option<Vec<u32>>;
    /// `None`: no such row, or it has nothing in this column.
    fn value(&self, index: &[u32], column: u32) -> Option<Value>;
}

type Scalar = Box<dyn Fn() -> Option<Value> + Send + Sync>;
enum Object {
    Scalar(Scalar),
    Table(Box<dyn Table>),
}

/// Scalars and tables below one root.
pub struct Objects {
    root: Vec<u32>,
    /// By number.
    objects: Vec<(Vec<u32>, Object)>,
}

impl Objects {
    pub fn new(root: &[u32]) -> Objects {
        Objects { root: root.into(), objects: vec![] }
    }

    fn add(&mut self, at: &[u32], o: Object) {
        let i = self.objects.partition_point(|x| x.0.as_slice() < at);
        self.objects.insert(i, (at.into(), o));
    }

    /// `at` is relative to the root and without the final 0. `None`: not there now.
    pub fn scalar(&mut self, at: &[u32], f: impl Fn() -> Option<Value> + Send + Sync + 'static) {
        self.add(at, Object::Scalar(Box::new(f)));
    }

    /// `at` is that of the entry, one above the columns: `&[10, 1]` for `ospfNbrEntry`.
    pub fn table(&mut self, at: &[u32], t: impl Table + 'static) {
        self.add(at, Object::Table(Box::new(t)));
    }

    pub fn get(&self, oid: &[u32]) -> Option<Value> {
        let rel = oid.strip_prefix(self.root.as_slice())?;
        self.objects.iter().find_map(|(at, o)| match (o, rel.strip_prefix(at.as_slice())?) {
            (Object::Scalar(f), [0]) => f(),
            (Object::Table(t), [c, index @ ..]) if t.columns().contains(c) => t.value(index, *c),
            _ => None,
        })
    }

    pub fn next(&self, oid: &[u32]) -> Option<(Vec<u32>, Value)> {
        // What is before the root is before everything here, what is after it has no next.
        let rel = match oid.strip_prefix(self.root.as_slice()) {
            Some(r) => r,
            None if oid < self.root.as_slice() => &[],
            None => return None,
        };
        let full = |at: &[u32], rest: &[u32]| [&self.root, at, rest].concat();
        for (at, o) in &self.objects {
            // The part of the request that is below this object; `None`: it is before.
            let below = match rel.strip_prefix(at.as_slice()) {
                Some(r) => Some(r),
                None if rel < at.as_slice() => None,
                None => continue,
            };
            match o {
                Object::Scalar(f) => {
                    if below.is_none_or(<[u32]>::is_empty) {
                        if let Some(v) = f() {
                            return Some((full(at, &[0]), v));
                        }
                    }
                }
                Object::Table(t) => {
                    let (from, mut index) = match below {
                        Some([c, i @ ..]) => (*c, (!i.is_empty()).then(|| i.to_vec())),
                        _ => (0, None),
                    };
                    for c in t.columns().iter().filter(|c| **c >= from) {
                        // The rest of the column of the request; later ones from the top.
                        let mut i = if *c == from { index.take() } else { None };
                        while let Some(n) = t.next(i.as_deref()) {
                            if let Some(v) = t.value(&n, *c) {
                                return Some((full(at, &[&[*c], n.as_slice()].concat()), v));
                            }
                            i = Some(n);
                        }
                    }
                }
            }
        }
        None
    }
}

/// Several groups of objects as one.
impl Mib for Vec<Objects> {
    fn roots(&self) -> Vec<Vec<u32>> {
        self.iter().map(|o| o.root.clone()).collect()
    }
    fn get(&self, oid: &[u32]) -> Option<Value> {
        self.iter().find_map(|o| Objects::get(o, oid))
    }
    fn next(&self, oid: &[u32]) -> Option<(Vec<u32>, Value)> {
        self.iter().filter_map(|o| Objects::next(o, oid)).min_by(|a, b| a.0.cmp(&b.0))
    }
}

/// A notification.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Trap {
    /// `snmpTrapOID`, for example that of `ospfNbrStateChange`.
    pub oid: Vec<u32>,
    pub objects: Vec<(Vec<u32>, Value)>,
}

pub type TrapSink = Box<dyn Fn(Trap) + Send + Sync>;
static SINK: OnceLock<TrapSink> = OnceLock::new();

/// For the host. Only the first call has an effect.
pub fn set_trap_sink(s: TrapSink) {
    let _ = SINK.set(s);
}

/// Send a notification if somebody wants them. Does not block.
pub fn trap(t: Trap) {
    if let Some(s) = SINK.get() {
        s(t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct T(Vec<Vec<u32>>);
    impl Table for T {
        fn columns(&self) -> &[u32] {
            &[2, 3]
        }
        fn next(&self, after: Option<&[u32]>) -> Option<Vec<u32>> {
            self.0.iter().find(|i| after.is_none_or(|a| i.as_slice() > a)).cloned()
        }
        fn value(&self, index: &[u32], column: u32) -> Option<Value> {
            // The second row has nothing in column 3.
            self.0.iter().position(|i| i == index).filter(|n| (*n, column) != (1, 3)).map(|n| Value::Integer(n as i32 * 10 + column as i32))
        }
    }

    #[test]
    fn walk() {
        let mut o = Objects::new(&[1, 3, 9]);
        o.table(&[5, 1], T(vec![vec![1, 1], vec![1, 2], vec![7]]));
        o.scalar(&[1], || Some(true.into()));
        o.scalar(&[2], || None);
        o.scalar(&[6], || Some("x".into()));
        o.table(&[4, 1], T(vec![]));
        let m = vec![o, Objects::new(&[1, 4])];
        let mut at = vec![1];
        let mut seen = vec![];
        while let Some((o, v)) = m.next(&at) {
            assert!(o > at);
            assert_eq!(m.get(&o), Some(v));
            seen.push(o[3..].iter().map(u32::to_string).collect::<Vec<_>>().join("."));
            at = o;
        }
        assert_eq!(seen, ["1.0", "5.1.2.1.1", "5.1.2.1.2", "5.1.2.7", "5.1.3.1.1", "5.1.3.7", "6.0"]);
        // From places where nothing is.
        let n = |o: &[u32]| m.next(&[&[1, 3, 9], o].concat()).map(|x| x.0[3..].to_vec());
        assert_eq!(n(&[5]), Some(vec![5, 1, 2, 1, 1]));
        assert_eq!(n(&[5, 1, 2, 1]), Some(vec![5, 1, 2, 1, 1]));
        assert_eq!(n(&[5, 1, 2, 9]), Some(vec![5, 1, 3, 1, 1]));
        assert_eq!(n(&[5, 1, 9]), Some(vec![6, 0]));
        assert_eq!((n(&[6, 0]), m.get(&[1, 3, 9, 1]), m.get(&[1, 3, 9, 5, 1, 4, 7])), (None, None, None));
    }
}
