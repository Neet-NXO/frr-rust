//! For tests of what an instance hands over to a new process: [`module_api::handover`].

use module_api::handover::{pair, In, Out};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde_json::Value;
use std::fmt::{self, Debug};
use std::os::fd::BorrowedFd;

/// Kind, value and number of descriptors.
pub type Records = Vec<(String, Value, usize)>;

/// What `write` writes.
pub fn records<E: Debug>(write: impl FnOnce(&mut Out) -> Result<(), E>) -> Records {
    let mut all = vec![];
    let mut i = handed(write);
    while let Some(r) = i.next().unwrap() {
        all.push((r.kind().to_string(), r.get::<Any>().unwrap().0, r.fds.len()));
    }
    all
}

/// The same, for a successor to read.
pub fn handed<E: Debug>(write: impl FnOnce(&mut Out) -> Result<(), E>) -> In {
    let (mut out, input) = pair(1).unwrap();
    // More than fits in the kernel can wait there.
    let (mut other, pieces) = out.detached();
    write(&mut other).unwrap();
    other.flush().unwrap();
    drop(other);
    std::thread::spawn(move || out.pass_on(pieces).and_then(|()| out.finish()));
    input().unwrap()
}

/// `file` has what the first version that hands something over has written, and is to be
/// understood for ever; with `GOLDEN=1` in the environment it is made from `now`. `again`
/// lets an instance adopt it and writes what that one hands over: the same, whatever has been
/// added since. In place of the descriptors there are copies of `fd`.
pub fn golden(file: &str, now: &Records, fd: BorrowedFd<'_>, again: impl FnOnce(&mut In) -> Records) {
    if std::env::var_os("GOLDEN").is_some() {
        let lines: Vec<String> = now.iter().map(|r| serde_json::to_string(r).unwrap()).collect();
        std::fs::write(file, format!("[\n{}\n]\n", lines.join(",\n"))).unwrap();
    }
    let first: Records = serde_json::from_str(&std::fs::read_to_string(file).unwrap()).unwrap();
    let mut i = handed(|to| first.iter().try_for_each(|(kind, v, n)| to.put_with(kind, v, &vec![fd; *n])));
    let new = again(&mut i);
    assert_eq!(new.len(), first.len(), "{first:#?}\n{new:#?}");
    for (a, b) in first.iter().zip(&new) {
        assert!((&a.0, a.2) == (&b.0, b.2) && within(&a.1, &b.1), "{a:#?}\n{b:#?}");
    }
}

fn within(a: &Value, b: &Value) -> bool {
    match (a, b) {
        (Value::Object(a), Value::Object(b)) => a.iter().all(|(k, v)| b.get(k).is_some_and(|w| within(v, w))),
        (Value::Array(a), Value::Array(b)) => a.len() == b.len() && a.iter().zip(b).all(|(v, w)| within(v, w)),
        _ => a == b,
    }
}

/// With byte strings as lists.
struct Any(Value);

impl<'a> Deserialize<'a> for Any {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Any, D::Error> {
        d.deserialize_any(Anything)
    }
}

struct Anything;

impl<'a> Visitor<'a> for Anything {
    type Value = Any;
    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a value")
    }
    fn visit_bool<E>(self, v: bool) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_i64<E>(self, v: i64) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_u64<E>(self, v: u64) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_f64<E>(self, v: f64) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_str<E>(self, v: &str) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_bytes<E>(self, v: &[u8]) -> Result<Any, E> {
        Ok(Any(v.into()))
    }
    fn visit_unit<E>(self) -> Result<Any, E> {
        Ok(Any(Value::Null))
    }
    fn visit_none<E>(self) -> Result<Any, E> {
        Ok(Any(Value::Null))
    }
    fn visit_seq<A: SeqAccess<'a>>(self, mut a: A) -> Result<Any, A::Error> {
        let mut v = vec![];
        while let Some(Any(x)) = a.next_element()? {
            v.push(x);
        }
        Ok(Any(v.into()))
    }
    fn visit_map<A: MapAccess<'a>>(self, mut a: A) -> Result<Any, A::Error> {
        let mut m = serde_json::Map::new();
        while let Some((k, Any(x))) = a.next_entry()? {
            m.insert(k, x);
        }
        Ok(Any(m.into()))
    }
}
