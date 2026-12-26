//! What a RIB hands over, in a form that can be compared.

use module_api::handover::{pair, time, In, Out, Record};
use serde::de::{Deserialize, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::ser::{Serialize, Serializer};
use serde_json::{json, Value as Json};
use std::collections::BTreeMap;
use std::os::fd::{AsFd, BorrowedFd};
use std::sync::Arc;
use std::time::Instant;

/// Any value of any structure.
#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Nil,
    Bool(bool),
    Int(i128),
    Float(f64),
    Str(String),
    Bytes(Vec<u8>),
    List(Vec<Value>),
    Map(Vec<(Value, Value)>),
}
use Value::*;

impl<'a> Deserialize<'a> for Value {
    fn deserialize<D: Deserializer<'a>>(d: D) -> Result<Value, D::Error> {
        struct V;
        impl<'a> Visitor<'a> for V {
            type Value = Value;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("anything")
            }
            fn visit_unit<E>(self) -> Result<Value, E> {
                Ok(Nil)
            }
            fn visit_bool<E>(self, b: bool) -> Result<Value, E> {
                Ok(Bool(b))
            }
            fn visit_u64<E>(self, n: u64) -> Result<Value, E> {
                Ok(Int(n.into()))
            }
            fn visit_i64<E>(self, n: i64) -> Result<Value, E> {
                Ok(Int(n.into()))
            }
            fn visit_f64<E>(self, n: f64) -> Result<Value, E> {
                Ok(Float(n))
            }
            fn visit_str<E>(self, s: &str) -> Result<Value, E> {
                Ok(Str(s.into()))
            }
            fn visit_bytes<E>(self, b: &[u8]) -> Result<Value, E> {
                Ok(Bytes(b.into()))
            }
            fn visit_seq<A: SeqAccess<'a>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_element()? {
                    v.push(x);
                }
                Ok(List(v))
            }
            fn visit_map<A: MapAccess<'a>>(self, mut a: A) -> Result<Value, A::Error> {
                let mut v = vec![];
                while let Some(x) = a.next_entry()? {
                    v.push(x);
                }
                Ok(Map(v))
            }
        }
        d.deserialize_any(V)
    }
}

impl Serialize for Value {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        match self {
            Nil => s.serialize_unit(),
            Bool(b) => s.serialize_bool(*b),
            Int(n) => if let Ok(n) = u64::try_from(*n) { s.serialize_u64(n) } else { s.serialize_i64(*n as i64) },
            Float(n) => s.serialize_f64(*n),
            Str(t) => s.serialize_str(t),
            Bytes(b) => s.serialize_bytes(b),
            List(v) => s.collect_seq(v),
            Map(v) => s.collect_map(v.iter().map(|(k, v)| (k, v))),
        }
    }
}

/// As text. An object `{"x": ..}` stands for bytes, and `{"": ..}` for a map with keys that are
/// no text.
impl From<&Value> for Json {
    fn from(v: &Value) -> Json {
        match v {
            Nil => Json::Null,
            Bool(b) => json!(b),
            Int(n) => if let Ok(n) = u64::try_from(*n) { json!(n) } else { json!(*n as i64) },
            Float(n) => json!(n),
            Str(s) => json!(s),
            Bytes(b) => json!({ "x": b.iter().map(|b| format!("{b:02x}")).collect::<String>() }),
            List(v) => v.iter().map(Json::from).collect(),
            Map(v) if v.iter().all(|(k, _)| matches!(k, Str(_))) => Json::Object(v.iter().map(|(k, v)| if let Str(k) = k { (k.clone(), v.into()) } else { unreachable!() }).collect()),
            Map(v) => json!({ "": v.iter().map(|(k, v)| json!([Json::from(k), Json::from(v)])).collect::<Json>() }),
        }
    }
}

impl From<&Json> for Value {
    fn from(v: &Json) -> Value {
        match v {
            Json::Null => Nil,
            Json::Bool(b) => Bool(*b),
            Json::Number(n) => n.as_i128().map_or_else(|| Float(n.as_f64().unwrap()), Int),
            Json::String(s) => Str(s.clone()),
            Json::Array(v) => List(v.iter().map(Value::from).collect()),
            Json::Object(m) => match m.iter().next() {
                Some((k, Json::String(x))) if k == "x" => Bytes((0..x.len()).step_by(2).map(|i| u8::from_str_radix(&x[i..i + 2], 16).unwrap()).collect()),
                Some((k, Json::Array(v))) if k.is_empty() => Map(v.iter().map(|e| ((&e[0]).into(), (&e[1]).into())).collect()),
                _ => Map(m.iter().map(|(k, v)| (Str(k.clone()), v.into())).collect()),
            },
        }
    }
}

impl Value {
    /// Sets are written in any order, so lists are taken for sets.
    fn sort(&mut self) {
        match self {
            List(v) => {
                v.iter_mut().for_each(Value::sort);
                v.sort_by_cached_key(Value::key);
            }
            Map(v) => {
                v.iter_mut().for_each(|(k, v)| {
                    k.sort();
                    v.sort();
                });
                v.sort_by_cached_key(|(k, _)| k.key());
            }
            _ => {}
        }
    }

    /// Points of time are not exactly the same after they have been written and read. They are
    /// the only numbers that are so large.
    fn key(&self) -> String {
        match self {
            Int(n) if *n > u32::MAX.into() => "time".into(),
            List(v) => v.iter().map(|x| x.key() + ",").collect(),
            Map(v) => v.iter().map(|(k, v)| k.key() + ":" + &v.key() + ",").collect(),
            _ => format!("{self:?}"),
        }
    }

    /// Without the fields that `o` does not have.
    fn only(&mut self, o: &Value) {
        match (self, o) {
            (List(a), List(b)) => a.iter_mut().zip(b).for_each(|(a, b)| a.only(b)),
            (Map(a), Map(b)) => {
                a.retain(|(k, _)| !matches!(k, Str(_)) || b.iter().any(|x| x.0 == *k));
                a.iter_mut().zip(b).for_each(|(a, b)| a.1.only(&b.1));
            }
            _ => {}
        }
    }

    /// A point of time in between.
    fn has_time(&self, from: i128, to: i128) -> bool {
        match self {
            Int(n) => from < *n && *n <= to,
            List(v) => v.iter().any(|v| v.has_time(from, to)),
            Map(v) => v.iter().any(|(_, v)| v.has_time(from, to)),
            _ => false,
        }
    }

    /// The first difference, and where it is.
    fn differs(&self, o: &Value, at: &str) -> Option<String> {
        match (self, o) {
            (Int(a), Int(b)) if (*a).min(*b) > u32::MAX.into() && (a - b).abs() < 100_000_000 => None,
            (List(a), List(b)) if a.len() == b.len() => a.iter().zip(b).find_map(|(a, b)| a.differs(b, at)),
            (List(a), List(b)) => {
                let (long, short, what) = if a.len() > b.len() { (a, b, "missing") } else { (b, a, "new") };
                let x = long.iter().find(|x| !short.iter().any(|y| x.differs(y, "").is_none()));
                Some(format!("{at}: {} instead of {}, {what}: {x:?}", b.len(), a.len()))
            }
            (Map(a), Map(b)) if a.len() == b.len() => a.iter().zip(b).find_map(|(a, b)| a.0.differs(&b.0, at).or_else(|| a.1.differs(&b.1, &format!("{at}.{}", a.0.key())))),
            _ if self == o => None,
            _ => Some(format!("{at}: {o:?} instead of {self:?}")),
        }
    }
}

/// The single ones of a record of them, as their order may change.
fn routes(record: &Value) -> Vec<Value> {
    let Map(m) = record else { panic!("{record:?}") };
    let field = |n: &str| &m.iter().find(|(k, _)| *k == Str(n.into())).unwrap().1;
    let Bytes(b) = field("routes") else { panic!("{record:?}") };
    let (mut v, mut at) = (vec![], &b[..]);
    while let [_, len, ..] = at {
        let head = 2 + len.div_ceil(8) as usize;
        let n = head + 2 + 4 * u16::from_le_bytes([at[head], at[head + 1]]) as usize;
        v.push(List(vec![field("vrf").clone(), field("ipv6").clone(), Bytes(at[..n].into())]));
        at = &at[n..];
    }
    v
}

/// Everything that has been written, and when that began.
#[derive(Clone)]
pub struct Written(Arc<Vec<(Record, Value)>>, i128);

fn now() -> i128 {
    time::to_duration(Instant::now()).as_nanos() as i128
}

impl Written {
    /// `export` writes, and says why not.
    pub fn new(export: impl FnOnce(&mut Out) -> Result<(), String>) -> (Written, Result<(), String>) {
        let (mut out, input) = pair(1).unwrap();
        let begun = now();
        let t = std::thread::spawn(move || {
            let mut i: In = input().unwrap();
            let mut all = vec![];
            while let Some(r) = i.next().unwrap() {
                let v = r.get().unwrap();
                all.push((r, v));
            }
            Written(Arc::new(all), begun)
        });
        let r = export(&mut out);
        out.finish().unwrap();
        (t.join().unwrap(), r)
    }

    /// To be read by a successor. `more`: something at the end that it cannot know.
    pub fn read(&self, more: bool) -> In {
        let (mut out, input) = pair(1).unwrap();
        let all = self.0.clone();
        std::thread::spawn(move || {
            // It may have stopped reading.
            let _ = all.iter().try_for_each(|(r, v)| out.put_with(r.kind(), v, &r.fds.iter().map(|f| f.as_fd()).collect::<Vec<_>>()));
            let _ = if more { out.put("something new", &1) } else { Ok(()) };
            let _ = out.finish();
        });
        input().unwrap()
    }

    /// Each record as a line: its kind, how many sockets it has, and what is in it. Those of the
    /// connections are left out.
    pub fn to_text(&self) -> String {
        self.0.iter().filter(|(r, _)| !["connection", "output"].contains(&r.kind())).map(|(r, v)| json!([r.kind(), r.fds.len(), Json::from(v)]).to_string() + "\n").collect()
    }
    /// `s` takes the place of all sockets.
    pub fn from_text(text: &str, s: BorrowedFd) -> Written {
        let mut all = text.lines().map(|l| serde_json::from_str::<(String, usize, Json)>(l).unwrap());
        let (w, r) = Written::new(|out| all.try_for_each(|(k, n, v)| out.put_with(&k, &Value::from(&v), &vec![s; n])).map_err(|e| e.to_string()));
        r.unwrap();
        w
    }

    /// Without the connections, which are not written by the RIB itself.
    fn by_kind(&self) -> BTreeMap<&str, Value> {
        let mut m = BTreeMap::new();
        for (r, v) in self.0.iter().filter(|(r, _)| !["connection", "output"].contains(&r.kind())) {
            let List(all) = m.entry(r.kind()).or_insert(List(vec![])) else { unreachable!() };
            match v {
                v if r.kind() == "routes" => all.extend(routes(v)),
                List(v) => all.extend(v.iter().cloned()),
                v => all.push(v.clone()),
            }
        }
        m.values_mut().for_each(Value::sort);
        m
    }

    /// Something is still to be written to the kernel, or sent. A successor does that at once.
    pub fn is_busy(&self) -> bool {
        let of = |v: &Value, n: &str| matches!(v, Map(m) if m.iter().any(|f| *f == (Str(n.into()), Bool(true))));
        self.0.iter().any(|(r, v)| match (r.kind(), v) {
            ("routes", v) => routes(v).iter().any(|r| matches!(r, List(r) if matches!(&r[2], Bytes(b) if b[0] & 1 != 0))),
            ("labels", List(v)) => v.iter().any(|l| of(l, "dirty")),
            // The kernel has refused it, and there is a pause before another try.
            ("rib", v) => of(v, "failed_groups"),
            // The first ones are sent soon after each other.
            ("advertising port", Map(m)) => m.iter().any(|f| matches!(f, (Str(n), Int(..=3)) if n == "count")),
            ("pbr", v) => of(v, "stale") || of(v, "unfinished"),
            (_, v) => of(v, "foreign_audit") || of(v, "filters_dirty"),
        })
    }

    /// The time of something has come since then, so it can be different now.
    pub fn was_due(&self) -> bool {
        let now = now();
        self.0.iter().any(|(_, v)| v.has_time(self.1, now))
    }

    /// The same, but only if something is missing. Another version may know more.
    pub fn missing(&self, o: &Written) -> Vec<String> {
        let (a, mut b) = (self.by_kind(), o.by_kind());
        a.iter().for_each(|(k, a)| if let Some(b) = b.get_mut(k) { b.only(a) });
        a.iter().filter_map(|(k, a)| a.differs(b.get(k).unwrap_or(&Nil), k)).collect()
    }

    /// What is not the same in another one that has been made of this one.
    pub fn differences(&self, o: &Written) -> Vec<String> {
        let (a, b) = (self.by_kind(), o.by_kind());
        let none = List(vec![]);
        let kinds: std::collections::BTreeSet<&str> = a.keys().chain(b.keys()).copied().collect();
        kinds.into_iter().filter_map(|k| a.get(k).unwrap_or(&none).differs(b.get(k).unwrap_or(&none), k)).collect()
    }
}
