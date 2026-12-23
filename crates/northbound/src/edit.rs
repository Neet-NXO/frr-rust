//! Changes to data, as NETCONF and gRPC ask for them.

use crate::data::{join, Node};
use crate::schema::{self, Kind};
use yang5::schema::DataValueType;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Op {
    Merge,
    Replace,
    Create,
    Delete,
    Remove,
    /// Only what is below has an operation.
    None,
}

/// What to do with one node, from the top or in another one.
#[derive(Clone)]
pub struct Change {
    pub schema: &'static schema::Node,
    pub op: Op,
    /// Of a list, in the order of the schema.
    pub keys: Vec<String>,
    pub value: Option<String>,
    pub sub: Vec<Change>,
}

/// Why a change is not possible, in the words of RFC 6241.
#[derive(Clone, Debug, PartialEq)]
pub struct Refusal {
    pub tag: &'static str,
    pub path: String,
    pub message: String,
}

impl Refusal {
    pub fn new(tag: &'static str, path: &str, message: impl Into<String>) -> Refusal {
        Refusal { tag, path: path.into(), message: message.into() }
    }
}

/// In the form that libyang gives, so that keys of different spellings are found.
pub fn canonical(s: &schema::Node, v: &str) -> String {
    if s.base != Some(DataValueType::String) && s.base != Some(DataValueType::Union) {
        return v.trim().into();
    }
    let ip = |a: &str| a.contains(':').then(|| a.parse::<std::net::Ipv6Addr>().ok()).flatten().map(|a| a.to_string());
    match v.split_once('/') {
        Some((a, n)) if n.parse::<u8>().is_ok() => ip(a).map_or(v.into(), |a| format!("{a}/{n}")),
        _ => ip(v).unwrap_or_else(|| v.into()),
    }
}

impl Change {
    /// To add a node with all that is in it.
    fn add(n: &Node, s: &'static schema::Node) -> Change {
        let keys = if s.kind == Kind::List { n.key.split('\0').map(String::from).collect() } else { vec![] };
        let sub = n.kids.iter().filter(|k| !s.is_key(&k.name)).filter_map(|k| Some(Change::add(k, s.kid(&k.name)?))).collect();
        Change { schema: s, op: Op::Merge, keys, value: n.value.clone(), sub }
    }

    /// Do it to the children of `to`.
    pub fn apply(&self, to: &mut Node) -> Result<(), Refusal> {
        apply(self, to, &schema::get().root, "")
    }
}

/// All of `new` over `to`, where a choice that is made anew takes the place of the old one.
pub fn merge(new: &Node, to: &mut Node) -> Result<(), Refusal> {
    new.kids.iter().filter_map(|k| Some(Change::add(k, schema::get().root.kid(&k.name)?))).try_for_each(|c| c.apply(to))
}

fn path(at: &str, c: &Change) -> String {
    let keys: String = c.schema.keys.iter().zip(&c.keys).map(|(k, v)| format!("[{}='{v}']", k.split_once(':').map_or(&**k, |x| x.1))).collect();
    format!("{at}/{}{keys}", c.schema.name)
}

fn apply(c: &Change, to: &mut Node, parent: &schema::Node, at: &str) -> Result<(), Refusal> {
    let s = c.schema;
    let at = path(at, c);
    if !s.config {
        return Err(Refusal::new("invalid-value", &at, "this is state, not configuration"));
    }
    let key = match s.kind {
        Kind::List => join(&c.keys),
        Kind::LeafList => c.value.clone().unwrap_or_default(),
        _ => String::new(),
    };
    let there = to.get(&s.name, &key).is_some_and(|n| s.kind != Kind::Container || !n.kids.is_empty());
    match c.op {
        Op::Delete if !there => return Err(Refusal::new("data-missing", &at, "there is nothing to delete")),
        Op::Delete | Op::Remove => {
            to.remove(&s.name, &key);
            return Ok(());
        }
        Op::Create if there => return Err(Refusal::new("data-exists", &at, "this exists already")),
        Op::Replace => drop(to.remove(&s.name, &key)),
        Op::None if !there && s.kind != Kind::Container => {
            // Something has to be there only if something is to be done to it.
            fn idle(c: &Change) -> bool {
                matches!(c.op, Op::None | Op::Remove) && c.sub.iter().all(idle)
            }
            return if c.sub.iter().all(idle) { Ok(()) } else { Err(Refusal::new("data-missing", &at, "this does not exist")) };
        }
        _ => {}
    }
    if matches!(s.kind, Kind::Leaf | Kind::LeafList) {
        if c.op == Op::None {
            return Ok(());
        }
        let v = c.value.as_deref().unwrap_or("");
        if !s.allows(v) {
            return Err(Refusal::new("invalid-value", &at, format!("'{v}' is not allowed here")));
        }
        others(to, parent, s);
        to.put_leaf(s, v);
        return Ok(());
    }
    if c.op != Op::None {
        others(to, parent, s);
    }
    let n = if s.kind == Kind::List { to.put_list(s, &c.keys) } else { to.put(&s.name, "") };
    c.sub.iter().try_for_each(|x| apply(x, n, s, &at))?;
    if s.kind == Kind::Container && n.kids.is_empty() {
        to.remove(&s.name, &key);
    }
    Ok(())
}

/// Of a choice there can only be one case.
fn others(to: &mut Node, parent: &schema::Node, s: &schema::Node) {
    if s.cases.is_empty() {
        return;
    }
    let gone: Vec<(String, String)> = to
        .kids
        .iter()
        .filter(|k| parent.kid(&k.name).is_some_and(|d| d.cases.iter().zip(&s.cases).find(|(a, b)| a != b).is_some_and(|(a, b)| a.0 == b.0)))
        .map(|k| (k.name.clone(), k.key.clone()))
        .collect();
    gone.iter().for_each(|(n, k)| drop(to.remove(n, k)));
}

/// The change to one node that is given by a path such as
/// `/frr-interface:lib/interface[name='eth0']/description`.
pub fn at_path(p: &str, value: Option<&str>, op: Op) -> Result<Change, Refusal> {
    let bad = |m: &str| Refusal::new("invalid-value", p, m);
    let mut steps: Vec<(&'static schema::Node, Vec<String>)> = vec![];
    let mut s = p.trim_end_matches('/').strip_prefix('/').ok_or_else(|| bad("a path begins with /"))?;
    let mut at = &schema::get().root;
    let mut value = value.filter(|v| !v.is_empty()).map(String::from);
    loop {
        let e = s.find(['/', '[']).unwrap_or(s.len());
        // Without a module it is that of the node around it.
        let name = if s[..e].contains(':') || at.name.is_empty() { s[..e].to_string() } else { format!("{}:{}", at.module.name(), &s[..e]) };
        at = at.kid(&name).or_else(|| at.find(&s[..e])).ok_or_else(|| Refusal::new("unknown-element", p, format!("no {}", &s[..e])))?;
        s = &s[e..];
        let mut given = vec![];
        while let Some(r) = s.strip_prefix('[') {
            let (k, r) = r.split_once('=').ok_or_else(|| bad("expected: [KEY='VALUE']"))?;
            let q = r.chars().next().filter(|c| matches!(c, '\'' | '"')).ok_or_else(|| bad("a key without quotes"))?;
            let (v, r) = r[1..].split_once(q).ok_or_else(|| bad("a quote without end"))?;
            given.push((k.trim(), v));
            s = r.strip_prefix(']').ok_or_else(|| bad("no ]"))?;
        }
        if let (Kind::LeafList, [(".", v)]) = (at.kind, &given[..]) {
            value = Some(v.to_string());
            given.clear();
        }
        let mut keys = vec![];
        for k in &at.keys {
            let v = given.iter().find(|g| g.0 == k || k.ends_with(&format!(":{}", g.0))).ok_or_else(|| Refusal::new("missing-element", p, format!("no key {k}")))?;
            keys.push(canonical(at.kid(k).unwrap_or(at), v.1));
        }
        if given.len() != keys.len() {
            return Err(bad("something that is no key"));
        }
        steps.push((at, keys));
        match s.strip_prefix('/') {
            Some(r) => s = r,
            None if s.is_empty() => break,
            None => return Err(bad("expected: /")),
        }
    }
    let mut c: Option<Change> = None;
    for (schema, keys) in steps.into_iter().rev() {
        let outer = if matches!(op, Op::Delete | Op::Remove) { Op::None } else { Op::Merge };
        c = Some(match c {
            None => Change { schema, op, keys, value: value.take().map(|v| canonical(schema, &v)), sub: vec![] },
            Some(c) => Change { schema, op: outer, keys, value: None, sub: vec![c] },
        });
    }
    c.ok_or_else(|| bad("no path"))
}
