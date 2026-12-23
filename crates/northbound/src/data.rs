//! Data as a plain tree, without the C library, which is only asked to read, write
//! and check it.

use crate::schema::{self, Kind};
use std::collections::HashMap;
use yang5::data::{Data, DataFormat, DataImplicitFlags, DataNodeRef, DataParserFlags, DataPrinterFlags, DataTree, DataValidationFlags};
use yang5::schema::SchemaNodeKind;

pub type Tree = DataTree<'static>;

/// One node. The name includes the module.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Node {
    pub name: String,
    /// What distinguishes this from others of the same name: the keys or the value.
    pub key: String,
    pub value: Option<String>,
    pub kids: Vec<Node>,
    index: HashMap<(String, String), usize>,
}

/// Values of keys, in the order of the schema, as one string.
pub fn join(keys: &[impl AsRef<str>]) -> String {
    keys.iter().map(|k| k.as_ref()).collect::<Vec<_>>().join("\0")
}

impl Node {
    pub fn get(&self, name: &str, key: &str) -> Option<&Node> {
        // Without building the strings, small nodes would be faster by looking at each.
        if self.kids.len() < 8 {
            return self.kids.iter().find(|k| k.name == name && k.key == key);
        }
        self.index.get(&(name.to_string(), key.to_string())).map(|i| &self.kids[*i])
    }

    pub fn value_of(&self, name: &str) -> Option<&str> {
        self.get(name, "")?.value.as_deref()
    }

    pub fn put(&mut self, name: &str, key: &str) -> &mut Node {
        let k = (name.to_string(), key.to_string());
        let i = match self.index.get(&k) {
            Some(i) => *i,
            None => {
                self.index.insert(k, self.kids.len());
                self.kids.push(Node { name: name.into(), key: key.into(), ..Default::default() });
                self.kids.len() - 1
            }
        };
        &mut self.kids[i]
    }

    /// The instance of a list, with its keys.
    pub fn put_list(&mut self, s: &schema::Node, keys: &[String]) -> &mut Node {
        let n = self.put(&s.name, &join(keys));
        if n.kids.is_empty() {
            for (k, v) in s.keys.iter().zip(keys) {
                n.put(k, "").value = Some(v.clone());
            }
        }
        n
    }

    pub fn put_leaf(&mut self, s: &schema::Node, v: &str) {
        match s.kind {
            Kind::LeafList => self.put(&s.name, v).value = Some(v.into()),
            _ => self.put(&s.name, "").value = Some(v.into()),
        }
    }

    pub fn remove(&mut self, name: &str, key: &str) -> Option<Node> {
        let i = self.index.remove(&(name.to_string(), key.to_string()))?;
        self.index.values_mut().filter(|x| **x > i).for_each(|x| *x -= 1);
        Some(self.kids.remove(i))
    }

    /// Put a whole node in, instead of one that is there.
    pub fn adopt(&mut self, n: Node) -> &mut Node {
        let at = self.put(&n.name, &n.key);
        *at = n;
        at
    }

    /// Everything of another tree over this one.
    pub fn merge(&mut self, other: &Node) {
        for k in &other.kids {
            let at = self.put(&k.name, &k.key);
            if k.value.is_some() {
                at.value.clone_from(&k.value);
            }
            at.merge(k);
        }
    }

    /// With the defaults of what is not given.
    pub fn read_all(t: &Tree) -> Node {
        let mut root = Node::default();
        if let Some(first) = t.reference() {
            for n in first.inclusive_siblings() {
                read(&n, &mut root, true);
            }
        }
        root
    }

    /// Leave out what is as by default.
    pub fn trim(&mut self) {
        trim(self, &schema::get().root);
    }

    /// Only what can be configured.
    pub fn only_config(&mut self) {
        only_config(self, &schema::get().root);
    }

    fn keep(&mut self, f: impl Fn(&Node) -> bool) {
        if !self.kids.iter().all(&f) {
            let kids = std::mem::take(&mut self.kids);
            self.index.clear();
            kids.into_iter().filter(|k| f(k)).for_each(|k| {
                self.adopt(k);
            });
        }
    }

    /// What was given explicitly in a tree of libyang's.
    pub fn read(t: &Tree) -> Node {
        let mut root = Node::default();
        if let Some(first) = t.reference() {
            for n in first.inclusive_siblings() {
                read(&n, &mut root, false);
            }
        }
        root
    }

    /// As a tree of libyang's; what does not fit is told.
    pub fn write(&self) -> (Tree, Vec<String>) {
        let s = schema::get();
        let mut t = Tree::new(s.context);
        let mut bad = vec![];
        for k in &self.kids {
            let Some(d) = s.root.kid(&k.name) else {
                bad.push(k.name.clone());
                continue;
            };
            match t.new_path(&format!("/{}", k.name), k.value.as_deref(), false) {
                Ok(Some(mut n)) => write(k, d, &mut n, &mut bad),
                Ok(None) => {
                    if let Ok(mut n) = t.find_path(&format!("/{}", k.name)) {
                        write(k, d, &mut n, &mut bad);
                    }
                }
                Err(e) => bad.push(format!("{}: {e}", k.name)),
            }
        }
        (t, bad)
    }
}

pub fn read(n: &DataNodeRef, to: &mut Node, all: bool) {
    if n.is_implicit() && !all {
        return;
    }
    let s = n.schema();
    let name = format!("{}:{}", s.module().name(), s.name());
    match s.kind() {
        SchemaNodeKind::Leaf => to.put(&name, "").value = Some(n.value_canonical().unwrap_or_default()),
        SchemaNodeKind::LeafList => {
            let v = n.value_canonical().unwrap_or_default();
            to.put(&name, &v).value = Some(v.clone());
        }
        SchemaNodeKind::List | SchemaNodeKind::Container => {
            let i = to.put(&name, &identity(n).1);
            n.children().for_each(|c| read(&c, i, all));
        }
        _ => {}
    }
}

fn trim(n: &mut Node, s: &schema::Node) {
    n.keep(|k| s.is_key(&k.name) || s.kid(&k.name).is_none_or(|d| d.kind != Kind::Leaf || d.default.is_none() || k.value != d.default));
    n.kids.iter_mut().for_each(|k| if let Some(d) = s.kid(&k.name) { trim(k, d) });
}

fn only_config(n: &mut Node, s: &schema::Node) {
    n.keep(|k| s.kid(&k.name).is_some_and(|d| d.config));
    n.kids.iter_mut().for_each(|k| if let Some(d) = s.kid(&k.name) { only_config(k, d) });
}

fn write(n: &Node, s: &schema::Node, to: &mut DataNodeRef<'_>, bad: &mut Vec<String>) {
    for k in &n.kids {
        if s.is_key(&k.name) {
            continue;
        }
        let Some(d) = s.kid(&k.name) else {
            bad.push(format!("{} in {}", k.name, s.name));
            continue;
        };
        let r = match d.kind {
            Kind::Leaf | Kind::LeafList => to.new_term(Some(&d.module), d.bare(), k.value.as_deref(), false).map(|_| None),
            Kind::List if d.keys.is_empty() => to.new_list2(Some(&d.module), d.bare(), &[] as &[&str]).map(Some),
            Kind::List => to.new_list2(Some(&d.module), d.bare(), &k.key.split('\0').collect::<Vec<_>>()).map(Some),
            _ => to.new_inner(Some(&d.module), d.bare()).map(Some),
        };
        match r {
            Ok(Some(mut c)) => write(k, d, &mut c, bad),
            Ok(None) => {}
            Err(e) => bad.push(format!("{}/{} '{}': {e}", to.path(), k.name, k.value.as_deref().unwrap_or(&k.key))),
        }
    }
}

/// Which nodes only one of two trees has, or has with another value. A list entry with
/// nothing but its keys counts as nothing, and so does a container without a meaning.
pub fn differences(a: &Node, b: &Node) -> Vec<String> {
    let mut v = vec![];
    differ(a, b, &schema::get().root, "", &mut v);
    v
}

fn path(at: &str, n: &Node, s: &schema::Node) -> String {
    let mut p = format!("{at}/{}", n.name);
    if s.kind == Kind::List {
        for (k, v) in s.keys.iter().zip(n.key.split('\0')) {
            p += &format!("[{}='{v}']", k.split_once(':').map_or(&**k, |x| x.1));
        }
    }
    p
}

/// Whether the node says anything beyond the defaults.
fn counts(n: &Node, s: &schema::Node) -> bool {
    match s.kind {
        Kind::Leaf => n.value != s.default,
        Kind::LeafList | Kind::Presence => true,
        Kind::List | Kind::Container => n.kids.iter().any(|k| !s.is_key(&k.name) && s.kid(&k.name).is_some_and(|d| counts(k, d))),
    }
}

fn differ(a: &Node, b: &Node, s: &schema::Node, at: &str, out: &mut Vec<String>) {
    for (x, y, swapped) in [(a, b, false), (b, a, true)] {
        for k in &x.kids {
            let Some(d) = s.kid(&k.name) else { continue };
            match y.get(&k.name, &k.key) {
                None if counts(k, d) => out.push(path(at, k, d)),
                None => {}
                Some(_) if swapped => {}
                Some(o) if d.kind == Kind::Leaf => {
                    if k.value != o.value {
                        out.push(format!("{}: '{}' and '{}'", path(at, k, d), k.value.as_deref().unwrap_or(""), o.value.as_deref().unwrap_or("")));
                    }
                }
                Some(o) => differ(k, o, d, &path(at, k, d), out),
            }
        }
    }
}

/// With the defaults of the configuration.
pub fn with_defaults(n: &Node) -> Result<Node, String> {
    let (mut t, _) = n.write();
    t.add_implicit(DataImplicitFlags::NO_STATE).map_err(|e| describe(&e))?;
    Ok(Node::read_all(&t))
}

pub fn print(n: &Node, f: DataFormat) -> String {
    let flags = DataPrinterFlags::WITH_SIBLINGS | DataPrinterFlags::SHRINK | DataPrinterFlags::WD_EXPLICIT;
    n.write().0.print_string(f, flags).unwrap_or_default()
}

/// The nodes that an expression selects, each with what is below it and with the
/// nodes above it.
pub fn select(n: &Node, x: &str) -> Result<Node, String> {
    let (t, _) = n.write();
    let mut out = Node::default();
    if t.reference().is_none() {
        return Ok(out);
    }
    for hit in t.find_xpath(x).map_err(|e| describe(&e))? {
        let mut way: Vec<_> = hit.ancestors().collect();
        way.reverse();
        let mut to = &mut out;
        for a in way {
            let (name, key) = identity(&a);
            to = to.put(&name, &key);
            for k in a.list_keys() {
                read(&k, to, true);
            }
        }
        read(&hit, to, true);
    }
    Ok(out)
}

/// Name and key of an instance of a container or a list.
fn identity(n: &DataNodeRef) -> (String, String) {
    let s = n.schema();
    let keys: Vec<String> = n.list_keys().map(|k| k.value_canonical().unwrap_or_default()).collect();
    // Those without keys are told apart by their place, which is `[N]`.
    let key = match s.kind() {
        SchemaNodeKind::List if keys.is_empty() => n.path().rsplit('[').next().map_or(String::new(), |p| format!("[{p}")),
        _ => join(&keys),
    };
    (format!("{}:{}", s.module().name(), s.name()), key)
}

/// Read data in a format, without any check of what it means.
pub fn parse(text: &str, f: DataFormat) -> Result<Tree, String> {
    let flags = DataParserFlags::STRICT | DataParserFlags::NO_VALIDATION | DataParserFlags::NO_STATE;
    Tree::parse_string(schema::get().context, text, f, flags, DataValidationFlags::empty()).map_err(|e| describe(&e))
}

pub fn describe(e: &yang5::Error) -> String {
    let m = e.msg.clone().unwrap_or_else(|| "libyang gives no reason".into());
    match &e.path {
        Some(p) => format!("{p}: {m}"),
        None => m,
    }
}
