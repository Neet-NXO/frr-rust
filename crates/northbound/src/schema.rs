//! The YANG modules, which are a part of the program.

use std::collections::HashMap;
use std::sync::OnceLock;
use yang5::context::{Context, ContextFlags};
use yang5::schema::{DataValueType, SchemaInputFormat, SchemaModule, SchemaNode, SchemaNodeKind};

macro_rules! modules {
    ($($name:literal)*) => { &[$(($name, include_str!(concat!("../yang/", $name, ".yang")))),*] };
}

/// Those with data, or with identities that data can have.
const IMPLEMENTED: &[(&str, &str)] = modules!["frr-interface" "frr-vrf" "frr-routing" "frr-staticd" "frr-zebra" "frr-filter" "frr-route-map" "frr-affinity-map" "frr-host" "ietf-syslog-types" "frr-logging" "ietf-key-chain" "frr-deviations-ietf-key-chain" "frr-bfdd" "frr-eigrpd" "frr-gmp" "frr-if-rmap" "frr-isisd" "frr-pathd" "frr-pim" "frr-pim-rp" "frr-pim-candidate" "frr-ripd" "frr-ripngd" "frr-vrrpd" "ietf-routing-types" "ietf-netconf-monitoring"];
/// Types and groupings.
const IMPORTED: &[(&str, &str)] = modules!["frr-nexthop" "frr-route-types" "ietf-srv6-types" "ietf-interfaces" "ietf-netconf-acm"];
/// As FRR enables them.
const FEATURES: &[(&str, &[&str])] = &[("ietf-key-chain", &["independent-send-accept-lifetime", "cleartext"])];

fn load() -> Result<Context, String> {
    let e = |e: yang5::Error| e.to_string();
    let mut c = Context::new(ContextFlags::NO_YANGLIBRARY).map_err(e)?;
    c.set_module_importer(|r| {
        let (_, text) = IMPLEMENTED.iter().chain(IMPORTED).find(|(n, _)| *n == r.module_name && r.submodule_name.is_none())?;
        Some((SchemaInputFormat::YANG, text.to_string()))
    });
    let list: Vec<(&str, Option<&str>, &[&str])> =
        IMPLEMENTED.iter().map(|(n, _)| (*n, None, FEATURES.iter().find(|f| f.0 == *n).map_or(&[][..], |f| f.1))).collect();
    c.load_modules(&list).map_err(e)?;
    Ok(c)
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Container,
    /// Its existence means something.
    Presence,
    List,
    Leaf,
    LeafList,
}

/// A node that data can have; choices are left out, since data does not show them.
pub struct Node {
    /// With the module: `frr-interface:lib`.
    pub name: String,
    pub module: SchemaModule<'static>,
    pub kind: Kind,
    pub config: bool,
    pub keys: Vec<String>,
    pub default: Option<String>,
    pub base: Option<DataValueType>,
    /// The choices that this belongs to, from the outside, and the case in each.
    pub cases: Vec<(String, String)>,
    raw: Option<SchemaNode<'static>>,
    pub kids: Vec<Node>,
    index: HashMap<String, usize>,
}

impl Node {
    pub fn bare(&self) -> &str {
        self.name.split_once(':').map_or(&self.name, |x| x.1)
    }
    /// By the full name.
    pub fn kid(&self, name: &str) -> Option<&Node> {
        self.index.get(name).map(|i| &self.kids[*i])
    }
    /// By the name with or without a module.
    pub fn find(&self, name: &str) -> Option<&Node> {
        if name.contains(':') { self.kid(name) } else { self.kids.iter().find(|k| k.bare() == name) }
    }
    pub fn is_key(&self, name: &str) -> bool {
        self.keys.iter().any(|k| k == name)
    }
    /// Whether the type allows the value.
    pub fn allows(&self, v: &str) -> bool {
        // libyang wants to know what a prefix means, which it cannot be told here.
        matches!(self.base, Some(DataValueType::IdentityRef | DataValueType::Union)) || self.raw.as_ref().is_none_or(|r| r.validate_value(v).is_ok())
    }
}

pub struct Schema {
    pub context: &'static Context,
    pub root: Node,
}

// SAFETY: the context is not changed after loading, and libyang allows any number of
// threads to read it.
unsafe impl Send for Schema {}
unsafe impl Sync for Schema {}

impl Schema {
    pub fn module_by_namespace(&self, ns: &str) -> Option<SchemaModule<'static>> {
        self.context.get_module_implemented_ns(ns)
    }
    /// The text of a module, as it is given to clients.
    pub fn source(name: &str) -> Option<&'static str> {
        IMPLEMENTED.iter().chain(IMPORTED).find(|m| m.0 == name).map(|m| m.1)
    }
    /// The modules with data, and those with types only.
    pub fn modules(&self) -> impl Iterator<Item = SchemaModule<'static>> {
        let context = self.context;
        IMPLEMENTED.iter().chain(IMPORTED).filter_map(move |m| context.get_module_latest(m.0))
    }
    pub fn features(name: &str) -> &'static [&'static str] {
        FEATURES.iter().find(|f| f.0 == name).map_or(&[], |f| f.1)
    }
}

/// Loaded once; this takes some megabytes.
pub fn get() -> &'static Schema {
    static S: OnceLock<Schema> = OnceLock::new();
    S.get_or_init(|| {
        let context: &'static Context = Box::leak(Box::new(load().expect("the YANG modules are built in")));
        let first = context.get_module_latest("frr-interface").expect("just loaded");
        let mut kids = vec![];
        for m in context.modules(true).filter(|m| m.is_implemented()) {
            collect(m.data(), &[], &mut kids);
        }
        let index = kids.iter().enumerate().map(|(i, k)| (k.name.clone(), i)).collect();
        let root = Node { name: String::new(), module: first, kind: Kind::Container, config: true, keys: vec![], default: None, base: None, cases: vec![], raw: None, kids, index };
        Schema { context, root }
    })
}

fn collect(it: impl Iterator<Item = SchemaNode<'static>>, cases: &[(String, String)], out: &mut Vec<Node>) {
    for n in it {
        let kind = match n.kind() {
            SchemaNodeKind::Container if n.is_np_container() => Kind::Container,
            SchemaNodeKind::Container => Kind::Presence,
            SchemaNodeKind::List => Kind::List,
            SchemaNodeKind::Leaf => Kind::Leaf,
            SchemaNodeKind::LeafList => Kind::LeafList,
            SchemaNodeKind::Choice => {
                for c in n.children() {
                    let here: Vec<_> = cases.iter().cloned().chain([(n.name().to_string(), c.name().to_string())]).collect();
                    collect(c.children(), &here, out);
                }
                continue;
            }
            _ => continue,
        };
        let module = n.module();
        let mut kids = vec![];
        collect(n.children(), &[], &mut kids);
        let index = kids.iter().enumerate().map(|(i, k): (usize, &Node)| (k.name.clone(), i)).collect();
        let name = format!("{}:{}", module.name(), n.name());
        let keys = kids.iter().filter(|k| k.raw.as_ref().is_some_and(|r| r.is_list_key())).map(|k| k.name.clone()).collect();
        let default = if kind == Kind::Leaf { n.default_value_canonical().ok().flatten() } else { None };
        out.push(Node { name, module, kind, config: n.is_config(), keys, default, base: n.leaf_type().map(|t| t.base_type()), cases: cases.to_vec(), kids, index, raw: Some(n) });
    }
}
