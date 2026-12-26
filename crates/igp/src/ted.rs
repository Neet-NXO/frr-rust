//! The traffic engineering database of a protocol: offered to others, and shown.

use crate::te::g;
use rib_api::{mask4, Prefix};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::Arc;
use ted_api::*;

/// Offers what the engines find out, for as long as it exists.
pub struct Publisher {
    db: Database,
    provide: Box<dyn Fn() -> module_api::Subscription + Send>,
    service: Option<module_api::Subscription>,
}

impl Publisher {
    /// `wanted` as for [`Database::new`]: it may only pass the message on.
    pub fn new<const P: usize>(services: &module_api::Services, wanted: impl Fn(bool) + Send + Sync + 'static) -> Publisher {
        let mut p = Publisher::later::<P>(services, wanted);
        p.offer();
        p
    }

    /// For a process that is to replace another one, which offers it until then.
    pub fn later<const P: usize>(services: &module_api::Services, wanted: impl Fn(bool) + Send + Sync + 'static) -> Publisher {
        let db = Database::new(wanted);
        let (s, p) = (services.clone(), Arc::new(Provider::<P>(Arc::new(db.clone()))));
        Publisher { db, provide: Box::new(move || s.provide(p.clone())), service: None }
    }

    /// From now on.
    pub fn offer(&mut self) {
        if self.service.is_none() {
            self.service = Some((self.provide)());
        }
    }

    /// `None`: there is nothing any more.
    pub fn publish(&self, o: Origin, t: Option<Topology>) {
        match t {
            Some(t) => self.db.publish(o, t),
            None => self.db.withdraw(&o),
        }
    }

    pub fn is_wanted(&self) -> bool {
        self.db.is_wanted()
    }
}

// ---- show ... mpls-te database ----

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum EdgeId {
    V4(IpAddr),
    V6(IpAddr),
    Number(u64),
}

/// How it is found: by the first address on one side, or by the numbers of both.
fn edge_id(addrs: &[IpAddr], here: u32, there: u32) -> Option<EdgeId> {
    if let Some(a) = addrs.iter().find(|a| a.is_ipv4()) {
        return Some(EdgeId::V4(*a));
    }
    if let Some(a) = addrs.first() {
        return Some(EdgeId::V6(*a));
    }
    (here != 0).then_some(EdgeId::Number(here as u64 | (there as u64) << 32))
}

impl std::fmt::Display for EdgeId {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            EdgeId::V4(a) | EdgeId::V6(a) => write!(f, "{a}"),
            EdgeId::Number(n) => write!(f, "{n}"),
        }
    }
}

fn number(n: &NodeId) -> u64 {
    match n {
        NodeId::Isis { system, .. } => system.iter().fold(0, |k, b| k << 8 | *b as u64),
        NodeId::Ospf { router, .. } | NodeId::Ospf6 { router, .. } => u32::from(*router) as u64,
    }
}

fn node_text(n: &NodeId) -> String {
    let t = n.to_string();
    if matches!(n, NodeId::Isis { .. }) { t[..14].into() } else { t }
}

/// A protocol's database as one, with the origin of each record.
#[derive(Default)]
struct All<'a> {
    nodes: BTreeMap<u64, (&'a str, &'a NodeId, &'a Node)>,
    edges: BTreeMap<EdgeId, (&'a str, &'a LinkKey, &'a Link)>,
    /// By prefix, but with the address of the interface in it.
    subnets: BTreeMap<(IpAddr, u8), (&'a str, &'a PrefixKey, &'a Reach)>,
}

/// What is chosen by the arguments of the command.
#[derive(Default)]
pub struct Request<'a> {
    pub name: &'a str,
    pub detail: bool,
    pub json: bool,
    /// What kind of router it is, if the protocol tells.
    pub kinds: BTreeMap<NodeId, &'static str>,
}

fn addrs(v: &[IpAddr], v6: bool) -> Option<&IpAddr> {
    v.iter().find(|a| a.is_ipv6() == v6)
}

impl<'a> All<'a> {
    fn new(parts: &'a [(&'static str, Topology)]) -> All<'a> {
        let mut m = All::default();
        for (origin, t) in parts {
            for (k, n) in t.nodes.iter().filter(|(k, _)| !k.is_network()) {
                // Areas may know different things of a router.
                let poor = |o: &Node| o.srgb.is_empty() && !n.srgb.is_empty();
                if m.nodes.get(&number(k)).is_none_or(|o| poor(o.2)) {
                    m.nodes.insert(number(k), (origin, k, n));
                }
            }
            for (k, l) in t.links.iter().filter(|(k, _)| !k.from.is_network()) {
                if let Some(id) = edge_id(&l.local, k.local_id, k.remote_id) {
                    m.edges.insert(id, (origin, k, l));
                }
            }
            for (k, r) in t.prefixes.iter().filter(|(k, _)| !k.node.is_network()) {
                let ours = t.links_from(k.node).flat_map(|(_, l)| &l.local).find(|a| k.prefix.contains(**a));
                let addr = ours.copied().unwrap_or(k.prefix.addr());
                m.subnets.insert((addr, k.prefix.len()), (origin, k, r));
            }
        }
        m
    }

    /// The router at the other end, if it has told of the same link.
    fn destination(&self, k: &LinkKey, l: &Link) -> Option<&NodeId> {
        self.edges.get(&edge_id(&l.remote, k.remote_id, k.local_id)?).map(|e| &e.1.from)
    }

    fn name(&self, n: &NodeId) -> (String, String) {
        let Some((_, _, x)) = self.nodes.get(&number(n)) else { return (String::new(), "0.0.0.0".into()) };
        let ospf = matches!(n, NodeId::Ospf { .. });
        let name = x.name.clone().unwrap_or_else(|| if ospf { node_text(n) } else { String::new() });
        let rid = if ospf { node_text(n) } else { x.router_v4.map_or("0.0.0.0".into(), |a| a.to_string()) };
        (name, rid)
    }

    fn out(&self, n: u64) -> impl Iterator<Item = &(&'a str, &'a LinkKey, &'a Link)> {
        self.edges.values().filter(move |e| number(&e.1.from) == n)
    }

    fn into(&self, n: u64) -> impl Iterator<Item = &(&'a str, &'a LinkKey, &'a Link)> {
        self.edges.values().filter(move |e| self.destination(e.1, e.2).is_some_and(|d| number(d) == n))
    }

    fn vertex(&self, o: &mut String, id: u64, q: &Request) {
        let Some((origin, k, n)) = self.nodes.get(&id) else { return };
        let (name, rid) = self.name(k);
        let _ = writeln!(o, "  Vertex ({id}): {name}\tRouter Id: {rid}\tOrigin: {origin}\tStatus: Sync");
        let subnets: Vec<_> = self.subnets.iter().filter(|s| number(&s.1 .1.node) == id).map(|s| s.0).collect();
        if !q.detail {
            let _ = writeln!(o, "\t{} Outgoing Edges, {} Incoming Edges, {} Subnets\n", self.out(id).count(), self.into(id).count(), subnets.len());
            return;
        }
        if let Some(t) = q.kinds.get(k) {
            let _ = writeln!(o, "    Type: {t}");
        }
        if let Some(a) = n.areas.first() {
            let _ = writeln!(o, "    IS-IS Area ID: {}", area(a));
        }
        if let Some(b) = n.srgb.first() {
            let range = |b: &LabelRange| format!("[{}/{}]", b.start, (b.start + b.size).wrapping_sub(1));
            let _ = write!(o, "    Segment Routing Capabilities:\n        SRGB: {}", range(b));
            n.srlb.first().iter().for_each(|b| o.push_str(&format!("\tSRLB: {}", range(b))));
            o.push_str("\tAlgo: ");
            n.algorithms.iter().take(2).for_each(|a| o.push_str(if *a == 0 { "SPF " } else { "S-SPF " }));
            n.msd.iter().filter(|m| m.0 == 1).for_each(|m| o.push_str(&format!("\tMSD: {}", m.1)));
            o.push('\n');
        }
        let mut ends = |what: &str, word: &str, list: Vec<(Option<NodeId>, &Link)>| {
            let _ = writeln!(o, "    {what} Edges: {}", list.len());
            for (n, l) in list {
                let (name, rid) = n.map_or(("-".into(), "0.0.0.0".into()), |n| self.name(&n));
                let _ = write!(o, "      {word}:\t{name}{}({rid})", if n.is_none() { " " } else { "" });
                let v6 = addrs(&l.local, false).is_none();
                if let Some(a) = addrs(&l.local, v6) {
                    let none = if v6 { "::" } else { "0.0.0.0" };
                    let _ = write!(o, "\tLocal:  {a}\tRemote: {}", addrs(&l.remote, v6).map_or(none.to_string(), |a| a.to_string()));
                }
                o.push('\n');
            }
        };
        ends("Outgoing", "To", self.out(id).map(|(_, k, l)| (self.destination(k, l).copied(), *l)).collect());
        ends("Incoming", "From", self.into(id).map(|(_, k, l)| (Some(k.from), *l)).collect());
        let _ = writeln!(o, "    Subnets: {}", subnets.len());
        for (a, len) in subnets {
            let _ = writeln!(o, "      Prefix:\t{a}/{len}");
        }
        o.push('\n');
    }

    fn vertex_json(&self, id: u64, q: &Request) -> Value {
        let Some((origin, k, n)) = self.nodes.get(&id) else { return Value::Null };
        let (name, rid) = self.name(k);
        let mut j = json!({"vertex-id": id, "status": "Sync", "origin": origin});
        if !name.is_empty() && name != rid {
            j["name"] = json!(name);
        }
        if rid != "0.0.0.0" {
            j["router-id"] = json!(rid);
        }
        if let Some(a) = n.router_v6 {
            j["router-id-v6"] = json!(a.to_string());
        }
        if let Some(t) = q.kinds.get(k) {
            j["vertex-type"] = json!(t);
        }
        if let Some(b) = n.srgb.first() {
            let algos: Vec<Value> = n.algorithms.iter().take(2).enumerate().map(|(i, a)| json!({(i.to_string()): if *a == 0 { "SPF" } else { "S-SPF" }})).collect();
            let mut s = json!({"srgb-size": b.size, "srgb-lower": b.start, "algorithms": algos});
            if let Some(b) = n.srlb.first() {
                s["srlb-size"] = json!(b.size);
                s["srlb-lower"] = json!(b.start);
            }
            if let Some(m) = n.msd.iter().find(|m| m.0 == 1) {
                s["msd"] = json!(m.1);
            }
            j["segment-routing"] = s;
        }
        if let Some(a) = n.areas.first() {
            j["isis-area-id"] = json!(area(a));
        }
        j
    }

    fn edge(&self, o: &mut String, id: EdgeId, q: &Request) {
        let Some((origin, k, l)) = self.edges.get(&id) else { return };
        let _ = write!(o, "  Edge ({id}): ");
        let _ = match l.local.iter().find(|a| a.is_ipv4()).or(l.local.first()) {
            Some(a) => write!(o, "{a}"),
            None => write!(o, "{}/{}", k.local_id, k.remote_id),
        };
        let _ = writeln!(o, "\tAdv. Vertex: {}\tMetric: {}\tStatus: Sync", node_text(&k.from), l.metric);
        if q.detail {
            let _ = writeln!(o, "    Origin: {origin}");
            for a in attributes(k, l) {
                let _ = match a {
                    Attr::Plain(what, _, v, unit) => writeln!(o, "    {what}: {}{unit}", v.as_str().map_or_else(|| v.to_string(), str::to_string)),
                    Attr::Bandwidth(what, _, b) => writeln!(o, "    {what}: {} (Bytes/s)", g(b.bytes())),
                    Attr::Delays(a, b) => writeln!(o, "    Min/Max Link Delay: {a}/{b} (micro-sec)"),
                    Attr::Groups(v) => {
                        let words: Vec<String> = v.iter().rev().map(|w| format!("{w:08x}")).collect();
                        let _ = writeln!(o, "    Ext Admin Group: 0x{}", words.join(" "));
                        writeln!(o, "      Bit positions: {}", bits(v).iter().map(|b| b.to_string()).collect::<Vec<_>>().join(", "))
                    }
                    Attr::Unreserved(u) => {
                        o.push_str("    Unreserved Bandwidth per Class Type\n");
                        for i in [0, 2, 4, 6] {
                            let _ = writeln!(o, "        [{i}]: {} (Bytes/sec)\t[{}]: {} (Bytes/s)", g(u.0[i].bytes()), i + 1, g(u.0[i + 1].bytes()));
                        }
                        Ok(())
                    }
                };
            }
            for s in &l.adj_sids {
                let what = format!("{} {}Adjacency-SID", if s.v6 { "IPv6" } else { "IPv4" }, if s.backup { "Bck. " } else { "" });
                let _ = writeln!(o, "    {what}: {}\tFlags: 0x{:x}\tWeight: 0x{:x}", s.label, adj_flags(&k.from, s), s.weight);
            }
            for s in &l.end_x {
                let what = if s.backup { "IPv6 Bck. Adjacency-SRV6-SID" } else { "IPv6 Adjacency-SRV6-SID" };
                let _ = writeln!(o, "    {what}: {}\tFlags: 0x{:x}\tWeight: 0x0\tbehavior: 0x{:x}", s.sid, end_x_flags(s), s.behavior);
            }
            if !l.srlg.is_empty() {
                let all: Vec<String> = l.srlg.iter().map(|s| s.to_string()).collect();
                let _ = writeln!(o, "    SRLGs: {}", all.join(", "));
            }
        }
        o.push('\n');
    }

    fn edge_json(&self, id: EdgeId) -> Value {
        let Some((origin, k, l)) = self.edges.get(&id) else { return Value::Null };
        let mut j = json!({"edge-id": id.to_string(), "status": "Sync", "origin": origin, "advertised-router": node_text(&k.from), "local-vertex-id": number(&k.from)});
        if let Some(d) = self.destination(k, l) {
            j["remote-vertex-id"] = json!(number(d));
        }
        j["metric"] = json!(l.metric);
        if let Some(n) = &l.name {
            j["name"] = json!(n);
        }
        let mut t = Map::new();
        for a in attributes(k, l) {
            match a {
                Attr::Plain("Admin Group", key, ..) => drop(t.insert(key.into(), json!(l.admin_group))),
                Attr::Plain("Link Loss", key, ..) => drop(t.insert(key.into(), json!(l.loss.unwrap_or(0) as f64 * 0.000003))),
                Attr::Plain(_, key, v, _) => drop(t.insert(key.into(), v)),
                Attr::Bandwidth(_, key, b) => drop(t.insert(key.into(), json!(b.bytes() as f64))),
                Attr::Delays(a, b) => {
                    t.insert("min-delay".into(), json!(a));
                    t.insert("max-delay".into(), json!(b));
                }
                Attr::Groups(v) => {
                    let words: Vec<String> = v.iter().map(|w| format!("0x{w:08x}")).collect();
                    t.insert("extAdminGroup".into(), json!({"words": words, "bitPositions": bits(v)}));
                }
                Attr::Unreserved(u) => {
                    let all: Vec<Value> = u.0.iter().enumerate().map(|(i, b)| json!({(format!("class-type-{i}")): b.bytes() as f64})).collect();
                    t.insert("unreserved-bandwidth".into(), json!(all));
                }
            }
        }
        if !l.srlg.is_empty() {
            t.insert("srlgs".into(), l.srlg.iter().map(|s| json!({"srlg": s})).collect());
        }
        j["edge-attributes"] = Value::Object(t);
        if !l.adj_sids.is_empty() {
            let one = |s: &AdjSid| json!({"adj-sid": s.label, "flags": format!("0x{:x}", adj_flags(&k.from, s)), "weight": s.weight});
            j["segment-routing"] = l.adj_sids.iter().map(one).collect();
        }
        if !l.end_x.is_empty() {
            let one = |s: &EndX| json!({"adj-sid": s.sid.to_string(), "flags": format!("0x{:x}", end_x_flags(s)), "weight": 0, "endpoint-behavior": format!("0x{:x}", s.behavior)});
            j["segment-routing-ipv6"] = l.end_x.iter().map(one).collect();
        }
        j
    }

    fn subnet(&self, o: &mut String, id: &(IpAddr, u8), q: &Request) {
        let Some((origin, k, r)) = self.subnets.get(id) else { return };
        let _ = writeln!(o, "  Subnet: {}/{}\tAdv. Vertex: {}\tMetric: {}\tStatus: Sync", id.0, id.1, node_text(&k.node), r.metric);
        if q.detail {
            let _ = writeln!(o, "    Origin: {origin}");
            r.tag.iter().for_each(|t| o.push_str(&format!("    Tag: {t}\n")));
            if let Some(s) = r.sids.first() {
                let _ = writeln!(o, "    SID: {}\tAlgorithm: {}\tFlags: 0x{:x}", sid(s), s.algorithm, sid_flags(&k.node, r, s));
            }
        }
        o.push('\n');
    }

    fn subnet_json(&self, id: &(IpAddr, u8)) -> Value {
        let Some((origin, k, r)) = self.subnets.get(id) else { return Value::Null };
        let mut j = json!({"subnet-id": format!("{}/{}", id.0, id.1), "status": "Sync", "origin": origin, "advertised-router": node_text(&k.node), "vertex-id": number(&k.node), "metric": r.metric});
        if let Some(t) = r.tag {
            j["tag"] = json!(t);
        }
        if let Some(s) = r.sids.first() {
            j["segment-routing"] = json!({"pref-sid": sid(s), "algo": s.algorithm, "flags": format!("0x{:x}", sid_flags(&k.node, r, s))});
        }
        j
    }
}

fn sid(s: &PrefixSid) -> u32 {
    match s.sid {
        Sid::Index(n) | Sid::Label(n) => n,
    }
}

/// As the protocol sends them.
fn sid_flags(n: &NodeId, r: &Reach, s: &PrefixSid) -> u8 {
    let label = matches!(s.sid, Sid::Label(_));
    let of = |l: &[(bool, u8)]| l.iter().filter(|f| f.0).map(|f| f.1).sum();
    if matches!(n, NodeId::Isis { .. }) {
        return of(&[(s.readvertised, 0x80), (r.node, 0x40), (s.no_php, 0x20), (s.explicit_null, 0x10), (label, 0x0c)]);
    }
    of(&[(s.no_php, 0x40), (s.explicit_null, 0x10), (label, 0x0c)])
}

fn adj_flags(n: &NodeId, s: &AdjSid) -> u8 {
    let of = |l: &[(bool, u8)]| l.iter().filter(|f| f.0).map(|f| f.1).sum::<u8>();
    if matches!(n, NodeId::Isis { .. }) {
        return 0x30 + of(&[(s.v6, 0x80), (s.backup, 0x40), (s.set, 8), (s.persistent, 4)]);
    }
    0x60 + of(&[(s.backup, 0x80), (s.set, 0x10), (s.persistent, 8)])
}

fn end_x_flags(s: &EndX) -> u8 {
    [(s.backup, 0x80), (s.set, 0x40), (s.persistent, 0x20)].iter().filter(|f| f.0).map(|f| f.1).sum()
}

fn area(a: &[u8]) -> String {
    let mut s = a.first().map_or(String::new(), |b| format!("{b:02x}"));
    for c in a.get(1..).unwrap_or_default().chunks(2) {
        s.push('.');
        c.iter().for_each(|b| s.push_str(&format!("{b:02x}")));
    }
    s
}

fn bits(v: &[u32]) -> Vec<usize> {
    (0..v.len() * 32).filter(|b| v[b / 32] >> (b % 32) & 1 != 0).collect()
}

/// In percent.
fn loss(n: u32) -> f32 {
    (n as f64 * 0.000003) as f32
}

/// Something about a link: its name in text and in JSON, and the value.
enum Attr<'a> {
    Plain(&'static str, &'static str, Value, &'static str),
    Bandwidth(&'static str, &'static str, Bandwidth),
    Delays(u32, u32),
    Groups(&'a [u32]),
    Unreserved(&'a Unreserved),
}

fn attributes<'a>(k: &LinkKey, l: &'a Link) -> Vec<Attr<'a>> {
    let mut v = vec![];
    let mut put = |what, key, x: Option<Value>, unit| v.extend(x.map(|x| Attr::Plain(what, key, x, unit)));
    put("TE Metric", "te-metric", l.te_metric.map(Value::from), "");
    put("Admin Group", "admin-group", l.admin_group.map(|g| format!("0x{g:x}").into()), "");
    if !l.ext_admin_group.is_empty() {
        v.push(Attr::Groups(&l.ext_admin_group));
    }
    let mut put = |what, key, x: Option<Value>, unit| v.extend(x.map(|x| Attr::Plain(what, key, x, unit)));
    let text = |a: &IpAddr| Value::from(a.to_string());
    put("Local IPv4 address", "local-address", addrs(&l.local, false).map(text), "");
    put("Remote IPv4 address", "remote-address", addrs(&l.remote, false).map(text), "");
    put("Local IPv6 address", "local-address-v6", addrs(&l.local, true).map(text), "");
    put("Remote IPv6 address", "remote-address-v6", addrs(&l.remote, true).map(text), "");
    if k.local_id != 0 {
        put("Local Identifier", "local-identifier", Some(k.local_id.into()), "");
        put("Remote Identifier", "remote-identifier", Some(k.remote_id.into()), "");
    }
    let bw = |what, key, b: Option<Bandwidth>| b.map(|b| Attr::Bandwidth(what, key, b));
    v.extend(bw("Maximum Bandwidth", "max-link-bandwidth", l.max_bandwidth));
    v.extend(bw("Maximum Reservable Bandwidth", "max-resv-link-bandwidth", l.reservable));
    v.extend(l.unreserved.as_ref().map(Attr::Unreserved));
    let mut put = |what, key, x: Option<Value>, unit| v.extend(x.map(|x| Attr::Plain(what, key, x, unit)));
    put("Remote AS", "remote-asn", l.remote_as.map(|r| r.0.into()), "");
    put("Remote ASBR IPv4 address", "remote-as-address", l.remote_as.map(|r| r.1.to_string().into()), "");
    put("Average Link Delay", "delay", l.delay.map(|d| d.average.into()), " (micro-sec)");
    v.extend(l.delay.and_then(|d| d.range).map(|(a, b)| Attr::Delays(a, b)));
    let mut put = |what, key, x: Option<Value>, unit| v.extend(x.map(|x| Attr::Plain(what, key, x, unit)));
    put("Delay Variation", "jitter", l.delay_variation.map(Value::from), " (micro-sec)");
    put("Link Loss", "loss", l.loss.map(|n| g(loss(n)).into()), " (%)");
    v.extend(bw("Available Bandwidth", "available-bandwidth", l.available));
    v.extend(bw("Residual Bandwidth", "residual-bandwidth", l.residual));
    v.extend(bw("Utilized Bandwidth", "utilized-bandwidth", l.used));
    v
}

fn masked(p: &(IpAddr, u8)) -> Prefix {
    match p.0 {
        IpAddr::V4(a) => Prefix::v4(u32::from(a) & mask4(u32::MAX, p.1), p.1),
        IpAddr::V6(_) => Prefix::new(p.0, p.1),
    }
}

/// Prints the database, or with `w` ("vertex", "edge" or "subnet" and an id) a part of
/// it. `parts` are the areas or levels with the names of their origins, `find` knows
/// routers by other names. An error is text for the user as well.
pub fn show(parts: &[(&'static str, Topology)], w: &[&str], q: &Request, find: impl Fn(&str) -> Option<NodeId>) -> Option<Result<String, String>> {
    let all = All::new(parts);
    let mut o = String::new();
    let mut j = Map::new();
    let (vertices, edges, subnets): (Vec<u64>, Vec<EdgeId>, Vec<(IpAddr, u8)>) =
        (all.nodes.keys().copied().collect(), all.edges.keys().copied().collect(), all.subnets.keys().copied().collect());
    let mut pick = (vec![], vec![], vec![]);
    let mut one = None;
    match *w {
        [] => pick = (vertices, edges, subnets),
        ["vertex"] => pick.0 = vertices,
        ["edge"] => pick.1 = edges,
        ["subnet"] => pick.2 = subnets,
        ["vertex", id] => match find(id).map(|n| number(&n)).filter(|n| all.nodes.contains_key(n)) {
            Some(n) => {
                one = Some(all.vertex_json(n, q));
                pick.0.push(n);
            }
            None => return Some(Err(format!("No vertex found for ID {id}\n"))),
        },
        ["edge", id] => {
            let Ok(a) = id.parse::<IpAddr>() else { return Some(Err(format!("Specified Edge ID {id} is invalid\n"))) };
            let e = if a.is_ipv4() { EdgeId::V4(a) } else { EdgeId::V6(a) };
            if !all.edges.contains_key(&e) {
                return Some(Err(format!("No edge found for ID {id}\n")));
            }
            one = Some(all.edge_json(e));
            pick.1.push(e);
        }
        ["subnet", id] => {
            let Ok(p) = id.parse::<Prefix>() else { return Some(Err(format!("Invalid prefix format {id}\n"))) };
            let Some(s) = subnets.into_iter().find(|s| masked(s) == p) else { return Some(Err(format!("No subnet found for ID {id}\n"))) };
            one = Some(all.subnet_json(&s));
            pick.2.push(s);
        }
        _ => return None,
    }
    if q.json {
        if let Some(v) = one {
            return Some(Ok(pretty(&v)));
        }
        let vs = ("vertices", pick.0.iter().map(|n| all.vertex_json(*n, q)).collect::<Vec<_>>());
        let es = ("edges", pick.1.iter().map(|e| all.edge_json(*e)).collect::<Vec<_>>());
        let ss = ("subnets", pick.2.iter().map(|s| all.subnet_json(s)).collect::<Vec<_>>());
        if w.is_empty() {
            j = [("name", json!(q.name)), ("key", json!(1)), ("verticesCount", json!(vs.1.len())), ("edgesCount", json!(es.1.len())), ("subnetsCount", json!(ss.1.len()))]
                .into_iter()
                .map(|(k, v)| (k.into(), v))
                .collect();
        }
        for (k, v) in [vs, es, ss] {
            if w.is_empty() || w[0] == if k == "vertices" { "vertex" } else { &k[..k.len() - 1] } {
                j.insert(k.into(), v.into());
            }
        }
        let v = Value::Object(j);
        return Some(Ok(pretty(&if w.is_empty() { json!({ "ted": v }) } else { v })));
    }
    if w.is_empty() {
        let _ = write!(o, "\n\tTraffic Engineering Database: {} (key: 1)\n\n", q.name);
    }
    pick.0.iter().for_each(|n| all.vertex(&mut o, *n, q));
    pick.1.iter().for_each(|e| all.edge(&mut o, *e, q));
    pick.2.iter().for_each(|s| all.subnet(&mut o, s, q));
    if w.is_empty() {
        let _ = write!(o, "\n\tTotal: {} Vertices, {} Edges, {} Subnets\n\n", pick.0.len(), pick.1.len(), pick.2.len());
    }
    Some(Ok(o))
}

fn pretty(v: &Value) -> String {
    serde_json::to_string_pretty(v).unwrap_or_default() + "\n"
}
