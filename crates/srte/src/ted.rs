//! Labels for segments that are given by a node or an adjacency, from the database of a
//! link state protocol.

use crate::config::Segment;
use crate::packet::{Hop, Nai};
use proto_rt::{put, putln};
use rib_api::{Prefix, VrfId};
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::net::IpAddr;
use ted_api::*;

pub const DISABLED: &str = "Traffic Engineering database is not enabled\n";

/// The areas and levels of each instance as one. Only the default VRF has policies.
pub fn merge(v: &View) -> Vec<Topology> {
    let mut all: BTreeMap<&str, Topology> = BTreeMap::new();
    for (o, t) in v.0.iter().filter(|(o, _)| o.vrf == VrfId::DEFAULT) {
        let m = all.entry(&o.instance).or_default();
        for (k, n) in &t.nodes {
            // Whichever knows its labels.
            let known = m.nodes.get(k).is_some_and(|m| !m.srgb.is_empty());
            if !known {
                m.nodes.insert(*k, n.clone());
            }
        }
        m.links.extend(t.links.iter().map(|(k, l)| (k.clone(), l.clone())));
        for (k, r) in &t.prefixes {
            // The one with the segment itself rather than one that passes it on.
            if m.prefixes.get(k).is_none_or(|m| m.sids.is_empty() || m.inter_area) {
                m.prefixes.insert(k.clone(), r.clone());
            }
        }
    }
    all.into_values().collect()
}

/// The labels for a list, all from one topology.
pub fn resolve<'a>(list: impl Iterator<Item = &'a Segment> + Clone, known: &[Topology]) -> Option<Vec<Hop>> {
    let plain: Option<Vec<Hop>> = list.clone().map(|s| if let Segment::Label(l) = s { Some(Hop::label(*l)) } else { None }).collect();
    plain.or_else(|| known.iter().find_map(|t| Way { t, at: t.local() }.follow(list.clone())))
}

/// Follows a list through the network: what a label means depends on the router that
/// sees it.
struct Way<'a> {
    t: &'a Topology,
    /// The router that sees the next label. `None`: not known.
    at: Option<NodeId>,
}

impl Way<'_> {
    fn follow<'a>(mut self, list: impl Iterator<Item = &'a Segment>) -> Option<Vec<Hop>> {
        list.map(|s| self.step(s)).collect()
    }

    fn step(&mut self, s: &Segment) -> Option<Hop> {
        let (label, nai, to) = match s {
            Segment::Label(l) => (*l, Nai::None, self.leads_to(*l)),
            Segment::Prefix { prefix, iface: Some(i), .. } => {
                let (n, _) = self.owner(prefix, |_| true)?;
                let mut links = self.t.links_from(n).filter(|l| l.0.local_id == *i);
                let (label, to) = links.find_map(|(k, l)| self.adjacency(k, l, prefix.addr().is_ipv6(), None))?;
                (self.here(n, label)?, Nai::None, to)
            }
            Segment::Prefix { prefix, algorithm, .. } => {
                let algorithm = algorithm.unwrap_or(0);
                let of = |r: &Reach| r.sids.iter().find(|s| s.algorithm == algorithm).cloned();
                let (n, r) = self.owner(prefix, |r| of(r).is_some())?;
                let sid = of(r)?;
                let label = match sid.sid {
                    Sid::Label(l) => l,
                    // If the router is not known, it probably has the same labels as we.
                    Sid::Index(i) => self.t.nodes.get(&self.at.or(self.t.local())?)?.label(i)?,
                };
                (label, Nai::Node(prefix.addr()), (!sid.readvertised && !r.inter_area).then_some(n))
            }
            Segment::Adjacency(a, b) => {
                let (n, label, to) = self.t.links.iter().find_map(|(k, l)| {
                    let (label, to) = self.to_address(k, l, *a, *b)?;
                    Some((k.from, label, to))
                })?;
                (self.here(n, label)?, Nai::Adjacency(*a, *b), to)
            }
        };
        self.at = to;
        Some(Hop { nai, ..Hop::label(label) })
    }

    /// The label of an adjacency means nothing to other routers, or something else.
    fn here(&self, n: NodeId, label: u32) -> Option<u32> {
        (self.at.is_none() || self.at == Some(n)).then_some(label)
    }

    /// The node with the prefix, rather than one that only knows it from another area.
    fn owner(&self, p: &Prefix, f: impl Fn(&Reach) -> bool) -> Option<(NodeId, &Reach)> {
        let all = self.t.prefixes.iter().filter(|(k, r)| k.prefix == *p && f(r));
        all.min_by_key(|(_, r)| (r.inter_area || r.sids.iter().any(|s| s.readvertised), !r.node)).map(|(k, r)| (k.node, r))
    }

    /// The label for a link, and where it goes; on a network with several routers to `to`.
    fn adjacency(&self, k: &LinkKey, l: &Link, v6: bool, to: Option<NodeId>) -> Option<(u32, Option<NodeId>)> {
        let fits = l.adj_sids.iter().filter(|s| to.is_none() || s.to == to);
        let s = fits.min_by_key(|s| (s.v6 != v6, s.set, s.backup))?;
        let router = Some(k.to).filter(|n| !n.is_network());
        Some((s.label, s.to.or(router)))
    }

    fn to_address(&self, k: &LinkKey, l: &Link, a: IpAddr, b: IpAddr) -> Option<(u32, Option<NodeId>)> {
        let v6 = a.is_ipv6();
        // If an address is not told, the other direction has it. IS-IS leaves the own ones out
        // unless the interface has link parameters.
        let untold = |v: &[IpAddr]| v.iter().all(|a| a.is_ipv6() != v6);
        let back = |f: &dyn Fn(&Link) -> bool| self.t.links_from(k.to).any(|(o, x)| o.to == k.from && f(x));
        if !(l.local.contains(&a) || (untold(&l.local) && !k.to.is_network() && back(&|x| x.remote.contains(&a)))) {
            return None;
        }
        if k.to.is_network() {
            // The link of the other router to the same network.
            let mut others = self.t.links.iter().filter(|(o, x)| o.to == k.to && o.from != k.from && x.local.contains(&b));
            return others.find_map(|(o, _)| self.adjacency(k, l, v6, Some(o.from)));
        }
        let there = |x: &Link| x.local.contains(&b) && (x.remote.contains(&a) || untold(&x.remote));
        if l.remote.contains(&b) || (untold(&l.remote) && back(&there)) { self.adjacency(k, l, v6, None) } else { None }
    }

    /// Where the router that we are at sends packets with this label.
    fn leads_to(&self, label: u32) -> Option<NodeId> {
        let at = self.at?;
        if let Some((k, l)) = self.t.links_from(at).find(|(_, l)| l.adj_sids.iter().any(|s| s.label == label)) {
            let s = l.adj_sids.iter().find(|s| s.label == label)?;
            return s.to.or(Some(k.to).filter(|n| !n.is_network()));
        }
        let i = self.t.nodes.get(&at)?.index(label)?;
        let is = |r: &Reach| !r.inter_area && r.sids.iter().any(|s| s.sid == Sid::Index(i) && !s.readvertised);
        self.t.prefixes.iter().find(|(_, r)| is(r)).map(|(k, _)| k.node)
    }
}

// ---- show pathd ted database ----

fn bandwidths(l: &Link) -> [(&'static str, &'static str, Option<Bandwidth>); 5] {
    [
        ("Maximum Bandwidth", "max-link-bandwidth", l.max_bandwidth),
        ("Maximum Reservable Bandwidth", "max-resv-link-bandwidth", l.reservable),
        ("Available Bandwidth", "available-bandwidth", l.available),
        ("Residual Bandwidth", "residual-bandwidth", l.residual),
        ("Utilized Bandwidth", "utilized-bandwidth", l.used),
    ]
}

/// In units of 0.000003 %, RFC 8570.
fn percent(loss: u32) -> f64 {
    loss as f64 * 3.0 / 1e6
}

fn joined<T: std::fmt::Display>(v: impl IntoIterator<Item = T>) -> String {
    v.into_iter().map(|x| x.to_string()).collect::<Vec<_>>().join(", ")
}

fn ranges(v: &[LabelRange]) -> String {
    joined(v.iter().map(|r| format!("[{}/{}]", r.start, (r.start + r.size).saturating_sub(1))))
}

fn title(o: &Origin) -> String {
    let what = if o.protocol == Protocol::Isis || o.protocol == Protocol::Fabric { "level" } else { "area" };
    let area = if what == "area" { std::net::Ipv4Addr::from(o.area).to_string() } else { o.area.to_string() };
    let instance = if o.instance.is_empty() { String::new() } else { format!(" {}", o.instance) };
    format!("{}{instance}, {what} {area}", o.protocol.name())
}

pub fn show(v: &View) -> String {
    let mut o = String::new();
    for (origin, t) in &v.0 {
        putln!(o, "Traffic engineering database of {}\n", title(origin));
        for (k, n) in &t.nodes {
            node(&mut o, t, k, n);
        }
        for (k, l) in &t.links {
            link(&mut o, k, l);
        }
        for (k, r) in &t.prefixes {
            prefix(&mut o, k, r);
        }
        putln!(o, "\n  Total: {} nodes, {} links, {} prefixes\n", t.nodes.len(), t.links.len(), t.prefixes.len());
    }
    o
}

fn node(o: &mut String, t: &Topology, k: &NodeId, n: &Node) {
    putln!(o, "  Node {k}{}{}", n.name.as_ref().map_or(String::new(), |n| format!(" ({n})")), if n.local { ", this router" } else { "" });
    let routers = n.router_v4.map(IpAddr::V4).into_iter().chain(n.router_v6.map(IpAddr::V6));
    for a in routers {
        putln!(o, "    Router ID: {a}");
    }
    if n.overload {
        putln!(o, "    Overloaded");
    }
    if !n.srgb.is_empty() {
        putln!(o, "    SRGB: {}  SRLB: {}  Algorithms: {}", ranges(&n.srgb), ranges(&n.srlb), joined(&n.algorithms));
    }
    for (kind, max) in &n.msd {
        putln!(o, "    MSD type {kind}: {max}");
    }
    let to: Vec<String> = t.links_from(*k).map(|l| l.0.to.to_string()).collect();
    putln!(o, "    Links to: {}", if to.is_empty() { "-".into() } else { to.join(", ") });
}

fn link(o: &mut String, k: &LinkKey, l: &Link) {
    put!(o, "  Link {} to {}, metric {}", k.from, k.to, l.metric);
    putln!(o, "{}", l.name.as_ref().map_or(String::new(), |n| format!(", {n}")));
    for (what, all) in [("Local", &l.local), ("Remote", &l.remote)] {
        if !all.is_empty() {
            putln!(o, "    {what} addresses: {}", joined(all));
        }
    }
    if k.local_id != 0 || k.remote_id != 0 {
        putln!(o, "    Interfaces: {} local, {} remote", k.local_id, k.remote_id);
    }
    if let Some((n, a)) = l.remote_as {
        putln!(o, "    Remote AS: {n}, router {a}");
    }
    if let Some(m) = l.te_metric {
        putln!(o, "    TE Metric: {m}");
    }
    if let Some(g) = l.admin_group {
        putln!(o, "    Admin Group: 0x{g:x}");
    }
    if !l.ext_admin_group.is_empty() {
        putln!(o, "    Ext Admin Group: {}", joined(l.ext_admin_group.iter().map(|w| format!("0x{w:08x}"))));
    }
    for (what, _, b) in bandwidths(l) {
        if let Some(b) = b {
            putln!(o, "    {what}: {} (Bytes/s)", b.bytes());
        }
    }
    if let Some(u) = l.unreserved {
        putln!(o, "    Unreserved Bandwidth per Priority: {} (Bytes/s)", joined(u.0.iter().map(|b| b.bytes())));
    }
    if let Some(d) = l.delay {
        let range = d.range.map_or(String::new(), |(a, b)| format!(", {a} to {b}"));
        putln!(o, "    Link Delay: {}{range} (micro-sec)", d.average);
    }
    if let Some(d) = l.delay_variation {
        putln!(o, "    Delay Variation: {d} (micro-sec)");
    }
    if let Some(p) = l.loss {
        putln!(o, "    Link Loss: {} (%)", percent(p));
    }
    if !l.srlg.is_empty() {
        putln!(o, "    SRLGs: {}", joined(&l.srlg));
    }
    for s in &l.adj_sids {
        put!(o, "    {} {}Adjacency-SID: {}, weight {}", if s.v6 { "IPv6" } else { "IPv4" }, if s.backup { "Bck. " } else { "" }, s.label, s.weight);
        putln!(o, "{}", s.to.map_or(String::new(), |n| format!(", to {n}")));
    }
    for s in &l.end_x {
        putln!(o, "    IPv6 {}Adjacency-SRV6-SID: {}, behavior {}, algorithm {}", if s.backup { "Bck. " } else { "" }, s.sid, s.behavior, s.algorithm);
    }
}

fn prefix(o: &mut String, k: &PrefixKey, r: &Reach) {
    put!(o, "  Prefix {} of {}, metric {}", k.prefix, k.node, r.metric);
    for (is, what) in [(r.external, "external"), (r.inter_area, "from another area")] {
        if is {
            put!(o, ", {what}");
        }
    }
    o.push('\n');
    for s in &r.sids {
        let sid = match s.sid {
            Sid::Index(i) => format!("index {i}"),
            Sid::Label(l) => format!("label {l}"),
        };
        putln!(o, "    SID: {sid}, algorithm {}", s.algorithm);
    }
    if let Some(l) = &r.locator {
        putln!(o, "    SRv6 locator, algorithm {}, metric {}", l.algorithm, l.metric);
    }
}

pub fn json(v: &View) -> String {
    let all = v.0.iter().map(|(o, t)| {
        json!({
            "protocol": o.protocol.name(),
            "instance": o.instance,
            "area": o.area,
            "vertices": t.nodes.iter().map(|(k, n)| json_node(k, n)).collect::<Vec<_>>(),
            "edges": t.links.iter().map(|(k, l)| json_link(k, l)).collect::<Vec<_>>(),
            "subnets": t.prefixes.iter().map(|(k, r)| json_prefix(k, r)).collect::<Vec<_>>(),
        })
    });
    let all = Value::Array(all.collect());
    format!("{:#}\n", json!({ "ted": all }))
}

/// Without what is not there.
fn known(v: Value) -> Value {
    let Value::Object(m) = v else { return v };
    let there = |v: &Value| !v.is_null() && v.as_array().is_none_or(|a| !a.is_empty()) && *v != Value::Bool(false);
    Value::Object(m.into_iter().filter(|(_, v)| there(v)).collect::<Map<_, _>>())
}

fn json_node(k: &NodeId, n: &Node) -> Value {
    let ranges = |v: &[LabelRange]| v.iter().map(|r| json!({ "lower": r.start, "size": r.size })).collect::<Vec<_>>();
    known(json!({
        "vertex-id": k.to_string(),
        "name": n.name,
        "local": n.local,
        "router-id": n.router_v4,
        "router-id-v6": n.router_v6,
        "overload": n.overload,
        "srgb": ranges(&n.srgb),
        "srlb": ranges(&n.srlb),
        "algorithms": n.algorithms,
        "msd": n.msd.iter().map(|(t, n)| json!({ "type": t, "value": n })).collect::<Vec<_>>(),
    }))
}

fn json_link(k: &LinkKey, l: &Link) -> Value {
    let id = |n: u32| Some(n).filter(|n| *n != 0);
    let mut j = known(json!({
        "local-vertex-id": k.from.to_string(),
        "remote-vertex-id": k.to.to_string(),
        "local-identifier": id(k.local_id),
        "remote-identifier": id(k.remote_id),
        "metric": l.metric,
        "name": l.name,
        "remote-asn": l.remote_as.map(|r| r.0),
        "remote-as-address": l.remote_as.map(|r| r.1),
        "local-addresses": l.local,
        "remote-addresses": l.remote,
        "te-metric": l.te_metric,
        "admin-group": l.admin_group,
        "ext-admin-group": l.ext_admin_group,
        "unreserved-bandwidth": l.unreserved.map(|u| u.0.map(|b| b.bytes())),
        "delay": l.delay.map(|d| d.average),
        "min-delay": l.delay.and_then(|d| d.range).map(|r| r.0),
        "max-delay": l.delay.and_then(|d| d.range).map(|r| r.1),
        "jitter": l.delay_variation,
        "loss": l.loss.map(percent),
        "srlgs": l.srlg,
        "segment-routing": l.adj_sids.iter().map(|s| known(json!({
            "adj-sid": s.label, "weight": s.weight, "ipv6": s.v6, "backup": s.backup, "neighbor": s.to.map(|n| n.to_string()),
        }))).collect::<Vec<_>>(),
        "segment-routing-ipv6": l.end_x.iter().map(|s| known(json!({
            "adj-sid": s.sid, "endpoint-behavior": s.behavior, "algorithm": s.algorithm, "backup": s.backup,
        }))).collect::<Vec<_>>(),
    }));
    for (_, name, b) in bandwidths(l) {
        if let Some(b) = b {
            j[name] = json!(b.bytes());
        }
    }
    j
}

fn json_prefix(k: &PrefixKey, r: &Reach) -> Value {
    let sid = |s: &PrefixSid| {
        let (kind, n) = match s.sid {
            Sid::Index(i) => ("index", i),
            Sid::Label(l) => ("label", l),
        };
        json!({ kind: n, "algorithm": s.algorithm })
    };
    known(json!({
        "subnet-id": k.prefix.to_string(),
        "vertex-id": k.node.to_string(),
        "metric": r.metric,
        "external": r.external,
        "inter-area": r.inter_area,
        "segment-routing": r.sids.iter().map(sid).collect::<Vec<_>>(),
        "locator": r.locator.as_ref().map(|l| json!({ "algorithm": l.algorithm, "metric": l.metric })),
    }))
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use crate::config::tests::read;

    fn id(n: u8) -> NodeId {
        NodeId::Isis { system: [0, 0, 0, 0, 0, n], circuit: 0 }
    }
    const LAN: NodeId = NodeId::Isis { system: [0, 0, 0, 0, 0, 3], circuit: 1 };

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }
    fn adj(label: u32, v6: bool, backup: bool, to: Option<NodeId>) -> AdjSid {
        AdjSid { label, weight: 0, v6, backup, set: false, persistent: false, to }
    }
    fn connect(t: &mut Topology, from: NodeId, to: NodeId, local: &[&str], remote: &[&str], id: u32, sids: Vec<AdjSid>) {
        let all = |v: &[&str]| v.iter().map(|a| ip(a)).collect::<Vec<_>>();
        let k = LinkKey { from, to, local_id: id, remote_id: 0, local: local.first().map(|a| ip(a)), remote: remote.first().map(|a| ip(a)) };
        t.links.insert(k, Link { metric: 10, local: all(local), remote: all(remote), adj_sids: sids, ..Link::default() });
    }

    /// 1 (we) = 2, two links; 2, 3 and 4 on a LAN; 4 - 5 without addresses.
    /// Node N has the prefix N.N.N.N/32 with index N, and its SRGB begins at N * 1000 + 15000.
    pub fn network() -> Topology {
        let mut t = Topology::default();
        for n in 1..=5 {
            let srgb = vec![LabelRange { start: 15000 + 1000 * n as u32, size: 100 }];
            t.nodes.insert(id(n), Node { local: n == 1, name: Some(format!("r{n}")), srgb, algorithms: vec![0, 1], ..Node::default() });
            let sid = |algorithm, i| PrefixSid { algorithm, sid: Sid::Index(i), no_php: false, explicit_null: false, readvertised: false };
            let r = Reach { node: true, sids: vec![sid(0, n as u32), sid(1, 10 + n as u32)], ..Reach::default() };
            t.prefixes.insert(PrefixKey { node: id(n), prefix: format!("{n}.{n}.{n}.{n}/32").parse().unwrap() }, r);
        }
        t.nodes.insert(LAN, Node::default());
        // The remote address is not always told.
        connect(&mut t, id(1), id(2), &["10.0.1.1", "2001:db8:1::1"], &["10.0.1.2", "2001:db8:1::2"], 1, vec![adj(101, false, true, None), adj(102, true, false, None), adj(103, false, false, None)]);
        connect(&mut t, id(1), id(2), &["10.0.2.1"], &[], 2, vec![adj(104, false, false, None)]);
        connect(&mut t, id(2), id(1), &["10.0.1.2"], &["10.0.1.1"], 1, vec![adj(201, false, false, None)]);
        connect(&mut t, id(2), id(1), &["10.0.2.2"], &[], 2, vec![adj(202, false, false, None)]);
        connect(&mut t, id(2), LAN, &["10.0.3.2"], &[], 3, vec![adj(203, false, false, Some(id(3))), adj(204, false, false, Some(id(4)))]);
        connect(&mut t, id(3), LAN, &["10.0.3.3"], &[], 3, vec![]);
        connect(&mut t, id(4), LAN, &["10.0.3.4"], &[], 3, vec![]);
        connect(&mut t, id(4), id(5), &[], &[], 7, vec![adj(405, false, false, None)]);
        t
    }

    fn list(segments: &[&str]) -> Vec<Segment> {
        let mut c = String::from("segment-routing\ntraffic-eng\nsegment-list A\n");
        for (i, s) in segments.iter().enumerate() {
            putln!(c, "index {} {s}", i + 1);
        }
        read(&c).lists["A"].values().cloned().collect()
    }
    fn labels(t: &[Topology], segments: &[&str]) -> Option<Vec<u32>> {
        Some(resolve(list(segments).iter(), t)?.iter().map(|h| h.label.unwrap()).collect())
    }

    #[test]
    fn segments() {
        let t = [network()];
        let is = |segments: &[&str], l: &[u32]| assert_eq!(labels(&t, segments).as_deref(), Some(l), "{segments:?}");
        // The first label is for us, the next one for the router that the first one leads to.
        is(&["nai prefix 2.2.2.2/32 algorithm 0", "nai prefix 5.5.5.5/32 algorithm 0", "nai prefix 1.1.1.1/32 algorithm 1"], &[16002, 17005, 20011]);
        is(&["nai adjacency 10.0.1.1 10.0.1.2", "nai prefix 5.5.5.5/32 algorithm 0"], &[103, 17005]);
        is(&["nai adjacency 2001:db8:1::1 2001:db8:1::2"], &[102]);
        // Known from the other end only.
        is(&["nai adjacency 10.0.2.1 10.0.2.2"], &[104]);
        // To one of several routers.
        is(&["nai prefix 2.2.2.2/32 algorithm 0", "nai adjacency 10.0.3.2 10.0.3.4", "nai prefix 4.4.4.4/32 iface 7", "nai prefix 1.1.1.1/32 algorithm 0"], &[16002, 204, 405, 20001]);
        // Labels in between are followed as well.
        is(&["mpls label 104", "nai prefix 3.3.3.3/32 algorithm 0"], &[104, 17003]);
        is(&["mpls label 16002", "mpls label 204", "nai prefix 3.3.3.3/32 algorithm 0"], &[16002, 204, 19003]);
        is(&["mpls label 999", "nai prefix 3.3.3.3/32 algorithm 0"], &[999, 16003]);
        is(&["mpls label 999"], &[999]);
        // Not at the right router, no such thing, or no label.
        for s in [
            &["nai adjacency 10.0.3.2 10.0.3.4"][..],
            &["nai prefix 3.3.3.3/32 algorithm 0", "nai adjacency 10.0.3.2 10.0.3.4"],
            &["nai adjacency 10.0.1.1 10.0.2.2"],
            &["nai prefix 9.9.9.9/32 algorithm 0"],
            &["nai prefix 1.1.1.1/32 iface 9"],
            &["nai prefix 2.2.2.2/32 algorithm 0", "nai adjacency 10.0.3.2 10.0.3.9"],
        ] {
            assert_eq!(labels(&t, s), None, "{s:?}");
        }
        assert_eq!(labels(&[], &["nai prefix 2.2.2.2/32 algorithm 0"]), None);
        assert_eq!(labels(&[Topology::default(), network()], &["nai prefix 2.2.2.2/32 algorithm 0"]), Some(vec![16002]));
        // IS-IS without link parameters tells only the addresses of the neighbors.
        let mut t = network();
        t.links.clear();
        for (n, label) in [(1, 111), (2, 112)] {
            connect(&mut t, id(1), id(2), &[], &[&format!("10.0.{n}.2")], n, vec![adj(label, false, false, None)]);
            connect(&mut t, id(2), id(1), &[], &[&format!("10.0.{n}.1")], n, vec![adj(label + 100, false, false, None)]);
        }
        let t = [t];
        assert_eq!(labels(&t, &["nai adjacency 10.0.2.1 10.0.2.2", "nai adjacency 10.0.1.2 10.0.1.1"]), Some(vec![112, 211]));
        assert_eq!(labels(&t, &["nai adjacency 10.0.9.1 10.0.2.2"]), None);
        // What a server is told.
        let t = [network()];
        let nai: Vec<Nai> = resolve(list(&["nai prefix 2.2.2.2/32 algorithm 0", "nai adjacency 10.0.3.2 10.0.3.4", "mpls label 99"]).iter(), &t).unwrap().iter().map(|h| h.nai).collect();
        assert_eq!(nai, [Nai::Node(ip("2.2.2.2")), Nai::Adjacency(ip("10.0.3.2"), ip("10.0.3.4")), Nai::None]);
    }

    fn view(parts: Vec<(&str, u32, u32, Topology)>) -> View {
        let origin = |i: &str, area, vrf| Origin { protocol: Protocol::Isis, instance: i.into(), vrf: VrfId(vrf), area };
        View(parts.into_iter().map(|(i, area, vrf, t)| (origin(i, area, vrf), t)).collect())
    }

    #[test]
    fn areas() {
        // 2 is at the border and tells one what the other one has.
        let (mut one, mut two) = (network(), network());
        let theirs = |n: &NodeId| *n != id(1);
        one.nodes.retain(|n, _| !theirs(n) || *n == id(2));
        one.links.retain(|l, _| l.from == id(1) || l.to == id(1));
        one.prefixes.retain(|p, _| !theirs(&p.node) || p.node == id(2));
        let passed: Vec<(PrefixKey, Reach)> = two.prefixes.iter().filter(|p| p.0.node > id(2)).map(|(k, r)| (PrefixKey { node: id(2), ..k.clone() }, Reach { inter_area: true, ..r.clone() })).collect();
        one.prefixes.extend(passed);
        two.nodes.retain(|n, _| theirs(n));
        two.nodes.get_mut(&id(2)).unwrap().srgb.clear();
        two.links.retain(|l, _| theirs(&l.from) && theirs(&l.to));
        let path = ["nai prefix 4.4.4.4/32 algorithm 0", "nai prefix 5.5.5.5/32 algorithm 0"];
        // Without the other area it is not known which router that will be.
        let alone = merge(&view(vec![("A", 1, 0, one.clone())]));
        assert_eq!(labels(&alone, &path), Some(vec![16004, 16005]));
        let v = view(vec![("A", 1, 0, one), ("A", 2, 0, two), ("B", 2, 0, Topology::default()), ("A", 2, 7, network())]);
        let both = merge(&v);
        assert_eq!(both.len(), 2);
        assert_eq!(labels(&both, &path), Some(vec![16004, 19005]));
        assert_eq!(labels(&both, &["nai prefix 2.2.2.2/32 algorithm 0", "nai prefix 5.5.5.5/32 algorithm 0"]), Some(vec![16002, 17005]));
    }

    #[test]
    fn displays() {
        let mut t = network();
        let l = t.links.values_mut().next().unwrap();
        l.te_metric = Some(5);
        l.max_bandwidth = Some(Bandwidth(1.25e8f32.to_bits()));
        l.unreserved = Some(Unreserved([Bandwidth(1e8f32.to_bits()); 8]));
        l.delay = Some(Delay { average: 10, range: Some((5, 20)) });
        l.loss = Some(1_000_000);
        l.srlg = vec![7, 8];
        l.ext_admin_group = vec![1, 2];
        let v = view(vec![("A", 2, 0, t)]);
        let o = show(&v);
        for part in [
            "Traffic engineering database of isis A, level 2\n",
            "  Node 0000.0000.0001.00 (r1), this router\n    SRGB: [16000/16099]  SRLB:   Algorithms: 0, 1\n    Links to: 0000.0000.0002.00, 0000.0000.0002.00\n",
            "  Link 0000.0000.0001.00 to 0000.0000.0002.00, metric 10\n    Local addresses: 10.0.1.1, 2001:db8:1::1\n    Remote addresses: 10.0.1.2, 2001:db8:1::2\n    Interfaces: 1 local, 0 remote\n    TE Metric: 5\n",
            "    Ext Admin Group: 0x00000001, 0x00000002\n    Maximum Bandwidth: 125000000 (Bytes/s)\n",
            "    Link Delay: 10, 5 to 20 (micro-sec)\n    Link Loss: 3 (%)\n    SRLGs: 7, 8\n    IPv4 Bck. Adjacency-SID: 101, weight 0\n    IPv6 Adjacency-SID: 102, weight 0\n",
            "    IPv4 Adjacency-SID: 204, weight 0, to 0000.0000.0004.00\n",
            "  Prefix 5.5.5.5/32 of 0000.0000.0005.00, metric 0\n    SID: index 5, algorithm 0\n    SID: index 15, algorithm 1\n",
            "  Total: 6 nodes, 8 links, 5 prefixes\n",
        ] {
            assert!(o.contains(part), "{part}\n{o}");
        }
        let j: Value = serde_json::from_str(&json(&v)).unwrap();
        let j = &j["ted"][0];
        assert_eq!((&j["instance"], &j["area"]), (&json!("A"), &json!(2)));
        assert_eq!(j["vertices"][0], json!({ "vertex-id": "0000.0000.0001.00", "name": "r1", "local": true, "srgb": [{ "lower": 16000, "size": 100 }], "algorithms": [0, 1] }));
        let e = &j["edges"][0];
        assert_eq!((&e["loss"], &e["min-delay"], &e["max-link-bandwidth"], &e["srlgs"]), (&json!(3.0), &json!(5), &json!(1.25e8), &json!([7, 8])));
        assert_eq!(e["segment-routing"][0], json!({ "adj-sid": 101, "weight": 0, "backup": true }));
        assert_eq!(j["subnets"][4]["segment-routing"], json!([{ "index": 5, "algorithm": 0 }, { "index": 15, "algorithm": 1 }]));
    }
}
