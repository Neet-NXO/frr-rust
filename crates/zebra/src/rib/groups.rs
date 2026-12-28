//! `show nexthop-group rib`: the kernel's next hop objects, single ones and groups.

use super::*;
use crate::cli::ago;

/// What is asked for. Everything that is not set does not matter.
#[derive(Default)]
pub struct Wanted {
    pub id: Option<u32>,
    pub vrf: Option<u32>,
    /// Address family of the routes; true: IPv6.
    pub v6: Option<bool>,
    /// Only next hops, not groups.
    pub single: bool,
    /// In use by routes of this protocol.
    pub proto: Option<Proto>,
}

/// A next hop object, or a group of such.
struct Object {
    id: u32,
    vrf: Option<u32>,
    v6: bool,
    refs: u32,
    since: u32,
    installed: bool,
    /// Nothing uses it any more, and it goes in so many seconds.
    left: Option<u64>,
    protos: BTreeSet<Proto>,
    /// With the weight and the id of the object, if it is a group.
    hops: Vec<(Rnh, u8, Option<u32>)>,
    /// The groups with this next hop.
    dependents: Vec<u32>,
    resilient: Option<Resilient>,
}

impl Rib {
    fn objects(&self) -> Vec<Object> {
        let c = &self.core;
        let mut protos: HashMap<u32, BTreeSet<Proto>> = HashMap::new();
        c.paths.iter().for_each(|(_, p)| {
            protos.entry(p.key.group).or_default().insert(p.key.proto);
        });
        let mut inside: HashMap<u32, (Vec<u32>, BTreeSet<Proto>)> = HashMap::new();
        let mut all = vec![];
        for (i, g) in c.groups.iter() {
            let Some(k) = &g.kernel else { continue };
            let id = c.id_base + GROUP_OFFSET + i;
            let by = protos.remove(&i).unwrap_or_default();
            for (m, _) in k {
                let e = inside.entry(*m).or_default();
                e.0.push(id);
                e.1.extend(&by);
            }
            let hop = |(m, w): &(u32, u8)| Some((c.singles.v.get(*m as usize)?.as_ref()?.key, *w, Some(c.id_base + m)));
            all.push(Object {
                id,
                vrf: Some(g.key.vrf),
                v6: g.key.v6,
                refs: g.refs,
                since: g.since,
                installed: true,
                left: g.dies.map(|t| t.saturating_duration_since(Instant::now()).as_secs()),
                protos: by,
                hops: k.iter().filter_map(hop).collect(),
                dependents: vec![],
                resilient: g.key.resilient,
            });
        }
        for (i, s) in c.singles.iter() {
            let (dependents, protos) = inside.remove(&i).unwrap_or_default();
            let hops = vec![(s.key, s.key.weight.max(1), None)];
            all.push(Object { id: c.id_base + i, vrf: None, v6: s.key.v6, refs: s.refs, since: s.since, installed: s.installed, left: None, protos, hops, dependents, resilient: None });
        }
        all.sort_by_key(|o| o.id);
        all
    }

    /// `vrf_of` tells where an interface is.
    pub fn show_objects(&self, w: &Wanted, ifname: &dyn Fn(u32) -> String, vrf_of: &dyn Fn(u32) -> u32, js: bool) -> Result<String, Json> {
        let vrf_name = |v: u32| if v == 0 { "default".into() } else { ifname(v) };
        let (mut s, mut j) = (String::new(), vec![]);
        for o in self.objects() {
            let group = o.hops.iter().any(|h| h.2.is_some());
            let vrf = o.vrf.unwrap_or_else(|| o.hops.first().filter(|h| h.0.ifindex != 0).map_or(0, |h| vrf_of(h.0.ifindex)));
            let other = w.id.is_some_and(|i| i != o.id) || w.vrf.is_some_and(|v| v != vrf) || w.v6.is_some_and(|v| v != o.v6)
                || w.single && group || w.proto.is_some_and(|p| !o.protos.contains(&p));
            if other {
                continue;
            }
            let by: Vec<&str> = o.protos.iter().map(|p| p.name()).collect();
            let afi = if o.v6 { "IPv6" } else { "IPv4" };
            if js {
                let hop = |(h, weight, _): &(Rnh, u8, Option<u32>)| {
                    let mut j = json!({ "weight": *weight as u32, "active": true, "fib": o.installed });
                    if let Some(a) = h.gw {
                        j["ip"] = json!(a.to_string());
                        j["afi"] = json!(if a.is_ipv4() { "ipv4" } else { "ipv6" });
                    }
                    if h.ifindex == 0 {
                        j["unreachable"] = json!(true);
                        j["blackhole"] = json!(true);
                    } else {
                        j["directlyConnected"] = json!(h.gw.is_none());
                        j["interfaceIndex"] = json!(h.ifindex);
                        j["interfaceName"] = json!(ifname(h.ifindex));
                    }
                    if h.onlink {
                        j["onLink"] = json!(true);
                    }
                    encap_json(&h.encap, &mut j);
                    j
                };
                let mut one = json!({
                    "type": "zebra", "refCount": o.refs, "uptime": ago(o.since), "vrf": vrf_name(vrf), "afi": afi, "nexthopCount": o.hops.len(), "valid": true,
                    "installed": o.installed, "protocols": by, "nexthops": o.hops.iter().map(hop).collect::<Vec<_>>(),
                });
                if group {
                    one["depends"] = o.hops.iter().filter_map(|h| h.2).collect();
                }
                if !o.dependents.is_empty() {
                    one["dependents"] = o.dependents.iter().copied().collect();
                }
                if let Some(t) = o.left {
                    one["secondsToDeletion"] = json!(t);
                }
                if let Some(r) = o.resilient {
                    (one["buckets"], one["idleTimer"], one["unbalancedTimer"]) = (json!(r.buckets), json!(r.idle), json!(r.unbalanced));
                }
                j.push((o.id.to_string(), one));
                continue;
            }
            let ids = |v: &mut dyn Iterator<Item = u32>| v.map(|i| format!(" ({i})")).collect::<String>();
            let _ = write!(s, "ID: {} (zebra)\n     RefCnt: {}", o.id, o.refs);
            if let Some(t) = o.left {
                let _ = write!(s, " Time to Deletion: {t} s");
            }
            let _ = writeln!(s, "\n     Uptime: {}\n     VRF: {}({afi})\n     Nexthop Count: {}\n     Valid{}", ago(o.since), vrf_name(vrf), o.hops.len(), if o.installed { ", Installed" } else { "" });
            if !by.is_empty() {
                let _ = writeln!(s, "     Routes of: {}", by.join(" "));
            }
            if group {
                let _ = writeln!(s, "     Depends:{}", ids(&mut o.hops.iter().filter_map(|h| h.2)));
            }
            for (h, weight, _) in &o.hops {
                let _ = match (h.gw, h.ifindex) {
                    (_, 0) => write!(s, "       unreachable (blackhole)"),
                    (Some(a), i) => write!(s, "       via {a}, {}", ifname(i)),
                    (None, i) => write!(s, "       is directly connected, {}", ifname(i)),
                };
                let _ = writeln!(s, "{}{}, weight {weight}", if h.onlink { " onlink" } else { "" }, fmt_encap(&h.encap));
            }
            if !o.dependents.is_empty() {
                let _ = writeln!(s, "     Dependents:{}", ids(&mut o.dependents.iter().copied()));
            }
            if let Some(r) = o.resilient {
                let _ = writeln!(s, "     Buckets: {} Idle Timer: {} Unbalanced Timer: {}", r.buckets, r.idle, r.unbalanced);
            }
        }
        if js { Err(Json::from_iter(j)) } else { Ok(s) }
    }
}
