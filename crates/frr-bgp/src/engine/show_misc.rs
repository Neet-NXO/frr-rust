//! Commands that look at one part of the state: next hops, instances, table
//! statistics, labels, damping, lists.

use super::export::Group;
use super::show::{uptime, Cursor};
use super::show_path::{date, rd_of, when};
use super::show_peer::{camel, epoch, ok, pretty, title};
use super::*;
use crate::config::Bandwidth;
use crate::wire::aspath;
use crate::blob::Blob;
use crate::policy::RmCtx;
use crate::wire::nlri::{self, KeyRef};
use serde_json::{json, Map, Value};
use std::fmt::Write;

fn on(b: bool) -> &'static str {
    if b { "Enabled" } else { "Disabled" }
}

fn ago(at: Instant) -> String {
    date(epoch(at) as i64)
}

/// Like `%g`: six significant digits.
fn general(x: f64) -> String {
    if x != 0.0 && !(1e-4..999_999.5).contains(&x.abs()) {
        let s = format!("{x:.5e}");
        let (m, e) = s.split_once('e').unwrap_or((&s, "0"));
        let m = if m.contains('.') { m.trim_end_matches('0').trim_end_matches('.') } else { m };
        let e: i32 = e.parse().unwrap_or(0);
        return format!("{m}e{}{:02}", if e < 0 { '-' } else { '+' }, e.abs());
    }
    let digits = if x == 0.0 { 0 } else { x.abs().log10().floor() as i32 };
    let s = format!("{x:.*}", (5 - digits).max(0) as usize);
    if s.contains('.') { s.trim_end_matches('0').trim_end_matches('.').into() } else { s }
}

fn target(b: &[u8; 8]) -> String {
    attr::ecomm_string(&Attrs { ecomm: Blob::new(b), ..Default::default() })
}

fn targets(l: &[[u8; 8]]) -> String {
    l.iter().map(target).collect::<Vec<_>>().join(" ")
}

impl Engine {
    pub(super) fn vname(&self, inst: usize) -> &str {
        self.insts[inst].conf.vrf.as_deref().unwrap_or("default")
    }

    fn pretty_name(&self, inst: usize) -> String {
        format!("VRF {}", self.vname(inst))
    }

    /// All tables that exist.
    fn tables(&self) -> impl Iterator<Item = (usize, Family, &Tab)> {
        self.insts.iter().enumerate().flat_map(|(n, i)| i.tabs.iter().zip(FAMILIES).filter_map(move |(t, f)| Some((n, f, &**t.as_ref()?))))
    }

    // ---- next hops --------------------------------------------------------

    pub(super) fn show_nexthops(&self, inst: usize, r: &[&str], js: bool) -> String {
        let (mut detail, mut only, mut v6) = (false, None, None);
        for w in r {
            match *w {
                "detail" => detail = true,
                "ipv4" => v6 = Some(false),
                "ipv6" => v6 = Some(true),
                a => match a.parse::<IpAddr>() {
                    Ok(a) => only = Some(a),
                    Err(_) => return "% Unknown command\n".into(),
                },
            }
        }
        detail |= only.is_some();
        // Global addresses of next hops that are used by their link-local one.
        let mut global: HashMap<u32, BTreeSet<IpAddr>> = HashMap::new();
        for (_, e) in self.store.iter().filter(|(_, e)| e.attrs.x().nh_ll.is_some()) {
            if self.nhs.list.get(e.nh as usize).is_some_and(|n| scope::bare(n.addr) != scope::bare(e.attrs.nexthop)) {
                global.entry(e.nh).or_default().insert(scope::bare(e.attrs.nexthop));
            }
        }
        let named = |n: usize, a: IpAddr| global.get(&(n as u32)).is_some_and(|l| l.contains(&a));
        let mut list: Vec<(usize, &Nh)> = self
            .nhs
            .list
            .iter()
            .enumerate()
            .filter(|(i, n)| n.refs > 0 && n.inst as usize == inst && v6.is_none_or(|v| n.addr.is_ipv6() == v) && only.is_none_or(|a| scope::bare(n.addr) == a || named(*i, a)))
            .collect();
        list.sort_by_key(|n| (n.1.addr, n.1.color));
        // Paths by next hop.
        let mut paths: HashMap<u32, (usize, Vec<(usize, Family, String, Option<nlri::RouteDist>, u32)>)> = HashMap::new();
        for (i, f, t) in self.tables() {
            for d in t.t.iter() {
                let best = t.t.best(d).copied();
                for p in t.t.paths(d) {
                    let nh = self.store.get(p.attr).nh;
                    if !self.nhs.list.get(nh as usize).is_some_and(|n| n.inst as usize == inst) {
                        continue;
                    }
                    let e = paths.entry(nh).or_default();
                    e.0 += 1;
                    if detail {
                        let used = best.is_some_and(|b| b == *p);
                        let flags = 0x400 | (used as u32) << 3 | (self.nhs.list[nh as usize].ok as u32) << 4 | ((p.flags & P_MULTIPATH != 0) as u32) << 11;
                        e.1.push((i, f, t.t.key(d).display(f), rd_of(f, t.t.key(d)), flags));
                    }
                }
            }
        }
        if only.is_some() && list.is_empty() {
            return if js { "{}\n".into() } else { "specified nexthop does not have entry\n".into() };
        }
        let mut o = String::from("Current BGP nexthop cache:\n");
        let mut j = [Map::new(), Map::new()];
        for (n, h) in list {
            let addr = scope::bare(h.addr);
            let peer = self.live_peers().find(|p| p.inst == inst && p.addr == Some(h.addr)).map(|p| p.name());
            let none = (0, vec![]);
            let (count, used) = paths.get(&(n as u32)).unwrap_or(&none);
            let ifname = self.ifaces.get(&h.ifindex).map(|i| i.name.as_str());
            let from = peer.as_ref().map_or(String::new(), |p| format!(", peer {p}"));
            let mut v = json!({ "valid": h.ok, "complete": h.ok });
            let color = if h.color == 0 { String::new() } else { format!(" SR-TE color {} -", h.color) };
            if h.color != 0 {
                v["srteColor"] = h.color.into();
            }
            if h.ok {
                let _ = writeln!(o, " {addr}{color} valid [IGP metric {}], #paths {count}{from}", h.metric);
                v["igpMetric"] = h.metric.into();
                if let Some(p) = &h.resolved {
                    let _ = writeln!(o, "  Resolved prefix {p}");
                    v["resolvedPrefix"] = p.to_string().into();
                }
                let mut hops = vec![];
                for (gate, ifindex) in &h.gates {
                    let name = self.ifaces.get(ifindex).map(|i| i.name.as_str()).unwrap_or("unknown");
                    let mut g = json!({ "interfaceName": name, "ifindex": ifindex });
                    let _ = match gate {
                        Some(a) => writeln!(o, "  gate {a}, if {name}, ifindex {ifindex}"),
                        None => writeln!(o, "  if {name}, ifindex {ifindex}"),
                    };
                    if let Some(a) = gate {
                        g["ip"] = a.to_string().into();
                    }
                    hops.push(g);
                }
                if let Some(name) = ifname.filter(|_| h.gates.is_empty()) {
                    let _ = writeln!(o, "  if {name}, ifindex {}", h.ifindex);
                    hops.push(json!({ "interfaceName": name, "ifindex": h.ifindex }));
                }
                v["nexthops"] = hops.into();
            } else {
                let _ = writeln!(o, " {addr} invalid, #paths {count}{from}");
            }
            if let Some(l) = global.get(&(n as u32)) {
                let l: Vec<String> = l.iter().map(|a| a.to_string()).collect();
                let _ = writeln!(o, "  Global address: {}", l.join(", "));
                v["globalAddresses"] = l.into();
            }
            v["pathCount"] = (*count).into();
            if let Some(p) = peer {
                v["peer"] = p.into();
            }
            let _ = writeln!(o, "  Last update: {}", ago(h.at));
            let (at, text) = when(h.at.elapsed().as_secs());
            v["lastUpdate"] = if detail { json!({ "epoch": at, "string": date(at) }) } else { at.into() };
            v["lastUpdateStr"] = text.into();
            if detail {
                let _ = writeln!(o, "  Paths:");
                let mut l = vec![];
                for (i, f, name, rd, flags) in used {
                    let (afi, safi) = f.afi_safi();
                    let _ = writeln!(o, "    {afi}/{safi} {name} {} flags {flags:#x}", self.pretty_name(*i));
                    let (afi, safi) = title(*f).split_once(' ').unwrap_or((title(*f), ""));
                    let mut x = json!({ "afi": afi, "safi": safi.to_lowercase(), "prefix": name, "vrf": self.vname(*i),
                        "flags": { "bestpath": flags & 8 != 0, "valid": flags & 16 != 0, "counted": true, "multipath": flags & 0x800 != 0 } });
                    if let Some(rd) = rd {
                        x["rd"] = rd.to_string().into();
                    }
                    l.push(x);
                }
                v["paths"] = l.into();
            }
            j[addr.is_ipv6() as usize].insert(addr.to_string(), v);
        }
        let [a, b] = j;
        if js { pretty(&json!({ "ipv4": a, "ipv6": b })) } else { o }
    }

    // ---- instances --------------------------------------------------------

    pub(super) fn show_vrfs(&self, only: Option<&str>, js: bool) -> String {
        let mut o = String::from("Type  Id     routerId          #PeersCfg  #PeersEstb  Name                                 \n             L3-VNI            RouterMAC              Interface\n");
        let mut all = Map::new();
        for (n, i) in self.insts.iter().enumerate().filter(|(n, _)| only.is_none_or(|v| self.vname(*n) == v)) {
            let c = &i.conf;
            let kind = if c.vrf.is_none() { "DFLT" } else if c.view { "VIEW" } else { "VRF" };
            let peers = self.live_peers().filter(|p| p.inst == n);
            let (cfg, up) = peers.fold((0, 0), |a, p| (a.0 + 1, a.1 + p.sess.is_some() as u32));
            let l3 = self.evpn.l3.get(&n);
            let mac = nlri::octets(&l3.map_or([0; 6], |l| l.mac));
            let vni = l3.map_or(0, |l| l.vni);
            let svi = l3.and_then(|l| self.ifaces.get(&self.evpn.vnis.get(&l.vni)?.svi)).map_or("unknown", |i| i.name.as_str());
            let _ = writeln!(o, "{kind:<4}  {:<5}  {:<16}  {cfg:<9}  {up:<10}  {:<37}\n             {vni:<16}  {mac:<21}  {svi:<20}", i.vrf.0 as i32, i.router_id, self.vname(n));
            let listen: Map<_, _> = c.listen_ranges.iter().map(|r| (r.0.to_string(), json!({ "peerGroup": r.1 }))).collect();
            let mut fams = Map::new();
            for f in FAMILIES {
                let a = &c.af[f as usize];
                if *a == Default::default() && !matches!(f, Family::V4Unicast | Family::V6Unicast) {
                    continue;
                }
                let mut v = json!({ "afi": title(f) });
                if let Some(m) = a.max_paths {
                    v["ebgpMaximumPaths"] = m.into();
                }
                if let Some(m) = a.max_paths_ibgp {
                    v["ibgpMaximumPaths"] = m.into();
                    v["equalClusterLength"] = a.equal_cluster.into();
                }
                if let Some((e, i, l)) = a.distance {
                    (v["ebgpDistance"], v["ibgpDistance"], v["localDistance"]) = (e.into(), i.into(), l.into());
                }
                v["network"] = a.networks.iter().map(|n| (n.prefix.to_string(), n.route_map.as_ref().map_or(json!({}), |r| json!({ "routeMap": r })))).collect::<Map<_, _>>().into();
                v["aggregateAddress"] = a.aggregates.iter().map(|n| (n.prefix.to_string(), {
                    let mut m = Map::new();
                    m.extend(n.as_set.then(|| ("asSet".into(), true.into())));
                    m.extend(n.summary_only.then(|| ("summaryOnly".into(), true.into())));
                    m.extend(n.route_map.as_ref().map(|r| ("routeMap".into(), r.as_str().into())));
                    Value::from(m)
                })).collect::<Map<_, _>>().into();
                fams.insert(camel(f).into(), v);
            }
            let mut all_of = json!({
                "type": kind, "vrfId": i.vrf.0 as i32, "routerId": i.router_id.to_string(), "as": c.asn, "numConfiguredPeers": cfg, "numEstablishedPeers": up,
                "l3vni": vni, "rmac": mac, "interface": svi, "grRestartTime": c.gr_restart_time, "grStalePathTime": c.gr_stale_time,
                "grSelectDeferTime": c.gr_select_defer, "grMode": if c.gr_disable { "Disabled" } else if c.gr_restart { "Restarter" } else { "Helper" },
                "waitForFibSet": c.suppress_fib_pending, "gShutEnabled": c.graceful_shutdown, "rrAllowOutboundPolicy": c.rr_outbound_policy,
                "noClientToClientReflection": !c.client_to_client, "dynamicNeighListen": listen, "addressFamilyInfo": fams,
            });
            for (v6, k) in [(0, "V4"), (1, "V6")] {
                all_of[format!("defaultOriginate{k}")] = c.evpn.default_originate[v6].into();
                if let Some(m) = c.evpn.advertise[v6].as_ref().and_then(|a| a.route_map.as_ref()) {
                    all_of[format!("advertise{k}UnicastRoutemap")] = m.as_str().into();
                }
            }
            if let Some(rd) = c.evpn.rd {
                all_of["rd"] = rd.to_string().into();
            }
            for (dir, k) in ["routeTargetImport", "routeTargetExport"].into_iter().enumerate() {
                let t = &c.evpn.targets;
                let mut l: Vec<String> = t.list[dir].iter().map(|t| target(t).trim_start_matches("RT:").to_string()).collect();
                l.extend(t.any_as.iter().filter(|_| dir == 0).map(|v| format!("*:{v}")));
                if t.auto[dir] {
                    l.push("auto".into());
                }
                if !l.is_empty() {
                    all_of[k] = l.into();
                }
            }
            if c.listen_limit != crate::config::LISTEN_LIMIT {
                all_of["dynamicNeighLimit"] = c.listen_limit.into();
            }
            if let Some(id) = c.cluster_id {
                all_of["bgpClusterId"] = Ipv4Addr::from(id).to_string().into();
            }
            if let Some((keepalive, hold)) = c.timers {
                all_of["keepaliveTimer"] = keepalive.into();
                all_of["holdTimer"] = hold.into();
                all_of["sendHoldTimer"] = (hold as u32 * 2).into();
            }
            all.insert(self.vname(n).into(), all_of);
        }
        let n = all.len();
        if js {
            return pretty(&json!({ "vrfs": all, "totalVrfs": n }));
        }
        if only.is_none() {
            let _ = writeln!(o, "\nTotal number of VRFs (including default): {n}");
        }
        o
    }

    pub(super) fn show_views(&self) -> String {
        let mut o = String::from("Defined BGP views:\n");
        for (n, i) in self.insts.iter().enumerate() {
            let _ = writeln!(o, "\t{} (AS{})", self.vname(n), self.asn(i.conf.asn));
        }
        o
    }

    pub(super) fn show_router(&self, js: bool) -> String {
        let Some(c) = self.insts.first().map(|i| &i.conf) else { return String::new() };
        let fib = self.insts.iter().any(|i| i.conf.suppress_fib_pending);
        if js {
            return pretty(&json!({
                "bgpStartedAt": epoch(self.start), "bgpStartedGracefully": false, "bgpGshutEnabled": c.graceful_shutdown, "bgpInMaintenanceMode": c.graceful_shutdown,
                "bgpInstanceCount": self.insts.len(), "bgpWaitForFibSet": fib, "bgpUpdateDelayTime": c.update_delay, "bgpEstablishWaitTime": c.establish_wait,
            }));
        }
        let mut o = format!("BGP started at {}\n", ago(self.start));
        let _ = writeln!(o, "Number of BGP instances (including default): {}\nBGP Graceful Shutdown is {}\nBGP suppress FIB pending is {}\nBGP Global Update Delay Timers:\n  Update Delay Time: {}s\n  Establish Wait Time: {}s", self.insts.len(), on(c.graceful_shutdown).to_lowercase(), on(fib).to_lowercase(), c.update_delay, c.establish_wait);
        o
    }

    pub(super) fn show_bestpath(&self, inst: usize, js: bool) -> String {
        let c = &self.insts[inst].conf;
        let bw = match c.bandwidth {
            Bandwidth::All => "ecmp",
            Bandwidth::Ignore => "ignore",
            Bandwidth::SkipMissing => "skip-missing",
            Bandwidth::DefaultWeight => "default-weight-for-missing",
        };
        if js {
            return pretty(&json!({ self.vname(inst): { "bestPath": {
                "asPathIgnore": c.aspath_ignore, "asPathConfed": c.aspath_confed, "asPathMultiPathRelax": c.multipath_relax, "asPathMultiPathRelaxAsSet": c.multipath_as_set,
                "peerTypeRelax": c.peer_type_relax, "compareRouterId": c.compare_router_id, "medConfed": c.med_confed, "medMissingAsWorst": c.med_missing_worst,
                "linkBwHandling": bw, "alwaysCompareMed": c.always_compare_med, "deterministicMed": c.deterministic_med,
            } } }));
        }
        let mut o = format!("{}\nBest Path Selection Criteria:\n", self.pretty_name(inst));
        for (what, v) in [("Ignore AS path", c.aspath_ignore), ("Include confederation ASNs in AS path", c.aspath_confed)] {
            let _ = writeln!(o, "  {what} is {}", on(v));
        }
        let _ = writeln!(o, "  AS path multi-path-relax is {}{}", on(c.multipath_relax), if c.multipath_relax && c.multipath_as_set { " (aggregate ASes as AS-SET)" } else { "" });
        for (what, v) in [("Peer type relax", c.peer_type_relax), ("Compare router ID", c.compare_router_id), ("BGP bestpath MED confed", c.med_confed), ("BGP bestpath MED missing-as-worst", c.med_missing_worst)] {
            let _ = writeln!(o, "  {what} is {}", on(v));
        }
        let _ = writeln!(o, "  Link Bandwidth handling set to: {bw}\n  Always compare MED is {}\n  Deterministic MED is {}", on(c.always_compare_med), on(c.deterministic_med));
        o
    }

    pub(super) fn show_redistribute(&self, inst: usize, f: Family, js: bool) -> String {
        let mut o = String::new();
        let mut j = Map::new();
        for (proto, metric, map) in &self.insts[inst].conf.af[f as usize].redistribute {
            let mut v = json!({});
            let _ = write!(o, "  redistribute {proto}");
            if let Some(m) = metric {
                let _ = write!(o, " metric {m}");
                v["metric"] = (*m).into();
            }
            if let Some(m) = map {
                let _ = write!(o, " route-map {m}");
                v["routeMap"] = m.as_str().into();
            }
            o.push('\n');
            j.insert(proto.clone(), json!([v]));
        }
        if js { pretty(&json!({ "redistribute": j })) } else { o }
    }

    /// `show bgp route-leak`
    pub(super) fn show_leaks(&self, inst: usize, f: Family, js: bool) -> String {
        let v = &self.insts[inst].conf.af[f as usize].vpn;
        let name = self.insts[inst].conf.vrf.as_deref().unwrap_or("default");
        let to: Vec<&str> = (0..self.insts.len()).filter(|&n| self.insts[n].conf.af[f as usize].vpn.import_vrfs.iter().any(|x| x == name)).map(|n| self.vname(n)).collect();
        let (imports, exports) = (v.import || !v.import_vrfs.is_empty(), v.export || !to.is_empty());
        let rd = v.rd.map_or("none".into(), |r| r.to_string());
        let none = |s: String| if s.is_empty() { "none".into() } else { s };
        if js {
            let mut j = json!({ "vrf": name, "afiSafi": camel(f), "importFromVrfs": "none", "importRts": "none", "exportToVrfs": "none", "routeDistinguisher": "none", "exportRts": "none" });
            if imports {
                j["importFromVrfs"] = v.import_vrfs.clone().into();
                j["importRts"] = none(targets(&v.rt_import)).into();
            }
            if exports {
                j["exportToVrfs"] = to.into();
                j["routeDistinguisher"] = rd.into();
                j["exportRts"] = none(targets(&v.rt_export)).into();
            }
            return pretty(&j);
        }
        let mut o = String::new();
        let list = |o: &mut String, l: &mut dyn Iterator<Item = &str>| l.for_each(|x| ok(writeln!(o, "  {x}")));
        if imports {
            let _ = writeln!(o, "This VRF is importing {} routes from the following VRFs:", title(f));
            list(&mut o, &mut v.import_vrfs.iter().map(|s| s.as_str()));
            let _ = writeln!(o, "Import RT(s): {}", targets(&v.rt_import));
        } else {
            let _ = writeln!(o, "This VRF is not importing {} routes from any other VRF", title(f));
        }
        if exports {
            let _ = writeln!(o, "This VRF is exporting {} routes to the following VRFs:", title(f));
            list(&mut o, &mut to.into_iter());
            let _ = writeln!(o, "RD: {rd}\nExport RT: {}", targets(&v.rt_export));
        } else {
            let _ = writeln!(o, "This VRF is not exporting {} routes to any other VRF", title(f));
        }
        o
    }

    /// `show bgp import-check-table`: networks and whether the RIB has them.
    pub(super) fn show_import_check(&self, inst: usize, detail: bool, js: bool) -> String {
        let i = &self.insts[inst];
        let mut o = String::from("Current BGP import check cache:\n");
        let mut j = [Map::new(), Map::new()];
        for f in [Family::V4Unicast, Family::V6Unicast] {
            for n in i.conf.af[f as usize].networks.iter().filter(|n| i.conf.import_check && !n.backdoor) {
                let r = i.rib_routes.get(&n.prefix);
                let mut v = json!({ "valid": r.is_some(), "complete": r.is_some(), "pathCount": 1 });
                let _ = match r {
                    Some(r) => writeln!(o, " {} valid [IGP metric {}], #paths 1", n.prefix, r.1),
                    None => writeln!(o, " {} invalid, #paths 1", n.prefix),
                };
                if let Some((proto, metric, gateway, distance)) = r {
                    let _ = writeln!(o, "  Resolved prefix {} from {}, distance {distance}", n.prefix, proto.name());
                    v["igpMetric"] = (*metric).into();
                    v["resolvedPrefix"] = n.prefix.to_string().into();
                    v["protocol"] = proto.name().into();
                    v["distance"] = (*distance).into();
                    let on = i.rib_more.get(&n.prefix).and_then(|x| self.ifaces.get(&x.1));
                    let mut hop = Map::new();
                    let mut l = vec![];
                    if let Some(a) = gateway {
                        l.push(format!("gate {}", scope::bare(*a)));
                        hop.insert("ip".into(), scope::bare(*a).to_string().into());
                    }
                    if let Some(x) = on {
                        l.push(format!("if {}, ifindex {}", x.name, x.ifindex));
                        hop.insert("interfaceName".into(), x.name.as_str().into());
                        hop.insert("ifindex".into(), x.ifindex.into());
                    }
                    if !l.is_empty() {
                        let _ = writeln!(o, "  {}", l.join(", "));
                    }
                    v["nexthops"] = json!([hop]);
                }
                // The route exists as long as the RIB has it.
                let tab = i.tabs[f as usize].as_ref();
                let path = tab.and_then(|t| {
                    let d = t.t.find(n.prefix.key().as_ref())?;
                    Some((t.t.paths(d).iter().find(|p| p.peer == LOCAL && p.path_id == PID_NETWORK)?, t.t.best(d)))
                });
                if let Some((p, _)) = path {
                    let (at, text) = when((self.now() - p.time) as u64);
                    let _ = writeln!(o, "  Last update: {}", date(at));
                    v["lastUpdate"] = if detail { json!({ "epoch": at, "string": date(at) }) } else { at.into() };
                    v["lastUpdateStr"] = text.into();
                }
                if detail {
                    let best = path.is_some_and(|(p, b)| b == Some(p));
                    let state = match path {
                        Some(_) if best => "valid, best",
                        Some(_) => "valid",
                        None => "waits for a route in the RIB",
                    };
                    let (afi, safi) = f.afi_safi();
                    let _ = writeln!(o, "  Paths:\n    {afi}/{safi} {} {} {state}", n.prefix, self.pretty_name(inst));
                    let (afi, safi) = title(f).split_once(' ').unwrap_or((title(f), ""));
                    v["paths"] = json!([{ "afi": afi, "safi": safi.to_lowercase(), "prefix": n.prefix.to_string(), "vrf": self.vname(inst),
                        "flags": { "bestpath": best, "valid": path.is_some(), "counted": path.is_some(), "multipath": false } }]);
                }
                j[f as usize].insert(n.prefix.to_string(), v);
            }
        }
        let [a, b] = j;
        if js { pretty(&json!({ "ipv4": a, "ipv6": b })) } else { o }
    }

    // ---- update groups ----------------------------------------------------

    pub(super) fn show_groups(&self, inst: usize, fam: Option<Family>, r: &[&str], js: bool, cur: &mut Option<Cursor>) -> String {
        // Each group has just one part.
        let r = match r {
            ["subgroup-id", r @ ..] if !r.is_empty() => r,
            r => r,
        };
        let (only, what) = match r {
            [] => (None, ""),
            [w @ ("advertise-queue" | "advertised-routes" | "packet-queue" | "statistics")] => (None, *w),
            [n] => (n.parse::<usize>().ok(), ""),
            [n, w @ ("advertise-queue" | "advertised-routes" | "packet-queue")] => (n.parse::<usize>().ok(), *w),
            _ => return "% Unknown command\n".into(),
        };
        let mut n = 0;
        let begun = cur.as_ref().and_then(|c| c.group);
        let mut list: Vec<(usize, Family, &Tab, &Group)> = vec![];
        for (f, t) in FAMILIES.into_iter().zip(&self.insts[inst].tabs).filter_map(|(f, t)| Some((f, &**t.as_ref()?))) {
            for g in &t.groups {
                n += 1;
                if fam.is_none_or(|x| x.table() == f) && begun.map_or(only.is_none_or(|o| o == n), |t| t == g.since) {
                    list.push((n, f, t, g));
                }
            }
        }
        if what == "statistics" {
            return format!(
                "Update groups: {n}\nNeighbors in them: {}\nPrefixes advertised: {}\nPrefixes waiting: {}\n",
                list.iter().map(|x| x.3.members.len()).sum::<usize>(), list.iter().map(|x| x.3.advertised).sum::<usize>(), list.iter().map(|x| x.3.waiting()).sum::<usize>()
            );
        }
        if what == "advertised-routes" {
            // One after the other would need too much memory at once.
            let Some((f, id, since)) = list.first().and_then(|(_, f, _, g)| Some((*f, g.members.first()?.id, g.since))) else {
                return match (cur.take(), js) {
                    // It has gone since the last part.
                    (Some(_), _) => "% This update group does not exist any more\n".into(),
                    (_, true) => "{}\n".into(),
                    _ => String::new(),
                };
            };
            let o = self.show_advertised(inst, self.peer(id).fam(f), id, None, false, js, cur, &|_, _| true);
            if let Some(c) = cur {
                c.group = Some(since);
            }
            return o;
        }
        let mut o = String::new();
        let mut j = Map::new();
        for (n, f, t, g) in list {
            let queued: usize = g.members.iter().filter_map(|m| Some(self.peer(m.id).sess.as_ref()?.out.queued.load(Relaxed))).sum();
            if what == "packet-queue" || what == "advertise-queue" {
                let (l, unit) = if what == "packet-queue" { (queued, "octets of packets") } else { (g.waiting(), "prefixes") };
                let _ = writeln!(o, "update group {n}, subgroup {n}\n  {l} {unit} waiting");
                continue;
            }
            let p = self.peer(g.members.first().map_or(LOCAL, |m| m.id));
            let (at, text) = when(g.since.elapsed().as_secs());
            let af = p.af(p.fam(f));
            let (afi, safi) = title(f).split_once(' ').unwrap_or((title(f), ""));
            let names: Vec<String> = g.members.iter().map(|m| self.peer(m.id).name()).collect();
            let _ = writeln!(o, "Update-group {n}:\n  Created: {}", date(at));
            let mut v = json!({ "groupCreateTime": { "epoch": at, "epochString": date(at) }, "afi": afi, "safi": safi.to_lowercase(), "grpCreateTimeStr": &text });
            if let Some(m) = af.and_then(|a| a.rmap_out.as_ref()) {
                let _ = writeln!(o, "  Outgoing route map: {m}");
                v["outRouteMap"] = m.as_str().into();
            }
            let _ = writeln!(o, "  MRAI value (seconds): {}", p.conf.adv_interval);
            v["minRouteAdvInt"] = p.conf.adv_interval.into();
            if let Some(l) = &p.conf.local_as {
                let w = |on: bool, s: &'static str| if on { s } else { "" };
                let _ = writeln!(o, "  Local AS {}{}{}{}", l.asn, w(l.no_prepend, " no-prepend"), w(l.replace_as, " replace-as"), w(l.dual_as, " dual-as"));
                v["localAs"] = l.asn.into();
                v["noPrepend"] = l.no_prepend.into();
                v["replaceLocalAs"] = l.replace_as.into();
                v["dualAs"] = l.dual_as.into();
            }
            let coalesce = self.insts[inst].conf.coalesce_ms;
            let _ = writeln!(
                o,
                "\n  Update-subgroup {n}:\n    Created: {}\n    Coalesce Time: {coalesce}\n    Version: {}\n    Packet queue length: {queued}\n    Adj-out list count: {}\n    Advertise list: {}\n    Max packet size: {}",
                date(at), t.version, g.advertised, if g.waiting() == 0 { "empty" } else { "not empty" }, g.p.max_message()
            );
            let _ = writeln!(o, "    Peers:");
            names.iter().for_each(|n| ok(writeln!(o, "      - {n}")));
            o.push('\n');
            v["subGroup"] = json!([{ "subGroupId": n, "groupCreateTime": { "epoch": at, "epochString": date(at) }, "subGrpCreateTimeStr": text, "coalesceTime": coalesce, "version": t.version, "adjListCount": g.advertised, "needsRefresh": false,
                "packetQueueInfo": { "qeueueLen": queued }, "peers": names }]);
            j.insert(n.to_string(), v);
        }
        if js { pretty(&json!({ self.vname(inst): j })) } else { o }
    }

    // ---- tables -----------------------------------------------------------

    /// `show bgp statistics`
    pub(super) fn show_statistics(&self, inst: usize, fams: &[Family], js: bool) -> String {
        let mut o = String::new();
        let mut all = Map::new();
        for &f in fams {
            let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() else {
                let (a, s) = f.afi_safi();
                let _ = writeln!(o, "% No RIB exist's for the AFI({a})/SAFI({s})");
                continue;
            };
            let bits = if f.afi_safi().0 == 1 { 32 } else { 128 };
            let (mut n, mut plen, mut paths, mut free, mut nested, mut aggregates, mut space) = (0u64, 0u64, 0u64, 0u64, 0u64, 0u64, 0f64);
            let (mut hops_max, mut hops, mut size_max, mut size, mut highest, mut redist, mut local) = (0u64, 0u64, 0, 0, 0, 0u64, 0u64);
            let mut lens = [0u64; 129];
            // Prefixes come in order, so those around one are on this stack.
            let mut around: Vec<Prefix> = vec![];
            for d in tab.t.sorted() {
                if tab.t.paths(d).is_empty() {
                    continue;
                }
                n += 1;
                if let Some(p) = tab.t.key(d).prefix(f) {
                    plen += p.len as u64;
                    lens[p.len as usize] += 1;
                    while around.last().is_some_and(|q| !q.contains(&p)) {
                        around.pop();
                    }
                    if around.is_empty() {
                        free += 1;
                        space += 2f64.powi(bits - p.len as i32);
                    } else {
                        nested += 1;
                    }
                    around.push(p);
                }
                for p in tab.t.paths(d) {
                    let a = &self.store.get(p.attr).attrs;
                    paths += 1;
                    aggregates += a.has(attr::F_ATOMIC) as u64;
                    let h = aspath::length(&a.as_path) as u64 + aspath::confed_length(&a.as_path) as u64;
                    hops += h;
                    hops_max = hops_max.max(h);
                    size += a.as_path.len();
                    size_max = size_max.max(a.as_path.len());
                    highest = highest.max(aspath::all_asns(&a.as_path).filter(|a| !aspath::is_private(*a)).max().unwrap_or(0));
                    redist += (p.peer == LOCAL && p.path_id == PID_REDIST) as u64;
                    local += (p.peer == LOCAL && p.path_id == PID_AGGREGATE) as u64;
                }
            }
            let mean = |a: f64, b: u64| if b == 0 { 0.0 } else { a / b as f64 };
            let mut v = json!({ "instance": self.pretty_name(inst) });
            let mut line = |name: &str, key: &str, text: String, val: Value| {
                let _ = if name.starts_with(['%', '/']) { writeln!(o, "{name:>30}: {text:>12}") } else { writeln!(o, "{name:<30}: {text:>12}") };
                v[key] = val;
            };
            let int = |x: u64| (x.to_string(), Value::from(x));
            let real = |x: f64| (format!("{x:.2}"), Value::from(x));
            let four = f.afi_safi().0 == 1;
            let head = format!("BGP {} RIB statistics ({})\n", title(f), self.pretty_name(inst));
            let mut rows = vec![
                ("Total Advertisements", "totalAdvertisements", int(paths)),
                ("Total Prefixes", "totalPrefixes", int(n)),
                ("Average prefix length", "averagePrefixLength", real(mean(plen as f64, n))),
                ("Unaggregateable prefixes", "unaggregateablePrefixes", int(free)),
                ("Maximum aggregateable prefixes", "maximumAggregateablePrefixes", int(nested)),
                ("BGP Aggregate advertisements", "bgpAggregateAdvertisements", int(aggregates)),
                ("Address space advertised", "addressSpaceAdvertised", (general(space), space.into())),
            ];
            if four {
                rows.push(("% announced ", "%announced", real(space * 100.0 / 2f64.powi(32))));
                rows.push(("/8 equivalent ", "/8equivalent", real(space / 2f64.powi(24))));
                rows.push(("/24 equivalent ", "/24equivalent", real(space / 256.0)));
            } else {
                rows.push(("/32 equivalent ", "/32equivalent", (general(space / 2f64.powi(96)), (space / 2f64.powi(96)).into())));
                rows.push(("/48 equivalent ", "/48equivalent", (general(space / 2f64.powi(80)), (space / 2f64.powi(80)).into())));
            }
            rows.extend([
                ("Advertisements with paths", "advertisementsWithPaths", int(paths)),
                ("Longest AS-Path (hops)", "longestAsPath", int(hops_max)),
                ("Average AS-Path length (hops)", "averageAsPathLengthHops", real(mean(hops as f64, paths))),
                ("Largest AS-Path (bytes)", "largestAsPath", int(size_max as u64)),
                ("Average AS-Path size (bytes)", "averageAsPathSizeBytes", real(mean(size as f64, paths))),
                ("Highest public ASN", "highestPublicAsn", int(highest as u64)),
                ("Redistributed routes", "totalRedistributed", int(redist)),
                ("Local aggregates", "totalLocalAggregates", int(local)),
            ]);
            let start = rows.iter().position(|r| r.0 == "Advertisements with paths").unwrap_or(0);
            for (i, (name, key, (text, val))) in rows.into_iter().enumerate() {
                line(name, key, text, val);
                if i + 1 == start {
                    line("", "", String::new(), Value::Null);
                }
            }
            if let Some(m) = v.as_object_mut() {
                m.remove("");
            }
            // The empty row separates the parts.
            let blank = format!("{:<30}: {:>12}\n", "", "");
            o = o.replace(&blank, "\n");
            let at = o.rfind("Total Advertisements").unwrap_or(0);
            o.insert_str(at, &head);
            v["prefixLength"] = lens.iter().enumerate().filter(|x| *x.1 > 0).map(|(l, n)| json!({ l.to_string(): n })).collect::<Vec<_>>().into();
            all.insert(camel(f).into(), json!([v]));
        }
        if js { pretty(&all.into()) } else { o }
    }

    pub(super) fn show_counts(&self, inst: usize, f: Family, id: PeerId, js: bool) -> String {
        let p = self.peer(id);
        let mut c = [0usize; 9];
        if let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() {
            for d in tab.t.iter() {
                let best = tab.t.best(d).copied();
                for x in tab.t.paths(d).iter().filter(|x| x.peer == id) {
                    let ok = self.nhs.list.get(self.store.get(x.attr).nh as usize).is_none_or(|n| n.ok);
                    c[0] += 1;
                    if x.flags & P_FILTERED != 0 {
                        continue;
                    }
                    c[1] += (x.flags & P_DAMPED != 0) as usize;
                    c[4] += (x.flags & (P_STALE | P_LLGR) != 0) as usize;
                    c[5] += ok as usize;
                    c[6] += 1;
                    c[7] += 1;
                    c[8] += (best == Some(*x)) as usize;
                }
            }
        }
        let names = [("Adj-in", c[0]), ("Damped", c[1]), ("Removed", 0), ("History", 0), ("Stale", c[4]), ("Valid", c[5]), ("All RIB", c[6]), ("PfxCt counted", c[7]), ("PfxCt Best Selected", c[8]), ("Useable", c[5]), ("Unsorted", 0)];
        if js {
            return pretty(&json!({ "prefixCountsFor": p.name(), "multiProtocol": camel(f), "pfxCounter": c[7], "ribTableWalkCounters": names.iter().map(|(n, v)| (n.to_string(), Value::from(*v))).collect::<Map<_, _>>() }));
        }
        let mut o = format!("Prefix counts for {}, {}\nPfxCt: {}\n\nCounts from RIB table walk:\n\n", p.name(), title(f), c[7]);
        for (n, v) in names {
            let _ = writeln!(o, "{n:>20}: {v:<10}");
        }
        o
    }

    pub(super) fn show_prefix_filter(&self, f: Family, id: PeerId, js: bool) -> String {
        let p = self.peer(id);
        let Some(l) = &p.orf[f as usize] else { return if js { "{}\n".into() } else { "No functional output\n".into() } };
        let mut o = format!("Address Family: {}\nip{} prefix-list {}.{}: {} entries\n", title(f), if f.afi_safi().0 == 2 { "v6" } else { "" }, p.name(), f.name(), l.rules().len());
        let mut v = vec![];
        for (seq, r) in l.rules() {
            let _ = write!(o, "   seq {seq} {} ", if r.permit { "permit" } else { "deny" });
            let _ = if r.any { write!(o, "any") } else { write!(o, "{}", r.prefix) };
            if r.ge > r.prefix.len {
                let _ = write!(o, " ge {}", r.ge);
            }
            if r.le > r.prefix.len && !r.any {
                let _ = write!(o, " le {}", r.le);
            }
            o.push('\n');
            v.push(json!({ "seq": seq, "type": if r.permit { "permit" } else { "deny" }, "prefix": r.prefix.to_string(), "ge": r.ge, "le": r.le }));
        }
        if js { pretty(&json!({ camel(f): { "entries": v } })) } else { o }
    }

    // ---- attributes -------------------------------------------------------

    /// Values of all attribute sets with their number of uses.
    fn uses<K: std::hash::Hash + Eq>(&self, key: impl Fn(&Attrs) -> Option<K>) -> HashMap<K, usize> {
        let mut m = HashMap::new();
        for (_, e) in self.store.iter() {
            if let Some(k) = key(&e.attrs) {
                *m.entry(k).or_default() += 1;
            }
        }
        m
    }

    pub(super) fn show_attr_info(&self, what: &str, summary: bool) -> String {
        let mut o = String::new();
        let values = |o: &mut String, m: HashMap<String, usize>| {
            for (k, n) in m {
                let _ = writeln!(o, "[{:#x}] ({n}) {k}", crate::store::hash_of(&k));
            }
        };
        let some = |s: String| (!s.is_empty()).then_some(s);
        match what {
            "paths" => {
                o += "Address Refcnt Path\n";
                values(&mut o, self.uses(|a| Some(self.path_text(a))));
            }
            "community-info" => {
                o += "Address Refcnt Community\n";
                values(&mut o, self.uses(|a| some(self.named(attr::comm_string(a)))));
            }
            "large-community-info" => {
                o += "Address Refcnt Large-community\n";
                values(&mut o, self.uses(|a| some(self.named(attr::lcomm_string(a)))));
            }
            _ if summary => {
                let _ = writeln!(o, "{} attribute sets, {} AS paths, {} octets", self.store.len(), self.store.as_paths(), self.store.memory());
            }
            _ => {
                let or = |s: String| if s.is_empty() { "(null)".into() } else { s };
                for (_, e) in self.store.iter() {
                    let (a, x) = (&e.attrs, e.attrs.x());
                    let _ = writeln!(
                        o,
                        "attr[{}] nexthop {}\n\tflags: {} distance: {} med: {} local_pref: {} origin: {} weight: {} label: {} aigp_metric: {}\n\taspath: {} Community: {} Large Community: {}\n\tExtended Community: {}",
                        e.uses(), a.nexthop, a.flags, x.distance, a.med, a.local_pref, a.origin, a.weight, a.label >> 4, x.aigp.unwrap_or(0),
                        self.path_text(a), or(attr::comm_string(a)), or(attr::lcomm_string(a)), or(attr::ecomm_string(a))
                    );
                }
            }
        }
        o
    }

    // ---- labels -----------------------------------------------------------

    /// Labels that are in use, and for what.
    fn label_uses(&self) -> Vec<(String, u32)> {
        let mut v: Vec<(String, u32)> = vec![];
        for (n, i) in self.insts.iter().enumerate() {
            for l in i.vpn_label.iter().flatten().filter(|l| l.auto()) {
                v.push(("VRF".into(), l.value()));
            }
            for (f, t) in FAMILIES.into_iter().zip(&i.tabs) {
                let Some(t) = t else { continue };
                v.extend(t.labels.iter().flat_map(|l| l.iter()).map(|(d, l)| (t.t.key(d).display(f), l)));
            }
            v.extend(self.vpn.nexthop_labels(n).filter_map(|x| Some(("nexthop".into(), x.1?))));
        }
        v.extend(self.vpn.switched.values().filter_map(|l| Some(("l3vpn-bind".into(), (*l)?))));
        v.sort_by_key(|x| x.1);
        v
    }

    pub(super) fn show_labelpool(&self, what: &str, js: bool) -> String {
        let used = self.label_uses();
        let p = &self.labels;
        match what {
            "summary" => {
                let rows = [("Ledger:", "ledger", used.len() + p.waiting().len()), ("InUse:", "inUse", used.len()), ("Requests:", "requests", p.waiting().len()),
                    ("LabelChunks:", "labelChunks", p.chunks.len()), ("Pending:", "pending", p.pending() as usize), ("Reconnects:", "reconnects", 0)];
                if js {
                    return pretty(&rows.iter().map(|r| (r.1.to_string(), Value::from(r.2))).collect::<Map<_, _>>().into());
                }
                let mut o = String::from("Labelpool Summary\n-----------------\n");
                rows.iter().for_each(|r| ok(writeln!(o, "{:<13} {}", r.0, r.2)));
                o
            }
            "ledger" | "inuse" => {
                if js {
                    return pretty(&used.iter().map(|(n, l)| json!({ "prefix": n, "label": l })).collect::<Vec<_>>().into());
                }
                let mut o = String::from("Prefix                Label\n---------------------------\n");
                used.iter().for_each(|(n, l)| ok(writeln!(o, "{n:<18}    {l}")));
                o
            }
            "requests" => {
                let names: Vec<String> = p.waiting().iter().filter_map(|(i, f, d)| Some(self.insts[*i].tabs[*f as usize].as_ref()?.t.key(*d).display(*f))).collect();
                if js {
                    return pretty(&names.iter().map(|n| json!({ "prefix": n })).collect::<Vec<_>>().into());
                }
                let mut o = String::from("Prefix         \n----------------\n");
                names.iter().for_each(|n| ok(writeln!(o, "{n:<18}")));
                o
            }
            "chunks" => {
                let mut o = format!("{:>10} {:>10} {:>10} {:>10}\n-------------------------------------------\n", "First", "Last", "Size", "nfree");
                let mut v = vec![];
                for &(first, size) in &p.chunks {
                    let (last, free) = (first + size - 1, p.free_in(first, size));
                    let _ = writeln!(o, "{first:>10} {last:>10} {size:>10} {free:>10}");
                    v.push(json!({ "first": first, "last": last, "size": size, "numberFree": free }));
                }
                if js { pretty(&v.into()) } else { o }
            }
            _ => "% Unknown command\n".into(),
        }
    }

    /// Paths of an instance with this next hop: (family, prefix).
    fn paths_via(&self, inst: usize, hop: IpAddr) -> Vec<(Family, String)> {
        let mut v = vec![];
        for (_, f, t) in self.tables().filter(|x| x.0 == inst) {
            for d in t.t.iter() {
                if t.t.paths(d).iter().any(|p| self.store.get(p.attr).attrs.nexthop == hop) {
                    v.push((f, t.t.key(d).display(f)));
                }
            }
        }
        v
    }

    pub(super) fn show_label_nexthops(&self, inst: usize, detail: bool) -> String {
        let mut o = String::new();
        for v6 in [false, true] {
            let _ = writeln!(o, "Current BGP label nexthop cache for {}, {}", if v6 { "IPv6" } else { "IPv4" }, self.pretty_name(inst));
            for (hop, label) in self.vpn.nexthop_labels(inst).filter(|x| x.0.is_ipv6() == v6) {
                let paths = self.paths_via(inst, hop);
                let _ = writeln!(o, " {}, label {} #paths {}", scope::bare(hop), label.map_or("(none)".into(), |l| l.to_string()), paths.len());
                if let Some(i) = self.ifaces.get(&scope::of(hop)) {
                    let _ = writeln!(o, "  if {}", i.name);
                }
                if detail {
                    let _ = writeln!(o, "  Paths:");
                    paths.iter().for_each(|(f, p)| ok(writeln!(o, "    {}/{} {p} {}", f.afi_safi().0, f.afi_safi().1, self.pretty_name(inst))));
                }
            }
        }
        o
    }

    pub(super) fn show_label_bind(&self, inst: usize, detail: bool) -> String {
        let mut o = format!("Current BGP mpls-vpn nexthop label bind cache, {}\n", self.pretty_name(inst));
        for ((hop, old), new) in self.vpn.switched.iter().filter(|_| inst == 0) {
            let mut paths = self.paths_via(inst, *hop);
            paths.retain(|p| matches!(p.0, Family::V4Vpn | Family::V6Vpn));
            let _ = writeln!(o, " {hop}, label {}, local label {} #paths {}", old >> 4, new.map_or("(none)".into(), |l| l.to_string()), paths.len());
            if detail {
                let _ = writeln!(o, "  Paths:");
                paths.iter().for_each(|(f, p)| ok(writeln!(o, "    {}/{} {p} {}", f.afi_safi().0, f.afi_safi().1, self.pretty_name(inst))));
            }
        }
        o
    }

    // ---- interfaces and sockets -------------------------------------------

    pub(super) fn show_martians(&self, inst: usize) -> String {
        let mut m: BTreeMap<IpAddr, Vec<&str>> = BTreeMap::new();
        for i in self.ifaces.values().filter(|i| i.vrf == self.insts[inst].vrf) {
            i.addrs.iter().for_each(|a| m.entry(a.addr).or_default().push(&i.name));
        }
        let mut o = String::from("Self nexthop database:\n");
        for (a, names) in m {
            let _ = writeln!(o, "addr: {a}, count: {} :  {},", names.len(), names.join(", "));
        }
        o += "Tunnel-ip database:\n";
        for l in self.evpn.l2.values() {
            let _ = writeln!(o, "addr: {}, count: 1", l.vtep);
        }
        o
    }

    pub(super) fn show_macs(&self) -> String {
        let mut m: BTreeMap<&[u8], Vec<&str>> = BTreeMap::new();
        self.ifaces.values().filter(|i| i.mac.len() == 6).for_each(|i| m.entry(&i.mac).or_default().push(&i.name));
        m.into_iter().map(|(mac, names)| format!("Mac Address: {} {} \n", nlri::octets(mac), names.join(" "))).collect()
    }

    pub(super) fn show_listeners(&self) -> String {
        let mut o = String::from("Name             fd Address\n---------------------------\n");
        for (vrf, fd, addr) in crate::session::listening() {
            let _ = writeln!(o, "{:<16} {fd} {addr}", vrf.as_deref().unwrap_or("default"));
        }
        o
    }

    pub(super) fn show_peer_hash(&self) -> String {
        let mut o = String::new();
        for n in 0..self.insts.len() {
            let _ = writeln!(o, "BGP: {}", self.pretty_name(n));
            for p in self.live_peers().filter(|p| p.inst == n) {
                let _ = writeln!(o, "\tPeer: {} {}", p.addr.map_or("(unspec)".into(), |a| scope::bare(a).to_string()), p.name());
            }
        }
        o
    }

    // ---- damping ----------------------------------------------------------

    pub(super) fn show_damp_conf(&self, inst: usize, fams: &[Family], peer: Option<PeerId>, js: bool) -> String {
        let mut o = String::new();
        let mut all = Map::new();
        for &f in fams {
            let conf = match peer {
                Some(id) => self.peer(id).af(f).and_then(|a| a.damp),
                None => self.insts[inst].conf.af[f.table() as usize].damp,
            };
            if fams.len() > 1 || peer.is_some() {
                let _ = writeln!(o, "\nFor address family: {}", title(f));
            }
            let Some(c) = conf else {
                let _ = writeln!(o, "dampening not enabled for {}", title(f));
                continue;
            };
            let most = c.ceiling() as u32;
            let _ = writeln!(o, "Half-life time: {} min\nReuse penalty: {}\nSuppress penalty: {}\nMax suppress time: {} min\nMax suppress penalty: {most}\n", c.half_life / 60, c.reuse, c.suppress, c.max / 60);
            all.insert(camel(f).into(), json!({ "halfLifeSecs": c.half_life, "reusePenalty": c.reuse, "suppressPenalty": c.suppress, "maxSuppressTimeSecs": c.max, "maxSuppressPenalty": most }));
        }
        match (js, fams) {
            (true, [f]) => pretty(&all.remove(camel(*f)).unwrap_or(json!({}))),
            (true, _) => pretty(&all.into()),
            _ => o,
        }
    }

    /// Flap history, or damped paths only.
    pub(super) fn show_flaps(&self, inst: usize, f: Family, damped: bool, peer: Option<PeerId>, js: bool) -> String {
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_ref() else { return if js { "{}\n".into() } else { String::new() } };
        let mut l: Vec<_> = tab.damp.iter().filter(|(k, _)| peer.is_none_or(|p| p == k.1)).collect();
        l.sort_by_cached_key(|(k, _)| (tab.t.key(k.0).to_key(), k.1, k.2));
        let i = &self.insts[inst];
        let mut o = format!(
            "BGP table version is {}, local router ID is {}, vrf id {}\nDefault local pref {}, local AS {}\n{}{}",
            tab.version, i.router_id, i.vrf.0, i.conf.default_local_pref, self.asn(i.conf.asn), super::show_path::LEGEND,
            if damped { "   Network          From             Reuse    Path\n" } else { "   Network          From            Flaps Duration Reuse    Path\n" }
        );
        let mut j: Map<String, Value> = Map::new();
        let mut n = 0;
        for ((d, id, pid), e) in l {
            let path = tab.t.paths(*d).iter().find(|p| p.peer == *id && p.path_id == *pid);
            let held = path.is_some_and(|p| p.flags & P_DAMPED != 0);
            if damped && !held {
                continue;
            }
            n += 1;
            let p = self.peer(*id);
            let conf = self.damp_conf(*id, p.fam(f));
            let reuse = conf.filter(|_| held).map(|c| uptime(e.reuse_in(&c, self.now()) as u64));
            let status = match (path, held) {
                (None, _) => " h  ",
                (_, true) => " *d ",
                _ => " *  ",
            };
            let (as_path, origin) = path.map_or(Default::default(), |p| {
                let a = &self.store.get(p.attr).attrs;
                (self.path_text(a), ["i", "e", "?"][a.origin.min(2) as usize])
            });
            let sep = if as_path.is_empty() { "" } else { " " };
            let name = tab.t.key(*d).display(f);
            let _ = if damped {
                writeln!(o, "{status} {name:<16} {:<16} {:<8} {as_path}{sep}{origin}", p.name(), reuse.as_deref().unwrap_or(""))
            } else {
                writeln!(o, "{status} {name:<16} {:<15} {:<4} {} {:<8} {as_path}{sep}{origin}", p.name(), e.flaps, uptime((self.now() - e.start) as u64), reuse.as_deref().unwrap_or(""))
            };
            let mut v = json!({ "peerHost": p.name(), "asPath": as_path, "origin": origin });
            if !damped {
                v["bdiFlap"] = e.flaps.into();
            }
            if let Some(r) = reuse {
                v["reuseTimer"] = r.into();
            }
            if let Some(l) = j.entry(name).or_insert_with(|| json!([])).as_array_mut() {
                l.push(v);
            }
        }
        if js {
            let found = j.len();
            return pretty(&json!({
                "vrfId": i.vrf.0, "vrfName": self.vname(inst), "tableVersion": tab.version, "routerId": i.router_id.to_string(), "defaultLocPrf": i.conf.default_local_pref,
                "localAS": i.conf.asn, "routes": j, "totalRoutes": tab.t.len(), "totalPaths": tab.t.path_count(), "numRoutes": found,
            }));
        }
        if n == 0 {
            return String::new();
        }
        let _ = writeln!(o, "\nDisplayed {n} routes and {} total paths", tab.t.path_count());
        o
    }

    // ---- lists of the configuration ---------------------------------------

    /// `kind`: words before the name, such as `community-list`.
    pub(super) fn show_lists(&self, kind: &str, only: Option<&str>, js: bool) -> String {
        let (plain, what) = match kind {
            "as-path" => ("AS path access list", ""),
            "community-list" => ("Community", "Community"),
            "large-community-list" => ("Large community", "large community"),
            _ => ("Extended community", "extended community"),
        };
        // Those with a number come first, and rules in the order in which they are looked at.
        let mut all: BTreeMap<(bool, u32, &str), (&str, BTreeMap<u32, String>)> = BTreeMap::new();
        for line in self.conf.policy_text.lines() {
            let t: Vec<&str> = line.split_whitespace().collect();
            let digits = |n: &str| n.bytes().all(|c| c.is_ascii_digit());
            let (style, name, rest) = match t[..] {
                ["bgp", "as-path", "access-list", name, ref r @ ..] if kind == "as-path" => ("", name, r),
                ["bgp", k, style @ ("standard" | "expanded"), name, ref r @ ..] if k == kind => (style, name, r),
                ["bgp", k, name, ref r @ ..] if k == kind && digits(name) => (if name.len() < 3 { "standard" } else { "expanded" }, name, r),
                _ => continue,
            };
            if only.is_some_and(|o| o != name) {
                continue;
            }
            let rules = &mut all.entry((!digits(name), if digits(name) { name.parse().unwrap_or(0) } else { 0 }, name)).or_insert((style, BTreeMap::new())).1;
            let (seq, rest) = match rest {
                ["seq", s, r @ ..] => (s.parse().unwrap_or(0), r),
                r => (rules.last_key_value().map_or(0, |x| x.0 / 5 * 5) + 5, r),
            };
            rules.insert(seq, rest.join(" "));
        }
        if only.is_some() && all.is_empty() && !js && kind != "as-path" {
            return format!("% Can't find {kind}\n");
        }
        let mut o = String::new();
        let mut j: Map<String, Value> = Map::new();
        for ((named, _, name), (style, rules)) in all {
            let _ = match (kind, named) {
                ("as-path", _) => writeln!(o, "{plain} {name}"),
                (_, false) => writeln!(o, "{plain} {} list {name}", if style == "standard" { style } else { "(expanded) access" }),
                _ => writeln!(o, "Named {what} {style} list {name}"),
            };
            rules.values().for_each(|r| ok(writeln!(o, "    {r}")));
            let rules = rules.iter().map(|(seq, r)| {
                let (action, what) = r.split_once(' ').unwrap_or((r, ""));
                json!({ "sequenceNumber": seq, "type": action, "regExp": what })
            });
            j.insert(name.into(), rules.collect());
        }
        if js { pretty(&j.into()) } else { o }
    }

    // ---- filters ----------------------------------------------------------

    /// Which paths `words` (`prefix-list NAME`, `cidr-only` ...) selects.
    pub(super) fn path_filter<'a>(&'a self, inst: usize, f: Family, words: &[&'a str]) -> Result<Box<dyn Fn(KeyRef<'_>, DestId, &Path) -> bool + 'a>, String> {
        let pol = &self.conf.policies;
        let attrs = move |p: &Path| &self.store.get(p.attr).attrs;
        let v6 = f.afi_safi().0 == 2;
        let missing = |what: &str, n: &str| Err(format!("% {n} is not a valid {what} name\n"));
        Ok(match *words {
            [] => Box::new(|_, _, _| true),
            ["cidr-only"] => Box::new(move |k, _, _| {
                k.prefix(f).is_some_and(|p| match p.addr {
                    IpAddr::V4(a) => p.len != match a.octets()[0] {
                        0..=127 => 8,
                        128..=191 => 16,
                        192..=223 => 24,
                        _ => 255,
                    },
                    _ => false,
                })
            }),
            ["community"] => Box::new(move |_, _, p| !attrs(p).comm.is_empty()),
            ["large-community"] => Box::new(move |_, _, p| !attrs(p).lcomm.is_empty()),
            ["self-originate"] => Box::new(|_, _, p| p.peer == LOCAL && p.path_id < PID_IMPORT),
            ["prefix-list", n] | ["access-list", n] => {
                let n = if words[0] == "access-list" { format!("acl:{n}") } else { n.to_string() };
                let Some(l) = pol.prefix_list(v6, &n) else { return missing(words[0], words[1]) };
                Box::new(move |k, _, _| k.prefix(f).is_some_and(|p| l.permits(&p)))
            }
            ["filter-list", n] => {
                let Some(l) = pol.as_path_lists.get(n) else { return missing("AS-path access-list", n) };
                Box::new(move |_, _, p| l.permits_text(&aspath::to_string(&attrs(p).as_path)))
            }
            ["community-list", n, ref e @ ..] if matches!(e, [] | ["exact-match"]) => {
                let Some(l) = pol.comm_lists.get(n) else { return missing("community-list", n) };
                let exact = !e.is_empty();
                Box::new(move |_, _, p| l.permits(&attrs(p).comm, |r| r.permits_text(&attr::comm_string(attrs(p))), exact, false))
            }
            ["large-community-list", n, ref e @ ..] if matches!(e, [] | ["exact-match"]) => {
                let Some(l) = pol.lcomm_lists.get(n) else { return missing("large-community-list", n) };
                let exact = !e.is_empty();
                Box::new(move |_, _, p| l.permits(&attrs(p).lcomm, |r| r.permits_text(&attr::lcomm_string(attrs(p))), exact, false))
            }
            ["alias", n] => {
                let Some(l) = pol.aliases.get(n) else { return missing("community alias", n) };
                Box::new(move |_, _, p| {
                    let a = attrs(p);
                    let text = format!(" {} {} ", attr::comm_string(a), attr::lcomm_string(a));
                    l.iter().any(|c| text.contains(&format!(" {c} ")))
                })
            }
            ["route-map", n] => {
                if !pol.route_maps.contains_key(n) {
                    return missing("route-map", n);
                }
                Box::new(move |k, _, p| {
                    let mut c = if p.peer == LOCAL { RmCtx { local_route: true, ..Default::default() } } else { self.rm_ctx(p.peer, f, k, attrs(p)) };
                    c.set_key(f, k);
                    pol.run(n, &mut attrs(p).clone(), &mut c)
                })
            }
            ["rpki", s @ ("valid" | "invalid" | "notfound")] => {
                let want = match s {
                    "valid" => 1,
                    "notfound" => 2,
                    _ => 3,
                };
                Box::new(move |k, _, p| self.rpki_state(inst, f, k, attrs(p)) == want)
            }
            _ => return Err("% Unknown command\n".into()),
        })
    }

    // ---- clear ------------------------------------------------------------

    /// `clear bgp [family] TARGET [soft|in|out ...]`
    pub(super) fn clear(&mut self, mut r: &[&str]) -> String {
        let mut inst = Some(0);
        if let ["vrf" | "view", v, rest @ ..] = r {
            inst = match *v {
                "all" => None,
                v => match (0..self.insts.len()).find(|&i| self.vname(i) == v) {
                    Some(i) => Some(i),
                    None => return format!("Can't find BGP instance {v}\n"),
                },
            };
            r = rest;
        }
        let mut fam = None;
        for n in [2, 1] {
            if let Some(f) = r.get(..n).and_then(crate::config::family).filter(|_| fam.is_none()) {
                fam = Some(f);
                r = &r[n..];
            }
        }
        let f = fam.unwrap_or(Family::V4Unicast);
        match *r {
            ["dampening", ref rest @ ..] => return self.clear_damp(inst.unwrap_or(0), f, rest),
            ["prefix", p] => {
                let Ok(p) = p.parse::<Prefix>() else { return "% address is malformed\n".into() };
                let f = if fam.is_none() && p.addr.is_ipv6() { Family::V6Unicast } else { f };
                return self.clear_prefix(inst.unwrap_or(0), f, p);
            }
            _ => {}
        }
        let (kind, target, rest) = match r {
            ["peer-group", g, rest @ ..] => ("group", *g, rest),
            [t, rest @ ..] => ("", *t, rest),
            [] => return "% Incomplete command\n".into(),
        };
        let asn = crate::config::parse_as(target);
        let ids: Vec<PeerId> = self
            .live_peers()
            .filter(|p| inst.is_none_or(|i| p.inst == i))
            .filter(|p| match (kind, target) {
                ("group", g) => p.conf.group.as_deref() == Some(g),
                (_, "*") => true,
                (_, "external") => p.kind != PeerKind::Ibgp,
                (_, t) => p.name() == t || p.addr.is_some_and(|a| scope::bare(a).to_string() == t) || asn == Some(p.remote_as),
            })
            .map(|p| p.id)
            .collect();
        if ids.is_empty() {
            return match (kind, target) {
                (_, "*") => String::new(),
                ("group", _) => "%BGP: No peer-group members configured\n".into(),
                (_, "external") => "%BGP: No external peer is configured\n".into(),
                _ if asn.is_some() => "%BGP: No peer is configured with this AS\n".into(),
                _ => "% No such neighbor\n".into(),
            };
        }
        for id in ids {
            let families: Vec<Family> = self.peer(id).sess.iter().flat_map(|s| s.neg.families.clone()).filter(|x| fam.is_none_or(|f| f == *x)).collect();
            let (soft_in, soft_out) = match rest {
                [] => {
                    self.held_clear(id);
                    let why = Notification::cease(4, "");
                    if self.peer(id).conf.dynamic {
                        self.remove_peer(id, why);
                    } else {
                        self.restart_peer(id, why);
                    }
                    continue;
                }
                ["message-stats"] => {
                    self.peer(id).stats.clear();
                    continue;
                }
                ["capabilities"] => {
                    self.send_capabilities(id);
                    continue;
                }
                ["soft"] => (true, true),
                ["soft", "in"] | ["in"] | ["in", "prefix-filter"] => (true, false),
                ["soft", "out"] | ["out"] => (false, true),
                _ => return "% Unknown command\n".into(),
            };
            for f in families {
                if soft_in {
                    // Asked for by hand: also look for routes that got lost.
                    let soft = self.peer(id).af(f).is_some_and(|a| a.soft_reconfig);
                    self.peer_mut(id).count[f as usize].refused |= !soft;
                    self.soft_in(id, f);
                }
                if soft_out {
                    self.resend(id, f);
                }
            }
        }
        String::new()
    }

    /// Forget the flap history, of all routes or of one.
    fn clear_damp(&mut self, inst: usize, f: Family, r: &[&str]) -> String {
        let one = match r {
            [] => None,
            [a, m] => match (a.parse::<Ipv4Addr>(), m.parse::<Ipv4Addr>()) {
                (Ok(a), Ok(m)) => Some((IpAddr::from(a), Some(u32::from(m).leading_ones() as u8))),
                _ => return "% Bad address\n".into(),
            },
            [p] => match (p.parse::<IpAddr>(), p.parse::<Prefix>()) {
                (Ok(a), _) => Some((a, None)),
                (_, Ok(p)) => Some((p.addr, Some(p.len))),
                _ => return "% address is malformed\n".into(),
            },
            _ => return "% Unknown command\n".into(),
        };
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_mut() else { return String::new() };
        let want = |d: DestId| match one {
            None => true,
            Some((a, None)) => tab.t.lookup(a, if a.is_ipv4() { 32 } else { 128 }, |_| true) == Some(d),
            Some((a, Some(len))) => tab.t.key(d).prefix(f).is_some_and(|p| (p.addr, p.len) == (a, len)),
        };
        let keys: Vec<_> = tab.damp.keys().copied().filter(|k| want(k.0)).collect();
        for k in keys {
            tab.damp.remove(&k);
            if let Some(p) = tab.t.paths_mut(k.0).iter_mut().find(|p| p.peer == k.1 && p.path_id == k.2) {
                p.flags &= !P_DAMPED;
                tab.touch(k.0, false);
            }
        }
        self.mark();
        String::new()
    }

    /// Decide again about one route, and install it again.
    fn clear_prefix(&mut self, inst: usize, f: Family, p: Prefix) -> String {
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_mut() else { return "% Network not in table\n".into() };
        let ids: Vec<DestId> = match f.kind() {
            nlri::Kind::Raw => tab.t.iter().filter(|&d| tab.t.key(d).prefix(f) == Some(p)).collect(),
            _ => tab.t.find_prefix(&p).into_iter().collect(),
        };
        if ids.is_empty() {
            return "% Network not in table\n".into();
        }
        ids.into_iter().for_each(|d| tab.touch(d, true));
        self.mark();
        String::new()
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn numbers() {
        for (x, s) in [(0.0, "0"), (131712.0, "131712"), (16777216.0, "1.67772e+07"), (0.5, "0.5"), (1e6, "1e+06"), (999999.0, "999999"), (0.00001, "1e-05")] {
            assert_eq!(super::general(x), s);
        }
    }
}
