//! Commands of FRR for looking at the parts of zebra: next hops that protocols
//! follow, clients, router IDs, neighbors, and views of interfaces by VRF.

use super::*;
use std::fmt::Write;

/// An answer that can be given both ways.
pub(super) enum Answer {
    Text(String),
    Json(Json),
}

pub(super) fn on(b: bool) -> &'static str {
    if b { "on" } else { "off" }
}
fn family(v6: bool) -> &'static str {
    if v6 { "ipv6" } else { "ip" }
}

impl Server {
    /// `None`: not a command from here.
    pub(super) fn show_more(&mut self, w: &[&str]) -> Option<Result<String, CmdError>> {
        let (w, json) = match w {
            [w @ .., "json"] | [w @ .., "json", "brief"] => (w, true),
            w => (w, false),
        };
        Some(self.answer(w, json)?.map(|a| match a {
            Answer::Text(t) => t,
            Answer::Json(j) => format!("{j}\n"),
        }))
    }

    /// The VRFs that a command is about: that of the name, all, or the default one.
    pub(super) fn vrfs(&self, name: Option<&str>) -> Result<Vec<VrfInfo>, CmdError> {
        match name {
            Some("all") => Ok(self.sent_vrfs.values().cloned().collect()),
            n => {
                let n = n.unwrap_or("default");
                let v = self.sent_vrfs.values().find(|v| v.name == n);
                v.map(|v| vec![v.clone()]).ok_or_else(|| format!("no VRF {n}").into())
            }
        }
    }

    fn answer(&mut self, w: &[&str], json: bool) -> Option<Result<Answer, CmdError>> {
        // `vrf NAME` can be anywhere.
        let at = w.iter().position(|x| *x == "vrf").filter(|i| w[0] != "evpn" && i + 1 < w.len() && w[0] != "vrf");
        let vrf = at.map(|i| w[i + 1]);
        let rest: Vec<&str> = w.iter().enumerate().filter(|(i, _)| at.is_none_or(|a| *i != a && *i != a + 1)).map(|x| *x.1).collect();
        let v6 = rest.first() == Some(&"ipv6");
        Some(match rest[..] {
            ["interface", "description"] => self.show_descriptions(vrf, json),
            ["interface", "brief"] => self.show_addresses(vrf, json),
            ["interface", "nexthop-group"] => Ok(self.show_interface_hops(None, json)),
            ["interface", n, "nexthop-group"] => Ok(self.show_interface_hops(Some(n), json)),
            ["interface"] | ["interface", _] => self.show_interfaces(vrf, rest.get(1).copied(), json),
            ["ip" | "ipv6", "nht" | "import-check", ref r @ ..] if r.first() != Some(&"route-map") => {
                let only = r.iter().copied().find(|x| *x != "mrib");
                self.show_nht(v6, vrf, only, r.contains(&"mrib"), json)
            }
            ["ip" | "ipv6", "nht", "route-map"] => self.show_maps(v6, vrf, true, json),
            ["ip" | "ipv6", "protocol"] => self.show_maps(v6, vrf, false, json),
            ["router-id"] | ["ip" | "ipv6", "router-id"] => self.show_router_id(v6, vrf, json),
            ["ip" | "ipv6", "forwarding"] => Ok(self.show_forwarding(v6, json)),
            ["ip" | "ipv6", "neighbor"] | ["neighbor"] => self.show_neighbors((rest.len() == 2).then_some(v6), json),
            ["vrf", "vni"] => self.show_vrf_vni("all", json),
            ["vrf", n, "vni"] => self.show_vrf_vni(n, json),
            ["zebra", "client", ..] => Ok(self.show_clients(rest.last() == Some(&"summary"), json)),
            ["zebra", "dplane", ..] => Ok(self.show_dplane(json)),
            ["zebra", "router", "table", "summary"] => Ok(self.show_tables(json)),
            ["zebra", "metaq"] => Ok(self.show_queue(json)),
            ["nexthop-group", "rib", ref r @ ..] | ["nexthop-group", ref r @ ..] => self.show_groups_of(vrf, r, json),
            ["mpls", "table", l] => self.show_label(l, json),
            ["mpls", "status"] => {
                let up = std::path::Path::new("/proc/sys/net/mpls").exists();
                Ok(if json { Answer::Json(json!({ "supportEnabled": up })) } else { Answer::Text(format!("MPLS support enabled: {}\n", if up { "yes" } else { "no (mpls kernel extensions not detected)" })) })
            }
            ["mpls", "fec", ref r @ ..] => self.show_fecs(r.first().copied(), json),
            ["static", "routes"] => self.show_statics(vrf, json),
            ["bfd", "static", "route"] => Ok(self.show_static_bfd(json)),
            ["debugging"] if !json => Ok(Answer::Text(self.show_debugging())),
            ["ipv6", "nd", "ra-interfaces"] if vrf.is_some() => {
                let all = match self.vrfs(vrf) {
                    Ok(v) => v,
                    Err(e) => return Some(Err(e)),
                };
                let inside = |name: &str| self.net.by_name(name).is_none_or(|l| all.iter().any(|v| v.id.0 == self.net.vrf_of(l)));
                Ok(if json { Answer::Json(self.json_ra(&inside)) } else { Answer::Text(self.show_ra(&inside)) })
            }
            _ => return None,
        })
    }

    fn show_interface_hops(&self, only: Option<&str>, json: bool) -> Answer {
        let mut by: BTreeMap<u32, Vec<(u32, Option<IpAddr>)>> = BTreeMap::new();
        for (id, i, gw) in self.rib.singles() {
            if i != 0 && only.is_none_or(|o| self.net.name(i) == o) {
                by.entry(i).or_default().push((id, gw));
            }
        }
        if json {
            let one = |(id, gw): &(u32, Option<IpAddr>)| {
                let mut j = json!({ "id": *id });
                gw.iter().for_each(|g| j["ip"] = json!(g.to_string()));
                j
            };
            return Answer::Json(Json::from_iter(by.iter().map(|(i, v)| (self.net.name(*i), Json::Array(v.iter().map(one).collect())))));
        }
        let mut s = String::new();
        for (i, v) in by {
            let _ = writeln!(s, "Interface {}:", self.net.name(i));
            v.iter().for_each(|(id, gw)| {
                let _ = writeln!(s, "  ID: {id} {}", gw.map_or("directly connected".into(), |g| format!("via {g}")));
            });
        }
        Answer::Text(s)
    }

    /// Addresses of static routes whose interface has to be found out, as if a client had asked.
    fn static_hops(&self, vrf: &VrfInfo) -> BTreeSet<(IpAddr, u32)> {
        let at = |r: &&StaticRoute| r.ifname.is_none() && !r.blackhole && r.nexthop_vrf.as_ref().unwrap_or(&r.vrf) == &vrf.name;
        self.conf.statics.iter().filter(at).filter_map(|r| Some((r.gateway?, r.color))).collect()
    }

    fn show_nht(&self, v6: bool, vrf: Option<&str>, only: Option<&str>, mrib: bool, json: bool) -> Result<Answer, CmdError> {
        let only = only.map(|a| a.parse::<IpAddr>().map_err(|_| format!("invalid address '{a}'"))).transpose()?;
        let mut all = vec![];
        let mut s = String::new();
        for v in self.vrfs(vrf)? {
            let by_default = self.conf.resolves_via_default(&v.name, v6);
            // The one for multicast belongs to the default VRF.
            let id = if mrib { VrfId::MULTICAST } else { v.id };
            if mrib && v.id.0 != 0 {
                continue;
            }
            let of_static = if mrib { BTreeSet::new() } else { self.static_hops(&v) };
            let mut hops: BTreeMap<(IpAddr, u32), NextHopStatus> = self.rib.all_tracked().filter(|h| h.vrf == id).map(|h| ((h.addr, h.color), h.clone())).collect();
            for k in &of_static {
                hops.entry(*k).or_insert_with(|| self.rib.status(id.0, k.0, k.1));
            }
            hops.retain(|k, _| k.0.is_ipv6() == v6 && only.is_none_or(|o| o == k.0));
            let hops: Vec<NextHopStatus> = hops.into_values().collect();
            let clients = |h: &NextHopStatus| -> Vec<(Proto, bool)> {
                let c = self.clients.values().filter(|c| c.tracked.contains(&(h.vrf.0, h.addr, h.color)));
                let c = c.map(|c| (c.proto, h.reachable && !self.mapped_status(c.proto, h).reachable));
                c.chain(of_static.contains(&(h.addr, h.color)).then_some((Proto::Static, false))).collect()
            };
            if json {
                let one = |h: &NextHopStatus| {
                    let by = h.prefix.and_then(|p| self.rib.best_proto(h.vrf.0, &p));
                    let via = h.nexthops.iter().map(|n| {
                        let mut j = json!({
                            "interfaceName": self.net.name(n.ifindex), "interfaceIndex": n.ifindex, "active": true, "fib": true,
                            "directlyConnected": n.gateway.is_none(), "vrf": v.name.as_str(), "weight": n.weight as u32,
                        });
                        n.gateway.iter().for_each(|g| j["ip"] = json!(g.to_string()));
                        j
                    }).collect::<Vec<_>>();
                    let who = clients(h).into_iter().map(|(p, f)| json!({ "protocol": p.name(), "filtered": f })).collect::<Vec<_>>();
                    let mut j = json!({ "nhtConnected": h.connected, "nhtResolveViaDefault": by_default, "clientList": who, "nexthops": via });
                    if let (true, Some(p), Some(b)) = (h.reachable, h.prefix, by) {
                        j["resolvedProtocol"] = json!(b.name());
                        j["prefix"] = json!(p.to_string());
                        j["metric"] = json!(h.metric);
                    } else {
                        j["unresolved"] = json!(true);
                    }
                    let name = if h.color == 0 { h.addr.to_string() } else { format!("{} color {}", h.addr, h.color) };
                    (name, json!({ "resolutions": vec![j] }))
                };
                let mut of = Json::from_iter(hops.iter().map(one));
                of["resolveViaDefault"] = json!(by_default);
                all.push((v.name.clone(), json!({ (if v6 { "ipv6" } else { "ipv4" }): of })));
                continue;
            }
            let _ = writeln!(s, "VRF {}:\n Resolve via default: {}", v.name, on(by_default));
            for h in &hops {
                let color = if h.color == 0 { String::new() } else { format!(" color {}", h.color) };
                let _ = write!(s, "{}{color}{}\n ", h.addr, if h.connected { "(Connected)" } else { "" });
                match h.prefix.filter(|_| h.reachable) {
                    None => s += "unresolved\n",
                    Some(p) => {
                        let _ = writeln!(s, "resolved via {}, prefix {p}, metric {}", self.rib.best_proto(h.vrf.0, &p).map_or("policy", |b| b.name()), h.metric);
                        for n in &h.nexthops {
                            let _ = match n.gateway {
                                Some(g) => writeln!(s, " via {g}, {} (vrf {}), weight {}", self.net.name(n.ifindex), v.name, n.weight),
                                None => writeln!(s, " is directly connected, {} (vrf {}), weight {}", self.net.name(n.ifindex), v.name, n.weight),
                            };
                        }
                    }
                }
                let who: Vec<String> = clients(h).into_iter().map(|(p, f)| format!("{}{}", p.name(), if f { "(filtered)" } else { "" })).collect();
                let _ = writeln!(s, " Client list: {}", who.join(" "));
            }
        }
        Ok(if json { Answer::Json(Json::from_iter(all)) } else { Answer::Text(s) })
    }

    fn show_maps(&self, v6: bool, vrf: Option<&str>, nht: bool, json: bool) -> Result<Answer, CmdError> {
        let all = if nht { &self.conf.nht_maps } else { &self.conf.proto_maps };
        let (mut s, mut j) = (String::new(), vec![]);
        for v in self.vrfs(vrf)? {
            let maps = all.get(&(v.name.clone(), v6)).into_iter().flatten().map(|(p, m)| (p.map_or("any", |p| p.name()), m));
            if json {
                j.push((v.name.clone(), json!({ "protocols": Json::from_iter(maps.map(|(p, m)| (p.to_string(), m.as_str()))) })));
                continue;
            }
            let _ = writeln!(s, "VRF: {}\n{:<26}: route-map\n{}", v.name, "Protocol", "-".repeat(40));
            maps.for_each(|(p, m)| {
                let _ = writeln!(s, "{p:<26}: {m}{}", if self.routing.route_maps.contains_key(m) { "" } else { " (does not exist)" });
            });
        }
        let afi = if v6 { "ipv6" } else { "ipv4" };
        Ok(if json { Answer::Json(json!({ "afi": afi, "vrfs": Json::from_iter(j) })) } else { Answer::Text(s) })
    }

    fn show_router_id(&self, v6: bool, vrf: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let (mut s, mut all) = (String::new(), vec![]);
        for v in self.vrfs(vrf)? {
            let set = self.conf.router_ids.get(&(v.name.clone(), v6)).copied();
            let auto = if v6 { None } else { v.router_id.map(IpAddr::V4) };
            let id = set.or(auto).map_or("none".into(), |a| a.to_string());
            let _ = writeln!(s, "router-id {id} vrf {} ({})", v.name, if set.is_some() { "configured" } else { "automatic" });
            all.push((v.name, json!({ "routerId": id, "configured": set.is_some() })));
        }
        Ok(if json { Answer::Json(Json::from_iter(all)) } else { Answer::Text(s) })
    }

    fn show_forwarding(&self, v6: bool, json: bool) -> Answer {
        let path = if v6 { "/proc/sys/net/ipv6/conf/all/forwarding" } else { "/proc/sys/net/ipv4/ip_forward" };
        let up = std::fs::read_to_string(path).is_ok_and(|t| t.trim() != "0");
        if json {
            return Answer::Json(json!({ (if v6 { "ipv6Forwarding" } else { "ipForwarding" }): up }));
        }
        Answer::Text(format!("{} forwarding is {}\n", family(v6).to_uppercase(), on(up)))
    }

    fn show_neighbors(&mut self, v6: Option<bool>, json: bool) -> Result<Answer, CmdError> {
        let mut all = vec![];
        net::dump_neighbors(&mut self.ctl, false, |n| all.push(n)).map_err(|e| e.to_string())?;
        // Not what the kernel keeps for multicast, broadcast and itself.
        all.retain(|n| n.state != libc::NUD_NOARP && n.ip.is_some_and(|a| v6.is_none_or(|v| v == a.is_ipv6())));
        all.sort_by_key(|n| (n.ifindex, n.ip));
        const STATES: [&str; 8] = ["INCOMPLETE", "REACHABLE", "STALE", "DELAY", "PROBE", "FAILED", "NOARP", "PERMANENT"];
        let state = |n: &KNeigh| STATES.get(n.state.trailing_zeros() as usize).copied().unwrap_or("NONE");
        let mac = |n: &KNeigh| n.mac.map_or("-".into(), |m| fmt_mac(&m));
        if json {
            let one = |n: &KNeigh| Some(json!({ "interface": self.net.name(n.ifindex), "neighbor": n.ip?.to_string(), "mac": mac(n), "state": state(n) }));
            return Ok(Answer::Json(json!({ "neighbors": all.iter().filter_map(one).collect::<Vec<_>>() })));
        }
        let mut s = format!("{:<20} {:<40} {:<18} State\n", "Interface", "Neighbor", "MAC");
        for n in &all {
            let _ = writeln!(s, "{:<20} {:<40} {:<18} {}", self.net.name(n.ifindex), n.ip.map_or(String::new(), |a| a.to_string()), mac(n), state(n));
        }
        Ok(Answer::Text(s))
    }

    fn show_vrf_vni(&self, only: &str, json: bool) -> Result<Answer, CmdError> {
        let known = |n: &str| self.conf.l3vnis.iter().any(|v| v.0 == n) || self.sent_vrfs.values().any(|v| v.name == n);
        if only != "all" && !known(only) {
            return Err(format!("no VRF {only}").into());
        }
        let mut s = format!("{:<37} {:<10} {:<20} {:<20} {:<5} Rmac\n", "VRF", "VNI", "VxLAN IF", "L3-SVI", "State");
        let mut all = vec![];
        for (vrf, vni) in self.conf.l3vnis.iter().filter(|v| only == "all" || v.0 == only) {
            let (vxlan, i) = self.vni(*vni).map_or(("None".into(), None), |(d, i)| (self.net.name(d), Some(i)));
            let svi = i.as_ref().filter(|i| i.svi != 0).map_or("None".into(), |i| self.net.name(i.svi));
            let state = if i.as_ref().is_some_and(|i| i.up) { "Up" } else { "Down" };
            let mac = i.and_then(|i| i.router_mac).map_or("None".into(), |m| fmt_mac(&m));
            let _ = writeln!(s, "{vrf:<37} {vni:<10} {vxlan:<20} {svi:<20} {state:<5} {mac}");
            all.push(json!({ "vrf": vrf.as_str(), "vni": *vni, "vxlanIntf": vxlan, "sviIntf": svi, "state": state, "routerMac": mac }));
        }
        Ok(if json { Answer::Json(json!({ "vrfs": all })) } else { Answer::Text(s) })
    }

    fn show_clients(&self, summary: bool, json: bool) -> Answer {
        let held = self.rib.routes_by_proto();
        let count = |p: Proto| held.get(&p).copied().unwrap_or_default();
        let ago = |c: &ClientState| c.since.elapsed().as_secs();
        if json {
            let mut by: BTreeMap<&str, Vec<Json>> = BTreeMap::new();
            for (id, c) in &self.clients {
                let (v4, v6) = count(c.proto);
                by.entry(c.proto.name()).or_default().push(json!({
                    "sessionId": *id, "connectedSeconds": ago(c), "nexthopsTracked": c.tracked.len(), "nexthopRegistered": !c.tracked.is_empty(),
                    "ipv4Routes": json!({ "current": v4, }), "ipv6Routes": json!({ "current": v6 }), "changes": c.changes, "routeOwnerNotification": c.sub.fib_results,
                    "redistribute": c.sub.redistribute.iter().map(|p| p.name().into()).collect::<Vec<Json>>(),
                }));
            }
            return Answer::Json(Json::from_iter(by.into_iter().map(|(n, v)| (n.to_string(), Json::Array(v)))));
        }
        let mut s = String::new();
        if summary {
            let _ = writeln!(s, "{:<14}{:>14}{:>14}{:>14}{:>14}{:>14}", "Name", "Connected (s)", "IPv4 routes", "IPv6 routes", "Next hops", "Changes");
        }
        for c in self.clients.values() {
            let (v4, v6) = count(c.proto);
            if summary {
                let _ = writeln!(s, "{:<14}{:>14}{v4:>14}{v6:>14}{:>14}{:>14}", c.proto.name(), ago(c), c.tracked.len(), c.changes);
                continue;
            }
            let _ = writeln!(s, "Client: {}\n------------------------", c.proto.name());
            let _ = writeln!(s, "Connected for {} s\nRoutes: IPv4 {v4}, IPv6 {v6}; changes so far {}\nNext hops followed: {}", ago(c), c.changes, c.tracked.len());
            let r: Vec<&str> = c.sub.redistribute.iter().map(|p| p.name()).collect();
            let _ = writeln!(s, "Redistributes: {}\nHears of installed routes: {}\n", if r.is_empty() { "-".into() } else { r.join(" ") }, on(c.sub.fib_results));
        }
        Answer::Text(s)
    }

    fn show_dplane(&self, json: bool) -> Answer {
        let (batches, changes, refused) = self.written;
        let waiting = self.rib.stats().queued;
        if json {
            return Answer::Json(json!({ "batches": batches, "changes": changes, "refused": refused, "queued": waiting, "batchesInFlight": self.in_flight }));
        }
        Answer::Text(format!("Zebra dataplane:\nChanges written: {:>20}\nRefused:         {refused:>20}\nBatches:         {batches:>20}\nWaiting:         {waiting:>20}\nBatches on the way: {:>17}\nExport (FPM):    {:>20}\n",
            changes - refused, self.in_flight, if self.export.is_some() { "on" } else { "off" }))
    }

    fn show_tables(&self, json: bool) -> Answer {
        let mut s = format!("{:<16}{:<8}{:<8}{:<12}Count\n", "VRF", "VRF ID", "AFI", "Table");
        let mut all = vec![];
        for (vrf, table, n) in self.rib.table_sizes() {
            let (name, id) = if vrf & rib::INTERNAL != 0 { ("-".into(), 0) } else { (self.net.vrf_name(vrf), vrf) };
            for (afi, n) in [("IPv4", n.0), ("IPv6", n.1)] {
                let _ = writeln!(s, "{name:<16}{id:<8}{afi:<8}{table:<12}{n}");
                all.push(json!({ "vrf": name.as_str(), "vrfId": id, "afi": afi, "table": table, "count": n }));
            }
        }
        if json { Answer::Json(Json::Array(all)) } else { Answer::Text(s) }
    }

    fn show_queue(&self, json: bool) -> Answer {
        let n = self.rib.stats().queued;
        if json { Answer::Json(json!({ "currentSize": n, "batchesInFlight": self.in_flight })) } else { Answer::Text(format!("Prefixes that wait for the kernel: {n}\nBatches on the way: {}\n", self.in_flight)) }
    }

    /// `[singleton] [ip|ipv6] [kernel|PROTOCOL] [ID]`
    fn show_groups_of(&self, vrf: Option<&str>, w: &[&str], json: bool) -> Result<Answer, CmdError> {
        let vrf = match vrf {
            None | Some("all") => None,
            Some(v) => Some(self.vrfs(Some(v))?[0].id.0),
        };
        let mut q = rib::Wanted { vrf, ..Default::default() };
        let mut kernel = false;
        for x in w {
            match *x {
                "singleton" => q.single = true,
                "kernel" => kernel = true,
                "zebra" => {}
                // Not here, so there are none.
                "sharp" => q.id = Some(0),
                "ip" => q.v6 = Some(false),
                "ipv6" => q.v6 = Some(true),
                x => match ::filter::parse_proto(x) {
                    Some(p) => q.proto = Some(p),
                    None => q.id = Some(x.parse::<u32>().map_err(|_| format!("unknown word '{x}'"))?),
                },
            }
        }
        if kernel {
            return Ok(self.show_foreign_groups(&q, json));
        }
        let vrf_of = |i: u32| self.net.links.get(&i).map_or(0, |l| self.net.vrf_of(l));
        let mut a = match self.rib.show_objects(&q, &|i| self.net.name(i), &vrf_of, json) {
            Ok(t) => Answer::Text(t),
            Err(j) => Answer::Json(j),
        };
        // Those that others have made are there too.
        match (&mut a, self.show_foreign_groups(&q, json)) {
            _ if q.proto.is_some() => {}
            (Answer::Text(a), Answer::Text(b)) => a.push_str(&b),
            (Answer::Json(Json::Object(a)), Answer::Json(Json::Object(b))) => a.extend(b),
            _ => {}
        }
        Ok(a)
    }

    /// Next hops that somebody else has given to the kernel.
    fn show_foreign_groups(&self, q: &rib::Wanted, json: bool) -> Answer {
        let vrf_of = |i: u32| self.net.links.get(&i).map_or(0, |l| self.net.vrf_of(l));
        let mut v: Vec<&KNexthop> = self.foreign_nh.values().filter(|n| {
            !(q.single && !n.group.is_empty()) && q.id.is_none_or(|i| i == n.id) && q.vrf.is_none_or(|v| v == vrf_of(n.nh.ifindex))
                && q.v6.is_none_or(|f| n.nh.gateway.is_some_and(|g| g.is_ipv6() == f))
        }).collect();
        v.sort_by_key(|n| n.id);
        let (mut s, mut j) = (String::new(), vec![]);
        for n in v {
            let members: Vec<u32> = n.group.iter().map(|m| m.0).collect();
            if json {
                let mut one = json!({ "type": "kernel", "valid": true, "installed": true });
                if members.is_empty() {
                    one["vrf"] = json!(self.net.vrf_name(vrf_of(n.nh.ifindex)));
                    one["interfaceName"] = json!(self.net.name(n.nh.ifindex));
                    one["interfaceIndex"] = json!(n.nh.ifindex);
                    n.nh.gateway.iter().for_each(|g| one["ip"] = json!(g.to_string()));
                } else {
                    one["depends"] = members.into_iter().collect();
                }
                j.push((n.id.to_string(), one));
                continue;
            }
            let _ = writeln!(s, "ID: {} (kernel)", n.id);
            let _ = if members.is_empty() {
                writeln!(s, "       {}, {}", n.nh.gateway.map_or("is directly connected".into(), |g| format!("via {g}")), self.net.name(n.nh.ifindex))
            } else {
                writeln!(s, "     Depends:{}", members.iter().map(|i| format!(" ({i})")).collect::<String>())
            };
        }
        if json { Answer::Json(Json::from_iter(j)) } else { Answer::Text(s) }
    }

    fn show_label(&self, l: &str, json: bool) -> Result<Answer, CmdError> {
        let n: u32 = l.parse().map_err(|_| format!("invalid label '{l}'"))?;
        let name = |i: u32| self.net.name(i);
        if json {
            let Json::Object(all) = self.rib.json_labels(&name) else { return Err("no labels".into()) };
            return Ok(Answer::Json(all.into_iter().find(|j| j.0 == n.to_string()).map_or(json!({}), |j| j.1)));
        }
        let mut s = String::new();
        for (_, p, up, to) in self.rib.show_labels(&name).into_iter().filter(|r| r.0 == n) {
            let _ = writeln!(s, "Local label: {n}{}\n type: {}\n  {to}", if up { " (installed)" } else { "" }, p.name());
        }
        if s.is_empty() { Err(format!("label {n} is not in use").into()) } else { Ok(Answer::Text(s)) }
    }

    fn show_fecs(&self, only: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let only = only.map(|p| p.parse::<Prefix>()).transpose()?;
        let all = self.own.fecs.iter().filter(|f| only.is_none_or(|o| o == *f.0));
        if json {
            let one = |l: &FecLabel| json!({ "nexthop": l.gateway.to_string(), "label": l.label });
            let mut j: BTreeMap<String, Vec<Json>> = all.map(|(p, l)| (p.to_string(), l.iter().map(one).collect())).collect();
            for (p, l) in self.conf.bindings.iter().filter(|f| only.is_none_or(|o| o == *f.0)) {
                j.entry(p.to_string()).or_default().push(json!({ "label": *l, "configured": true }));
            }
            return Ok(Answer::Json(Json::from_iter(j)));
        }
        let mut s = String::new();
        for (p, l) in self.conf.bindings.iter().filter(|f| only.is_none_or(|o| o == *f.0)) {
            let _ = writeln!(s, "{p}\n  Label: {}, Configured", fmt_label(*l));
        }
        for (p, l) in all {
            let _ = writeln!(s, "{p}");
            l.iter().for_each(|l| {
                let _ = writeln!(s, "  Label: {} via {}", if l.label == Labels::IMPLICIT_NULL { "implicit-null".into() } else { l.label.to_string() }, l.gateway);
            });
        }
        Ok(Answer::Text(s))
    }

    /// Is this next hop part of a route in the RIB?
    fn in_use(&self, r: &StaticRoute) -> bool {
        let table = r.table.and_then(|t| self.vrf_of_table(t));
        let Some(vrf) = (if r.table.is_some() { table } else { self.vrf_named(&r.vrf) }) else { return false };
        let Some(vrf) = r.from.map_or(Some(vrf), |s| self.rib.find_source(vrf, &s)) else { return false };
        let dev = r.ifname.as_ref().map(|i| self.net.by_name(i).map_or(u32::MAX, |l| l.index));
        self.statics.routes.get(&(vrf, r.prefix, rib::static_sub(r.distance, r.metric)))
            .is_some_and(|a| a.group.nexthops().iter().any(|n| n.gateway == r.gateway && n.ifindex == dev.unwrap_or(0) && n.blackhole == r.blackhole))
    }

    fn show_statics(&self, vrf: Option<&str>, json: bool) -> Result<Answer, CmdError> {
        let names: BTreeSet<&str> = match vrf {
            None | Some("all") => self.conf.statics.iter().map(|s| s.vrf.as_str()).collect(),
            Some(v) => [v].into(),
        };
        let (mut s, mut all) = (String::new(), vec![]);
        for n in names {
            let mut of: BTreeMap<(Prefix, Option<Prefix>), Vec<&StaticRoute>> = BTreeMap::new();
            self.conf.statics.iter().filter(|s| s.vrf == n).for_each(|s| of.entry((s.prefix, s.from)).or_default().push(s));
            let _ = writeln!(s, "VRF {n}:");
            let mut routes = vec![];
            for ((p, _), v) in of {
                let dest = v[0].dest();
                let _ = writeln!(s, "  {dest}");
                let mut paths = vec![];
                for r in v {
                    let up = self.in_use(r);
                    let bfd = self.bfd_state(r).map(|b| b.1);
                    let _ = writeln!(s, "   {} ({}{})", r.target(), if up { "active" } else { "inactive" }, bfd.map_or(String::new(), |b| format!(", BFD {b}")));
                    let mut hop = json!({ "active": up, "blackhole": r.blackhole, "bfdMonitored": r.bfd.is_some() });
                    r.gateway.iter().for_each(|g| hop["gateway"] = json!(g.to_string()));
                    r.ifname.iter().for_each(|i| hop["interface"] = json!(i.as_str()));
                    let kind = match (r.gateway, &r.ifname) {
                        _ if r.blackhole => "blackhole",
                        (Some(IpAddr::V4(_)), None) => "ipv4-gateway",
                        (Some(IpAddr::V6(_)), None) => "ipv6-gateway",
                        (Some(IpAddr::V4(_)), _) => "ipv4-gateway-ifname",
                        (Some(IpAddr::V6(_)), _) => "ipv6-gateway-ifname",
                        _ => "ifname",
                    };
                    hop["type"] = json!(kind);
                    if r.blackhole {
                        hop["blackholeType"] = json!(if r.reject { "reject" } else { "blackhole" });
                    }
                    if !r.blackhole {
                        hop["nexthopVrf"] = json!(r.nexthop_vrf.as_deref().unwrap_or(&r.vrf));
                    }
                    if let Some(b) = bfd {
                        hop["bfdState"] = json!(b.to_string());
                    }
                    paths.push(json!({ "distance": r.distance, "tag": r.tag, "metric": r.metric, "tableId": r.table.unwrap_or(0), "nexthops": vec![hop] }));
                }
                routes.push(json!({ "prefix": dest, "vrf": n, "afi": if p.is_ipv6() { "ipv6" } else { "ipv4" }, "safi": "unicast", "paths": paths }));
            }
            all.push((n.to_string(), json!({ "routes": routes })));
        }
        Ok(if json { Answer::Json(Json::from_iter(all)) } else { Answer::Text(s) })
    }

    fn show_static_bfd(&self, json: bool) -> Answer {
        let mut s = String::from("Static routes that BFD watches:\n");
        let mut all = [vec![], vec![]];
        for r in self.conf.statics.iter().filter(|r| r.bfd.is_some()) {
            let b = self.bfd_state(r);
            let state = b.map_or("no session".into(), |b| b.1.to_string());
            let peer = r.gateway.map_or(String::new(), |g| g.to_string());
            let _ = writeln!(s, "  {} vrf {} peer {peer} (status: {state}){}", r.prefix, r.vrf, if self.in_use(r) { "" } else { " route not in use" });
            all[r.prefix.is_ipv6() as usize].push(json!({ "prefix": r.prefix.to_string(), "vrf": r.vrf.as_str(), "peer": peer, "status": state, "installed": self.in_use(r) }));
        }
        let [v4, v6] = all;
        // Those for multicast are routes of PIM.
        if json { Answer::Json(json!({ "path-list": { "ipv4-unicast": v4, "ipv6-unicast": v6 } })) } else { Answer::Text(s) }
    }
}
