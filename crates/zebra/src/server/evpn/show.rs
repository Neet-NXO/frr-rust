//! `show evpn`

use super::*;

impl Server {
    /// The device of a network, and what there is to know about it.
    pub(in crate::server) fn vni(&self, vni: u32) -> Option<(u32, VniInfo)> {
        self.evpn.vnis.get(&vni).map(|v| (v.vxlan, v.info.clone()))
    }

    /// The segment that is asked for, if it is one.
    fn segment(&self, w: &[&str]) -> Result<Option<Esi>, CmdError> {
        let ["es", e] = w else { return Ok(None) };
        if *e == "detail" {
            return Ok(None);
        }
        let e = parse_esi(e).ok_or("invalid ESI")?;
        let known = self.evpn.segments.values().any(|g| g.esi == e) || self.own.es_vteps.iter().any(|v| *v.0 == e);
        if known { Ok(Some(e)) } else { Err("this segment does not exist".into()) }
    }

    /// For each network: its segments. For each router: the segments that it has.
    fn segments_seen(&self) -> (BTreeSet<(u32, Esi, char)>, BTreeMap<IpAddr, usize>) {
        let mut evi = BTreeSet::new();
        let mut peers: BTreeMap<IpAddr, usize> = BTreeMap::new();
        for s in self.evpn.segments.values() {
            evi.extend(s.vnis.iter().map(|v| (*v, s.esi, 'L')));
        }
        for v in self.own.es_vteps.iter().flat_map(|e| e.1) {
            *peers.entry(*v).or_default() += 1;
        }
        for (k, r) in self.own.macs.iter() {
            if let MacDest::Segment(e) = r.dest {
                evi.insert((k.0, e, 'R'));
            }
        }
        (evi, peers)
    }

    /// Bridge, VLAN, VNI, device and SVI of each network, and the number of local ports.
    fn vlans_seen(&self) -> Vec<(String, u16, u32, String, String, usize)> {
        self.evpn.vnis.iter().map(|(n, v)| {
            let ports = self.net.links.values().filter(|l| l.master == v.bridge && v.bridge != 0 && l.index != v.vxlan)
                .filter(|l| v.vlan == 0 || self.evpn.port_vlans.get(&l.index).is_some_and(|p| p.vlans.iter().any(|x| x.0 == v.vlan))).count();
            let svi = if v.info.svi == 0 { "-".into() } else { self.net.name(v.info.svi) };
            (self.net.name(v.bridge), v.vlan, *n, self.net.name(v.vxlan), svi, ports)
        }).collect()
    }

    pub(in crate::server) fn show_evpn(&self, w: &[&str]) -> Result<String, CmdError> {
        let mut s = String::new();
        let one = |v: &str| if v == "all" { Ok(None) } else { v.parse::<u32>().map(Some).map_err(|_| CmdError::from("invalid VNI")) };
        let origin = |d: &MacDest| match d {
            MacDest::Vtep(a) => a.to_string(),
            MacDest::Segment(e) => fmt_esi(e),
        };
        match w {
            [] => {
                let l3 = self.evpn.vnis.values().filter(|v| v.info.l3).count();
                let _ = writeln!(s, "L2 VNIs: {}\nL3 VNIs: {l3}", self.evpn.vnis.len() - l3);
                s += &self.show_multihoming();
            }
            ["vni"] => {
                let _ = writeln!(s, "{:<10}{:<5}{:<16}{:<16}{:<8}{:<8}{:<8}{:<16}State", "VNI", "Type", "VXLAN", "SVI", "Hosts", "Remote", "VTEPs", "Tenant VRF");
                for (n, v) in &self.evpn.vnis {
                    let i = &v.info;
                    let hosts = self.evpn.hosts.range((*n, [0; 6])..=(*n, [255; 6])).count();
                    let remote = self.evpn.fdb_set.range((*n, [0; 6])..=(*n, [255; 6])).count();
                    let vteps = self.own.flood.range((*n, IpAddr::from([0; 4]))..).take_while(|f| f.0 .0 == *n).count();
                    let svi = if i.svi == 0 { "-".into() } else { self.net.name(i.svi) };
                    let _ = writeln!(s, "{n:<10}{:<5}{:<16}{svi:<16}{hosts:<8}{remote:<8}{vteps:<8}{:<16}{}", if i.l3 { "L3" } else { "L2" },
                        self.net.name(v.vxlan), self.net.vrf_name(i.vrf.0), if i.up { "up" } else { "down" });
                }
            }
            ["mac", "vni", v] => {
                let only = one(v)?;
                let _ = writeln!(s, "{:<10}{:<19}{:<8}{:<32}Seq", "VNI", "MAC", "Type", "Port / remote VTEP");
                for ((vni, mac), h) in self.evpn.hosts.iter().filter(|h| only.is_none_or(|o| o == h.0 .0)) {
                    let _ = writeln!(s, "{vni:<10}{:<19}{:<8}{:<32}{}", fmt_mac(mac), "local", self.net.name(h.port), h.seq);
                }
                for (vni, mac) in self.evpn.fdb_set.keys().filter(|h| only.is_none_or(|o| o == h.0)) {
                    let Some(r) = self.remote_of(*vni, *mac) else { continue };
                    let _ = writeln!(s, "{vni:<10}{:<19}{:<8}{:<32}{}", fmt_mac(mac), "remote", origin(&r.dest), r.seq);
                }
            }
            ["mac", "vni", v, "mac", m] => {
                let (vni, mac) = (one(v)?.ok_or("one VNI expected")?, crate::config::parse_mac(m)?);
                let (here, there) = (self.evpn.hosts.get(&(vni, mac)), self.remote_of(vni, mac));
                let _ = writeln!(s, "MAC: {}", fmt_mac(&mac));
                let mut ips: Vec<_> = self.evpn.neigh_set.iter().filter(|n| n.0 .0 == vni && n.1 .1 == mac).map(|n| n.0 .1).collect();
                match (here, &there) {
                    (Some(h), _) => {
                        if let Some(e) = segment_of(&self.evpn.segments, h.port) {
                            let _ = writeln!(s, " ESI: {}", fmt_esi(&e));
                        }
                        let _ = writeln!(s, " Intf: {}({}){}", self.net.name(h.port), h.port, if h.sticky { " Sticky Mac" } else { "" });
                        ips = h.ips.keys().copied().collect();
                    }
                    (_, Some(r)) => {
                        let _ = writeln!(s, " Remote {}: {}", if matches!(r.dest, MacDest::Vtep(_)) { "VTEP" } else { "ES" }, origin(&r.dest));
                    }
                    _ => return Err("this MAC address does not exist in this VNI".into()),
                }
                s += &self.show_sync(&(vni, mac, None));
                let _ = writeln!(s, " Local Seq: {} Remote Seq: {}\n Neighbors:", here.map_or(0, |h| h.seq), there.map_or(0, |r| r.seq));
                if ips.is_empty() {
                    s += "    No Neighbors\n";
                }
                ips.iter().for_each(|ip| s += &format!("    {ip}\n"));
            }
            ["arp-cache" | "neigh", "vni", v, "ip", a] => {
                let (vni, ip) = (one(v)?.ok_or("one VNI expected")?, a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?);
                let here = self.evpn.hosts.range((vni, [0; 6])..=(vni, [255; 6])).find(|h| h.1.ips.contains_key(&ip));
                let there = self.evpn.neigh_set.get(&(vni, ip)).map(|n| n.1);
                let mac = here.map(|h| h.0 .1).or(there).ok_or("this neighbor does not exist in this VNI")?;
                let _ = writeln!(s, "IP: {ip}\n Type: {}\n MAC: {}", if here.is_some() { "local" } else { "remote" }, fmt_mac(&mac));
                let r = self.remote_of(vni, mac);
                if let (None, Some(r)) = (here, &r) {
                    let _ = writeln!(s, " Remote {}: {}", if matches!(r.dest, MacDest::Vtep(_)) { "VTEP" } else { "ES" }, origin(&r.dest));
                }
                s += &self.show_sync(&(vni, mac, Some(ip)));
                let _ = writeln!(s, " Local Seq: {} Remote Seq: {}", here.map_or(0, |h| h.1.seq), r.map_or(0, |r| r.seq));
            }
            ["arp-cache" | "neigh", "vni", v] => {
                let only = one(v)?;
                let _ = writeln!(s, "{:<10}{:<40}{:<8}MAC", "VNI", "IP", "Type");
                for ((vni, mac), h) in self.evpn.hosts.iter().filter(|h| only.is_none_or(|o| o == h.0 .0)) {
                    for ip in h.ips.keys() {
                        let _ = writeln!(s, "{vni:<10}{:<40}{:<8}{}", ip.to_string(), "local", fmt_mac(mac));
                    }
                }
                for ((vni, ip), (_, mac, _)) in self.evpn.neigh_set.iter().filter(|h| only.is_none_or(|o| o == h.0 .0)) {
                    let _ = writeln!(s, "{vni:<10}{:<40}{:<8}{}", ip.to_string(), "remote", fmt_mac(mac));
                }
            }
            ["es", ..] => {
                let one = self.segment(w)?;
                for g in self.evpn.segments.values().filter(|g| one.is_none_or(|e| e == g.esi)) {
                    let df = self.own.es_df.get(&g.esi).is_none_or(|d| *d);
                    let _ = writeln!(s, "{} local {} {} preference {}{}{}", fmt_esi(&g.esi), self.net.name(g.ifindex), if g.up { "up" } else { "down" },
                        g.df_preference, if df { "" } else { " non-DF" }, if g.bypass { " bypass" } else { "" });
                }
                for (e, v) in self.own.es_vteps.iter().filter(|v| one.is_none_or(|e| e == *v.0)) {
                    let v: Vec<String> = v.iter().map(|a| a.to_string()).collect();
                    let _ = writeln!(s, "{} remote {}", fmt_esi(e), v.join(" "));
                }
            }
            ["vni", "detail"] => {
                for n in self.evpn.vnis.keys() {
                    s += &self.show_evpn(&["vni", &n.to_string()])?;
                }
            }
            ["vni", n] => {
                let n = one(n)?.ok_or("one VNI expected")?;
                let v = self.evpn.vnis.get(&n).ok_or(format!("VNI {n} does not exist"))?;
                let i = &v.info;
                let _ = writeln!(s, "VNI: {n}\n Type: {}\n Vlan: {}\n Bridge: {}\n Tenant VRF: {}", if i.l3 { "L3" } else { "L2" }, v.vlan,
                    if v.bridge == 0 { "-".into() } else { self.net.name(v.bridge) }, self.net.vrf_name(i.vrf.0));
                let _ = writeln!(s, " State: {}\n VxLAN interface: {}\n SVI interface: {}\n Local VTEP IP: {}", if i.up { "Up" } else { "Down" }, self.net.name(v.vxlan),
                    if i.svi == 0 { "-".into() } else { self.net.name(i.svi) }, i.local_vtep.map_or("-".into(), |a| a.to_string()));
                if let Some(m) = i.router_mac.filter(|_| i.l3) {
                    let _ = writeln!(s, " Router MAC: {}", fmt_mac(&m));
                }
                let vteps: Vec<String> = self.own.flood.iter().filter(|f| f.0 .0 == n).map(|f| f.0 .1.to_string()).collect();
                let _ = writeln!(s, " Remote VTEPs for this VNI: {}", if vteps.is_empty() { "none".into() } else { vteps.join(" ") });
                let macs = self.evpn.hosts.keys().filter(|h| h.0 == n).count() + self.evpn.fdb_set.keys().filter(|h| h.0 == n).count();
                let ips = self.evpn.hosts.iter().filter(|h| h.0 .0 == n).map(|h| h.1.ips.len()).sum::<usize>() + self.evpn.neigh_set.keys().filter(|h| h.0 == n).count();
                let _ = writeln!(s, " Number of MACs (local and remote) known for this VNI: {macs}\n Number of ARPs (IPv4 and IPv6, local and remote) known for this VNI: {ips}");
            }
            ["mac", "vni", v, "detail"] => {
                let only = one(v)?;
                let all: BTreeSet<(u32, Mac)> = self.evpn.hosts.keys().chain(self.evpn.fdb_set.keys()).filter(|h| only.is_none_or(|o| o == h.0)).copied().collect();
                for (vni, mac) in all {
                    let _ = writeln!(s, "VNI: {vni}");
                    s += &self.show_evpn(&["mac", "vni", &vni.to_string(), "mac", &fmt_mac(&mac)])?;
                }
            }
            [what @ ("arp-cache" | "neigh"), "vni", v, "detail"] => {
                for (vni, ip) in self.neighbors(one(v)?) {
                    let _ = writeln!(s, "VNI: {vni}");
                    s += &self.show_evpn(&[what, "vni", &vni.to_string(), "ip", &ip.to_string()])?;
                }
            }
            [what @ ("mac" | "arp-cache" | "neigh"), "vni", v, "vtep", a] => {
                let only = one(v)?;
                let a: IpAddr = a.parse().map_err(|_| CmdError::from("invalid address"))?;
                let there = |vni: u32, mac: Mac| self.remote_of(vni, mac).filter(|r| r.dest == MacDest::Vtep(a) && only.is_none_or(|o| o == vni));
                if *what == "mac" {
                    let _ = writeln!(s, "{:<10}{:<19}Seq", "VNI", "MAC");
                    for (vni, mac) in self.evpn.fdb_set.keys() {
                        there(*vni, *mac).iter().for_each(|r| {
                let _ = writeln!(s, "{vni:<10}{:<19}{}", fmt_mac(mac), r.seq);
            });
                    }
                } else {
                    let _ = writeln!(s, "{:<10}{:<40}MAC", "VNI", "IP");
                    for ((vni, ip), (_, mac, _)) in self.evpn.neigh_set.iter().filter(|n| there(n.0 .0, n.1 .1).is_some()) {
                        let _ = writeln!(s, "{vni:<10}{:<40}{}", ip.to_string(), fmt_mac(mac));
                    }
                }
            }
            ["rmac" | "next-hops", "vni", v] => {
                let only = one(v)?;
                let macs = w[0] == "rmac";
                let _ = writeln!(s, "{}", if macs { format!("{:<10}{:<20}Remote VTEP", "VNI", "MAC") } else { format!("{:<10}{:<40}RMAC", "VNI", "IP") });
                for (vni, a, m) in self.rib.vxlan_hops().iter().filter(|h| only.is_none_or(|o| o == h.0)) {
                    let _ = if macs { writeln!(s, "{vni:<10}{:<20}{a}", fmt_mac(m)) } else { writeln!(s, "{vni:<10}{:<40}{}", a.to_string(), fmt_mac(m)) };
                }
            }
            [what @ ("rmac" | "next-hops"), "vni", v, "mac" | "ip", a] => {
                let vni = one(v)?.ok_or("one VNI expected")?;
                for (vni, a, m) in self.vxlan_hops(Some(vni), what, a)? {
                    if *what == "rmac" {
                        let _ = writeln!(s, "MAC: {}\n Remote VTEP: {a}", fmt_mac(&m));
                        continue;
                    }
                    let p = self.rib.vxlan_prefixes(vni, a);
                    let _ = writeln!(s, "Ip: {a}\n  RMAC: {}\n  Refcount: {}\n  Prefixes:", fmt_mac(&m), p.len());
                    p.iter().for_each(|(p, n)| s += &format!("    {p} (paths: {n})\n"));
                }
            }
            ["next-hops", "svd"] => {
                let _ = writeln!(s, "Number of NH Neighbors known for this VNI: {}\n{:<40}RMAC", self.shared_hops().len(), "IP");
                self.shared_hops().iter().for_each(|(a, m, _)| s += &format!("{:<40}{}\n", a.to_string(), fmt_mac(m)));
            }
            ["next-hops", "svd", "ip", a] => {
                let a: IpAddr = a.parse().map_err(|_| CmdError::from("invalid address"))?;
                let all = self.shared_hops();
                let mut l = all.iter().filter(|h| h.0 == a).peekable();
                l.peek().ok_or("this next hop does not exist")?;
                l.for_each(|(a, m, n)| s += &format!("Ip: {a}\n  RMAC: {}\n  Refcount: {n}\n", fmt_mac(m)));
            }
            ["es-evi", rest @ ..] => {
                let only = if let ["vni", n, ..] = rest { one(n)? } else { None };
                let _ = writeln!(s, "Type: L local, R remote\n{:<10}{:<32}Type", "VNI", "ESI");
                self.segments_seen().0.iter().filter(|x| only.is_none_or(|n| n == x.0)).for_each(|(v, e, t)| {
                let _ = writeln!(s, "{v:<10}{:<32}{t}", fmt_esi(e));
            });
            }
            ["es-peer"] => {
                let _ = writeln!(s, "{:<40}#ES", "VTEP");
                self.segments_seen().1.iter().for_each(|(a, n)| {
                let _ = writeln!(s, "{:<40}{n}", a.to_string());
            });
            }
            ["l2-nh"] => {
                let _ = writeln!(s, "{:<40}{:<12}#ES", "VTEP", "NH id");
                self.evpn.vtep_ids.iter().for_each(|(a, (id, n))| {
                let _ = writeln!(s, "{:<40}{id:<12}{n}", a.to_string());
            });
            }
            ["access-vlan", rest @ ..] => {
                let _ = writeln!(s, "{:<22}{:<16}{:<9}{:<16}# Members", "VLAN", "SVI", "L2-VNI", "VXLAN-IF");
                for (bridge, vlan, vni, dev, svi, n) in self.vlans_seen().into_iter().filter(|v| wanted_vlan(rest, v)) {
                    let _ = writeln!(s, "{:<22}{svi:<16}{vni:<9}{dev:<16}{n}", format!("{bridge}.{vlan}"));
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(s)
    }
}

/// Is it the bridge and VLAN that were asked for, if any?
fn wanted_vlan(w: &[&str], v: &(String, u16, u32, String, String, usize)) -> bool {
    !matches!(w, [bridge, vlan] if *bridge != v.0 || vlan.parse() != Ok(v.1))
}

impl Server {
    pub(in crate::server) fn json_evpn(&self, w: &[&str]) -> Result<Json, CmdError> {
        let vni = |v: &str| if v == "all" { Ok(None) } else { v.parse::<u32>().map(Some).map_err(|_| CmdError::from("invalid VNI")) };
        // With "all" there is one more level.
        let by_vni = |only: Option<u32>, all: BTreeMap<u32, serde_json::Map<String, Json>>, count: &str, name: &str| {
            let one = |v: serde_json::Map<String, Json>| json!({ (count): v.len(), (name): v });
            match only {
                Some(n) => one(all.into_iter().find(|a| a.0 == n).map(|a| a.1).unwrap_or_default()),
                None => Json::from_iter(all.into_iter().map(|(n, v)| (n.to_string(), one(v)))),
            }
        };
        let mut all: BTreeMap<u32, serde_json::Map<String, Json>> = BTreeMap::new();
        Ok(match w {
            [] => {
                let l3 = self.evpn.vnis.values().filter(|v| v.info.l3).count();
                let mut j = json!({ "numVnis": self.evpn.vnis.len(), "numL2Vnis": self.evpn.vnis.len() - l3, "numL3Vnis": l3 });
                self.json_multihoming(&mut j);
                j
            }
            ["vni"] => Json::from_iter(self.evpn.vnis.iter().map(|(n, v)| {
                let i = &v.info;
                let mut j = json!({
                    "vni": *n, "type": if i.l3 { "L3" } else { "L2" }, "vxlanIf": self.net.name(v.vxlan),
                    "numMacs": self.evpn.hosts.keys().filter(|h| h.0 == *n).count() + self.evpn.fdb_set.keys().filter(|h| h.0 == *n).count(),
                    "numArpNd": self.evpn.hosts.iter().filter(|h| h.0 .0 == *n).map(|h| h.1.ips.len()).sum::<usize>() + self.evpn.neigh_set.keys().filter(|h| h.0 == *n).count(),
                    "numRemoteVteps": self.own.flood.iter().filter(|f| f.0 .0 == *n).count(),
                    "tenantVrf": self.net.vrf_name(i.vrf.0), "state": if i.up { "Up" } else { "Down" },
                });
                if i.svi != 0 {
                    j["sviIf"] = json!(self.net.name(i.svi));
                }
                (n.to_string(), j)
            })),
            ["mac", "vni", v, o @ ..] => {
                let only = vni(v)?;
                let keys: BTreeSet<(u32, Mac)> = self.evpn.hosts.keys().chain(self.evpn.fdb_set.keys()).filter(|h| only.is_none_or(|o| o == h.0)).copied().collect();
                let keep: Box<dyn Fn(u32, Mac) -> bool> = match o {
                    [] | ["detail"] => Box::new(|_, _| true),
                    ["mac", m] => {
                        let m = crate::config::parse_mac(m)?;
                        only.filter(|n| keys.contains(&(*n, m))).ok_or("this MAC address does not exist in this VNI")?;
                        Box::new(move |_, mac| mac == m)
                    }
                    ["vtep", a] => {
                        let a = MacDest::Vtep(a.parse().map_err(|_| CmdError::from("invalid address"))?);
                        Box::new(move |vni, mac| !self.evpn.hosts.contains_key(&(vni, mac)) && self.remote_of(vni, mac).is_some_and(|r| r.dest == a))
                    }
                    _ => return Err(CmdError::Unknown),
                };
                let detail = matches!(o, ["detail"] | ["mac", _]);
                for (vni, mac) in keys.into_iter().filter(|k| keep(k.0, k.1)) {
                    let j = self.json_mac(vni, mac, detail);
                    if matches!(o, ["mac", _]) {
                        return Ok(json!({ (fmt_mac(&mac)): j }));
                    }
                    all.entry(vni).or_default().insert(fmt_mac(&mac), j);
                }
                by_vni(only, all, "numMacs", "macs")
            }
            ["arp-cache" | "neigh", "vni", v, o @ ..] => {
                let only = vni(v)?;
                let (one, vtep) = match o {
                    [] | ["detail"] => (None, None),
                    ["ip", a] => (Some(a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?), None),
                    ["vtep", a] => (None, Some(a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?)),
                    _ => return Err(CmdError::Unknown),
                };
                for (vni, ip) in self.neighbors(only).into_iter().filter(|n| one.is_none_or(|o| o == n.1)) {
                    let j = self.json_neighbor(vni, ip, matches!(o, ["detail"] | ["ip", _]));
                    if vtep.is_some_and(|a| j["remoteVtep"] != json!(a.to_string())) {
                        continue;
                    }
                    if one.is_some() {
                        return Ok(j);
                    }
                    all.entry(vni).or_default().insert(ip.to_string(), j);
                }
                if one.is_some() {
                    return Err("this neighbor does not exist in this VNI".into());
                }
                by_vni(only, all, "numArpNd", "neighbors")
            }
            ["es", ..] => {
                let one = self.segment(w)?;
                let mut v: BTreeMap<Esi, Json> = BTreeMap::new();
                for g in self.evpn.segments.values() {
                    let df = self.own.es_df.get(&g.esi).is_none_or(|d| *d);
                    v.insert(g.esi, json!({
                        "esi": fmt_esi(&g.esi), "accessPort": self.net.name(g.ifindex), "up": g.up, "dfPreference": g.df_preference as u32, "designatedForwarder": df, "bypass": g.bypass,
                    }));
                }
                for (e, a) in self.own.es_vteps.iter() {
                    let vteps = a.iter().map(ToString::to_string).collect::<Vec<_>>();
                    v.entry(*e).or_insert_with(|| json!({ "esi": fmt_esi(e) }))["vteps"] = json!(vteps);
                }
                match one {
                    Some(e) => v.remove(&e).unwrap_or(json!({})),
                    None => Json::Array(v.into_values().collect()),
                }
            }
            ["vni", "detail"] | ["vni", _] => {
                let Json::Object(all) = self.json_evpn(&["vni"])? else { return Err(CmdError::Unknown) };
                if w[1] == "detail" { Json::Object(all) } else { all.into_iter().find(|v| v.0 == w[1]).map_or(json!({}), |v| v.1) }
            }
            ["rmac" | "next-hops", "vni", v] => {
                let macs = w[0] == "rmac";
                for (n, a, m) in self.rib.vxlan_hops() {
                    let e = if macs {
                        (fmt_mac(&m), json!({ "routerMac": fmt_mac(&m), "vtepIp": a.to_string() }))
                    } else {
                        (a.to_string(), json!({ "nexthopIp": a.to_string(), "routerMac": fmt_mac(&m) }))
                    };
                    all.entry(n).or_default().extend([e]);
                }
                by_vni(vni(v)?, all, if macs { "numRmacs" } else { "numNextHops" }, if macs { "rmacs" } else { "nextHops" })
            }
            [what @ ("rmac" | "next-hops"), "vni", v, "mac" | "ip", a] => {
                let n = vni(v)?.ok_or("one VNI expected")?;
                let (vni, a, m) = self.vxlan_hops(Some(n), what, a)?.remove(0);
                if *what == "rmac" {
                    json!({ "routerMac": fmt_mac(&m), "vtepIp": a.to_string(), "nexthops": [a.to_string()] })
                } else {
                    let p = self.rib.vxlan_prefixes(vni, a);
                    json!({ "ip": a.to_string(), "routerMac": fmt_mac(&m), "refCount": p.len(),
                        "prefixList": p.iter().map(|(p, n)| json!({ "prefix": p.to_string(), "pathCount": *n })).collect::<Vec<_>>() })
                }
            }
            ["next-hops", "svd", o @ ..] => {
                let one = match o {
                    [] => None,
                    ["ip", a] => Some(a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?),
                    _ => return Err(CmdError::Unknown),
                };
                let hop = |(a, m, n): &(IpAddr, Mac, usize)| json!({ "ip": a.to_string(), "routerMac": fmt_mac(m), "refCount": *n });
                let v = self.shared_hops();
                match one {
                    Some(a) => hop(v.iter().find(|h| h.0 == a).ok_or("this next hop does not exist")?),
                    None => {
                        let mut j = json!({ "numNextHops": v.len() });
                        v.iter().for_each(|h| j[h.0.to_string()] = json!({ "nexthopIp": h.0.to_string(), "routerMac": fmt_mac(&h.1) }));
                        j
                    }
                }
            }
            ["es-evi", "vni", n, ..] => {
                let Json::Array(mut v) = self.json_evpn(&["es-evi"])? else { return Err(CmdError::Unknown) };
                let n = vni(n)?;
                v.retain(|x| n.is_none_or(|n| x["vni"] == json!(n)));
                Json::Array(v)
            }
            ["es-evi", ..] => Json::Array(self.segments_seen().0.iter().map(|(v, e, t)| json!({ "vni": *v, "esi": fmt_esi(e), "type": if *t == 'L' { "local" } else { "remote" } })).collect()),
            ["es-peer"] => Json::Array(self.segments_seen().1.iter().map(|(a, n)| json!({ "vtep": a.to_string(), "esCount": *n })).collect()),
            ["l2-nh"] => Json::Array(self.evpn.vtep_ids.iter().map(|(a, (id, n))| json!({ "vtep": a.to_string(), "nhId": *id, "esCount": *n })).collect()),
            ["access-vlan", rest @ ..] => Json::Array(self.vlans_seen().into_iter().filter(|v| wanted_vlan(rest, v)).map(|(b, vlan, vni, dev, svi, n)| {
                json!({ "bridge": b, "vlan": vlan as u32, "vni": vni, "vxlanIf": dev, "sviIf": svi, "memberCount": n })
            }).collect()),
            _ => return Err(CmdError::Unknown),
        })
    }

    /// Local and remote neighbors.
    fn neighbors(&self, only: Option<u32>) -> BTreeSet<(u32, IpAddr)> {
        let local = self.evpn.hosts.iter().flat_map(|(k, h)| h.ips.keys().map(|ip| (k.0, *ip)));
        local.chain(self.evpn.neigh_set.keys().copied()).filter(|n| only.is_none_or(|o| o == n.0)).collect()
    }

    fn show_sync(&self, k: &HostKey) -> String {
        match self.sync_info(k) {
            (m, _) if m.is_empty() => String::new(),
            (m, t) => format!(" Sync-info: {}{}\n", m.join(" "), t.map_or(String::new(), |t| format!(" (ht: {t})"))),
        }
    }

    fn json_sync(&self, k: &HostKey, j: &mut Json) {
        let (m, t) = self.sync_info(k);
        for m in m {
            j[match m { "local-inactive" => "localInactive", "peer-proxy" => "peerProxy", _ => "peerActive" }] = json!(true);
        }
        if let Some(t) = t {
            j["peerActiveHold"] = json!(t);
        }
    }

    fn json_mac(&self, vni: u32, mac: Mac, detail: bool) -> Json {
        let (here, there) = (self.evpn.hosts.get(&(vni, mac)), self.remote_of(vni, mac));
        let mut j = match (here, &there) {
            (Some(h), _) => json!({ "type": "local", "intf": self.net.name(h.port), "sticky": h.sticky, "localSequence": h.seq }),
            (None, Some(r)) => {
                let mut j = json!({ "type": "remote", "remoteSequence": r.seq });
                match &r.dest {
                    MacDest::Vtep(a) => j["remoteVtep"] = json!(a.to_string()),
                    MacDest::Segment(e) => j["remoteEs"] = json!(fmt_esi(e)),
                }
                j
            }
            _ => json!({}),
        };
        if !detail {
            return j;
        }
        if let Some(h) = here {
            j["ifindex"] = json!(h.port);
            if let Some(e) = segment_of(&self.evpn.segments, h.port) {
                j["esi"] = json!(fmt_esi(&e));
            }
        }
        j["localSequence"] = json!(here.map_or(0, |h| h.seq));
        j["remoteSequence"] = json!(there.map_or(0, |r| r.seq));
        self.json_sync(&(vni, mac, None), &mut j);
        let ips: BTreeSet<IpAddr> = here.into_iter().flat_map(|h| h.ips.keys().copied())
            .chain(self.evpn.neigh_set.iter().filter(|n| n.0 .0 == vni && n.1 .1 == mac).map(|n| n.0 .1)).collect();
        j["neighbors"] = if ips.is_empty() { json!("none") } else { json!({ "active": ips.iter().map(ToString::to_string).collect::<Vec<_>>(), "inactive": [] }) };
        j
    }

    fn json_neighbor(&self, vni: u32, ip: IpAddr, detail: bool) -> Json {
        let here = self.evpn.hosts.range((vni, [0; 6])..=(vni, [255; 6])).find(|h| h.1.ips.contains_key(&ip));
        let Some(mac) = here.map(|h| h.0 .1).or(self.evpn.neigh_set.get(&(vni, ip)).map(|n| n.1)) else { return json!({}) };
        let mut j = json!({ "type": if here.is_some() { "local" } else { "remote" }, "mac": fmt_mac(&mac) });
        let r = self.own.macs.get(&(vni, mac, Some(ip)));
        if let (None, Some(r)) = (here, r) {
            match &r.dest {
                MacDest::Vtep(a) => j["remoteVtep"] = json!(a.to_string()),
                MacDest::Segment(e) => j["remoteEs"] = json!(fmt_esi(e)),
            }
        }
        if detail {
            j["ip"] = json!(ip.to_string());
            j["localSequence"] = json!(here.map_or(0, |h| h.1.seq));
            j["remoteSequence"] = json!(r.map_or(0, |r| r.seq));
            self.json_sync(&(vni, mac, Some(ip)), &mut j);
        }
        j
    }

    /// Routers behind a VXLAN with this MAC address (`rmac`) or IP address; at least one.
    fn vxlan_hops(&self, vni: Option<u32>, what: &str, a: &str) -> Result<Vec<(u32, IpAddr, Mac)>, CmdError> {
        let (mut mac, mut ip) = (None, None);
        if what == "rmac" { mac = Some(crate::config::parse_mac(a)?) } else { ip = Some(a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?) }
        let v: Vec<_> = self.rib.vxlan_hops().into_iter().filter(|h| vni.is_none_or(|v| v == h.0) && ip.is_none_or(|a| a == h.1) && mac.is_none_or(|m| m == h.2)).collect();
        if v.is_empty() { Err(if what == "rmac" { "this router MAC address does not exist in this VNI" } else { "this next hop does not exist in this VNI" }.into()) } else { Ok(v) }
    }

    /// Routers behind devices that serve many networks, and in how many networks.
    fn shared_hops(&self) -> Vec<(IpAddr, Mac, usize)> {
        let mut n: BTreeMap<(IpAddr, Mac), usize> = BTreeMap::new();
        for (vni, a, m) in self.rib.vxlan_hops() {
            // One without a device of its own can only go through such a device.
            if self.evpn.vnis.get(&vni).is_none_or(|v| v.shared) {
                *n.entry((a, m)).or_default() += 1;
            }
        }
        n.into_iter().map(|((a, m), n)| (a, m, n)).collect()
    }
}
