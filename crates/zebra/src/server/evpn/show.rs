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

    /// Bridge, VLAN, VNI, device and SVI of each network, and the local ports.
    fn vlans_seen(&self) -> Vec<(String, u16, u32, String, String, Vec<String>)> {
        self.evpn.vnis.iter().map(|(n, v)| {
            let ports = self.net.links.values().filter(|l| l.master == v.bridge && v.bridge != 0 && l.index != v.vxlan)
                .filter(|l| v.vlan == 0 || self.evpn.port_vlans.get(&l.index).is_some_and(|p| p.vlans.iter().any(|x| x.0 == v.vlan)))
                .map(|l| l.name.clone()).collect();
            let svi = if v.info.svi == 0 { "-".into() } else { self.net.name(v.info.svi) };
            (self.net.name(v.bridge), v.vlan, *n, self.net.name(v.vxlan), svi, ports)
        }).collect()
    }

    fn network(&self, n: u32, v: &Vni) -> Network {
        let i = &v.info;
        let hops = if i.l3 { self.rib.vxlan_hops() } else { BTreeSet::new() };
        let hops: Vec<_> = hops.into_iter().filter(|h| h.0 == n).collect();
        let hosts = || self.evpn.hosts.range((n, [0; 6])..=(n, [255; 6]));
        let l2 = |x: &&Vni| !x.info.l3 && x.info.vrf == i.vrf && i.l3;
        Network {
            macs: hosts().count() + self.evpn.fdb_set.range((n, [0; 6])..=(n, [255; 6])).count() + hops.iter().map(|h| h.2).collect::<BTreeSet<_>>().len(),
            ips: hosts().map(|h| h.1.ips.len()).sum::<usize>() + self.evpn.neigh_set.keys().filter(|h| h.0 == n).count() + hops.iter().map(|h| h.1).collect::<BTreeSet<_>>().len(),
            vteps: self.own.flood.range((n, IpAddr::from([0; 4]))..).take_while(|f| f.0 .0 == n).map(|f| f.0 .1.to_string()).collect(),
            group: self.net.links.get(&v.vxlan).and_then(|l| l.vxlan?.remote).filter(|a| a.is_multicast()).map(|a| a.to_string()),
            bridge: if v.bridge == 0 { String::new() } else { self.net.name(v.bridge) },
            svi: if i.svi == 0 { String::new() } else { self.net.name(i.svi) },
            l2: self.evpn.vnis.values().filter(l2).map(|x| x.info.vni).collect(),
        }
    }

    /// How long a host has been known, here or at others.
    fn known_for(&self, remote: bool, k: HostKey) -> Option<String> {
        self.evpn.since.get(&(remote, k)).map(|t| crate::cli::ago(*t))
    }

    /// The letters that FRR has for what others on a segment say, and `S` for sticky ones.
    fn marks(&self, k: &HostKey, sticky: bool) -> String {
        let letter = |m: &str| match m {
            "local-inactive" => 'I',
            "peer-proxy" => 'X',
            _ => 'P',
        };
        self.sync_info(k).0.into_iter().map(letter).chain(sticky.then_some('S')).collect()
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
                let _ = writeln!(s, "{:<10}{:<5}{:<16}{:<16}{:<8}{:<8}{:<8}{:<16}{:<6}{:<16}State", "VNI", "Type", "VXLAN", "SVI", "MACs", "ARPs", "VTEPs", "Tenant VRF", "VLAN", "Bridge");
                for (n, v) in &self.evpn.vnis {
                    let (i, t) = (&v.info, self.network(*n, v));
                    let _ = writeln!(s, "{n:<10}{:<5}{:<16}{:<16}{:<8}{:<8}{:<8}{:<16}{:<6}{:<16}{}", if i.l3 { "L3" } else { "L2" },
                        self.net.name(v.vxlan), or_dash(&t.svi), t.macs, t.ips, if i.l3 { "n/a".into() } else { t.vteps.len().to_string() },
                        self.net.vrf_name(i.vrf.0), fmt_vlan(v.vlan), or_dash(&t.bridge), if i.up { "up" } else { "down" });
                }
            }
            ["mac", "vni", v] => {
                let only = one(v)?;
                let _ = writeln!(s, "Flags: I=local-inactive, P=peer-active, X=peer-proxy, S=sticky");
                let _ = writeln!(s, "{:<10}{:<19}{:<8}{:<32}{:<7}{:<6}{:<11}Seq #'s", "VNI", "MAC", "Type", "Port / remote VTEP or ES", "Flags", "VLAN", "Uptime");
                for (vni, mac) in self.macs(only) {
                    let (here, there) = (self.evpn.hosts.get(&(vni, mac)), self.remote_of(vni, mac));
                    let (kind, at, sticky) = match (here, &there) {
                        (Some(h), _) => ("local", self.net.name(h.port), h.sticky),
                        (None, Some(r)) => ("remote", origin(&r.dest), r.flags.sticky),
                        _ => continue,
                    };
                    let k = (vni, mac, None);
                    let vlan = self.evpn.vnis.get(&vni).map_or(0, |v| v.vlan);
                    let _ = writeln!(s, "{vni:<10}{:<19}{kind:<8}{at:<32}{:<7}{:<6}{:<11}{}/{}", fmt_mac(&mac), self.marks(&k, sticky), fmt_vlan(vlan),
                        self.known_for(here.is_none(), k).unwrap_or_default(), here.map_or(0, |h| h.seq), there.map_or(0, |r| r.seq));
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
                        let vlan = self.evpn.vnis.get(&vni).map_or(0, |v| v.vlan);
                        let _ = writeln!(s, " Intf: {}({}) VLAN: {}{}", self.net.name(h.port), h.port, fmt_vlan(vlan), if h.sticky { " Sticky Mac" } else { "" });
                        ips = h.ips.keys().copied().collect();
                    }
                    (_, Some(r)) => {
                        let _ = writeln!(s, " Remote {}: {}", if matches!(r.dest, MacDest::Vtep(_)) { "VTEP" } else { "ES" }, origin(&r.dest));
                    }
                    _ => return Err("this MAC address does not exist in this VNI".into()),
                }
                s += &self.show_sync(&(vni, mac, None));
                let _ = writeln!(s, " Local Seq: {} Remote Seq: {}", here.map_or(0, |h| h.seq), there.map_or(0, |r| r.seq));
                if let Some(t) = self.known_for(here.is_none(), (vni, mac, None)) {
                    let _ = writeln!(s, " Uptime: {t}");
                }
                let _ = writeln!(s, " Neighbors:");
                if ips.is_empty() {
                    s += "    No Neighbors\n";
                }
                ips.iter().for_each(|ip| s += &format!("    {ip} Active\n"));
            }
            ["arp-cache" | "neigh", "vni", v, "ip", a] => {
                let (vni, ip) = (one(v)?.ok_or("one VNI expected")?, a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?);
                let here = self.evpn.hosts.range((vni, [0; 6])..=(vni, [255; 6])).find(|h| h.1.ips.contains_key(&ip));
                let there = self.evpn.neigh_set.get(&(vni, ip)).map(|n| n.1);
                let mac = here.map(|h| h.0 .1).or(there).ok_or("this neighbor does not exist in this VNI")?;
                let _ = writeln!(s, "IP: {ip}\n Type: {}\n State: active", if here.is_some() { "local" } else { "remote" });
                if let Some(t) = self.known_for(here.is_none(), (vni, mac, Some(ip))) {
                    let _ = writeln!(s, " Uptime: {t}");
                }
                let _ = writeln!(s, " MAC: {}\n VLAN: {}", fmt_mac(&mac), fmt_vlan(self.evpn.vnis.get(&vni).map_or(0, |v| v.vlan)));
                let r = self.remote_of(vni, mac);
                if let (None, Some(r)) = (here, &r) {
                    let _ = writeln!(s, " Remote {}: {}", if matches!(r.dest, MacDest::Vtep(_)) { "VTEP" } else { "ES" }, origin(&r.dest));
                }
                s += &self.show_sync(&(vni, mac, Some(ip)));
                let _ = writeln!(s, " Local Seq: {} Remote Seq: {}", here.map_or(0, |h| h.1.seq), r.map_or(0, |r| r.seq));
            }
            ["arp-cache" | "neigh", "vni", v] => {
                let _ = writeln!(s, "Flags: I=local-inactive, P=peer-active, X=peer-proxy");
                let _ = writeln!(s, "{:<10}{:<40}{:<8}{:<7}{:<8}{:<19}{:<32}{:<11}Seq #'s", "VNI", "IP", "Type", "Flags", "State", "MAC", "Remote VTEP or ES", "Uptime");
                for (vni, ip) in self.neighbors(one(v)?) {
                    let Some((mac, h)) = self.neighbor(vni, ip) else { continue };
                    let (k, r) = ((vni, mac, Some(ip)), self.remote_of(vni, mac));
                    let at = r.as_ref().filter(|_| h.is_none()).map_or("-".into(), |r| origin(&r.dest));
                    let _ = writeln!(s, "{vni:<10}{:<40}{:<8}{:<7}{:<8}{:<19}{at:<32}{:<11}{}/{}", ip.to_string(), if h.is_some() { "local" } else { "remote" }, self.marks(&k, false), "active",
                        fmt_mac(&mac), self.known_for(h.is_none(), k).unwrap_or_default(), h.map_or(0, |h| h.seq), r.map_or(0, |r| r.seq));
                }
            }
            ["es", "detail"] | ["es", ..] if w.len() > 1 => {
                for x in self.segments_known(self.segment(w)?) {
                    let _ = writeln!(s, "ESI: {}\n Type: {}", fmt_esi(&x.esi), x.types());
                    if let Some(g) = &x.local {
                        let _ = writeln!(s, " Interface: {}\n State: {}\n Bridge port: {}\n Bypass: {}", self.net.name(g.ifindex), if g.up { "up" } else { "down" },
                            if self.net.links.get(&g.ifindex).is_some_and(|l| l.master != 0) { "yes" } else { "no" }, if g.bypass { "yes" } else { "no" });
                        let _ = writeln!(s, " DF status: {}\n DF preference: {}", if x.df { "df" } else { "non-df" }, g.df_preference);
                        let vnis: Vec<String> = g.vnis.iter().map(u32::to_string).collect();
                        let _ = writeln!(s, " VNI Count: {}{}{}", vnis.len(), if vnis.is_empty() { "" } else { ": " }, vnis.join(" "));
                    }
                    let _ = writeln!(s, " MAC Count: {}", x.macs);
                    if let Some(id) = x.group {
                        let _ = writeln!(s, " Nexthop group: {id}");
                    }
                    let _ = writeln!(s, " VTEPs:{}", if x.vteps.is_empty() { " none" } else { "" });
                    x.vteps.iter().for_each(|(a, id)| s += &format!("     {a}{}\n", id.map_or(String::new(), |i| format!(" nh: {i}"))));
                }
            }
            ["es"] => {
                let _ = writeln!(s, "Type: B bypass, L local, R remote, N non-DF\n{:<31}{:<5}{:<16}{:<6}{:<9}VTEPs", "ESI", "Type", "ES-IF", "State", "DF pref");
                for x in self.segments_known(None) {
                    let (port, up, pref) = x.local.as_ref().map_or(("-".into(), "-", "-".into()), |g| (self.net.name(g.ifindex), if g.up { "up" } else { "down" }, g.df_preference.to_string()));
                    let v: Vec<String> = x.vteps.iter().map(|v| v.0.to_string()).collect();
                    let _ = writeln!(s, "{:<31}{:<5}{port:<16}{up:<6}{pref:<9}{}", fmt_esi(&x.esi), x.letters(), v.join(","));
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
                let (i, t) = (&v.info, self.network(n, v));
                let _ = writeln!(s, "VNI: {n}\n Type: {}\n Vlan: {}\n Bridge: {}\n Tenant VRF: {}", if i.l3 { "L3" } else { "L2" }, fmt_vlan(v.vlan), or_dash(&t.bridge), self.net.vrf_name(i.vrf.0));
                let _ = writeln!(s, " State: {}\n VxLAN interface: {}\n VxLAN ifIndex: {}\n SVI interface: {}\n SVI ifIndex: {}\n Local VTEP IP: {}", if i.up { "Up" } else { "Down" }, self.net.name(v.vxlan),
                    v.vxlan, or_dash(&t.svi), i.svi, i.local_vtep.map_or("-".into(), |a| a.to_string()));
                if i.l3 {
                    let _ = writeln!(s, " VNI Filter: {}\n Router MAC: {}", if i.prefixes_only { "prefix-routes-only" } else { "none" }, i.router_mac.map_or("-".into(), |m| fmt_mac(&m)));
                } else {
                    let _ = writeln!(s, " Mcast group: {}", t.group.as_deref().unwrap_or("none"));
                    let _ = writeln!(s, " Remote VTEPs for this VNI:{}", if t.vteps.is_empty() { " none" } else { "" });
                    t.vteps.iter().for_each(|a| s += &format!("  {a} flood: HER\n"));
                }
                let _ = writeln!(s, " Number of MACs (local and remote) known for this VNI: {}\n Number of ARPs (IPv4 and IPv6, local and remote) known for this VNI: {}", t.macs, t.ips);
                if i.l3 {
                    let _ = writeln!(s, " L2 VNIs: {}", t.l2.iter().map(u32::to_string).collect::<Vec<_>>().join(" "));
                }
            }
            ["mac", "vni", v, "detail"] => {
                let only = one(v)?;
                for (vni, mac) in self.macs(only) {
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
                let hops = self.vxlan_hops(Some(vni), what, a)?;
                if hops.is_empty() {
                    return Err(if *what == "rmac" { "this router MAC address does not exist in this VNI" } else { "this next hop does not exist in this VNI" }.into());
                }
                for (vni, a, m) in hops {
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
            ["access-vlan", rest @ ..] if !rest.is_empty() => {
                for (bridge, vlan, vni, dev, svi, ports) in self.vlans_seen().into_iter().filter(|v| wanted_vlan(rest, v)) {
                    let l3 = self.evpn.vnis.get(&vni).is_some_and(|v| v.info.l3);
                    let _ = writeln!(s, "VLAN: {bridge}.{}\n VxLAN Interface: {dev}\n SVI: {svi}\n {}-VNI: {vni}\n Member Count: {}\n Members: {}", fmt_vlan(vlan), if l3 { "L3" } else { "L2" }, ports.len(), ports.join(" "));
                }
            }
            ["access-vlan", rest @ ..] => {
                let _ = writeln!(s, "{:<22}{:<16}{:<9}{:<16}# Members", "VLAN", "SVI", "VNI", "VXLAN-IF");
                for (bridge, vlan, vni, dev, svi, n) in self.vlans_seen().into_iter().filter(|v| wanted_vlan(rest, v)) {
                    let _ = writeln!(s, "{:<22}{svi:<16}{vni:<9}{dev:<16}{}", format!("{bridge}.{}", fmt_vlan(vlan)), n.len());
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(s)
    }
}

/// What there is to see of a network.
struct Network {
    /// Hosts, or routers for one that joins VRFs.
    macs: usize,
    ips: usize,
    vteps: Vec<String>,
    group: Option<String>,
    bridge: String,
    svi: String,
    /// The networks of hosts in the same VRF.
    l2: Vec<u32>,
}

/// An Ethernet segment, ours or of others.
struct Segment {
    esi: Esi,
    local: Option<SegmentInfo>,
    df: bool,
    macs: usize,
    group: Option<u32>,
    /// With the next hop object of each.
    vteps: Vec<(IpAddr, Option<u32>)>,
}

impl Segment {
    fn types(&self) -> String {
        [(self.local.is_some(), "Local"), (!self.vteps.is_empty(), "Remote")].iter().filter(|t| t.0).map(|t| t.1).collect::<Vec<_>>().join(",")
    }
    fn letters(&self) -> String {
        let l = self.local.as_ref();
        let all = [(l.is_some_and(|l| l.bypass), 'B'), (l.is_some(), 'L'), (!self.vteps.is_empty(), 'R'), (l.is_some() && !self.df, 'N')];
        all.iter().filter(|x| x.0).map(|x| x.1).collect()
    }
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() { "-" } else { s }
}

/// Bridges that do not separate VLANs have none.
fn fmt_vlan(v: u16) -> String {
    if v == 0 { "-".into() } else { v.to_string() }
}

/// Is it the bridge and VLAN that were asked for, if any?
fn wanted_vlan(w: &[&str], v: &(String, u16, u32, String, String, Vec<String>)) -> bool {
    !matches!(w, [bridge, vlan] if *bridge != v.0 || vlan.parse() != Ok(v.1))
}

impl Server {
    pub(in crate::server) fn json_evpn(&self, w: &[&str]) -> Result<Json, CmdError> {
        let vni = |v: &str| if v == "all" { Ok(None) } else { v.parse::<u32>().map(Some).map_err(|_| CmdError::from("invalid VNI")) };
        // With "all" there is one more level.
        let by_vni = |only: Option<u32>, all: BTreeMap<u32, serde_json::Map<String, Json>>, count: &str| {
            let one = |mut v: serde_json::Map<String, Json>| {
                let n = json!(v.len());
                if count == "numMacs" {
                    return json!({ (count): n, "macs": v });
                }
                v.shift_insert(0, count.into(), n);
                Json::Object(v)
            };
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
            ["vni"] => Json::from_iter(self.evpn.vnis.iter().map(|(n, v)| (n.to_string(), self.json_vni(*n, v)))),
            ["mac", "vni", v, o @ ..] => {
                let only = vni(v)?;
                let keys = self.macs(only);
                let keep: Box<dyn Fn(u32, Mac) -> bool> = match o {
                    [] | ["detail"] => Box::new(|_, _| true),
                    ["mac", m] => {
                        let m = crate::config::parse_mac(m)?;
                        let n = only.ok_or("one VNI expected")?;
                        if !keys.contains(&(n, m)) {
                            return Ok(json!({}));
                        }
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
                by_vni(only, all, "numMacs")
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
                    return Ok(json!({}));
                }
                by_vni(only, all, "numArpNd")
            }
            ["es", ..] => {
                let one = match w {
                    ["es", e] if *e != "detail" => Some(parse_esi(e).ok_or("invalid ESI")?),
                    _ => None,
                };
                let mut v: Vec<Json> = self.segments_known(one).iter().map(|x| {
                    let mut j = json!({ "esi": fmt_esi(&x.esi), "type": x.types().split(',').map(str::to_lowercase).collect::<Vec<_>>(), "macCount": x.macs });
                    if let Some(g) = &x.local {
                        j["accessPort"] = json!(self.net.name(g.ifindex));
                        j["up"] = json!(g.up);
                        j["dfPreference"] = json!(g.df_preference as u32);
                        j["designatedForwarder"] = json!(x.df);
                        j["bypass"] = json!(g.bypass);
                        j["vniCount"] = json!(g.vnis.len());
                        j["vnis"] = json!(g.vnis);
                    }
                    if let Some(id) = x.group {
                        j["nexthopGroup"] = json!(id);
                    }
                    j["vteps"] = x.vteps.iter().map(|(a, id)| {
                        let mut v = json!({ "vtep": a.to_string() });
                        if let Some(i) = id {
                            v["nexthopId"] = json!(i);
                        }
                        v
                    }).collect();
                    j
                }).collect();
                match one {
                    Some(_) => v.pop().unwrap_or(json!({})),
                    None => Json::Array(v),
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
                by_vni(vni(v)?, all, if macs { "numRmacs" } else { "numNextHops" })
            }
            [what @ ("rmac" | "next-hops"), "vni", v, "mac" | "ip", a] => {
                let n = vni(v)?.ok_or("one VNI expected")?;
                let Some((vni, a, m)) = self.vxlan_hops(Some(n), what, a)?.pop() else { return Ok(json!({})) };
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
                    Some(a) => v.iter().find(|h| h.0 == a).map_or(json!({}), hop),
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
                json!({ "bridge": b, "vlan": vlan as u32, "vni": vni, "vxlanIf": dev, "sviIf": svi, "memberIfCount": n.len(), "members": n })
            }).collect()),
            _ => return Err(CmdError::Unknown),
        })
    }

    fn json_vni(&self, n: u32, v: &Vni) -> Json {
        let (i, t) = (&v.info, self.network(n, v));
        let mut j = json!({
            "vni": n, "type": if i.l3 { "L3" } else { "L2" }, "vxlanIf": self.net.name(v.vxlan), "vxlanIfindex": v.vxlan, "tenantVrf": self.net.vrf_name(i.vrf.0), "state": if i.up { "Up" } else { "Down" },
            "numMacs": t.macs, "numArpNd": t.ips,
        });
        if i.l3 {
            j["numRemoteVteps"] = json!("n/a");
            j["l2Vnis"] = json!(t.l2);
            j["vniFilter"] = json!(if i.prefixes_only { "prefix-routes-only" } else { "none" });
            if let Some(m) = i.router_mac {
                j["routerMac"] = json!(fmt_mac(&m));
            }
        } else {
            j["numRemoteVteps"] = json!(t.vteps.len());
            j["remoteVteps"] = t.vteps.iter().map(|a| json!({ "ip": a, "flood": "HER" })).collect();
            j["mcastGroup"] = json!(t.group.as_deref().unwrap_or("0.0.0.0"));
        }
        if let Some(a) = i.local_vtep {
            j["vtepIp"] = json!(a.to_string());
        }
        if v.vlan != 0 {
            j["vlan"] = json!(v.vlan);
        }
        if v.bridge != 0 {
            j["bridge"] = json!(t.bridge);
        }
        if i.svi != 0 {
            j["sviIf"] = json!(t.svi);
            j["sviIfindex"] = json!(i.svi);
        }
        j
    }

    fn segments_known(&self, only: Option<Esi>) -> Vec<Segment> {
        let all: BTreeSet<Esi> = self.evpn.segments.values().map(|g| g.esi).chain(self.own.es_vteps.iter().map(|v| *v.0)).collect();
        all.into_iter().filter(|e| only.is_none_or(|o| o == *e)).map(|esi| {
            let local = self.evpn.segments.values().find(|g| g.esi == esi).cloned();
            let mut vteps: Vec<_> = self.own.es_vteps.get(&esi).into_iter().flatten().map(|a| (*a, self.evpn.vtep_ids.get(a).map(|i| i.0))).collect();
            vteps.sort_unstable();
            let macs = local.iter().map(|g| self.evpn.hosts.values().filter(|h| h.port == g.ifindex).count()).sum::<usize>();
            let theirs = |(k, _): &(&(u32, Mac), &Fdb)| !self.evpn.hosts.contains_key(k) && self.remote_of(k.0, k.1).is_some_and(|r| r.dest == MacDest::Segment(esi));
            Segment { esi, df: self.own.es_df.get(&esi).is_none_or(|d| *d), macs: macs + self.evpn.fdb_set.iter().filter(theirs).count(), group: self.evpn.groups.get(&esi).map(|g| g.id), vteps, local }
        }).collect()
    }

    /// Of local and remote hosts.
    fn macs(&self, only: Option<u32>) -> BTreeSet<(u32, Mac)> {
        self.evpn.hosts.keys().chain(self.evpn.fdb_set.keys()).filter(|h| only.is_none_or(|o| o == h.0)).copied().collect()
    }

    /// The MAC address of a neighbor, and the host if it is here.
    fn neighbor(&self, vni: u32, ip: IpAddr) -> Option<(Mac, Option<&Host>)> {
        let here = self.evpn.hosts.range((vni, [0; 6])..=(vni, [255; 6])).find(|h| h.1.ips.contains_key(&ip));
        here.map(|h| (h.0 .1, Some(h.1))).or(self.evpn.neigh_set.get(&(vni, ip)).map(|n| (n.1, None)))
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
            (Some(h), _) => json!({ "type": "local", "intf": self.net.name(h.port), "sticky": h.sticky }),
            (None, Some(r)) => {
                let mut j = json!({ "type": "remote", "sticky": r.flags.sticky });
                match &r.dest {
                    MacDest::Vtep(a) => j["remoteVtep"] = json!(a.to_string()),
                    MacDest::Segment(e) => j["remoteEs"] = json!(fmt_esi(e)),
                }
                j
            }
            _ => json!({}),
        };
        j["localSequence"] = json!(here.map_or(0, |h| h.seq));
        j["remoteSequence"] = json!(there.map_or(0, |r| r.seq));
        if let Some(v) = self.evpn.vnis.get(&vni).filter(|v| v.vlan != 0) {
            j["vlan"] = json!(v.vlan);
        }
        if let Some(t) = self.known_for(here.is_none(), (vni, mac, None)) {
            j["uptime"] = json!(t);
        }
        if !detail {
            return j;
        }
        if let Some(h) = here {
            j["ifindex"] = json!(h.port);
            if let Some(e) = segment_of(&self.evpn.segments, h.port) {
                j["esi"] = json!(fmt_esi(&e));
            }
        }
        self.json_sync(&(vni, mac, None), &mut j);
        let ips: BTreeSet<IpAddr> = here.into_iter().flat_map(|h| h.ips.keys().copied())
            .chain(self.evpn.neigh_set.iter().filter(|n| n.0 .0 == vni && n.1 .1 == mac).map(|n| n.0 .1)).collect();
        j["neighbors"] = if ips.is_empty() { json!("none") } else { json!({ "active": ips.iter().map(ToString::to_string).collect::<Vec<_>>(), "inactive": [] }) };
        j
    }

    fn json_neighbor(&self, vni: u32, ip: IpAddr, detail: bool) -> Json {
        let Some((mac, here)) = self.neighbor(vni, ip) else { return json!({}) };
        let mut j = json!({ "type": if here.is_some() { "local" } else { "remote" }, "state": "active", "mac": fmt_mac(&mac) });
        let r = self.own.macs.get(&(vni, mac, Some(ip)));
        if let (None, Some(r)) = (here, r) {
            match &r.dest {
                MacDest::Vtep(a) => j["remoteVtep"] = json!(a.to_string()),
                MacDest::Segment(e) => j["remoteEs"] = json!(fmt_esi(e)),
            }
        }
        j["localSequence"] = json!(here.map_or(0, |h| h.seq));
        j["remoteSequence"] = json!(r.map_or(0, |r| r.seq));
        if let Some(t) = self.known_for(here.is_none(), (vni, mac, Some(ip))) {
            j["uptime"] = json!(t);
        }
        if detail {
            j["ip"] = json!(ip.to_string());
            if let Some(v) = self.evpn.vnis.get(&vni).filter(|v| v.vlan != 0) {
                j["vlan"] = json!(v.vlan);
            }
            self.json_sync(&(vni, mac, Some(ip)), &mut j);
        }
        j
    }

    /// Routers behind a VXLAN with this MAC address (`rmac`) or IP address.
    fn vxlan_hops(&self, vni: Option<u32>, what: &str, a: &str) -> Result<Vec<(u32, IpAddr, Mac)>, CmdError> {
        let (mut mac, mut ip) = (None, None);
        if what == "rmac" { mac = Some(crate::config::parse_mac(a)?) } else { ip = Some(a.parse::<IpAddr>().map_err(|_| CmdError::from("invalid address"))?) }
        Ok(self.rib.vxlan_hops().into_iter().filter(|h| vni.is_none_or(|v| v == h.0) && ip.is_none_or(|a| a == h.1) && mac.is_none_or(|m| m == h.2)).collect())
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
