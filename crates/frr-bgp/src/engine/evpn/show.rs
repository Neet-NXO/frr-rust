//! `show bgp l2vpn evpn ...` and `show bgp vni ...`

use super::*;
use crate::engine::show::Cursor;
use crate::wire::nlri;
use crate::engine::show_path::{evpn_fields, evpn_vni, name_of, rd_of, Rank, Style};
use serde_json::{json, Map, Value};
use std::fmt::Write;

const UNKNOWN: &str = "% Unknown command\n";
const F: Family = Family::Evpn;

/// Words that narrow down the routes to show.
#[derive(Default)]
struct Filter {
    rd: Option<RouteDist>,
    kind: Option<u8>,
    vtep: Option<IpAddr>,
    mac: Option<Mac>,
    ip: Option<IpAddr>,
    prefix: Option<Prefix>,
    esi: Option<Esi>,
    peer: Option<PeerId>,
    own: bool,
    /// Table of MAC addresses, or of addresses (`type macip <mac|ip>`).
    by_mac: Option<bool>,
}

impl Filter {
    fn wants(&self, n: &Nlri, a: &Attrs, p: &Path) -> bool {
        let kind = match n.kind {
            Kind::Ead { .. } => 1,
            Kind::Host { .. } => 2,
            Kind::Flood { .. } => 3,
            Kind::Es { .. } => 4,
            Kind::Prefix { .. } => 5,
        };
        let ip = match n.kind {
            Kind::Host { ip, .. } => ip,
            Kind::Flood { ip } | Kind::Es { ip } => Some(ip),
            _ => None,
        };
        self.rd.as_ref().is_none_or(|x| *x == n.rd)
            && self.kind.is_none_or(|x| x == kind)
            && self.vtep.is_none_or(|x| x == a.nexthop)
            && self.mac.is_none_or(|x| matches!(n.kind, Kind::Host { mac, .. } if mac == x))
            && self.ip.is_none_or(|x| ip == Some(x))
            && self.prefix.is_none_or(|x| matches!(n.kind, Kind::Prefix { prefix, .. } if prefix == x))
            && self.esi.is_none_or(|x| n.esi == x)
            && self.peer.is_none_or(|x| p.peer == x)
            && (!self.own || p.peer == LOCAL)
    }
}

fn rt_text(t: &Rt) -> String {
    let a = Attrs { ecomm: Blob::new(t), ..Default::default() };
    let s = attr::ecomm_string(&a);
    s.strip_prefix("RT:").map_or(s.clone(), String::from)
}

fn on(b: bool) -> &'static str {
    if b { "Enabled" } else { "Disabled" }
}

fn pretty(v: impl Into<Value>) -> String {
    serde_json::to_string_pretty(&v.into()).unwrap() + "\n"
}

/// The first element, and that there are more.
fn some(v: &[String]) -> String {
    match v {
        [] => String::new(),
        [a] => a.clone(),
        [a, ..] => format!("{a}, ..."),
    }
}

fn route_type(s: &str) -> Option<u8> {
    Some(match s {
        "1" | "ead" => 1,
        "2" | "macip" => 2,
        "3" | "multicast" => 3,
        "4" | "es" => 4,
        "5" | "prefix" => 5,
        _ => return None,
    })
}

/// Endpoints of a segment as seen from the networks.
#[derive(Default)]
struct Endpoint {
    per_es: bool,
    per_evi: bool,
}

impl Engine {
    /// `r` follows the address family.
    pub(in crate::engine) fn show_evpn(&self, inst: usize, r: &[&str], js: bool, cur: &mut Option<Cursor>) -> String {
        match r {
            ["vni"] => self.evpn_show_vnis(js),
            ["vni", "remote-ip-hash"] => {
                let ips: BTreeSet<_> = self.evpn.index.keys().filter_map(|(v, h)| if let Host::Ip(a) = h { Some((v, a)) } else { None }).collect();
                ips.into_iter().map(|(v, a)| format!("VNI: {v}  {a}\n")).collect()
            }
            ["vni-svi-hash"] => self.evpn.vnis.values().filter(|v| !v.l3).map(|v| format!("SVI: {}  VNI: {}\n", self.link_name(v.svi), v.vni)).collect(),
            ["vni", v] => self.evpn_show_vni(v.parse().unwrap_or(0), js),
            ["es", rest @ ..] => self.evpn_show_es(rest, js),
            ["es-evi", rest @ ..] => self.evpn_show_es_evi(rest, js),
            ["es-vrf", rest @ ..] => self.evpn_show_es_vrf(rest, js),
            ["next-hops"] => self.evpn_show_hops(js),
            ["import-rt"] => {
                let m: BTreeMap<_, _> = self.evpn.rts.iter().map(|(t, v)| (t, v.iter().map(|v| json!(v)).collect::<Vec<_>>())).collect();
                import_targets(m, "vnis", "VNIs", js)
            }
            ["vrf-import-rt"] => {
                let name = |i: &usize| json!(self.insts[*i].conf.vrf.as_deref().unwrap_or("default"));
                let m: BTreeMap<_, _> = self.evpn.vrf_rts.iter().map(|(t, v)| (t, v.iter().map(name).collect::<Vec<_>>())).collect();
                import_targets(m, "vrfs", "VRFs", js)
            }
            ["route", "mac-ip-evi-es" | "mac-ip-global-es", rest @ ..] => {
                let only = rest.first().filter(|x| **x != "detail").map(|e| crate::config::parse_octets::<10>(e));
                if only == Some(None) {
                    return "% Malformed ESI\n".into();
                }
                self.evpn_show_es_hosts(only.flatten(), js)
            }
            ["rt", t, rest @ ..] => {
                let Some(t) = attr::parse_ecomm(2, t) else { return "% Malformed Route Target\n".into() };
                let exact = rest == ["exact-match"];
                self.show_table(inst, F, Style::Short, js, cur, &|_, _, p| {
                    let a = &self.store.get(p.attr).attrs;
                    let mut l = a.ecomm.chunks_exact(8).filter(|c| c[0] <= 2 && c[1] == 2);
                    if exact { l.next() == Some(&t) && l.next().is_none() } else { l.any(|c| c == t) }
                })
            }
            ["route", "vni", rest @ ..] => self.evpn_show_tables(rest, false, js),
            ["route", rest @ ..] => {
                let full = rest.contains(&"rd") || rest.contains(&"detail");
                self.evpn_show_routes(inst, rest, if full { Style::Detail } else { Style::Each }, js, cur)
            }
            ["all"] => self.evpn_show_routes(inst, &[], Style::Short, js, cur),
            [rest @ .., "tags"] => self.evpn_show_routes(inst, rest, Style::Tags, js, cur),
            [rest @ .., "overlay"] => self.evpn_show_routes(inst, rest, Style::Overlay, js, cur),
            ["rd", ..] => self.evpn_show_routes(inst, r, Style::Short, js, cur),
            _ => UNKNOWN.into(),
        }
    }

    fn link_name(&self, i: u32) -> String {
        self.ifaces.get(&i).map_or(String::new(), |x| x.name.clone())
    }

    fn evpn_filter(&self, inst: usize, mut r: &[&str]) -> Result<Filter, String> {
        let mut o = Filter::default();
        while let Some((w, rest)) = r.split_first() {
            let v = || rest.first().copied().ok_or("% Command incomplete\n");
            let mut n = 2;
            match *w {
                "rd" if v()? == "all" => {}
                "rd" => o.rd = Some(v()?.parse().map_err(|_| "% Malformed Route Distinguisher\n")?),
                "all" | "detail" => n = 1,
                "self-originate" => (o.own, n) = (true, 1),
                "type" => o.kind = Some(route_type(v()?).ok_or(UNKNOWN)?),
                "mac" if rest.first().is_none_or(|x| !x.contains(':') || x.len() != 17) => {
                    if rest.first().is_some_and(|x| x.contains(':')) {
                        return Err("% Malformed MAC address\n".into());
                    }
                    (o.by_mac, n) = (Some(true), 1);
                }
                "mac" => o.mac = Some(crate::config::parse_octets(v()?).ok_or("% Malformed MAC address\n")?),
                "ip" if rest.first().is_none_or(|x| x.parse::<IpAddr>().is_err()) => (o.by_mac, n) = (Some(false), 1),
                "ip" | "multicast" => {
                    o.ip = Some(v()?.parse().map_err(|_| "% Malformed IP address\n")?);
                    if *w == "multicast" {
                        o.kind = Some(3);
                    }
                }
                "vtep" => o.vtep = Some(v()?.parse().map_err(|_| "% Malformed IP address\n")?),
                "prefix" => o.prefix = Some(v()?.parse().map_err(|_| "% Malformed prefix\n")?),
                "esi" => o.esi = Some(crate::config::parse_octets(v()?).ok_or("% Malformed ESI\n")?),
                "neighbors" | "neighbor" => {
                    let a = v()?;
                    let id = self.by_addr.get(&(inst, a.parse().unwrap_or_else(|_| crate::config::unnumbered_id(a))));
                    o.peer = Some(*id.ok_or("% No such neighbor\n")?);
                    if rest.get(1) != Some(&"routes") {
                        return Err(UNKNOWN.into());
                    }
                    n = 3;
                }
                _ => return Err(UNKNOWN.into()),
            }
            r = &r[n.min(r.len())..];
        }
        Ok(o)
    }

    /// Routes as they are in the table, by route distinguisher.
    fn evpn_show_routes(&self, inst: usize, r: &[&str], style: Style, js: bool, cur: &mut Option<Cursor>) -> String {
        let f = match self.evpn_filter(inst, r) {
            Ok(f) => f,
            Err(e) => {
                *cur = None;
                return e;
            }
        };
        self.show_table(inst, F, style, js, cur, &|_, _, p| {
            let a = &self.store.get(p.attr).attrs;
            Nlri::parse(&a.x().nlri).is_some_and(|n| f.wants(&n, a, p))
        })
    }

    /// Routes from the view of networks: `N|all [...]`. `split` puts MAC
    /// addresses in a table of their own.
    pub(in crate::engine) fn evpn_show_tables(&self, r: &[&str], split: bool, js: bool) -> String {
        let Some((which, rest)) = r.split_first() else { return "% Command incomplete\n".into() };
        let vnis: Vec<u32> = match which.parse() {
            Ok(v) if self.evpn.l2.contains_key(&v) => vec![v],
            Ok(_) => return if js { "{}\n".into() } else { "VNI not found\n".into() },
            Err(_) if *which == "all" => self.evpn.l2.keys().copied().collect(),
            Err(_) => return UNKNOWN.into(),
        };
        let j = self.evpn.inst.unwrap_or(0);
        let f = match self.evpn_filter(j, rest) {
            Ok(f) => f,
            Err(e) => return e,
        };
        let detail = rest.contains(&"detail") || f.mac.is_some() || f.ip.is_some();
        let mut o = String::new();
        let mut all = Map::new();
        for &v in &vnis {
            let mut tables: Vec<(Vec<Host>, bool)> = vec![];
            let mut hosts: Vec<Host> = self.evpn.index.keys().filter(|k| k.0 == v).map(|k| k.1).collect();
            hosts.sort_unstable();
            let macs: Vec<Host> = hosts.iter().filter(|h| matches!(h, Host::Mac(_))).copied().collect();
            let others: Vec<Host> = hosts.iter().filter(|h| !matches!(h, Host::Mac(_))).copied().collect();
            // Addresses alone are listed once: with their IP address if they have one.
            match f.by_mac {
                Some(true) => tables.push((macs, false)),
                Some(false) => tables.push((others, false)),
                None if f.mac.is_some() && f.ip.is_none() => tables.push((macs, false)),
                None if split => tables.extend([(others, false), (macs, false)]),
                None => tables.push((hosts, true)),
            }
            let mut m = Map::new();
            if which == &"all" && !js {
                let _ = writeln!(o, "VNI: {v}\n");
            }
            for (n, (hosts, once)) in tables.into_iter().enumerate() {
                if n > 0 && !js {
                    o += "\nMAC Table:\n\n";
                }
                let (count, paths) = self.evpn_show_hosts(j, v, &hosts, n == 0, once, &f, detail, &mut o, js.then_some(&mut m));
                if !js {
                    let _ = match count {
                        0 => writeln!(o, "No EVPN prefixes {}exist for this VNI", if f.kind.is_some() { "(of requested type) " } else { "" }),
                        _ => writeln!(o, "\nDisplayed {count} prefixes ({paths} paths){}\n", if f.kind.is_some() { " (of requested type)" } else { "" }),
                    };
                } else {
                    let sum = |m: &Map<String, Value>, k: &str| m.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
                    let (a, b) = (sum(&m, "numPrefix") + count as u64, sum(&m, "numPaths") + paths as u64);
                    m.insert("numPrefix".into(), a.into());
                    m.insert("numPaths".into(), b.into());
                }
            }
            m.insert("vni".into(), v.into());
            all.insert(v.to_string(), m.into());
        }
        match js {
            true if which == &"all" => pretty(all),
            true => pretty(all.remove(&vnis[0].to_string()).unwrap_or_default()),
            false => o,
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn evpn_show_hosts(&self, j: usize, vni: u32, hosts: &[Host], ead: bool, once: bool, f: &Filter, detail: bool, o: &mut String, mut m: Option<&mut Map<String, Value>>) -> (usize, usize) {
        let Some(tab) = self.insts[j].tabs[F as usize].as_ref() else { return (0, 0) };
        let mut groups: Vec<(Vec<(DestId, Path)>, decision::Selection)> = vec![];
        let mut take = |mut v: Vec<(DestId, Path)>| {
            v.retain(|(_, p)| {
                let a = &self.store.get(p.attr).attrs;
                Nlri::parse(&a.x().nlri).is_some_and(|n| f.wants(&n, a, p))
            });
            if !v.is_empty() {
                let s = self.evpn_select(j, &v.iter().map(|x| x.1).collect::<Vec<_>>());
                groups.push((v, s));
            }
        };
        if ead {
            let es: BTreeMap<_, _> = self.evpn.es.iter().collect();
            for s in es.into_values() {
                for &d in &s.dests {
                    let mine = |p: &&Path| match own_vni(p) {
                        Some(v) => v == vni,
                        None => p.peer != LOCAL && self.evpn_vnis(p).contains(&vni),
                    };
                    take(tab.t.paths(d).iter().filter(mine).map(|p| (d, *p)).collect());
                }
            }
        }
        for h in hosts {
            let mut v = self.evpn_paths(j, vni, *h);
            if once && matches!(h, Host::Mac(_)) {
                v.retain(|(_, p)| !matches!(Nlri::parse(&self.store.get(p.attr).attrs.x().nlri).map(|n| n.kind), Some(Kind::Host { ip: Some(_), .. })));
            }
            take(v);
        }
        if m.is_none() && !detail && !groups.is_empty() {
            *o += &self.table_head(j, F, tab.version, Style::Short);
        }
        let count = groups.iter().map(|g| g.0.len()).sum();
        let n = groups.len();
        for (v, s) in groups {
            let name = name_of(F, tab.t.key(v[s.best.unwrap_or(0)].0));
            let rank = |i: usize, p: &Path| {
                let (valid, metric) = self.usable(F, p, self.store.get(p.attr).nh, p.peer, false);
                Rank { best: s.best == Some(i), valid: valid || p.peer == LOCAL, reason: s.reason, metric, suppressed: false, multi: p.flags & P_MULTIPATH != 0 }
            };
            let mut list = vec![];
            if detail && m.is_none() {
                let best = s.best.map_or("no best path".into(), |b| format!("best #{}", b + 1));
                let _ = writeln!(o, "BGP routing table entry for {name}\nPaths: ({} available, {best})", v.len());
            }
            for (i, (d, p)) in v.iter().enumerate() {
                let r = rank(i, p);
                if m.is_some() {
                    let mut x = if detail { self.detail_json(j, F, tab, *d, p, &r, &self.store.get(p.attr).attrs) } else { self.path_short_json(j, tab, *d, &name, p, &r) };
                    if let Some(rd) = rd_of(F, tab.t.key(*d)).filter(|_| p.peer != LOCAL) {
                        x["importedFrom"] = rd.to_string().into();
                    }
                    list.push(json!([x]));
                } else if detail {
                    if p.peer != LOCAL {
                        let a = &self.store.get(p.attr).attrs;
                        let _ = writeln!(o, "  Imported from {}{}", tab.t.key(*d).display(F), evpn_vni(a).map_or(String::new(), |v| format!(", VNI {v}")));
                    }
                    self.detail(o, j, F, tab, *d, p, &r, &self.store.get(p.attr).attrs);
                } else {
                    let internal = p.peer != LOCAL && self.peer(p.peer).kind == PeerKind::Ibgp;
                    Self::status(o, p, &r, internal, 0);
                    self.short(o, j, F, if i == 0 { &name } else { "" }, &self.store.get(p.attr).attrs, self.peers.get(p.peer as usize).and_then(Option::as_ref));
                }
            }
            if let Some(m) = m.as_deref_mut() {
                let multi = v.iter().enumerate().filter(|(i, (_, p))| s.best == Some(*i) || p.flags & P_MULTIPATH != 0).count();
                let mut one = Map::from_iter(evpn_fields(&self.store.get(v[s.best.unwrap_or(0)].1.attr).attrs, true));
                for (k, x) in [("prefix", name.clone().into()), ("pathCount", v.len().into()), ("multiPathCount", multi.into()), ("flags", json!({ "bestPathExists": s.best.is_some() })), ("paths", list.into())] {
                    one.insert(k.into(), x);
                }
                m.insert(name, one.into());
            }
        }
        (n, count)
    }

    fn evpn_show_vnis(&self, js: bool) -> String {
        let Some(j) = self.evpn.inst.filter(|&j| self.insts[j].conf.evpn.all_vni) else {
            return if js { "{}\n".into() } else { "EVPN is not enabled\n".into() };
        };
        let c = &self.insts[j].conf.evpn;
        let ids = self.evpn_known();
        let l3 = ids.iter().filter(|v| self.evpn_l3(**v).is_some()).count();
        if js {
            let mut m = Map::new();
            let flooding = if c.no_flooding { "Disabled" } else { "Head-end replication" };
            for (k, v) in [("advertiseGatewayMacip", on(c.default_gw)), ("advertiseSviMacIp", on(c.svi_ip)), ("advertiseAllVnis", on(c.all_vni)), ("flooding", flooding), ("vxlanFlooding", on(!c.no_flooding))] {
                m.insert(k.into(), v.into());
            }
            for (k, v) in [("numVnis", ids.len()), ("numL2Vnis", ids.len() - l3), ("numL3Vnis", l3)] {
                m.insert(k.into(), v.into());
            }
            for v in ids {
                m.insert(v.to_string(), self.evpn_vni_json(v, "importRTs", "exportRTs"));
            }
            return pretty(m);
        }
        let mut o = format!(
            "Advertise Gateway Macip: {}\nAdvertise SVI Macip: {}\nAdvertise All VNI flag: {}\nBUM flooding: {}\nVXLAN flooding: {}\nNumber of L2 VNIs: {}\nNumber of L3 VNIs: {l3}\nFlags: * - Kernel\n",
            on(c.default_gw), on(c.svi_ip), on(c.all_vni), if c.no_flooding { "Disabled" } else { "Head-end replication" }, on(!c.no_flooding), ids.len() - l3
        );
        let mut row = |mark: &str, x: [&str; 7]| {
            let _ = writeln!(o, "{mark:<1} {:<10} {:<4} {:<21} {:<25} {:<25} {:<25} {:<37}", x[0], x[1], x[2], x[3], x[4], x[5], x[6]);
        };
        row(" ", ["VNI", "Type", "RD", "Import RT", "Export RT", "MAC-VRF Site-of-Origin", "Tenant VRF"]);
        for v in ids {
            let i = self.evpn_vni_info(v);
            row(if i.live { "*" } else { " " }, [&v.to_string(), if i.l3 { "L3" } else { "L2" }, &i.rd, &some(&i.import), &some(&i.export), &i.soo, &i.vrf]);
        }
        o
    }

    /// Networks known to the kernel or configured.
    fn evpn_known(&self) -> BTreeSet<u32> {
        let conf = self.evpn.inst.into_iter().flat_map(|j| self.insts[j].conf.evpn.vnis.keys());
        self.evpn.l2.keys().chain(self.evpn.l3.values().map(|l| &l.vni)).chain(conf).copied().collect()
    }

    fn evpn_l3(&self, vni: u32) -> Option<(usize, &L3)> {
        self.evpn.l3.iter().find(|x| x.1.vni == vni).map(|x| (*x.0, x.1))
    }

    fn evpn_vni_info(&self, vni: u32) -> Info {
        let text = |v: &[Rt]| v.iter().map(rt_text).collect();
        let vrf = |i: usize| self.insts[i].conf.vrf.clone().unwrap_or("default".into());
        if let Some((i, l)) = self.evpn_l3(vni) {
            return Info { live: true, l3: true, vtep: Some(l.vtep), rd: l.rd.to_string(), import: text(&l.import), export: text(&l.export), soo: String::new(), vrf: vrf(i), mac: Some(l.mac) };
        }
        let c = self.evpn.inst.map(|j| &self.insts[j].conf.evpn);
        let soo = c.and_then(|c| c.soo).map_or(String::new(), |s| rt_text(&s).trim_start_matches("SoO:").into());
        if let Some(l) = self.evpn.l2.get(&vni) {
            // Automatic targets match with any AS; show ours.
            let import: Vec<Rt> = l.import.iter().map(|t| l.export.iter().find(|x| t[2..4] == [0; 2] && any_as(**x) == *t).copied().unwrap_or(*t)).collect();
            let vrf = l.tenant.map_or("default".into(), vrf);
            return Info { live: true, l3: false, vtep: Some(l.vtep), rd: l.rd.to_string(), import: text(&import), export: text(&l.export), soo, vrf, mac: None };
        }
        let c = c.and_then(|c| c.vnis.get(&vni));
        let (rd, t) = c.map_or((String::new(), Default::default()), |c| (c.rd.as_ref().map_or(String::new(), |r| r.to_string()), c.targets.list.clone()));
        Info { live: false, l3: false, vtep: None, rd, import: text(&t[0]), export: text(&t[1]), soo, vrf: String::new(), mac: None }
    }

    fn evpn_vni_json(&self, vni: u32, im: &str, ex: &str) -> Value {
        let i = self.evpn_vni_info(vni);
        let mut m = Map::new();
        let mut put = |k: &str, v: Value| {
            m.insert(k.into(), v);
        };
        put("vni", vni.into());
        put("type", if i.l3 { "L3" } else { "L2" }.into());
        put("inKernel", if i.live { "True" } else { "False" }.into());
        put("rd", i.rd.into());
        put("originatorIp", i.vtep.map(|v| v.to_string()).into());
        put("siteOfOrigin", i.soo.into());
        if let Some(mac) = i.mac {
            let pip = self.evpn_l3(vni).is_some_and(|(x, _)| self.insts[x].conf.evpn.pip);
            for (k, v) in [("advertiseGatewayMacip", "n/a".into()), ("advertiseSviMacIp", "n/a".into()), ("advertisePip", on(pip).to_string())] {
                put(k, v.into());
            }
            let c = self.evpn_l3(vni).map(|(x, _)| &self.insts[x].conf.evpn);
            let svi = self.evpn.vnis.get(&vni).and_then(|v| v.router_mac);
            let sys = c.map(|c| self.system_address(self.evpn.inst.unwrap_or(0), c, svi));
            put("sysIP", sys.map(|s| s.0.to_string()).into());
            put("sysMac", sys.map(|s| nlri::octets(&s.1)).into());
            put("rmac", nlri::octets(&mac).into());
        } else {
            let c = self.evpn.inst.map(|j| &self.insts[j].conf.evpn);
            let v = c.and_then(|c| c.vnis.get(&vni));
            put("mcastGroup", "0.0.0.0".into());
            put("advertiseGatewayMacip", on(c.is_some_and(|c| c.default_gw) || v.is_some_and(|c| c.default_gw)).into());
            put("advertiseSviMacIp", on(c.is_some_and(|c| c.svi_ip) || v.is_some_and(|c| c.svi_ip)).into());
            put("sviInterface", self.evpn.vnis.get(&vni).map_or(String::new(), |v| self.link_name(v.svi)).into());
        }
        put(im, i.import.into());
        put(ex, i.export.into());
        m.into()
    }

    fn evpn_show_vni(&self, vni: u32, js: bool) -> String {
        if !self.evpn_known().contains(&vni) {
            return if js { "{}\n".into() } else { "VNI not found\n".into() };
        }
        let v = self.evpn_vni_json(vni, "importRts", "exportRts");
        if js {
            return pretty(v);
        }
        let i = self.evpn_vni_info(vni);
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        let mut o = format!("VNI: {vni}{}\n  Type: {}\n", if i.live { " (known to the kernel)" } else { "" }, s("type"));
        let _ = writeln!(o, "  {}: {}\n  RD: {}\n  Originator IP: {}", if i.l3 { "Tenant VRF" } else { "Tenant-Vrf" }, i.vrf, i.rd, s("originatorIp"));
        if !i.l3 {
            o += "  Mcast group: 0.0.0.0\n";
        }
        let _ = writeln!(o, "  MAC-VRF Site-of-Origin: {}\n  Advertise-gw-macip : {}\n  Advertise-svi-macip : {}", i.soo, s("advertiseGatewayMacip"), s("advertiseSviMacIp"));
        let _ = if i.l3 {
            writeln!(o, "  Advertise-pip: {}\n  System-IP: {}\n  System-MAC: {}\n  Router-MAC: {}", if s("advertisePip") == "Enabled" { "Yes" } else { "No" }, s("sysIP"), s("sysMac"), s("rmac"))
        } else {
            writeln!(o, "  SVI interface : {}", s("sviInterface"))
        };
        for (n, l) in [("Import", &i.import), ("Export", &i.export)] {
            let _ = writeln!(o, "  {n} Route Target:");
            l.iter().for_each(|t| o += &format!("    {t}\n"));
        }
        o
    }

    /// `show bgp vrf NAME vni`
    pub(in crate::engine) fn show_vrf_vni(&self, inst: usize, js: bool) -> String {
        let name = self.insts[inst].conf.vrf.as_deref().unwrap_or("default");
        let l3 = self.evpn.l3.get(&inst);
        let i = l3.map(|l| self.evpn_vni_info(l.vni));
        let l2: Vec<u32> = self.evpn.l2.iter().filter(|l| l.1.tenant == Some(inst)).map(|l| *l.0).collect();
        let rts = |v: Option<&Vec<String>>| v.into_iter().flatten().map(|t| format!("RT:{t}")).collect::<Vec<_>>();
        let (im, ex) = (rts(i.as_ref().map(|i| &i.import)), rts(i.as_ref().map(|i| &i.export)));
        let ip = l3.map_or("0.0.0.0".into(), |l| l.vtep.to_string());
        let mac = nlri::octets(&l3.map_or([0; 6], |l| l.mac));
        let vni = l3.map_or(0, |l| l.vni);
        let rd = i.map_or(String::new(), |i| i.rd);
        if js {
            return pretty(json!({ "vrf": name, "local-ip": ip, "l3vni": vni, "rmac": mac, "vniFilter": "none", "l2vnis": l2, "export-rts": ex, "import-rts": im, "rd": rd }));
        }
        let list = |v: &[String]| v.iter().map(|x| format!("    {x}  \n")).collect::<String>();
        let l2: Vec<String> = l2.iter().map(|v| v.to_string()).collect();
        format!(
            "BGP VRF: {name}\n  Local-Ip: {ip}\n  L3-VNI: {vni}\n  Rmac: {mac}\n  VNI Filter: none\n  L2-VNI List:\n{}  Export-RTs:\n{}  Import-RTs:\n{}  RD: {rd}\n",
            list(&l2), list(&ex), list(&im)
        )
    }

    /// Networks and endpoints for which others announce a segment.
    fn evpn_evis(&self, esi: &Esi) -> BTreeMap<u32, BTreeMap<IpAddr, Endpoint>> {
        let mut o: BTreeMap<u32, BTreeMap<IpAddr, Endpoint>> = BTreeMap::new();
        let Some(tab) = self.evpn.inst.and_then(|j| self.insts[j].tabs[F as usize].as_ref()) else { return o };
        for &d in self.evpn.es.get(esi).into_iter().flat_map(|s| &s.dests) {
            for p in tab.t.paths(d).iter().filter(|p| p.peer != LOCAL && self.evpn_reachable(p)) {
                let a = &self.store.get(p.attr).attrs;
                let Some(Nlri { tag, kind: Kind::Ead { .. }, .. }) = Nlri::parse(&a.x().nlri) else { continue };
                for v in self.evpn_vnis(p) {
                    let e = o.entry(v).or_default().entry(a.nexthop).or_default();
                    if tag == TAG_ES {
                        e.per_es = true;
                    } else {
                        e.per_evi = true;
                    }
                }
            }
        }
        o
    }

    fn evpn_segments_known(&self) -> BTreeSet<Esi> {
        self.evpn.es.keys().chain(self.evpn.segs.keys()).copied().collect()
    }

    fn evpn_show_es(&self, r: &[&str], js: bool) -> String {
        let (only, detail) = match r {
            [] => (None, js),
            ["detail"] => (None, true),
            [e] => match crate::config::parse_octets::<10>(e) {
                Some(e) => (Some(e), true),
                None => return "% Malformed ESI\n".into(),
            },
            _ => return UNKNOWN.into(),
        };
        let mut o = String::new();
        let mut list = vec![];
        if !detail {
            o += "ES Flags: B - bypass, L local, R remote, I inconsistent\nVTEP Flags: E ESR/Type-4, A active nexthop\n";
            let _ = writeln!(o, "{:<30} {:<5} {:<21} {:<8} VTEPs", "ESI", "Flags", "RD", "#VNIs");
        }
        let empty = EsState::default();
        for e in self.evpn_segments_known().into_iter().filter(|e| only.is_none_or(|o| o == *e)) {
            let s = self.evpn.es.get(&e).unwrap_or(&empty);
            let ours = self.evpn.segs.get(&e);
            let evis = self.evpn_evis(&e);
            let key = self.evpn.own.get(&(0, What::Es(e)));
            let rd = key.and_then(|k| rd_at(k));
            let origin = key.and_then(|k| ip_of(k.get(20..)?));
            let mut ends: BTreeMap<IpAddr, (bool, bool, Option<u16>)> = BTreeMap::new();
            s.vteps.iter().for_each(|a| ends.entry(*a).or_default().1 = true);
            for (a, _, pref) in &s.rivals {
                let x = ends.entry(*a).or_default();
                (x.0, x.2) = (true, Some(*pref));
            }
            let remote = !ends.is_empty() || !evis.is_empty();
            let vnis: BTreeSet<u32> = evis.keys().chain(ours.into_iter().flat_map(|o| &o.vnis)).copied().collect();
            let vrfs = vnis.iter().filter_map(|v| self.evpn.l2.get(v)?.tenant).collect::<BTreeSet<_>>().len();
            let mark = |x: &(bool, bool, Option<u16>)| format!("{}{}", if x.0 { "E" } else { "" }, if x.1 { "A" } else { "" });
            let null = || "(null)".to_string();
            let (rd, origin) = (rd.map_or_else(null, |r| r.to_string()), origin.map_or_else(null, |a| a.to_string()));
            let hosts = s.hosts.len();
            let bypass = ours.is_some_and(|o| o.bypass);
            if js {
                let vteps: Vec<Value> = ends.iter().map(|(a, x)| {
                    let mut flags = vec![];
                    if x.0 {
                        flags.push("esr");
                    }
                    if x.1 {
                        flags.push("active");
                    }
                    let mut v = json!({ "vtep_ip": a.to_string(), "flags": flags });
                    if let Some(p) = x.2 {
                        v["dfAlgorithm"] = "preference".into();
                        v["dfPreference"] = p.into();
                    }
                    v
                }).collect();
                let mut kind = vec![];
                if bypass {
                    kind.push("bypass");
                }
                if ours.is_some() {
                    kind.push("local");
                }
                if remote {
                    kind.push("remote");
                }
                list.push(json!({
                    "esi": nlri::octets(&e), "type": kind, "rd": rd, "originator_ip": origin, "vteps": vteps, "vniCount": vnis.len(),
                    "remoteVniCount": evis.len(), "vrfCount": vrfs, "macipPathCount": hosts, "designatedForwarder": s.df, "dfPreference": ours.map(|o| o.df_preference),
                    "operUp": ours.map(|o| o.up),
                }));
                continue;
            }
            let flags = format!("{}{}{}", if bypass { "B" } else { "" }, if ours.is_some() { "L" } else { "" }, if remote { "R" } else { "" });
            if !detail {
                let l: Vec<String> = ends.iter().map(|(a, x)| format!("{a}({})", mark(x))).collect();
                let _ = writeln!(o, "{:<30} {flags:<5} {rd:<21} {:<8} {}", nlri::octets(&e), vnis.len(), l.join(","));
                continue;
            }
            let kind = match (ours.is_some(), remote) { (true, true) => "LR", (true, false) => "L", _ => "R" };
            let _ = writeln!(o, "ESI: {}\n Type: {kind}\n RD: {rd}\n Originator-IP: {origin}", nlri::octets(&e));
            if let Some(x) = ours {
                let _ = writeln!(o, " Local ES DF preference: {}\n Operational: {}\n DF status: {}", x.df_preference, if x.up { "up" } else { "down" }, if s.df == Some(true) { "df" } else { "non-df" });
                if bypass {
                    o += " Bypass: on\n";
                }
            }
            let _ = writeln!(o, " VNI Count: {}\n Remote VNI Count: {}\n VRF Count: {vrfs}\n MACIP Path Count: {hosts}\n VTEPs:", vnis.len(), evis.len());
            for (a, x) in &ends {
                let _ = writeln!(o, "  {a} flags: {}{}", mark(x), x.2.map_or(String::new(), |p| format!(" df_alg: preference df_pref: {p}")));
            }
            o.push('\n');
        }
        if js { pretty(list) } else { o }
    }

    fn evpn_show_es_evi(&self, r: &[&str], js: bool) -> String {
        let (only, detail) = match r {
            [] => (None, false),
            ["detail"] => (None, true),
            ["vni", v] => (v.parse::<u32>().ok(), false),
            ["vni", v, "detail"] => (v.parse().ok(), true),
            _ => return UNKNOWN.into(),
        };
        let mut rows: BTreeMap<(u32, Esi), (bool, BTreeMap<IpAddr, Endpoint>)> = BTreeMap::new();
        for e in self.evpn_segments_known() {
            for v in self.evpn.segs.get(&e).into_iter().flat_map(|s| &s.vnis) {
                rows.entry((*v, e)).or_default().0 = true;
            }
            for (v, x) in self.evpn_evis(&e) {
                rows.entry((v, e)).or_default().1 = x;
            }
        }
        rows.retain(|k, _| only.is_none_or(|v| v == k.0));
        if js {
            let row = |((v, e), (l, x)): (&(u32, Esi), &(bool, BTreeMap<IpAddr, Endpoint>))| {
                let mut kind = vec![];
                if *l {
                    kind.push("local");
                }
                if !x.is_empty() {
                    kind.push("remote");
                }
                let vteps: Vec<Value> = x.iter().map(|(a, x)| {
                    let flags: Vec<&str> = [(x.per_es, "ead-per-es"), (x.per_evi, "ead-per-evi")].iter().filter(|f| f.0).map(|f| f.1).collect();
                    json!({ "vtep_ip": a.to_string(), "flags": flags })
                }).collect();
                json!({ "esi": nlri::octets(e), "vni": v, "flags": kind, "vteps": vteps })
            };
            return pretty(rows.iter().map(row).collect::<Vec<_>>());
        }
        let mut o = String::new();
        if !detail {
            let _ = writeln!(o, "Flags: L local, R remote, I inconsistent\nVTEP-Flags: E EAD-per-ES, V EAD-per-EVI\n{:<8} {:<30} {:<5} VTEPs", "VNI", "ESI", "Flags");
        }
        for ((v, e), (l, x)) in rows {
            let flags = format!("{}{}", if l { "L" } else { "" }, if x.is_empty() { "" } else { "R" });
            let ends: Vec<String> = x.iter().map(|(a, x)| format!("{a}({}{})", if x.per_es { "E" } else { "" }, if x.per_evi { "V" } else { "" })).collect();
            let _ = if detail {
                writeln!(o, "VNI: {v} ESI: {}\n Type: {flags}\n Inconsistencies: -\n VTEPs: {}\n", nlri::octets(&e), ends.join(","))
            } else {
                writeln!(o, "{v:<8} {:<30} {flags:<5} {}", nlri::octets(&e), ends.join(","))
            };
        }
        o
    }

    fn evpn_show_es_vrf(&self, r: &[&str], js: bool) -> String {
        let mut rows = vec![];
        for e in self.evpn_segments_known().into_iter().filter(|e| r.is_empty() || r[0] == nlri::octets(e)) {
            let mut vrfs: BTreeMap<usize, usize> = BTreeMap::new();
            for v in self.evpn_evis(&e).keys().chain(self.evpn.segs.get(&e).into_iter().flat_map(|s| &s.vnis)) {
                if let Some(t) = self.evpn.l2.get(v).and_then(|l| l.tenant) {
                    *vrfs.entry(t).or_default() += 1;
                }
            }
            let active = self.evpn.es.get(&e).is_some_and(|s| !s.vteps.is_empty());
            rows.extend(vrfs.into_iter().map(|(i, n)| (nlri::octets(&e), self.insts[i].conf.vrf.clone().unwrap_or("default".into()), active, n)));
        }
        if js {
            return pretty(rows.into_iter().map(|(e, v, a, n)| json!({ "esi": e, "vrf": format!("VRF {v}"), "flags": if a { vec!["active"] } else { vec![] }, "refCount": n })).collect::<Vec<_>>());
        }
        let mut o = format!("ES-VRF Flags: A Active\n{:<30} {:<15} {:<5} Ref\n", "ESI", "VRF", "Flags");
        for (e, v, a, n) in rows {
            let _ = writeln!(o, "{e:<30} {v:<15} {:<5} {n}", if a { "A" } else { "" });
        }
        o
    }

    fn evpn_show_hops(&self, js: bool) -> String {
        let mut n: BTreeMap<(usize, IpAddr), usize> = self.evpn.rmacs.keys().map(|k| (*k, 0)).collect();
        for (&i, _) in &self.evpn.l3 {
            for t in [Family::V4Unicast, Family::V6Unicast].iter().filter_map(|f| self.insts[i].tabs[*f as usize].as_ref()) {
                for p in t.t.iter().flat_map(|d| t.t.paths(d)).filter(|p| p.peer == LOCAL && p.path_id >= PID_IMPORT_EVPN) {
                    if let Some(c) = n.get_mut(&(i, self.store.get(p.attr).attrs.nexthop)) {
                        *c += 1;
                    }
                }
            }
        }
        let vrf = |i: usize| self.insts[i].conf.vrf.as_deref().unwrap_or("default").to_string();
        if js {
            return pretty(n.iter().map(|((i, a), c)| json!({ "vrf": vrf(*i), "ip": a.to_string(), "rmac": nlri::octets(&self.evpn.rmacs[&(*i, *a)]), "pathCount": c })).collect::<Vec<_>>());
        }
        let mut o = format!("{:<15} {:<39} {:<17} #Paths\n", "VRF", "IP", "RMAC");
        for ((i, a), c) in &n {
            let _ = writeln!(o, "{:<15} {:<39} {:<17} {c}", vrf(*i), a.to_string(), nlri::octets(&self.evpn.rmacs[&(*i, *a)]));
        }
        o
    }

    fn evpn_show_es_hosts(&self, only: Option<Esi>, js: bool) -> String {
        let mut o = String::new();
        let mut m = Map::new();
        for e in self.evpn_segments_known().into_iter().filter(|e| only.is_none_or(|o| o == *e)) {
            let mut l: Vec<_> = self.evpn.es.get(&e).into_iter().flat_map(|s| &s.hosts).collect();
            l.sort();
            let text = |(v, h): &(u32, Host)| match h {
                Host::Mac(m) => format!("VNI {v} MAC {}", nlri::octets(m)),
                Host::Ip(a) | Host::Vtep(a) => format!("VNI {v} IP {a}"),
            };
            let l: Vec<String> = l.into_iter().map(text).collect();
            let _ = writeln!(o, "ESI: {}", nlri::octets(&e));
            l.iter().for_each(|x| o += &format!("  {x}\n"));
            m.insert(nlri::octets(&e), l.into());
        }
        if js { pretty(m) } else { o }
    }
}

struct Info {
    live: bool,
    l3: bool,
    vtep: Option<IpAddr>,
    rd: String,
    import: Vec<String>,
    export: Vec<String>,
    soo: String,
    vrf: String,
    mac: Option<Mac>,
}

fn rd_at(key: &[u8]) -> Option<RouteDist> {
    Some(RouteDist(key.get(1..9)?.try_into().ok()?))
}

fn import_targets(m: BTreeMap<&Rt, Vec<Value>>, key: &str, what: &str, js: bool) -> String {
    if js {
        return pretty(m.into_iter().map(|(t, v)| (rt_text(t), json!({ "rt": rt_text(t), key: v }))).collect::<Map<_, _>>());
    }
    let mut o = String::new();
    for (t, v) in m {
        let _ = writeln!(o, "Route-target: {}\nList of {what} importing routes with this route-target:", rt_text(t));
        v.iter().for_each(|x| o += &format!("  {}\n", x.as_str().map_or(x.to_string(), String::from)));
    }
    o
}
