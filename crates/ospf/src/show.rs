//! `show ip ospf ...`, as FRR prints it. Version 3 is in [`crate::show6`].

use crate::codec::*;
use crate::conf::*;
use crate::engine::*;
use crate::lsa::*;
use crate::module::Member;
use crate::spf::{Kind, Nh, Route, RouterPath};
use igp::timer::Ms;
use igp::wire::ip4;
use rib_api::{InterfaceInfo, Prefix};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr};

/// The parts of a command that all of them share.
pub struct Args<'a> {
    pub json: bool,
    pub vrf: Option<&'a str>,
    pub instance: Option<u16>,
    pub words: Vec<&'a str>,
}

impl<'a> Args<'a> {
    pub fn new(a: &[&'a str]) -> Args<'a> {
        let mut w = a.to_vec();
        let json = w.last() == Some(&"json");
        if json {
            w.pop();
        }
        let instance = w.first().and_then(|x| x.parse().ok());
        if instance.is_some() {
            w.remove(0);
        }
        let mut vrf = None;
        if w.len() > 1 && w[0] == "vrf" {
            vrf = Some(w[1]);
            w.drain(..2);
        }
        Args { json, vrf, instance, words: w }
    }
    pub fn takes(&self, m: &Member) -> bool {
        self.instance.is_none_or(|i| i == m.name.0) && self.vrf.map_or(m.name.1 == "default", |v| v == "all" || v == m.name.1)
    }
}

pub fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

pub fn obj(v: Value) -> Map<String, Value> {
    match v {
        Value::Object(m) => m,
        _ => Map::new(),
    }
}

/// How long, as OSPF prints it.
pub fn span(ms: Ms) -> String {
    let s = ms / 1000;
    let (w, d, h, m) = (s / 604_800, s / 86_400 % 7, s / 3600 % 24, s / 60 % 60);
    match () {
        _ if w > 99 => format!("{w}w{d}d"),
        _ if w > 0 => format!("{w}w{d}d{h:02}h"),
        _ if d > 0 => format!("{d}d{h:02}h{m:02}m"),
        _ if h > 0 => format!("{h}h{m:02}m{:02}s", s % 60),
        _ if m > 0 => format!("{m}m{:02}s", s % 60),
        _ if ms > 0 => format!("{s}.{:03}s", ms % 1000),
        _ => "0 usecs".into(),
    }
}

/// How long until a timer runs out.
pub fn due(e: &Engine, t: T) -> Option<Ms> {
    e.timers.get(t).map(|at| at.saturating_sub(e.now))
}
fn due_text(e: &Engine, t: T) -> String {
    due(e, t).map_or_else(|| "inactive".into(), span)
}

fn options(o: u32) -> String {
    let b = |bit, name| if o & bit != 0 { name } else { "-" };
    format!("*|{}|{}|{}|{}|{}|{}|{}", b(v2::O_O, "O"), b(v2::O_DC, "DC"), b(0x10, "EA"), b(v2::O_NP, "N/P"), b(4, "MC"), b(v2::O_E, "E"), b(1, "M/T"))
}

pub fn nbr_state(s: NbrState) -> &'static str {
    match s {
        NbrState::Down => "Down",
        NbrState::Attempt => "Attempt",
        NbrState::Init => "Init",
        NbrState::TwoWay => "2-Way",
        NbrState::ExStart => "ExStart",
        NbrState::Exchange => "Exchange",
        NbrState::Loading => "Loading",
        NbrState::Full => "Full",
    }
}

fn if_state(s: IfState) -> &'static str {
    match s {
        IfState::Down => "Down",
        IfState::Loopback => "Loopback",
        IfState::Waiting => "Waiting",
        IfState::P2p => "Point-To-Point",
        IfState::DrOther => "DROther",
        IfState::Backup => "Backup",
        IfState::Dr => "DR",
    }
}

fn net_type(k: NetType) -> &'static str {
    match k {
        NetType::P2p => "POINTOPOINT",
        NetType::Broadcast => "BROADCAST",
        NetType::Nbma => "NBMA",
        NetType::P2mp => "POINTOMULTIPOINT",
        NetType::Virtual => "VIRTUALLINK",
        NetType::Loopback => "LOOPBACK",
    }
}

fn role(e: &Engine, f: &Iface, n: &Nbr) -> &'static str {
    let id = n.ident(e.v3);
    if !f.multi_access() {
        "DROther"
    } else if f.dr == id {
        "DR"
    } else if f.bdr == id {
        "Backup"
    } else {
        "DROther"
    }
}

pub fn state_role(e: &Engine, f: &Iface, n: &Nbr) -> String {
    format!("{}/{}", nbr_state(n.state), if f.multi_access() { role(e, f, n) } else { "-" })
}

fn area_desc(e: &Engine, a: u32) -> String {
    let kind = e.areas.get(&a).map_or(AreaKind::Normal, |a| a.conf.kind);
    format!("{}{}", ip4(a), match kind {
        AreaKind::Normal => "",
        AreaKind::Stub => " [Stub]",
        AreaKind::Nssa => " [NSSA]",
    })
}

pub fn show(ms: &mut [Member], a: &[&str], now: Ms) -> Option<String> {
    let a = Args::new(a);
    let mut o = String::new();
    let mut all = Map::new();
    if a.words == ["vrfs"] {
        return Some(vrfs(ms, a.json));
    }
    // These name the VRF in any case.
    let named = match a.words[..] {
        ["neighbor", "all" | "detail", ..] => false,
        ["neighbor", x, ref r @ ..] => x.parse::<Ipv4Addr>().is_ok() || !r.is_empty(),
        _ => false,
    };
    for m in ms {
        m.e.now = now;
        if !a.takes(m) {
            continue;
        }
        let e = &m.e;
        if a.vrf.is_some() && !a.json {
            let _ = writeln!(o, "VRF Name: {}", m.name.1);
        }
        let mut j = Map::new();
        if a.vrf.is_some() {
            j.insert("vrfName".into(), json!(m.name.1));
            j.insert("vrfId".into(), json!(m.e.vrf.0));
        }
        if m.name.0 != 0 {
            j.insert("ospfInstance".into(), json!(m.name.0));
        }
        match &a.words[..] {
            [] => general(e, m.name.0, &mut o, &mut j),
            ["interface", "traffic", r @ ..] => traffic(e, r.first().copied(), &mut o, &mut j),
            ["interface", r @ ..] => interfaces(e, r.first().copied(), &mut o, &mut j),
            ["neighbor", r @ ..] => neighbors(e, r, &mut o, &mut j),
            ["route", r @ ..] => {
                routes(e, *r == ["detail"], &mut o, &mut j);
                o.push('\n');
            }
            ["border-routers"] => {
                let mut x = Map::new();
                routers(e, &mut o, &mut x);
                j.insert("routers".into(), Value::Object(x));
            }
            ["reachable-routers"] if e.conf.opaque => {
                reachable_routers(e, &mut o, &mut j);
                o.push('\n');
            }
            ["reachable-routers"] => o.push_str("No OSPF reachable router information exist\n"),
            ["database", "segment-routing", r @ ..] => {
                o.push_str(&crate::sr::show(e, r, a.json)?);
                if a.json {
                    return Some(o);
                }
            }
            ["database", r @ ..] => database(e, r, a.json, &mut o, &mut j)?,
            ["summary-address", ..] => aggregates(e, a.words.len() > 1, &mut o, &mut j),
            ["graceful-restart", "helper", ..] => helper(e, a.words.len() > 2, &mut o, &mut j),
            ["mpls", "ldp-sync", r @ ..] => ldp_sync(e, r, &mut o, &mut j)?,
            ["statistics"] => {
                let _ = writeln!(o, "{:#?}", e.stats);
            }
            r => {
                o.push_str(&crate::te::show(e, r, a.json)?);
                if a.json {
                    return Some(o);
                }
            }
        }
        if a.json {
            if a.vrf.is_some() || named {
                all.insert(m.name.1.clone(), Value::Object(j));
            } else {
                all.append(&mut j);
            }
        }
    }
    Some(if a.json { pretty(&Value::Object(all)) } else { o })
}

pub fn vrfs(ms: &[Member], js: bool) -> String {
    if js {
        let v: Map<String, Value> = ms.iter().map(|m| (m.name.1.clone(), json!({"vrfId": m.e.vrf.0, "routerId": ip4(m.e.rid).to_string()}))).collect();
        return pretty(&json!({"vrfs": v, "totalVrfs": ms.len()}));
    }
    let mut o = format!("{:<25}  {:<5}  {:<16}  \n", "Name", "Id", "RouterId");
    for m in ms {
        let _ = writeln!(o, "{:<25}  {:<5}  {:<16}  ", m.name.1, m.e.vrf.0, ip4(m.e.rid));
    }
    let _ = write!(o, "\nTotal number of OSPF VRFs: {}\n", ms.len());
    o
}

fn general(e: &Engine, instance: u16, o: &mut String, j: &mut Map<String, Value>) {
    let c = &e.conf;
    if instance != 0 {
        let _ = write!(o, "\nOSPF Instance: {instance}\n\n");
    }
    let on = |b| if b { "enabled" } else { "disabled" };
    let _ = write!(
        o,
        " OSPF Routing Process, Router ID: {}\n Supports only single TOS (TOS0) routes\n This implementation conforms to RFC2328\n \
         RFC1583Compatibility flag is {}\n OpaqueCapability flag is {}\n",
        ip4(e.rid), on(c.rfc1583), on(c.opaque)
    );
    j.insert("routerId".into(), json!(ip4(e.rid).to_string()));
    j.insert("tosRoutesOnly".into(), json!(true));
    j.insert("rfc2328Conform".into(), json!(true));
    if c.rfc1583 {
        j.insert("rfc1583Compatibility".into(), json!(true));
    }
    if c.opaque {
        j.insert("opaqueCapable".into(), json!(true));
    }
    if c.max_metric || c.max_metric_startup.is_some() || c.max_metric_shutdown.is_some() {
        o.push_str(" Stub router advertisement is configured\n");
        j.insert("stubAdvertisement".into(), json!(true));
        if let Some(s) = c.max_metric_startup {
            let _ = writeln!(o, "   Enabled for {s}s after start-up");
            j.insert("postStartEnabledSecs".into(), json!(s));
        }
        if let Some(s) = c.max_metric_shutdown {
            let _ = writeln!(o, "   Enabled for {s}s prior to full shutdown");
            j.insert("preShutdownEnabledSecs".into(), json!(s));
        }
    }
    let t = &c.spf;
    let hold = (e.throttle.hold() / t.initial.max(1)).max(1);
    let _ = write!(
        o,
        " Initial SPF scheduling delay {} millisec(s)\n Minimum hold time between consecutive SPFs {} millisec(s)\n \
         Maximum hold time between consecutive SPFs {} millisec(s)\n Hold time multiplier is currently {hold}\n SPF algorithm ",
        t.delay, t.initial, t.max
    );
    j.insert("spfScheduleDelayMsecs".into(), json!(t.delay));
    j.insert("holdtimeMinMsecs".into(), json!(t.initial));
    j.insert("holdtimeMaxMsecs".into(), json!(t.max));
    j.insert("holdtimeMultplier".into(), json!(hold));
    if e.stats.spf_runs > 0 {
        let ago = e.now.saturating_sub(e.stats.spf_last);
        let us = e.stats.spf_us;
        let took = if us >= 1000 { span(us / 1000) } else { format!("{us} usecs") };
        let _ = write!(o, "last executed {} ago\n Last SPF duration {took}\n", span(ago));
        j.insert("spfLastExecutedMsecs".into(), json!(ago));
        j.insert("spfLastDurationMsecs".into(), json!(us / 1000));
    } else {
        o.push_str("has not been run\n");
        j.insert("spfHasNotRun".into(), json!(true));
    }
    match due(e, T::Spf) {
        Some(d) => {
            let _ = writeln!(o, " SPF timer due in {}", span(d));
            j.insert("spfTimerDueInMsecs".into(), json!(d));
        }
        None => o.push_str(" SPF timer is inactive\n"),
    }
    let distance = c.distance.all.unwrap_or(110);
    let _ = write!(
        o,
        " LSA minimum interval {} msecs\n LSA minimum arrival {} msecs\n Write Multiplier set to 20 \n Refresh timer 10 secs\n \
         Maximum multiple paths(ECMP) supported {}\n",
        c.min_interval, c.min_arrival, c.max_paths
    );
    if c.fa_self {
        o.push_str(" Forwarding address is set to self for external LSAs\n");
    }
    let _ = writeln!(o, " Administrative distance {distance}");
    for (k, v) in [
        ("lsaMinIntervalMsecs", c.min_interval), ("lsaMinArrivalMsecs", c.min_arrival), ("writeMultiplier", 20),
        ("refreshTimerMsecs", 10_000), ("maximumPaths", c.max_paths as u64), ("preference", distance as u64),
    ] {
        j.insert(k.into(), json!(v));
    }
    j.insert("forwardingAddressSelf".into(), json!(c.fa_self));
    if c.flood_reduction {
        o.push_str(" Flood Reduction is configured.\n");
        j.insert("floodReductionConfigured".into(), json!(true));
    }
    if e.abr {
        let kind = match c.abr {
            AbrType::Cisco => "Alternative Cisco",
            AbrType::Ibm => "Alternative IBM",
            AbrType::Shortcut => "Alternative Shortcut",
            AbrType::Standard => "Standard (RFC2328)",
        };
        let _ = writeln!(o, " This router is an ABR, ABR type is: {kind}");
        j.insert("abrType".into(), json!(kind));
    }
    if e.asbr {
        o.push_str(" This router is an ASBR (injecting external routing information)\n");
        j.insert("asbrRouter".into(), json!("injectingExternalRoutingInformation"));
    }
    let (n, s) = e.as_db.cksum(Some(v2::EXTERNAL));
    let (n2, s2) = e.as_db.cksum(Some(v2::OPAQUE_AS));
    let _ = write!(
        o,
        " Number of external LSA {n}. Checksum Sum 0x{s:08x}\n Number of opaque AS LSA {n2}. Checksum Sum 0x{s2:08x}\n \
         Number of areas attached to this router: {}\n",
        e.areas.len()
    );
    j.insert("lsaExternalCounter".into(), json!(n));
    j.insert("lsaExternalChecksum".into(), json!(s));
    j.insert("lsaAsopaqueCounter".into(), json!(n2));
    j.insert("lsaAsOpaqueChecksum".into(), json!(s2));
    j.insert("attachedAreaCounter".into(), json!(e.areas.len()));
    if c.log_adj {
        let (t, k) = if c.log_adj_detail { ("All adjacency", "adjacencyChangesLoggedAll") } else { ("Adjacency", "adjacencyChangesLogged") };
        let _ = writeln!(o, " {t} changes are logged");
        j.insert(k.into(), json!(true));
    }
    let l = c.ldp_sync;
    if l.enable == Some(true) {
        let hold = l.holddown.unwrap_or(0);
        o.push_str(" MPLS LDP-IGP Sync is enabled\n");
        let _ = if hold == 0 { writeln!(o, " MPLS LDP-IGP Sync holddown timer is disabled") } else { writeln!(o, " MPLS LDP-IGP Sync holddown timer {hold} sec") };
        j.insert("mplsLdpIgpSyncEnabled".into(), json!(true));
        j.insert("mplsLdpIgpSyncHolddown".into(), json!(hold));
    }
    let mut areas = Map::new();
    for (id, a) in &e.areas {
        areas.insert(ip4(*id).to_string(), Value::Object(area(e, *id, a, o)));
        o.push('\n');
    }
    j.insert("areas".into(), Value::Object(areas));
}

fn area(e: &Engine, id: u32, a: &Area, o: &mut String) -> Map<String, Value> {
    let mut j = Map::new();
    let kind = a.conf.kind;
    let _ = write!(o, " Area ID: {}", ip4(id));
    if id == 0 {
        o.push_str(" (Backbone)\n");
        j.insert("backbone".into(), json!(true));
    } else {
        let _ = writeln!(o, "{}", match (kind, a.conf.no_summary) {
            (AreaKind::Stub, false) => " (Stub)",
            (AreaKind::Stub, true) => " (Stub, no summary)",
            (AreaKind::Nssa, false) => " (NSSA)",
            (AreaKind::Nssa, true) => " (NSSA, no summary)",
            _ => "",
        });
        match kind {
            AreaKind::Stub => drop(j.insert(if a.conf.no_summary { "stubNoSummary" } else { "stub" }.into(), json!(true))),
            AreaKind::Nssa if a.conf.no_summary => drop(j.insert("nssaNoSummary".into(), json!(true))),
            _ => {}
        }
        let s = match a.conf.shortcut {
            None => "Default",
            Some(true) => "Enabled",
            Some(false) => "Disabled",
        };
        let _ = writeln!(o, "   Shortcutting mode: {s}, S-bit consensus: no");
        j.insert("shortcuttingMode".into(), json!(s));
    }
    let ifs: Vec<&Iface> = e.ifs.values().filter(|f| f.area == id && f.vlink.is_none()).collect();
    let active = ifs.iter().filter(|f| f.state != IfState::Down).count();
    let _ = writeln!(o, "   Number of interfaces in this area: Total: {}, Active: {active}", ifs.len());
    j.insert("areaIfTotalCounter".into(), json!(ifs.len()));
    j.insert("areaIfActiveCounter".into(), json!(active));
    if kind == AreaKind::Nssa {
        o.push_str("   It is an NSSA configuration.\n   Elected NSSA/ABR performs type-7/type-5 LSA translation.\n");
        j.insert("nssa".into(), json!(true));
        if !e.abr {
            o.push_str("   We are not ABR, therefore not Translator.\n");
            j.insert("abr".into(), json!(false));
        } else {
            j.insert("abr".into(), json!(true));
            let (t, k) = match (e.translating.contains(&id), a.conf.translate) {
                (true, Translate::Always) => ("are an ABR and always an NSSA Translator", "nssaTranslatorAlways"),
                (true, _) => ("are an ABR and the NSSA Elected Translator", "nssaTranslatorElected"),
                _ => ("are an ABR, but not the NSSA Elected Translator", "nssaTranslatorDisabled"),
            };
            let _ = writeln!(o, "   We {t}.");
            j.insert(k.into(), json!(true));
        }
    }
    if a.db.of(v2::ROUTER).any(|(k, l)| k.adv == e.rid && l.own && l.body().len() > 16) && e.stub_router {
        o.push_str("   Originating stub / maximum-distance Router-LSA\n     Administratively activated (indefinitely)\n");
        j.insert("originStubMaxDistRouterLsa".into(), json!(true));
        j.insert("indefiniteActiveAdmin".into(), json!(true));
    }
    let full = ifs.iter().flat_map(|f| f.nbrs.values()).filter(|n| n.state == NbrState::Full).count();
    let auth = match a.conf.auth {
        None | Some(AuthKind::Null) => ("no", "authenticationNone"),
        Some(AuthKind::Simple) => ("simple password", "authenticationSimplePassword"),
        _ => ("message digest", "authenticationMessageDigest"),
    };
    let _ = write!(o, "   Number of fully adjacent neighbors in this area: {full}\n   Area has {} authentication\n", auth.0);
    j.insert("nbrFullAdjacentCounter".into(), json!(full));
    j.insert("authentication".into(), json!(auth.1));
    if id != 0 {
        let n = e.ifs.values().filter(|f| f.vlink.is_some_and(|v| v.0 == id)).flat_map(|f| f.nbrs.values()).filter(|n| n.state == NbrState::Full).count();
        let _ = writeln!(o, "   Number of full virtual adjacencies going through this area: {n}");
        j.insert("virtualAdjacenciesPassingCounter".into(), json!(n));
    }
    let _ = write!(o, "   SPF algorithm executed {} times\n   Number of LSA {}\n", a.spf_runs, a.db.len());
    j.insert("spfExecutedCounter".into(), json!(a.spf_runs));
    j.insert("lsaNumber".into(), json!(a.db.len()));
    for (t, k, kind) in [
        ("router LSA", "lsaRouter", v2::ROUTER), ("network LSA", "lsaNetwork", v2::NETWORK), ("summary LSA", "lsaSummary", v2::SUMMARY),
        ("ASBR summary LSA", "lsaAsbr", v2::ASBR), ("NSSA LSA", "lsaNssa", v2::NSSA), ("opaque link LSA", "lsaOpaqueLink", v2::OPAQUE_LINK),
        ("opaque area LSA", "lsaOpaqueArea", v2::OPAQUE_AREA),
    ] {
        let (n, s) = a.db.cksum(Some(kind));
        let _ = writeln!(o, "   Number of {t} {n}. Checksum Sum 0x{s:08x}");
        j.insert(format!("{k}Number"), json!(n));
        j.insert(format!("{k}Checksum"), json!(s));
    }
    j
}

fn if_flags(l: &InterfaceInfo) -> String {
    let f = [
        (l.admin_up, "UP"), (l.oper_up, "LOWER_UP"), (l.broadcast, "BROADCAST"), (l.loopback, "LOOPBACK"), (l.pointopoint, "POINTOPOINT"),
        (l.oper_up, "RUNNING"), (l.multicast, "MULTICAST"),
    ];
    format!("<{}>", f.iter().filter(|x| x.0).map(|x| x.1).collect::<Vec<_>>().join(","))
}

fn interfaces(e: &Engine, only: Option<&str>, o: &mut String, j: &mut Map<String, Value>) {
    let mut out = Map::new();
    let mut links: Vec<&InterfaceInfo> = e.links.values().filter(|l| only.map_or_else(|| e.ifs.values().any(|f| f.ifindex == l.ifindex), |n| n == l.name)).collect();
    links.sort_by(|a, b| a.name.cmp(&b.name));
    if let (Some(_), true) = (only, links.is_empty()) {
        o.push_str("No such interface name\n");
        j.insert("noSuchIface".into(), json!(true));
        return;
    }
    for l in links {
        let up = l.admin_up && l.oper_up;
        let _ = write!(
            o,
            "{} is {}\n  ifindex {}, MTU {} bytes, BW {} Mbit {}\n",
            l.name, if up { "up" } else { "down" }, l.ifindex, l.mtu, l.speed.unwrap_or(0), if_flags(l)
        );
        let ifs: Vec<(&IfId, &Iface)> = e.ifs.iter().filter(|(_, f)| f.ifindex == l.ifindex && f.vlink.is_none()).collect();
        let mut m = obj(json!({
            (if up { "ifUp" } else { "ifDown" }): up, "ifIndex": l.ifindex, "mtuBytes": l.mtu, "bandwidthMbit": l.speed.unwrap_or(0),
            "ifFlags": if_flags(l), "ospfEnabled": !ifs.is_empty(),
        }));
        if ifs.is_empty() {
            o.push_str("  OSPF not enabled on this interface\n");
        } else if !up {
            o.push_str("  OSPF is enabled, but not running on this interface\n");
        } else {
            for (i, f) in ifs {
                interface(e, *i, f, o, &mut m);
            }
        }
        out.insert(l.name.clone(), Value::Object(m));
    }
    let virt = e.ifs.iter().filter(|(_, f)| f.vlink.is_some() && only.is_none_or(|n| n == f.name));
    for (i, f) in virt {
        let _ = writeln!(o, "{} is {}", f.name, if f.state == IfState::Down { "down" } else { "up" });
        let mut m = Map::new();
        interface(e, *i, f, o, &mut m);
        out.insert(f.name.clone(), Value::Object(m));
    }
    j.insert("interfaces".into(), Value::Object(out));
}

fn interface(e: &Engine, i: IfId, f: &Iface, o: &mut String, j: &mut Map<String, Value>) {
    let v4 = |a: IpAddr| match a {
        IpAddr::V4(a) => a,
        _ => Ipv4Addr::UNSPECIFIED,
    };
    let area = area_desc(e, f.area);
    let addr = v4(f.addr);
    let host = u32::MAX.checked_shr(f.plen as u32).unwrap_or(0);
    let (kind, dest) = match (f.vlink, f.peer) {
        (Some(_), _) => ("Peer", f.nbrs.values().next().map_or(Ipv4Addr::UNSPECIFIED, |n| v4(n.addr))),
        (_, Some(p)) => ("Peer", p),
        _ => ("Broadcast", ip4(u32::from(addr) | host)),
    };
    let yes = |b: bool| if b { "disabled" } else { "enabled" };
    let ignore = f.params.mtu_ignore == Some(true);
    let _ = write!(
        o,
        "  Internet Address {addr}/{}, {kind} {dest}, Area {area}\n  MTU mismatch detection: {}\n  Router ID {}, Network Type {}, Cost: {}\n  \
         Transmit Delay is {} sec, State {}, Priority {}\n",
        f.plen, yes(ignore), ip4(e.rid), net_type(f.kind), f.metric(), f.delay(), if_state(f.state), f.prio()
    );
    let opaque = f.params.no_opaque != Some(true);
    if !opaque {
        o.push_str("  Opaque LSA capability disabled on interface\n");
    }
    for (k, v) in obj(json!({
        "ipAddress": addr.to_string(), "ipAddressPrefixlen": f.plen, "ospfIfType": kind,
        (if f.vlink.is_some() { "vlinkPeer" } else { "localIfUsed" }): dest.to_string(), "area": area,
    })) {
        j.insert(k, v);
    }
    if ignore {
        j.insert("mtuMismatchDetect".into(), json!(true));
    }
    for (k, v) in obj(json!({
        "routerId": ip4(e.rid).to_string(), "networkType": net_type(f.kind), "cost": f.metric(), "transmitDelaySecs": f.delay(),
        "state": if_state(f.state), "priority": f.prio(), "opaqueCapable": opaque,
    })) {
        j.insert(k, v);
    }
    // Router id and address of a designated router.
    let who = |id: u32| {
        if id == u32::from(addr) { Some((e.rid, addr)) } else { f.nbrs.values().find(|n| n.ident(false) == id).map(|n| (n.rid, v4(n.addr))) }
    };
    match (f.dr != 0).then(|| who(f.dr)).flatten() {
        Some((r, a)) => {
            let _ = writeln!(o, "  Designated Router (ID) {} Interface Address {a}/{}", ip4(r), f.plen);
            j.insert("drId".into(), json!(ip4(r).to_string()));
            j.insert("drAddress".into(), json!(a.to_string()));
            match (f.bdr != 0).then(|| who(f.bdr)).flatten() {
                Some((r, a)) => {
                    let _ = writeln!(o, "  Backup Designated Router (ID) {}, Interface Address {a}", ip4(r));
                    j.insert("bdrId".into(), json!(ip4(r).to_string()));
                    j.insert("bdrAddress".into(), json!(a.to_string()));
                }
                None => o.push_str("  No backup designated router on this network\n"),
            }
        }
        None => o.push_str("  No backup designated router on this network\n"),
    }
    o.push_str("  Multicast group memberships:");
    if f.groups.0 {
        o.push_str(" OSPFAllRouters");
        j.insert("mcastMemberOspfAllRouters".into(), json!(true));
    }
    if f.groups.1 {
        o.push_str(" OSPFDesignatedRouters");
        j.insert("mcastMemberOspfDesignatedRouters".into(), json!(true));
    }
    o.push_str(if f.groups == (false, false) { " <None>\n" } else { "\n" });
    let (hello, dead) = (f.hello(), f.dead() / 1000);
    let h = if hello < 1000 { format!("{hello}ms") } else { format!("{}s", hello / 1000) };
    let next = if f.passive { None } else { due(e, T::Hello(i)) };
    let _ = write!(o, "  Timer intervals configured, Hello {h}, Dead {dead}s, Wait {dead}s, Retransmit {}\n    ", f.retransmit() / 1000);
    if f.passive && f.kind != NetType::Loopback {
        o.push_str("No Hellos (Passive interface)\n");
        j.insert("timerPassiveIface".into(), json!(true));
    } else {
        let _ = writeln!(o, "Hello due in {}", next.map_or_else(|| "inactive".into(), span));
    }
    let adj = f.nbrs.values().filter(|n| n.state == NbrState::Full).count();
    let gr = f.params.hello_delay.unwrap_or(10);
    let suppress = f.params.prefix_suppression == Some(true);
    let list: usize = f.nbrs.values().map(|n| n.resent as usize).sum();
    for (k, v) in obj(json!({
        "timerMsecs": hello, "timerDeadSecs": dead, "timerWaitSecs": dead, "timerRetransmitSecs": f.retransmit() / 1000,
        "timerRetransmitWindowMsecs": 50, "timerHelloInMsecs": next.unwrap_or(0), "nbrCount": f.nbrs.len(), "nbrAdjacentCount": adj,
        "grHelloDelaySecs": gr, "prefixSuppression": suppress, "nbrFilterPrefixList": f.params.neighbor_filter.as_deref().unwrap_or("N/A"),
        "lsaRetransmissions": list,
    })) {
        j.insert(k, v);
    }
    let _ = write!(o, "  Neighbor Count is {}, Adjacent neighbor count is {adj}\n  Graceful Restart hello delay: {gr}s\n", f.nbrs.len());
    if suppress {
        o.push_str("  Suppress advertisement of interface IP prefix\n");
    }
    if let Some(l) = &f.params.neighbor_filter {
        let _ = writeln!(o, "  Neighbor filter prefix-list: {l}");
    }
    let _ = writeln!(o, "  LSA retransmissions: {list}");
    if let Some(b) = &f.params.bfd {
        let (m, r, t) = b.timers.unwrap_or((3, 300, 300));
        let _ = writeln!(o, "  BFD: Detect Multiplier: {m}, Min Rx interval: {r}, Min Tx interval: {t}");
        j.insert("peerBfdInfo".into(), json!({"detectionMultiplier": m, "rxMinInterval": r, "txMinInterval": t}));
    }
}

fn traffic(e: &Engine, only: Option<&str>, o: &mut String, j: &mut Map<String, Value>) {
    let head = "Rx/Tx            ".repeat(5);
    let _ = write!(
        o,
        "\nInterface       HELLO            DB-Desc         LS-Req           LS-Update        LS-Ack            Packets      \n                {head}Queued       \n{}\n",
        "-".repeat(109)
    );
    let mut ifs: Vec<&Iface> = e.ifs.values().filter(|f| only.is_none_or(|n| n == f.name)).collect();
    ifs.sort_by(|a, b| a.name.cmp(&b.name));
    for f in ifs {
        let (r, t) = (&f.rx, &f.tx);
        let _ = writeln!(
            o,
            "{:<10} {:>8}/{:<8} {:>7}/{:<7} {:>7}/{:<7} {:>8}/{:<8} {:>7}/{:<7} {:>10}",
            f.name, r[0], t[0], r[1], t[1], r[2], t[2], r[3], t[3], r[4], t[4], 0
        );
        j.insert(f.name.clone(), json!({
            "ifIndex": f.ifindex, "helloIn": r[0], "helloOut": t[0], "dbDescIn": r[1], "dbDescOut": t[1], "lsReqIn": r[2], "lsReqOut": t[2],
            "lsUpdIn": r[3], "lsUpdOut": t[3], "lsAckIn": r[4], "lsAckOut": t[4], "packetsQueued": 0,
        }));
    }
}

fn neighbors(e: &Engine, a: &[&str], o: &mut String, j: &mut Map<String, Value>) {
    let mut a = a.to_vec();
    let detail = a.contains(&"detail");
    let all = a.contains(&"all");
    a.retain(|x| !matches!(*x, "detail" | "all"));
    let rid = a.first().and_then(|x| x.parse::<Ipv4Addr>().ok()).map(u32::from);
    let ifname = a.first().filter(|_| rid.is_none());
    const HEAD: &str = "\nNeighbor ID     Pri State           Up Time         Dead Time Address         Interface                        RXmtL RqstL DBsmL\n";
    let mut out: Map<String, Value> = Map::new();
    if !detail && rid.is_none() {
        o.push_str(HEAD);
    }
    if ifname.is_some_and(|n| !e.links.values().any(|l| l.name == *n)) {
        o.push_str("No such interface.\n");
        j.insert("noSuchIface".into(), json!(true));
        return;
    }
    for (i, f) in &e.ifs {
        if ifname.is_some_and(|n| *n != f.name) {
            continue;
        }
        for (x, n) in &f.nbrs {
            if rid.is_some_and(|r| r != n.rid) || !all && n.state == NbrState::Down {
                continue;
            }
            let v = if detail { neighbor(e, *i, f, *x, n, o) } else { neighbor_line(e, *i, f, *x, n, o) };
            let id = if n.state == NbrState::Attempt && n.rid == 0 { "neighbor".into() } else { ip4(n.rid).to_string() };
            if let Value::Array(l) = out.entry(id).or_insert_with(|| json!([])) {
                l.push(v);
            }
        }
    }
    if a.is_empty() && (detail || !all) {
        j.insert("neighbors".into(), Value::Object(out));
    } else {
        j.extend(out);
    }
}

fn neighbor_line(e: &Engine, i: IfId, f: &Iface, x: NbrId, n: &Nbr, o: &mut String) -> Value {
    let state = state_role(e, f, n);
    let up = e.now.saturating_sub(n.last_change);
    let dead = due(e, T::Inactive(i, x));
    let name = if f.vlink.is_some() { f.name.clone() } else { format!("{}:{}", f.name, f.addr) };
    let id = if n.rid == 0 { "-".into() } else { ip4(n.rid).to_string() };
    let dead_text = dead.map_or_else(|| "inactive".into(), span);
    let _ = writeln!(
        o,
        "{id:<15} {:>3} {state:<15} {:<15} {dead_text:>9} {:<15} {name:<32} {:>5} {:>5} {:>5}",
        n.prio, span(up), n.addr.to_string(), n.rxmt.len(), n.requests.len(), n.summary.len()
    );
    json!({
        "nbrState": state, "nbrPriority": n.prio, "converged": nbr_state(n.state), "role": role(e, f, n), "upTimeInMsec": up,
        "routerDeadIntervalTimerDueMsec": dead, "upTime": span(up), "deadTime": dead_text, "ifaceAddress": n.addr.to_string(),
        "ifaceName": name, "linkStateRetransmissionListCounter": n.rxmt.len(), "linkStateRequestListCounter": n.requests.len(),
        "databaseSummaryListCounter": n.summary.len(),
    })
}

fn neighbor(e: &Engine, i: IfId, f: &Iface, x: NbrId, n: &Nbr, o: &mut String) -> Value {
    let state = state_role(e, f, n);
    let since = e.now.saturating_sub(n.last_change);
    let dead = due(e, T::Inactive(i, x));
    let on = |b| if b { "on" } else { "off" };
    let (dd, req, rxmt) = (due(e, T::Dd(i, x)).is_some(), due(e, T::Req(i, x)).is_some(), due(e, T::Rxmt(i, x)).is_some());
    let area = area_desc(e, f.area);
    let _ = write!(
        o,
        " Neighbor {}, interface address {}\n    In the area {area} via interface {} local interface IP {}\n    \
         Neighbor priority is {}, State is {state}, Role is {},    {} state changes\n    {} LSA retransmissions\n",
        ip4(n.rid), n.addr, f.name, f.addr, n.prio, role(e, f, n), n.changes, n.resent
    );
    let _ = write!(o, "    Most recent state change statistics:\n      Progressive change {} ago\n", span(since));
    let mut j = obj(json!({
        "ifaceAddress": n.addr.to_string(), "areaId": area, "ifaceName": f.name, "localIfaceAddress": f.addr.to_string(), "nbrPriority": n.prio,
        "nbrState": state, "role": role(e, f, n), "stateChangeCounter": n.changes, "lsaRetransmissions": n.resent, "lastPrgrsvChangeMsec": since,
    }));
    if let Some((r, at)) = &n.regressed {
        let ago = e.now.saturating_sub(*at);
        let _ = writeln!(o, "      Regressive change {} ago, due to {r}", span(ago));
        j.insert("lastRegressiveChangeMsec".into(), json!(ago));
        j.insert("lastRegressiveChangeReason".into(), json!(r));
    }
    // FRR names them by router id; the hello packets have addresses.
    let who = |id: u32| {
        if id == f.ident(false, e.rid) { e.rid } else { f.nbrs.values().find(|n| n.ident(false) == id).map_or(id, |n| n.rid) }
    };
    if f.dr == 0 || !f.multi_access() {
        o.push_str("    No designated router on this network\n");
    } else {
        let _ = write!(o, "    DR is {}, ", ip4(who(f.dr)));
        j.insert("routerDesignatedId".into(), json!(ip4(who(f.dr)).to_string()));
    }
    if f.bdr == 0 || !f.multi_access() {
        o.push_str("    No backup designated router on this network\n");
    } else {
        let _ = writeln!(o, "    BDR is {}", ip4(who(f.bdr)));
        j.insert("routerDesignatedBackupId".into(), json!(ip4(who(f.bdr)).to_string()));
    }
    let _ = write!(
        o,
        "    Options {} {}\n    Dead timer due in {}\n    Non hello dead timer resets: 0\n    Database Summary List {}\n    \
         Link State Request List {}\n    Link State Retransmission List {}\n    Thread Inactivity Timer {}\n    \
         Thread Database Description Retransmision {}\n    Thread Link State Request Retransmission {}\n    \
         Thread Link State Update Retransmission {}\n\n",
        n.options & 0xff, options(n.options), due_text(e, T::Inactive(i, x)), n.summary.len(), n.requests.len(), n.rxmt.len(),
        on(dead.is_some()), on(dd), on(req), on(rxmt)
    );
    for (k, v) in obj(json!({
        "optionsCounter": n.options & 0xff, "optionsList": options(n.options), "routerDeadIntervalTimerDueMsec": dead.unwrap_or(0),
        "nonHelloDeadTimerResets": 0, "databaseSummaryListCounter": n.summary.len(), "linkStateRequestListCounter": n.requests.len(),
        "linkStateRetransmissionListCounter": n.rxmt.len(),
    })) {
        j.insert(k, v);
    }
    for (b, k) in [
        (dead.is_some(), "threadInactivityTimer"), (dd, "threadDatabaseDescriptionRetransmission"), (req, "threadLinkStateRequestRetransmission"),
        (rxmt, "threadLinkStateUpdateRetransmission"),
    ] {
        if b {
            j.insert(k.into(), json!("on"));
        }
    }
    if let Some(b) = e.bfd_info.get(&(f.ifindex, n.addr)).filter(|_| n.bfd) {
        let _ = writeln!(o, "{}", b.text());
        j.insert("peerBfdInfo".into(), b.json());
    }
    o.push_str("    Graceful restart Helper info:\n      Graceful Restart HELPER Status : ");
    match &n.helper {
        Some(h) => {
            let left = h.until.saturating_sub(e.now) / 1000;
            let _ = write!(o, "Inprogress.\n      Graceful Restart grace period time: {} (seconds).\n      Graceful Restart reason: {}.\n", h.period, reason(h.reason));
            j.insert("grHelperStatus".into(), json!("Inprogress"));
            j.insert("graceInterval".into(), json!(h.period));
            j.insert("grRestartReason".into(), json!(reason(h.reason)));
            j.insert("graceRemainingSecs".into(), json!(left));
        }
        None => {
            o.push_str("None\n");
            j.insert("grHelperStatus".into(), json!("None"));
        }
    }
    if let Some(w) = n.refused {
        let _ = writeln!(o, "      Helper rejected reason: {w}.");
        j.insert("helperRejectReason".into(), json!(w));
    }
    if let Some(w) = n.helped {
        let _ = writeln!(o, "      Last helper exit reason: {w}.");
        j.insert("helperExitReason".into(), json!(w));
    }
    o.push('\n');
    Value::Object(j)
}

pub fn reason(r: u8) -> &'static str {
    match r {
        1 => "Software restart",
        2 => "Software reload/upgrade",
        3 => "Switch to redundant control processor",
        _ => "Unknown restart",
    }
}

fn hops(e: &Engine, nhs: &[Nh], adv: Option<Option<u32>>, detail: bool, o: &mut String) -> Value {
    let mut l = vec![];
    for n in nhs {
        let name = e.links.get(&n.ifindex).map_or("", |l| l.name.as_str());
        match n.gw {
            Some(g) => {
                let _ = writeln!(o, "{:24}   via {g}, {name}", "");
                let mut j = obj(json!({"ip": g.to_string(), "via": name}));
                if let Some(from) = adv {
                    let from = ip4(from.unwrap_or(n.rid));
                    j.insert("advertisedRouter".into(), json!(from.to_string()));
                    if detail {
                        let _ = writeln!(o, "{:24}   adv {from}", "");
                    }
                }
                l.push(Value::Object(j));
            }
            None => {
                let _ = writeln!(o, "{:24}   directly attached to {name}", "");
                l.push(json!({"ip": " ", "directlyAttachedTo": name}));
            }
        }
    }
    json!(l)
}

/// The router whose LSA led to a route, or that is on the way to it in our area.
fn origin(e: &Engine, r: &Route) -> Option<u32> {
    let near = |a: &Area| a.spf.routers.contains_key(&r.adv);
    (matches!(r.kind, Kind::Intra | Kind::Inter) || e.areas.values().any(near)).then_some(r.adv)
}

fn routes(e: &Engine, detail: bool, o: &mut String, j: &mut Map<String, Value>) {
    if detail {
        o.push_str("Codes: N  - network     T - transitive\n       IA - inter-area  E - external route\n       D  - destination R - router\n\n");
    }
    // Networks that carry transit traffic.
    let transit: BTreeSet<Prefix> = e.areas.values().flat_map(|a| a.db.of(v2::NETWORK))
        .filter_map(|(k, l)| Some(Prefix::v4(k.id, mask_len(parse_network(false, l.body())?.0)?)))
        .collect();
    o.push_str("============ OSPF network routing table ============\n");
    let ext = |r: &Route| matches!(r.kind, Kind::E1 | Kind::E2);
    for (p, r) in e.routes.table.iter().filter(|(_, r)| !ext(r)) {
        let ps = p.to_string();
        let (t, mut v) = match r.kind {
            Kind::Discard => {
                let _ = writeln!(o, "D IA {ps:<18}    Discard entry");
                j.insert(ps, json!({"routeType": "D IA"}));
                continue;
            }
            Kind::Inter => ("N IA", obj(json!({"routeType": "N IA"}))),
            _ if transit.contains(p) => (if detail { "N T " } else { "N   " }, obj(json!({"routeType": "N", "transit": true}))),
            _ => ("N   ", obj(json!({"routeType": "N", "transit": false}))),
        };
        let _ = writeln!(o, "{t} {ps:<18}    [{}] area: {}", r.cost, ip4(r.area));
        v.insert("cost".into(), json!(r.cost));
        v.insert("area".into(), json!(ip4(r.area).to_string()));
        v.insert("nexthops".into(), hops(e, &r.nhs, Some(origin(e, r)), detail, o));
        j.insert(ps, Value::Object(v));
    }
    o.push('\n');
    routers(e, o, j);
    if e.conf.opaque {
        reachable_routers(e, o, j);
    }
    o.push_str("============ OSPF external routing table ===========\n");
    for (p, r) in e.routes.table.iter().filter(|(_, r)| ext(r)) {
        let ps = p.to_string();
        let (t, cost, mut v) = match r.kind {
            Kind::E1 => ("E1", format!("{}", r.cost), obj(json!({"routeType": "N E1", "cost": r.cost}))),
            _ => ("E2", format!("{}/{}", r.cost, r.cost2), obj(json!({"routeType": "N E2", "cost": r.cost, "type2cost": r.cost2}))),
        };
        let _ = writeln!(o, "N {t} {ps:<18}    [{cost}] tag: {}", r.tag);
        v.insert("tag".into(), json!(r.tag));
        v.insert("nexthops".into(), hops(e, &r.nhs, Some(origin(e, r)), detail, o));
        j.insert(ps, Value::Object(v));
    }
    o.push('\n');
}

/// Border routers, the best way to each: within the area first.
pub fn border_routers(e: &Engine) -> Vec<(u32, &RouterPath)> {
    let mut l: Vec<(u32, &RouterPath)> = e.areas.values().flat_map(|a| &a.spf.routers).filter(|(r, p)| **r != e.rid && p.flags & (R_B | R_E) != 0).map(|(r, p)| (*r, p)).collect();
    let near: BTreeSet<u32> = l.iter().map(|x| x.0).collect();
    l.extend(e.routes.asbrs.iter().filter(|(r, p)| !near.contains(r) && **r != e.rid && p.kind == Kind::Inter).map(|(r, p)| (*r, p)));
    l.sort_by_key(|x| (x.0, x.1.area));
    l
}

fn routers(e: &Engine, o: &mut String, j: &mut Map<String, Value>) {
    o.push_str("============ OSPF router routing table =============\n");
    border_routers(e).into_iter().for_each(|(r, p)| router_route(e, r, p, o, j));
    o.push('\n');
}

/// Not only border routers. FRR has this for the users of opaque LSAs.
fn reachable_routers(e: &Engine, o: &mut String, j: &mut Map<String, Value>) {
    o.push_str("============ OSPF reachable routers table =============\n");
    let all: BTreeMap<(u32, u32), &RouterPath> = e.areas.values().flat_map(|a| &a.spf.routers).filter(|(r, _)| **r != e.rid).map(|(r, p)| ((*r, p.area), p)).collect();
    all.into_iter().for_each(|((r, _), p)| router_route(e, r, p, o, j));
    o.push('\n');
}

fn router_route(e: &Engine, r: u32, p: &RouterPath, o: &mut String, j: &mut Map<String, Value>) {
    let inter = p.kind == Kind::Inter;
    let abr = p.flags & R_B != 0 && !inter;
    let asbr = p.flags & R_E != 0 || inter;
    let _ = writeln!(
        o,
        "R    {:<15}    {} [{}] area: {}{}{}",
        ip4(r).to_string(), if inter { "IA" } else { "  " }, p.cost, ip4(p.area), if abr { ", ABR" } else { "" }, if asbr { ", ASBR" } else { "" }
    );
    let mut v = obj(json!({"routeType": "R ", "cost": p.cost, "area": ip4(p.area).to_string()}));
    if inter {
        v.insert("IA".into(), json!(true));
        v.insert("ia".into(), json!(true));
    }
    let kind = match (abr, asbr) {
        (true, true) => "abr asbr",
        (true, _) => "abr",
        (_, true) => "asbr",
        _ => "",
    };
    if !kind.is_empty() {
        v.insert("routerType".into(), json!(kind));
    }
    v.insert("nexthops".into(), hops(e, &p.nhs, None, false, o));
    j.insert(ip4(r).to_string(), Value::Object(v));
}

struct Kinds {
    word: &'static str,
    kind: u16,
    title: &'static str,
    json: &'static str,
}

const KINDS: [Kinds; 9] = [
    Kinds { word: "router", kind: v2::ROUTER, title: "Router Link States", json: "routerLinkStates" },
    Kinds { word: "network", kind: v2::NETWORK, title: "Net Link States", json: "networkLinkStates" },
    Kinds { word: "summary", kind: v2::SUMMARY, title: "Summary Link States", json: "summaryLinkStates" },
    Kinds { word: "asbr-summary", kind: v2::ASBR, title: "ASBR-Summary Link States", json: "asbrSummaryLinkStates" },
    Kinds { word: "external", kind: v2::EXTERNAL, title: "AS External Link States", json: "asExternalLinkStates" },
    Kinds { word: "nssa-external", kind: v2::NSSA, title: "NSSA-external Link States", json: "nssaExternalLinkStates" },
    Kinds { word: "opaque-link", kind: v2::OPAQUE_LINK, title: "Link-Local Opaque-LSA", json: "linkLocalOpaqueLsa" },
    Kinds { word: "opaque-area", kind: v2::OPAQUE_AREA, title: "Area-Local Opaque-LSA", json: "areaLocalOpaqueLsa" },
    Kinds { word: "opaque-as", kind: v2::OPAQUE_AS, title: "AS-external Opaque-LSA", json: "asExternalOpaqueLsa" },
];

fn database(e: &Engine, a: &[&str], js: bool, o: &mut String, j: &mut Map<String, Value>) -> Option<()> {
    let _ = write!(o, "\n       OSPF Router with ID ({})\n\n", ip4(e.rid));
    j.insert("routerId".into(), json!(ip4(e.rid).to_string()));
    let (kind, rest) = match a {
        [] => (None, a),
        ["self-originate"] => (None, a),
        ["max-age"] => {
            o.push_str("\n                MaxAge Link States:\n\n");
            let mut l = vec![];
            for k in &e.aged {
                let _ = write!(o, "Link type: {}\nLink State ID: {}\nAdvertising Router: {}\n\n", k.1.kind, ip4(k.1.id), ip4(k.1.adv));
                l.push(json!({"linkStateId": ip4(k.1.id).to_string(), "advertisingRouter": ip4(k.1.adv).to_string(), "lsaType": k.1.kind}));
            }
            j.insert("maxAgeLinkStates".into(), if l.is_empty() { json!({}) } else { json!(l) });
            return Some(());
        }
        ["detail", r @ ..] => (Some(None), r),
        [t, r @ ..] => (Some(Some(KINDS.iter().find(|k| k.word == *t)?)), r),
    };
    let mut id = None;
    let mut adv = None;
    let mut w = rest;
    loop {
        w = match w {
            [] => break,
            ["adv-router", x, r @ ..] => {
                adv = Some(u32::from(x.parse::<Ipv4Addr>().ok()?));
                r
            }
            ["self-originate", r @ ..] => {
                adv = Some(e.rid);
                r
            }
            [x, r @ ..] => {
                id = Some(u32::from(x.parse::<Ipv4Addr>().ok()?));
                r
            }
        };
    }
    let list = |db: &'_ Db, kind: u16| -> Vec<(LsaKey, Lsa)> {
        db.of(kind).filter(|(k, _)| id.is_none_or(|x| x == k.id) && adv.is_none_or(|x| x == k.adv)).map(|(k, l)| (*k, l.clone())).collect()
    };
    let in_area = |area: u32, kind: u16| -> Vec<(LsaKey, Lsa)> {
        if kind == v2::OPAQUE_LINK {
            return e.ifs.values().filter(|f| f.area == area).flat_map(|f| list(&f.db, kind)).collect();
        }
        e.areas.get(&area).map(|a| list(&a.db, kind)).unwrap_or_default()
    };
    let as_scope = |k: u16| matches!(k, v2::EXTERNAL | v2::OPAQUE_AS);
    match kind {
        None => {
            let mut areas = Map::new();
            for id in e.areas.keys() {
                let mut m = Map::new();
                for k in KINDS.iter().filter(|k| !as_scope(k.kind)) {
                    table(e, k, &format!(" (Area {})", area_desc(e, *id)), &in_area(*id, k.kind), o, &mut m);
                }
                areas.insert(ip4(*id).to_string(), Value::Object(m));
            }
            j.insert("areas".into(), Value::Object(areas));
            for k in KINDS.iter().filter(|k| as_scope(k.kind)) {
                table(e, k, "", &list(&e.as_db, k.kind), o, j);
            }
            o.push('\n');
        }
        Some(which) => {
            for k in KINDS.iter().filter(|k| which.is_none_or(|w| w.kind == k.kind)) {
                let print = |l: Vec<(LsaKey, Lsa)>, o: &mut String| -> Value {
                    // The text of a large database is not needed for JSON.
                    let mut none = String::new();
                    let o = if js { &mut none } else { o };
                    json!(l.iter().map(|(k, l)| detail(e, k, l, o)).collect::<Vec<_>>())
                };
                if as_scope(k.kind) {
                    let _ = write!(o, "                {} \n\n", k.title);
                    let v = print(list(&e.as_db, k.kind), o);
                    j.insert(k.json.into(), v);
                    o.push('\n');
                    continue;
                }
                let mut areas = Map::new();
                for id in e.areas.keys() {
                    let _ = write!(o, "\n                {} (Area {})\n\n", k.title, area_desc(e, *id));
                    let v = print(in_area(*id, k.kind), o);
                    areas.insert(ip4(*id).to_string(), v);
                }
                j.insert(k.json.into(), json!({"areas": areas}));
                o.push('\n');
            }
        }
    }
    Some(())
}

/// The brief list of LSAs of one type.
fn table(e: &Engine, k: &Kinds, of: &str, l: &[(LsaKey, Lsa)], o: &mut String, j: &mut Map<String, Value>) {
    if l.is_empty() {
        return;
    }
    let _ = write!(o, "                {}{of}\n\n{}  ADV Router      Age  Seq#       CkSum{}\n", k.title, if k.kind >= v2::OPAQUE_LINK { "Opaque-Type/Id" } else { "Link ID       " }, match k.kind {
        v2::ROUTER => "  Link count",
        v2::SUMMARY | v2::EXTERNAL | v2::NSSA => "  Route",
        _ => "",
    });
    let mut out = vec![];
    for (key, l) in l {
        let h = l.hdr();
        let (id, adv) = (ip4(key.id).to_string(), ip4(key.adv).to_string());
        let _ = write!(o, "{id:<14} {adv:<15} {:>4} 0x{:08x} 0x{:04x}", l.age(e.now), h.seq(), h.cksum());
        let mut v = obj(json!({
            "lsId": id, "advertisedRouter": adv, "lsaAge": l.age(e.now), "sequenceNumber": format!("{:08x}", h.seq()), "checksum": format!("{:x}", h.cksum()),
        }));
        match k.kind {
            v2::ROUTER => {
                let n = parse_router(false, l.body()).map_or(0, |r| r.1.len());
                let _ = write!(o, " {n}");
                v.insert("numOfRouterLinks".into(), json!(n));
            }
            v2::SUMMARY => {
                if let Some((p, _)) = parse_summary(false, key, l.body()) {
                    let _ = write!(o, " {p}");
                    v.insert("summaryAddress".into(), json!(p.to_string()));
                }
            }
            v2::EXTERNAL | v2::NSSA => {
                if let Some(x) = parse_external(false, key, h.options(), l.body()) {
                    let t = if x.type2 { "E2" } else { "E1" };
                    let _ = write!(o, " {t} {} [0x{:x}]", x.prefix, x.tag);
                    v.insert("metricType".into(), json!(t));
                    v.insert("route".into(), json!(x.prefix.to_string()));
                    v.insert("tag".into(), json!(x.tag));
                }
            }
            _ => {}
        }
        o.push('\n');
        out.push(Value::Object(v));
    }
    o.push('\n');
    j.insert(k.json.into(), json!(out));
    j.insert(format!("{}Count", k.json), json!(l.len()));
}

/// Everything in an LSA.
fn detail(e: &Engine, k: &LsaKey, l: &Lsa, o: &mut String) -> Value {
    let h = l.hdr();
    let translated = l.own && k.kind == v2::EXTERNAL && parse_external(false, k, h.options(), l.body()).is_some_and(|x| {
        x.fwd.is_some() && !e.redist.get(&x.prefix).is_some_and(|m| m.keys().any(|p| e.conf.redist.contains_key(p)))
    });
    let flags = match (l.own, k.kind) {
        (true, v2::ROUTER | v2::NETWORK) => 0x3,
        (true, v2::OPAQUE_LINK | v2::OPAQUE_AREA | v2::OPAQUE_AS) => 0x1,
        (true, _) if translated => 0x2b,
        (true, _) => 0xb,
        _ => 0x6,
    };
    let opt = h.options() as u32;
    let _ = write!(
        o,
        "  LS age: {}\n  Options: 0x{opt:<2x} : {}\n  LS Flags: 0x{flags:x} {}\n",
        l.age(e.now), options(opt), if translated { "(Translated from Type-7)" } else { " " }
    );
    let mut j = obj(json!({"lsaAge": l.age(e.now), "options": options(opt), "lsaFlags": flags}));
    if translated {
        j.insert("translatedFromType7".into(), json!(true));
    }
    let router = (k.kind == v2::ROUTER).then(|| parse_router(false, l.body())).flatten();
    if let Some((i, _)) = &router {
        let f = i.flags;
        let mut names = String::new();
        j.insert("flags".into(), json!(f));
        for (bit, t, n) in [(4, " VL_endpoint", "vlEndpoint"), (R_B, " ABR", "abr"), (R_E, " ASBR", "asbr"), (8, " Wildcard", "wildcard"), (0x40, " Shortcut", "shortcut")] {
            if f & bit != 0 {
                names += t;
                j.insert(n.into(), json!(true));
            }
        }
        let _ = writeln!(o, "  Flags: 0x{f:x}{}", if names.is_empty() { String::new() } else { format!(" :{names}") });
    }
    let (id, adv) = (ip4(k.id).to_string(), ip4(k.adv).to_string());
    let _ = write!(
        o,
        "  LS Type: {}\n  Link State ID: {id} {}\n  Advertising Router: {adv}\n  LS Seq Number: {:08x}\n  Checksum: 0x{:04x}\n  Length: {}\n\n",
        type_name(false, k.kind),
        match k.kind {
            v2::NETWORK => "(address of Designated Router)".into(),
            v2::SUMMARY => "(summary Network Number)".into(),
            v2::ASBR => "(AS Boundary Router address)".into(),
            v2::EXTERNAL => "(External Network Number)".into(),
            v2::NSSA => "(External Network Number for NSSA)".into(),
            v2::OPAQUE_LINK => "(Link-Local Opaque-Type/ID)".into(),
            v2::OPAQUE_AREA => "(Area-Local Opaque-Type/ID)".into(),
            v2::OPAQUE_AS => "(AS-external Opaque-Type/ID)".into(),
            _ => String::new(),
        },
        h.seq(), h.cksum(), h.len()
    );
    for (a, b) in obj(json!({
        "lsaType": type_name(false, k.kind), "linkStateId": id, "advertisingRouter": adv, "lsaSeqNumber": format!("{:08x}", h.seq()),
        "checksum": format!("{:x}", h.cksum()), "length": h.len(),
    })) {
        j.insert(a, b);
    }
    let b = l.body();
    match k.kind {
        v2::ROUTER => {
            let links = router.map(|r| r.1).unwrap_or_default();
            let _ = write!(o, "   Number of Links: {}\n\n", links.len());
            let mut out = Map::new();
            for (i, x) in links.iter().enumerate() {
                let (id, data) = (ip4(x.id), ip4(x.data));
                let (t, a, b, ka, kb) = match x.kind {
                    1 => ("another Router (point-to-point)", "Neighboring Router ID", "Router Interface address", "neighborRouterId", "routerInterfaceAddress"),
                    2 => ("a Transit Network", "Designated Router address", "Router Interface address", "designatedRouterAddress", "routerInterfaceAddress"),
                    3 => ("Stub Network", "Net", "Network Mask", "networkAddress", "networkMask"),
                    _ => ("a Virtual Link", "Neighboring Router ID", "Router Interface address", "neighborRouterId", "routerInterfaceAddress"),
                };
                let _ = write!(
                    o,
                    "    Link connected to: {t}\n     (Link ID) {a}: {id}\n     (Link Data) {b}: {data}\n      Number of TOS metrics: 0\n       TOS 0 Metric: {}\n\n",
                    x.metric
                );
                out.insert(format!("link{i}"), json!({"linkType": t, ka: id.to_string(), kb: data.to_string(), "numOfTosMetrics": 0, "tos0Metric": x.metric}));
            }
            o.push('\n');
            j.insert("numOfLinks".into(), json!(links.len()));
            j.insert("routerLinks".into(), Value::Object(out));
        }
        v2::NETWORK => {
            if let Some((mask, l)) = parse_network(false, b) {
                let _ = writeln!(o, "  Network Mask: /{}", mask.count_ones());
                let mut m = Map::new();
                for r in l {
                    let r = ip4(r).to_string();
                    let _ = write!(o, "        Attached Router: {r}\n\n");
                    m.insert(r.clone(), json!({"attachedRouterId": r}));
                }
                j.insert("networkMask".into(), json!(mask.count_ones()));
                j.insert("attchedRouters".into(), Value::Object(m));
            }
        }
        v2::SUMMARY | v2::ASBR if b.len() >= 8 => {
            let (mask, metric) = (igp::wire::be32(b, 0).count_ones(), igp::wire::be32(b, 4) & 0xff_ffff);
            let _ = write!(o, "  Network Mask: /{mask}\n        TOS: 0  Metric: {metric}\n\n");
            j.insert("networkMask".into(), json!(mask));
            j.insert("tos0Metric".into(), json!(metric));
        }
        v2::EXTERNAL | v2::NSSA => {
            if let Some(x) = parse_external(false, k, h.options(), b) {
                let nssa = k.kind == v2::NSSA;
                let fwd = x.fwd.map_or("0.0.0.0".into(), |a| a.to_string());
                let t = if x.type2 { "2 (Larger than any link state path)" } else { "1" };
                let _ = write!(
                    o,
                    "  Network Mask: /{}\n        Metric Type: {t}\n        TOS: 0\n        Metric: {}\n        {}Forward Address: {fwd}\n        External Route Tag: {}\n\n",
                    x.prefix.len(), x.metric, if nssa { "NSSA: " } else { "" }, x.tag
                );
                for (a, b) in obj(json!({
                    "networkMask": x.prefix.len(), "metricType": format!("E{t}"), "tos": 0, "metric": x.metric,
                    (if nssa { "nssaForwardAddress" } else { "forwardAddress" }): fwd, "externalRouteTag": x.tag,
                })) {
                    j.insert(a, b);
                }
            }
        }
        _ => {
            let (kind, id) = (k.id >> 24, k.id & 0xff_ffff);
            let whole = b.len() % 4 == 0;
            let _ = write!(
                o,
                "  Opaque-Type {kind} ({})\n  Opaque-ID   0x{id:x}\n  Opaque-Info: {} octets of data{}\n",
                opaque_name(kind), b.len(), if whole { "" } else { "(Invalid length?)" }
            );
            let (mut text, mut v) = crate::opaque::describe(k, b);
            if whole && e.api.types.contains(&(k.kind, kind as u8)) {
                let hex: String = b.iter().map(|x| format!("0x{x:x} ")).collect();
                text = format!("  Added using OSPF API: {} octets of opaque data \n  Opaque data: {hex}\n", b.len());
                v = json!({"opaqueData": b.iter().map(|x| format!("{x:02x}")).collect::<String>()});
            }
            o.push_str(&text);
            j.extend(obj(json!({"opaqueType": opaque_name(kind), "opaqueId": id, "opaqueLength": b.len(), "opaqueLengthValid": whole})));
            if whole {
                j.insert("opaqueValues".into(), v);
            }
            o.push('\n');
        }
    }
    Value::Object(j)
}

fn opaque_name(kind: u32) -> &'static str {
    match kind {
        1 => "Traffic Engineering LSA",
        2 => "Sycamore Optical Topology Descriptions",
        3 => "Grace-LSA",
        4 => "Router Information LSA",
        6 => "Inter-AS TE-v2 LSA",
        7 => "Extended Prefix Opaque LSA",
        8 => "Extended Link Opaque LSA",
        _ => "Unknown",
    }
}

fn aggregates(e: &Engine, detail: bool, o: &mut String, j: &mut Map<String, Value>) {
    let _ = write!(o, "\nSummary-address     Metric-type     Metric     Tag         External_Rt_count\n\n");
    let _ = writeln!(o, "aggregation delay interval: {}(in seconds)\n", e.conf.aggregation_delay / 1000);
    j.insert("aggregationDelayInterval".into(), json!(e.conf.aggregation_delay / 1000));
    for (p, a) in &e.conf.aggregates {
        let under: Vec<&Prefix> = e.redist.range(*p..).take_while(|(x, _)| p.contains(x.addr())).filter(|(_, m)| m.keys().any(|x| e.conf.redist.contains_key(x))).map(|x| x.0).collect();
        let t = if a.type1 { "E1" } else { "E2" };
        let metric = a.metric.unwrap_or(20);
        let _ = writeln!(o, "{:<20} {t:<16} {metric:<11} {:<12} {:<5}", p.to_string(), a.tag, under.len());
        let mut v = obj(json!({"summaryAddress": p.to_string(), "metricType": t, "metric": metric, "tag": a.tag, "externalRouteCount": under.len()}));
        if detail {
            o.push_str("Matched External routes:\n");
            for p in &under {
                let _ = writeln!(o, "    {p}");
            }
            v.insert("matchedExternalRoutes".into(), json!(under.iter().map(|p| p.to_string()).collect::<Vec<_>>()));
        }
        j.insert(p.to_string(), Value::Object(v));
    }
}

pub fn helper(e: &Engine, detail: bool, o: &mut String, j: &mut Map<String, Value>) {
    let g = &e.conf.gr;
    let onoff = |x| if x { "enabled" } else { "disabled" };
    if !e.v3 {
        let _ = write!(o, "\n       OSPF Router with ID ({})\n\n", ip4(e.rid));
    }
    let _ = write!(
        o,
        " Graceful restart helper support {}.\n Strict LSA check is {}.\n Helper supported for {}.\n Supported Graceful restart interval: {}(in seconds).\n",
        onoff(g.helper), onoff(g.strict), if g.planned_only { "planned restarts only" } else { "Planned and Unplanned Restarts" }, g.max_grace
    );
    for (k, v) in obj(json!({
        "routerId": ip4(e.rid).to_string(), "helperSupport": if g.helper { "Enabled" } else { "Disabled" },
        "strictLsaCheck": if g.strict { "Enabled" } else { "Disabled" },
        "restartSupport": if g.planned_only { "Planned Restart only" } else { "Planned and Unplanned Restarts" }, "supportedGracePeriod": g.max_grace,
    })) {
        j.insert(k, v);
    }
    if !g.helper_only.is_empty() {
        o.push_str(" Enable Router list:\n   ");
        for r in &g.helper_only {
            let _ = write!(o, "{:<6},", ip4(*r).to_string());
        }
        o.push_str("\n\n");
    }
    if let Some(w) = e.last_helped {
        let _ = writeln!(o, " Last Helper exit Reason :{w}");
        j.insert("lastExitReason".into(), json!(w));
    }
    let list: Vec<(&Iface, &Nbr, &Helper)> = e.ifs.values().flat_map(|f| f.nbrs.values().filter_map(move |n| Some((f, n, n.helper.as_ref()?)))).collect();
    if list.is_empty() {
        o.push('\n');
    } else {
        let _ = writeln!(o, " Number of Active neighbours in graceful restart: {}", list.len());
        j.insert("activeRestarterCnt".into(), json!(list.len()));
    }
    if !g.helper_only.is_empty() {
        j.insert("enabledRouterIds".into(), json!(g.helper_only.iter().map(|r| json!({"routerId": ip4(*r).to_string()})).collect::<Vec<_>>()));
    }
    if !detail {
        return;
    }
    let mut v = Map::new();
    for (i, (f, n, h)) in list.iter().enumerate() {
        let left = h.until.saturating_sub(e.now) / 1000;
        let _ = writeln!(o, " Neighbour {} :", i + 1);
        if !e.v3 {
            let _ = writeln!(o, "   Address  : {}", n.addr);
        }
        let _ = write!(
            o,
            "   Routerid : {}\n   Received Grace period : {}(in seconds).\n   Actual Grace period : {}(in seconds)\n   \
             Remaining GraceTime:{left}(in seconds).\n   Graceful Restart reason: {}.\n\n",
            ip4(n.rid), h.period, h.actual, reason(h.reason)
        );
        let mut x = Map::new();
        if !e.v3 {
            x.insert("srcAddr".into(), json!(f.addr.to_string()));
        }
        x.extend(obj(json!({
            "routerid": ip4(n.rid).to_string(), "recvdGraceInterval": h.period, "actualGraceInterval": h.actual, "remainGracetime": left,
            "restartReason": reason(h.reason),
        })));
        v.insert(if e.v3 { format!("{}%{}", ip4(n.rid), f.name) } else { n.addr.to_string() }, Value::Object(x));
    }
    j.insert("neighbors".into(), Value::Object(v));
}

fn ldp_sync(e: &Engine, a: &[&str], o: &mut String, j: &mut Map<String, Value>) -> Option<()> {
    let name = match a {
        [] | ["interface", "all"] => None,
        ["interface", n] => Some(*n),
        _ => return None,
    };
    let mut links: Vec<_> = e.links.values().filter(|l| name.is_none_or(|n| l.name == n)).collect();
    links.sort_by_key(|l| &l.name);
    for l in links {
        let mut any = false;
        for (i, f) in e.ifs.iter().filter(|(_, f)| f.ifindex == l.ifindex && f.vlink.is_none()) {
            any = true;
            let (on, hold) = e.ldp_conf(f);
            if f.kind == NetType::Loopback {
                j.insert(l.name.clone(), json!({}));
                continue;
            }
            // Nothing is known of it as long as nobody asks for it.
            if !on && e.conf.ldp_sync.enable.is_none() && f.params.ldp_sync.is_none() {
                continue;
            }
            let _ = write!(o, "{:<10}\n  LDP-IGP Synchronization enabled: {}\n  Holddown timer in seconds: {hold}\n", l.name, if on { "yes" } else { "no" });
            let mut x = Map::new();
            x.insert("ldpIgpSyncEnabled".into(), json!(on));
            x.insert("holdDownTimeInSec".into(), json!(hold));
            let state = match f.ldp {
                LdpSync::Done => "Sync achieved",
                LdpSync::Waiting(None) => "Sync not achieved",
                LdpSync::Waiting(Some(_)) => {
                    let left = e.timers.get(T::Ldp(*i)).unwrap_or(e.now).saturating_sub(e.now);
                    let _ = writeln!(o, "  Holddown timer is running {} remaining", span(left));
                    x.insert("ldpIgpSyncTimeRemainInMsec".into(), json!(left));
                    "Holding down until Sync"
                }
                LdpSync::Off if f.kind != NetType::P2p => "Sync not required: non-p2p link",
                LdpSync::Off => "Sync not required",
            };
            let _ = writeln!(o, "  State: {state}");
            x.insert("ldpIgpSyncState".into(), json!(state));
            j.insert(l.name.clone(), Value::Object(x));
        }
        let up = l.admin_up && l.oper_up;
        if !any && (name.is_some() || !up) {
            let _ = writeln!(o, "{}\n  {}", l.name, if up { "OSPF not enabled" } else { "Interface down" });
        }
    }
    Some(())
}
