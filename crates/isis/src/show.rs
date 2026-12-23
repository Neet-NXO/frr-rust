//! `show isis ...`, as FRR prints it.

use crate::adj::level_name;
use crate::conf::{L1, L12, L2};
use crate::engine::*;
use crate::fabric::NO_TIER;
use crate::lsptext::{nlpid, te_params, tlvs};
use crate::spf::Tree;
use crate::sr::prefix_sid;
use igp::sr::operation;
use crate::tlv::*;
use igp::ted::Request;
use igp::timer::Ms;
use rib_api::{Labels, Prefix};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write;
use std::net::IpAddr;

/// With their places in the counters.
const PDUS: [(&str, &str, usize); 10] = [
    (" L1 IIH", "l1-iih", 0),
    (" L2 IIH", "l2-iih", 1),
    ("P2P IIH", "p2p-iih", 2),
    (" L1 LSP", "l1-lsp", 3),
    (" L2 LSP", "l2-lsp", 4),
    (" FS LSP", "fs-lsp", 9),
    ("L1 CSNP", "l1-csnp", 5),
    ("L2 CSNP", "l2-csnp", 6),
    ("L1 PSNP", "l1-psnp", 7),
    ("L2 PSNP", "l2-psnp", 8),
];

macro_rules! put {
    ($o:expr, $($a:tt)*) => {{
        let _ = writeln!($o, $($a)*);
    }};
}

pub fn show(es: &[&Engine], w: &[&str]) -> Option<String> {
    let (w, js) = match w {
        [r @ .., "json"] => (r, true),
        _ => (w, false),
    };
    match *w {
        ["summary"] => Some(summary(es, js)),
        ["interface"] => Some(interfaces(es, None, false, js)),
        ["interface", "detail"] => Some(interfaces(es, None, true, js)),
        ["interface", n] => Some(interfaces(es, Some(n), true, js)),
        ["neighbor"] => Some(neighbors(es, None, false, js)),
        ["neighbor", "detail"] => Some(neighbors(es, None, true, js)),
        ["neighbor", n] => Some(neighbors(es, Some(n), true, js)),
        ["hostname"] if !js => Some(hostnames(es)),
        ["spf-delay-ietf"] if !js => Some(spf_delay(es)),
        ["mpls", "ldp-sync", ref r @ ..] if !js => match *r {
            [] | ["interface"] | ["interface", "all"] => Some(ldp_sync(es, None)),
            ["interface", n] => Some(ldp_sync(es, Some(n))),
            _ => None,
        },
        ["database", ref r @ ..] => {
            let names: Vec<&str> = r.iter().filter(|x| **x != "detail").copied().collect();
            (names.len() < 2 && r.len() - names.len() < 2).then(|| database(es, names.first().copied(), names.len() < r.len(), js))
        }
        ["segment-routing", "node", ref r @ ..] if !js => match *r {
            [] => Some(sr_nodes(es, &[0])),
            ["algorithm"] => Some(sr_nodes(es, &(128..=255).collect::<Vec<_>>())),
            ["algorithm", n] => Some(sr_nodes(es, &[n.parse().ok().filter(|n| *n >= 128)?])),
            _ => None,
        },
        ["mpls-te", "router"] if !js => Some(te_routers(es)),
        ["mpls-te", "interface", ref r @ ..] if !js && r.len() < 2 => Some(te_interfaces(es, r.first().copied())),
        ["mpls-te", "database", ref r @ ..] => te_database(es, r, js),
        ["flooding", ref r @ ..] if !js && r.len() < 2 => Some(flooding(es, r.first().copied())),
        ["segment-routing", "srv6", "node"] if !js => Some(srv6_nodes(es)),
        ["flex-algo", ref r @ ..] if !js => match *r {
            [] => Some(flex_algos(es, None)),
            [n] => Some(flex_algos(es, Some(n.parse().ok()?))),
            _ => None,
        },
        ["fast-reroute", "summary", ref r @ ..] if !js => match *r {
            [] => Some(protected(es, L12)),
            ["level-1"] => Some(protected(es, L1)),
            ["level-2"] => Some(protected(es, L2)),
            _ => None,
        },
        ["topology", ref r @ ..] => paths(es, r, false, js),
        ["route", ref r @ ..] => paths(es, r, true, js),
        _ => None,
    }
}

pub fn pretty(v: &Value) -> String {
    let mut s = serde_json::to_string_pretty(v).unwrap_or_default();
    s.push('\n');
    s
}

/// The areas of each VRF.
fn by_vrf<'a>(es: &[&'a Engine]) -> BTreeMap<&'a str, Vec<&'a Engine>> {
    let mut out: BTreeMap<&str, Vec<&Engine>> = BTreeMap::new();
    es.iter().for_each(|e| out.entry(&e.conf.vrf).or_default().push(e));
    out
}

/// `1h2m3s`.
fn span(s: u64) -> String {
    let mut out = String::new();
    let mut rest = s;
    for (n, c) in [(31_536_000, 'Y'), (2_592_000, 'M'), (604_800, 'w'), (86_400, 'd'), (3600, 'h'), (60, 'm'), (1, 's')] {
        if rest >= n {
            let _ = write!(out, "{}{c}", rest / n);
            rest %= n;
        }
    }
    if out.is_empty() { "-".into() } else { out }
}

/// Whole seconds from a time in the past until now.
fn ago(e: &Engine, t: Ms) -> u64 {
    e.now.saturating_sub(t) / 1000
}

/// `00:01:02`.
fn clock(e: &Engine, t: Ms) -> String {
    let s = ago(e, t);
    let (m, h, days) = (s / 60 % 60, s / 3600 % 24, s / 86400);
    match (days / 7, days % 7) {
        (0, 0) => format!("{h:02}:{m:02}:{:02}", s % 60),
        (0, d) => format!("{d}d{h:02}h{m:02}m"),
        (w, d) => format!("{w:02}w{d}d{h:02}h"),
    }
}

fn families(e: &Engine) -> [bool; 2] {
    [e.circuits.values().any(|c| c.conf.v4), e.circuits.values().any(|c| c.conf.v6)]
}

/// A table with blank borders. The last cell of a row may be missing.
fn table(rows: &[Vec<String>]) -> String {
    let n = rows[0].len();
    let width: Vec<usize> = (0..n).map(|i| rows.iter().map(|r| r[i].chars().count()).max().unwrap_or(0) + 2).collect();
    let mut o = String::new();
    for (k, r) in rows.iter().enumerate() {
        o.push(' ');
        r.iter().zip(&width).for_each(|(c, w)| { let _ = write!(o, "{c:w$}"); });
        o.push('\n');
        if k == 0 && rows.len() > 1 {
            let _ = writeln!(o, " {}", "-".repeat(width.iter().sum()));
        }
    }
    o
}

// ---- summary ----

fn summary(es: &[&Engine], js: bool) -> String {
    let (mut o, mut vrfs) = (String::new(), vec![]);
    let net = |e: &Engine, a: &[u8]| format!("{}.{}.00", Area(a), Id(&e.conf.sys));
    for (vrf, es) in by_vrf(es) {
        let Some(e) = es.iter().copied().min_by_key(|e| e.started) else { continue };
        let (pid, id) = (std::process::id(), Id(&e.conf.sys).to_string());
        if js {
            let areas: Vec<Value> = es.iter().map(|e| summary_json(e, |a| net(e, a))).collect();
            vrfs.push(json!({"vrf": vrf, "process-id": pid, "system-id": id, "up-time": clock(e, e.started), "number-areas": es.len(), "areas": areas}));
            continue;
        }
        let _ = writeln!(o, "vrf             : {vrf}\nProcess Id      : {pid}\nSystem Id       : {id}");
        let _ = writeln!(o, "Up time         : {} ago\nNumber of areas : {}", clock(e, e.started), es.len());
        for e in es.iter().copied() {
            let c = &e.conf;
            let _ = writeln!(o, "Area {}:", c.tag);
            if c.fabric {
                let _ = writeln!(o, "  Tier: {}", tier(e));
            }
            c.areas.iter().for_each(|a| put!(o, "  Net: {}", net(e, a)));
            let counters = |o: &mut String, v: &[u64; 10]| {
                PDUS.iter().filter(|n| v[n.2] != 0).for_each(|n| put!(o, "    {}: {}", n.0, v[n.2]));
            };
            o.push_str("  TX counters per PDU type:\n");
            counters(&mut o, &e.stats.tx);
            let _ = writeln!(o, "   LSP RXMT: {}\n  RX counters per PDU type:", e.stats.resent);
            counters(&mut o, &e.stats.rx);
            o.push_str("  Drop counters per PDU type:\n");
            counters(&mut o, &e.stats.dropped);
            let _ = writeln!(o, "  Advertise high metrics: {}", if c.high_metrics { "Enabled" } else { "Disabled" });
            for l in e.each_level() {
                let x = e.lv(l);
                let _ = writeln!(o, "  Level-{l}:\n    LSP0 regenerated: {}\n         LSPs purged: {}", x.gen_count, x.purges);
                let _ = writeln!(o, "    SPF:{}", if e.timers.active(T::Spf(l)) { " (pending)" } else { "" });
                let ietf = if c.ietf.is_some() { " (not used, IETF SPF delay activated)" } else { "" };
                let _ = writeln!(o, "      minimum interval  : {}{ietf}", c.spf_interval.at(l));
                for (_, name) in families(e).into_iter().zip(["IPv4", "IPv6"]).filter(|f| f.0) {
                    let _ = writeln!(o, "    {name} route computation:\n      last run elapsed  : {} ago", clock(e, x.spf_last));
                    let _ = writeln!(o, "      last run duration : {} usec\n      run count         : {}", x.spf_us, x.spf_runs);
                }
            }
        }
    }
    if js { pretty(&json!({"vrfs": vrfs})) } else { o }
}

fn tier(e: &Engine) -> String {
    match e.tier() {
        NO_TIER => "undefined".into(),
        t => t.to_string(),
    }
}

fn summary_json(e: &Engine, net: impl Fn(&[u8]) -> String) -> Value {
    let c = &e.conf;
    let mut j = json!({"area": c.tag});
    if c.fabric {
        j["tier"] = json!(tier(e));
    }
    // More than one overwrite each other in FRR.
    c.areas.iter().for_each(|a| j["net"] = json!(net(a)));
    let counters = |v: &[u64; 10]| PDUS.iter().filter(|n| v[n.2] != 0).map(|n| (n.1.to_string(), json!(v[n.2]))).collect::<Map<_, _>>();
    let mut tx = counters(&e.stats.tx);
    tx.insert("lsp-rxmt".into(), json!(e.stats.resent));
    j["tx-pdu-type"] = Value::Object(tx);
    j["rx-pdu-type"] = Value::Object(counters(&e.stats.rx));
    let level = |l: u8| {
        let x = e.lv(l);
        let pending = if e.timers.active(T::Spf(l)) { "pending" } else { "no pending" };
        let mut j = json!({"id": l, "lsp0-regenerated": x.gen_count, "lsp-purged": x.purges, "spf": pending, "minimum-interval": c.spf_interval.at(l)});
        if c.ietf.is_some() {
            j["ietf-spf-delay-activated"] = json!("not used");
        }
        j["last-run-elapsed"] = json!(clock(e, x.spf_last));
        j["last-run-duration-usec"] = json!(x.spf_us);
        j["last-run-count"] = json!(x.spf_runs);
        j
    };
    j["levels"] = e.each_level().map(level).collect();
    j
}

fn hostnames(es: &[&Engine]) -> String {
    let mut o = String::new();
    for (vrf, es) in by_vrf(es) {
        let _ = writeln!(o, "vrf     : {vrf}\nLevel  System ID      Dynamic Hostname");
        let mut names = BTreeMap::new();
        es.iter().for_each(|e| names.extend(&e.names));
        names.iter().for_each(|(s, n)| put!(o, "{:<7}{} {:<15}", n.1, Id(*s), n.0));
        let e = es[0];
        let _ = writeln!(o, "     * {} {}", Id(&e.conf.sys), e.hostname);
    }
    o
}

/// Local time with the name of its zone.
fn wall_clock(e: &Engine, at: Option<Ms>) -> String {
    let Some(at) = at else { return "(never)".into() };
    let ms = e.wall + at as i64;
    let secs = ms.div_euclid(1000) as libc::time_t;
    let mut b = [0u8; 64];
    // SAFETY: both functions write only into the buffers given to them.
    let n = unsafe {
        let mut tm: libc::tm = std::mem::zeroed();
        if libc::localtime_r(&secs, &mut tm).is_null() {
            return "???".into();
        }
        libc::strftime(b.as_mut_ptr().cast(), b.len(), c"%Z %a %Y-%m-%d %H:%M:%S".as_ptr(), &tm)
    };
    format!("{}.{:03}", String::from_utf8_lossy(&b[..n]), ms.rem_euclid(1000))
}

fn spf_delay(es: &[&Engine]) -> String {
    let mut o = String::new();
    for e in es {
        let _ = writeln!(o, "vrf    : {}\nArea {}:", e.conf.vrf, e.conf.tag);
        for l in e.each_level() {
            let _ = write!(o, "  Level-{l}:\n    SPF delay status: ");
            match e.timers.get(T::Spf(l)) {
                Some(at) => put!(o, "Pending, due in {} msec", at.saturating_sub(e.now)),
                None => o.push_str("Not scheduled\n"),
            }
            let Some(c) = &e.conf.ietf else {
                o.push_str("    Using legacy backoff algo\n");
                continue;
            };
            let x = &e.lv(l).ietf;
            let (hold, learn) = x.remaining(e.now, c);
            let left = |o: &mut String, t: Option<Ms>| match t {
                Some(t) => put!(o, "{:23}Still runs for {t} msec", ""),
                None => put!(o, "{:23}Inactive", ""),
            };
            let _ = writeln!(o, "    Using draft-ietf-rtgwg-backoff-algo-04\n    Current state:     {}", x.state(e.now, c));
            let _ = writeln!(o, "    Init timer:        {} msec\n    Short timer:       {} msec", c.init, c.short);
            let _ = writeln!(o, "    Long timer:        {} msec\n    Holddown timer:    {} msec", c.long, c.holddown);
            left(&mut o, hold);
            let _ = writeln!(o, "    TimeToLearn timer: {} msec", c.learn);
            left(&mut o, learn);
            let (first, last) = x.events();
            let _ = writeln!(o, "    First event:       {}\n    Last event:        {}", wall_clock(e, first), wall_clock(e, last));
        }
    }
    o
}

// ---- circuits ----

fn kind(k: Kind) -> &'static str {
    match k {
        Kind::Lan => "lan",
        Kind::P2p => "p2p",
        Kind::Loopback => "loopback",
    }
}

/// FRR has an id for each LAN and 0 for the others.
fn circuit_id(c: &Circuit) -> u8 {
    if c.kind == Kind::Lan { c.id } else { 0 }
}

/// Its addresses with their lengths: IPv4, link-local, others.
fn addresses(e: &Engine, c: &Circuit) -> [Vec<String>; 3] {
    let text = |a: &rib_api::InterfaceAddr| format!("{}/{}", a.addr, a.len);
    let local = |a: IpAddr| matches!(a, IpAddr::V6(x) if x.is_unicast_link_local());
    let all = e.links.get(&c.ifindex).map(|l| &l.addrs[..]).unwrap_or_default();
    [
        if c.conf.v4 { c.addrs4.iter().map(text).collect() } else { vec![] },
        if c.conf.v6 { all.iter().filter(|a| local(a.addr)).map(text).collect() } else { vec![] },
        if c.conf.v6 { c.addrs6.iter().filter(|a| !local(a.addr)).map(text).collect() } else { vec![] },
    ]
}

fn interfaces(es: &[&Engine], name: Option<&str>, detail: bool, js: bool) -> String {
    let (mut o, mut areas) = (String::new(), vec![]);
    for e in es.iter().copied() {
        let mut list = vec![];
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        if !detail {
            o.push_str("  Interface   CircId   State    Type     Level\n");
        }
        for c in e.circuits.values() {
            let id = circuit_id(c);
            let mut j = json!({"circuit": id});
            if name.is_none_or(|n| n == c.name) {
                let up = if c.up { "Up" } else { "Down" };
                let hex = format!("0x{id:x}");
                if detail {
                    j["interface"] = circuit(e, c, up, &hex, &mut o);
                } else {
                    let _ = writeln!(o, "  {:<12}{hex:<9}{up:<9}{:<9}{:<9}", c.name, kind(c.kind), level_name(c.level));
                    j["interface"] = json!({"name": c.name, "circuit-id": hex, "state": up, "type": kind(c.kind), "level": level_name(c.level)});
                }
            }
            list.push(j);
        }
        areas.push(json!({"area": e.conf.tag, "circuits": list}));
    }
    if js { pretty(&json!({"areas": areas})) } else { o }
}

fn circuit(e: &Engine, c: &Circuit, up: &str, hex: &str, o: &mut String) -> Value {
    let passive = c.passive || c.kind == Kind::Loopback;
    let _ = writeln!(o, "  Interface: {}, State: {up}, {}, Circuit Id: {hex}", c.name, if passive { "Passive" } else { "Active" });
    let mut j = json!({"name": c.name, "state": up, "is-passive": if passive { "passive" } else { "active" }, "circuit-id": hex,
        "type": kind(c.kind), "level": level_name(c.level)});
    let _ = write!(o, "    Type: {}, Level: {}", kind(c.kind), level_name(c.level));
    if c.kind == Kind::Lan {
        let _ = write!(o, ", SNPA: {}", Mac6(&c.mac));
        j["snpa"] = json!(Mac6(&c.mac).to_string());
    }
    o.push('\n');
    let pad = match c.conf.padding {
        crate::conf::Padding::Always => "yes",
        crate::conf::Padding::Never => "no",
        crate::conf::Padding::Forming => "during-adjacency-formation",
    };
    let mut levels = vec![];
    for l in [L1, L2].into_iter().filter(|l| c.level & l != 0) {
        let (f, dis) = (&c.conf, c.lv[l as usize - 1].is_dis);
        let _ = write!(o, "    Level-{l} Information:\n      Metric: {}", c.metric(l));
        let mut j = json!({"level": level_name(l), "metric": c.metric(l)});
        if passive {
            o.push('\n');
            levels.push(j);
            continue;
        }
        let ups = c.ups(l).count();
        let (hello, mult, csnp, psnp) = (f.hello.at(l), f.multiplier.at(l), f.csnp.at(l), f.psnp.at(l));
        let _ = writeln!(o, ", Active neighbors: {ups}\n      Hello interval: {hello}, Holddown count: {mult}, Padding: {pad}");
        // The name is FRR's.
        let _ = writeln!(o, "      CNSP interval: {csnp}, PSNP interval: {psnp}");
        for (k, v) in [("active-neighbors", json!(ups)), ("hello-interval", json!(hello)), ("holddown", json!({"count": mult, "pad": pad})), ("cnsp-interval", json!(csnp)), ("psnp-interval", json!(psnp))] {
            j[k] = v;
        }
        if c.kind == Kind::Lan {
            let _ = writeln!(o, "      LAN Priority: {}, is {}DIS", f.priority.at(l), if dis { "" } else { "not " });
            j["lan"] = json!({"priority": f.priority.at(l), "is-dis": if dis { "yes" } else { "no" }});
        }
        levels.push(j);
    }
    j["levels"] = json!(levels);
    let names = [("IP Prefix(es)", "ip-prefix", "ip"), ("IPv6 Link-Locals", "ipv6-link-locals", "ipv6"), ("IPv6 Prefixes", "ipv6-prefixes", "ipv6")];
    for ((title, key, sub), list) in names.into_iter().zip(addresses(e, c)) {
        if let Some(last) = list.last() {
            let _ = writeln!(o, "    {title}:");
            list.iter().for_each(|a| put!(o, "      {a}"));
            j[key] = json!({(sub): last});
        }
    }
    o.push('\n');
    j
}

fn ldp_sync(es: &[&Engine], name: Option<&str>) -> String {
    let mut o = String::new();
    let mut found = false;
    for e in es.iter().copied() {
        for c in e.circuits.values().filter(|c| name.is_none_or(|n| n == c.name)) {
            found = true;
            if c.kind == Kind::Loopback {
                continue;
            }
            let _ = writeln!(o, "{:<16}", c.name);
            if !c.up {
                o.push_str("  Interface down\n");
                continue;
            }
            let on = c.conf.ldp_sync.unwrap_or(e.conf.ldp_sync);
            // By interface; the default is that it follows the area.
            let allowed = c.conf.ldp_sync != Some(false);
            let _ = writeln!(o, "  LDP-IGP Synchronization enabled: {}", if allowed { "yes" } else { "no" });
            let _ = writeln!(o, "  holddown timer in seconds: {}", c.conf.ldp_holddown.unwrap_or(e.conf.ldp_holddown));
            let state = match c.ldp_waiting {
                _ if c.kind == Kind::Lan => "Sync not required: non-p2p link",
                _ if !on || c.passive => "Sync not required",
                Some(Some(at)) => {
                    let left = at.saturating_sub(e.now);
                    let _ = writeln!(o, "  Holddown timer is running {}.{:03} remaining", left / 1000, left % 1000);
                    "Holding down until Sync"
                }
                Some(None) => "Sync not achieved",
                None => "Sync achieved",
            };
            let _ = writeln!(o, "  State: {state}");
        }
    }
    if let Some(n) = name.filter(|_| !found) {
        let _ = writeln!(o, "{n:<16}\n  ISIS not enabled");
    }
    o
}

// ---- neighbours ----

fn neighbors(es: &[&Engine], who: Option<&str>, detail: bool, js: bool) -> String {
    let (mut o, mut areas) = (String::new(), vec![]);
    for e in es.iter().copied() {
        let id = match who {
            None => None,
            Some(n) => match e.find_system(n).filter(|s| *s != e.conf.sys) {
                Some(s) => Some(s),
                None => return format!("Invalid system id {n}\n"),
            },
        };
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        if !detail {
            o.push_str(" System Id           Interface   L  State         Holdtime SNPA\n");
        }
        let mut list = vec![];
        for c in e.circuits.values() {
            let mut some = false;
            for ((l, s), a) in c.adjs.iter().filter(|(k, _)| id.is_none_or(|i| i == k.1)) {
                some = true;
                let mut j = json!({"circuit": circuit_id(c)});
                let left = e.timers.get(T::Hold(c.ifindex, *l, *s)).map_or(0, |t| t.saturating_sub(e.now).div_ceil(1000));
                adjacency(e, c, a, *l, left, detail, &mut o, &mut j);
                // FRR has only the last neighbour of each circuit there; that loses the others.
                list.push(j);
            }
            if !some {
                list.push(json!({"circuit": circuit_id(c)}));
            }
        }
        areas.push(json!({"area": e.conf.tag, "circuits": list}));
    }
    if js { pretty(&json!({"areas": areas})) } else { o }
}

#[allow(clippy::too_many_arguments)]
fn adjacency(e: &Engine, c: &Circuit, a: &Adj, l: u8, left: u64, detail: bool, o: &mut String, j: &mut Value) {
    let name = e.name_of(&a.sys);
    let level = if l == 0 { a.levels } else { l };
    let state = match a.state {
        AdjState::Up => "Up",
        AdjState::Initializing => "Initializing",
        AdjState::Down => "Down",
    };
    // There is none on point-to-point links; FRR shows blanks as numbers.
    let mac = if c.kind == Kind::Lan { Mac6(&a.mac).to_string() } else { "2020.2020.2020".into() };
    j["adj"] = json!(name);
    if !detail {
        let _ = writeln!(o, " {name:<20}{:<12}{level:<3}{state:<13} {left:<9}{mac:<10}", c.name);
        for (k, v) in [("interface", json!(c.name)), ("level", json!(level)), ("state", json!(state)), ("expires-in", json!(span(left))), ("snpa", json!(mac))] {
            j[k] = v;
        }
        return;
    }
    let _ = writeln!(o, " {name:<20}\n    Interface: {}, Level: {level}, State: {state}, Expires in {}", c.name, span(left));
    let flap = span(ago(e, a.last_flap));
    let does = level_name(if l == 0 { a.levels } else { a.circuit });
    let speaks = a.says.protos.iter().map(|p| nlpid(*p)).collect::<Vec<_>>().join(", ");
    let _ = writeln!(o, "    Adjacency flaps: {}, Last: {flap} ago\n    Circuit type: {}, Speaks: {speaks}", a.flaps, does);
    let mut i = json!({"name": c.name, "state": state, "adj-flaps": a.flaps, "last-ago": flap, "circuit-type": does, "speaks": speaks});
    if a.mt != [MT_STD] {
        o.push_str("    Topologies:\n");
        let names: Vec<String> = a.mt.iter().map(|m| if *m == 0 { "standard".into() } else { crate::conf::mt_name(*m) }).collect();
        names.iter().for_each(|n| put!(o, "      {n}"));
        i["topologies"] = names.iter().enumerate().map(|(i, n)| (format!("topo-{i}"), json!(n))).collect::<Map<_, _>>().into();
    }
    let _ = write!(o, "    SNPA: {mac}");
    i["snpa"] = json!(mac);
    if c.kind == Kind::Lan {
        let lan = e.show_id(&a.lan_id);
        let role = if a.is_dis { "is DIS" } else if a.dis_changes > 1 { "was DIS" } else { "is not DIS" };
        // That it is not is a change for FRR, too.
        let changes = a.dis_changes.max(1);
        let since = span(ago(e, a.dis_since));
        let _ = writeln!(o, ", LAN id: {lan}\n    LAN Priority: {}, {role}, DIS flaps: {changes}, Last: {since} ago", a.priority);
        i["lan-id"] = json!(match lan.rsplit_once('.') {
            Some((n, pn)) => format!("{n}-{pn}"),
            None => lan,
        });
        i["lan-prio"] = json!(a.priority);
        i["dis-flaps"] = json!({"dis-record": role, "last": changes, "ago": since});
    } else {
        o.push('\n');
    }
    let lists: [(&str, &str, &str, Vec<String>); 4] = [
        ("Area Address(es)", "area-address", "isonet", a.says.areas.iter().map(|x| Area(x).to_string()).collect()),
        ("IPv4 Address(es)", "ipv4-address", "ipv4", a.says.addrs4.iter().map(|x| x.to_string()).collect()),
        ("IPv6 Address(es)", "ipv6-link-local", "ipv6", a.says.addrs6.iter().map(|x| x.to_string()).collect()),
        ("Global IPv6 Address(es)", "ipv6-global", "ipv6", a.says.globals6.iter().map(|x| x.to_string()).collect()),
    ];
    for (title, key, sub, list) in lists {
        if let Some(last) = list.last() {
            let _ = writeln!(o, "    {title}:");
            list.iter().for_each(|x| put!(o, "      {x}"));
            i[key] = json!({(sub): last});
        }
    }
    if c.conf.bfd {
        let _ = writeln!(o, "    BFD is {}", if a.bfd.is_some() { "active, status up" } else { "configured" });
    }
    i["adj-sid"] = json!({});
    let what = if c.kind == Kind::Lan { "LAN Adjacency-SID" } else { "Adjacency-SID" };
    for (k, sid) in a.sids.iter().enumerate().filter_map(|(k, s)| s.map(|s| (k, s))) {
        let (family, backup) = (if k % 2 == 0 { "IPv4" } else { "IPv6" }, if k > 1 { " (backup)" } else { "" });
        let _ = writeln!(o, "    {family} {what}{backup}: {sid}");
        i["adj-sid"] = json!({"nexthop": family, "adj-type": what, "is-backup": backup, "sid": sid});
    }
    o.push('\n');
    j["interface"] = i;
    j["level"] = json!(level);
    j["expires-in"] = json!(span(left));
}

// ---- traffic engineering ----

fn te_routers(es: &[&Engine]) -> String {
    let mut o = String::new();
    for e in es.iter().filter(|e| e.conf.te) {
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        if let Some(a) = e.conf.te_router.or(e.rid) {
            let _ = writeln!(o, "  MPLS-TE IPv4 Router-Address: {a}");
        }
        if let Some(a) = e.conf.te_router6 {
            let _ = writeln!(o, "  MPLS-TE IPv6 Router-Address: {a}");
        }
        if e.conf.te_router.or(e.rid).is_none() && e.conf.te_router6.is_none() {
            o.push_str("  N/A\n");
        }
    }
    o
}

fn te_interfaces(es: &[&Engine], name: Option<&str>) -> String {
    let mut o = String::new();
    let mut found = false;
    for e in es.iter().filter(|e| e.conf.te) {
        if name.is_none() {
            let _ = writeln!(o, "Area {}:", e.conf.tag);
        }
        for c in e.circuits.values().filter(|c| name.is_none_or(|n| n == c.name)) {
            found = true;
            if e.link_attrs(c).is_none() {
                continue;
            }
            let l = e.each_level().find(|l| c.level & l != 0).unwrap_or(L1);
            let _ = writeln!(o, "-- MPLS-TE link parameters for {} --\n{}---------------\n", c.name, te_params(&e.link_subs(c, l, None)));
        }
    }
    match name {
        Some(n) if !found => format!("ISIS is not enabled on circuit {n}\n"),
        _ => o,
    }
}

fn te_database(es: &[&Engine], w: &[&str], js: bool) -> Option<String> {
    let (w, detail) = match w {
        [r @ .., "detail"] if !js => (r, true),
        _ => (w, false),
    };
    let mut o = String::new();
    for e in es.iter().copied() {
        if !e.conf.te {
            let _ = writeln!(o, "MPLS-TE is disabled for Area {}", e.conf.tag);
            continue;
        }
        if !js {
            let _ = writeln!(o, "Area {}:", e.conf.tag);
        }
        let parts: Vec<_> = e.each_level().map(|l| (if l == L1 { "ISIS_L1" } else { "ISIS_L2" }, e.topology(l))).collect();
        let find = |s: &str| {
            let id = if s == "self" { lsp_id(&node(&e.conf.sys, 0), 0) } else { find_lsp(e, s)? };
            Some(ted_api::NodeId::Isis { system: sys(&id), circuit: 0 })
        };
        let q = Request { name: "ISIS", detail, json: js, ..Default::default() };
        match igp::ted::show(&parts, w, &q, find)? {
            Ok(t) => o.push_str(&t),
            Err(t) => return Some(o + &t),
        }
    }
    Some(o)
}

// ---- database ----

/// `name`, `name.00` or `name.00-00`.
fn find_lsp(e: &Engine, s: &str) -> Option<LspId> {
    let hex = |s: &str| u8::from_str_radix(s, 16).ok().filter(|_| s.len() == 2);
    if let Some(n) = e.find_system(s) {
        return Some(lsp_id(&node(&n, 0), 0));
    }
    let (s, frag) = match s.rsplit_once('-') {
        Some((a, b)) if hex(b).is_some() => (a, hex(b)?),
        _ => (s, 0),
    };
    let (s, pn) = s.rsplit_once('.')?;
    Some(lsp_id(&node(&e.find_system(s)?, hex(pn)?), frag))
}

fn database(es: &[&Engine], who: Option<&str>, detail: bool, js: bool) -> String {
    let (mut o, mut areas) = (String::new(), vec![]);
    for e in es.iter().copied() {
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        let mut levels = vec![];
        for l in e.each_level().filter(|l| !e.lv(*l).db.is_empty()) {
            let db = &e.lv(l).db;
            let one = who.map(|w| find_lsp(e, w).filter(|i| db.contains_key(i)));
            let ids: Vec<&LspId> = match &one {
                None => db.keys().collect(),
                Some(Some(i)) => vec![i],
                Some(None) => {
                    levels.push(json!({}));
                    continue;
                }
            };
            let _ = writeln!(o, "IS-IS Level-{l} link-state database:\nLSP ID                  PduLen  SeqNumber   Chksum  Holdtime  ATT/P/OL");
            let lsps: Vec<Value> = ids.iter().map(|i| lsp(e, i, &db[*i], detail, js, &mut o)).collect();
            let mut j = json!({"id": l, "lsps": lsps});
            if who.is_none() {
                let _ = writeln!(o, "    {} LSPs\n", ids.len());
                j["count"] = json!(ids.len());
            }
            levels.push(j);
        }
        areas.push(json!({"area": {"name": e.conf.tag}, "levels": levels}));
    }
    if js { pretty(&json!({"areas": areas})) } else { o }
}

fn lsp(e: &Engine, id: &LspId, x: &Lsp, detail: bool, js: bool, o: &mut String) -> Value {
    let (v, life) = (x.view(), x.lifetime(e.now));
    let name: String = e.name_of(id).chars().take(14).collect();
    let name = format!("{name}.{:02x}-{:02x}", id[6], id[7]);
    let (own, f) = (if x.own { "*" } else { " " }, v.flags());
    let bits = if f == 0 { " none".into() } else { format!("{}/{}/{}", (f & 0x78 != 0) as u8, f >> 7, (f & F_OL != 0) as u8) };
    let age = format!("({})", x.gone_at.map_or(0, |t| t.saturating_sub(e.now) / 1000));
    let life_text = if life == 0 { format!("{age:>7}   ") } else { format!(" {life:>5}    ") };
    let _ = writeln!(o, "{name:<21}{own}  {:>5}   0x{:08x}  0x{:04x}  {life_text}{bits}", x.pdu.len(), v.seq(), v.cksum());
    let (text, more) = if detail { tlvs(v.tlvs()) } else { Default::default() };
    if detail {
        text.lines().for_each(|l| put!(o, "  {l}"));
        o.push('\n');
    }
    if !js {
        return Value::Null;
    }
    let mut j = json!({"lsp": {"id": name, "own": own}, "pduLen": x.pdu.len(), "seqNumber": format!("0x{:08x}", v.seq()), "chksum": format!("0x{:04x}", v.cksum()),
        "holdtime": if life == 0 { json!(age) } else { json!(life) }, "attPOl": bits});
    if x.own {
        j["lsp"]["ownLSP"] = json!(true);
    }
    if let Some(j) = j.as_object_mut() {
        j.extend(more);
    }
    j
}

// ---- paths ----

/// What shortest paths lead to: systems, and prefixes by the kind of TLV they are in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Goal {
    Node(NodeId),
    Net(Prefix),
}

/// FRR's numbers, which it prints with parents and sorts by.
type Class = u8;
const PSEUDO: Class = 1;
const SYSTEM: Class = 3;
const INTERNAL: Class = 6;
const EXTERNAL: Class = 7;
const WIDE: Class = 8;
const INTERNAL6: Class = 9;
const EXTERNAL6: Class = 10;

const CLASSES: [&str; 11] =
    ["", "pseudo_IS", "pseudo_TE-IS", "IS", "TE-IS", "ES", "IP internal", "IP external", "IP TE", "IP6 internal", "IP6 external"];

#[derive(Clone, Debug)]
struct Vertex {
    goal: Goal,
    class: Class,
    cost: u32,
    /// The root's neighbours; themselves next to nothing.
    direct: bool,
    /// Position of the parents among the paths.
    parents: Vec<usize>,
    /// First hops: interface and neighbour.
    hops: Vec<(u32, SysId)>,
}

/// The queue of what is not yet reached for good.
#[derive(Default)]
struct Tent {
    queue: BTreeMap<(u32, Class, usize), Vertex>,
    at: HashMap<(Class, Goal), (u32, Class, usize)>,
    count: usize,
}

impl Tent {
    fn add(&mut self, v: Vertex) {
        let k = (v.class, v.goal);
        if let Some(at) = self.at.get(&k) {
            match self.queue.get_mut(at) {
                Some(o) if at.0 == v.cost => {
                    v.hops.into_iter().for_each(|h| if !o.hops.contains(&h) { o.hops.push(h) });
                    v.parents.into_iter().for_each(|p| if !o.parents.contains(&p) { o.parents.push(p) });
                    return;
                }
                Some(_) if at.0 > v.cost => drop(self.queue.remove(at)),
                _ => return,
            }
        }
        let at = (v.cost, v.class, self.count);
        self.count += 1;
        self.at.insert(k, at);
        self.queue.insert(at, v);
    }
}

/// All paths of a tree in the order in which FRR finds them, starting with the root.
///
/// The routes come from [`crate::spf`], which has no need for paths to each prefix.
fn vertices(e: &Engine, l: u8, t: &Tree) -> Vec<Vertex> {
    let me = node(&e.conf.sys, 0);
    let db = &e.lv(l).db;
    if t.nodes.is_empty() {
        return vec![];
    }
    let fad = e.lv(l).flex.get(&t.algo).map(|f| &f.fad);
    let member = |n: &NodeId| t.algo == 0 || n[6] != 0 || e.lv(l).caps.get(&sys(n)).is_some_and(|c| c.algos.contains(&t.algo));
    let class = |n: &NodeId, narrow: bool| if n[6] != 0 { PSEUDO } else { SYSTEM } + !narrow as Class;
    let frags = |n: &NodeId| db.range(lsp_id(n, 0)..=lsp_id(n, 255)).map(|x| x.1).filter(|x| !x.dead());
    let mut out = vec![Vertex { goal: Goal::Node(me), class: class(&me, e.conf.narrow), cost: 0, direct: false, parents: vec![], hops: vec![] }];
    let mut tent = Tent::default();
    let of_topology = |v: &IpReach| (t.algo == 0 || prefix_sid(v.subs, t.algo).is_some()) && v.mt == t.mt && v.prefix.is_ipv6() == t.v6 && (if v.narrow { e.conf.narrow } else { e.conf.wide });
    let nets = |tent: &mut Tent, n: &NodeId, parent: usize, from: &Vertex| {
        for x in frags(n) {
            for (k, v) in x.view().tlvs() {
                let _ = ip_reach(k, v, |r| {
                    let class = match (r.prefix.is_ipv6(), r.narrow, r.external) {
                        (true, _, x) => INTERNAL6 + x as Class,
                        (_, true, x) => INTERNAL + x as Class,
                        _ => WIDE,
                    };
                    let own = parent == 0;
                    if !of_topology(&r) || (own && matches!(class, EXTERNAL | EXTERNAL6)) {
                        return;
                    }
                    // Our own are all alike, whatever TLV they are in.
                    let (class, cost) = if own { (if t.v6 { INTERNAL6 } else { INTERNAL }, 0) } else { (class, from.cost.saturating_add(r.metric)) };
                    if cost <= MAX_WIDE {
                        tent.add(Vertex { goal: Goal::Net(r.prefix), class, cost, direct: own, parents: vec![parent], hops: from.hops.clone() });
                    }
                });
            }
        }
    };
    let speaks = |n: &NodeId| n[6] != 0 || t.mt != MT_STD || frags(n).next().is_some_and(|x| x.view().tlvs().of(T_PROTO).flatten().any(|p| *p == if t.v6 { NLPID6 } else { NLPID4 }));
    let overloaded = |n: &NodeId| {
        let Some(x) = frags(n).next().map(|x| x.view()) else { return true };
        let ol = |v: &[u8]| v.chunks_exact(2).any(|c| u16::from_be_bytes([c[0], c[1]]) & 0x8fff == 0x8000 | t.mt);
        n[6] == 0 && if t.mt == MT_STD { x.flags() & F_OL != 0 } else { x.tlvs().of(T_MT).any(ol) }
    };
    // FRR shows neighbours even if they have no address of this family.
    let alone = t.spt.order.len() < 2;
    // Its neighbours. On our own LANs we stand for the pseudonode.
    let links = |tent: &mut Tent, n: &NodeId, parent: usize, cost: u32, hops: &dyn Fn(&NodeId) -> Vec<(u32, SysId)>| {
        let mt = if n[6] != 0 { MT_STD } else { t.mt };
        for (k, v) in frags(n).flat_map(|x| x.view().tlvs()) {
            let _ = is_reach(k, v, |r| {
                let styled = if r.narrow { e.conf.narrow } else { e.conf.wide };
                let known = t.index.get(&r.node).is_some_and(|i| t.spt.reached(*i) || alone);
                if r.mt == mt && r.node != me && styled && known && (n[6] != 0 || Engine::link_ok(fad, r.subs)) {
                    let v = Vertex { goal: Goal::Node(r.node), class: class(&r.node, r.narrow), cost: cost.saturating_add(r.metric), direct: parent == 0, parents: vec![parent], hops: hops(&r.node) };
                    tent.add(v);
                }
            });
        }
    };

    let root = out[0].clone();
    nets(&mut tent, &me, 0, &root);
    for c in e.circuits.values().filter(|c| c.active() && c.level & l != 0 && (fad.is_none() || Engine::link_ok(fad, &e.link_subs(c, l, None)))) {
        let cost = e.out_metric(c, l);
        let usable = |a: &&Adj| a.mt.contains(&t.mt) && e.next_hop(c, a, t.v6).is_some();
        if c.kind == Kind::Lan {
            let dis = &c.lv[l as usize - 1].dis;
            links(&mut tent, dis, 0, cost, &|_| vec![]);
            // An adjacency belongs to the first entry about it, whatever its style.
            let mut adjs: Vec<&Adj> = c.ups(l).filter(usable).collect();
            for narrow in [true, false] {
                for (k, v) in frags(dis).flat_map(|x| x.view().tlvs()) {
                    let _ = is_reach(k, v, |r| {
                        if let Some(i) = adjs.iter().position(|a| r.narrow == narrow && r.mt == MT_STD && node(&a.sys, 0) == r.node) {
                            let hops = vec![(c.ifindex, adjs.swap_remove(i).sys)];
                            tent.add(Vertex { goal: Goal::Node(r.node), class: class(&r.node, narrow), cost, direct: true, parents: vec![0], hops });
                        }
                    });
                }
            }
        } else {
            for a in c.ups(l).filter(usable) {
                let n = node(&a.sys, 0);
                tent.add(Vertex { goal: Goal::Node(n), class: class(&n, e.conf.narrow), cost, direct: true, parents: vec![0], hops: vec![(c.ifindex, a.sys)] });
            }
        }
    }
    let to_l2 = t.algo == 0 && l == L1 && !e.conf.att_ignore && !e.l2_up();
    while let Some((_, v)) = tent.queue.pop_first() {
        // It stays in the index: whatever comes later is longer.
        let i = out.len();
        out.push(v.clone());
        let Goal::Node(n) = v.goal else { continue };
        if !speaks(&n) || !member(&n) {
            continue;
        }
        if !overloaded(&n) {
            links(&mut tent, &n, i, v.cost, &|_| v.hops.clone());
        }
        if n[6] == 0 {
            nets(&mut tent, &n, i, &v);
            if to_l2 && frags(&n).next().is_some_and(|x| x.view().flags() & F_ATT != 0) {
                let (any, class) = if t.v6 { (Prefix::v6(0, 0), INTERNAL6) } else { (Prefix::v4(0, 0), INTERNAL) };
                tent.add(Vertex { goal: Goal::Net(any), class, cost: v.cost, direct: false, parents: vec![i], hops: v.hops.clone() });
            }
        }
    }
    out
}

fn paths(es: &[&Engine], w: &[&str], routes: bool, js: bool) -> Option<String> {
    let mut levels = L12;
    let (mut sids, mut backup, mut algos) = (false, false, vec![0]);
    let mut w = w;
    while let [x, r @ ..] = w {
        w = r;
        match *x {
            "level-1" => levels = L1,
            "level-2" => levels = L2,
            "prefix-sid" if routes => sids = true,
            "backup" if routes => backup = true,
            "algorithm" => {
                algos = (128..=255).collect();
                if let [n, r @ ..] = r {
                    algos = vec![n.parse().ok().filter(|n| *n >= 128)?];
                    w = r;
                }
            }
            _ => return None,
        }
    }
    let (mut o, mut all) = (String::new(), vec![]);
    for (e, algo) in es.iter().flat_map(|e| algos.iter().map(move |a| (*e, *a))) {
        if algo != 0 && !e.conf.flex.contains_key(&algo) {
            continue;
        }
        let mut j = json!({"area": e.conf.tag, "algorithm": algo});
        let _ = writeln!(o, "Area {}:{}", e.conf.tag, if algo == 0 { String::new() } else { format!(" Algorithm {algo}") });
        for l in [L1, L2].into_iter().filter(|l| levels & l != 0) {
            let mut lj = json!({"area": e.conf.tag});
            for t in if algo == 0 { &e.lv(l).trees[..] } else { e.lv(l).flex.get(&algo).map_or(&[][..], |f| &f.trees) } {
                let vs = vertices(e, l, t);
                let ip = if t.v6 { "ipv6" } else { "ipv4" };
                if !vs.is_empty() {
                    let _ = writeln!(o, "IS-IS paths to level-{l} routers that speak IP{}", if t.v6 { "v6" } else { "" });
                    let rows = path_rows(e, &vs);
                    let _ = writeln!(o, "{}\n", table(&rows));
                    lj[format!("{ip}-paths")] = rows_json(&rows, &["vertex", "type", "metric", "nextHop", "interface", "parent"]);
                }
                if routes {
                    let _ = writeln!(o, "IS-IS {} IPv{} routing table:\n", level_name(l), if t.v6 { 6 } else { 4 });
                    let rows = if backup { backup_rows(e, l, t, sids, js) } else { route_rows(e, l, t, &vs, sids, js) };
                    if rows.len() > 1 {
                        let _ = writeln!(o, "{}", table(&rows));
                    }
                    let keys: &[&str] =
                        if sids { &["prefix", "metric", "interface", "nextHop", "segmentIdentifier", "labelOperation", "Algorithm"] } else { &["prefix", "metric", "interface", "nextHop", "label(s)"] };
                    lj[ip] = rows_json(&rows, keys);
                }
            }
            if l == L2 && e.conf.fabric && !routes {
                o.push_str("IS-IS paths to level-2 routers with hop-by-hop metric\n");
                let rows = hop_rows(e);
                let _ = writeln!(o, "{}\n", table(&rows));
                lj["fabricd-paths"] = rows_json(&rows, &["vertex", "type", "metric", "nextHop", "interface", "parent"]);
            }
            j[format!("level-{l}")] = lj;
        }
        if !routes {
            o.push('\n');
        }
        j["vrf_id"] = json!(e.vrf.0);
        all.push(j);
    }
    Some(if js { pretty(&json!(all)) } else { o })
}

/// By the number of routers on the way, for flooding in a fabric.
fn hop_rows(e: &Engine) -> Vec<Vec<String>> {
    let mut rows = vec![row(["Vertex", "Type", "Metric", "Next-Hop", "Interface", "Parent"])];
    let links = e.fabric_links();
    let mut all: Vec<_> = e.fabric.hops.iter().collect();
    all.sort_by_key(|x| (x.1 .0, x.0));
    for (s, (dist, first)) in &all {
        if *dist == 0 {
            rows.push(row([&e.name_of(&s[..]), "", "", "", "", ""]));
            continue;
        }
        let first: Vec<&SysId> = first.iter().collect();
        let parents: Vec<&SysId> = all.iter().filter(|(p, (d, _))| d + 1 == *dist && links.get(*p).is_some_and(|l| l.contains(*s))).map(|x| x.0).collect();
        for i in 0..first.len().max(parents.len()) {
            let via = |s: &SysId| e.circuits.values().find(|c| c.ups(L2).any(|a| a.sys == *s)).map_or("-", |c| &c.name);
            let head = if i == 0 { [e.name_of(&s[..]), CLASSES[4].into(), dist.to_string()] } else { Default::default() };
            let hop = first.get(i).map_or(Default::default(), |f| [e.name_of(&f[..]), via(f).to_string()]);
            let parent = parents.get(i).map_or(String::new(), |p| format!("{}(4)", e.name_of(&p[..])));
            rows.push(head.into_iter().chain(hop).chain([parent]).collect());
        }
    }
    rows
}

/// `show openfabric flooding`
fn flooding(es: &[&Engine], who: Option<&str>) -> String {
    let mut o = String::new();
    for e in es {
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        let one = who.map(|w| find_lsp(e, w));
        for id in e.lv(L2).db.keys().filter(|k| one.is_none_or(|w| w == Some(**k))) {
            let _ = writeln!(o, "Flooding information for {}", e.show_id(id));
            let Some(f) = e.fabric.log.get(id) else {
                o.push_str("    Never received.\n");
                continue;
            };
            let _ = writeln!(o, "    Last received on: {} ({} ago)", f.from.as_deref().unwrap_or("(null)"), clock(e, f.at));
            if f.scoped {
                o.push_str("    Received as circuit-scoped LSP, so not flooded.\n");
            } else {
                for (what, l) in [("RF", &f.normal), ("DNR", &f.quiet)] {
                    let _ = writeln!(o, "    {what}:");
                    l.iter().for_each(|s| put!(o, "        {}", e.name_of(&s[..])));
                }
            }
            if who.is_none() {
                o.push('\n');
            }
        }
    }
    o
}

fn rows_json(rows: &[Vec<String>], keys: &[&str]) -> Value {
    let one = |r: &Vec<String>| {
        let cell = |(k, c): (&&str, &String)| {
            let number = matches!(*k, "metric" | "segmentIdentifier" | "Algorithm");
            (k.to_string(), if number { json!(c.parse::<u32>().unwrap_or(0)) } else { json!(c) })
        };
        Value::Object(keys.iter().zip(r).map(cell).collect())
    };
    rows[1..].iter().map(one).collect()
}

fn row<const N: usize>(cells: [&str; N]) -> Vec<String> {
    cells.map(str::to_string).to_vec()
}

fn interface(e: &Engine, i: u32) -> &str {
    e.circuits.get(&i).map_or("-", |c| &c.name)
}

fn path_rows(e: &Engine, vs: &[Vertex]) -> Vec<Vec<String>> {
    let name = |v: &Vertex| match v.goal {
        Goal::Node(n) => e.name_of(&n),
        Goal::Net(p) => p.to_string(),
    };
    let mut rows = vec![row(["Vertex", "Type", "Metric", "Next-Hop", "Interface", "Parent"])];
    for v in vs {
        if matches!(v.goal, Goal::Node(n) if sys(&n) == e.conf.sys) {
            rows.push(row([&name(v), "", "", "", "", ""]));
            continue;
        }
        let parent = |i: usize| format!("{}({})", name(&vs[i]), vs[i].class);
        // What there is less of repeats its last one, or stays empty.
        let mut last = [String::new(), String::new(), String::new()];
        for i in 0..v.hops.len().max(v.parents.len()) {
            if let Some((i, s)) = v.hops.get(i) {
                (last[0], last[1]) = (e.name_of(s), interface(e, *i).to_string());
            }
            if let Some(p) = v.parents.get(i) {
                if v.hops.len() <= i {
                    (last[0], last[1]) = Default::default();
                }
                last[2] = parent(*p);
            }
            let head = if i == 0 { [name(v), CLASSES[v.class as usize].to_string(), v.cost.to_string()] } else { Default::default() };
            rows.push(head.into_iter().chain(last.clone()).collect());
        }
    }
    rows
}

fn route_head(sids: bool) -> Vec<String> {
    let mut v = row(["Prefix", "Metric", "Interface", "Nexthop"]);
    v.extend(if sids { row(["SID", "Label Op.", "Algo"]) } else { row(["Label(s)"]) });
    v
}

fn backup_rows(e: &Engine, l: u8, t: &Tree, sids: bool, js: bool) -> Vec<Vec<String>> {
    let mut rows = vec![route_head(sids)];
    let routes = if t.algo == 0 { Some(&e.lv(l).routes) } else { e.lv(l).flex.get(&t.algo).map(|f| &f.routes) };
    for (p, b) in &t.backup.routes {
        let sid = routes.and_then(|r| r.get(p)?.sid).filter(|_| e.sr_on());
        for (i, w) in b.ways.iter().enumerate() {
            let head = if i == 0 || js { [p.to_string(), b.cost.to_string()] } else { Default::default() };
            let labels = if sids {
                vec![sid.map_or("-".into(), |s| s.value.to_string()), sid.map_or("-".into(), |s| operation(e.in_label(&s, false), w.inner)), t.algo.to_string()]
            } else {
                let all: Vec<String> = w.stack(false).iter().flat_map(|s| s.as_slice()).map(|l| label(*l)).collect();
                vec![if !all.is_empty() { all.join("/") } else { w.inner.map_or("-".into(), label) }]
            };
            rows.push(head.into_iter().chain([interface(e, w.nh.ifindex).into(), w.nh.gw.to_string()]).chain(labels).collect());
        }
    }
    rows
}

fn protected(es: &[&Engine], levels: u8) -> String {
    let mut o = String::new();
    for e in es {
        put!(o, "Area {}:", e.conf.tag);
        for (l, v6) in [L1, L2].into_iter().filter(|l| levels & l != 0).flat_map(|l| [(l, false), (l, true)]) {
            if !families(e)[v6 as usize] || e.conf.is_type & l == 0 {
                continue;
            }
            put!(o, " IS-IS {} IPv{} Fast ReRoute summary:\n", level_name(l), if v6 { 6 } else { 4 });
            let n = crate::lfa::numbers(e, l, v6);
            let mut rows = vec![row(["Protection \\ Priority", "Critical", "High    ", "Medium  ", "Low     ", "Total"])];
            let mut add = |what: &str, v: [u32; 4]| {
                rows.push([what.to_string()].into_iter().chain(v.iter().chain([&v.iter().sum()]).map(|x| x.to_string())).collect());
            };
            for (what, v) in ["Classic LFA", "Remote LFA", "Topology Independent LFA", "ECMP"].into_iter().zip(n) {
                add(what, v);
            }
            let open: [u32; 4] = std::array::from_fn(|i| n[4][i].saturating_sub(n[..4].iter().map(|v| v[i]).sum()));
            add("Unprotected", open);
            let share = |open: u32, all: u32| if all == 0 { 0.0 } else { (all - open) as f64 * 100.0 / all as f64 };
            let cells = (0..4).map(|i| share(open[i], n[4][i])).chain([share(open.iter().sum(), n[4].iter().sum())]).map(|x| format!("{x:.2}%"));
            rows.push(["Protection coverage".to_string()].into_iter().chain(cells).collect());
            put!(o, "{}", table(&rows));
        }
    }
    o
}

fn route_rows(e: &Engine, l: u8, t: &Tree, vs: &[Vertex], sids: bool, js: bool) -> Vec<Vec<String>> {
    let mut rows = vec![route_head(sids)];
    let mut table: BTreeMap<Prefix, &Vertex> = BTreeMap::new();
    let wide: BTreeSet<Prefix> = vs.iter().filter(|v| v.class == WIDE).filter_map(|v| if let Goal::Net(p) = v.goal { Some(p) } else { None }).collect();
    for v in vs {
        if let Goal::Net(p) = v.goal {
            if (v.direct || !v.hops.is_empty()) && !(matches!(v.class, INTERNAL | EXTERNAL) && wide.contains(&p)) {
                table.insert(p, v);
            }
        }
    }
    let routes = if t.algo == 0 { Some(&e.lv(l).routes) } else { e.lv(l).flex.get(&t.algo).map(|f| &f.routes) };
    for (p, v) in table {
        let route = routes.and_then(|r| r.get(&p));
        let sid = route.and_then(|r| r.sid).filter(|_| e.sr_on());
        let gw = |(i, s): &(u32, SysId)| {
            let c = e.circuits.get(i)?;
            let a = c.adjs.values().find(|a| a.sys == *s && a.up())?;
            let gw = e.next_hop(c, a, p.is_ipv6())?;
            let out = route.and_then(|r| e.hop_label(l, &p, r, &crate::spf::Nh { ifindex: *i, gw, sys: *s }));
            Some((c.name.clone(), gw.to_string(), out))
        };
        let mut hops: Vec<(String, String, Option<u32>)> = v.hops.iter().filter_map(gw).collect();
        let none = hops.is_empty();
        if none {
            hops.push(("-".into(), "-".into(), Some(Labels::IMPLICIT_NULL)));
        }
        for (i, (dev, gw, out)) in hops.into_iter().enumerate() {
            let head = if i == 0 || js { [p.to_string(), v.cost.to_string()] } else { Default::default() };
            let algo = if none { String::new() } else { t.algo.to_string() };
            let labels = match (sids, sid) {
                (true, Some(s)) => vec![s.value.to_string(), operation(e.in_label(&s, none), out), algo],
                (true, None) => vec!["-".into(), "-".into(), algo],
                (false, Some(_)) if !none => vec![out.map_or("-".into(), label)],
                (false, _) => vec!["-".into()],
            };
            rows.push(head.into_iter().chain([dev, gw]).chain(labels).collect());
        }
        if !sids || t.algo != 0 {
            continue;
        }
        for (algo, f) in &e.lv(l).flex {
            let Some((r, s)) = f.routes.get(&p).and_then(|r| Some((r, r.sid?))) else { continue };
            for n in r.nhs.iter() {
                let head = if js { [p.to_string(), v.cost.to_string()] } else { Default::default() };
                let op = operation(e.in_label(&s, false), e.hop_label(l, &p, r, n));
                let dev = interface(e, n.ifindex).to_string();
                rows.push(head.into_iter().chain([dev, n.gw.to_string(), s.value.to_string(), op, algo.to_string()]).collect());
            }
        }
    }
    rows
}

/// A label by its name, if it has one.
fn label(l: u32) -> String {
    match l {
        0 => "IPv4 Explicit Null".into(),
        1 => "Router Alert".into(),
        2 => "IPv6 Explicit Null".into(),
        3 => "implicit-null".into(),
        l => l.to_string(),
    }
}

// ---- segment routing ----

fn sr_nodes(es: &[&Engine], algos: &[u8]) -> String {
    let mut o = String::new();
    for e in es {
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        if !e.sr_on() {
            o.push_str(" Segment Routing is disabled\n");
            continue;
        }
        for (l, algo) in [L1, L2].into_iter().flat_map(|l| algos.iter().map(move |a| (l, a))) {
            let mut rows = vec![row(["System ID", "SRGB", "SRLB", "Algorithm", "MSD"])];
            for (s, c) in e.lv(l).caps.iter().filter(|c| c.1.algos.contains(algo)) {
                let range = |b: Option<crate::sr::Block>| {
                    let b = b.unwrap_or_default();
                    format!("{} - {}", b.base, (b.base + b.size).wrapping_sub(1))
                };
                let name = if *algo == 0 { "SPF".into() } else { format!("Flex-Algo {algo}") };
                rows.push(row([&Id(s).to_string(), &range(c.srgb), &range(c.srlb), &name, &c.msd.to_string()]));
            }
            if rows.len() > 1 {
                let _ = writeln!(o, " IS-IS {} SR-Nodes:\n\n{}", level_name(l), table(&rows));
            }
        }
    }
    o
}

fn srv6_nodes(es: &[&Engine]) -> String {
    let mut o = String::new();
    for e in es {
        let _ = writeln!(o, "Area {}:", e.conf.tag);
        if e.conf.srv6.is_none() {
            o.push_str(" SRv6 is disabled\n");
            continue;
        }
        for l in [L1, L2] {
            let mut rows = vec![row(["System ID", "Algorithm", "SRH Max SL", "SRH Max End Pop", "SRH Max H.encaps", "SRH Max End D"])];
            for (s, c) in &e.lv(l).caps {
                let algo = if c.algos.first() == Some(&1) { "S-SPF" } else { "SPF" };
                rows.push(row([&Id(s).to_string(), algo, &c.srv6[0].to_string(), &c.srv6[1].to_string(), &c.srv6[2].to_string(), &c.srv6[3].to_string()]));
            }
            let _ = writeln!(o, " IS-IS {} SRv6-Nodes:\n", level_name(l));
            if rows.len() > 1 {
                let _ = writeln!(o, "{}", table(&rows));
            }
        }
    }
    o
}

fn flex_algos(es: &[&Engine], only: Option<u8>) -> String {
    let mut o = String::new();
    for e in es {
        for (a, c) in e.conf.flex.iter().filter(|f| only.is_none_or(|a| a == *f.0)) {
            let _ = writeln!(o, "Area {}: Algorithm {a}\n", e.conf.tag);
            let planes: String = [(c.mpls, " SR-MPLS"), (c.srv6, " SRv6"), (c.ip, " IP")].iter().filter(|p| p.0).map(|p| p.1).collect();
            let _ = writeln!(o, " Enabled Data-Planes:{}\n", if planes.is_empty() { " None" } else { &planes });
            if planes.is_empty() {
                continue;
            }
            o.push_str(" Elected and running Flexible-Algorithm Definition:\n");
            let Some((s, f)) = e.levels.iter().find_map(|l| l.fads.get(a)) else {
                o.push_str("  Source: Not found\n\n");
                continue;
            };
            let yes = |b: bool| if b { "enabled" } else { "disabled" };
            let _ = writeln!(o, "  Source: {}\n  Priority: {}", Id(s), f.priority);
            let _ = writeln!(o, "  Equal to local: {}", if *f == e.definition(*a, c) { "yes" } else { "no" });
            let _ = writeln!(o, "  Local state: {}", if f.supported() { "enabled" } else { "disabled (unsupported definition)" });
            let _ = writeln!(o, "  Calculation type: {}", if f.calc == 0 { "spf".into() } else { f.calc.to_string() });
            let _ = writeln!(o, "  Metric type: {}", ["igp", "delay", "te"].get(f.metric as usize).copied().unwrap_or("unknown"));
            let _ = writeln!(o, "  Prefix-metric: {}", yes(f.flags & 0x80 != 0));
            if f.flags & 0x7f != 0 {
                let _ = writeln!(o, "  Flags: 0x{:x}", f.flags);
            }
            let _ = writeln!(o, "  Exclude SRLG: {}", yes(f.exclude_srlg));
            for (what, g) in [("Exclude-any", &f.exclude_any), ("Include-all", &f.include_all), ("Include-any", &f.include_any)] {
                let head = format!("  {what} admin-group: ");
                if g.iter().all(|w| *w == 0) {
                    let _ = writeln!(o, "{head}not-set");
                } else {
                    let _ = writeln!(o, "{head}{}", crate::lsptext::group(g, head.len()));
                    let _ = writeln!(o, "            Bit positions: {}", crate::lsptext::bits(g, head.len()));
                }
            }
            if f.unknown {
                o.push_str("  Unsupported sub-TLV: Present (see logs)");
            }
            o.push('\n');
        }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spans() {
        assert_eq!([0, 3, 60, 3723, 90_000, 700_000].map(span), ["-", "3s", "1m", "1h2m3s", "1d1h", "1w1d2h26m40s"]);
    }

    #[test]
    fn tables() {
        let t = table(&[row(["Prefix", "Metric"]), row(["10.0.0.0/8", "1"])]);
        assert_eq!(t, " Prefix      Metric  \n --------------------\n 10.0.0.0/8  1       \n");
    }
}
