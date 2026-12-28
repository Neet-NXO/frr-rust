//! Operational commands, with the output of FRR 10.7.1.
//!
//! The engine is only read. Text and JSON are made side by side from the same
//! values, by functions that show one VRF.

mod gm;
mod interface;
mod msdp;
mod rp;
mod tree;

use crate::engine::*;
use crate::io::{IoRef, Kern};
use crate::run::{Pim, Vrf};
use module_api::CmdError;
use serde_json::{Map, Value};
use std::cell::RefCell;
use std::collections::HashMap;
use std::fmt::{Display, Write};
use std::net::IpAddr;
use std::rc::Rc;

type Obj = Map<String, Value>;
/// What the kernel had counted when the counters were cleared, by source and group.
pub type Cleared = HashMap<(IpAddr, IpAddr), Counters>;

/// Of these, one is filled in.
struct Out {
    json: Option<Obj>,
    text: String,
}

/// One VRF.
struct View<'a> {
    v6: bool,
    name: &'a str,
    e: &'a Engine,
    kern: Option<Rc<RefCell<Kern>>>,
    cleared: &'a Cleared,
}

type Show = fn(&View, &[&str], &mut Out);

macro_rules! out {
    ($o:expr, $($a:tt)*) => { let _ = writeln!($o.text, $($a)*); };
}
use out;

/// A table with columns as wide as they have to be, as FRR prints them.
struct Table(Vec<Vec<String>>);

impl Table {
    fn new(header: &str) -> Table {
        Table(vec![header.split('|').map(String::from).collect()])
    }
    fn row(&mut self, cells: &[&dyn Display]) {
        self.0.push(cells.iter().map(|c| c.to_string()).collect());
    }
    fn end(self, o: &mut Out) {
        let width: Vec<usize> = (0..self.0[0].len()).map(|i| self.0.iter().map(|r| r[i].len()).max().unwrap_or(0) + 2).collect();
        for r in &self.0 {
            o.text.push(' ');
            for (c, w) in r.iter().zip(&width) {
                let _ = write!(o.text, "{c:w$}");
            }
            o.text.push('\n');
        }
        o.text.push('\n');
    }
}

/// The object under a key, made if necessary.
fn at<'a>(o: &'a mut Obj, key: &str) -> &'a mut Obj {
    let v = o.entry(key).or_insert_with(|| Value::Object(Obj::new()));
    v.as_object_mut().expect("only objects are under such keys")
}
fn obj(v: Value) -> Obj {
    match v {
        Value::Object(o) => o,
        _ => Obj::new(),
    }
}

/// `*` for an unspecified address.
fn star(a: IpAddr) -> String {
    if a.is_unspecified() { "*".into() } else { a.to_string() }
}
fn source(s: Option<IpAddr>) -> String {
    s.map_or("*".into(), |s| s.to_string())
}

fn hhmmss(seconds: u64) -> String {
    format!("{:02}:{:02}:{:02}", seconds / 3600, seconds / 60 % 60, seconds % 60)
}
fn mmss(seconds: u64) -> String {
    format!("{:02}:{:02}", seconds / 60, seconds % 60)
}
fn yes(b: bool) -> &'static str {
    if b { "yes" } else { "no" }
}

/// An interface that is configured for multicast routing, whether it is up or not.
struct If<'a> {
    name: &'a str,
    link: Option<&'a Link>,
    vif: Option<&'a Vif>,
    /// The kernel's interface for Registers.
    reg: bool,
}

impl If<'_> {
    fn up(&self) -> bool {
        self.reg || self.link.is_some_and(|l| l.up)
    }
    fn index(&self) -> u32 {
        self.link.map_or(0, |l| l.ifindex)
    }
    fn number(&self) -> i32 {
        if self.reg { 0 } else { self.vif.map_or(-1, |v| v.vif as i32) }
    }
}

/// Names that differ only in a number are ordered by it.
fn by_name(a: &str, b: &str) -> std::cmp::Ordering {
    let split = |s: &str| {
        let n = s.trim_end_matches(|c: char| c.is_ascii_digit()).len();
        (s[..n].to_string(), s[n..].parse::<u64>().ok())
    };
    split(a).cmp(&split(b)).then(a.cmp(b))
}

impl<'a> View<'a> {
    fn ago(&self, t: Ms) -> String {
        hhmmss(self.e.now.saturating_sub(t) / 1000)
    }
    /// 0: never.
    fn since(&self, t: Ms) -> String {
        if t == 0 || t == Ms::MAX { "--:--:--".into() } else { self.ago(t) }
    }
    fn left(&self, t: Ms) -> String {
        if t == 0 || t == Ms::MAX { "--:--:--".into() } else { hhmmss(t.saturating_sub(self.e.now) / 1000) }
    }
    fn left_short(&self, t: Ms) -> String {
        if t == 0 || t == Ms::MAX { "--:--".into() } else { mmss(t.saturating_sub(self.e.now) / 1000) }
    }
    fn left_seconds(&self, t: Ms) -> u64 {
        t.saturating_sub(self.e.now) / 1000
    }

    /// All interfaces, by name.
    fn ifs(&self) -> Vec<If<'a>> {
        let e = self.e;
        let mut l: Vec<If<'a>> = e.if_conf.iter().filter(|c| c.1.pim || c.1.gm).filter_map(|(n, _)| {
            let link = e.links.values().find(|l| l.name == *n)?;
            Some(If { name: n, link: Some(link), vif: e.vif_by_index(link.ifindex), reg: false })
        }).collect();
        if e.active().next().is_some() {
            l.push(If { name: e.vif_name(REG_VIF), link: e.reg_link(), vif: None, reg: true });
        }
        l.sort_by(|a, b| by_name(a.name, b.name));
        l
    }
    /// The same with those that run only.
    fn vifs(&self) -> Vec<&'a Vif> {
        self.ifs().into_iter().filter_map(|i| i.vif).collect()
    }

    fn if_json(&self, i: &If) -> Obj {
        let mut o = obj(serde_json::json!({
            "name": i.name,
            "state": if i.up() { "up" } else { "down" },
            "address": i.vif.map_or(self.e.any(), |v| v.addr),
            "index": i.index(),
        }));
        let l = i.link;
        for (k, on) in [
            ("flagMulticast", l.is_some_and(|l| l.multicast)),
            ("flagBroadcast", l.is_some_and(|l| !l.loopback && !l.pointopoint) && !i.reg),
            ("lanDelayEnabled", i.vif.is_none_or(|v| v.neighbors.values().all(|n| n.hello.lan_delay.is_some()))),
        ] {
            if on {
                o.insert(k.into(), true.into());
            }
        }
        o
    }
    fn vif_json(&self, v: &Vif) -> Obj {
        self.if_json(&If { name: &v.link.name, link: Some(&v.link), vif: Some(v), reg: false })
    }

    fn count(&self, s: Option<IpAddr>, g: IpAddr) -> Counters {
        let s = s.unwrap_or(self.e.any());
        let mut c = self.kern.as_ref().and_then(|k| IoRef(k.clone()).mfc_count(s, g)).unwrap_or_default();
        if let Some(b) = self.cleared.get(&(s, g)) {
            c.packets = c.packets.saturating_sub(b.packets);
            c.bytes = c.bytes.saturating_sub(b.bytes);
            c.wrong_if = c.wrong_if.saturating_sub(b.wrong_if);
        }
        c
    }
}

/// `[SOURCE] [GROUP]`: with one address, either may match.
fn wanted(args: &[&str], s: Option<IpAddr>, g: IpAddr) -> bool {
    let is = |a: &str, x: Option<IpAddr>| x.is_some_and(|x| a.parse() == Ok(x));
    match args {
        [] => true,
        [a] => is(a, s) || is(a, Some(g)),
        [a, b, ..] => is(a, s) && is(b, Some(g)),
    }
}

/// For a VRF without multicast routing.
struct Nothing;
impl Io for Nothing {
    fn send(&mut self, _: SendTo, _: &[u8]) {}
    fn vif_add(&mut self, _: u8, _: u32) -> Result<(), String> {
        Ok(())
    }
    fn vif_del(&mut self, _: u8, _: u32) {}
    fn mfc_set(&mut self, _: IpAddr, _: IpAddr, _: u8, _: VifSet) -> Result<(), String> {
        Ok(())
    }
    fn mfc_del(&mut self, _: IpAddr, _: IpAddr) {}
    fn mfc_count(&mut self, _: IpAddr, _: IpAddr) -> Option<Counters> {
        None
    }
    fn track(&mut self, _: IpAddr, _: bool) {}
    fn host_join(&mut self, _: u32, _: IpAddr, _: Option<IpAddr>, _: bool) -> Result<(), String> {
        Ok(())
    }
    fn send_autorp(&mut self, _: u32, _: IpAddr, _: IpAddr, _: u8, _: &[u8]) {}
}

/// How results of several VRFs are told apart.
#[derive(PartialEq)]
enum Style {
    /// JSON has the VRF names on top if all are asked for.
    Usual,
    /// Always, as FRR's MLD commands do. Text never names the VRF.
    Mld,
    /// The same for all VRFs.
    Global,
}

impl<const V6: bool> Pim<V6> {
    pub fn exec(&mut self, line: &str) -> Result<String, CmdError> {
        let mut w: Vec<&str> = line.split_whitespace().collect();
        let json = w.last() == Some(&"json");
        if json {
            w.pop();
        }
        let mut vrf = "default";
        if let Some(i) = w.iter().position(|x| *x == "vrf").filter(|i| i + 1 < w.len()) {
            vrf = w[i + 1];
            w.drain(i..i + 2);
        }
        let names: Vec<String> = match vrf {
            "all" => std::iter::once("default".into()).chain(self.ifaces.vrfs.values().map(|v| v.name.clone()).filter(|n| n != "default")).collect(),
            n if self.ifaces.vrf(n).is_some() => vec![n.into()],
            n => return Err(CmdError::Failed(format!("Vrf specified: {n} does not exist"))),
        };
        let (ip, gm) = if V6 { ("ipv6", "mld") } else { ("ip", "igmp") };
        match w[..] {
            ["show", "debugging", ..] => {
                let c = self.conf.debug.config(V6);
                Ok(format!("PIM{} debugging status\n{c}", if V6 { "v6" } else { "" }))
            }
            ["show", x, ref rest @ ..] if x == ip => {
                let (f, args, style) = find(V6, gm, rest).ok_or(CmdError::Unknown)?;
                self.show(f, args, style, &names, vrf == "all", json)
            }
            ["clear", x, ref rest @ ..] if x == ip => {
                for n in &names {
                    if let Some(v) = self.vrfs.get_mut(n) {
                        clear(v, gm, rest)?;
                    }
                }
                // Not known at all?
                if names.iter().all(|n| !self.vrfs.contains_key(n)) && rest.is_empty() {
                    return Err(CmdError::Unknown);
                }
                Ok(String::new())
            }

            ["test", "pim", "keepalive-reset", s, g] if !V6 => {
                let (s, g) = (address(s)?, address(g)?);
                let found = self.vrfs.get_mut(vrf).filter(|v| v.e.find(s, g).is_some());
                let v = found.ok_or_else(|| CmdError::Failed(format!("Unable to find a pim upstream for ({s},{g})")))?;
                v.e.keep_alive_reset(s, g);
                Ok(format!("Setting ({s},{g}) to current keep alive time: {}\n", v.e.conf.keep_alive))
            }
            _ => Err(CmdError::Unknown),
        }
    }

    fn show(&self, f: Show, args: &[&str], style: Style, names: &[String], all: bool, json: bool) -> Result<String, CmdError> {
        let nested = json && (all && style != Style::Global || style == Style::Mld);
        let mut top = Obj::new();
        let mut text = String::new();
        let none = Cleared::new();
        for n in names {
            let mut blank = None;
            let (e, kern, cleared) = match self.vrfs.get(n) {
                Some(v) => (&v.e, Some(v.kern.clone()), &v.cleared),
                None => {
                    let e = blank.insert(Engine::new(V6, 1, Box::new(Nothing), Box::new(NoFilters)));
                    e.now = self.ms(std::time::Instant::now());
                    e.conf = self.conf.effective(n);
                    (&*e, None, &none)
                }
            };
            let mut o = Out { json: json.then(Obj::new), text: String::new() };
            if all && !json && style == Style::Usual {
                out!(o, "VRF: {n}");
            }
            f(&View { v6: V6, name: n, e, kern, cleared }, args, &mut o);
            text += &o.text;
            match o.json {
                Some(j) if nested => drop(top.insert(n.clone(), j.into())),
                Some(j) => top = j,
                None => {}
            }
            if style == Style::Global {
                break;
            }
        }
        Ok(if json { pretty(&Value::Object(top)) + "\n" } else { text })
    }
}

/// Like json-c, which FRR uses: no space after a colon.
fn pretty(v: &Value) -> String {
    fn put(v: &Value, indent: usize, o: &mut String) {
        let mut list = |items: Vec<(Option<&String>, &Value)>, open: char, close: char| {
            if items.is_empty() {
                o.extend([open, close]);
                return;
            }
            o.push(open);
            for (i, (k, v)) in items.iter().enumerate() {
                o.push_str(if i == 0 { "\n" } else { ",\n" });
                o.extend(std::iter::repeat_n(' ', indent + 2));
                if let Some(k) = k {
                    let _ = write!(o, "{}:", Value::from(k.as_str()));
                }
                put(v, indent + 2, o);
            }
            o.push('\n');
            o.extend(std::iter::repeat_n(' ', indent));
            o.push(close);
        };
        match v {
            Value::Object(m) => list(m.iter().map(|(k, v)| (Some(k), v)).collect(), '{', '}'),
            Value::Array(l) => list(l.iter().map(|v| (None, v)).collect(), '[', ']'),
            v => {
                let _ = write!(o, "{v}");
            }
        }
    }
    let mut s = String::new();
    put(v, 0, &mut s);
    s
}

/// The function for the words after `show ip`, and what is left for it.
fn find<'a, 'b>(v6: bool, gm: &str, w: &'a [&'b str]) -> Option<(Show, &'a [&'b str], Style)> {
    use Style::*;
    let last = w.get(2..).unwrap_or_default();
    let usual = |f: Show| Some((f, last, Usual));
    match w {
        [g, what, ..] if *g == gm && v6 => {
            let f: Show = match *what {
                "groups" => return usual(gm::mld_groups),
                "interface" => gm::mld_interface,
                "joins" => gm::mld_joins,
                "statistics" => gm::mld_statistics,
                _ => return None,
            };
            Some((f, last, Mld))
        }
        [g, what, ..] if *g == gm => usual(match *what {
            "groups" => gm::groups,
            "interface" => gm::interface,
            "join" | "join-group" => gm::joins,
            "static-group" => gm::statics,
            "proxy" => gm::proxied,
            "sources" => gm::sources,
            "statistics" => gm::statistics,
            _ => return None,
        }),
        ["mroute", "count"] => usual(tree::mroute_count),
        ["mroute", "summary"] => usual(tree::mroute_summary),
        ["mroute", a @ ..] => Some((tree::mroute, a.strip_suffix(&["fill"]).unwrap_or(a), Usual)),
        ["multicast", "count"] => usual(interface::multicast_count),
        ["multicast"] => usual(interface::multicast),
        ["rib", a @ ..] if !v6 => Some((tree::rib, a, Usual)),
        ["rpf", a @ ..] if !v6 => Some((tree::lookup, a, Usual)),
        ["ssmpingd"] => usual(interface::ssmpingd),
        ["msdp", what, ..] if !v6 => usual(match *what {
            "peer" => msdp::peers,
            "sa" => msdp::sources,
            "mesh-group" => msdp::mesh,
            _ => return None,
        }),
        ["pim", "mlag", "summary"] => Some((interface::mlag_summary, &[], Global)),
        ["pim", "mlag", "interface", a @ ..] => Some((interface::mlag_interfaces, a, Usual)),
        ["pim", "mlag", "upstream", a @ ..] => Some((tree::mlag_upstream, a, Usual)),
        ["pim", "bsr", what] => usual(match *what {
            "candidate-bsr" => rp::candidate_bsr,
            "candidate-rp" => rp::candidate_rp,
            "candidate-rp-database" => rp::candidate_database,
            "groups" => rp::bsr_groups,
            "rp-info" => rp::bsr_rps,
            _ => return None,
        }),
        ["pim", "interface", "traffic", a @ ..] => Some((interface::traffic, a, Usual)),
        ["pim", what, ..] => usual(match *what {
            "autorp" if !v6 => rp::autorp,
            "assert" if !v6 => tree::asserts,
            "assert-internal" if !v6 => tree::assert_internal,
            "assert-metric" if !v6 => tree::assert_metric,
            "assert-winner-metric" if !v6 => tree::assert_winner_metric,
            "vxlan-groups" if !v6 => tree::vxlan_groups,
            "bsm-database" => rp::bsm_database,
            "bsr" => rp::bsr,
            "bsrp-info" => rp::bsr_rps,
            "channel" => tree::channel,
            "group-type" => rp::group_type,
            "interface" => interface::interfaces,
            "join" => tree::joins,
            "jp-agg" => tree::pending,
            "local-membership" => tree::members,
            "neighbor" => interface::neighbors,
            "nexthop" => tree::nexthops,
            "nexthop-lookup" => tree::lookup,
            "rp-info" => rp::rp_info,
            "rpf" => tree::rpf,
            "secondary" => interface::secondary,
            "state" => tree::state,
            "statistics" => interface::statistics,
            "upstream" => tree::upstream,
            "upstream-join-desired" => tree::join_desired,
            "upstream-rpf" => tree::upstream_rpf,
            _ => return None,
        }),
        _ => None,
    }
}

/// The words after `clear ip`.
fn clear(v: &mut Vrf, gm: &str, w: &[&str]) -> Result<(), CmdError> {
    let e = &mut v.e;
    match w {
        [g, "interfaces"] if *g == gm => e.gm_clear(),
        ["interfaces"] => {
            e.gm_clear();
            e.neighbors_clear();
        }
        ["pim", "interfaces"] => e.neighbors_clear(),
        ["pim", "interface", "traffic"] => e.traffic_clear(),
        ["pim", "statistics"] => e.bsm_stats_clear(),
        ["pim", "bsr-data"] => e.bsr_clear(),
        ["pim", "oil"] => e.reinstall(),
        ["mroute"] => {
            e.clear();
            v.cleared.clear();
        }
        ["mroute", "count"] => {
            let mut io = IoRef(v.kern.clone());
            let any = e.any();
            v.cleared = e.groups.iter().flat_map(|(g, x)| x.sources.keys().map(move |s| (*s, *g)).chain(x.star.iter().map(move |_| (any, *g)))).filter_map(|k| Some((k, io.mfc_count(k.0, k.1)?))).collect();
        }
        ["msdp", "peer", "counters"] => e.msdp_counters_clear(None),
        ["msdp", "peer", a] => e.msdp_clear(address(a)?),
        ["msdp", "peer", a, "counters"] => e.msdp_counters_clear(Some(address(a)?)),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}
fn address(a: &str) -> Result<IpAddr, CmdError> {
    a.parse().map_err(|_| CmdError::Failed(format!("'{a}' is not an address")))
}

#[test]
fn tables_and_json() {
    let mut o = Out { json: None, text: String::new() };
    let mut t = Table::new("A|Long|C");
    t.row(&[&"abc", &1, &star("0.0.0.0".parse().unwrap())]);
    t.end(&mut o);
    assert_eq!(o.text, " A    Long  C  \n abc  1     *  \n\n");
    let v = serde_json::json!({"b": 1, "a": {"x": [], "y": ["q\"", true], "z": {}}});
    assert_eq!(pretty(&v), "{\n  \"b\":1,\n  \"a\":{\n    \"x\":[],\n    \"y\":[\n      \"q\\\"\",\n      true\n    ],\n    \"z\":{}\n  }\n}");
    let mut l = vec!["e10", "e2", "lo", "e1"];
    l.sort_by(|a, b| by_name(a, b));
    assert_eq!(l, ["e1", "e2", "e10", "lo"]);
}
