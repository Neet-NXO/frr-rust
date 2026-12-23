//! The state of interfaces, routes and neighbours, from what `show ... json` prints.
//!
//! What a protocol does not run or tell is left out, as are leaves that the type of
//! the module does not allow.

use crate::data::Node;
use crate::edit::canonical;
use crate::schema::{self, Kind};
use crate::store::Store;
use serde_json::Value;
use std::collections::HashMap;
use std::time::{SystemTime, UNIX_EPOCH};

pub fn now() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs() as i64
}

/// Seconds since 1970 as YANG writes them.
pub fn date(t: i64) -> String {
    let (days, s) = (t.div_euclid(86_400), t.rem_euclid(86_400));
    // Years begin in March, so that the leap day is the last.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let d = z.rem_euclid(146_097);
    let y = (d - d / 1460 + d / 36_524 - d / 146_096) / 365;
    let n = d - (365 * y + y / 4 - y / 100);
    let m = (5 * n + 2) / 153;
    let (day, month) = (n - (153 * m + 2) / 5 + 1, if m < 10 { m + 3 } else { m - 9 });
    let year = y + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}+00:00", s / 3600, s / 60 % 60, s % 60)
}

/// Whether text about what is wanted can mean the routes.
pub fn wants_routes(what: &str) -> bool {
    what.contains("rib")
}

/// All there is; the routes, of which there can be millions, only if asked for.
pub fn read(s: &Store, routes: bool) -> Node {
    let json = |line: &str| s.ask(line).ok().and_then(|t| serde_json::from_str::<Value>(&t).ok()).unwrap_or_default();
    let text = |line: &str| s.ask(line).unwrap_or_default();
    let mut root = Node::default();
    interfaces(&mut root, &json("show interface json"));
    let vrfs = json("show vrf json");
    self::vrfs(&mut root, &vrfs);
    forwarding(&mut root);
    let names: Vec<&String> = vrfs.as_object().into_iter().flatten().map(|v| v.0).collect();
    if routes {
        for n in &names {
            for f in ["ip", "ipv6"] {
                self::routes(&mut root, n, f == "ipv6", &text(&format!("show {f} route vrf {n} json")));
            }
        }
    }
    bfd(&mut root, &json("show bfd peers json"), &json("show bfd peers counters json"));
    isis(&mut root, &json("show isis vrf all neighbor detail json"), &text("show isis vrf all hostname"));
    vrrp(&mut root, &json("show vrrp json"));
    policies(&mut root, &text("show sr-te policy detail"));
    for n in &names {
        rip(&mut root, n, &text(&format!("show ip rip vrf {n}")), &text(&format!("show ip rip vrf {n} status")));
        ripng(&mut root, n, &text(&format!("show ipv6 ripng vrf {n}")), &text(&format!("show ipv6 ripng vrf {n} status")));
    }
    root
}

/// A place in the data to write to, by bare names.
struct At<'a> {
    s: &'static schema::Node,
    n: &'a mut Node,
}

impl<'a> At<'a> {
    fn top(root: &'a mut Node) -> At<'a> {
        At { s: &schema::get().root, n: root }
    }

    /// The names are those of the modules that are built in.
    fn schema(&self, name: &str) -> &'static schema::Node {
        self.s.find(name).unwrap_or_else(|| panic!("no {name} in {}", self.s.name))
    }

    fn down(self, path: &str) -> At<'a> {
        path.split('/').fold(self, |a, name| {
            let s = a.schema(name);
            At { s, n: a.n.put(&s.name, "") }
        })
    }

    fn within(&mut self, path: &str) -> At<'_> {
        At { s: self.s, n: self.n }.down(path)
    }

    /// An entry of a list with keys in the order of the schema, or without keys.
    fn entry(&mut self, name: &str, keys: &[&str]) -> At<'_> {
        let s = self.schema(name);
        if s.keys.is_empty() {
            let i = self.n.kids.iter().filter(|k| k.name == s.name).count() + 1;
            return At { s, n: self.n.put(&s.name, &format!("[{i}]")) };
        }
        let keys: Vec<String> = s.keys.iter().zip(keys).map(|(k, v)| s.kid(k).map_or(v.to_string(), |k| canonical(k, v))).collect();
        At { s, n: self.n.put_list(s, &keys) }
    }

    fn set(&mut self, name: &str, v: impl ToString) -> &mut Self {
        let s = self.schema(name);
        let v = canonical(s, &v.to_string());
        if s.allows(&v) {
            self.n.put_leaf(s, &v);
        }
        self
    }

    /// Without a value.
    fn mark(&mut self, name: &str, on: bool) -> &mut Self {
        if on {
            let s = self.schema(name);
            debug_assert!(s.kind == Kind::Leaf);
            self.n.put(&s.name, "").value = Some(String::new());
        }
        self
    }

    /// The value of a member of an object, if it is there.
    fn copy(&mut self, name: &str, from: &Value, member: &str) -> &mut Self {
        let v = string(&from[member]);
        if !v.is_empty() {
            self.set(name, v);
        }
        self
    }
}

fn string(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        v => v.to_string(),
    }
}

fn members(v: &Value) -> impl Iterator<Item = (&String, &Value)> {
    v.as_object().into_iter().flatten()
}

fn items(v: &Value) -> impl Iterator<Item = &Value> {
    v.as_array().into_iter().flatten()
}

fn interfaces(root: &mut Node, j: &Value) {
    for (name, i) in members(j) {
        let mut top = At::top(root).down("frr-interface:lib");
        let mut e = top.entry("interface", &[name]);
        e.copy("vrf", i, "vrfName");
        let v6 = items(&i["ipAddresses"]).any(|a| string(&a["address"]).contains(':'));
        let mut s = e.within("state");
        s.copy("if-index", i, "index").copy("mtu", i, "mtu").copy("phy-address", i, "hardwareAddress").copy("metric", i, "metric");
        if v6 {
            s.copy("mtu6", i, "mtu");
        }
        let kind = string(&i["type"]);
        let kind = match kind.as_str() {
            "bridge" | "vlan" | "vxlan" | "vrf" | "veth" | "bond" | "macvlan" | "gre" | "ip6gre" | "gretap" | "ip6gretap" | "dummy" => &kind,
            _ => "other",
        };
        e.within("frr-zebra:zebra/state").set("zif-type", format!("frr-zebra:zif-{kind}"));
    }
}

fn vrfs(root: &mut Node, j: &Value) {
    for (name, v) in members(j) {
        let mut top = At::top(root).down("frr-vrf:lib");
        top.entry("vrf", &[name]).within("state").copy("id", v, "vrfId").copy("active", v, "active");
    }
}

fn forwarding(root: &mut Node) {
    let mut s = At::top(root).down("frr-zebra:zebra/state");
    for (leaf, file) in [("ip-forwarding", "ipv4/ip_forward"), ("ipv6-forwarding", "ipv6/conf/all/forwarding"), ("mpls-forwarding", "mpls/platform_labels")] {
        let on = std::fs::read_to_string(format!("/proc/sys/net/{file}")).is_ok_and(|t| t.trim() != "0");
        s.set(leaf, on);
    }
}

/// One line for each prefix, so that there is never more than that as JSON.
fn routes(root: &mut Node, vrf: &str, v6: bool, text: &str) {
    let safi = if v6 { "frr-routing:ipv6-unicast" } else { "frr-routing:ipv4-unicast" };
    let mut top = At::top(root).down("frr-vrf:lib");
    let mut vrf_entry = top.entry("vrf", &[vrf]);
    let mut ribs = vrf_entry.within("frr-zebra:zebra/ribs");
    for l in text.lines() {
        let l = l.trim_end_matches(',');
        let Some((_, list)) = l.split_once("\":[").filter(|_| l.starts_with('"')) else { continue };
        let Ok(list) = serde_json::from_str::<Value>(&format!("[{list}")) else { continue };
        for r in items(&list) {
            let mut rib = ribs.entry("rib", &[safi, &string(&r["table"])]);
            let mut route = rib.entry("route", &[&string(&r["prefix"])]);
            let mut e = route.entry("route-entry", &[&string(&r["protocol"])]);
            e.copy("distance", r, "distance").copy("metric", r, "metric").copy("tag", r, "tag");
            for m in ["selected", "installed", "failed", "queued"] {
                e.mark(m, r[m] == true);
            }
            let mut group = e.within("nexthop-group");
            for h in items(&r["nexthops"]) {
                let (gateway, interface) = (string(&h["ip"]), string(&h["interfaceName"]));
                let kind = match (h["blackhole"] == true, gateway.contains(':'), gateway.is_empty(), interface.is_empty()) {
                    (true, ..) => "blackhole",
                    (_, _, true, _) => "ifindex",
                    (_, true, _, true) => "ip6",
                    (_, true, _, false) => "ip6-ifindex",
                    (_, false, _, true) => "ip4",
                    (_, false, _, false) => "ip4-ifindex",
                };
                let mut n = group.entry("nexthop", &[kind, vrf, &gateway, &interface]);
                if kind == "blackhole" {
                    n.set("bh-type", if h["reject"] == true { "reject" } else { "null" });
                }
                n.copy("srte-color", h, "srteColor").copy("weight", h, "weight");
                n.mark("recursive", h["recursive"] == true).mark("active", h["active"] == true).mark("fib", h["fib"] == true);
                for (i, l) in items(&h["labels"]).enumerate() {
                    n.within("mpls-label-stack").entry("entry", &[&i.to_string()]).set("label", label(l));
                }
                for (i, l) in items(&h["seg6"]).enumerate() {
                    n.within("srv6-segs-stack").entry("entry", &[&i.to_string()]).set("seg", string(l));
                }
            }
        }
    }
}

/// The reserved ones have names.
fn label(l: &Value) -> String {
    let name = match l.as_u64() {
        Some(0) => "ipv4-explicit-null-label",
        Some(1) => "router-alert-label",
        Some(2) => "ipv6-explicit-null-label",
        Some(3) => "implicit-null-label",
        Some(7) => "entropy-label-indicator",
        Some(13) => "gal-label",
        Some(14) => "oam-alert-label",
        Some(15) => "extension-label",
        _ => return l.to_string(),
    };
    format!("ietf-routing-types:{name}")
}

fn bfd(root: &mut Node, peers: &Value, counters: &Value) {
    let counters: HashMap<String, &Value> = items(counters).map(|c| (string(&c["id"]), c)).collect();
    for p in items(peers) {
        let f = |k: &str| string(&p[k]);
        let (peer, vrf) = (f("peer"), f("vrf"));
        if p["bfd-name"] != Value::Null {
            // Sessions of SBFD, whose mode is not told.
            continue;
        }
        let mut top = At::top(root).down("frr-bfdd:bfdd/bfd/sessions");
        let mut e = if p["multihop"] == true { top.entry("multi-hop", &[&f("local"), &peer, &vrf]) } else { top.entry("single-hop", &[&peer, &f("interface"), &vrf]) };
        let mut s = e.within("stats");
        let state = |s: &str| if s == "shutdown" { "admin-down" } else { s }.to_string();
        s.copy("local-discriminator", p, "id").copy("remote-discriminator", p, "remote-id").set("local-state", state(&f("status")));
        s.copy("local-multiplier", p, "detect-multiplier").copy("remote-multiplier", p, "remote-detect-multiplier");
        s.set("local-diagnostic", diagnostic(&f("diagnostic"))).set("remote-diagnostic", diagnostic(&f("remote-diagnostic")));
        // In microseconds, as the configured ones.
        let ms = |k: &str| p[k].as_u64().unwrap_or(0) * 1000;
        s.set("negotiated-transmission-interval", ms("transmit-interval").max(ms("remote-receive-interval")));
        s.set("negotiated-receive-interval", ms("receive-interval").max(ms("remote-transmit-interval")));
        let echo = ms("echo-transmit-interval");
        s.set("detection-mode", if echo > 0 { "async-with-echo" } else { "async-without-echo" });
        s.set("negotiated-echo-transmission-interval", if echo > 0 { echo.max(ms("remote-echo-receive-interval")) } else { 0 });
        for (leaf, k) in [("last-up-time", "uptime"), ("last-down-time", "downtime")] {
            if let Some(t) = p[k].as_i64() {
                s.set(leaf, date(now() - t));
            }
        }
        if let Some(c) = counters.get(&f("id")) {
            for (leaf, k) in [
                ("session-down-count", "session-down"),
                ("session-up-count", "session-up"),
                ("control-packet-input-count", "control-packet-input"),
                ("control-packet-input-count-bad", "controlPacketBadInput"),
                ("control-packet-output-count", "control-packet-output"),
                ("echo-packet-input-count", "echo-packet-input"),
                ("echo-packet-output-count", "echo-packet-output"),
            ] {
                s.copy(leaf, c, k);
            }
        }
    }
}

fn diagnostic(t: &str) -> &'static str {
    match t {
        "ok" => "ok",
        "control detection time expired" => "control-expired",
        "echo function failed" => "echo-failed",
        "neighbor signaled session down" => "neighbor-down",
        "forwarding plane reset" => "forwarding-reset",
        "path down" => "path-down",
        "concatenated path down" => "concatenated-path-down",
        "administratively down" => "administratively-down",
        "reverse concatenated path down" => "reverse-concat-path-down",
        _ => "",
    }
}

fn isis(root: &mut Node, j: &Value, names: &str) {
    let is_id = |s: &str| s.len() == 14 && s.split('.').count() == 3 && s.bytes().all(|b| b == b'.' || b.is_ascii_hexdigit());
    // What is shown is the name of a neighbour, not its number.
    let mut ids: HashMap<&str, Option<&str>> = HashMap::new();
    for l in names.lines() {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let [.., id, name] = w[..] {
            if is_id(id) {
                let e = ids.entry(name).or_insert(Some(id));
                if *e != Some(id) {
                    *e = None;
                }
            }
        }
    }
    let mut seen: HashMap<String, (u32, u64)> = HashMap::new();
    for c in items(&j["areas"]).flat_map(|a| items(&a["circuits"])) {
        let i = &c["interface"];
        let name = string(&i["name"]);
        let mut top = At::top(root).down("frr-interface:lib");
        let mut e = top.entry("interface", &[&name]);
        let mut e = e.within("state/isis");
        let count = seen.entry(name).or_default();
        *count = (count.0 + 1, count.1 + i["adj-flaps"].as_u64().unwrap_or(0));
        e.within("event-counters").set("adjacency-number", count.0).set("adjacency-changes", count.1);
        let mut list = e.within("adjacencies");
        let mut a = list.entry("adjacency", &[]);
        a.set("neighbor-sys-type", match string(&i["circuit-type"]).as_str() {
            "L1" => "level-1",
            "L2" => "level-2",
            _ => "level-1-2",
        });
        let neighbor = string(&c["adj"]);
        if let Some(id) = if is_id(&neighbor) { Some(neighbor.as_str()) } else { ids.get(neighbor.as_str()).copied().flatten() } {
            a.set("neighbor-sysid", id);
        }
        a.copy("neighbor-snpa", i, "snpa").copy("neighbor-priority", i, "lan-prio");
        if let Some(t) = seconds(&string(&c["expires-in"])) {
            a.set("hold-timer", t);
        }
        a.set("state", match string(&i["state"]).as_str() {
            "Up" => "up",
            "Down" => "down",
            _ => "init",
        });
        let sid = &i["adj-sid"];
        if let Some(v) = sid["sid"].as_u64() {
            let (outer, inner) = if string(&sid["adj-type"]).starts_with("LAN") { ("lan-adjacency-sids", "lan-adjacency-sid") } else { ("adjacency-sids", "adjacency-sid") };
            let mut l = a.within(outer);
            let mut s = l.entry(inner, &[]);
            s.set("af", if sid["nexthop"] == "IPv6" { 10 } else { 2 }).set("value", v).set("protection-requested", sid["is-backup"] != "");
        }
    }
}

/// `1h2m3s`
fn seconds(t: &str) -> Option<u64> {
    let mut sum = 0;
    let mut n = None::<u64>;
    for c in t.chars() {
        if let Some(d) = c.to_digit(10) {
            n = Some(n.unwrap_or(0) * 10 + u64::from(d));
            continue;
        }
        sum += n.take()? * match c {
            's' => 1,
            'm' => 60,
            'h' => 3600,
            'd' => 86_400,
            'w' => 604_800,
            _ => return None,
        };
    }
    if n.is_none() { Some(sum) } else { None }
}

fn vrrp(root: &mut Node, j: &Value) {
    for r in items(j) {
        let mut top = At::top(root).down("frr-interface:lib");
        let mut e = top.entry("interface", &[&string(&r["interface"])]);
        let mut e = e.within("frr-vrrpd:vrrp");
        let mut e = e.entry("vrrp-group", &[&string(&r["vrid"])]);
        for f in ["v4", "v6"] {
            let v = &r[f];
            let mut s = e.within(f);
            s.copy("current-priority", v, "effectivePriority").copy("vrrp-interface", v, "interface").copy("source-address", v, "primaryAddress");
            s.copy("state", v, "status").copy("skew-time", v, "skewTime").copy("master-advertisement-interval", v, "masterAdverInterval");
            let (v, mut s) = (&v["stats"], s.within("counter"));
            s.copy("state-transition", v, "transitions");
            s.within("rx").copy("advertisement", v, "adverRx");
            let mut s = s.within("tx");
            s.copy("advertisement", v, "adverTx");
            if f == "v4" { s.copy("gratuitous-arp", v, "garpTx") } else { s.copy("neighbor-advertisement", v, "neighborAdverTx") };
        }
    }
}

/// `Endpoint: A  Color: C ...` and, below it, the paths: `* Preference: P  Name: N ...`.
fn policies(root: &mut Node, text: &str) {
    let mut policy = None;
    for l in text.lines() {
        let (best, l) = l.trim().strip_prefix('*').map_or((false, l), |l| (true, l));
        let words: Vec<(&str, &str)> = l.split("  ").filter_map(|w| w.trim().split_once(':')).map(|(k, v)| (k, v.trim())).collect();
        let get = |k: &str| words.iter().find(|w| w.0 == k).map(|w| w.1).filter(|v| !v.is_empty());
        if let (Some(e), Some(c)) = (get("Endpoint"), get("Color")) {
            policy = Some((c.to_string(), e.to_string()));
            let mut top = At::top(root).down("frr-pathd:pathd/srte");
            top.entry("policy", &[c, e]).set("is-operational", get("Status") == Some("Active"));
        } else if let (Some((c, e)), Some(p)) = (&policy, get("Preference")) {
            let mut top = At::top(root).down("frr-pathd:pathd/srte");
            let mut policy = top.entry("policy", &[c, e]);
            let mut path = policy.entry("candidate-path", &[p]);
            path.set("is-best-candidate-path", best);
            // Those that a controller has made are not in the configuration.
            if let (Some("PCEP"), Some(n), Some(t)) = (get("Protocol-Origin"), get("Name"), get("Type")) {
                path.set("name", n).set("protocol-origin", "pcep").set("type", t);
            }
        }
    }
}

/// The time of day at which something was that is so long ago: `[N day(s) ]H:M:S`.
fn since(t: &str) -> Option<String> {
    let mut ago = 0;
    for w in t.split([':', ' ']).filter(|w| !w.is_empty()) {
        ago = ago * 60 + w.parse::<i64>().ok()?;
    }
    Some(date(now() - ago))
}

/// The lines after a heading.
fn after<'t>(text: &'t str, heading: &str) -> impl Iterator<Item = &'t str> + use<'t> {
    let heading = heading.to_string();
    text.lines().skip_while(move |l| !l.trim_start().starts_with(&heading)).skip(1)
}

fn rip(root: &mut Node, vrf: &str, table: &str, status: &str) {
    if table.is_empty() && status.is_empty() {
        return;
    }
    let mut top = At::top(root).down("frr-ripd:ripd");
    let mut instance = top.entry("instance", &[vrf]);
    for l in after(status, "Gateway") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let [a, packets, routes, _, t] = w[..] {
            neighbor(instance.within("state/neighbors"), a, packets, routes, t);
        }
    }
    for l in after(table, "Network") {
        let w: Vec<&str> = l.split_whitespace().collect();
        if let [_, prefix, hop, metric, ..] = w[..] {
            let mut list = instance.within("state/routes");
            list.entry("route", &[prefix]).set("metric", metric).set("next-hop", hop);
        }
    }
}

fn ripng(root: &mut Node, vrf: &str, table: &str, status: &str) {
    if table.is_empty() && status.is_empty() {
        return;
    }
    let mut top = At::top(root).down("frr-ripngd:ripngd");
    let mut instance = top.entry("instance", &[vrf]);
    // Each neighbour and each route takes two lines.
    let mut first = "";
    for l in after(status, "Gateway") {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            [a] => first = a,
            [packets, routes, _, t] if !first.is_empty() => neighbor(instance.within("state/neighbors"), std::mem::take(&mut first), packets, routes, t),
            _ => {}
        }
    }
    let mut first = "";
    for l in after(table, "Network") {
        let w: Vec<&str> = l.split_whitespace().collect();
        match w[..] {
            [_, prefix] => first = prefix,
            [hop, via, metric, ..] if !first.is_empty() => {
                let mut list = instance.within("state/routes");
                let mut e = list.entry("route", &[std::mem::take(&mut first)]);
                e.set("metric", metric).set("next-hop", hop);
                if !matches!(via, "self" | "kill" | "?") {
                    e.set("interface", via);
                }
            }
            _ => {}
        }
    }
}

fn neighbor(mut list: At, address: &str, packets: &str, routes: &str, t: &str) {
    let mut e = list.entry("neighbor", &[address]);
    e.set("bad-packets-rcvd", packets).set("bad-routes-rcvd", routes);
    if let Some(t) = since(t) {
        e.set("last-update", t);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use yang5::data::Data;

    #[test]
    fn times() {
        assert_eq!(date(0), "1970-01-01T00:00:00+00:00");
        assert_eq!(date(1_709_210_096), "2024-02-29T12:34:56+00:00");
        assert_eq!(date(4_102_444_799), "2099-12-31T23:59:59+00:00");
        assert_eq!(seconds("1m10s"), Some(70));
        assert_eq!((seconds("10"), seconds("x")), (None, None));
    }

    /// Everything has a place in the modules, and libyang agrees.
    #[test]
    fn all_fits() {
        let route = r#"{
"192.0.2.0/24":[{"prefix":"192.0.2.0/24","table":254,"protocol":"static","distance":1,"metric":0,"nexthops":[{"ip":"10.0.0.2","afi":"ipv4","weight":1,"recursive":true,"active":true},{"ip":"10.0.0.3","interfaceName":"eth0","labels":[16,3],"active":true,"fib":true}],"selected":true,"installed":true}],
"192.0.3.0/24":[{"prefix":"192.0.3.0/24","table":254,"protocol":"bgp","distance":20,"metric":5,"nexthops":[{"blackhole":true}]}]
}
"#;
        let mut r = Node::default();
        let j = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        interfaces(&mut r, &j(r#"{"eth0":{"vrfName":"default","index":2,"mtu":1500,"hardwareAddress":"b6:74:3f:a8:ab:cd","ipAddresses":[{"address":"fe80::1/64"}],"type":"veth"}}"#));
        vrfs(&mut r, &j(r#"{"default":{"vrfId":0,"table":254,"active":true}}"#));
        forwarding(&mut r);
        routes(&mut r, "default", false, route);
        routes(&mut r, "default", true, "{}\n");
        bfd(
            &mut r,
            &j(r#"[{"multihop":false,"peer":"10.0.0.2","vrf":"default","interface":"eth0","id":1,"remote-id":2,"status":"shutdown","diagnostic":"administratively down","remote-diagnostic":"ok","receive-interval":300,"transmit-interval":300,"remote-receive-interval":500,"remote-transmit-interval":10,"detect-multiplier":3,"remote-detect-multiplier":3,"echo-transmit-interval":0,"uptime":24},
               {"multihop":true,"peer":"10.9.0.2","local":"10.0.0.1","vrf":"default","id":5,"status":"up","diagnostic":"ok","remote-diagnostic":"ok"}]"#),
            &j(r#"[{"id":1,"control-packet-input":98,"session-up":1}]"#),
        );
        isis(
            &mut r,
            &j(r#"{"areas":[{"area":"X","circuits":[
                {"adj":"b","interface":{"name":"eth0","state":"Up","adj-flaps":1,"circuit-type":"L1L2","snpa":"8a1c.95e6.76e9","lan-prio":64,"adj-sid":{"nexthop":"IPv4","adj-type":"LAN Adjacency-SID","is-backup":"","sid":15000}},"level":1,"expires-in":"10s"},
                {"adj":"0000.0000.0003","interface":{"name":"eth0","state":"Down","adj-flaps":2,"circuit-type":"L2","snpa":"8a1c.95e6.76ea","adj-sid":{}},"level":2,"expires-in":"1m2s"}]}]}"#),
            "vrf     : default\nLevel  System ID      Dynamic Hostname\n1      0000.0000.0002 b\n2      0000.0000.0002 b\n",
        );
        vrrp(&mut r, &j(r#"[{"vrid":5,"interface":"eth0","v4":{"interface":"","primaryAddress":"10.0.0.1","status":"Master","effectivePriority":100,"masterAdverInterval":100,"skewTime":60,"stats":{"adverTx":7,"adverRx":0,"garpTx":1,"transitions":2}},"v6":{"primaryAddress":"::","status":"Initialize","stats":{}}}]"#));
        policies(
            &mut r,
            "\nEndpoint: 1.1.1.1  Color: 1  Name:   BSID: 1111  Status: Active\n  * Preference: 100  Name: a  Type: explicit  Segment-List: L  Protocol-Origin: Local\n    Preference: 50  Name: b  Type: dynamic  Segment-List: (created by PCE)  Protocol-Origin: PCEP\n\nEndpoint: 2001:db8::9  Color: 2  Name: n  BSID: -  Status: Inactive\n\n",
        );
        rip(&mut r, "default", "     Network            Next Hop         Metric From            Tag Time\nC(i) 10.0.0.0/24        0.0.0.0               1 self              0\n", "    Gateway          BadPackets BadRoutes  Distance Last Update\n    10.0.0.2                  0         3       120    00:00:24\n  Distance: (default is 120)\n");
        ripng(
            &mut r,
            "default",
            "   Network      Next Hop                      Via     Metric Tag Time\nR(n) 2001:db8::/32 \n                  fe80::2                     eth0       2    0  02:44\n",
            "    Gateway          BadPackets BadRoutes  Distance Last Update\n    fe80::2 \n                        1          2        120      00:00:03\n",
        );
        let (t, bad) = r.write();
        assert!(bad.is_empty(), "{bad:?}");
        let back = Node::read(&t);
        assert_eq!(crate::data::differences(&r, &back), Vec::<String>::new());
        let at = |x: &str| {
            let v = t.find_xpath(x).unwrap().map(|n| yang5::data::DataNodeRef::value_canonical(&n).unwrap_or_default()).collect::<Vec<_>>();
            v.join(" ")
        };
        let rib = "/frr-vrf:lib/vrf/frr-zebra:zebra/ribs/rib/route";
        assert_eq!(at(&format!("{rib}[prefix='192.0.2.0/24']//gateway")), "10.0.0.2 10.0.0.3");
        assert_eq!(at(&format!("{rib}//label")), "16 ietf-routing-types:implicit-null-label");
        assert_eq!(at("//single-hop/stats/local-state | //single-hop/stats/negotiated-transmission-interval | //stats/session-up-count"), "admin-down 500000 1");
        assert_eq!(at("//adjacency/neighbor-sysid"), "0000.0000.0002 0000.0000.0003");
        assert_eq!(at("//adjacency/hold-timer"), "10 62");
        assert_eq!(at("//event-counters/adjacency-changes"), "3");
        assert_eq!(at("//bad-routes-rcvd"), "3 2");
        assert_eq!(at("/frr-ripngd:ripngd//route/interface"), "eth0");
        assert_eq!(at("//zif-type"), "frr-zebra:zif-veth");
        assert_eq!(at("//srte/policy/is-operational"), "true false");
        assert_eq!(at("//policy[color='1']/candidate-path/is-best-candidate-path | //candidate-path/protocol-origin"), "false pcep true");
        assert_eq!(at("//v4/state | //v4/counter/tx/advertisement"), "Master 7");
        // With and without keys, from a tree to text and back again.
        assert_eq!(at("//lan-adjacency-sid/value"), "15000");
    }
}
