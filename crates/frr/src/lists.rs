//! `show` for prefix lists, access lists and route maps. They are taken from the whole
//! configuration, as only BGP knows some of the clauses of a route map.

use crate::tree::{Node, Tree};
use igp::te::{affinity_map, LinkParams};
use module_api::CmdError;
use module_api::rib_api::Prefix;
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, HashSet};
use std::fmt::Write;

type Answer = Result<String, CmdError>;

/// `None`: the command is another one.
pub fn show(line: &str, tree: impl FnOnce() -> Tree) -> Option<Answer> {
    let w: Vec<&str> = line.split(' ').collect();
    let (w, js) = match &w[..] {
        [w @ .., "json"] => (w, true),
        w => (w, false),
    };
    Some(match w {
        ["show", family @ ("ip" | "ipv6"), "prefix-list", rest @ ..] => prefix_lists(&tree(), family, rest, js),
        ["show", family @ ("ip" | "ipv6" | "mac"), "access-list", name @ ..] if name.len() < 2 => access_lists(&tree(), family, name.first(), js),
        ["show", "route-map", name @ ..] if name.len() < 2 => route_maps(&tree(), name.first(), js),
        ["show", "route-map-unused"] => {
            let t = tree();
            let mut used = HashSet::new();
            t.top.iter().for_each(|n| mentioned(n, &mut used));
            let all = maps(&t).into_iter().filter(|m| !used.contains(m.0)).collect::<BTreeMap<_, _>>();
            let none = all.is_empty() && !js;
            Ok(if none { "Every route map is in use\n".into() } else { print_maps(&all, js) })
        }
        _ => return None,
    })
}

/// Adds the `link-params` to the answer to `show interface`, which only the IGPs know.
/// `None`: the command is another one, or no interface has any.
pub fn link_params(line: &str, tree: impl FnOnce() -> Tree) -> Option<Box<dyn FnOnce(&str) -> String>> {
    let w: Vec<&str> = line.strip_prefix("show interface")?.split_whitespace().collect();
    if w.iter().any(|x| matches!(*x, "brief" | "description" | "nexthop-group")) {
        return None;
    }
    let js = w.last() == Some(&"json");
    let t = tree();
    let map = t.top.iter().filter_map(|n| affinity_map(&n.line.split(' ').collect::<Vec<_>>())).collect();
    let params: BTreeMap<String, LinkParams> = t.top.iter().filter_map(|n| {
        let l = n.sub.iter().find(|k| k.line == "link-params")?;
        Some((n.line.strip_prefix("interface ")?.to_string(), LinkParams::lines(l.sub.iter().map(|k| &k.line[..])).ok()?))
    }).collect();
    if params.is_empty() {
        return None;
    }
    Some(Box::new(move |answer: &str| {
        if js {
            let Ok(mut j) = serde_json::from_str::<Value>(answer) else { return answer.into() };
            for (n, l) in &params {
                if let Some(i) = j.get_mut(n) {
                    let speed = i["speed"].as_u64().map(|s| s as u32);
                    i["trafficEngineeringLinkParameters"] = l.resolve(speed, &map).describe().1;
                }
            }
            return text(j);
        }
        let mut out = String::new();
        let blocks = answer.match_indices("Interface ").map(|x| x.0).filter(|i| *i == 0 || answer.as_bytes()[i - 1] == b'\n');
        let mut ends: Vec<usize> = blocks.collect();
        ends.push(answer.len());
        out.push_str(&answer[..ends[0]]);
        for b in ends.windows(2).map(|b| &answer[b[0]..b[1]]) {
            out.push_str(b);
            if let Some(l) = b.split(' ').nth(1).and_then(|n| params.get(n)) {
                let speed = b.split_once(" speed ").and_then(|x| x.1.split(' ').next()?.parse().ok());
                out.push_str(&l.resolve(speed, &map).describe().0);
            }
        }
        out
    }))
}

fn text(v: Value) -> String {
    format!("{}\n", serde_json::to_string_pretty(&v).unwrap_or_default())
}

fn verb(permit: bool) -> &'static str {
    if permit { "permit" } else { "deny" }
}

/// Names, descriptions and rules (number, `permit` or `deny`, rest) of lists that begin so.
type Lists<'a> = BTreeMap<&'a str, (Option<&'a str>, BTreeMap<u32, (bool, &'a str)>)>;

fn lists<'a>(t: &'a Tree, head: &str, about: &str, only: Option<&&str>) -> Lists<'a> {
    let mut all = Lists::new();
    for l in t.top.iter().filter_map(|n| n.line.strip_prefix(head)) {
        let Some((name, rest)) = l.split_once(' ') else { continue };
        if only.is_some_and(|o| *o != name) {
            continue;
        }
        let one = all.entry(name).or_default();
        if let Some(d) = rest.strip_prefix(about) {
            one.0 = Some(d.trim_start());
        } else if let [_, n, verb, r] = rest.splitn(4, ' ').collect::<Vec<_>>()[..] {
            one.1.extend(n.parse().ok().map(|n| (n, (verb == "permit", r))));
        }
    }
    all
}

/// `any` or a prefix, and the bounds of its length.
fn prefix_rule(r: &str) -> (Option<Prefix>, Option<u8>, Option<u8>) {
    let w: Vec<&str> = r.split(' ').collect();
    let bound = |k: &str| w.iter().position(|x| *x == k).and_then(|i| w.get(i + 1)?.parse().ok());
    (w[0].parse().ok(), bound("ge"), bound("le"))
}

fn fits((q, ge, le): (Option<Prefix>, Option<u8>, Option<u8>), p: &Prefix) -> bool {
    let Some(q) = q else { return true };
    p.len() >= q.len() && q.contains(p.addr()) && match (ge, le) {
        (None, None) => p.len() == q.len(),
        _ => ge.is_none_or(|n| p.len() >= n) && le.is_none_or(|n| p.len() <= n),
    }
}

fn prefix_lists(t: &Tree, family: &str, w: &[&str], js: bool) -> Answer {
    let (how, w) = match w {
        [how @ ("summary" | "detail"), w @ ..] => (*how, w),
        w => ("", w),
    };
    let all = lists(t, &format!("{family} prefix-list "), "description", w.first());
    let which = w.get(1..).unwrap_or_default();
    let missing = || CmdError::from("no such prefix list");
    if let [p, how @ ..] = which {
        if *p != "seq" {
            let p: Prefix = p.parse().map_err(|_| "not a prefix")?;
            let (_, rules) = all.values().next().ok_or_else(missing)?;
            let longer = how == ["longer"];
            let found = rules.iter().filter(|(_, (_, r))| match prefix_rule(r) {
                (Some(q), ..) if longer => p.len() <= q.len() && p.contains(q.addr()),
                (None, ..) if longer => p.len() == 0,
                r => fits(r, &p),
            });
            let most = if how == ["first-match"] { 1 } else { usize::MAX };
            return Ok(found.take(most).map(|(n, (permit, r))| format!("   seq {n} {} {r}\n", verb(*permit))).collect());
        }
    }
    let number: Option<u32> = match which {
        ["seq", n] => Some(n.parse().map_err(|_| "not a number")?),
        _ => None,
    };
    if all.is_empty() && !w.is_empty() && !js {
        return Err(missing());
    }
    let any = if family == "ip" { "0.0.0.0/0" } else { "::/0" };
    let (mut s, mut j) = (String::new(), Map::new());
    for (name, (about, rules)) in &all {
        let ranges = rules.values().filter(|r| r.1.contains(' ')).count();
        let ends = |it: Option<(&u32, &(bool, &str))>| it.map_or(0, |x| *x.0);
        let (from, to) = (ends(rules.first_key_value()), ends(rules.last_key_value()));
        let shown = rules.iter().filter(|r| how != "summary" && number.is_none_or(|n| n == *r.0));
        if js {
            let mut o = json!({ "addressFamily": if family == "ip" { "IPv4" } else { "IPv6" } });
            about.iter().for_each(|d| o["description"] = json!(d));
            if !how.is_empty() {
                (o["count"], o["rangeEntries"]) = (json!(rules.len()), json!(ranges));
                (o["sequenceStart"], o["sequenceEnd"]) = (json!(from), json!(to));
            }
            if how != "summary" {
                o["entries"] = shown.map(|(n, (permit, r))| {
                    let (p, ge, le) = prefix_rule(r);
                    let mut e = json!({ "sequenceNumber": n, "type": verb(*permit), "prefix": p.map_or(any.into(), |p| p.to_string()) });
                    let (ge, le) = if p.is_none() { (None, Some(if family == "ip" { 32 } else { 128 })) } else { (ge, le) };
                    ge.iter().for_each(|n| e["minimumPrefixLength"] = json!(n));
                    le.iter().for_each(|n| e["maximumPrefixLength"] = json!(n));
                    e
                }).collect();
            }
            j.insert(name.to_string(), o);
            continue;
        }
        let _ = match how {
            "" => writeln!(s, "{family} prefix-list {name}: {} entries", rules.len()),
            _ => writeln!(s, "{family} prefix-list {name}:"),
        };
        if let Some(d) = about {
            let _ = writeln!(s, "   Description: {d}");
        }
        if !how.is_empty() {
            let _ = writeln!(s, "   count: {}, range entries: {ranges}, sequences: {from} - {to}", rules.len());
        }
        shown.for_each(|(n, (permit, r))| {
            let _ = writeln!(s, "   seq {n} {} {r}", verb(*permit));
        });
    }
    Ok(if js { text(Value::Object(j)) } else { s })
}

fn access_lists(t: &Tree, family: &str, only: Option<&&str>, js: bool) -> Answer {
    let (head, kind) = match family {
        "ip" => ("access-list ", "IPv4"),
        "ipv6" => ("ipv6 access-list ", "IPv6"),
        _ => ("mac access-list ", "MAC"),
    };
    let all = lists(t, head, "remark", only);
    if all.is_empty() && only.is_some() && !js {
        return Err("no such access list".into());
    }
    let (mut s, mut j) = (String::new(), Map::new());
    for (name, (about, rules)) in all {
        if js {
            let one = |(n, (permit, r)): (&u32, &(bool, &str))| {
                let mut e = json!({ "sequenceNumber": n, "filterType": verb(*permit) });
                let w: Vec<&str> = r.split(' ').collect();
                // The addresses of a rule with a source and a destination, with their wildcards.
                let wild = |e: &mut Value, w: &[&str], (a, m): (&str, &str)| -> usize {
                    let (addr, mask, n) = match w {
                        ["any", ..] => ("any", None, 1),
                        ["host", h, ..] => (*h, None, 2),
                        [h, m, ..] => (*h, Some(*m), 2),
                        [h] => (*h, None, 1),
                        [] => return 0,
                    };
                    e[a] = json!(addr);
                    mask.iter().for_each(|x| e[m] = json!(x));
                    n
                };
                match w[..] {
                    [_] if family == "mac" => e["address"] = json!(r),
                    ["any"] => (e["prefix"], e["exact-match"]) = (json!("any"), json!(false)),
                    [p, ..] if p.contains('/') => (e["prefix"], e["exact-match"]) = (json!(p), json!(w.len() > 1)),
                    ["ip" | "ipv6", ref w @ ..] => {
                        let n = wild(&mut e, w, ("source-address", "source-mask"));
                        wild(&mut e, &w[n..], ("destination-address", "destination-mask"));
                    }
                    _ => drop(wild(&mut e, &w, ("address", "mask"))),
                }
                e
            };
            let mut o = json!({ "addressFamily": kind, "rules": rules.iter().map(one).collect::<Vec<_>>() });
            about.iter().for_each(|d| o["remark"] = json!(d));
            j.insert(name.into(), o);
            continue;
        }
        let _ = writeln!(s, "{} access list {name}", if family == "ip" { "IP" } else { kind });
        if let Some(d) = about {
            let _ = writeln!(s, "    Remark: {d}");
        }
        rules.iter().for_each(|(n, (permit, r))| {
            let _ = writeln!(s, "    seq {n} {} {r}", verb(*permit));
        });
    }
    Ok(if js { text(Value::Object(j)) } else { s })
}

/// The names of route maps that a statement, or one inside it, uses.
fn mentioned<'a>(n: &'a Node, used: &mut HashSet<&'a str>) {
    let w: Vec<&str> = n.line.split(' ').collect();
    if w[0] != "route-map" || w.get(1) == Some(&"vpn") {
        // `neighbor X route-map NAME in`, `route-map vpn import NAME`, `suppress-map NAME`, `call NAME`
        let at = w.iter().position(|x| x.ends_with("-map") || *x == "call");
        used.extend(w.iter().skip(at.map_or(w.len(), |i| i + 1)));
    }
    n.sub.iter().for_each(|n| mentioned(n, used));
}

/// Route maps with their entries, in order.
type Maps<'a> = BTreeMap<&'a str, BTreeMap<u32, (bool, &'a [Node])>>;

fn maps(t: &Tree) -> Maps<'_> {
    let mut all = Maps::new();
    for n in t.top.iter() {
        if let ["route-map", name, verb, seq] = n.line.split(' ').collect::<Vec<_>>()[..] {
            all.entry(name).or_default().extend(seq.parse().ok().map(|s| (s, (verb == "permit", &n.sub[..]))));
        }
    }
    all
}

fn route_maps(t: &Tree, only: Option<&&str>, js: bool) -> Answer {
    let mut all = maps(t);
    all.retain(|n, _| only.is_none_or(|o| o == n));
    if all.is_empty() && only.is_some() && !js {
        return Err("no such route map".into());
    }
    Ok(print_maps(&all, js))
}

fn print_maps(all: &Maps, js: bool) -> String {
    let (mut s, mut j) = (String::new(), Map::new());
    for (name, entries) in all {
        let mut rules = vec![];
        let _ = writeln!(s, "route-map: {name}");
        for (seq, (permit, sub)) in entries {
            let of = |head: &str| sub.iter().filter_map(|n| n.line.strip_prefix(head)).collect::<Vec<_>>();
            let (about, matches, sets, calls) = (of("description "), of("match "), of("set "), of("call "));
            // `on-match next`, `on-match goto N` and the same as `continue [N]`
            let goes = of("on-match ").into_iter().chain(of("continue")).next().map(|w| w.trim_start_matches("goto").trim());
            let action = match goes {
                None => "Exit routemap".to_string(),
                Some("" | "next") => "Continue to next entry".into(),
                Some(n) => format!("Goto {n}"),
            };
            if js {
                let mut o = json!({ "sequenceNumber": seq, "type": verb(*permit), "matchClauses": matches, "setClauses": sets, "action": action });
                about.iter().for_each(|d| o["description"] = json!(d));
                calls.iter().for_each(|c| o["callClause"] = json!(c));
                rules.push(o);
                continue;
            }
            let _ = writeln!(s, " {}, sequence {seq}", verb(*permit));
            if let [d, ..] = about[..] {
                let _ = writeln!(s, "  Description:\n    {d}");
            }
            for (what, l) in [("Match clauses", matches), ("Set clauses", sets), ("Call clause", calls), ("Action", vec![&action[..]])] {
                let _ = writeln!(s, "  {what}:");
                l.iter().for_each(|l| {
                    let _ = writeln!(s, "    {}{l}", if what == "Call clause" { "Call " } else { "" });
                });
            }
        }
        j.insert(name.to_string(), json!({ "rules": rules }));
    }
    if js { text(Value::Object(j)) } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = "ip prefix-list A description those of a customer
ip prefix-list A seq 5 permit 198.51.100.0/24 le 26
ip prefix-list A seq 7 deny 198.51.100.0/24 ge 28
ip prefix-list A seq 20 permit any
ip prefix-list B seq 5 permit 203.0.113.0/24
ipv6 prefix-list A seq 5 permit 2001:db8::/32 ge 40 le 48
access-list X remark for vty
access-list X seq 5 permit 192.0.2.0/24
access-list X seq 10 deny ip 192.0.2.0 0.0.0.255 any
access-list X seq 15 deny any
mac access-list M seq 5 permit 02:00:00:00:00:01
route-map R permit 10
 description first
 match ip address prefix-list A
 set local-preference 200
 call S
 on-match goto 30
exit
route-map R deny 30
exit
route-map S permit 10
 on-match next
exit
route-map T permit 5
exit
router bgp 65000
 neighbor 192.0.2.1 remote-as 65001
 address-family ipv4 unicast
  neighbor 192.0.2.1 route-map R in
 exit-address-family
exit
";

    fn ask(line: &str) -> Answer {
        show(line, || Tree::parse(CONF)).unwrap()
    }
    fn js(line: &str) -> Value {
        serde_json::from_str(&ask(&format!("{line} json")).unwrap()).unwrap()
    }

    #[test]
    fn prefix_lists_in_every_form() {
        assert_eq!(ask("show ip prefix-list").unwrap(), "ip prefix-list A: 3 entries
   Description: those of a customer
   seq 5 permit 198.51.100.0/24 le 26
   seq 7 deny 198.51.100.0/24 ge 28
   seq 20 permit any
ip prefix-list B: 1 entries
   seq 5 permit 203.0.113.0/24
");
        assert_eq!(ask("show ip prefix-list B seq 5").unwrap(), "ip prefix-list B: 1 entries\n   seq 5 permit 203.0.113.0/24\n");
        assert_eq!(ask("show ip prefix-list summary A").unwrap(), "ip prefix-list A:\n   Description: those of a customer\n   count: 3, range entries: 2, sequences: 5 - 20\n");
        assert!(ask("show ip prefix-list detail B").unwrap().ends_with("sequences: 5 - 5\n   seq 5 permit 203.0.113.0/24\n"));
        assert!(ask("show ip prefix-list C").is_err());
        // Those that let this prefix through or stop it, the first one, and those within it.
        let a = |rest: &str| ask(&format!("show ip prefix-list A {rest}")).unwrap();
        assert_eq!(a("198.51.100.0/25"), "   seq 5 permit 198.51.100.0/24 le 26\n   seq 20 permit any\n");
        assert_eq!(a("198.51.100.16/28 first-match"), "   seq 7 deny 198.51.100.0/24 ge 28\n");
        assert_eq!(a("198.51.0.0/16 longer").lines().count(), 2);
        let v = js("show ip prefix-list detail A");
        assert_eq!((&v["A"]["count"], &v["A"]["entries"][1]["minimumPrefixLength"], &v["A"]["entries"][2]["prefix"]), (&json!(3), &json!(28), &json!("0.0.0.0/0")));
        assert_eq!(js("show ipv6 prefix-list"), json!({ "A": { "addressFamily": "IPv6", "entries": [{ "sequenceNumber": 5, "type": "permit", "prefix": "2001:db8::/32", "minimumPrefixLength": 40, "maximumPrefixLength": 48 }] } }));
        assert_eq!(js("show ip prefix-list C"), json!({}));
    }

    #[test]
    fn access_lists_of_three_kinds() {
        assert_eq!(ask("show ip access-list X").unwrap(), "IP access list X\n    Remark: for vty\n    seq 5 permit 192.0.2.0/24\n    seq 10 deny ip 192.0.2.0 0.0.0.255 any\n    seq 15 deny any\n");
        let v = &js("show ip access-list")["X"]["rules"];
        assert_eq!((&v[0]["prefix"], &v[1]["source-mask"], &v[1]["destination-address"]), (&json!("192.0.2.0/24"), &json!("0.0.0.255"), &json!("any")));
        assert_eq!(js("show mac access-list M")["M"]["rules"][0]["address"], "02:00:00:00:00:01");
        assert_eq!(ask("show ipv6 access-list").unwrap(), "");
    }

    #[test]
    fn route_maps_with_the_clauses_of_bgp() {
        let r = ask("show route-map R").unwrap();
        assert_eq!(r, "route-map: R
 permit, sequence 10
  Description:
    first
  Match clauses:
    ip address prefix-list A
  Set clauses:
    local-preference 200
  Call clause:
    Call S
  Action:
    Goto 30
 deny, sequence 30
  Match clauses:
  Set clauses:
  Call clause:
  Action:
    Exit routemap
");
        let v = js("show route-map");
        assert_eq!((&v["R"]["rules"][0]["setClauses"][0], &v["S"]["rules"][0]["action"]), (&json!("local-preference 200"), &json!("Continue to next entry")));
        // BGP uses R, and R calls S.
        assert!(ask("show route-map-unused").unwrap().starts_with("route-map: T\n"));
        assert_eq!(js("show route-map-unused").as_object().unwrap().len(), 1);
    }

    #[test]
    fn link_parameters_of_interfaces() {
        let t = || crate::tree::Tree::parse("affinity-map red bit-position 1\ninterface a\n ip address 192.0.2.1/24\ninterface ab\n link-params\n  max-bw 1e+08\n  affinity red\n  affinity-mode both\n  delay 5 min 4 max 6\n");
        let add = |line: &str, answer: &str| link_params(line, t).map(|f| f(answer));
        let got = add("show interface", "Interface a is up\n  speed 1\nInterface ab is up\n  index 2 speed 1000 txqlen 0\n  Interface Type Other\nInterface b is up\n").unwrap();
        assert!(got.starts_with("Interface a is up\n  speed 1\nInterface ab is up\n  index 2 speed 1000 txqlen 0\n  Interface Type Other\n  Traffic Engineering Link Parameters:\n    Maximum Bandwidth 1e+08 (Byte/s)\n    Maximum Reservable Bandwidth 1.25e+08 (Byte/s)\n"), "{got}");
        assert!(got.contains("    Administrative Group: 0x2\n    Extended Administrative Group: 0x00000002\n    Affinities: red\n    Link Delay Average: 5 (micro-sec.) Min: 4 (micro-sec.) Max: 6 (micro-sec.)\nInterface b is up\n"), "{got}");
        let v: Value = serde_json::from_str(&add("show interface ab json", r#"{"ab":{"speed":1000}}"#).unwrap()).unwrap();
        let v = &v["ab"]["trafficEngineeringLinkParameters"];
        assert_eq!((&v["maximumBandwidth"], &v["unreservedBandwidth"]["classType7"], &v["linkDelayMaximum"]), (&json!(1e8), &json!(1.25e8), &json!(6)));
        // An error stays as it is, and tables have no room for them.
        assert_eq!(add("show interface x", "").unwrap(), "");
        assert!(add("show interface brief", "").is_none() && add("show ip route", "").is_none());
    }
}
