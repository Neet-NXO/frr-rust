//! Prefix lists, access lists and route maps, as the IGPs use them.

use crate::cfg::{after, num, Tree};
use rib_api::{Prefix, Proto};
use std::collections::BTreeMap;
use std::net::IpAddr;

#[derive(Clone, Debug, PartialEq, Eq)]
struct Rule {
    seq: u32,
    permit: bool,
    /// `None` matches everything.
    prefix: Option<Prefix>,
    ge: u8,
    le: u8,
}

impl Rule {
    fn matches(&self, p: &Prefix) -> bool {
        match &self.prefix {
            None => true,
            Some(q) => p.len() >= self.ge && p.len() <= self.le && p.len() >= q.len() && q.contains(p.addr()),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List(Vec<Rule>);

impl List {
    pub fn permits(&self, p: &Prefix) -> bool {
        self.0.iter().find(|r| r.matches(p)).is_some_and(|r| r.permit)
    }
    fn add(&mut self, mut r: Rule) {
        if r.seq == 0 {
            r.seq = self.0.last().map_or(5, |l| l.seq / 5 * 5 + 5);
        }
        self.0.retain(|x| x.seq != r.seq);
        let at = self.0.partition_point(|x| x.seq < r.seq);
        self.0.insert(at, r);
    }
}

/// `match metric-type`, `set metric-type` and OSPF's external types.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricType {
    Type1,
    Type2,
    Internal,
    External,
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Match {
    PrefixList(String, bool),
    AccessList(String, bool),
    PrefixLen(u8, bool),
    NextHopList(String),
    NextHop(IpAddr),
    Interface(String),
    Tag(u32),
    Metric(u32),
    Proto(Proto),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Num {
    Set(u32),
    Add(u32),
    Sub(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Set {
    Metric(Num),
    MetricType(MetricType),
    Tag(u32),
    Forward(IpAddr),
    Src(IpAddr),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
struct Entry {
    permit: bool,
    matches: Vec<Match>,
    sets: Vec<Set>,
    call: Option<String>,
    /// `on-match next` is goto the following number.
    goto: Option<u32>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Policy {
    plists: BTreeMap<(bool, String), List>,
    acls: BTreeMap<(bool, String), List>,
    maps: BTreeMap<String, BTreeMap<u32, Entry>>,
}

/// A route on its way through a route map.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route<'a> {
    pub prefix: Prefix,
    pub metric: Option<u32>,
    pub tag: u32,
    pub proto: Option<Proto>,
    pub nexthop: Option<IpAddr>,
    pub ifname: &'a str,
    pub metric_type: Option<MetricType>,
    pub forward: Option<IpAddr>,
    pub src: Option<IpAddr>,
}

impl Route<'_> {
    pub fn new(prefix: Prefix) -> Route<'static> {
        Route {
            prefix, metric: None, tag: 0, proto: None, nexthop: None, ifname: "",
            metric_type: None, forward: None, src: None,
        }
    }
}

/// Lines that belong to this module, for the protocols' schemas.
pub const SECTIONS: &[&str] = &["route-map", "key chain", "key"];
pub const SINGLE: &[&str] = &[
    "ip prefix-list % seq %", "ipv6 prefix-list % seq %", "ip prefix-list % description", "access-list % seq %",
    "ipv6 access-list % seq %", "route-map % % %",
];

pub fn parse_proto(s: &str) -> Option<Proto> {
    Some(match s {
        "bgp" => Proto::Bgp,
        "kernel" => Proto::Kernel,
        "connected" => Proto::Connected,
        "static" => Proto::Static,
        "ospf" => Proto::Ospf,
        "ospf6" => Proto::Ospf6,
        "isis" => Proto::Isis,
        "rip" => Proto::Rip,
        "ripng" => Proto::Ripng,
        "eigrp" => Proto::Eigrp,
        "babel" => Proto::Babel,
        _ => return None,
    })
}

impl Policy {
    /// Take the lines that belong here; the names of those not understood go to `bad`.
    pub fn compile(t: &Tree, bad: &mut Vec<String>) -> Policy {
        let mut p = Policy::default();
        for n in &t.0 {
            let w: Vec<&str> = n.line.split(' ').collect();
            if w[0] == "route-map" {
                if let Err(e) = p.route_map(&w, &n.kids, bad) {
                    bad.push(format!("{}: {e}", n.line));
                }
                continue;
            }
            let (v6, w) = match w.as_slice() {
                ["ip", r @ ..] => (false, r),
                ["ipv6", r @ ..] => (true, r),
                r => (false, r),
            };
            let r = match w {
                [k @ ("prefix-list" | "access-list"), name, r @ ..] => match rule(r, v6, *k == "access-list") {
                    Ok(Some(rule)) => {
                        let m = if *k == "access-list" { &mut p.acls } else { &mut p.plists };
                        m.entry((v6, name.to_string())).or_default().add(rule);
                        Ok(())
                    }
                    Ok(None) => Ok(()),
                    Err(e) => Err(e),
                },
                _ => Ok(()),
            };
            if let Err(e) = r {
                bad.push(format!("{}: {e}", n.line));
            }
        }
        p
    }

    fn route_map(&mut self, w: &[&str], kids: &[crate::cfg::Node], bad: &mut Vec<String>) -> Result<(), String> {
        let [_, name, action @ ("permit" | "deny"), seq] = w else { return Err("expected NAME permit|deny NUMBER".into()) };
        let seq: u32 = num(Some(seq), 1, 65535)?;
        let mut e = Entry { permit: *action == "permit", ..Default::default() };
        for k in kids {
            if let Err(x) = entry_line(&mut e, seq, &k.line.split(' ').collect::<Vec<_>>()) {
                bad.push(format!("route-map {name} {seq}: {}: {x}", k.line));
            }
        }
        self.maps.entry(name.to_string()).or_default().insert(seq, e);
        Ok(())
    }

    /// A list that does not exist permits everything, as in FRR.
    pub fn prefix_list(&self, name: &str, p: &Prefix) -> bool {
        self.plists.get(&(p.is_ipv6(), name.to_string())).is_none_or(|l| l.permits(p))
    }
    pub fn access_list(&self, name: &str, p: &Prefix) -> bool {
        self.acls.get(&(p.is_ipv6(), name.to_string())).is_none_or(|l| l.permits(p))
    }

    /// Run a route map over `r`. A map that does not exist denies.
    pub fn apply(&self, map: &str, r: &mut Route) -> bool {
        self.run(map, r, 0)
    }

    fn run(&self, map: &str, r: &mut Route, depth: u32) -> bool {
        let Some(m) = self.maps.get(map) else { return false };
        if depth > 10 {
            return false;
        }
        let mut result = false;
        let mut from = 0;
        while let Some((seq, e)) = m.range(from..).find(|(_, e)| e.matches.iter().all(|c| self.matches(c, r))) {
            if !e.permit {
                return false;
            }
            for s in &e.sets {
                set(s, r);
            }
            if let Some(c) = &e.call {
                if !self.run(c, r, depth + 1) {
                    return false;
                }
            }
            result = true;
            match e.goto {
                Some(g) if g > *seq => from = g,
                _ => break,
            }
        }
        result
    }

    fn matches(&self, m: &Match, r: &Route) -> bool {
        match m {
            Match::PrefixList(n, v6) => {
                *v6 == r.prefix.is_ipv6() && self.plists.get(&(*v6, n.clone())).is_some_and(|l| l.permits(&r.prefix))
            }
            Match::AccessList(n, v6) => {
                *v6 == r.prefix.is_ipv6() && self.acls.get(&(*v6, n.clone())).is_some_and(|l| l.permits(&r.prefix))
            }
            Match::PrefixLen(n, v6) => *v6 == r.prefix.is_ipv6() && r.prefix.len() == *n,
            Match::NextHopList(n) => r.nexthop.is_some_and(|a| {
                self.plists.get(&(a.is_ipv6(), n.clone())).is_some_and(|l| l.permits(&Prefix::host(a)))
            }),
            Match::NextHop(a) => r.nexthop == Some(*a),
            Match::Interface(n) => r.ifname == n,
            Match::Tag(t) => r.tag == *t,
            Match::Metric(x) => r.metric == Some(*x),
            Match::Proto(p) => r.proto == Some(*p),
        }
    }
}

fn set(s: &Set, r: &mut Route) {
    match s {
        Set::Metric(Num::Set(v)) => r.metric = Some(*v),
        Set::Metric(Num::Add(v)) => r.metric = Some(r.metric.unwrap_or(0).saturating_add(*v)),
        Set::Metric(Num::Sub(v)) => r.metric = Some(r.metric.unwrap_or(0).saturating_sub(*v)),
        Set::MetricType(t) => r.metric_type = Some(*t),
        Set::Tag(t) => r.tag = *t,
        Set::Forward(a) => r.forward = Some(*a),
        Set::Src(a) => r.src = Some(*a),
    }
}

fn rule(mut w: &[&str], v6: bool, acl: bool) -> Result<Option<Rule>, String> {
    let mut seq = 0;
    if let ["seq", n, r @ ..] = w {
        seq = num(Some(n), 1, u32::MAX)?;
        w = r;
    }
    let permit = match w.first() {
        Some(&"permit") => true,
        Some(&"deny") => false,
        Some(&("description" | "remark")) => return Ok(None),
        _ => return Err("expected permit or deny".into()),
    };
    let max = if v6 { 128 } else { 32 };
    let what = *w.get(1).ok_or("incomplete command")?;
    if what == "any" {
        let prefix = (!acl).then(|| if v6 { Prefix::v6(0, 0) } else { Prefix::v4(0, 0) });
        return Ok(Some(Rule { seq, permit, prefix, ge: 0, le: max }));
    }
    // Old style access lists: ADDRESS WILDCARD.
    let prefix = match (w.get(2).and_then(|m| m.parse::<std::net::Ipv4Addr>().ok()), what.parse::<std::net::Ipv4Addr>()) {
        (Some(wild), Ok(a)) if acl => Prefix::v4(a.into(), 32 - (32 - u32::from(wild).leading_zeros()) as u8),
        (None, Ok(a)) if acl => Prefix::host(a.into()),
        _ => what.parse::<Prefix>()?,
    };
    if prefix.is_ipv6() != v6 {
        return Err("wrong address family".into());
    }
    let (mut ge, mut le) = (prefix.len(), if acl { max } else { prefix.len() });
    if w.contains(&"exact-match") {
        le = ge;
    }
    if after(w, "ge").is_some() {
        ge = num(after(w, "ge").as_ref(), prefix.len(), max)?;
        le = max;
    }
    if after(w, "le").is_some() {
        le = num(after(w, "le").as_ref(), prefix.len(), max)?;
    }
    Ok(Some(Rule { seq, permit, prefix: Some(prefix), ge, le }))
}

fn entry_line(e: &mut Entry, seq: u32, w: &[&str]) -> Result<(), String> {
    let bad = || "not supported here".to_string();
    let addr = |s: &str| s.parse::<IpAddr>().map_err(|_| format!("'{s}' is not an address"));
    match w {
        ["description", ..] => {}
        ["call", n] => e.call = Some(n.to_string()),
        ["on-match", "next"] | ["continue"] => e.goto = Some(seq + 1),
        ["on-match", "goto", n] | ["continue", n] => e.goto = Some(num(Some(n), 1, 65535)?),
        ["match", f @ ("ip" | "ipv6"), "address", r @ ..] => {
            let v6 = *f == "ipv6";
            e.matches.push(match r {
                ["prefix-list", n] => Match::PrefixList(n.to_string(), v6),
                ["prefix-len", n] => Match::PrefixLen(num(Some(n), 0, 128)?, v6),
                [n] => Match::AccessList(n.to_string(), v6),
                _ => return Err(bad()),
            });
        }
        ["match", "ip" | "ipv6", "next-hop", r @ ..] => e.matches.push(match r {
            ["prefix-list", n] => Match::NextHopList(n.to_string()),
            ["address", a] | [a] => Match::NextHop(addr(a)?),
            _ => return Err(bad()),
        }),
        ["match", "interface", n] => e.matches.push(Match::Interface(n.to_string())),
        ["match", "tag", n] => e.matches.push(Match::Tag(num(Some(if *n == "untagged" { &"0" } else { n }), 0, u32::MAX)?)),
        ["match", "metric", n] => e.matches.push(Match::Metric(num(Some(n), 0, u32::MAX)?)),
        ["match", "source-protocol", n] => e.matches.push(Match::Proto(parse_proto(n).ok_or_else(bad)?)),
        ["set", "metric", n] => e.sets.push(Set::Metric(match n.as_bytes()[0] {
            b'+' => Num::Add(num(Some(&&n[1..]), 0, u32::MAX)?),
            b'-' => Num::Sub(num(Some(&&n[1..]), 0, u32::MAX)?),
            _ => Num::Set(num(Some(n), 0, u32::MAX)?),
        })),
        ["set", "metric-type", t] => e.sets.push(Set::MetricType(match *t {
            "type-1" => MetricType::Type1,
            "type-2" => MetricType::Type2,
            "internal" => MetricType::Internal,
            "external" => MetricType::External,
            _ => return Err(bad()),
        })),
        ["set", "tag", n] => e.sets.push(Set::Tag(num(Some(if *n == "untagged" { &"0" } else { n }), 0, u32::MAX)?)),
        ["set", "forwarding-address", a] => e.sets.push(Set::Forward(addr(a)?)),
        ["set", "src", a] => e.sets.push(Set::Src(addr(a)?)),
        _ => return Err(bad()),
    }
    Ok(())
}

/// Key chains of a configuration.
pub fn key_chains(t: &Tree, bad: &mut Vec<String>) -> BTreeMap<String, crate::auth::KeyChain> {
    use crate::auth::*;
    let mut out = BTreeMap::new();
    for n in &t.0 {
        let Some(name) = n.line.strip_prefix("key chain ") else { continue };
        let mut c = KeyChain::default();
        for k in &n.kids {
            let Some(id) = k.line.strip_prefix("key ").and_then(|i| i.parse().ok()) else {
                bad.push(format!("{}: {}", n.line, k.line));
                continue;
            };
            let mut key = Key { id, secret: String::new(), algo: None, accept: Lifetime::default(), send: Lifetime::default() };
            for l in &k.kids {
                let w: Vec<&str> = l.line.split(' ').collect();
                let ok = match w.as_slice() {
                    ["key-string", r @ ..] => {
                        key.secret = r.join(" ");
                        true
                    }
                    ["cryptographic-algorithm", a] => {
                        key.algo = Algo::parse(a);
                        key.algo.is_some()
                    }
                    ["accept-lifetime", r @ ..] => lifetime(r).map(|l| key.accept = l).is_some(),
                    ["send-lifetime", r @ ..] => lifetime(r).map(|l| key.send = l).is_some(),
                    _ => false,
                };
                if !ok {
                    bad.push(format!("{}: {}: {}", n.line, k.line, l.line));
                }
            }
            c.0.push(key);
        }
        c.0.sort_by_key(|k| k.id);
        out.insert(name.to_string(), c);
    }
    out
}

/// `HH:MM:SS DAY MONTH YEAR (infinite | duration SECS | HH:MM:SS DAY MONTH YEAR)`,
/// where day and month may be swapped. UTC.
fn lifetime(w: &[&str]) -> Option<crate::auth::Lifetime> {
    let time = |w: &[&str]| -> Option<i64> {
        let hms: Vec<i64> = w[0].split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
        let [h, m, s] = hms[..] else { return None };
        let mon = |x: &str| {
            ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"]
                .iter()
                .position(|n| x.len() >= 3 && x.to_lowercase().starts_with(n))
                .map(|i| i as i64 + 1)
        };
        let (d, mo) = match mon(w[1]) {
            Some(m) => (w[2].parse::<i64>().ok()?, m),
            None => (w[1].parse().ok()?, mon(w[2])?),
        };
        let y: i64 = w[3].parse().ok()?;
        // Days since 1970 of a civil date.
        let (y2, m2) = if mo <= 2 { (y - 1, mo + 9) } else { (y, mo - 3) };
        let era = y2.div_euclid(400);
        let yoe = y2 - era * 400;
        let days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + (153 * m2 + 2) / 5 + d - 1 - 719468;
        Some(days * 86400 + h * 3600 + m * 60 + s)
    };
    if w.len() < 5 {
        return None;
    }
    let start = time(w)?;
    let end = match &w[4..] {
        ["infinite"] => None,
        ["duration", n] => Some(start + n.parse::<i64>().ok()?),
        r if r.len() == 4 => Some(time(r)?),
        _ => return None,
    };
    Some(crate::auth::Lifetime { start: Some(start), end })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cfg::Schema;
    const S: Schema = Schema { sections: SECTIONS, single: SINGLE, negative: &[] };

    #[test]
    fn route_map() {
        let t = S.parse(
            "ip prefix-list P seq 5 deny 10.1.0.0/16\nip prefix-list P seq 10 permit 10.0.0.0/8 le 24\n\
             access-list 7 permit 192.168.0.0 0.0.255.255\n\
             route-map M permit 10\n match ip address prefix-list P\n set metric +5\n on-match next\n\
             route-map M permit 20\n match tag 3\n set metric-type type-1\n\
             route-map M deny 30\n match ip address prefix-list P\nroute-map M permit 40\n match ip address 7\n",
        );
        let mut bad = vec![];
        let p = Policy::compile(&t, &mut bad);
        assert!(bad.is_empty(), "{bad:?}");
        let run = |s: &str, tag| {
            let mut r = Route { metric: Some(10), tag, ..Route::new(s.parse().unwrap()) };
            (p.apply("M", &mut r), r.metric, r.metric_type)
        };
        assert_eq!(run("10.2.0.0/16", 3), (true, Some(15), Some(MetricType::Type1)));
        assert_eq!(run("10.2.0.0/16", 0).0, false);
        assert_eq!(run("10.1.0.0/16", 0).0, false);
        assert_eq!(run("192.168.4.0/24", 0).0, true);
        assert!(!p.prefix_list("P", &"10.2.2.2/32".parse().unwrap()));
        assert!(!p.apply("none", &mut Route::new("10.0.0.0/8".parse().unwrap())));
    }

    #[test]
    fn keys() {
        let t = S.parse(
            "key chain K\n key 2\n  key-string s2\n  cryptographic-algorithm hmac-sha-256\n\
             \u{20} send-lifetime 00:00:00 Jan 1 2024 infinite\n key 1\n  key-string s1\n\
             \u{20} accept-lifetime 00:00:00 1 Jan 2020 duration 60\n",
        );
        let mut bad = vec![];
        let k = &key_chains(&t, &mut bad)["K"];
        assert!(bad.is_empty(), "{bad:?}");
        assert_eq!(k.0[0].accept, crate::auth::Lifetime { start: Some(1577836800), end: Some(1577836860) });
        assert_eq!(k.send(1577836800).unwrap().id, 1);
        assert!(k.accept(1, 1577836900).is_none());
        assert!(k.accept(2, 0).is_some());
    }
}
