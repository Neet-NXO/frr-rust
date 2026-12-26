//! Route maps.

use crate::{num, Filters, Result};
use module_api::CmdError;
use rib_api::{Prefix, Proto};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

/// `set metric-type`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MetricType {
    Type1,
    Type2,
    Internal,
    External,
}

/// A route on its way through a route map. Fill in what the protocol has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Route<'a> {
    pub prefix: Prefix,
    pub metric: Option<u32>,
    /// A `set` statement has given `metric` its value, even if that is the old one.
    pub metric_set: bool,
    pub tag: u32,
    pub proto: Option<Proto>,
    /// Tells apart several instances of `proto`; for tables, their number.
    pub instance: u32,
    pub nexthop: Option<IpAddr>,
    pub blackhole: bool,
    pub ifname: &'a str,
    pub metric_type: Option<MetricType>,
    /// OSPF forwarding address.
    pub forward: Option<IpAddr>,
    /// Preferred source address.
    pub src: Option<IpAddr>,
    /// Multicast: source and group, and the interface that packets come in on.
    /// `ifname` is the one to which they go or where a member is.
    pub sg: Option<(IpAddr, IpAddr)>,
    pub source_ifname: &'a str,
}

impl Route<'_> {
    pub fn new(prefix: Prefix) -> Route<'static> {
        Route {
            prefix, metric: None, metric_set: false, tag: 0, proto: None, instance: 0, nexthop: None, blackhole: false, ifname: "",
            metric_type: None, forward: None, src: None, sg: None, source_ifname: "",
        }
    }
}

pub fn parse_proto(s: &str) -> Option<Proto> {
    Proto::ALL.into_iter().find(|p| p.name() == s)
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Match {
    /// The first field is true for IPv6.
    PrefixList(bool, String),
    AccessList(bool, String),
    PrefixLen(bool, u8),
    /// Of the route that leads there. Here a next hop is an address, so it has all bits.
    NextHopPrefixLen(bool, u8),
    Instance(u32),
    NextHopPrefixList(bool, String),
    NextHopAccessList(bool, String),
    NextHop(IpAddr),
    Blackhole,
    Interface(String),
    Tag(u32),
    Metric(u32),
    /// `None` is one that does not exist here.
    Proto(Option<Proto>),
    /// Multicast group (true) or source.
    Multicast(bool, IpAddr),
    MulticastPrefixList(bool, bool, String),
    MulticastInterface(String),
    MulticastSourceInterface(String),
}

/// One thing that `set` changes, for protocols that want to know what a map does.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Action {
    Metric(u32),
    AddMetric(u32),
    SubMetric(u32),
    MinMetric(u32),
    MaxMetric(u32),
    MetricType(MetricType),
    Tag(u32),
    NextHop(IpAddr),
    Forward(IpAddr),
    Src(IpAddr),
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Clause {
    Match(Match),
    Set(Action),
    Call(String),
    Next,
    Goto(u32),
    Description,
}

/// `continue` is another way to write `on-match`, which is what FRR shows.
fn canonical<'a>(w: &[&'a str]) -> Option<Vec<&'a str>> {
    match *w {
        ["continue"] => Some(vec!["on-match", "next"]),
        ["continue", n] => Some(vec!["on-match", "goto", n]),
        _ => None,
    }
}

/// Beginnings of the clauses. What follows is one word, the value, and a new
/// value replaces the old one. Longer ones come first.
const HEADS: &[&[&str]] = &[
    &["match", "ip", "address", "prefix-list"],
    &["match", "ipv6", "address", "prefix-list"],
    &["match", "ip", "address", "prefix-len"],
    &["match", "ipv6", "address", "prefix-len"],
    &["match", "ip", "next-hop", "prefix-list"],
    &["match", "ipv6", "next-hop", "prefix-list"],
    &["match", "ip", "next-hop", "prefix-len"],
    &["match", "ip", "next-hop", "address"],
    &["match", "ipv6", "next-hop", "address"],
    &["match", "ip", "next-hop", "type"],
    &["match", "ipv6", "next-hop", "type"],
    &["match", "ip", "address"],
    &["match", "ipv6", "address"],
    &["match", "ip", "next-hop"],
    &["match", "ipv6", "next-hop"],
    &["match", "ip", "multicast-source", "prefix-list"],
    &["match", "ipv6", "multicast-source", "prefix-list"],
    &["match", "ip", "multicast-group", "prefix-list"],
    &["match", "ipv6", "multicast-group", "prefix-list"],
    &["match", "ip", "multicast-source"],
    &["match", "ipv6", "multicast-source"],
    &["match", "ip", "multicast-group"],
    &["match", "ipv6", "multicast-group"],
    &["match", "multicast-interface"],
    &["match", "multicast-source-interface"],
    &["match", "interface"],
    &["match", "metric"],
    &["match", "tag"],
    &["match", "source-protocol"],
    &["match", "source-instance"],
    &["set", "ip", "next-hop"],
    &["set", "ipv6", "next-hop", "local"],
    &["set", "metric"],
    &["set", "min-metric"],
    &["set", "max-metric"],
    &["set", "metric-type"],
    &["set", "tag"],
    &["set", "forwarding-address"],
    &["set", "src"],
    &["on-match"],
    &["call"],
    &["description"],
];

#[derive(Clone, Debug, PartialEq, Eq)]
struct Entry {
    permit: bool,
    /// Index into `HEADS`, the text, and what it means. In the order entered.
    clauses: Vec<(usize, String, Clause)>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouteMap {
    entries: BTreeMap<u32, Entry>,
}

fn clause(head: usize, w: &[&str]) -> Result<Clause> {
    let h = HEADS[head];
    let rest = &w[h.len()..];
    let v6 = h.get(1) == Some(&"ipv6");
    let v = match (h[0], rest) {
        (_, []) => return Err("Command incomplete".into()),
        ("description", _) => return Ok(Clause::Description),
        ("on-match", ["goto", n]) => return Ok(Clause::Goto(num(n, 1, 65535)?)),
        ("on-match", ["next"]) => return Ok(Clause::Next),
        ("on-match", _) => return Err("expected: on-match <next|goto (1-65535)>".into()),
        ("call", [n]) => return Ok(Clause::Call(n.to_string())),
        (_, [v]) => *v,
        // Longer clauses belong to certain protocols.
        _ => return Err(CmdError::Unknown),
    };
    let number = |s: &str| num(s, 0, u32::MAX);
    let tag = || if v == "untagged" { Ok(0) } else { num(v, 1, u32::MAX) };
    // Words in the place of an address, such as `peer-address`, are BGP's.
    let addr = || v.parse::<IpAddr>().map_err(|_| CmdError::Unknown);
    let same_family = |a: IpAddr| if a.is_ipv6() == v6 { Ok(a) } else { Err(CmdError::Failed(format!("{a} is of the wrong address family"))) };
    let m = |m| Ok(Clause::Match(m));
    let s = |s| Ok(Clause::Set(s));
    match (h[0], h.get(2).unwrap_or(&""), *h.last().unwrap()) {
        ("match", &"address", "prefix-list") => m(Match::PrefixList(v6, v.into())),
        ("match", &"address", "prefix-len") => m(Match::PrefixLen(v6, num(v, 0, if v6 { 128 } else { 32 })?)),
        ("match", &"address", _) => m(Match::AccessList(v6, v.into())),
        ("match", &"next-hop", "prefix-list") => m(Match::NextHopPrefixList(v6, v.into())),
        ("match", &"next-hop", "prefix-len") => m(Match::NextHopPrefixLen(v6, num(v, 0, 32)?)),
        ("match", &"next-hop", "address") => m(Match::NextHop(same_family(addr()?)?)),
        ("match", &"next-hop", "type") if v == "blackhole" => m(Match::Blackhole),
        ("match", &"next-hop", "type") => Err(format!("unknown type '{v}'").into()),
        // FRR also takes the address itself, for IPv6.
        ("match", &"next-hop", _) => m(v.parse().map_or_else(|_| Match::NextHopAccessList(v6, v.into()), Match::NextHop)),
        ("match", &w @ ("multicast-source" | "multicast-group"), "prefix-list") => m(Match::MulticastPrefixList(w == "multicast-group", v6, v.into())),
        ("match", &w @ ("multicast-source" | "multicast-group"), _) => m(Match::Multicast(w == "multicast-group", same_family(addr()?)?)),
        ("match", _, "multicast-interface") => m(Match::MulticastInterface(v.into())),
        ("match", _, "multicast-source-interface") => m(Match::MulticastSourceInterface(v.into())),
        ("match", _, "interface") => m(Match::Interface(v.into())),
        ("match", _, "metric") => m(Match::Metric(number(v)?)),
        ("match", _, "tag") => m(Match::Tag(tag()?)),
        ("match", _, "source-instance") => m(Match::Instance(num(v, 0, 255)?)),
        ("match", _, "source-protocol") => match (parse_proto(v), v) {
            // There are no routes of these.
            (None, "local" | "sharp" | "vnc" | "vnc-direct") => m(Match::Proto(None)),
            (None, _) => Err(format!("unknown protocol '{v}'").into()),
            (p, _) => m(Match::Proto(p)),
        },
        ("set", &"next-hop", _) => s(Action::NextHop(same_family(addr()?)?)),
        ("set", _, "metric") => match v.as_bytes() {
            [b'+', n, ..] if n.is_ascii_digit() => s(Action::AddMetric(number(&v[1..])?)),
            [b'-', n, ..] if n.is_ascii_digit() => s(Action::SubMetric(number(&v[1..])?)),
            [n, ..] if n.is_ascii_digit() => s(Action::Metric(number(v)?)),
            _ => Err(CmdError::Unknown),
        },
        ("set", _, "min-metric") => s(Action::MinMetric(number(v)?)),
        ("set", _, "max-metric") => s(Action::MaxMetric(number(v)?)),
        ("set", _, "metric-type") => s(Action::MetricType(match v {
            "type-1" => MetricType::Type1,
            "type-2" => MetricType::Type2,
            "internal" => MetricType::Internal,
            "external" => MetricType::External,
            _ => return Err(format!("unknown type '{v}'").into()),
        })),
        ("set", _, "tag") => s(Action::Tag(tag()?)),
        ("set", _, "forwarding-address") => s(Action::Forward(addr()?)),
        ("set", _, "src") => s(Action::Src(addr()?)),
        _ => Err(CmdError::Unknown),
    }
}

impl RouteMap {
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn numbers(&self) -> impl Iterator<Item = u32> + '_ {
        self.entries.keys().copied()
    }
    /// Everything that the map can set.
    pub fn actions(&self) -> impl Iterator<Item = &Action> {
        self.entries.values().flat_map(|e| &e.clauses).filter_map(|c| if let Clause::Set(a) = &c.2 { Some(a) } else { None })
    }

    pub(crate) fn entry(&mut self, no: bool, w: &[&str]) -> Result {
        let [verb @ ("permit" | "deny"), seq] = w else { return Err("expected: route-map NAME <permit|deny> (1-65535)".into()) };
        let seq = num(seq, 1, 65535)?;
        if no {
            self.entries.remove(&seq);
            return Ok(());
        }
        let permit = *verb == "permit";
        self.entries.entry(seq).or_insert(Entry { permit, clauses: vec![] }).permit = permit;
        Ok(())
    }

    pub(crate) fn clause(&mut self, seq: u32, no: bool, w: &[&str]) -> Result {
        let other = canonical(w);
        let w = other.as_deref().unwrap_or(w);
        let head = HEADS.iter().position(|h| w.starts_with(h)).ok_or(CmdError::Unknown)?;
        let e = self.entries.get_mut(&seq).ok_or_else(|| module_api::absent("the entry is gone"))?;
        if no {
            // With a value, it must be one that could be ours.
            let r = if w.len() > HEADS[head].len() && w != ["on-match", "goto"] { clause(head, w).map(drop) } else { Ok(()) };
            if matches!(r, Ok(()) | Err(CmdError::Unknown)) {
                e.clauses.retain(|c| c.0 != head);
            }
            return r;
        }
        let c = (head, w.join(" "), clause(head, w).inspect_err(|r| {
            // What only a protocol knows, such as `set metric rtt`, takes the place of ours.
            if *r == CmdError::Unknown {
                e.clauses.retain(|c| c.0 != head);
            }
        })?);
        match e.clauses.iter_mut().find(|c| c.0 == head) {
            Some(old) => *old = c,
            None => e.clauses.push(c),
        }
        Ok(())
    }

    pub(crate) fn config(&self, s: &mut String, name: &str) {
        for (seq, e) in &self.entries {
            let _ = writeln!(s, "route-map {name} {} {seq}", if e.permit { "permit" } else { "deny" });
            for (_, t, _) in &e.clauses {
                let _ = writeln!(s, " {t}");
            }
            s.push_str("exit\n");
        }
    }
}

impl Filters {
    /// Does the result of this map depend on interfaces? Those of next hops can change
    /// without the routes.
    pub fn uses_interfaces(&self, name: &str) -> bool {
        self.interfaces_within(name, 0)
    }

    fn interfaces_within(&self, name: &str, depth: u32) -> bool {
        depth <= 10 && self.route_maps.get(name).is_some_and(|m| m.entries.values().flat_map(|e| &e.clauses).any(|c| match &c.2 {
            Clause::Match(Match::Interface(_)) => true,
            Clause::Call(n) => self.interfaces_within(n, depth + 1),
            _ => false,
        }))
    }

    pub(crate) fn run(&self, name: &str, r: &mut Route, depth: u32) -> bool {
        // FRR's limit.
        if depth > 10 {
            return false;
        }
        let Some(m) = self.route_maps.get(name) else { return false };
        let mut result = false;
        let mut from = 0;
        for (seq, e) in &m.entries {
            if *seq < from {
                continue;
            }
            if !e.clauses.iter().all(|c| if let Clause::Match(m) = &c.2 { self.matches(m, r) } else { true }) {
                // Also after an earlier match with `on-match`.
                result = false;
                continue;
            }
            if !e.permit {
                return false;
            }
            let (mut call, mut go) = (None, None);
            for (_, _, c) in &e.clauses {
                match c {
                    Clause::Set(a) => a.apply(r),
                    Clause::Call(n) => call = Some(n),
                    Clause::Next => go = Some(seq + 1),
                    Clause::Goto(n) => go = Some(*n),
                    Clause::Match(_) | Clause::Description => {}
                }
            }
            // A missing map changes nothing.
            if call.is_some_and(|n| self.route_maps.contains_key(n) && !self.run(n, r, depth + 1)) {
                return false;
            }
            result = true;
            match go {
                Some(n) => from = n,
                None => break,
            }
        }
        result
    }

    fn matches(&self, m: &Match, r: &Route) -> bool {
        let v6 = r.prefix.is_ipv6();
        let host = |f: bool| r.nexthop.filter(|a| a.is_ipv6() == f).map(Prefix::host);
        match m {
            Match::PrefixList(f, n) => *f == v6 && self.prefix_list(n, &r.prefix) == Some(true),
            Match::AccessList(f, n) => *f == v6 && self.access_list(n, &r.prefix) == Some(true),
            Match::PrefixLen(f, n) => *f == v6 && r.prefix.len() == *n,
            Match::NextHopPrefixLen(f, n) => *n == 32 && r.nexthop.is_some_and(|a| a.is_ipv6() == *f),
            Match::Instance(n) => r.instance == *n,
            Match::NextHopPrefixList(f, n) => host(*f).is_some_and(|p| self.prefix_list(n, &p) == Some(true)),
            Match::NextHopAccessList(f, n) => host(*f).is_some_and(|p| self.access_list(n, &p) == Some(true)),
            Match::NextHop(a) => r.nexthop == Some(*a),
            Match::Blackhole => r.blackhole,
            Match::Interface(n) => r.ifname == n,
            Match::Tag(t) => r.tag == *t,
            Match::Metric(x) => r.metric == Some(*x),
            Match::Proto(p) => p.is_some() && r.proto == *p,
            Match::Multicast(group, a) => r.sg.is_some_and(|x| *a == if *group { x.1 } else { x.0 }),
            Match::MulticastPrefixList(group, f, n) => r.sg.is_some_and(|x| {
                let a = if *group { x.1 } else { x.0 };
                a.is_ipv6() == *f && self.prefix_lists.get(&(*f, n.clone())).is_some_and(|l| l.address(a).is_some_and(|r| r.permit))
            }),
            Match::MulticastInterface(n) => r.sg.is_some() && r.ifname == n,
            Match::MulticastSourceInterface(n) => r.sg.is_some() && r.source_ifname == n,
        }
    }
}

impl Action {
    pub fn apply(&self, r: &mut Route) {
        let old = r.metric.unwrap_or(0);
        use Action::{AddMetric, MaxMetric, Metric, MinMetric, SubMetric};
        r.metric_set |= matches!(self, Metric(_) | AddMetric(_) | SubMetric(_) | MinMetric(_) | MaxMetric(_));
        match self {
            Action::Metric(v) => r.metric = Some(*v),
            Action::AddMetric(v) => r.metric = Some(old.saturating_add(*v)),
            Action::SubMetric(v) => r.metric = Some(old.saturating_sub(*v)),
            Action::MinMetric(v) => r.metric = Some(old.max(*v)),
            Action::MaxMetric(v) => r.metric = Some(old.min(*v)),
            Action::MetricType(t) => r.metric_type = Some(*t),
            Action::Tag(t) => r.tag = *t,
            Action::NextHop(a) => r.nexthop = Some(*a),
            Action::Forward(a) => r.forward = Some(*a),
            Action::Src(a) => r.src = Some(*a),
        }
    }
}
