//! Route maps.

use crate::find::{ByPrefix, Numbers};
use crate::{num, Filters, Result};
use module_api::CmdError;
use rib_api::{Prefix, Proto};
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;
use std::sync::OnceLock;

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

/// What comes after an entry.
enum Step {
    NoMatch,
    /// Nothing more; is the route permitted?
    End(bool),
    /// It matched. Go on with the entries that have at least this number.
    On(u32),
}

/// Which entries of a map can match a prefix, for maps that are not short.
#[derive(Clone, Debug)]
struct Plan {
    numbers: Numbers,
    always: Vec<u32>,
    prefixes: ByPrefix,
}

/// Fewer entries are gone through as fast.
const SHORT_MAP: usize = 4;
/// So many prefixes of lists are kept a second time to find the entries of a map; the entries
/// with the others are always looked at. The limit is a matter of memory: 10 MB.
const PREFIXES: usize = 300_000;

impl Plan {
    fn new(m: &RouteMap, f: &Filters) -> Option<Plan> {
        if m.entries.len() < SHORT_MAP {
            return None;
        }
        let (mut always, mut prefixes) = (vec![], vec![]);
        for (i, e) in m.entries.values().enumerate() {
            // With which prefixes the entry can match, if one of its conditions says so.
            let of = |c: &Clause| match c {
                Clause::Match(Match::PrefixList(v6, n)) => match f.prefix_rules(*v6, n) {
                    None => Some(vec![]),
                    // One without rules permits everything.
                    Some(l) if l.is_empty() || l.rules().next().is_none() => None,
                    Some(l) => l.rules().filter(|r| r.permit).map(|r| r.prefix.filter(|p| p.len() > 0)).collect::<Option<Vec<_>>>(),
                },
                _ => None,
            };
            match e.clauses.iter().filter_map(|c| of(&c.2)).min_by_key(Vec::len) {
                Some(p) if prefixes.len() + p.len() <= PREFIXES => prefixes.extend(p.into_iter().map(|p| (p.addr(), p.len(), i as u32))),
                _ => always.push(i as u32),
            }
        }
        (always.len() < m.entries.len()).then(|| Plan { numbers: Numbers(m.entries.keys().copied().collect()), always, prefixes: ByPrefix::new(prefixes.into_iter()) })
    }

    /// The places of these entries, in order; there can be some twice.
    fn places(&self, p: &Prefix) -> Vec<u32> {
        let mut v = self.always.clone();
        self.prefixes.around(p.addr(), p.len()).for_each(|n| v.extend(n));
        v.sort_unstable();
        v
    }
}

/// Of all maps. They are made when the first map is used, and forgotten at every change.
#[derive(Default)]
pub(crate) struct Plans(OnceLock<BTreeMap<String, Plan>>);

impl Plans {
    #[cfg(test)]
    pub(crate) fn none() -> Plans {
        Plans(BTreeMap::new().into())
    }
    fn get(&self, f: &Filters, name: &str) -> Option<&Plan> {
        self.0.get_or_init(|| f.route_maps.iter().filter_map(|(n, m)| Some((n.clone(), Plan::new(m, f)?))).collect()).get(name)
    }
}
// They say nothing new, and copies are often made to be changed.
impl Clone for Plans {
    fn clone(&self) -> Plans {
        Plans::default()
    }
}
impl PartialEq for Plans {
    fn eq(&self, _: &Plans) -> bool {
        true
    }
}
impl Eq for Plans {}
impl std::fmt::Debug for Plans {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("_")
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
        if let Some(plan) = self.plans.get(self, name) {
            // Only the entries that can match. The others do not, also after an earlier match
            // with `on-match`. `next`: the first entry of which nothing is known.
            let mut next = 0;
            for at in plan.places(&r.prefix).into_iter().map(|n| n as usize) {
                if at < next {
                    continue;
                }
                next = at + 1;
                let seq = plan.numbers.0[at];
                match self.step(&m.entries[&seq], r, depth) {
                    Step::NoMatch => result = false,
                    Step::End(permit) => return permit,
                    Step::On(n) => {
                        result = true;
                        next = next.max(plan.numbers.place(n));
                    }
                }
            }
            return result && next == plan.numbers.len();
        }
        let mut from = 0;
        for (seq, e) in &m.entries {
            if *seq < from {
                continue;
            }
            match self.step(e, r, depth) {
                Step::NoMatch => result = false,
                Step::End(permit) => return permit,
                Step::On(n) => {
                    result = true;
                    from = n;
                }
            }
        }
        result
    }

    /// What one entry does with the route.
    fn step(&self, e: &Entry, r: &mut Route, depth: u32) -> Step {
        if !e.clauses.iter().all(|c| if let Clause::Match(m) = &c.2 { self.matches(m, r) } else { true }) {
            return Step::NoMatch;
        }
        if !e.permit {
            return Step::End(false);
        }
        let (mut call, mut then) = (None, Step::End(true));
        for (_, _, c) in &e.clauses {
            match c {
                Clause::Set(a) => a.apply(r),
                Clause::Call(n) => call = Some(n),
                Clause::Next => then = Step::On(0),
                Clause::Goto(n) => then = Step::On(*n),
                Clause::Match(_) | Clause::Description => {}
            }
        }
        // A missing map changes nothing.
        if call.is_some_and(|n| self.route_maps.contains_key(n) && !self.run(n, r, depth + 1)) {
            return Step::End(false);
        }
        then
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
                a.is_ipv6() == *f && self.prefix_rules(*f, n).is_some_and(|l| l.address(a).is_some_and(|r| r.permit))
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
