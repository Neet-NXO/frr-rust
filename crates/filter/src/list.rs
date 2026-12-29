//! Prefix lists and access lists.

use crate::{num, Result};
use rib_api::{mask4, mask6, Prefix};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::{Display, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::OnceLock;

/// Rules by sequence number, and a description.
#[derive(Clone, Debug, PartialEq, Eq)]
struct Rules<T> {
    rules: BTreeMap<u32, (bool, T)>,
    text: Option<String>,
}

impl<T> Default for Rules<T> {
    fn default() -> Self {
        Rules { rules: BTreeMap::new(), text: None }
    }
}

fn verb(permit: bool) -> &'static str {
    if permit { "permit" } else { "deny" }
}

impl<T: PartialEq + Display> Rules<T> {
    fn is_empty(&self) -> bool {
        self.rules.is_empty() && self.text.is_none()
    }

    /// `w`: what follows the name of the list.
    fn configure(&mut self, no: bool, w: &[&str], about: &str, rule: impl Fn(&[&str]) -> Result<T>) -> Result {
        let (seq, w) = match w {
            ["seq", n, rest @ ..] => (Some(num(n, 1, u32::MAX)?), rest),
            _ => (None, w),
        };
        let permit = match w {
            [a, ..] if *a == about => {
                self.text = (!no && w.len() > 1).then(|| w[1..].join(" "));
                return Ok(());
            }
            [] if no && seq.is_some() => {
                self.rules.retain(|s, _| Some(*s) != seq);
                return Ok(());
            }
            ["permit", ..] => true,
            ["deny", ..] => false,
            _ => return Err("expected permit or deny".into()),
        };
        let r = (permit, rule(&w[1..])?);
        if no {
            self.rules.retain(|s, x| *x != r || seq.is_some_and(|n| n != *s));
            return Ok(());
        }
        if seq.is_none() && self.rules.values().any(|x| *x == r) {
            return Ok(());
        }
        let next = || self.rules.last_key_value().map_or(5, |l| (l.0 / 5).saturating_mul(5).saturating_add(5));
        self.rules.insert(seq.unwrap_or_else(next), r);
        Ok(())
    }

    fn config(&self, s: &mut String, head: &str, about: &str) {
        if let Some(t) = &self.text {
            let _ = writeln!(s, "{head} {about} {t}");
        }
        for (n, (permit, r)) in &self.rules {
            let _ = writeln!(s, "{head} seq {n} {} {r}", verb(*permit));
        }
    }

    fn first(&self, f: impl Fn(&T) -> bool) -> Option<bool> {
        self.rules.values().find(|r| f(&r.1)).map(|r| r.0)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct PrefixRule {
    /// `None` matches everything.
    prefix: Option<Prefix>,
    ge: Option<u8>,
    le: Option<u8>,
}

impl Display for PrefixRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.prefix {
            None => write!(f, "any")?,
            Some(p) => write!(f, "{p}")?,
        }
        self.ge.map_or(Ok(()), |n| write!(f, " ge {n}"))?;
        self.le.map_or(Ok(()), |n| write!(f, " le {n}"))
    }
}

impl PrefixRule {
    fn matches(&self, p: &Prefix) -> bool {
        let Some(q) = self.prefix else { return true };
        if p.len() < q.len() || !q.contains(p.addr()) {
            return false;
        }
        match (self.ge, self.le) {
            (None, None) => p.len() == q.len(),
            (ge, le) => ge.is_none_or(|n| p.len() >= n) && le.is_none_or(|n| p.len() <= n),
        }
    }
}

#[derive(Clone, Default)]
pub struct PrefixList {
    rules: Rules<PrefixRule>,
    /// Made when a list that is not short is used for the first time.
    index: OnceLock<Index>,
}

impl std::fmt::Debug for PrefixList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.rules.fmt(f)
    }
}

impl PartialEq for PrefixList {
    fn eq(&self, o: &PrefixList) -> bool {
        self.rules == o.rules
    }
}

impl Eq for PrefixList {}

/// Up to here, going through the rules is as fast.
const SHORT_LIST: usize = 8;

/// Where the rules of a list are that can match a prefix. Going through thousands of them for
/// each route takes longer than everything else that is done with it.
#[derive(Clone, Default)]
struct Index {
    /// The numbers of the rules with this prefix, in order.
    by_prefix: HashMap<Prefix, Vec<u32>>,
    /// The lengths of these prefixes, ascending.
    lengths: Vec<u8>,
    /// The first `any`.
    any: Option<u32>,
}

impl Index {
    fn new(rules: &BTreeMap<u32, (bool, PrefixRule)>) -> Index {
        let mut x = Index::default();
        for (seq, (_, r)) in rules {
            match r.prefix {
                Some(p) => x.by_prefix.entry(p).or_default().push(*seq),
                None => drop(x.any.get_or_insert(*seq)),
            }
        }
        x.lengths = x.by_prefix.keys().map(|p| p.len()).collect::<BTreeSet<_>>().into_iter().collect();
        x
    }
}

/// A rule of a prefix list.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rule {
    pub permit: bool,
    /// `None`: any.
    pub prefix: Option<Prefix>,
    pub ge: Option<u8>,
    pub le: Option<u8>,
}

impl PrefixList {
    /// All rules, in the order in which they are tried.
    pub fn rules(&self) -> impl Iterator<Item = Rule> + '_ {
        self.rules.rules.values().map(|(permit, r)| Rule { permit: *permit, prefix: r.prefix, ge: r.ge, le: r.le })
    }

    pub fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The first rule whose prefix contains an address, without regard to `ge` and
    /// `le`. That is how multicast looks up groups and sources.
    pub fn address(&self, a: IpAddr) -> Option<Rule> {
        self.rules().find(|r| r.prefix.is_none_or(|p| p.contains(a)))
    }

    pub fn permits(&self, p: &Prefix) -> bool {
        let rules = &self.rules.rules;
        // Only a description.
        if rules.is_empty() {
            return true;
        }
        if rules.len() <= SHORT_LIST {
            return self.rules.first(|r| r.matches(p)).unwrap_or(false);
        }
        let x = self.index.get_or_init(|| Index::new(rules));
        let mut first = x.any;
        for len in x.lengths.iter().copied().take_while(|l| *l <= p.len()) {
            if let Some(seqs) = x.by_prefix.get(&Prefix::new(p.addr(), len)) {
                let found = seqs.iter().copied().take_while(|s| first.is_none_or(|f| *s < f)).find(|s| rules[s].1.matches(p));
                first = found.or(first);
            }
        }
        first.is_some_and(|s| rules[&s].0)
    }

    pub(crate) fn configure(&mut self, v6: bool, no: bool, w: &[&str]) -> Result {
        self.index.take();
        self.rules.configure(no, w, "description", |w| {
            let max = if v6 { 128 } else { 32 };
            let Some((what, mut opt)) = w.split_first() else { return Err("prefix missing".into()) };
            let mut r = PrefixRule { prefix: None, ge: None, le: None };
            if *what != "any" {
                let p: Prefix = what.parse()?;
                if p.is_ipv6() != v6 {
                    return Err(format!("{p} is of the wrong address family").into());
                }
                r.prefix = Some(p);
            }
            while let [k @ ("ge" | "le"), n, rest @ ..] = opt {
                let n = Some(num(n, 0, max)?);
                *if *k == "ge" { &mut r.ge } else { &mut r.le } = n;
                opt = rest;
            }
            if let Some(x) = opt.first() {
                return Err(format!("unexpected '{x}'").into());
            }
            let len = r.prefix.map_or(0, |p| p.len());
            if r.ge.is_some_and(|g| g < len || g > r.le.unwrap_or(max)) || r.le.is_some_and(|l| l < len) {
                return Err("expected: prefix length <= ge <= le".into());
            }
            Ok(r)
        })
    }

    pub(crate) fn config(&self, s: &mut String, v6: bool, name: &str) {
        self.rules.config(s, &format!("{} prefix-list {name}", if v6 { "ipv6" } else { "ip" }), "description");
    }
}

/// Address and wildcard: set bits of the wildcard do not matter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Wild {
    Any,
    Host(IpAddr),
    Net(IpAddr, IpAddr),
}

fn bits(a: IpAddr) -> u128 {
    match a {
        IpAddr::V4(a) => u32::from(a) as u128,
        IpAddr::V6(a) => a.into(),
    }
}

impl Wild {
    fn matches(&self, a: IpAddr) -> bool {
        match self {
            Wild::Any => true,
            Wild::Host(h) => *h == a,
            Wild::Net(n, w) => (bits(a) ^ bits(*n)) & !bits(*w) == 0,
        }
    }

    /// Returns the rest too.
    fn parse<'a, 'b>(v6: bool, w: &'a [&'b str]) -> Result<(Wild, &'a [&'b str])> {
        let addr = |s: &str| match s.parse::<IpAddr>() {
            Ok(a) if a.is_ipv6() == v6 => Ok(a),
            _ => Err(format!("invalid address '{s}'")),
        };
        Ok(match w {
            ["any", rest @ ..] => (Wild::Any, rest),
            ["host", a, rest @ ..] => (Wild::Host(addr(a)?), rest),
            [a, m, rest @ ..] => {
                let (a, m) = (addr(a)?, addr(m)?);
                // Bits that do not matter are not kept.
                let n = bits(a) & !bits(m);
                let n = if v6 { Ipv6Addr::from(n).into() } else { Ipv4Addr::from(n as u32).into() };
                (Wild::Net(n, m), rest)
            }
            _ => return Err("address missing".into()),
        })
    }

    fn show(&self) -> String {
        match self {
            Wild::Any => "any".into(),
            Wild::Host(h) => format!("host {h}"),
            Wild::Net(n, w) => format!("{n} {w}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum AccessRule {
    Any,
    Prefix(Prefix, bool),
    /// Only an address.
    Standard(Wild),
    /// Source and destination, or for routes address and mask.
    Extended(Wild, Wild),
}

impl Display for AccessRule {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            AccessRule::Any => write!(f, "any"),
            AccessRule::Prefix(p, exact) => write!(f, "{p}{}", if *exact { " exact-match" } else { "" }),
            AccessRule::Standard(Wild::Host(h)) => write!(f, "{h}"),
            AccessRule::Standard(w) => write!(f, "{}", w.show()),
            AccessRule::Extended(a, b) => {
                let v6 = [a, b].iter().any(|w| matches!(w, Wild::Host(IpAddr::V6(_)) | Wild::Net(IpAddr::V6(_), _)));
                write!(f, "{} {} {}", if v6 { "ipv6" } else { "ip" }, a.show(), b.show())
            }
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AccessList(Rules<AccessRule>);

impl AccessList {
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub fn permits(&self, p: &Prefix) -> bool {
        let hit = |r: &AccessRule| match r {
            AccessRule::Any => true,
            AccessRule::Prefix(q, exact) => p.len() >= q.len() && q.contains(p.addr()) && (!exact || p.len() == q.len()),
            AccessRule::Standard(w) => w.matches(p.addr()),
            AccessRule::Extended(a, m) => {
                let mask = if p.is_ipv6() { Ipv6Addr::from(mask6(!0, p.len())).into() } else { Ipv4Addr::from(mask4(!0, p.len())).into() };
                a.matches(p.addr()) && m.matches(mask)
            }
        };
        self.0.first(hit).unwrap_or(false)
    }

    /// Source and group. Rules with one address look at the group.
    pub fn permits_sg(&self, source: IpAddr, group: IpAddr) -> bool {
        let hit = |r: &AccessRule| match r {
            AccessRule::Any => true,
            AccessRule::Prefix(q, exact) => q.contains(group) && (!exact || *q == Prefix::host(group)),
            AccessRule::Standard(w) => w.matches(group),
            AccessRule::Extended(s, g) => s.matches(source) && g.matches(group),
        };
        self.0.first(hit).unwrap_or(false)
    }

    pub(crate) fn configure(&mut self, v6: bool, no: bool, w: &[&str]) -> Result {
        self.0.configure(no, w, "remark", |w| {
            let (r, rest) = match w {
                ["any", rest @ ..] => (AccessRule::Any, rest),
                [f @ ("ip" | "ipv6"), rest @ ..] if (*f == "ipv6") == v6 => {
                    let (a, rest) = Wild::parse(v6, rest)?;
                    let (b, rest) = Wild::parse(v6, rest)?;
                    (AccessRule::Extended(a, b), rest)
                }
                [p, rest @ ..] if p.contains('/') => {
                    let p: Prefix = p.parse()?;
                    if p.is_ipv6() != v6 {
                        return Err(format!("{p} is of the wrong address family").into());
                    }
                    let exact = rest.first() == Some(&"exact-match");
                    (AccessRule::Prefix(p, exact), if exact { &rest[1..] } else { rest })
                }
                [a] => (AccessRule::Standard(Wild::parse(v6, &["host", a])?.0), &[][..]),
                w => Wild::parse(v6, w).map(|(a, rest)| (AccessRule::Standard(a), rest))?,
            };
            match rest.first() {
                Some(x) => Err(format!("unexpected '{x}'").into()),
                None => Ok(r),
            }
        })
    }

    pub(crate) fn config(&self, s: &mut String, v6: bool, name: &str) {
        self.0.config(s, &format!("{}access-list {name}", if v6 { "ipv6 " } else { "" }), "remark");
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Long lists are looked up in another way, with the same result.
    #[test]
    fn long_prefix_lists() {
        let mut seed = 7u32;
        let mut rand = |n: u32| {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 8) % n
        };
        for (size, any) in [(3, false), (9, true), (60, false), (400, true), (400, false)] {
            let mut l = PrefixList::default();
            for i in 0..size {
                let len = [0, 8, 9, 12, 16, 24][rand(6) as usize];
                let p = Prefix::v4(10 << 24 | rand(8) << 20 | rand(4) << 14, len);
                let more = match rand(4) {
                    0 => format!(" ge {}", len + rand(4) as u8),
                    1 => format!(" le {}", len + rand(4) as u8),
                    2 => format!(" ge {} le {}", len + 1, len + 5),
                    _ => String::new(),
                };
                let what = if any && i == size / 2 { "any".into() } else { format!("{p}{more}") };
                let line = format!("seq {} {} {what}", 2 + rand(5000), verb(rand(2) == 0));
                l.configure(false, false, &line.split(' ').collect::<Vec<_>>()).unwrap();
            }
            for _ in 0..4000 {
                let p = Prefix::v4(10 << 24 | rand(16) << 20 | rand(8) << 14, rand(33) as u8);
                assert_eq!(l.permits(&p), l.rules.first(|r| r.matches(&p)).unwrap_or(false), "{p} in {l:?}");
            }
            // After a change it is looked up anew.
            let p = Prefix::v4(172 << 24, 9);
            for no in [false, true] {
                l.configure(false, no, &["seq", "1", "permit", "172.0.0.0/8", "le", "9"]).unwrap();
                assert_eq!(l.permits(&p), !no || l.rules.first(|r| r.matches(&p)).unwrap_or(false));
            }
        }
    }

    #[test]
    #[ignore = "measures"]
    fn speed() {
        for n in [100u32, 1000, 10_000] {
            let mut l = PrefixList::default();
            for i in 0..n {
                l.configure(false, false, &["seq", &(i + 1).to_string(), "permit", &format!("{}/24", Ipv4Addr::from(10 << 24 | i << 8))]).unwrap();
            }
            let t = std::time::Instant::now();
            let hits = (0..200_000u32).filter(|i| l.permits(&Prefix::v4(10 << 24 | (i % (2 * n)) << 8, 24))).count();
            println!("{n}: {} ns, {hits}", t.elapsed().as_nanos() / 200_000);
        }
    }
}
