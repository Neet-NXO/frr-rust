//! A configuration as a tree: merging what the modules report, printing, and
//! the difference between two.

use module_api::config::{parse, ConfigLine, Cursor, Section};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    pub line: String,
    /// Set if the statement opens a section.
    pub section: Option<Section>,
    pub sub: List,
}

/// Statements in order. Prefix lists can have tens of thousands, so they are
/// found by a table.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct List {
    nodes: Vec<Node>,
    index: HashMap<Box<str>, usize>,
}

impl List {
    fn without(self, what: impl Fn(&str) -> bool) -> List {
        let mut l = List::default();
        for n in self.nodes.into_iter().filter(|n| !what(&n.line)) {
            l.index.insert(key(&n.line, n.section).into(), l.nodes.len());
            l.nodes.push(n);
        }
        l
    }
}

impl std::ops::Deref for List {
    type Target = [Node];
    fn deref(&self) -> &[Node] {
        &self.nodes
    }
}

impl List {
    fn find(&self, line: &str, s: Option<Section>) -> Option<usize> {
        self.index.get(key(line, s)).copied()
    }

    fn place(&mut self, line: &str, section: Option<Section>) -> usize {
        if let Some(i) = self.find(line, section) {
            let n = &mut self.nodes[i];
            if line.len() > n.line.len() {
                n.line = line.into();
            }
            n.section = n.section.or(section);
            return i;
        }
        self.index.insert(key(line, section).into(), self.nodes.len());
        self.nodes.push(Node { line: line.into(), section, sub: List::default() });
        self.nodes.len() - 1
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree {
    pub top: List,
}

/// `interface eth0` and `interface eth0 vrf RED` are the same section.
fn key(line: &str, s: Option<Section>) -> &str {
    match s {
        Some(Section::Interface) => line.split(" vrf ").next().unwrap_or(line),
        _ => line,
    }
}

fn differences(old: &[Node], new: &[Node], depth: usize, o: &mut String) {
    fn all(sign: char, n: &Node, depth: usize, o: &mut String) {
        *o += &format!("{sign}{:depth$}{}\n", "", n.line);
        n.sub.iter().for_each(|n| all(sign, n, depth + 1, o));
    }
    let keys = |l: &[Node]| l.iter().map(|n| key(&n.line, n.section).to_string()).collect::<Vec<_>>();
    for op in similar::capture_diff_slices(similar::Algorithm::Myers, &keys(old), &keys(new)) {
        let (_, a, b) = op.as_tag_tuple();
        if let similar::DiffOp::Equal { .. } = op {
            for (a, b) in old[a].iter().zip(&new[b]) {
                let mut inside = String::new();
                differences(&a.sub, &b.sub, depth + 1, &mut inside);
                if a.line != b.line {
                    *o += &format!("-{:depth$}{}\n+{:depth$}{}\n{inside}", "", a.line, "", b.line);
                } else if !inside.is_empty() {
                    *o += &format!(" {:depth$}{}\n{inside}", "", a.line);
                }
            }
        } else {
            old[a].iter().for_each(|n| all('-', n, depth, o));
            new[b].iter().for_each(|n| all('+', n, depth, o));
        }
    }
}

/// Position of a top-level statement in the output. Definitions come before their use.
fn rank(n: &Node) -> u32 {
    order(n.section, &n.line)
}

/// The same for a statement or its `no` somewhere in it.
fn position(l: &ConfigLine) -> u32 {
    match l.path.first() {
        Some((s, head)) => order(Some(*s), head),
        None => {
            let w = l.words().1;
            order(Section::Top.opens(&w), &w.join(" "))
        }
    }
}

fn order(section: Option<Section>, line: &str) -> u32 {
    use Section::*;
    if let Some(s) = section {
        return match s {
            Vrf => 20,
            Interface => 30,
            Pseudowire => 31,
            NexthopGroup => 32,
            KeyChain => 33,
            RouteMap => 60,
            PbrMap => 61,
            Rpki => 65,
            Bfd => 66,
            SegmentRouting => 67,
            LineVty => 90,
            _ => 70,
        };
    }
    let w: Vec<&str> = line.trim_start_matches("no ").split(' ').collect();
    match w[..] {
        ["frr", ..] => 0,
        ["hostname" | "domainname" | "service" | "log" | "password" | "agentx" | "enable" | "banner", ..] => 1,
        ["debug", ..] => 2,
        ["ip" | "ipv6", "forwarding" | "nht" | "router-id", ..] | ["router-id", ..] => 10,
        ["ip" | "ipv6", "route" | "mroute", ..] => 40,
        ["ip" | "ipv6", "prefix-list", ..] | ["access-list" | "mac", ..] | ["ipv6", "access-list", ..] => 50,
        ["bgp", ..] => 51,
        _ => 12,
    }
}

impl Tree {
    pub fn parse(text: &str) -> Tree {
        let mut t = Tree::default();
        t.read(text, Cursor::default());
        t
    }

    /// Add what a module has written. Statements that are there already are not repeated.
    pub fn merge(&mut self, text: &str) {
        self.read(text, Cursor::written());
    }

    fn read(&mut self, text: &str, mut c: Cursor) {
        for l in text.lines() {
            let Some(l) = c.feed(l) else { continue };
            let opens = (c.path().len() > l.path.len()).then(|| c.section());
            self.put(&l, opens);
        }
    }

    pub fn add(&mut self, l: &ConfigLine) {
        let mut c = Cursor::default();
        l.path.iter().for_each(|p| drop(c.feed(&p.1)));
        c.feed(&l.line);
        let opens = (c.path().len() > l.path.len()).then(|| c.section());
        self.put(l, opens);
    }

    /// Take out what a `no` statement is about: what is or begins with its words.
    pub fn remove(&mut self, l: &ConfigLine) {
        let mut list = &mut self.top;
        for (s, head) in l.path.iter() {
            let Some(i) = list.find(head, Some(*s)) else { return };
            list = &mut list.nodes[i].sub;
        }
        let what = l.line.strip_prefix("no ").unwrap_or(&l.line);
        list.nodes.retain(|n| !n.line.strip_prefix(what).is_some_and(|r| r.is_empty() || r.starts_with(' ')));
        list.index = list.nodes.iter().enumerate().map(|(i, n)| (key(&n.line, n.section).into(), i)).collect();
    }

    fn put(&mut self, l: &ConfigLine, opens: Option<Section>) {
        let mut list = &mut self.top;
        for (s, head) in l.path.iter() {
            let i = list.place(head, Some(*s));
            list = &mut list.nodes[i].sub;
        }
        list.place(&l.line, opens);
    }

    pub fn render(&self) -> String {
        let mut top: Vec<&Node> = self.top.iter().collect();
        top.sort_by_key(|n| rank(n));
        let mut s = String::from("!\n");
        let mut last = None;
        for n in top {
            let r = rank(n);
            if last.is_some_and(|l| l != r) {
                s.push_str("!\n");
            }
            write(&mut s, n, 0);
            if n.section.is_some() {
                s.push_str("!\n");
                last = None;
            } else {
                last = Some(r);
            }
        }
        if last.is_some() {
            s.push_str("!\n");
        }
        s
    }

    pub fn is_empty(&self) -> bool {
        self.top.is_empty()
    }

    /// What is different in `new`: `-` before lines that are gone, `+` before those that
    /// are new, with the sections that they are in. Empty if nothing is.
    pub fn compare(&self, new: &Tree) -> String {
        let sorted = |t: &Tree| {
            let mut v: Vec<Node> = t.top.iter().cloned().collect();
            v.sort_by_key(rank);
            v
        };
        let mut o = String::new();
        differences(&sorted(self), &sorted(new), 0, &mut o);
        o
    }

    pub fn contains(&self, l: &ConfigLine) -> bool {
        let mut list = &self.top;
        for (s, head) in l.path.iter() {
            let Some(i) = list.find(head, Some(*s)) else { return false };
            list = &list.nodes[i].sub;
        }
        list.iter().any(|n| n.line == l.line)
    }

    /// Is there, within these sections, a statement that is or begins with this one?
    pub fn has(&self, path: &[String], line: &str) -> bool {
        let mut list = &self.top;
        for p in path {
            let Some(n) = list.iter().find(|n| n.section.is_some() && n.line == *p) else { return false };
            list = &n.sub;
        }
        list.iter().any(|n| n.line.strip_prefix(line).is_some_and(|r| r.is_empty() || r.starts_with(' ')))
    }

    /// Statements that turn `self` into `new`: first what goes, then what comes. What
    /// refers to something goes before it and comes after it.
    ///
    /// The host does not know which statements replace each other. With
    /// `replace`, a statement that seems to be replaced (only the last word
    /// differs) is not negated first, which spares neighbours a restart. If that
    /// was wrong the result differs from `new`, and a second round without
    /// `replace` sets it right.
    pub fn diff(&self, new: &Tree, replace: bool) -> Vec<ConfigLine> {
        let (mut gone, mut come) = (vec![], vec![]);
        differ(&self.top, &new.top, &mut vec![], replace, &mut gone, &mut come);
        gone.sort_by_cached_key(position);
        gone.reverse();
        come.sort_by_cached_key(position);
        gone.append(&mut come);
        gone
    }

    /// Leave out statements that are not in a section.
    pub fn without(self, what: impl Fn(&str) -> bool) -> Tree {
        Tree { top: self.top.without(what) }
    }
}

fn write(s: &mut String, n: &Node, depth: usize) {
    let indent = " ".repeat(depth);
    s.push_str(&indent);
    s.push_str(&n.line);
    s.push('\n');
    if let Some(sec) = n.section {
        // First what is set here: the sections in it can refer to that, as an address family
        // to neighbours.
        n.sub.iter().filter(|c| c.section.is_none()).chain(n.sub.iter().filter(|c| c.section.is_some())).for_each(|c| write(s, c, depth + 1));
        s.push_str(&indent);
        s.push_str(sec.end());
        s.push('\n');
    }
}

pub fn negate(l: &str) -> String {
    l.strip_prefix("no ").map_or_else(|| format!("no {l}"), str::to_string)
}

/// Sections that cannot be removed with `no`, or whose removal would do more
/// than take back the configuration.
fn emptied_only(n: &Node) -> bool {
    match n.section {
        Some(Section::BgpAf | Section::LdpAf | Section::LineVty) => true,
        // `no interface` deletes virtual interfaces from the system.
        Some(Section::Interface) => !n.sub.iter().any(|l| l.line.starts_with("type ")),
        _ => false,
    }
}

type Path = Vec<(Section, Arc<str>)>;

fn differ(old: &List, new: &List, path: &mut Path, replace: bool, gone: &mut Vec<ConfigLine>, come: &mut Vec<ConfigLine>) {
    let at = |path: &Path, line: String| ConfigLine { path: path.as_slice().into(), line };
    let head = |l: &str| l.rsplit_once(' ').map(|x| x.0.to_string());
    let find = |l: &List, n: &Node| l.find(&n.line, n.section);
    let none = List::default();
    // Beginnings of the statements that are new here.
    let fresh: HashSet<String> = if replace { new.iter().filter(|m| find(old, m).is_none()).filter_map(|m| head(&m.line)).collect() } else { HashSet::new() };
    for n in old.iter() {
        let kept = find(new, n);
        match (n.section, kept) {
            (Some(s), k) if k.is_some() || emptied_only(n) => {
                path.push((s, n.line.as_str().into()));
                let sub = k.map_or(&none, |k| &new[k].sub);
                differ(&n.sub, sub, path, replace, gone, come);
                path.pop();
            }
            (_, Some(_)) => {}
            (None, None) if head(&n.line).is_some_and(|h| fresh.contains(&h)) => {}
            (_, None) => gone.push(at(path, negate(&n.line))),
        }
    }
    for n in new.iter() {
        if find(old, n).is_some_and(|i| n.section.is_none() || old[i].line == n.line) {
            continue;
        }
        let known = find(old, n).is_some();
        come.push(at(path, n.line.clone()));
        if let (Some(s), false) = (n.section, known) {
            path.push((s, n.line.as_str().into()));
            differ(&none, &n.sub, path, replace, gone, come);
            path.pop();
        }
    }
}

/// Words that begin those of a statement, as in `ip prefix` for `ip prefix-list P ...`.
/// Returns how many of them it takes, and whether they are the same.
fn fits(line: &str, w: &[&str]) -> Option<(usize, bool)> {
    let of = |line: &str| {
        let l: Vec<&str> = line.split(' ').collect();
        let n = w.len().min(l.len());
        (0..n).all(|i| l[i].starts_with(w[i])).then(|| (n, l[..n] == w[..n]))
    };
    of(line).or_else(|| of(line.strip_prefix("no ")?))
}

fn select(list: &List, w: &[&str]) -> List {
    let mut out = List::default();
    let found: Vec<(&Node, Option<(usize, bool)>)> = list.iter().map(|n| (n, fits(&n.line, w))).collect();
    // `neighbor 10.0.0.1` is not about 10.0.0.11 if there is such a neighbor.
    let exact = found.iter().any(|(_, f)| *f == Some((w.len(), true)));
    for (n, f) in found {
        match f {
            Some((k, same)) if k == w.len() => {
                if same || !exact {
                    let i = out.place(&n.line, n.section);
                    out.nodes[i].sub = n.sub.clone();
                }
            }
            // The rest is about what is in it. Or else all of it may be.
            f if n.section.is_some() => {
                let sub = select(&n.sub, &w[f.map_or(0, |f| f.0)..]);
                if !sub.is_empty() {
                    let i = out.place(&n.line, n.section);
                    out.nodes[i].sub = sub;
                }
            }
            _ => {}
        }
    }
    out
}

impl Tree {
    /// The section that these statements open, with the sections around it.
    pub fn section(&self, path: &[&str]) -> Tree {
        fn go(list: &List, path: &[&str]) -> List {
            let mut out = List::default();
            let Some((head, rest)) = path.split_first() else { return list.clone() };
            // `router bgp` can stand for `router bgp 65000`.
            let longer = |n: &&Node| n.line.strip_prefix(head).is_some_and(|r| r.starts_with(' ') && !r.contains(" vrf "));
            let sections = || list.iter().filter(|n| n.section.is_some());
            let found = sections().find(|n| key(&n.line, n.section) == key(head, n.section)).or_else(|| sections().find(longer));
            if let Some(n) = found {
                let i = out.place(&n.line, n.section);
                out.nodes[i].sub = go(&n.sub, rest);
            }
            out
        }
        Tree { top: go(&self.top, path) }
    }

    /// Statements below the section at `path` that begin like this, wherever they are.
    pub fn about(&self, path: &[&str], words: &[&str]) -> Tree {
        fn go(list: &List, depth: usize, w: &[&str]) -> List {
            if depth == 0 {
                return select(list, w);
            }
            let mut out = List::default();
            for n in list.iter() {
                let sub = go(&n.sub, depth - 1, w);
                if !sub.is_empty() {
                    let i = out.place(&n.line, n.section);
                    out.nodes[i].sub = sub;
                }
            }
            out
        }
        Tree { top: go(&self.section(path).top, path.len(), words) }
    }
}

/// The statements of a text with their line numbers.
pub fn numbered(text: &str) -> (Vec<ConfigLine>, Vec<usize>) {
    let mut c = Cursor::default();
    text.lines().enumerate().filter_map(|(i, l)| Some((c.feed(l)?, i + 1))).unzip()
}

/// The statements that a module has written.
pub fn written(text: &str) -> Vec<ConfigLine> {
    let mut c = Cursor::written();
    text.lines().filter_map(|l| c.feed(l)).collect()
}

/// Statements of `a` that `b` does not have, except those that only open a section which
/// is there.
pub fn missing(a: &Tree, b: &Tree) -> Vec<ConfigLine> {
    lines(a).into_iter().filter(|l| !b.contains(l)).collect()
}

/// A statement with the sections that it is in.
pub fn place(l: &ConfigLine) -> String {
    l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" / ")
}

pub fn lines(t: &Tree) -> Vec<ConfigLine> {
    parse(&t.render())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal() {
        let mut t = Tree::parse("router bgp 1\n neighbor A remote-as 2\n neighbor AB remote-as 2\n neighbor A shutdown\nexit\n");
        parse("router bgp 1\n no neighbor A\n no network 1.0.0.0/8\n").iter().filter(|l| l.words().0).for_each(|l| t.remove(l));
        assert_eq!(t.render(), "!\nrouter bgp 1\n neighbor AB remote-as 2\nexit\n!\n");
        parse("no router bgp 1").iter().for_each(|l| t.remove(l));
        assert!(t.is_empty());
    }

    const A: &str = "router bgp 1
 neighbor 10.0.0.1 remote-as 2
 address-family ipv4 unicast
  network 1.0.0.0/8
  network 2.0.0.0/8
 exit-address-family
exit
interface eth0
 mtu 1500
 ip address 10.0.0.2/24
exit
hostname a
";

    #[test]
    fn merges_and_sorts() {
        let mut t = Tree::parse(A);
        t.merge("interface eth0 vrf RED\n ip ospf cost 5\n mtu 1500\nexit\nip prefix-list P seq 5 permit any\n");
        t.merge("ip prefix-list P seq 5 permit any\nhostname a");
        assert_eq!(t.render(), "!
hostname a
!
interface eth0 vrf RED
 mtu 1500
 ip address 10.0.0.2/24
 ip ospf cost 5
exit
!
ip prefix-list P seq 5 permit any
!
router bgp 1
 neighbor 10.0.0.1 remote-as 2
 address-family ipv4 unicast
  network 1.0.0.0/8
  network 2.0.0.0/8
 exit-address-family
exit
!
");
        assert_eq!(Tree::parse(&t.render()).render(), t.render());
    }

    #[test]
    fn large_configurations() {
        let t = std::time::Instant::now();
        let list = |n: std::ops::Range<u32>| n.map(|i| format!("ip prefix-list P seq {i} permit 10.{}.{}.0/24\n", i >> 8, i & 255)).collect::<String>();
        let (a, b) = (Tree::parse(&list(1..50_000)), Tree::parse(&list(1000..50_500)));
        assert_eq!(a.diff(&b, false).len(), 999 + 500);
        assert!(t.elapsed().as_secs() < 20, "{:?}", t.elapsed());
    }

    #[test]
    fn difference() {
        let show = |v: Vec<ConfigLine>| v.iter().map(|l| l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" > ")).collect::<Vec<_>>();
        let (a, b) = (Tree::parse(A), Tree::parse("router bgp 1\n neighbor 10.0.0.1 remote-as 3\n address-family ipv4 unicast\n  network 1.0.0.0/8\nexit\nrouter ospf\n network 0.0.0.0/0 area 0\n"));
        assert_eq!(show(a.diff(&b, true)), [
            "router bgp 1 > address-family ipv4 unicast > no network 2.0.0.0/8",
            "interface eth0 > no ip address 10.0.0.2/24",
            "interface eth0 > no mtu 1500",
            "no hostname a",
            "router bgp 1 > neighbor 10.0.0.1 remote-as 3",
            "router ospf",
            "router ospf > network 0.0.0.0/0 area 0",
        ]);
        assert_eq!(show(a.diff(&b, false))[1], "router bgp 1 > no neighbor 10.0.0.1 remote-as 2");
        assert_eq!(show(Tree::parse("no ip forwarding").diff(&Tree::default(), true)), ["ip forwarding"]);
        assert!(a.diff(&a, true).is_empty());
    }
}
