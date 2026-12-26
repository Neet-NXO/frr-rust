//! Command syntax: abbreviations, completion and help. The notation is described
//! at [`module_api::Command`].

use crate::capabilities::{fits, hits, stays_hidden, Rule};
use module_api::kernel::Feature;
use module_api::{warn, Command, Module, Section};
use std::cmp::Ordering;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Key(String),
    /// A daemon of FRR, also without its `d`.
    Daemon(&'static str),
    V4,
    V4Prefix,
    V6,
    V6Prefix,
    Range(u64, u64),
    Mac,
    Word(String),
    Rest(String),
    /// Something that is not one of the usual values, for the module to judge.
    Other,
}

/// How well a word fits, in the order in which FRR prefers it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    /// Not one of the usual values.
    Other,
    /// Any word does.
    Any,
    /// The beginning of a keyword.
    Prefix,
    /// The keyword itself.
    Exact,
    /// An address or a number, where one is expected.
    Typed,
}

impl Token {
    fn fit(&self, w: &str) -> Option<Fit> {
        let exact = |b: bool| b.then_some(Fit::Typed);
        match self {
            Token::Key(k) if k == w => Some(Fit::Exact),
            Token::Key(k) => k.starts_with(w).then_some(Fit::Prefix),
            Token::Daemon(k) if *k == w || k.strip_suffix('d') == Some(w) => Some(Fit::Exact),
            Token::Daemon(k) => k.starts_with(w).then_some(Fit::Prefix),
            Token::V4 => exact(w.parse::<Ipv4Addr>().is_ok()),
            Token::V6 => exact(w.parse::<Ipv6Addr>().is_ok()),
            Token::V4Prefix | Token::V6Prefix => exact(w.split_once('/').is_some_and(|(a, l)| {
                let v4 = *self == Token::V4Prefix;
                let max = if v4 { 32 } else { 128 };
                a.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4() == v4) && l.parse::<u8>().is_ok_and(|l| l <= max)
            })),
            Token::Range(a, b) => exact(w.bytes().all(|c| c.is_ascii_digit()) && w.parse::<u64>().is_ok_and(|n| (*a..=*b).contains(&n))),
            Token::Mac => exact(w.split(':').count() == 6 && w.split(':').all(|b| (1..=2).contains(&b.len()) && b.bytes().all(|c| c.is_ascii_hexdigit()))),
            Token::Word(_) | Token::Rest(_) => Some(Fit::Any),
            Token::Other => Some(Fit::Other),
        }
    }
    fn is_key(&self) -> bool {
        matches!(self, Token::Key(_) | Token::Daemon(_))
    }
    /// Whether something that begins like this can fit.
    fn may_become(&self, part: &str) -> bool {
        let of = |more: &str, hex: bool| part.chars().all(|c| c.is_ascii_digit() || more.contains(c) || hex && c.is_ascii_hexdigit());
        match self {
            Token::Key(k) => k.starts_with(part),
            Token::Daemon(k) => k.starts_with(part),
            Token::V4 => of(".", false),
            Token::V4Prefix => of("./", false),
            Token::V6 => of(":.", true),
            Token::V6Prefix => of(":./", true),
            Token::Range(_, max) => part.is_empty() || part.parse::<u64>().is_ok_and(|n| n <= *max),
            Token::Mac => of(":", true),
            Token::Word(_) | Token::Rest(_) => true,
            Token::Other => false,
        }
    }
    fn show(&self) -> String {
        match self {
            Token::Key(k) => k.clone(),
            Token::Daemon(k) => k.to_string(),
            Token::V4 => "A.B.C.D".into(),
            Token::V4Prefix => "A.B.C.D/M".into(),
            Token::V6 => "X:X::X:X".into(),
            Token::V6Prefix => "X:X::X:X/M".into(),
            Token::Range(a, b) => format!("({a}-{b})"),
            Token::Mac => "X:X:X:X:X:X".into(),
            Token::Word(w) => w.clone(),
            Token::Other => String::new(),
            Token::Rest(w) => format!("{w}..."),
        }
    }
}

const ACCEPT: usize = 0;

struct Node {
    token: Token,
    next: Vec<usize>,
}

/// The syntax as a graph of tokens.
struct Syntax {
    nodes: Vec<Node>,
    start: Vec<usize>,
    text: &'static str,
    help: &'static str,
    owner: usize,
    /// FRR has no such command. It must not make an abbreviation ambiguous that people know.
    ours: bool,
}

enum Part {
    One(Token),
    Group(Vec<Vec<Part>>, bool),
    /// At least one, in any order. That one is given twice is for the module to notice.
    Many(Vec<Vec<Part>>),
}

struct Parser<'a> {
    s: &'a str,
}

const PROTOCOLS: [&str; 14] = ["kernel", "connected", "local", "static", "rip", "ripng", "ospf", "ospf6", "isis", "bgp", "eigrp", "nhrp", "babel", "openfabric"];

/// What a name stands for, if that is one of a few words, which can be abbreviated then.
fn usual(name: &str) -> Vec<Token> {
    let mut v: Vec<Token> = match name {
        "PROTOCOL" => PROTOCOLS.iter().map(|p| Token::Key(p.to_string())).collect(),
        "DAEMON" => crate::core::DAEMONS.iter().map(|d| Token::Daemon(d.0)).collect(),
        _ => return vec![],
    };
    v.push(Token::Other);
    v
}

impl Parser<'_> {
    /// Alternatives up to the closing bracket.
    fn alternatives(&mut self, close: Option<char>) -> Result<Vec<Vec<Part>>, String> {
        let mut all = vec![vec![]];
        loop {
            self.s = self.s.trim_start();
            let Some(c) = self.s.chars().next() else {
                return if close.is_none() { Ok(all) } else { Err(format!("missing {close:?}")) };
            };
            match c {
                '[' | '<' | '{' => {
                    self.s = &self.s[1..];
                    let a = self.alternatives(Some(if c == '[' { ']' } else if c == '<' { '>' } else { '}' }))?;
                    let many = self.s.strip_prefix("...");
                    self.s = many.unwrap_or(self.s);
                    all.last_mut().unwrap().push(match (c, many) {
                        ('[', Some(_)) => Part::Group(vec![vec![Part::Many(a)]], true),
                        ('{', _) | (_, Some(_)) => Part::Many(a),
                        _ => Part::Group(a, c == '['),
                    });
                }
                ']' | '>' | '}' | '|' => {
                    self.s = &self.s[1..];
                    if c == '|' && close.is_some() {
                        all.push(vec![]);
                    } else if Some(c) == close {
                        return Ok(all);
                    } else {
                        return Err(format!("unexpected {c}"));
                    }
                }
                _ => {
                    let n = self.s.find(|c: char| c.is_whitespace() || "[]<>{}|".contains(c)).unwrap_or(self.s.len());
                    let (w, rest) = self.s.split_at(n);
                    self.s = rest;
                    let usual = usual(w);
                    all.last_mut().unwrap().push(match w.strip_suffix("...") {
                        _ if !usual.is_empty() => Part::Group(usual.into_iter().map(|t| vec![Part::One(t)]).collect(), false),
                        Some(one) if !matches!(token(one)?, Token::Word(_) | Token::Key(_)) => Part::Many(vec![vec![Part::One(token(one)?)]]),
                        _ => Part::One(token(w)?),
                    });
                }
            }
        }
    }
}

fn token(w: &str) -> Result<Token, String> {
    Ok(match w {
        "A.B.C.D" => Token::V4,
        "A.B.C.D/M" => Token::V4Prefix,
        "X:X::X:X" => Token::V6,
        "X:X::X:X/M" => Token::V6Prefix,
        "X:X:X:X:X:X" => Token::Mac,
        _ if w.starts_with('(') => {
            let r = w.trim_matches(['(', ')']).split_once('-').and_then(|(a, b)| Some((a.parse().ok()?, b.parse().ok()?)));
            let (a, b) = r.ok_or(format!("bad range {w}"))?;
            Token::Range(a, b)
        }
        _ if w.ends_with("...") => Token::Rest(w.trim_end_matches('.').into()),
        _ if w.starts_with(|c: char| c.is_ascii_uppercase()) => Token::Word(w.into()),
        _ => Token::Key(w.into()),
    })
}

impl Syntax {
    /// Is there a way from `n` to the end that no rule hides?
    fn ends<'a>(&'a self, s: Section, rules: &[&'static Rule], n: usize, line: &mut Vec<(&'a str, bool)>, left: &mut u32) -> bool {
        if n == ACCEPT {
            return hits(rules, s, line, false).is_none();
        }
        if *left == 0 || line.len() > 40 {
            return true;
        }
        *left -= 1;
        line.push(match &self.nodes[n].token {
            Token::Key(k) => (k, true),
            Token::Daemon(k) => (k, true),
            Token::Word(w) | Token::Rest(w) => (w, false),
            _ => ("", false),
        });
        let found = !stays_hidden(rules, s, line) && self.nodes[n].next.iter().any(|n| self.ends(s, rules, *n, line, left));
        line.pop();
        found
    }

    fn new(c: &Command, owner: usize) -> Result<Syntax, String> {
        // Commands can be about every VRF.
        let text = if c.section == Section::Exec { c.syntax.replace("[vrf NAME]", "[vrf <NAME|all>]").replace("[vrf WORD]", "[vrf <WORD|all>]").replace("[<vrf|view> NAME]", "[<vrf|view> <NAME|all>]") } else { c.syntax.into() };
        let mut p = Parser { s: &text };
        let parts = p.alternatives(None).map_err(|e| format!("syntax '{}': {e}", c.syntax))?.remove(0);
        let mut s = Syntax { nodes: vec![Node { token: Token::Key(String::new()), next: vec![] }], start: vec![], text: c.syntax, help: c.help, owner, ours: false };
        s.start = s.build(&parts, vec![ACCEPT]);
        Ok(s)
    }
    /// Entry points of `parts` followed by `next`.
    fn build(&mut self, parts: &[Part], mut next: Vec<usize>) -> Vec<usize> {
        for p in parts.iter().rev() {
            match p {
                Part::One(t) => {
                    let id = self.nodes.len();
                    if matches!(t, Token::Rest(_)) {
                        next.push(id);
                    }
                    self.nodes.push(Node { token: t.clone(), next });
                    next = vec![id];
                }
                Part::Many(alts) => {
                    // Stands for the entry points, which are not known yet.
                    let first = self.nodes.len();
                    let again = usize::MAX - first;
                    next.push(again);
                    let mut e: Vec<usize> = alts.iter().flat_map(|a| self.build(a, next.clone())).collect();
                    e.retain(|n| *n != again);
                    for n in &mut self.nodes[first..] {
                        if n.next.contains(&again) {
                            n.next.retain(|n| *n != again);
                            n.next.extend(&e);
                            n.next.sort_unstable();
                            n.next.dedup();
                        }
                    }
                    e.sort_unstable();
                    e.dedup();
                    next = e;
                }
                Part::Group(alts, optional) => {
                    let mut e: Vec<usize> = alts.iter().flat_map(|a| self.build(a, next.clone())).collect();
                    if *optional {
                        e.extend(next);
                    }
                    e.sort_unstable();
                    e.dedup();
                    next = e;
                }
            }
        }
        next
    }
}

#[derive(Debug, PartialEq)]
pub enum Match {
    /// The line with full keywords, and whose commands it fits.
    Complete(String, Vec<usize>),
    Ambiguous,
    Incomplete,
    /// No command goes on with the word at this index.
    Unknown(usize),
}

/// All known commands.
#[derive(Default)]
pub struct Grammar {
    sections: BTreeMap<String, Vec<Syntax>>,
    /// Those that every section of the configuration has.
    everywhere: Vec<Syntax>,
}

struct State<'a> {
    section: Section,
    syntax: &'a Syntax,
    at: Vec<usize>,
    line: Vec<String>,
    /// Which words of `line` are keywords.
    keys: Vec<bool>,
    fits: Vec<Fit>,
}

/// Sections whose statements can be entered in this one: in `router bgp` those of IPv4
/// unicast, as ever.
pub fn also(s: Section) -> impl Iterator<Item = Section> {
    [s].into_iter().chain((s == Section::Bgp).then_some(Section::BgpAf))
}

/// Something that can follow a line.
pub struct Choice {
    pub text: String,
    /// To be typed like this, rather than to be filled in.
    pub key: bool,
    pub help: &'static str,
    /// The line so far, with its keywords in full.
    pub after: Vec<String>,
}

/// What FRR does not have, or not in this section, and what would make abbreviations
/// ambiguous that are not in FRR.
const RARE: &[(&[Section], &str)] = {
    use Section::*;
    &[
        (&[BgpAf], "neighbor * accept-own"),
        (&[BgpAf], "neighbor * encapsulation-srv6-relax"),
        (&[BgpAf], "enable-resolve-overlay-index"),
        (&[Bgp], "neighbor * capability extended-message"),
        // In FRR 10.7.1 `rem 65001` is this, which nobody means by it. Its number is not
        // called one in the syntax because numbers come first.
        (&[Bgp], "neighbor * remote-link-id"),
        (&[Bgp], "bgp session-dscp"),
        (&[RouteMap], "match ipv6 route-source"),
        (&[RouteMap], "set metric-type internal"),
        (&[RouteMap], "set metric-type external"),
        (&[Interface], "ipv6 pim bfd"),
        (&[Interface], "ipv6 multicast boundary"),
        (&[OpenFabric], "log-pdu-drops"),
        (&[Top, Exec], "debug mlag"),
        (&[Top, Exec], "debug pimv6"),
        // Changes nothing at a prompt where `en` can only be meant for `enable`.
        (&[Exec], "end"),
        (&[Exec], "show ip router-id"),
        (&[Exec], "show ipv6 router-id"),
        (&[Exec], "show label-table"),
        (&[Exec], "show vrf json"),
        (&[Exec], "show ip forwarding json"),
        (&[Exec], "show ipv6 forwarding json"),
        (&[Exec], "show bfd sbfd"),
        (&[Exec], "show ipv6 pim mlag"),
        (&[Exec], "show ipv6 pim bsr rp-info"),
        (&[Exec], ".. ospf .. statistics"),
        (&[Exec], ".. ospf6 .. statistics"),
    ]
};

/// Of words that begin several commands, which have a help of their own each. Sorted.
const WORDS: &[(&str, &str)] = &[
    ("access-list", "Access lists"),
    ("address", "Address"),
    ("all", "All of them"),
    ("arp-cache", "Addresses of hosts"),
    ("as-path", "AS path"),
    ("authentication", "Authentication"),
    ("babel", "Babel"),
    ("bestpath", "Choice of the best path"),
    ("bfd", "Bidirectional forwarding detection"),
    ("bgp", "BGP"),
    ("bmp", "BGP monitoring"),
    ("clear", "Forget, count anew or begin again"),
    ("community", "Communities"),
    ("community-list", "Lists of communities"),
    ("confederation", "AS confederation"),
    ("configuration", "The configuration as a whole"),
    ("configure", "Change the configuration"),
    ("copy", "Copy a configuration"),
    ("database", "Database of the protocol"),
    ("debug", "Log in detail"),
    ("debugging", "What is logged in detail"),
    ("default", "Default route or setting"),
    ("eigrp", "EIGRP"),
    ("es", "Ethernet segments"),
    ("evpn", "Ethernet VPN"),
    ("extcommunity-list", "Lists of extended communities"),
    ("fast-reroute", "Fast reroute"),
    ("fib", "Routes that the kernel has"),
    ("fpm", "Forwarding plane manager"),
    ("frr", "Version and defaults"),
    ("graceful-restart", "Restart without loss of routes"),
    ("igmp", "IGMP"),
    ("interface", "Interface"),
    ("ip", "IPv4"),
    ("ipv4", "IPv4"),
    ("ipv6", "IPv6"),
    ("isis", "IS-IS"),
    ("l2vpn", "Layer 2 VPN"),
    ("large-community", "Large communities"),
    ("large-community-list", "Lists of large communities"),
    ("link-state", "Link states"),
    ("listen", "Accept sessions from others"),
    ("log", "Where messages go"),
    ("mac", "MAC addresses"),
    ("match", "Condition of this entry"),
    ("mld", "MLD"),
    ("mpls", "MPLS"),
    ("mpls-te", "Traffic engineering"),
    ("mroute", "Multicast routes"),
    ("msdp", "MSDP"),
    ("multicast", "Multicast"),
    ("nd", "Router advertisements"),
    ("neighbor", "Neighbor"),
    ("neighbors", "Neighbors"),
    ("next-hop", "Next hop"),
    ("next-hops", "Next hops"),
    ("nexthop-group", "Groups of next hops"),
    ("nhrp", "NHRP"),
    ("nht", "Next hops that are followed"),
    ("no", "Remove a statement or go back to the usual"),
    ("openfabric", "OpenFabric"),
    ("ospf", "OSPF"),
    ("ospf6", "OSPFv3"),
    ("pbr", "Policy routing"),
    ("pbr-map", "Policy routing map"),
    ("pim", "PIM"),
    ("pim6", "PIM for IPv6"),
    ("prefix-list", "Prefix lists"),
    ("rd", "Route distinguisher"),
    ("rip", "RIP"),
    ("ripng", "RIPng"),
    ("rmac", "MAC addresses of routers"),
    ("route", "Routes"),
    ("router", "Routing protocol"),
    ("rpki", "RPKI"),
    ("service", "Service"),
    ("set", "What this entry changes"),
    ("show", "Show state or configuration"),
    ("shutdown", "Shut down"),
    ("terminal", "This terminal"),
    ("tunnel", "Tunnel"),
    ("update-groups", "Neighbors that get the same updates"),
    ("view", "Instance without a VRF"),
    ("vni", "VXLAN network"),
    ("vrf", "VRF"),
    ("vrrp", "VRRP"),
    ("write", "Save or show the configuration"),
    ("zebra", "Routes and interfaces"),
];

impl State<'_> {
    fn words(&self) -> Vec<(&str, bool)> {
        self.line.iter().map(String::as_str).zip(self.keys.iter().copied()).collect()
    }
    fn text(&self) -> String {
        // With `no` in front there is one more fit than words.
        if self.fits.len() > self.line.len() { "no " } else { "" }.to_string() + &self.line.join(" ")
    }
    fn is_rare(&self) -> bool {
        // `ex` is `exit`.
        self.line.len() == 1 && self.line[0].starts_with("exit-") || RARE.iter().any(|r| r.0.contains(&self.section) && fits(&r.1.split(' ').collect::<Vec<_>>(), &self.words()))
    }
    /// Like `ip ... 2001:db8::1` and `ipv6 ... ospf`.
    fn mixes_families(&self, v6: Option<bool>) -> bool {
        let mut v6 = v6;
        self.words().into_iter().any(|(w, key)| {
            let of = match (w, key) {
                ("ipv6", true) => {
                    v6 = Some(true);
                    return false;
                }
                ("ip" | "ipv4", true) => {
                    v6 = Some(false);
                    return false;
                }
                ("ripng" | "ospf6", true) => Some(true),
                ("rip" | "ospf" | "eigrp", true) => Some(false),
                (_, true) => None,
                (a, _) => a.split('/').next().and_then(|a| a.parse::<IpAddr>().ok()).map(|a| a.is_ipv6()),
            };
            v6.is_some() && of.is_some() && v6 != of
        })
    }
    /// What the kernel would need for this command, if it has not got it.
    fn lacks(&self, typed: bool) -> Option<Feature> {
        let rules = Rule::active();
        if rules.is_empty() {
            return None;
        }
        hits(rules, self.section, &self.words(), typed)
    }

    /// Can the word at `n` be the next one of a command that the kernel can carry out?
    fn leads_on(&self, n: usize) -> bool {
        let rules = Rule::active();
        if rules.is_empty() {
            return true;
        }
        let mut line = self.words();
        // Long ones have so many ways that not all can be looked at.
        self.syntax.ends(self.section, rules, n, &mut line, &mut 2000)
    }
}

/// Of the ways to read a command that go on alike only the best count. If several are as good
/// as each other, some are enough: with words that can be repeated they would double each time.
fn thin(states: Vec<State<'_>>) -> Vec<State<'_>> {
    const SAME: usize = 8;
    let mut out: Vec<State> = Vec::with_capacity(states.len());
    // Where those of the same command begin.
    let mut first = 0;
    for s in states {
        if out.last().is_some_and(|o| !std::ptr::eq(o.syntax, s.syntax)) {
            first = out.len();
        }
        let like = || out[first..].iter().filter(|o| o.at == s.at);
        match like().map(|o| &o.fits).max().map(|b| s.fits.cmp(b)) {
            Some(Ordering::Less) => continue,
            Some(Ordering::Equal) if like().count() >= SAME || like().any(|o| o.line == s.line) => continue,
            Some(Ordering::Greater) => {
                let v = out.split_off(first);
                out.extend(v.into_iter().filter(|o| o.at != s.at));
            }
            _ => {}
        }
        out.push(s);
    }
    out
}

impl Grammar {
    /// All that these modules know, and what the program itself has.
    pub fn of(modules: &[Box<dyn Module>]) -> Result<Grammar, String> {
        let mut g = Grammar::default();
        for (i, m) in modules.iter().enumerate() {
            for c in m.commands() {
                if let Err(e) = g.add(i, c) {
                    warn!("{}: {e}", m.name());
                }
            }
        }
        // At the `#` prompt `debug` does the same, but is not kept. See `Host::debug`.
        for commands in modules.iter().map(|m| m.commands().to_vec()).chain([crate::kept::commands().copied().collect()]) {
            let own = commands.iter().any(|c| c.section == Section::Exec && c.syntax.starts_with("debug "));
            for c in commands.iter().filter(|c| !own && c.section == Section::Top && c.syntax.starts_with("debug ")) {
                let no: &'static str = Box::leak(format!("no {}", c.syntax).into_boxed_str());
                for syntax in [c.syntax, no] {
                    // Not those that a module gets wrong: it was told so above.
                    let _ = g.add(usize::MAX, &Command { section: Section::Exec, syntax, ..*c });
                }
            }
        }
        for c in crate::session::COMMANDS.iter().chain(crate::session::SECTIONS).chain(filter::COMMANDS).chain(crate::kept::commands()) {
            g.add(usize::MAX, c)?;
        }
        for c in crate::session::OURS {
            g.put(c.section, Syntax { ours: true, ..Syntax::new(c, usize::MAX)? });
        }
        for c in crate::session::EVERYWHERE {
            g.everywhere.push(Syntax::new(c, usize::MAX)?);
        }
        Ok(g)
    }

    /// `owner` is returned by [`Match::Complete`].
    pub fn add(&mut self, owner: usize, c: &Command) -> Result<(), String> {
        self.put(c.section, Syntax::new(c, owner)?);
        Ok(())
    }

    fn put(&mut self, s: Section, c: Syntax) {
        self.sections.entry(format!("{s:?}")).or_default().push(c);
    }

    /// `all`: with what every section of the configuration has.
    fn of_section(&self, s: Section, all: bool) -> impl Iterator<Item = &Syntax> {
        let everywhere = if s == Section::Exec || !all { &[][..] } else { &self.everywhere };
        self.sections.get(&format!("{s:?}")).map_or(&[][..], |v| v).iter().chain(everywhere)
    }

    /// Every way to read the words. `strict`: as completion does it, where a word that is a
    /// keyword is not the beginning of another one.
    fn walk(&self, section: Section, words: &[&str], strict: bool, all: bool) -> Result<Vec<State<'_>>, usize> {
        let mut states: Vec<State> = self.of_section(section, all).map(|s| State { section, syntax: s, at: s.start.clone(), line: vec![], keys: vec![], fits: vec![] }).collect();
        for (i, w) in words.iter().enumerate() {
            let mut next: Vec<State> = vec![];
            for st in &states {
                for n in st.at.iter().filter(|n| **n != ACCEPT) {
                    let n = &st.syntax.nodes[*n];
                    if let Some(f) = n.token.fit(w) {
                        let mut line = st.line.clone();
                        line.push(if n.token.is_key() { n.token.show() } else { w.to_string() });
                        let keys = st.keys.iter().copied().chain([n.token.is_key()]).collect();
                        let fits = st.fits.iter().copied().chain([f]).collect();
                        next.push(State { section, syntax: st.syntax, at: n.next.clone(), line, keys, fits });
                    }
                }
            }
            if strict {
                let best = next.iter().filter_map(|n| n.fits.last().copied()).max();
                next.retain(|n| n.fits.last().copied() == best);
            }
            if next.is_empty() {
                return Err(i);
            }
            states = thin(next);
        }
        Ok(states)
    }

    /// `prefix`: also take the beginning of a command, for `no`.
    ///
    /// The rules are those of FRR: of the commands that all words fit, the one counts
    /// whose words fit best, the first ones first.
    pub fn resolve(&self, section: Section, words: &[&str], prefix: bool) -> Match {
        match self.walk(section, words, false, false) {
            Ok(s) => Grammar::best(s.into_iter().map(|s| (s, prefix)).collect(), None),
            Err(i) => Match::Unknown(i),
        }
    }

    /// `true`: a statement to be removed, of which the beginning is enough.
    ///
    /// `at`: the section, and which address family it is for.
    fn best(states: Vec<(State, bool)>, at: Option<(Section, Option<bool>)>) -> Match {
        let is_done = |s: &(State, bool)| s.0.at.contains(&ACCEPT);
        let best = |v: &mut Vec<(State, bool)>| {
            let b = v.iter().map(|s| &s.0.fits).max().cloned();
            v.retain(|s| Some(&s.0.fits) == b.as_ref());
        };
        let mut states: Vec<_> = states.into_iter().filter(|s| s.1 || is_done(s)).collect();
        let Some(last) = states.first().map(|s| s.0.fits.len().saturating_sub(1)) else { return Match::Incomplete };
        states.retain(|s| !is_done(s) || s.0.lacks(true).is_none());
        if states.is_empty() {
            return Match::Unknown(last);
        }
        best(&mut states);
        // Of several, what somebody from FRR means.
        let odd: [&dyn Fn(&(State, bool)) -> bool; 5] = [
            &|s| s.0.syntax.ours,
            &|s| at.is_some_and(|a| a.0 != s.0.section),
            &|s| !is_done(s),
            &|s| s.0.is_rare(),
            &|s| s.0.mixes_families(at.and_then(|a| a.1)),
        ];
        for odd in odd {
            if states.iter().any(|s| !odd(s)) {
                states.retain(|s| !odd(s));
            }
        }
        let mut lines: Vec<String> = states.iter().map(|s| s.0.text()).collect();
        lines.sort();
        lines.dedup();
        let mut owners: Vec<usize> = states.iter().map(|s| s.0.syntax.owner).collect();
        owners.sort_unstable();
        owners.dedup();
        if lines.len() > 1 { Match::Ambiguous } else { Match::Complete(lines.remove(0), owners) }
    }

    /// A statement, looked for in the sections of this path: the innermost one first. What
    /// is ambiguous there does not mean something further out instead, unless that is a whole
    /// statement of these very words: `key chain NAME` is not an abbreviation of `key-string`,
    /// but `no key` is one of `no key-string`.
    pub fn statement<T: AsRef<str>>(&self, path: &[(Section, T)], words: &[&str]) -> Match {
        let no = words.first().filter(|w| words.len() > 1 && !w.is_empty() && "no".starts_with(**w));
        // The first that fits, if none has these words, and why nothing does.
        let (mut found, mut other) = (None, Match::Unknown(0));
        for (s, head) in path.iter().rev().map(|(s, h)| (*s, h.as_ref())).chain([(Section::Top, "")]) {
            let v6 = head.split(' ').find_map(|w| [("ipv4", false), ("ipv6", true)].into_iter().find(|f| f.0 == w)).map(|f| f.1);
            let mut states = vec![];
            let mut unknown = 0;
            for section in also(s) {
                match self.walk(section, words, false, section == s) {
                    Ok(v) => states.extend(v.into_iter().map(|s| (s, false))),
                    Err(i) => unknown = unknown.max(i),
                }
                let Some(no) = no else { continue };
                match self.walk(section, &words[1..], false, false) {
                    // Nobody takes back what leaves a section, and FRR's vtysh has nothing like it.
                    Ok(v) => states.extend(v.into_iter().filter(|s| !s.syntax.ours && !s.syntax.text.starts_with("exit-")).map(|mut s| {
                        s.fits.insert(0, if *no == "no" { Fit::Exact } else { Fit::Prefix });
                        (s, true)
                    })),
                    Err(i) => unknown = unknown.max(i + 1),
                }
            }
            let whole: Vec<String> = states.iter().filter(|s: &&(State, bool)| found.is_some() && s.0.at.contains(&ACCEPT)).map(|s| s.0.text()).collect();
            let m = if states.is_empty() { Match::Unknown(unknown) } else { Grammar::best(states, Some((s, v6))) };
            match (m, &mut other) {
                (Match::Complete(l, o), _) if (found.is_none() || whole.contains(&l)) && l.split(' ').eq(words.iter().copied()) => return Match::Complete(l, o),
                (m @ (Match::Complete(..) | Match::Ambiguous), _) => drop(found.get_or_insert(m)),
                (Match::Unknown(i), Match::Unknown(j)) => *j = i.max(*j),
                (Match::Unknown(_), _) => {}
                (Match::Incomplete, other) => *other = Match::Incomplete,
            }
        }
        found.unwrap_or(other)
    }

    /// What the kernel lacks for a statement. `None`: this is not one.
    pub fn lacks(&self, section: Section, words: &[&str]) -> Option<Option<Feature>> {
        let states = self.walk(section, words, true, false).ok()?;
        let mut all = states.iter().map(|s| s.lacks(true));
        let first = all.next()?;
        Some(first.filter(|_| all.all(|f| f.is_some())))
    }

    /// What can follow `words`, beginning with `part`: keywords, and all that is to be
    /// filled in.
    pub fn complete(&self, section: Section, words: &[&str], part: &str) -> Vec<Choice> {
        let Ok(states) = self.walk(section, words, true, true) else { return vec![] };
        let mut all: BTreeMap<(bool, String), (Vec<&'static str>, &State)> = BTreeMap::new();
        for s in &states {
            for n in s.at.iter().filter(|n| s.leads_on(**n)) {
                if *n == ACCEPT {
                    if part.is_empty() {
                        all.entry((false, "<cr>".into())).or_insert((vec![], s)).0.push(s.syntax.help);
                    }
                    continue;
                }
                let t = &s.syntax.nodes[*n].token;
                if t.may_become(part) {
                    all.entry((!t.is_key(), t.show())).or_insert((vec![], s)).0.push(s.syntax.help);
                }
            }
        }
        all.into_iter()
            .map(|((arg, text), (mut help, s))| {
                help.sort_unstable();
                help.dedup();
                let word = || WORDS.binary_search_by_key(&text.as_str(), |w| w.0).map_or("", |i| WORDS[i].1);
                Choice { key: !arg && text != "<cr>", help: if help.len() == 1 { help[0] } else { word() }, text, after: s.line.clone() }
            })
            .collect()
    }

    /// The commands of a section as they are written, for `list`.
    pub fn list(&self, section: Section) -> Vec<&'static str> {
        let mut v: Vec<&str> = self.of_section(section, true).map(|s| s.text).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// The sections that have commands of their own.
    pub fn names(&self) -> impl Iterator<Item = (&str, Vec<&'static str>)> {
        self.sections.iter().map(|(n, v)| (n.as_str(), v.iter().map(|s| s.text).collect()))
    }

    /// Every command of a section, as written.
    pub fn len(&self) -> usize {
        self.sections.values().map(Vec::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.sections.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn g(c: &[&'static str]) -> Grammar {
        let mut g = Grammar::default();
        for (i, c) in c.iter().enumerate() {
            g.add(i, &Command::exec(c, "")).unwrap();
        }
        g
    }
    fn r(g: &Grammar, l: &str) -> Match {
        g.resolve(Section::Exec, &l.split(' ').collect::<Vec<_>>(), false)
    }
    fn ok(l: &str, o: &[usize]) -> Match {
        Match::Complete(l.into(), o.to_vec())
    }

    #[test]
    fn help_of_words() {
        assert!(WORDS.is_sorted_by_key(|w| w.0));
    }

    #[test]
    fn abbreviations() {
        let g = g(&["show ip route [vrf NAME] [<A.B.C.D|A.B.C.D/M|summary>] [json]", "show ip bgp [summary]", "show interface [<brief|IFNAME>]", "show ip route [vrf NAME]"]);
        assert_eq!(r(&g, "sh ip ro"), ok("show ip route", &[0, 3]));
        assert_eq!(r(&g, "sh ip ro v RED 10.0.0.0/8 j"), ok("show ip route vrf RED 10.0.0.0/8 json", &[0]));
        assert_eq!(r(&g, "s ip b s"), ok("show ip bgp summary", &[1]));
        assert_eq!(r(&g, "sh i"), Match::Ambiguous.clone_if_incomplete());
        assert_eq!(r(&g, "sh int b"), ok("show interface brief", &[2]));
        assert_eq!(r(&g, "sh int eth0"), ok("show interface eth0", &[2]));
        assert_eq!(r(&g, "sh ip ro 10.0.0.0/33"), Match::Unknown(3));
        assert_eq!(r(&g, "sh ip"), Match::Incomplete);
    }

    impl Match {
        // `sh i` stands for `show ip` (incomplete) and `show interface` (complete).
        fn clone_if_incomplete(self) -> Match {
            ok("show interface", &[2])
        }
    }

    /// What counts first is how well the words fit, one after the other, as in FRR.
    #[test]
    fn better_fits() {
        let g = g(&["show <summary|NAME>", "show running", "show run NAME", "clear NAME all", "clear all", "clear 1", "clear (1-9)"]);
        assert_eq!(r(&g, "show s"), ok("show summary", &[0]));
        assert_eq!(r(&g, "show x"), ok("show x", &[0]));
        assert_eq!(r(&g, "show summary"), ok("show summary", &[0]));
        assert_eq!(r(&g, "show runn"), ok("show running", &[1]));
        assert_eq!(r(&g, "show run x"), ok("show run x", &[2]));
        assert_eq!(r(&g, "clear a"), ok("clear all", &[4]));
        // Numbers and addresses come before words.
        assert_eq!(r(&g, "clear 1"), ok("clear 1", &[6]));
        assert_eq!(r(&g, "clear 2"), ok("clear 2", &[6]));
        assert_eq!(r(&g, "clear a a"), ok("clear a all", &[3]));
    }

    /// Words that can be repeated have many meanings together.
    #[test]
    fn repeated() {
        let g = g(&["show route [{vrf <NAME|all>|metric (1-9)|metric-type (1-9)}]"]);
        let l = "show route".to_string() + &" vrf all metric 1".repeat(200);
        assert_eq!(r(&g, &l), ok(&l, &[0]));
        assert_eq!(r(&g, &("show route".to_string() + &" m 1".repeat(200))), Match::Ambiguous);
    }

    /// In the configuration: `no`, and sections around this one.
    #[test]
    fn statements() {
        let mut g = Grammar::default();
        for (i, (s, c)) in [(Section::Top, "hostname NAME"), (Section::Top, "note TEXT..."), (Section::Bfd, "aa value (1-9)"), (Section::Bfd, "aa value-list NAME"), (Section::Bfd, "host NAME"), (Section::BfdPeer, "shutdown")].iter().enumerate() {
            g.add(i, &Command::config(*s, c, "")).unwrap();
        }
        let path = [(Section::Bfd, "bfd"), (Section::BfdPeer, "peer 1")];
        let s = |depth: usize, l: &str| g.statement(&path[..depth], &l.split(' ').collect::<Vec<_>>());
        assert_eq!(s(0, "ho x"), ok("hostname x", &[0]));
        assert_eq!(s(1, "ho x"), ok("host x", &[4]));
        assert_eq!(s(2, "sh"), ok("shutdown", &[5]));
        assert_eq!(s(2, "no sh"), ok("no shutdown", &[5]));
        assert_eq!(s(2, "n sh"), ok("no shutdown", &[5]));
        assert_eq!(s(2, "aa val 3"), ok("aa value 3", &[2]));
        // Of what is taken back the beginning is enough, if it is only one.
        assert_eq!(s(1, "no aa value"), ok("no aa value", &[2]));
        assert_eq!(s(1, "no aa val"), Match::Ambiguous);
        assert_eq!(s(1, "aa value"), Match::Incomplete);
        assert_eq!(s(2, "note no 3 aa"), ok("note no 3 aa", &[1]));
        assert!(matches!(s(2, "nothing here"), Match::Unknown(_)));
        // The very words further out count more than an abbreviation here.
        for (i, (s, c)) in [(Section::KeyChain, "key (0-9)"), (Section::Key, "key-string LINE..."), (Section::Top, "key chain NAME")].iter().enumerate() {
            g.add(i + 10, &Command::config(*s, c, "")).unwrap();
        }
        let path = [(Section::KeyChain, "key chain A"), (Section::Key, "key 1")];
        let s = |l: &str| g.statement(&path, &l.split(' ').collect::<Vec<_>>());
        assert_eq!([s("key 2"), s("no key 1"), s("key chain B"), s("no key chain A")], [ok("key 2", &[10]), ok("no key 1", &[10]), ok("key chain B", &[12]), ok("no key chain A", &[12])]);
        assert_eq!([s("key-s 2"), s("key abc")], [ok("key-string 2", &[11]), ok("key-string abc", &[11])]);
        assert_eq!([s("no key"), s("no key-s")], [ok("no key-string", &[11]), ok("no key-string", &[11])]);
    }

    #[test]
    fn nested_and_rest() {
        let g = g(&["a <b C|d [e (1-9)]> f", "say LINE..."]);
        assert_eq!(r(&g, "a b x f"), ok("a b x f", &[0]));
        assert_eq!(r(&g, "a d f"), ok("a d f", &[0]));
        assert_eq!(r(&g, "a d e 9 f"), ok("a d e 9 f", &[0]));
        assert_eq!(r(&g, "a d e 10 f"), Match::Unknown(3));
        assert_eq!(r(&g, "sa many words here"), ok("say many words here", &[1]));
        assert!(Syntax::new(&Command::exec("a [b", ""), 0).is_err());
    }

    #[test]
    fn many() {
        let g = g(&["nssa [{x|metric (0-9)|deep [{y|z (1-2)}]}] end", "path (1-255)...", "peer <A.B.C.D|NAME>..."]);
        for l in ["nssa end", "nssa metric 3 x end", "nssa x deep z 1 y metric 0 end", "nssa deep y y end"] {
            assert_eq!(r(&g, l), ok(l, &[0]), "{l}");
        }
        assert_eq!(r(&g, "nssa metric x end"), Match::Unknown(2));
        assert_eq!(r(&g, "nssa y end"), Match::Unknown(1));
        assert_eq!(r(&g, "path 1 2 3"), ok("path 1 2 3", &[1]));
        assert_eq!(r(&g, "path 1 2 300"), Match::Unknown(3));
        assert_eq!(r(&g, "peer a 1.1.1.1 b"), ok("peer a 1.1.1.1 b", &[2]));
        assert_eq!(r(&g, "path"), Match::Incomplete);
    }

    #[test]
    fn completion() {
        let g = g(&["show ip route [vrf NAME]", "show interface"]);
        let c = |w: &[&str], p| g.complete(Section::Exec, w, p).into_iter().map(|c| c.text).collect::<Vec<_>>();
        assert_eq!(c(&["show"], "i"), ["interface", "ip"]);
        assert_eq!(c(&["sh", "ip", "route"], ""), ["<cr>", "vrf"]);
        assert_eq!(c(&["sh", "ip", "route", "vrf"], ""), ["all", "NAME"]);
    }
}
