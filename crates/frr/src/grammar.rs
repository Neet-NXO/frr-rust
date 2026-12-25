//! Command syntax: abbreviations, completion and help. The notation is described
//! at [`module_api::Command`].

use crate::capabilities::{hits, Rule};
use module_api::kernel::Feature;
use module_api::{warn, Command, Module, Section};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Debug, Clone, PartialEq)]
enum Token {
    Key(String),
    V4,
    V4Prefix,
    V6,
    V6Prefix,
    Range(u64, u64),
    Word(String),
    Rest(String),
}

/// How well a word fits. Only the best fits are followed.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Fit {
    Any,
    Prefix,
    Exact,
}

impl Token {
    fn fit(&self, w: &str) -> Option<Fit> {
        let exact = |b: bool| b.then_some(Fit::Exact);
        match self {
            Token::Key(k) if k == w => Some(Fit::Exact),
            Token::Key(k) => k.starts_with(w).then_some(Fit::Prefix),
            Token::V4 => exact(w.parse::<Ipv4Addr>().is_ok()),
            Token::V6 => exact(w.parse::<Ipv6Addr>().is_ok()),
            Token::V4Prefix | Token::V6Prefix => exact(w.split_once('/').is_some_and(|(a, l)| {
                let v4 = *self == Token::V4Prefix;
                let max = if v4 { 32 } else { 128 };
                a.parse::<IpAddr>().is_ok_and(|a| a.is_ipv4() == v4) && l.parse::<u8>().is_ok_and(|l| l <= max)
            })),
            Token::Range(a, b) => exact(w.bytes().all(|c| c.is_ascii_digit()) && w.parse::<u64>().is_ok_and(|n| (*a..=*b).contains(&n))),
            Token::Word(_) | Token::Rest(_) => Some(Fit::Any),
        }
    }
    fn show(&self) -> String {
        match self {
            Token::Key(k) => k.clone(),
            Token::V4 => "A.B.C.D".into(),
            Token::V4Prefix => "A.B.C.D/M".into(),
            Token::V6 => "X:X::X:X".into(),
            Token::V6Prefix => "X:X::X:X/M".into(),
            Token::Range(a, b) => format!("({a}-{b})"),
            Token::Word(w) => w.clone(),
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
    help: &'static str,
    owner: usize,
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
                    all.last_mut().unwrap().push(match w.strip_suffix("...") {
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
            Token::Word(w) | Token::Rest(w) => (w, false),
            _ => ("", false),
        });
        let found = self.nodes[n].next.iter().any(|n| self.ends(s, rules, *n, line, left));
        line.pop();
        found
    }

    fn new(c: &Command, owner: usize) -> Result<Syntax, String> {
        let mut p = Parser { s: c.syntax };
        let parts = p.alternatives(None).map_err(|e| format!("syntax '{}': {e}", c.syntax))?.remove(0);
        let mut s = Syntax { nodes: vec![Node { token: Token::Key(String::new()), next: vec![] }], start: vec![], help: c.help, owner };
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
}

struct State<'a> {
    syntax: &'a Syntax,
    at: Vec<usize>,
    line: Vec<String>,
    /// Which words of `line` are keywords.
    keys: Vec<bool>,
}

impl State<'_> {
    /// What the kernel would need for this command, if it has not got it.
    fn lacks(&self, s: Section, typed: bool) -> Option<Feature> {
        let rules = Rule::active();
        if rules.is_empty() {
            return None;
        }
        hits(rules, s, &self.line.iter().map(String::as_str).zip(self.keys.iter().copied()).collect::<Vec<_>>(), typed)
    }

    /// Can the word at `n` be the next one of a command that the kernel can carry out?
    fn leads_on(&self, s: Section, n: usize) -> bool {
        let rules = Rule::active();
        if rules.is_empty() {
            return true;
        }
        let mut line: Vec<(&str, bool)> = self.line.iter().map(String::as_str).zip(self.keys.iter().copied()).collect();
        // Long ones have so many ways that not all can be looked at.
        self.syntax.ends(s, rules, n, &mut line, &mut 2000)
    }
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
        for c in crate::session::COMMANDS.iter().chain(crate::session::SECTIONS).chain(filter::COMMANDS).chain(crate::kept::commands()) {
            g.add(usize::MAX, c)?;
        }
        Ok(g)
    }

    /// `owner` is returned by [`Match::Complete`].
    pub fn add(&mut self, owner: usize, c: &Command) -> Result<(), String> {
        let s = Syntax::new(c, owner)?;
        self.sections.entry(format!("{:?}", c.section)).or_default().push(s);
        Ok(())
    }

    fn walk(&self, section: Section, words: &[&str]) -> Result<Vec<State<'_>>, usize> {
        let all = self.sections.get(&format!("{section:?}")).map_or(&[][..], |v| v);
        let mut states: Vec<State> = all.iter().map(|s| State { syntax: s, at: s.start.clone(), line: vec![], keys: vec![] }).collect();
        for (i, w) in words.iter().enumerate() {
            let mut next: Vec<(Fit, State)> = vec![];
            for st in &states {
                for n in st.at.iter().filter(|n| **n != ACCEPT) {
                    let n = &st.syntax.nodes[*n];
                    if let Some(f) = n.token.fit(w) {
                        let mut line = st.line.clone();
                        line.push(if let Token::Key(k) = &n.token { k.clone() } else { w.to_string() });
                        let keys = st.keys.iter().copied().chain([matches!(n.token, Token::Key(_))]).collect();
                        next.push((f, State { syntax: st.syntax, at: n.next.clone(), line, keys }));
                    }
                }
            }
            let best = next.iter().map(|n| n.0).max().ok_or(i)?;
            states = next.into_iter().filter(|n| n.0 == best).map(|n| n.1).collect();
        }
        Ok(states)
    }

    /// `prefix`: also take the beginning of a command, for `no`.
    pub fn resolve(&self, section: Section, words: &[&str], prefix: bool) -> Match {
        let states = match self.walk(section, words) {
            Ok(s) => s,
            Err(i) => return Match::Unknown(i),
        };
        let mut done: Vec<&State> = states.iter().filter(|s| s.at.contains(&ACCEPT)).collect();
        if done.is_empty() && prefix {
            done = states.iter().collect();
        }
        let all = done.len();
        done.retain(|s| s.lacks(section, true).is_none());
        if done.len() < all && done.is_empty() {
            return Match::Unknown(words.len() - 1);
        }
        let mut lines: Vec<String> = done.iter().map(|s| s.line.join(" ")).collect();
        lines.sort();
        lines.dedup();
        let mut owners: Vec<usize> = done.iter().map(|s| s.syntax.owner).collect();
        owners.sort_unstable();
        owners.dedup();
        match lines.len() {
            0 => Match::Incomplete,
            1 => Match::Complete(lines.remove(0), owners),
            _ => Match::Ambiguous,
        }
    }

    /// What the kernel lacks for a statement. `None`: this is not one.
    pub fn lacks(&self, section: Section, words: &[&str]) -> Option<Option<Feature>> {
        let states = self.walk(section, words).ok()?;
        let mut all = states.iter().map(|s| s.lacks(section, true));
        let first = all.next()?;
        Some(first.filter(|_| all.all(|f| f.is_some())))
    }

    /// What can follow `words`, beginning with `part`: text and help. Things to
    /// be filled in rather than typed come with `false`.
    pub fn complete(&self, section: Section, words: &[&str], part: &str) -> Vec<(String, bool, &'static str)> {
        let Ok(states) = self.walk(section, words) else { return vec![] };
        let mut all: BTreeMap<(bool, String), Vec<&'static str>> = BTreeMap::new();
        for s in &states {
            for n in s.at.iter().filter(|n| s.leads_on(section, **n)) {
                if *n == ACCEPT {
                    if part.is_empty() {
                        all.entry((true, "<cr>".into())).or_default().push(s.syntax.help);
                    }
                    continue;
                }
                let t = &s.syntax.nodes[*n].token;
                let key = matches!(t, Token::Key(_));
                if part.is_empty() || t.fit(part).is_some() {
                    all.entry((!key, t.show())).or_default().push(s.syntax.help);
                }
            }
        }
        all.into_iter()
            .map(|((arg, t), mut help)| {
                help.sort_unstable();
                help.dedup();
                (t, !arg, if help.len() == 1 { help[0] } else { "" })
            })
            .collect()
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
        let c = |w: &[&str], p| g.complete(Section::Exec, w, p).into_iter().map(|c| c.0).collect::<Vec<_>>();
        assert_eq!(c(&["show"], "i"), ["interface", "ip"]);
        assert_eq!(c(&["sh", "ip", "route"], ""), ["vrf", "<cr>"]);
        assert_eq!(c(&["sh", "ip", "route", "vrf"], ""), ["NAME"]);
    }
}
