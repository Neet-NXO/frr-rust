//! From statements to data and back, by the rules.

use crate::data::{join, Node};
use crate::rules::{is_empty, Assign, Conv, Default, Part, Piece, Rule, Token, Var};
use crate::schema::Kind;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// A statement and what is in its section.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Line {
    pub text: String,
    pub sub: Vec<Line>,
}

/// Read a configuration as the program writes it: one space for each level.
pub fn parse(text: &str) -> Vec<Line> {
    fn level<'a>(it: &mut std::iter::Peekable<impl Iterator<Item = (usize, &'a str)>>, depth: usize) -> Vec<Line> {
        let mut out: Vec<Line> = vec![];
        while let Some((d, l)) = it.peek().copied() {
            if d < depth {
                break;
            }
            if d > depth {
                let sub = level(it, d);
                if let Some(x) = out.last_mut() {
                    x.sub.extend(sub);
                }
                continue;
            }
            it.next();
            out.push(Line { text: l.into(), sub: vec![] });
        }
        out
    }
    let lines = text.lines().map(|l| (l.len() - l.trim_start().len(), l.trim())).filter(|(_, l)| !l.is_empty() && !l.starts_with('!') && *l != "exit" && !l.starts_with("exit-"));
    level(&mut lines.peekable(), 0)
}

pub fn render(l: &[Line]) -> String {
    fn put(l: &Line, depth: usize, s: &mut String) {
        *s += &" ".repeat(depth);
        *s += &l.text;
        *s += "\n";
        l.sub.iter().for_each(|x| put(x, depth + 1, s));
        if !l.sub.is_empty() || section(&l.text, depth) {
            *s += &" ".repeat(depth);
            *s += if l.text.starts_with("vrf ") { "exit-vrf\n" } else { "exit\n" };
        }
    }
    let mut s = String::new();
    l.iter().for_each(|l| put(l, 0, &mut s));
    s
}

/// Whether a statement without anything inside opens a section all the same.
fn section(text: &str, depth: usize) -> bool {
    depth == 0 && ["interface ", "vrf ", "router ", "route-map ", "key chain ", "bfd"].iter().any(|s| text.starts_with(s)) && !text.starts_with("router-id")
}

/// `interface eth0 vrf RED` is the interface `eth0`.
fn plain(text: &str) -> &str {
    if text.starts_with("interface ") { text.split(" vrf ").next().unwrap_or(text) } else { text }
}

type Binds = Vec<(String, String)>;

fn bound<'a>(b: &'a Binds, name: &str) -> Option<&'a str> {
    b.iter().rev().find(|x| x.0 == name).map(|x| x.1.as_str())
}

/// What a configuration says, and how it says it.
#[derive(Default)]
pub struct Meaning {
    pub data: Node,
    /// The statements that have a meaning in YANG, by section and text, in the form in
    /// which `statements` writes them.
    covered: HashMap<(String, String), String>,
    /// The same, by section and the form in which `statements` writes them.
    forms: HashSet<(String, String)>,
}

fn below(at: &str, text: &str) -> String {
    format!("{at}\n{text}")
}

/// Statements to data. Those in `without` are passed over.
pub fn meaning(lines: &[Line], rules: &'static [Rule], without: &HashSet<(String, String)>) -> Meaning {
    let mut m = Meaning::default();
    understand(lines, rules, "", &[], &vec![], without, &mut m);
    m
}

type Path = Vec<(String, String, Vec<String>)>;

fn understand(lines: &[Line], rules: &'static [Rule], at: &str, base: &[(String, String, Vec<String>)], binds: &Binds, without: &HashSet<(String, String)>, m: &mut Meaning) {
    for l in lines {
        let text = plain(&l.text);
        if without.contains(&(at.to_string(), text.to_string())) {
            continue;
        }
        let words: Vec<&str> = text.split_whitespace().collect();
        for r in rules {
            let mut b = outer(binds, &r.tokens);
            let tokens: Vec<&Token> = r.tokens.iter().collect();
            if !matches(&tokens, &words, &mut b) || !give_defaults(&r.tokens, &mut b) {
                continue;
            }
            let Some(places) = r.assigns.iter().map(|a| places(a, base, &b)).collect::<Option<Vec<_>>>() else { continue };
            for (path, value) in places.iter().flatten() {
                put(&mut m.data, path, value.as_deref());
            }
            let own = write(&r.tokens, &b).unwrap_or_else(|| text.into());
            if r.section {
                let base = match places.first().and_then(|p| p.first()) {
                    Some((p, _)) => p.clone(),
                    None => base.to_vec(),
                };
                understand(&l.sub, &r.rules, &below(at, &own), &base, &b, without, m);
            }
            m.forms.insert((at.into(), own.clone()));
            m.covered.insert((at.into(), text.into()), own);
            break;
        }
    }
}

fn put(root: &mut Node, path: &Path, value: Option<&str>) {
    let mut s = &crate::schema::get().root;
    let mut n = root;
    for (name, key, keys) in path {
        let Some(d) = s.kid(name) else { return };
        s = d;
        n = if d.kind == Kind::List { n.put_list(d, keys) } else { n.put(name, key) };
    }
    if let Some(v) = value {
        n.value = Some(v.into());
    }
}

/// The nodes that an assignment makes: none if an optional part is missing; `None` if
/// the values are not allowed there.
fn places(a: &Assign, base: &[(String, String, Vec<String>)], b: &Binds) -> Option<Vec<(Path, Option<String>)>> {
    let mut value = None;
    if let Some(v) = &a.value {
        let Some(v) = fill(v, b) else { return Some(vec![]) };
        value = Some(if is_empty(a.node()) { String::new() } else { v });
    }
    let parts: Vec<Option<String>> = match (a.list, value) {
        (Some(c), Some(v)) => v.split(c).map(|x| Some(x.to_string())).collect(),
        (_, v) => vec![v],
    };
    let mut out = vec![];
    for (i, v) in parts.into_iter().enumerate() {
        let mut path: Path = if a.absolute { vec![] } else { base.to_vec() };
        for s in &a.steps {
            let mut keys = vec![];
            match &s.keys {
                None => keys.push(i.to_string()),
                Some(k) => {
                    for p in k {
                        let Some(v) = fill(p, b) else { return Some(vec![]) };
                        keys.push(v);
                    }
                }
            }
            if !s.node.keys.iter().zip(&keys).all(|(k, v)| s.node.kid(k).is_some_and(|n| n.allows(v))) {
                return None;
            }
            let key = if s.node.kind == Kind::LeafList { v.clone().unwrap_or_default() } else { join(&keys) };
            path.push((s.node.name.clone(), key, keys));
        }
        if v.as_ref().is_some_and(|v| !a.node().allows(v)) {
            return None;
        }
        out.push((path, v));
    }
    Some(out)
}

fn fill(p: &[Piece], b: &Binds) -> Option<String> {
    let mut s = String::new();
    for p in p {
        match p {
            Piece::Text(t) => s += t,
            Piece::Var(v) => s += bound(b, v)?,
        }
    }
    Some(s)
}

// Statements to variables, and back.

fn matches(t: &[&Token], w: &[&str], b: &mut Binds) -> bool {
    let Some((first, rest)) = t.split_first() else { return w.is_empty() };
    let mark = b.len();
    let ok = match first {
        Token::Word(p) => w.split_first().is_some_and(|(x, more)| match_word(p, x, b) && matches(rest, more, b)),
        Token::Rest(v) => {
            !w.is_empty() && {
                b.push((v.name.clone(), w.join(" ")));
                matches(rest, &[], b)
            }
        }
        Token::Time(v) => {
            w.len() >= 4
                && time_in(&w[..4]).is_some_and(|x| {
                    b.push((v.name.clone(), x));
                    matches(rest, &w[4..], b)
                })
        }
        Token::Optional(flag, sub) => {
            let with: Vec<&Token> = sub.iter().chain(rest.iter().copied()).collect();
            if let Some(f) = flag {
                b.push((f.clone(), "true".into()));
            }
            matches(&with, w, b) || {
                b.truncate(mark);
                matches(rest, w, b)
            }
        }
    };
    if !ok {
        b.truncate(mark);
    }
    ok
}

fn match_word(p: &[Part], w: &str, b: &mut Binds) -> bool {
    match p {
        [] => w.is_empty(),
        [Part::Text(t), rest @ ..] => w.strip_prefix(t.as_str()).is_some_and(|w| match_word(rest, w, b)),
        [Part::Var(v), rest @ ..] => {
            let end = match rest {
                [Part::Text(t), ..] => w.find(t.as_str()),
                _ => Some(w.len()),
            };
            let Some((x, w)) = end.map(|e| w.split_at(e)) else { return false };
            let Some(x) = input(&v.conv, x) else { return false };
            b.push((v.name.clone(), x));
            match_word(rest, w, b)
        }
    }
}

fn each_var(t: &[Token], f: &mut dyn FnMut(&Var)) {
    for t in t {
        match t {
            Token::Word(p) => p.iter().for_each(|p| if let Part::Var(v) = p { f(v) }),
            Token::Rest(v) | Token::Time(v) => f(v),
            Token::Optional(_, sub) => each_var(sub, f),
        }
    }
}

/// The variables of the sections around a statement, but for those with names that it
/// uses itself.
fn outer(b: &Binds, t: &[Token]) -> Binds {
    let mut own = HashSet::new();
    each_var(t, &mut |v| {
        own.insert(v.name.clone());
    });
    own.extend(t.iter().filter_map(|t| if let Token::Optional(f, _) = t { f.clone() } else { None }));
    b.iter().filter(|x| !own.contains(&x.0)).cloned().collect()
}

fn default_of(v: &Var, b: &Binds) -> Option<String> {
    match v.default.as_ref()? {
        Default::Is(d) => Some(d.clone()),
        Default::Same(n) => bound(b, n).map(String::from),
    }
}

fn give_defaults(t: &[Token], b: &mut Binds) -> bool {
    let mut v = vec![];
    each_var(t, &mut |x| v.push(x.clone()));
    // Those that refer to others last.
    v.sort_by_key(|v| matches!(v.default, Some(Default::Same(_))));
    for v in v {
        if bound(b, &v.name).is_none() {
            if let Some(d) = default_of(&v, b) {
                b.push((v.name, d));
            }
        }
    }
    true
}

/// The statement for these values; None if it cannot express them.
fn write(t: &[Token], b: &Binds) -> Option<String> {
    let mut out: Vec<String> = vec![];
    for t in t {
        match t {
            Token::Word(p) => {
                let mut s = String::new();
                for p in p {
                    match p {
                        Part::Text(t) => s += t,
                        Part::Var(v) => s += &output(&v.conv, bound(b, &v.name)?)?,
                    }
                }
                if s.is_empty() || s.contains(char::is_whitespace) {
                    return None;
                }
                out.push(s);
            }
            Token::Rest(v) => out.push(bound(b, &v.name).filter(|s| !s.trim().is_empty() && !s.contains(char::is_control))?.into()),
            Token::Time(v) => out.push(time_out(bound(b, &v.name)?)?),
            Token::Optional(flag, sub) => {
                let (mut some, mut all, mut special) = (false, true, false);
                each_var(sub, &mut |v| match bound(b, &v.name) {
                    Some(x) => {
                        some = true;
                        special |= v.default.is_none() || default_of(v, b).as_deref() != Some(x);
                    }
                    None => all = false,
                });
                let wanted = match flag {
                    Some(f) => bound(b, f) == Some("true"),
                    None => special,
                };
                // Brackets in brackets can be missing on their own.
                let nested = sub.iter().any(|t| matches!(t, Token::Optional(..)));
                if wanted {
                    out.push(write(sub, b)?);
                } else if some && !all && !nested {
                    return None;
                }
            }
        }
    }
    Some(out.join(" ")).map(|s| s.trim().to_string())
}

fn input(c: &Conv, x: &str) -> Option<String> {
    let ok = |b: bool| b.then(|| x.to_string());
    let prefix = |x: &str| x.split_once('/').and_then(|(a, n)| Some((a.parse::<IpAddr>().ok()?, n.parse::<u8>().ok()?)));
    if x.is_empty() {
        return None;
    }
    match c {
        Conv::Any | Conv::Time => ok(true),
        Conv::Enum(v) => v.iter().find(|e| e.0 == x).map(|e| e.1.clone()),
        Conv::Mul(n) => Some(x.parse::<u64>().ok()?.checked_mul(*n)?.to_string()),
        Conv::Div(n) => x.parse::<u64>().ok().filter(|x| x % n == 0).map(|x| (x / n).to_string()),
        Conv::Front(f) => Some(format!("{f}{x}")),
        Conv::Ip4 => ok(x.parse::<Ipv4Addr>().is_ok()),
        Conv::Ip6 => ok(x.parse::<Ipv6Addr>().is_ok()),
        Conv::Ip => ok(x.parse::<IpAddr>().is_ok()),
        Conv::Prefix4 => ok(prefix(x).is_some_and(|p| p.0.is_ipv4())),
        Conv::Prefix6 => ok(prefix(x).is_some_and(|p| p.0.is_ipv6())),
        Conv::Prefix => ok(prefix(x).is_some()),
        Conv::Hex => u32::from_str_radix(x.strip_prefix("0x")?, 16).ok().map(|n| n.to_string()),
        Conv::Decimal => {
            // In the canonical form: at least one digit after the point, and no more zeros.
            let s = x.parse::<f64>().ok().filter(|v| v.is_finite()).map(|v| format!("{v:.6}"))?;
            let (n, f) = s.split_once('.')?;
            Some(format!("{n}.{}{}", &f[..1], f[1..].trim_end_matches('0')))
        }
        Conv::Number => ok(x.bytes().all(|b| b.is_ascii_digit())),
        Conv::Name => ok(x.parse::<IpAddr>().is_err() && prefix(x).is_none()),
    }
}

fn output(c: &Conv, x: &str) -> Option<String> {
    match c {
        Conv::Enum(v) => v.iter().find(|e| e.1 == x).map(|e| e.0.clone()),
        Conv::Mul(n) => input(&Conv::Div(*n), x),
        Conv::Div(n) => input(&Conv::Mul(*n), x),
        Conv::Front(f) => x.strip_prefix(f.as_str()).map(String::from),
        Conv::Hex => x.parse::<u32>().ok().map(|n| format!("{n:#010x}")),
        Conv::Decimal => x.parse::<f64>().ok().map(|v| if v.fract() == 0.0 { format!("{v:.0}") } else { format!("{v:.6}") }),
        _ => input(c, x),
    }
}

const MONTHS: [&str; 12] = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];

/// `10:00:00 1 Jan 2026`, or with month and day the other way round.
fn time_in(w: &[&str]) -> Option<String> {
    let month = |s: &str| MONTHS.iter().position(|m| s.get(..3).is_some_and(|s| s.eq_ignore_ascii_case(m)));
    let (day, month) = month(w[1]).map(|m| (w[2], m)).or_else(|| Some((w[1], month(w[2])?)))?;
    let hms: Vec<u8> = w[0].split(':').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    let [h, m, s] = hms[..] else { return None };
    Some(format!("{:04}-{:02}-{:02}T{h:02}:{m:02}:{s:02}+00:00", w[3].parse::<u16>().ok()?, month + 1, day.parse::<u8>().ok()?))
}

fn time_out(x: &str) -> Option<String> {
    let (date, time) = x.split_once('T')?;
    let d: Vec<usize> = date.split('-').map(|x| x.parse().ok()).collect::<Option<_>>()?;
    // The process runs in UTC, so libyang gives that.
    let time = time.strip_suffix("+00:00").or_else(|| time.strip_suffix("-00:00")).or_else(|| time.strip_suffix('Z')).filter(|t| t.len() == 8)?;
    Some(format!("{time} {} {} {}", d.get(2)?, MONTHS.get(d.get(1)?.checked_sub(1)?)?, d.first()?))
}

// Data to statements.

/// Data to statements, in the forms that `like` uses where there are several.
pub fn statements(data: &Node, rules: &'static [Rule], like: &Meaning) -> Vec<Line> {
    let mut used = HashSet::new();
    express(data, data, rules, "", &vec![], like, &mut used)
}

/// The variables, the nodes that gave them, the entries of lists on the way there, and
/// the node of the first assignment.
type Found<'a> = (Binds, Vec<&'a Node>, Vec<&'a Node>, Option<&'a Node>);

struct Search<'a> {
    root: &'a Node,
    base: &'a Node,
    rule: &'static Rule,
    found: Vec<Found<'a>>,
}

fn id(n: &Node) -> usize {
    n as *const Node as usize
}

fn express(root: &Node, base: &Node, rules: &'static [Rule], at: &str, binds: &Binds, like: &Meaning, used: &mut HashSet<usize>) -> Vec<Line> {
    let mut out = vec![];
    let present = rules.iter().filter(|r| r.alternative).map(|r| (r, true));
    for (r, present) in present.chain(rules.iter().map(|r| (r, false))) {
        let mut s = Search { root, base, rule: r, found: vec![] };
        s.solve(0, (outer(binds, &r.tokens), vec![], vec![], None));
        for (b, nodes, way, target) in s.found {
            let fresh = nodes.iter().any(|n| !used.contains(&id(n)));
            let own = target.is_some_and(|n| r.section && r.assigns.first().is_some_and(|a| matches!(a.node().kind, Kind::List | Kind::Presence)) && !used.contains(&id(n)));
            if !fresh && !(r.section && target.is_some()) {
                continue;
            }
            let mut full = b.clone();
            give_defaults(&r.tokens, &mut full);
            let Some(text) = write(&r.tokens, &full) else { continue };
            if present && !like.forms.contains(&(at.to_string(), text.clone())) {
                continue;
            }
            used.extend(nodes.iter().chain(&way).map(|n| id(n)));
            let mut sub = vec![];
            if r.section {
                sub = express(root, target.unwrap_or(base), &r.rules, &below(at, &text), &full, like, used);
                if sub.is_empty() && !own && !fresh {
                    continue;
                }
            }
            out.push(Line { text, sub });
        }
    }
    out
}

impl<'a> Search<'a> {
    fn solve(&mut self, i: usize, (b, nodes, way, target): Found<'a>) {
        let Some(a) = self.rule.assigns.get(i) else {
            // Or a section without data of its own.
            let target = if self.rule.assigns.is_empty() { Some(self.base) } else { target };
            return self.found.push((b, nodes, way, target));
        };
        let from = if a.absolute { self.root } else { self.base };
        let mut hits = vec![];
        if a.list.is_some() {
            hits.extend(sequence(a, from, &b).map(|(b, n)| (b, n, vec![], None)));
        } else {
            walk(a, 0, from, b.clone(), vec![], &mut |b, n, way| hits.push((b, vec![n], way, Some(n))));
        }
        if hits.is_empty() {
            if self.rule.complete {
                return;
            }
            // Not there: the default counts, unless the statement can do without.
            if let (false, Some(v), Some(d)) = (a.optional, &a.value, &a.node().default) {
                let known = a.steps.iter().all(|s| s.keys.iter().flatten().all(|k| fill(k, &b).is_some()));
                let mut b = b;
                if known && unify(v, d, &mut b) {
                    self.solve(i + 1, (b, nodes, way, target));
                }
            } else if a.optional {
                self.solve(i + 1, (b, nodes, way, target));
            }
            return;
        }
        for (b, n, w, t) in hits {
            // What only opens the section or leads to it is no reason for a statement.
            let counts = a.value.is_some() || matches!(a.node().kind, Kind::Presence | Kind::List);
            let nodes = nodes.iter().copied().chain(n.into_iter().filter(|_| counts)).collect();
            let way = way.iter().copied().chain(w).collect();
            self.solve(i + 1, (b, nodes, way, if i == 0 { t } else { target }));
        }
    }
}

/// Every node that fits an assignment, with the variables it gives.
fn walk<'a>(a: &Assign, step: usize, at: &'a Node, b: Binds, way: Vec<&'a Node>, f: &mut dyn FnMut(Binds, &'a Node, Vec<&'a Node>)) {
    let Some(s) = a.steps.get(step) else {
        let mut b = b;
        let Some(v) = &a.value else { return f(b, at, way) };
        let have = at.value.as_deref().unwrap_or("");
        let have = if is_empty(a.node()) { "true" } else { have };
        if unify(v, have, &mut b) {
            f(b, at, way);
        }
        return;
    };
    let with = |n: &'a Node| if step + 1 < a.steps.len() { way.iter().copied().chain([n]).collect() } else { way.clone() };
    match (&s.keys, s.node.kind) {
        (Some(k), Kind::List) => match k.iter().map(|k| fill(k, &b)).collect::<Option<Vec<_>>>() {
            Some(keys) => {
                if let Some(n) = at.get(&s.node.name, &join(&keys)) {
                    walk(a, step + 1, n, b, with(n), f);
                }
            }
            None => {
                for n in at.kids.iter().filter(|n| n.name == s.node.name) {
                    let mut b = b.clone();
                    if k.iter().zip(n.key.split('\0')).all(|(k, v)| unify(k, v, &mut b)) {
                        walk(a, step + 1, n, b, with(n), f);
                    }
                }
            }
        },
        (_, Kind::LeafList) => at.kids.iter().filter(|n| n.name == s.node.name).for_each(|n| walk(a, step + 1, n, b.clone(), way.clone(), f)),
        _ => {
            if let Some(n) = at.get(&s.node.name, "") {
                walk(a, step + 1, n, b, way, f);
            }
        }
    }
}

/// A list numbered from 0, or a leaf-list, as one value.
fn sequence<'a>(a: &Assign, from: &'a Node, b: &Binds) -> Option<(Binds, Vec<&'a Node>)> {
    let mut at = from;
    let last = a.steps.len() - 1;
    let end = a.steps.iter().position(|s| s.keys.is_none()).unwrap_or(last);
    for s in &a.steps[..end] {
        let keys = s.keys.iter().flatten().map(|k| fill(k, b)).collect::<Option<Vec<_>>>()?;
        at = at.get(&s.node.name, &join(&keys))?;
    }
    let mut all: Vec<&Node> = at.kids.iter().filter(|n| n.name == a.steps[end].node.name).collect();
    if end < last {
        all.sort_by_key(|n| n.key.parse::<u32>().unwrap_or(0));
        all = all.into_iter().map(|n| n.get(&a.node().name, "")).collect::<Option<_>>()?;
    }
    let v: Vec<&str> = all.iter().filter_map(|n| n.value.as_deref()).collect();
    if v.is_empty() {
        return None;
    }
    let mut b = b.clone();
    unify(a.value.as_ref()?, &v.join(&a.list?.to_string()), &mut b).then_some((b, all))
}

fn unify(p: &[Piece], v: &str, b: &mut Binds) -> bool {
    match p {
        [] => v.is_empty(),
        [Piece::Text(t), rest @ ..] => v.strip_prefix(t.as_str()).is_some_and(|v| unify(rest, v, b)),
        [Piece::Var(n), rest @ ..] => {
            let end = match rest {
                [Piece::Text(t), ..] => v.find(t.as_str()),
                _ => Some(v.len()),
            };
            let Some((x, v)) = end.map(|e| v.split_at(e)) else { return false };
            match bound(b, n) {
                Some(old) if old != x => return false,
                Some(_) => {}
                None => b.push((n.clone(), x.into())),
            }
            unify(rest, v, b)
        }
    }
}

// A change of the data applied to a configuration.

impl Meaning {
    /// Statements that `own`, made of the data, does not have in the same form. They
    /// have to be treated as if they had no meaning.
    pub fn odd(&self, lines: &[Line], own: &[Line]) -> HashSet<(String, String)> {
        let mut v = HashSet::new();
        self.find_odd(lines, own, "", &mut v);
        v
    }

    fn find_odd(&self, lines: &[Line], own: &[Line], at: &str, out: &mut HashSet<(String, String)>) {
        let index: HashMap<&str, &Line> = own.iter().map(|l| (l.text.as_str(), l)).collect();
        for l in lines {
            let k = (at.to_string(), plain(&l.text).to_string());
            let Some(c) = self.covered.get(&k) else { continue };
            match index.get(c.as_str()) {
                Some(o) => self.find_odd(&l.sub, &o.sub, &below(at, c), out),
                None => drop(out.insert(k)),
            }
        }
    }

    /// `lines` with the difference between `old`, which is what they mean, and `new`.
    pub fn edit(&self, lines: &[Line], old: &[Line], new: &[Line]) -> Vec<Line> {
        self.edit_at(lines, old, new, "")
    }

    fn edit_at(&self, lines: &[Line], old: &[Line], new: &[Line], at: &str) -> Vec<Line> {
        let index = |l: &'_ [Line]| -> HashMap<String, usize> { l.iter().enumerate().map(|(i, l)| (l.text.clone(), i)).collect() };
        let (io, inew) = (index(old), index(new));
        let mut out = vec![];
        for l in lines {
            let c = self.covered.get(&(at.to_string(), plain(&l.text).to_string()));
            match c.map(|c| (c, io.get(c), inew.get(c))) {
                Some((c, Some(o), Some(n))) => out.push(Line { text: l.text.clone(), sub: self.edit_at(&l.sub, &old[*o].sub, &new[*n].sub, &below(at, c)) }),
                Some((_, Some(_), None)) => {}
                _ => out.push(l.clone()),
            }
        }
        out.extend(new.iter().filter(|n| !io.contains_key(&n.text)).cloned());
        out
    }
}

impl Meaning {
    /// The statements that are not covered, each with those that open its section.
    pub fn others(&self, lines: &[Line]) -> Vec<String> {
        fn f(m: &Meaning, lines: &[Line], at: &str, way: &str, out: &mut Vec<String>) {
            for l in lines {
                match m.covered.get(&(at.to_string(), plain(&l.text).to_string())) {
                    Some(c) => f(m, &l.sub, &below(at, c), &format!("{way}{} / ", l.text), out),
                    None => out.push(format!("{way}{}", l.text)),
                }
            }
        }
        let mut v = vec![];
        f(self, lines, "", "", &mut v);
        v
    }
}
