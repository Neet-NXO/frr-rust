//! What each statement of the command line means in YANG. The table `rules.txt` is
//! read in both directions; this turns it into a form that can be followed, `map`
//! does so.
//!
//! A rule is `STATEMENT => ASSIGNMENT ; ASSIGNMENT`. Rules that are indented below
//! another one hold inside its section, and their paths begin at the node of its first
//! assignment; paths with a leading `/` begin at the top.
//!
//! In statements, `{x}` is a word, `{x...}` the rest of the line, and `{x:TYPE}` a
//! word of a type (see `Conv`). `[words]` can be missing; `[x?words]` tells by `x` whether
//! they are there. `{x=default}` has a value also if the part in brackets around it is
//! missing, `{x=$y}` that of `y`.
//!
//! In assignments, `name={x}` sets a leaf, `name` makes a container or a list entry.
//! `./` alone stands for the node itself.
//! `list[key=#]/leaf={x}` numbers the parts of `a/b/c`, `leaf*={x}` has several words.
//!
//! `@at PATH` puts the path in place of the `.` in `./leaf` in the lines below it, and
//! `@for A B = 1 2 | 3 4` repeats them with `$A` and `$B` as given (`-` stands for
//! nothing, `~` for a space). `@if X in A B` keeps them only if `X` is among the words.
//!
//! In the direction to the command line, the rules are tried in order for data that no
//! rule before has expressed. A statement in the form of one with `~` in front is kept if
//! the present configuration has it. One with `!` needs all its data to be
//! there; others make do with some, and take the default for the rest.

use crate::schema::{self, Kind};
use std::collections::HashSet;
use yang5::schema::DataValueType;

#[derive(Clone, Debug, PartialEq)]
pub enum Conv {
    Any,
    /// `a=b|c`: `a` on the command line is `b` in YANG, `c` is the same.
    Enum(Vec<(String, String)>),
    /// `x1000`: units a thousand times as large on the command line.
    Mul(u64),
    /// `d10`: the other way round.
    Div(u64),
    /// `+PREFIX`: the value in YANG has something in front.
    Front(String),
    /// Four words such as `10:00:00 1 Jan 2026`, in UTC.
    Time,
    Ip4,
    Ip6,
    Ip,
    Prefix4,
    Prefix6,
    Prefix,
    Number,
    /// `0x0000000f`.
    Hex,
    /// `10` or `1.500000` for a decimal64.
    Decimal,
    /// Neither an address nor a prefix.
    Name,
}

#[derive(Clone, Debug)]
pub enum Default {
    Is(String),
    Same(String),
}

#[derive(Clone, Debug)]
pub struct Var {
    pub name: String,
    pub conv: Conv,
    pub default: Option<Default>,
}

#[derive(Clone, Debug)]
pub enum Part {
    Text(String),
    Var(Var),
}

#[derive(Clone, Debug)]
pub enum Token {
    Word(Vec<Part>),
    /// Everything up to the end.
    Rest(Var),
    Time(Var),
    Optional(Option<String>, Vec<Token>),
}

/// A value in YANG: text and names of variables.
#[derive(Clone, Debug)]
pub enum Piece {
    Text(String),
    Var(String),
}

pub struct Step {
    pub node: &'static schema::Node,
    /// In the order of the schema. None: numbered from 0.
    pub keys: Option<Vec<Vec<Piece>>>,
}

pub struct Assign {
    /// Begins at the top, not at the section.
    pub absolute: bool,
    pub steps: Vec<Step>,
    pub value: Option<Vec<Piece>>,
    /// The value is a sequence with this between its parts.
    pub list: Option<char>,
    /// All its variables can be missing.
    pub optional: bool,
}

impl Assign {
    pub fn node(&self) -> &'static schema::Node {
        self.steps[self.steps.len() - 1].node
    }
}

pub struct Rule {
    pub tokens: Vec<Token>,
    pub assigns: Vec<Assign>,
    pub section: bool,
    pub rules: Vec<Rule>,
    pub alternative: bool,
    pub complete: bool,
}

pub fn get() -> &'static [Rule] {
    static R: std::sync::OnceLock<Vec<Rule>> = std::sync::OnceLock::new();
    R.get_or_init(|| {
        let lines = expand(include_str!("rules.txt"));
        compile(&lines, &schema::get().root).unwrap_or_else(|e| panic!("rules.txt: {e}"))
    })
}

struct Line {
    depth: usize,
    text: String,
}

/// Leave out comments, and carry out the `@` lines.
fn expand(text: &str) -> Vec<Line> {
    let lines = text.lines().filter(|l| !l.trim().is_empty() && !l.trim_start().starts_with('#'));
    unroll(lines.map(|l| Line { depth: l.len() - l.trim_start().len(), text: l.trim().into() }).collect())
}

fn unroll(lines: Vec<Line>) -> Vec<Line> {
    let mut out: Vec<Line> = vec![];
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        i += 1;
        let n = lines[i..].iter().take_while(|x| x.depth > l.depth).count();
        let block = &lines[i..i + n];
        let mut repeat = |change: &dyn Fn(&str) -> String| {
            out.extend(unroll(block.iter().map(|x| Line { depth: x.depth - 1, text: change(&x.text) }).collect()));
        };
        if let Some((names, sets)) = l.text.strip_prefix("@for ").and_then(|t| t.split_once(" = ")) {
            let names: Vec<&str> = names.split(' ').collect();
            for set in sets.split(" | ") {
                let values: Vec<String> = set.split(' ').map(|v| if v == "-" { String::new() } else { v.replace('~', " ") }).collect();
                repeat(&|t| substitute(t, &names, &values));
            }
        } else if let Some(path) = l.text.strip_prefix("@at ") {
            repeat(&|t| t.replace(" ./", &format!(" {path}/")).replace("~./", &format!("~{path}/")));
        } else if let Some((v, list)) = l.text.strip_prefix("@if ").and_then(|t| t.split_once(" in ")) {
            if list.split(' ').any(|x| x == v) {
                repeat(&|t| t.into());
            }
        } else {
            out.push(Line { depth: l.depth, text: l.text.clone() });
            continue;
        }
        i += n;
    }
    out
}

/// Put values for `$NAME`.
fn substitute(t: &str, names: &[&str], values: &[String]) -> String {
    let mut out = String::new();
    let mut s = t;
    while let Some((before, rest)) = s.split_once('$') {
        out += before;
        let e = rest.find(|c: char| !c.is_ascii_uppercase()).unwrap_or(rest.len());
        match names.iter().position(|n| *n == &rest[..e]) {
            Some(i) => out += &values[i],
            None => out += &s[before.len()..before.len() + 1 + e],
        }
        s = &rest[e..];
    }
    out + s
}

fn compile(lines: &[Line], base: &'static schema::Node) -> Result<Vec<Rule>, String> {
    let mut out = vec![];
    let mut i = 0;
    while i < lines.len() {
        let l = &lines[i];
        let n = lines[i + 1..].iter().take_while(|x| x.depth > l.depth).count();
        let mut r = rule(&l.text, base).map_err(|e| format!("{}: {e}", l.text))?;
        r.section = n > 0;
        let below = r.assigns.first().map_or(base, |a| a.node());
        r.rules = compile(&lines[i + 1..i + 1 + n], below)?;
        out.push(r);
        i += 1 + n;
    }
    Ok(out)
}

fn rule(text: &str, base: &'static schema::Node) -> Result<Rule, String> {
    let (cli, yang) = text.split_once("=>").ok_or("no =>")?;
    let mut cli = cli.trim();
    let mut flag = |c: &str| cli.strip_prefix(c).map(|r| cli = r).is_some();
    let (alternative, complete) = (flag("~"), flag("!"));
    let (tokens, rest) = tokens(cli.trim())?;
    if !rest.is_empty() {
        return Err(format!("unexpected {rest}"));
    }
    let mut optional = HashSet::new();
    options(&tokens, false, &mut optional);
    let assigns = yang.split(" ; ").map(str::trim).filter(|a| !a.is_empty()).map(|a| assign(a, base, &optional)).collect::<Result<_, _>>()?;
    Ok(Rule { tokens, assigns, section: false, rules: vec![], alternative, complete })
}

/// Variables without a value if a part in brackets is missing.
fn options(t: &[Token], inside: bool, out: &mut HashSet<String>) {
    let mut add = |v: &Var| {
        if inside && v.default.is_none() {
            out.insert(v.name.clone());
        }
    };
    for t in t {
        match t {
            Token::Word(p) => p.iter().for_each(|p| if let Part::Var(v) = p { add(v) }),
            Token::Rest(v) | Token::Time(v) => add(v),
            Token::Optional(..) => {}
        }
    }
    for t in t {
        if let Token::Optional(flag, sub) = t {
            out.extend(flag.clone());
            options(sub, true, out);
        }
    }
}

fn tokens(s: &str) -> Result<(Vec<Token>, &str), String> {
    let mut out = vec![];
    let mut s = s.trim_start();
    while !s.is_empty() && !s.starts_with(']') {
        if let Some(r) = s.strip_prefix('[') {
            let flag = r.split_once('?').map(|x| x.0).filter(|f| f.chars().all(|c| c.is_ascii_alphanumeric()));
            let r = flag.map_or(r, |f| &r[f.len() + 1..]);
            let (sub, rest) = tokens(r)?;
            out.push(Token::Optional(flag.map(String::from), sub));
            s = rest.strip_prefix(']').ok_or("no ]")?.trim_start();
            continue;
        }
        let end = s.find([' ', ']', '[']).unwrap_or(s.len());
        out.push(word(&s[..end])?);
        s = s[end..].trim_start();
    }
    Ok((out, s))
}

fn word(w: &str) -> Result<Token, String> {
    let mut parts = vec![];
    let mut s = w;
    while !s.is_empty() {
        if let Some(r) = s.strip_prefix('{') {
            let (v, rest) = r.split_once('}').ok_or("no }")?;
            if let Some(n) = v.strip_suffix("...") {
                return Ok(Token::Rest(Var { name: n.into(), conv: Conv::Any, default: None }));
            }
            let (name, conv, default) = match v.find([':', '=']) {
                Some(i) if v[i..].starts_with('=') => (&v[..i], "", Some(&v[i + 1..])),
                Some(i) => (&v[..i], &v[i + 1..], None),
                None => (v, "", None),
            };
            let default = default.map(|d| d.strip_prefix('$').map_or_else(|| Default::Is(d.into()), |v| Default::Same(v.into())));
            let v = Var { name: name.into(), conv: convert(conv)?, default };
            if v.conv == Conv::Time {
                return Ok(Token::Time(v));
            }
            parts.push(Part::Var(v));
            s = rest;
        } else {
            let e = s.find('{').unwrap_or(s.len());
            parts.push(Part::Text(s[..e].into()));
            s = &s[e..];
        }
    }
    Ok(Token::Word(parts))
}

fn convert(c: &str) -> Result<Conv, String> {
    let number = |c: &str, p: char| c.strip_prefix(p).and_then(|n| n.parse::<u64>().ok());
    Ok(match c {
        "" => Conv::Any,
        "time" => Conv::Time,
        "ip4" => Conv::Ip4,
        "ip6" => Conv::Ip6,
        "ip" => Conv::Ip,
        "pfx4" => Conv::Prefix4,
        "pfx6" => Conv::Prefix6,
        "pfx" => Conv::Prefix,
        "num" => Conv::Number,
        "hex" => Conv::Hex,
        "dec" => Conv::Decimal,
        "name" => Conv::Name,
        _ if c.starts_with('+') => Conv::Front(c[1..].into()),
        _ if number(c, 'x').is_some() => Conv::Mul(number(c, 'x').unwrap_or(1)),
        _ if number(c, 'd').is_some() => Conv::Div(number(c, 'd').unwrap_or(1)),
        _ if c.contains(['|', '=']) => Conv::Enum(c.split('|').map(|x| x.split_once('=').unwrap_or((x, x))).map(|(a, b)| (a.into(), b.into())).collect()),
        _ => return Err(format!("no type {c}")),
    })
}

fn pieces(s: &str) -> Vec<Piece> {
    let mut out = vec![];
    let mut s = s.trim_matches('\'');
    while !s.is_empty() {
        if let Some((v, rest)) = s.strip_prefix('{').and_then(|r| r.split_once('}')) {
            out.push(Piece::Var(v.into()));
            s = rest;
        } else {
            let e = s.find('{').unwrap_or(s.len());
            out.push(Piece::Text(s[..e].into()));
            s = &s[e..];
        }
    }
    out
}

/// Split where a character is not inside brackets.
fn split(s: &str, at: char) -> Vec<&str> {
    let (mut out, mut from, mut depth) = (vec![], 0, 0);
    for (i, c) in s.char_indices() {
        match c {
            '[' => depth += 1,
            ']' => depth -= 1,
            _ if c == at && depth == 0 => {
                out.push(&s[from..i]);
                from = i + c.len_utf8();
            }
            _ => {}
        }
    }
    out.push(&s[from..]);
    out
}

fn assign(text: &str, base: &'static schema::Node, optional: &HashSet<String>) -> Result<Assign, String> {
    let (path, value) = match split(text, '=')[..] {
        [p] => (p, None),
        [p, ..] => (p, Some(&text[p.len() + 1..])),
        [] => return Err("nothing to assign".into()),
    };
    let absolute = path.starts_with('/');
    let mut at = if absolute { &schema::get().root } else { base };
    let mut list = path.ends_with('*').then_some(' ');
    let mut steps = vec![];
    for s in split(path.trim_start_matches('/').trim_end_matches(['*', '/']), '/') {
        let (name, keys) = s.split_at(s.find('[').unwrap_or(s.len()));
        at = at.find(name).ok_or_else(|| format!("no {name} in {}", at.name))?;
        let given: Vec<(&str, &str)> = keys.split_terminator(']').filter_map(|k| k.strip_prefix('[')?.split_once('=')).collect();
        if (at.kind == Kind::List) != !given.is_empty() {
            return Err(format!("{name}: a list needs its keys"));
        }
        let mut k = Some(vec![]);
        if matches!(given[..], [(_, "#")]) {
            list = Some('/');
            k = None;
        } else {
            for want in &at.keys {
                let v = given.iter().find(|g| want.ends_with(&format!(":{}", g.0))).ok_or_else(|| format!("{name}: no key {want}"))?;
                k.as_mut().unwrap_or(&mut vec![]).push(pieces(v.1));
            }
        }
        steps.push(Step { node: at, keys: k });
    }
    let leaf = matches!(at.kind, Kind::Leaf | Kind::LeafList);
    if leaf != value.is_some() {
        return Err(format!("{}: a value belongs to a leaf", at.name));
    }
    let value = value.map(pieces);
    let uses = |p: &[Piece]| p.iter().any(|p| matches!(p, Piece::Var(v) if optional.contains(v)));
    let optional = value.as_ref().is_some_and(|v| uses(v)) || steps.iter().any(|s: &Step| s.keys.iter().flatten().any(|k| uses(k)));
    Ok(Assign { absolute, steps, value, list, optional })
}

pub fn is_empty(n: &schema::Node) -> bool {
    n.base == Some(DataValueType::Empty)
}
