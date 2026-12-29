//! Configuration in FRR's syntax, kept as a tree of lines.
//!
//! Commands edit the tree; the protocol compiles the whole tree to its typed
//! configuration and applies the difference. So `no`, `show running-config`
//! and reloading need no code for each command.

use module_api::Section;
use std::fmt::Write;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub line: String,
    pub kids: Vec<Node>,
}

/// What an edit needs to know about the commands.
pub struct Schema {
    /// `ip ospf cost`: a second value replaces the first. `%` is any word that
    /// belongs to the name rather than to the value: `ip prefix-list % seq %`.
    /// Lines that match nothing here are their own name.
    pub single: &'static [&'static str],
    /// Settings that are on by default, for which `no X` must be remembered.
    pub negative: &'static [&'static str],
    /// Settings that can be given for one level of IS-IS, with `level-1` or
    /// `level-2` anywhere behind this, or for both.
    pub levels: &'static [&'static str],
}

const LEVELS: [&str; 2] = ["level-1", "level-2"];

pub fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}

/// The number of words a pattern takes at the start of `w`, if it fits.
pub fn matches(pat: &str, w: &[&str]) -> Option<usize> {
    let mut n = 0;
    for p in pat.split(' ') {
        match w.get(n) {
            Some(x) if p == "%" || p == *x => n += 1,
            _ => return None,
        }
    }
    Some(n)
}

/// A configuration.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree(pub Vec<Node>);

impl Schema {
    /// The part of a line that names the setting.
    fn key<'a>(&self, w: &[&'a str]) -> Vec<&'a str> {
        // An interface is known by its name alone, whatever its VRF.
        let n = if w.len() > 1 && w[0] == "interface" { Some(2) } else { self.single.iter().chain(self.levels).filter_map(|p| matches(p, w)).max() };
        let n = n.unwrap_or(w.len());
        let mut key = w[..n].to_vec();
        if self.levels.iter().any(|p| matches(p, w).is_some()) {
            key.extend(w.iter().copied().find(|x| LEVELS.contains(x)));
        }
        // `ip ospf cost 5 10.0.0.1` is for one address of the interface only.
        if let (["ip", "ospf", ..], [.., last]) = (w, &w[n..]) {
            if last.parse::<std::net::Ipv4Addr>().is_ok() && (w.len() > n + 1 || key.last() != Some(&"area")) {
                key.push(last);
            }
        }
        key
    }

    /// The same line for the other level alone, if `line` is for both and
    /// `one`, a level's key, is about the same setting.
    fn other_level(&self, line: &str, one: &[&str]) -> Option<String> {
        let w = words(line);
        let i = LEVELS.iter().position(|l| one.last() == Some(l))?;
        if self.key(&w) != one[..one.len() - 1] {
            return None;
        }
        let n = one.len() - 1;
        // Where the level belongs depends on the command.
        let tail = one[..2] == ["isis", "csnp-interval"] || one[..2] == ["isis", "psnp-interval"] || one[..2] == ["isis", "priority"];
        Some(if tail { format!("{line} {}", LEVELS[1 - i]) } else { format!("{} {} {}", w[..n].join(" "), LEVELS[1 - i], w[n..].join(" ")) })
    }

    /// Apply one line inside the sections of `path`. Returns whether the tree changed.
    pub fn edit(&self, t: &mut Tree, path: &[&str], line: &str) -> bool {
        let w = words(line);
        if w.is_empty() {
            return false;
        }
        // Each affinity is a setting of its own, but many can be in one line.
        let head = (w[0] == "no") as usize;
        if w.get(head) == Some(&"affinity") {
            let n = head + 1 + matches!(w.get(head + 1), Some(&("include-any" | "include-all" | "exclude-any"))) as usize;
            if w.len() > n + 1 {
                return w[n..].iter().fold(false, |c, name| c | self.edit(t, path, &format!("{} {name}", w[..n].join(" "))));
            }
        }
        let mut kids = &mut t.0;
        for p in path {
            let key = self.key(&words(p));
            let i = match kids.iter().position(|n| self.key(&words(&n.line)) == key) {
                Some(i) => i,
                None => {
                    kids.push(Node { line: p.to_string(), kids: vec![] });
                    kids.len() - 1
                }
            };
            kids = &mut kids[i].kids;
        }
        let norm = w.join(" ");
        if w[0] == "no" && w.len() > 1 {
            let rest = &w[1..];
            let old = kids.clone();
            let key = self.key(rest);
            let leveled = self.levels.iter().any(|p| matches(p, rest).is_some());
            if leveled {
                for n in kids.iter_mut() {
                    if let Some(l) = self.other_level(&n.line, &key) {
                        n.line = l;
                    }
                }
            }
            kids.retain(|n| {
                let nw = words(&n.line);
                !(self.key(&nw) == key || nw.starts_with(rest) || leveled && self.key(&nw).starts_with(&key))
            });
            if self.negative.iter().any(|p| matches(p, rest).is_some()) && !kids.iter().any(|n| n.line == norm) {
                kids.push(Node { line: norm, kids: vec![] });
            }
            return *kids != old;
        }
        let key = self.key(&w);
        if self.levels.iter().any(|p| matches(p, &w).is_some()) {
            if kids.iter().any(|n| n.line == norm) {
                return false;
            }
            // What comes later counts.
            kids.retain(|n| !self.key(&words(&n.line)).starts_with(&key));
        }
        if self.negative.iter().any(|p| matches(p, &w).is_some()) {
            kids.retain(|n| words(&n.line)[..] != [&["no"], &w[..]].concat()[..]);
        }
        match kids.iter_mut().find(|n| self.key(&words(&n.line)) == key) {
            // The opening of a section that exists keeps its form.
            Some(n) if n.line == norm || !n.kids.is_empty() || w[0] == "interface" => false,
            Some(n) => {
                n.line = norm;
                true
            }
            None => {
                kids.push(Node { line: norm, kids: vec![] });
                true
            }
        }
    }

    pub fn parse(&self, text: &str) -> Tree {
        let mut t = Tree::default();
        for l in module_api::config::parse(text) {
            let path: Vec<&str> = l.path.iter().map(|p| &*p.1).collect();
            self.edit(&mut t, &path, &l.line);
        }
        t
    }
}

impl Tree {
    pub fn render(&self) -> String {
        fn go(out: &mut String, kids: &[Node], depth: usize, section: Option<Section>) {
            for n in kids {
                let _ = writeln!(out, "{:depth$}{}", "", n.line);
                let opens = section.and_then(|s| s.opens(&words(&n.line)));
                // Also if there is nothing in it: what follows would seem to be.
                if opens.is_some() || !n.kids.is_empty() {
                    go(out, &n.kids, depth + 1, opens);
                    let _ = writeln!(out, "{:depth$}{}", "", if depth == 0 { "exit\n!" } else { "exit" });
                }
            }
        }
        let mut s = String::new();
        go(&mut s, &self.0, 0, Some(Section::Top));
        s
    }
}

/// Example lines for a command in the notation of FRR's help: `[x]`, `<a|b>`,
/// `{a|b}`, `(1-10)`, `A.B.C.D`, `NAME`. Every alternative is in one of them.
pub fn samples(syntax: &str) -> Vec<String> {
    /// Alternatives up to the closing bracket, each a list of ways.
    fn group(s: &mut &str, close: Option<char>) -> Vec<String> {
        let mut all = vec![];
        let mut now = vec![String::new()];
        let join = |a: Vec<String>, b: &[String]| -> Vec<String> {
            // Not every combination: the first of one side with all of the other.
            let mut v: Vec<String> = b.iter().map(|y| format!("{} {y}", a[0])).collect();
            v.extend(a[1..].iter().map(|x| format!("{x} {}", b[0])));
            v
        };
        while let Some(c) = s.chars().next() {
            *s = &s[1..];
            match c {
                c if Some(c) == close => break,
                '|' => all.append(&mut std::mem::replace(&mut now, vec![String::new()])),
                ' ' => {}
                '[' => {
                    let mut g = group(s, Some(']'));
                    g.push(String::new());
                    now = join(now, &g);
                }
                '<' => {
                    let g = group(s, Some('>'));
                    now = join(now, &g);
                }
                '{' => {
                    let mut g = group(s, Some('}'));
                    if g.len() > 1 {
                        g.push(g.join(" "));
                    }
                    now = join(now, &g);
                }
                c => {
                    let end = s.find([' ', '|', ']', '>', '}']).unwrap_or(s.len());
                    let w = format!("{c}{}", &s[..end]);
                    *s = &s[end..];
                    let v = match &w[..] {
                        "A.B.C.D" => "10.1.2.3".into(),
                        "A.B.C.D/M" => "10.1.0.0/16".into(),
                        "X:X::X:X" => "2001:db8::1".into(),
                        "X:X::X:X/M" => "2001:db8::/32".into(),
                        "BANDWIDTH" | "PERCENTAGE" => "12.5".into(),
                        "BITPATTERN" => "0x5".into(),
                        w if w.starts_with('(') => w[1..].split('-').next().unwrap_or("1").to_string(),
                        w => w.to_string(),
                    };
                    now = join(now, &[v]);
                }
            }
        }
        all.append(&mut now);
        all
    }
    let mut v: Vec<String> = group(&mut &*syntax, None).iter().map(|l| words(l).join(" ")).collect();
    v.sort();
    v.dedup();
    v
}

/// A number between `lo` and `hi`.
pub fn num<T: std::str::FromStr + PartialOrd>(s: Option<&&str>, lo: T, hi: T) -> Result<T, String> {
    let s = s.ok_or("incomplete command")?;
    let v: T = s.parse().map_err(|_| format!("'{s}' is not a valid number"))?;
    if v < lo || v > hi {
        return Err(format!("{s} is out of range"));
    }
    Ok(v)
}

/// The word after `name`.
pub fn after<'a>(w: &[&'a str], name: &str) -> Option<&'a str> {
    w.iter().position(|x| *x == name).and_then(|i| w.get(i + 1)).copied()
}

/// `10.0.0.1` or a decimal number, as area and router ids are written.
pub fn dotted(s: &str) -> Result<u32, String> {
    s.parse::<std::net::Ipv4Addr>()
        .map(u32::from)
        .or_else(|_| s.parse())
        .map_err(|_| format!("'{s}' is not a valid id"))
}

#[cfg(test)]
mod tests {
    use super::*;
    const S: Schema = Schema {
        single: &["ip ospf cost", "area % range %", "key-string"],
        negative: &["capability opaque"],
        levels: &["isis metric", "isis csnp-interval"],
    };

    #[test]
    fn levels() {
        let mut t = Tree::default();
        let mut go = |l: &str| {
            S.edit(&mut t, &["interface e"], l);
            t.0[0].kids.iter().map(|k| k.line.clone()).collect::<Vec<_>>()
        };
        go("isis metric 5");
        assert_eq!(go("isis metric level-1 7"), ["isis metric 5", "isis metric level-1 7"]);
        assert_eq!(go("isis metric 9"), ["isis metric 9"]);
        assert_eq!(go("no isis metric level-1"), ["isis metric level-2 9"]);
        go("isis csnp-interval 9");
        assert_eq!(go("no isis csnp-interval level-2"), ["isis metric level-2 9", "isis csnp-interval 9 level-1"]);
        assert_eq!(go("no isis metric 9"), ["isis csnp-interval 9 level-1"]);
    }

    #[test]
    fn sample_lines() {
        assert_eq!(samples("a <b|c (1-5)> [d]"), ["a b", "a b d", "a c 1 d"]);
        assert_eq!(samples("x {a (2-3)|b}"), ["x a 2", "x a 2 b", "x b"]);
    }

    #[test]
    fn edit() {
        let mut t = S.parse(
            "interface eth0 vrf RED\n ip ospf cost 5\n!\nrouter ospf\n area 0 range 10.0.0.0/8 cost 3\n\
             key chain A\n key 1\n  key-string x\n key 2\n  key-string y\nexit\n",
        );
        assert_eq!(t.0.len(), 3);
        assert_eq!(t.0[2].kids.len(), 2);
        assert_eq!(t.0[2].kids[1].kids[0].line, "key-string y");
        assert!(!S.edit(&mut t, &[], "interface eth0"));
        let i = &["interface eth0"];
        assert!(S.edit(&mut t, i, "ip ospf cost 7"));
        assert_eq!(t.0[0].kids, [Node { line: "ip ospf cost 7".into(), kids: vec![] }]);
        assert!(S.edit(&mut t, i, "no ip ospf cost"));
        assert!(t.0[0].kids.is_empty());
        let o = &["router ospf"];
        assert!(S.edit(&mut t, o, "no area 0 range 10.0.0.0/8"));
        assert!(S.edit(&mut t, o, "no capability opaque"));
        assert_eq!(t.0[1].kids[0].line, "no capability opaque");
        S.edit(&mut t, o, "capability opaque");
        assert_eq!(t.0[1].kids[0].line, "capability opaque");
        let r = t.render();
        assert_eq!(S.parse(&r), t);
        assert!(S.edit(&mut t, &[], "no router ospf"));
        assert_eq!(t.0.len(), 2);
    }
}
