//! Configuration in FRR's syntax, kept as a tree of lines.
//!
//! Commands edit the tree; the protocol compiles the whole tree to its typed
//! configuration and applies the difference. So `no`, `show running-config`
//! and reloading need no code for each command.

use std::fmt::Write;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub line: String,
    pub kids: Vec<Node>,
}

/// What an edit needs to know about the commands.
pub struct Schema {
    /// Lines that open a section, as leading words.
    pub sections: &'static [&'static str],
    /// `ip ospf cost`: a second value replaces the first. `%` is any word that
    /// belongs to the name rather than to the value: `ip prefix-list % seq %`.
    /// Lines that match nothing here are their own name.
    pub single: &'static [&'static str],
    /// Settings that are on by default, for which `no X` must be remembered.
    pub negative: &'static [&'static str],
}

fn words(s: &str) -> Vec<&str> {
    s.split_whitespace().collect()
}

fn matches(pat: &str, w: &[&str]) -> Option<usize> {
    let mut n = 0;
    for p in pat.split(' ') {
        if p != "%" && w.get(n) != Some(&p) || w.len() <= n {
            return None;
        }
        n += 1;
    }
    Some(n)
}

/// A configuration, or the part of it below one section.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tree(pub Vec<Node>);

/// The sections a session has entered.
#[derive(Clone, Debug, Default)]
pub struct Context(Vec<String>);

impl Context {
    pub fn path(&self) -> &[String] {
        &self.0
    }
}

impl Schema {
    fn is_section(&self, line: &str) -> bool {
        let w = words(line);
        w[0] != "no" && self.sections.iter().any(|s| matches(s, &w).is_some())
    }

    /// The part of a line that names the setting.
    fn key<'a>(&self, w: &[&'a str]) -> Vec<&'a str> {
        let n = self.single.iter().filter_map(|p| matches(p, w)).max();
        // An interface is known by its name alone, whatever its VRF.
        let n = n.or((w[0] == "interface").then_some(2));
        w[..n.unwrap_or(w.len()).min(w.len())].to_vec()
    }

    /// Apply one line. Returns whether the tree changed.
    pub fn edit(&self, t: &mut Tree, cx: &mut Context, line: &str) -> bool {
        let line = line.trim();
        let w = words(line);
        if w.is_empty() || line.starts_with('!') || line.starts_with('#') {
            return false;
        }
        match w[0] {
            "end" => {
                cx.0.clear();
                return false;
            }
            "exit" | "quit" => {
                cx.0.pop();
                return false;
            }
            x if x.starts_with("exit-") => {
                cx.0.pop();
                return false;
            }
            _ => {}
        }
        let norm = w.join(" ");
        if self.is_section(&norm) {
            // Sections stand at the top, except for the ones inside others.
            let nested = !cx.0.is_empty()
                && (w[0] == "key" && w[1] != "chain" || w[0] == "address-family" || w[0] == "segment-routing"
                    || w[0] == "srv6" || w[0] == "locator" || w[0] == "flex-algo");
            if !nested {
                cx.0.clear();
            } else {
                // A sibling of an open section of the same kind.
                while cx.0.last().is_some_and(|l| l.split(' ').next() == Some(w[0])) {
                    cx.0.pop();
                }
            }
            let kids = Self::at(&mut t.0, &cx.0);
            let key = self.key(&w);
            let new = match kids.iter_mut().find(|n| self.is_section(&n.line) && self.key(&words(&n.line)) == key) {
                Some(n) => {
                    cx.0.push(n.line.clone());
                    false
                }
                None => {
                    kids.push(Node { line: norm.clone(), kids: vec![] });
                    cx.0.push(norm);
                    true
                }
            };
            return new;
        }
        let kids = Self::at(&mut t.0, &cx.0);
        if w[0] == "no" && w.len() > 1 {
            let rest = &w[1..];
            let old = kids.clone();
            let key = self.key(rest);
            kids.retain(|n| {
                let nw = words(&n.line);
                !(self.key(&nw) == key || nw.starts_with(rest))
            });
            if self.negative.iter().any(|p| matches(p, rest).is_some()) && !kids.iter().any(|n| n.line == norm) {
                kids.push(Node { line: norm, kids: vec![] });
            }
            return *kids != old;
        }
        let key = self.key(&w);
        if self.negative.iter().any(|p| matches(p, &w).is_some()) {
            kids.retain(|n| words(&n.line)[..] != [&["no"], &w[..]].concat()[..]);
        }
        match kids.iter_mut().find(|n| n.kids.is_empty() && self.key(&words(&n.line)) == key) {
            Some(n) if n.line == norm => false,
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

    fn at<'a>(mut kids: &'a mut Vec<Node>, path: &[String]) -> &'a mut Vec<Node> {
        for p in path {
            let i = match kids.iter().position(|n| n.line == *p) {
                Some(i) => i,
                None => {
                    kids.push(Node { line: p.clone(), kids: vec![] });
                    kids.len() - 1
                }
            };
            kids = &mut kids[i].kids;
        }
        kids
    }

    pub fn parse(&self, text: &str) -> Tree {
        let mut t = Tree::default();
        let mut cx = Context::default();
        for l in text.lines() {
            self.edit(&mut t, &mut cx, l);
        }
        t
    }
}

impl Tree {
    pub fn render(&self) -> String {
        fn go(out: &mut String, kids: &[Node], depth: usize) {
            for n in kids {
                let _ = writeln!(out, "{:depth$}{}", "", n.line);
                if !n.kids.is_empty() {
                    go(out, &n.kids, depth + 1);
                    let _ = writeln!(out, "{:depth$}{}", "", if depth == 0 { "exit\n!" } else { "exit" });
                }
            }
        }
        let mut s = String::new();
        go(&mut s, &self.0, 0);
        s
    }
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
        sections: &["interface", "router ospf", "key chain", "key"],
        single: &["ip ospf cost", "area % range %", "key-string"],
        negative: &["capability opaque"],
    };

    #[test]
    fn edit() {
        let mut t = S.parse(
            "interface eth0 vrf RED\n ip ospf cost 5\n!\nrouter ospf\n area 0 range 10.0.0.0/8 cost 3\n\
             key chain A\n key 1\n  key-string x\n key 2\n  key-string y\nexit\n",
        );
        assert_eq!(t.0.len(), 3);
        assert_eq!(t.0[2].kids.len(), 2);
        assert_eq!(t.0[2].kids[1].kids[0].line, "key-string y");
        let mut cx = Context::default();
        assert!(!S.edit(&mut t, &mut cx, "interface eth0"));
        assert!(S.edit(&mut t, &mut cx, "ip ospf cost 7"));
        assert_eq!(t.0[0].kids, [Node { line: "ip ospf cost 7".into(), kids: vec![] }]);
        assert!(S.edit(&mut t, &mut cx, "no ip ospf cost"));
        assert!(t.0[0].kids.is_empty());
        S.edit(&mut t, &mut cx, "router ospf");
        assert!(S.edit(&mut t, &mut cx, "no area 0 range 10.0.0.0/8"));
        assert!(S.edit(&mut t, &mut cx, "no capability opaque"));
        assert_eq!(t.0[1].kids[0].line, "no capability opaque");
        S.edit(&mut t, &mut cx, "capability opaque");
        assert_eq!(t.0[1].kids[0].line, "capability opaque");
        let r = t.render();
        assert_eq!(S.parse(&r), t);
    }

    #[test]
    fn remove_section() {
        let mut t = S.parse("router ospf\n area 0\n");
        let mut cx = Context::default();
        assert!(S.edit(&mut t, &mut cx, "no router ospf"));
        assert!(t.0.is_empty());
    }
}
