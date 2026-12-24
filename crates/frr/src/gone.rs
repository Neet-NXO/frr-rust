//! Removing things in any order.
//!
//! A section takes what is in it along. Statements that come later and take that back
//! once more must neither fail nor bring the section back.

use crate::tree::Tree;
use module_api::config::Section;
use module_api::ConfigLine;
use std::collections::HashSet;

/// Sections that were removed and not opened again, as `no` named them: the statements
/// around them, and the words after `no`.
#[derive(Default)]
pub struct Gone(Vec<(Vec<String>, String)>);

/// Interfaces and VRFs exist without configuration, and in an address family `no` can be
/// a setting. So statements in them mean something even if there is no such section.
fn made_by_opening(s: Section) -> bool {
    !matches!(s, Section::Interface | Section::Vrf | Section::BgpAf | Section::LdpAf | Section::LineVty)
}

/// Does `no WHAT` remove the section that `head` opens?
fn removes(what: &str, head: &str) -> bool {
    if what == head {
        return true;
    }
    let begins = |a: &str, b: &str| b.strip_prefix(a).is_some_and(|r| r.starts_with(' '));
    let w: Vec<&str> = what.split(' ').collect();
    match w[..] {
        // Of all entries, or of one whatever it does.
        ["route-map", _] | ["pbr-map", _] => begins(what, head),
        ["candidate-path", "preference", n, ..] => head.split(' ').nth(2) == Some(n) && head.starts_with("candidate-path "),
        // Without a VRF only the default instance is meant.
        ["router", "bgp", ..] => {
            let split = |s: &str| {
                let v: Vec<String> = s.split(' ').skip(2).map(String::from).collect();
                let at = v.iter().position(|x| x == "vrf" || x == "view");
                let asn = v.first().filter(|x| x.starts_with(|c: char| c.is_ascii_digit())).cloned();
                (asn, at.and_then(|i| v.get(i + 1).cloned()))
            };
            let ((a, v), (b, u)) = (split(what), split(head));
            head.starts_with("router bgp") && v == u && (a.is_none() || b.is_none() || a == b)
        }
        _ => false,
    }
}

fn heads(l: &ConfigLine) -> Vec<String> {
    l.path.iter().map(|p| p.1.to_string()).collect()
}

/// The section that a statement opens in its place.
fn opens(l: &ConfigLine) -> Option<Section> {
    l.section().opens(&l.line.split(' ').collect::<Vec<_>>())
}

impl Gone {
    /// The first section around the statement that does not exist any more.
    pub fn depth(&self, l: &ConfigLine) -> Option<usize> {
        if self.0.is_empty() {
            return None;
        }
        let path = heads(l);
        (0..path.len()).find(|&d| made_by_opening(l.path[d].0) && self.0.iter().any(|(p, what)| p[..] == path[..d] && removes(what, &path[d])))
    }

    /// Follow a statement that is about to be executed.
    pub fn note(&mut self, l: &ConfigLine) {
        let path = heads(l);
        let (no, w) = l.words();
        if no {
            let what = w.join(" ");
            let section = l.section().opens(&w).is_some_and(made_by_opening) || matches!(w[..], ["route-map" | "pbr-map", _] | ["router", "bgp"] | ["candidate-path", ..]);
            if section && !self.0.iter().any(|x| x.0 == path && x.1 == what) {
                // What was inside is of no interest any more.
                self.0.retain(|x| !(x.0.len() > path.len() && x.0[..path.len()] == path[..] && removes(&what, &x.0[path.len()])));
                self.0.push((path, what));
            }
        } else if opens(l).is_some() {
            self.0.retain(|x| !(x.0 == path && removes(&x.1, &l.line)));
        }
    }

    /// The removal did not work.
    pub fn forget(&mut self, l: &ConfigLine) {
        let (path, what) = (heads(l), l.words().1.join(" "));
        if l.words().0 {
            self.0.retain(|x| !(x.0 == path && x.1 == what));
        }
    }
}

/// Statements that open a section again only to take back what went with it, as in
///
/// ```text
/// no router bgp 65000
/// router bgp 65000
///  no neighbor 192.0.2.1
/// ```
///
/// Without them the section would be left, and empty. `running` is the configuration
/// before. It tells whether a `no` takes something back or is a setting.
pub fn idle(lines: &[ConfigLine], running: impl FnOnce() -> Tree) -> HashSet<usize> {
    let mut found = vec![];
    let mut gone = Gone::default();
    for (n, l) in lines.iter().enumerate() {
        if opens(l).is_some_and(made_by_opening) && gone.0.iter().any(|(p, what)| p[..] == heads(l)[..] && removes(what, &l.line)) {
            let path = [heads(l), vec![l.line.clone()]].concat();
            let inside = lines[n + 1..].iter().take_while(|x| heads(x).starts_with(&path)).count();
            found.push((n, inside));
        }
        gone.note(l);
    }
    let mut out = HashSet::new();
    if found.is_empty() {
        return out;
    }
    let before = running();
    for (n, inside) in found {
        let v = &lines[n + 1..n + 1 + inside];
        let takes_back = |l: &&ConfigLine| {
            let (no, w) = l.words();
            no && before.has(&heads(l), &w.join(" "))
        };
        // Sections in it do not count, whatever is in them does.
        let (heads_only, rest): (Vec<_>, Vec<_>) = v.iter().partition(|l| opens(l).is_some());
        if !rest.is_empty() && rest.iter().all(takes_back) && heads_only.iter().all(|l| before.has(&heads(l), &l.line)) {
            out.extend(n..=n + inside);
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    fn gone(t: &str) -> Gone {
        let mut g = Gone::default();
        parse(t).iter().for_each(|l| g.note(l));
        g
    }
    fn within(g: &Gone, t: &str) -> Option<usize> {
        g.depth(parse(t).last().unwrap())
    }

    #[test]
    fn sections_that_are_gone() {
        let g = gone("no router bgp 65000\nno route-map A\nrouter ospf\n no area 1\nexit\nno interface eth0\nno bfd\nbfd\n no profile P\n");
        assert_eq!(within(&g, "router bgp 65000\n no neighbor x"), Some(0));
        assert_eq!(within(&g, "router bgp 65000\n address-family ipv4 unicast\n  no network x"), Some(0));
        assert_eq!(within(&g, "router bgp 65000 vrf RED\n no neighbor x"), None);
        assert_eq!(within(&g, "route-map A permit 10\n no set metric"), Some(0));
        assert_eq!(within(&g, "route-map AB permit 10\n no set metric"), None);
        assert_eq!(within(&g, "interface eth0\n no ip rip split-horizon"), None);
        assert_eq!(within(&g, "bfd\n profile P\n  no echo-mode"), Some(1));
        assert_eq!(within(&g, "bfd\n profile Q\n  no echo-mode"), None);
        let g = gone("no router bgp\nno router bgp 65001 vrf RED\n");
        assert_eq!(within(&g, "router bgp 65000\n no neighbor x"), Some(0));
        assert_eq!(within(&g, "router bgp 65001 vrf RED\n no neighbor x"), Some(0));
        assert_eq!(within(&g, "router bgp 65001 vrf BLUE\n no neighbor x"), None);
        // Opened again.
        assert_eq!(within(&gone("no router rip\nrouter rip\n"), "router rip\n no version"), None);
    }

    #[test]
    fn sections_opened_only_to_take_back() {
        let before = "router bgp 65000\n neighbor 10.0.0.1 remote-as 2\n address-family ipv4 unicast\n  network 1.0.0.0/8\n";
        let n = |t: &str| {
            let mut v: Vec<usize> = idle(&parse(t), || Tree::parse(before)).into_iter().collect();
            v.sort();
            v
        };
        assert_eq!(n("no router bgp 65000\nrouter bgp 65000\n no neighbor 10.0.0.1\n address-family ipv4 unicast\n  no network 1.0.0.0/8\n"), [1, 2, 3, 4]);
        // Settings, something new, and nothing at all are reasons to open it.
        assert!(n("no router bgp 65000\nrouter bgp 65000\n no bgp default ipv4-unicast\n").is_empty());
        assert!(n("no router bgp 65000\nrouter bgp 65000\n no neighbor 10.0.0.1\n neighbor 10.0.0.2 remote-as 2\n").is_empty());
        assert!(n("no router bgp 65000\nrouter bgp 65000\n").is_empty());
        assert!(n("router bgp 65000\n no neighbor 10.0.0.1\n").is_empty());
    }
}
