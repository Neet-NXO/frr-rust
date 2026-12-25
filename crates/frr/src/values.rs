//! Names that are there to be filled in, for completion: interfaces, neighbors, lists.

use crate::host::Host;
use crate::tree::{List, Tree};
use module_api::Section;
use std::cell::OnceCell;
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

type Path = Arc<[(Section, Arc<str>)]>;

/// More are of no help on a screen.
const MANY: usize = 200;

/// The configuration is read when something in it is asked for.
pub struct Values<'a> {
    host: &'a Host,
    tree: OnceCell<Tree>,
    /// The section that somebody is in.
    path: Path,
}

impl<'a> Values<'a> {
    pub fn new(host: &'a Host, path: Path) -> Values<'a> {
        Values { host, tree: OnceCell::new(), path }
    }

    /// What fits `token` after these words, and begins with `part`.
    pub fn of(&self, token: &str, after: &[String], part: &str) -> Vec<String> {
        let after: Vec<&str> = after.iter().map(String::as_str).collect();
        let mut v = match kind(token, &after) {
            Kind::Nothing => return vec![],
            Kind::Interface => interfaces(),
            k => names(self.tree.get_or_init(|| self.host.running()), &k, &self.path),
        };
        v.retain(|n| n.starts_with(part) && fits(token, n));
        v.sort_by(|a, b| natural(a).cmp(&natural(b)));
        v.dedup();
        v.truncate(MANY);
        v
    }
}

/// eth2 comes before eth10.
fn natural(s: &str) -> Vec<(u64, char)> {
    let mut v = vec![];
    for c in s.chars() {
        match (c.to_digit(10), v.last_mut()) {
            (Some(d), Some((n, '0'))) => *n = u64::saturating_add(u64::saturating_mul(*n, 10), d.into()),
            (Some(d), _) => v.push((d.into(), '0')),
            _ => v.push((0, c)),
        }
    }
    v
}

fn fits(token: &str, name: &str) -> bool {
    let v4 = name.parse::<Ipv4Addr>().is_ok();
    let v6 = name.parse::<Ipv6Addr>().is_ok();
    match token {
        "A.B.C.D" => v4,
        "X:X::X:X" => v6,
        t if t.contains('/') => false,
        t if t.starts_with('(') => name.bytes().all(|c| c.is_ascii_digit()),
        _ => !v4 && !v6,
    }
}

#[derive(Debug, PartialEq)]
enum Kind {
    Nothing,
    Interface,
    Vrf,
    Neighbor,
    PeerGroup,
    /// The word after these, at the beginning of statements outside of all sections.
    Top(Vec<&'static [&'static str]>),
    /// The same within the first sections of this kind that contain such statements.
    In(Section, &'static [&'static str]),
}

/// What is asked for says the word before it, or else its own name.
fn kind(token: &str, after: &[&str]) -> Kind {
    let has = |w: &str| after.contains(&w);
    // `ip` or `ipv6` says which lists.
    let lists = |v4: &'static [&'static str], v6: &'static [&'static str]| match (has("ipv6"), has("ip") || has("ipv4")) {
        (true, false) => vec![v6],
        (false, true) => vec![v4],
        _ => vec![v4, v6],
    };
    let prefix_list = || Kind::Top(lists(&["ip", "prefix-list"], &["ipv6", "prefix-list"]));
    match (after, token) {
        ([.., "vrf" | "view" | "nexthop-vrf"], _) => Kind::Vrf,
        (_, "IFNAME" | "INTERFACE") | ([.., "interface" | "source-interface" | "update-source" | "passive-interface"], _) => Kind::Interface,
        ([.., "neighbor" | "neighbors"], _) | (["clear", .., "bgp"], _) | (["clear", .., "bgp", "ipv4" | "ipv6", _], _) => Kind::Neighbor,
        ([.., "neighbor", _, "peer-group"] | ["clear", .., "peer-group"] | [.., "bgp", "peer-group"], _) => Kind::PeerGroup,
        ([.., "route-map" | "suppress-map" | "unsuppress-map" | "advertise-map" | "exist-map" | "non-exist-map" | "table-map"], "NAME" | "WORD" | "MAP" | "RMAP") => Kind::Top(vec![&["route-map"]]),
        ([.., "prefix-list"], _) | ([.., "distribute-list" | "filter-list", "prefix"], _) => prefix_list(),
        ([.., "as-path", "access-list"] | [.., "as-path"] | [.., "neighbor", _, "filter-list"], _) => Kind::Top(vec![&["bgp", "as-path", "access-list"]]),
        ([.., "access-list" | "access-class" | "distribute-list"], _) => Kind::Top(vec![&["access-list"], &["ipv6", "access-list"], &["mac", "access-list"]]),
        ([.., "community-list", "standard" | "expanded"] | [.., "community-list"] | ["match", "community"], _) => Kind::Top(vec![&["bgp", "community-list", "standard"], &["bgp", "community-list", "expanded"], &["bgp", "community-list"]]),
        ([.., "large-community-list", "standard" | "expanded"] | [.., "large-community-list"] | ["match", "large-community"], _) => Kind::Top(vec![&["bgp", "large-community-list", "standard"], &["bgp", "large-community-list", "expanded"], &["bgp", "large-community-list"]]),
        ([.., "extcommunity-list", "standard" | "expanded"] | [.., "extcommunity-list"] | ["match", "extcommunity"], _) => Kind::Top(vec![&["bgp", "extcommunity-list", "standard"], &["bgp", "extcommunity-list", "expanded"], &["bgp", "extcommunity-list"]]),
        ([.., "key", "chain"] | [.., "key-chain" | "keychain"], _) => Kind::Top(vec![&["key", "chain"]]),
        ([.., "pbr-map" | "pbr-policy"], _) => Kind::Top(vec![&["pbr-map"]]),
        ([.., "nexthop-group"], _) => Kind::Top(vec![&["nexthop-group"]]),
        (["l2vpn"], _) => Kind::Top(vec![&["l2vpn"]]),
        (["router", "bgp"], _) => Kind::Top(vec![&["router", "bgp"]]),
        (["router", "isis"], _) => Kind::Top(vec![&["router", "isis"]]),
        (["router", "openfabric"], _) => Kind::Top(vec![&["router", "openfabric"]]),
        (["router", "eigrp"], _) => Kind::Top(vec![&["router", "eigrp"]]),
        (["router", "ospf"], _) => Kind::Top(vec![&["router", "ospf"]]),
        ([.., "profile"], _) => Kind::In(Section::Bfd, &["profile"]),
        ([.., "peer"], _) => Kind::In(Section::Bfd, &["peer"]),
        ([.., "locator"], _) => Kind::In(Section::Srv6Locators, &["locator"]),
        ([.., "bmp", "targets"], _) => Kind::In(Section::Bgp, &["bmp", "targets"]),
        ([.., "segment-list"], _) => Kind::In(Section::TrafficEng, &["segment-list"]),
        _ => Kind::Nothing,
    }
}

fn interfaces() -> Vec<String> {
    let all = nix::net::if_::if_nameindex();
    all.iter().flat_map(|l| l.iter()).filter_map(|i| i.name().to_str().ok().map(str::to_string)).collect()
}

/// The word that follows `head` in a statement.
fn next<'a>(line: &'a str, head: &[&str]) -> Option<&'a str> {
    let mut w = line.split(' ');
    head.iter().all(|h| w.next() == Some(h)).then(|| w.next())?
}

/// Every statement, with the kind of section that it is in.
fn each<'a>(l: &'a List, s: Section, f: &mut dyn FnMut(Section, &'a str)) {
    for n in l.iter() {
        f(s, &n.line);
        if let Some(s) = n.section {
            each(&n.sub, s, f);
        }
    }
}

fn names(t: &Tree, k: &Kind, path: &Path) -> Vec<String> {
    let mut v = vec![];
    // Within `router bgp`, only its own neighbors.
    let own = path.first().filter(|p| p.0 == Section::Bgp && matches!(k, Kind::Neighbor | Kind::PeerGroup)).map(|p| t.section(&[&p.1]));
    let t = own.as_ref().unwrap_or(t);
    each(&t.top, Section::Top, &mut |s, l| match k {
        Kind::Vrf => v.extend(match s {
            Section::Top => next(l, &["vrf"]).or(l.split_once(" vrf ").and_then(|x| x.1.split(' ').next())),
            _ => None,
        }),
        Kind::Neighbor if s == Section::Bgp => v.extend(next(l, &["neighbor"])),
        Kind::PeerGroup if s == Section::Bgp && l.starts_with("neighbor ") && l.ends_with(" peer-group") => v.extend(next(l, &["neighbor"])),
        Kind::Top(heads) if s == Section::Top => v.extend(heads.iter().find_map(|h| next(l, h))),
        Kind::In(at, head) if s == *at => v.extend(next(l, head)),
        _ => {}
    });
    v.sort_unstable();
    v.dedup();
    v.into_iter().map(str::to_string).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn of(token: &str, after: &str) -> Vec<String> {
        let t = Tree::parse("
ip prefix-list P4 seq 5 permit any
ipv6 prefix-list P6 seq 5 permit any
access-list A seq 5 permit any
bgp community-list standard C permit 1:1
bgp community-list 5 permit 1:1
bgp as-path access-list AS permit .*
route-map RM permit 10
exit
key chain KC
 key 1
interface eth0 vrf BLUE
vrf RED
 vni 5
exit-vrf
router bgp 65000
 neighbor PG peer-group
 neighbor PG remote-as 1
 neighbor 192.0.2.1 peer-group PG
 neighbor 2001:db8::1 remote-as 2
 neighbor eth1 interface remote-as external
router bgp 65001 vrf GREEN
 neighbor 192.0.2.9 remote-as 5
bfd
 profile fast
");
        let after: Vec<&str> = after.split_whitespace().collect();
        let mut v = names(&t, &kind(token, &after), &Arc::from([]));
        v.retain(|n| fits(token, n));
        v
    }

    #[test]
    fn where_names_come_from() {
        assert_eq!(of("NAME", "router bgp 1 vrf"), ["BLUE", "GREEN", "RED"]);
        assert_eq!(of("A.B.C.D", "show bgp neighbors"), ["192.0.2.1", "192.0.2.9"]);
        assert_eq!(of("X:X::X:X", "clear ip bgp"), ["2001:db8::1"]);
        assert_eq!(of("NAME", "neighbor"), ["PG", "eth1"]);
        assert_eq!(of("NAME", "neighbor 192.0.2.1 peer-group"), ["PG"]);
        assert_eq!(of("NAME", "neighbor 192.0.2.1 route-map"), ["RM"]);
        assert_eq!(of("NAME", "show ip prefix-list"), ["P4"]);
        assert_eq!(of("NAME", "match ipv6 address prefix-list"), ["P6"]);
        assert_eq!(of("NAME", "neighbor 192.0.2.1 prefix-list"), ["P4", "P6"]);
        assert_eq!(of("NAME", "neighbor 192.0.2.1 filter-list"), ["AS"]);
        assert_eq!(of("NAME", "ip access-class"), ["A"]);
        assert_eq!(of("NAME", "match community"), ["5", "C"]);
        assert_eq!(of("NAME", "ip ospf authentication key-chain"), ["KC"]);
        assert_eq!(of("NAME", "ip ospf bfd profile"), ["fast"]);
        assert_eq!(of("ASN", "router bgp"), ["65000", "65001"]);
        assert!(of("NAME", "hostname").is_empty());
        assert_eq!(kind("IFNAME", &["show", "interface"]), Kind::Interface);
    }

    #[test]
    fn numbers_in_order() {
        let mut v = ["eth10", "eth2", "eth1.100", "eth1", "lo", "a"];
        v.sort_by_key(|s| natural(s));
        assert_eq!(v, ["a", "eth1", "eth1.100", "eth2", "eth10", "lo"]);
    }
}
