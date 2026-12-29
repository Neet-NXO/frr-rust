//! Prefix lists, access lists, route maps and key chains.
//!
//! A module keeps its own [`Filters`] and offers it every configuration line
//! first:
//!
//! ```ignore
//! match filters.configure(line) {
//!     Err(CmdError::Unknown) => {}          // look at the line yourself
//!     r => return r,
//! }
//! ```
//!
//! After a batch, compare with the previous copy (`Filters` is `Clone + Eq`) to
//! learn whether anything has to be evaluated again. The definitions need not
//! be part of `running_config`: the host keeps them. If they are, use
//! [`Filters::config`], so that the text is the same everywhere.
//!
//! What names of lists and maps mean when nothing is defined under them depends
//! on the place. The functions here return `None` then:
//!
//! * inside a route map a missing list matches nothing;
//! * `distribute-list` and the like with a missing list deny, unlike in FRR: a route must not
//!   get through because its rules are not there;
//! * a missing route map denies as well.

pub mod find;
mod keychain;
mod list;
mod routemap;

pub use keychain::{unix_time, Algo, Key, KeyChain, Lifetime};
pub use list::{AccessList, PrefixList, Rule};
pub use routemap::{parse_proto, Action, MetricType, Route, RouteMap};

use routemap::Plans;
use module_api::{CmdError, Command, ConfigLine, Section};
use rib_api::Prefix;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

type Result<T = ()> = std::result::Result<T, CmdError>;

/// Lists are kept by name, those for IPv4 and those for IPv6.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Filters {
    prefix_lists: [BTreeMap<String, PrefixList>; 2],
    access_lists: [BTreeMap<String, AccessList>; 2],
    pub route_maps: BTreeMap<String, RouteMap>,
    pub key_chains: BTreeMap<String, KeyChain>,
    plans: Plans,
}

pub(crate) fn num<T: std::str::FromStr + PartialOrd + std::fmt::Display>(s: &str, min: T, max: T) -> Result<T> {
    match s.parse::<T>() {
        Ok(v) if v >= min && v <= max && !s.starts_with('+') => Ok(v),
        _ => Err(format!("'{s}' is not a number from {min} to {max}").into()),
    }
}

impl Filters {
    pub fn parse(lines: &[ConfigLine]) -> (Filters, Vec<Result>) {
        let mut f = Filters::default();
        let r = lines.iter().map(|l| f.configure(l)).collect();
        (f, r)
    }

    /// Take in a statement, or answer [`CmdError::Unknown`] if it is none of this.
    /// In a route map that includes clauses which only a certain protocol has.
    pub fn configure(&mut self, l: &ConfigLine) -> Result {
        self.plans = Plans::default();
        let (no, w) = l.words();
        let parent: Vec<&str> = l.parent(0).unwrap_or_default().split(' ').collect();
        match (l.section(), &w[..]) {
            (Section::Top, [f @ ("ip" | "ipv6"), "prefix-list", name, rest @ ..]) => {
                let v6 = *f == "ipv6";
                edit(&mut self.prefix_lists[v6 as usize], name.to_string(), no, rest, |x| x.is_empty(), |x| x.configure(v6, no, rest))
            }
            (Section::Top, ["access-list", name, rest @ ..]) => {
                edit(&mut self.access_lists[0], name.to_string(), no, rest, |x| x.is_empty(), |x| x.configure(false, no, rest))
            }
            (Section::Top, ["ipv6", "access-list", name, rest @ ..]) => {
                edit(&mut self.access_lists[1], name.to_string(), no, rest, |x| x.is_empty(), |x| x.configure(true, no, rest))
            }
            (Section::Top, ["route-map", name, rest @ ..]) => {
                edit(&mut self.route_maps, name.to_string(), no, rest, |x| x.is_empty(), |x| x.entry(no, rest))
            }
            (Section::RouteMap, _) => match parent[..] {
                [_, name, _, seq] => self.route_maps.entry(name.into()).or_default().clause(num(seq, 1, 65535)?, no, &w),
                _ => Err(CmdError::Unknown),
            },
            (Section::Top, ["key", "chain", name]) => {
                if no {
                    self.key_chains.remove(*name);
                } else {
                    self.key_chains.entry(name.to_string()).or_default();
                }
                Ok(())
            }
            (Section::KeyChain | Section::Key, _) => {
                let chain = self.key_chains.entry(parent[2..].join(" ")).or_default();
                chain.configure(l.parent(1), no, &w)
            }
            _ => Err(CmdError::Unknown),
        }
    }

    /// Everything in FRR's syntax.
    pub fn config(&self) -> String {
        let mut s = String::new();
        for (v6, lists) in [false, true].into_iter().zip(&self.access_lists) {
            lists.iter().for_each(|(name, l)| l.config(&mut s, v6, name));
        }
        for (v6, lists) in [false, true].into_iter().zip(&self.prefix_lists) {
            lists.iter().for_each(|(name, l)| l.config(&mut s, v6, name));
        }
        for (name, c) in &self.key_chains {
            let _ = writeln!(s, "key chain {name}");
            c.config(&mut s);
            s.push_str("exit\n");
        }
        for (name, m) in &self.route_maps {
            m.config(&mut s, name);
        }
        s
    }

    /// The list itself.
    pub fn prefix_rules(&self, v6: bool, name: &str) -> Option<&PrefixList> {
        self.prefix_lists[v6 as usize].get(name)
    }
    /// Does the prefix list permit `p`? `None`: there is no such list.
    pub fn prefix_list(&self, name: &str, p: &Prefix) -> Option<bool> {
        self.prefix_rules(p.is_ipv6(), name).map(|l| l.permits(p))
    }
    pub fn access_list(&self, name: &str, p: &Prefix) -> Option<bool> {
        self.access_lists[p.is_ipv6() as usize].get(name).map(|l| l.permits(p))
    }
    /// For multicast: source and group.
    pub fn access_list_sg(&self, name: &str, source: IpAddr, group: IpAddr) -> Option<bool> {
        self.access_lists[group.is_ipv6() as usize].get(name).map(|l| l.permits_sg(source, group))
    }

    /// Run a route map over `r`, changing it. `None`: there is no such map.
    /// `r` can be changed even if the result is that it is denied.
    pub fn route_map(&self, name: &str, r: &mut Route) -> Option<bool> {
        self.route_maps.contains_key(name).then(|| self.run(name, r, 0))
    }
}

/// Change a named object. It exists for as long as there is something in it, and
/// a statement that fails leaves everything as it was.
fn edit<K: Ord, V: Default>(
    m: &mut BTreeMap<K, V>,
    k: K,
    no: bool,
    rest: &[&str],
    empty: impl Fn(&V) -> bool,
    f: impl FnOnce(&mut V) -> Result,
) -> Result {
    if no && rest.is_empty() {
        m.remove(&k);
        return Ok(());
    }
    // Nothing to take away.
    if no && !m.contains_key(&k) {
        return Ok(());
    }
    let mut v = m.remove(&k).unwrap_or_default();
    let r = f(&mut v);
    if !empty(&v) {
        m.insert(k, v);
    }
    r
}

/// The syntax of everything here, for [`module_api::Module::commands`]. The host
/// has it already.
pub const COMMANDS: &[Command] = {
    use Section::*;
    &[
        Command::config(Top, "ip prefix-list NAME [seq (1-4294967295)] <permit|deny> <any|A.B.C.D/M> [ge (0-32)] [le (0-32)]", "Filter on IPv4 prefixes"),
        Command::config(Top, "ip prefix-list NAME description LINE...", "Description"),
        Command::config(Top, "ipv6 prefix-list NAME [seq (1-4294967295)] <permit|deny> <any|X:X::X:X/M> [ge (0-128)] [le (0-128)]", "Filter on IPv6 prefixes"),
        Command::config(Top, "ipv6 prefix-list NAME description LINE...", "Description"),
        Command::config(Top, "access-list NAME [seq (1-4294967295)] <permit|deny> <any|A.B.C.D/M [exact-match]|host A.B.C.D|A.B.C.D [A.B.C.D]>", "Filter on IPv4 addresses"),
        Command::config(Top, "access-list NAME [seq (1-4294967295)] <permit|deny> ip <any|host A.B.C.D|A.B.C.D A.B.C.D> <any|host A.B.C.D|A.B.C.D A.B.C.D>", "Filter on source and destination"),
        Command::config(Top, "access-list NAME remark LINE...", "Description"),
        Command::config(Top, "ipv6 access-list NAME [seq (1-4294967295)] <permit|deny> <any|X:X::X:X/M [exact-match]|host X:X::X:X|X:X::X:X [X:X::X:X]>", "Filter on IPv6 addresses"),
        Command::config(Top, "ipv6 access-list NAME [seq (1-4294967295)] <permit|deny> ipv6 <any|host X:X::X:X|X:X::X:X X:X::X:X> <any|host X:X::X:X|X:X::X:X X:X::X:X>", "Filter on source and destination"),
        Command::config(Top, "ipv6 access-list NAME remark LINE...", "Description"),
        Command::config(RouteMap, "match <ip|ipv6> address <prefix-list NAME|prefix-len (0-128)|NAME>", "Destination"),
        Command::config(RouteMap, "match <ip|ipv6> next-hop <prefix-list NAME|address ADDRESS|type blackhole|NAME>", "Next hop"),
        Command::config(RouteMap, "match ip <multicast-source|multicast-group> <A.B.C.D|prefix-list NAME>", "Multicast source or group"),
        Command::config(RouteMap, "match ipv6 <multicast-source|multicast-group> <X:X::X:X|prefix-list NAME>", "Multicast source or group"),
        Command::config(RouteMap, "match <multicast-interface|multicast-source-interface> IFNAME", "Interface of the member or of the source"),
        Command::config(RouteMap, "match interface IFNAME", "Outgoing interface"),
        Command::config(RouteMap, "match metric (0-4294967295)", "Metric"),
        Command::config(RouteMap, "match tag <untagged|(1-4294967295)>", "Tag"),
        Command::config(RouteMap, "match source-protocol <kernel|connected|local|static|bgp|ospf|ospf6|isis|rip|ripng|eigrp|babel|nhrp|openfabric>", "Protocol of the route"),
        Command::config(RouteMap, "set ip next-hop A.B.C.D", "Next hop"),
        Command::config(RouteMap, "set ipv6 next-hop local X:X::X:X", "Link-local next hop"),
        Command::config(RouteMap, "set metric <METRIC|igp|aigp|rtt|+rtt|-rtt>", "Metric; relative with + or -"),
        Command::config(RouteMap, "set <min-metric|max-metric> (0-4294967295)", "Bound of the metric"),
        Command::config(RouteMap, "set metric-type <type-1|type-2|internal|external>", "Type of an external route"),
        Command::config(RouteMap, "set tag <untagged|(1-4294967295)>", "Tag"),
        Command::config(RouteMap, "set forwarding-address ADDRESS", "OSPF forwarding address"),
        Command::config(RouteMap, "set src ADDRESS", "Preferred source address"),
        Command::config(RouteMap, "on-match <next|goto (1-65535)>", "Go on after a match"),
        Command::config(RouteMap, "continue [(1-65535)]", "Go on after a match, with the entry of this number or the next one"),
        Command::config(RouteMap, "match source-instance (0-255)", "Instance of the protocol of the route"),
        Command::config(RouteMap, "match ip next-hop prefix-len (0-32)", "Length of the prefix of the next hop"),
        Command::config(RouteMap, "call NAME", "Run another route map as well"),
        Command::config(RouteMap, "description LINE...", "Description"),
        Command::config(Key, "key-string LINE...", "Secret"),
        Command::config(Key, "cryptographic-algorithm <null|md5|hmac-sha-1|hmac-sha-256|hmac-sha-384|hmac-sha-512>", "Algorithm"),
        Command::config(Key, "<send-lifetime|accept-lifetime> HH:MM:SS <(1-31) MONTH|MONTH (1-31)> (1993-2035) <infinite|duration (1-2147483646)|HH:MM:SS <(1-31) MONTH|MONTH (1-31)> (1993-2035)>", "When the key is valid, in UTC"),
    ]
};

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    pub fn load(t: &str) -> Filters {
        let l = parse(t);
        let (f, r) = Filters::parse(&l);
        for (r, l) in r.iter().zip(&l) {
            assert_eq!(*r, Ok(()), "{}", l.line);
        }
        f
    }
    fn change(f: &mut Filters, t: &str) -> Vec<Result> {
        parse(t).iter().map(|l| f.configure(l)).collect()
    }
    fn p(s: &str) -> Prefix {
        s.parse().unwrap()
    }

    #[test]
    fn prefix_lists() {
        let f = load("ip prefix-list A permit 10.0.0.0/8 ge 16 le 24\nip prefix-list A deny 10.1.0.0/16\nip prefix-list A seq 7 permit 10.1.0.0/16\n\
            ip prefix-list A permit any\nip prefix-list B permit 10.0.0.0/8 ge 9\nip prefix-list C permit 10.0.0.0/8 le 9\nip prefix-list D permit 0.0.0.0/0\nipv6 prefix-list A permit 2001:db8::/32 le 48");
        assert!(f.config().starts_with("ip prefix-list A seq 5 permit 10.0.0.0/8 ge 16 le 24
ip prefix-list A seq 7 permit 10.1.0.0/16
ip prefix-list A seq 10 deny 10.1.0.0/16
ip prefix-list A seq 15 permit any
"));
        let t = |n, x| f.prefix_list(n, &p(x)).unwrap();
        assert!(t("B", "10.0.0.0/32") && !t("B", "10.0.0.0/8") && t("C", "10.0.0.0/8") && !t("C", "10.0.0.0/10"));
        assert!(t("D", "0.0.0.0/0") && !t("D", "1.0.0.0/8"));
        assert!(t("A", "2001:db8:1::/48") && !t("A", "2001:db8:1:1::/64") && t("A", "1.1.1.1/32"));
        assert_eq!(f.prefix_list("X", &p("1.0.0.0/8")), None);
    }

    #[test]
    fn editing_lists() {
        let mut f = load("ip prefix-list A seq 5 permit 10.0.0.0/8\nip prefix-list A seq 10 permit any\naccess-list L permit any");
        // What is there already stays as it is.
        assert_eq!(change(&mut f, "ip prefix-list A permit any\nno ip prefix-list A seq 5\nno ip prefix-list Z\nno access-list L permit any"), [Ok(()), Ok(()), Ok(()), Ok(())]);
        assert_eq!(f.config(), "ip prefix-list A seq 10 permit any\n");
        assert!(change(&mut f, "ip prefix-list N permit 10.0.0.0/8 le 4\nip prefix-list N permit 2001:db8::/32\nip prefix-list N allow any").iter().all(|r| matches!(r, Err(CmdError::Failed(_)))));
        change(&mut f, "no ip prefix-list A permit any");
        assert_eq!(f, Filters::default());
    }

    #[test]
    fn access_lists() {
        let text = "access-list 100 seq 5 permit ip host 10.0.0.1 224.0.0.0 15.255.255.255
access-list 7 seq 5 deny 10.1.0.0 0.0.255.255
access-list 7 seq 10 permit 10.0.0.0 0.255.0.255
access-list 7 seq 15 permit 192.0.2.1
access-list Z remark a b
access-list Z seq 5 permit 10.0.0.0/8 exact-match
access-list Z seq 10 permit 11.0.0.0/8
ipv6 access-list 6 seq 5 permit 2001:db8::/32
";
        let f = load(text);
        assert_eq!(f.config(), text);
        let t = |n, x| f.access_list(n, &p(x)).unwrap();
        assert!(!t("7", "10.1.2.0/24") && t("7", "10.2.0.0/24") && t("7", "192.0.2.1/32") && !t("7", "192.0.2.2/32"));
        // The wildcard has a hole.
        assert!(t("7", "10.9.0.7/32") && !t("7", "10.9.1.7/32"));
        assert!(t("Z", "10.0.0.0/8") && !t("Z", "10.0.0.0/9") && t("Z", "11.3.0.0/16"));
        let g = |s: &str, g: &str| f.access_list_sg("100", s.parse().unwrap(), g.parse().unwrap()).unwrap();
        assert!(g("10.0.0.1", "239.1.1.1") && !g("10.0.0.2", "239.1.1.1") && !g("10.0.0.1", "10.0.0.1"));
    }

    #[test]
    fn multicast_route_maps() {
        let text = "ip prefix-list G seq 5 permit 239.0.0.0/8
route-map M deny 10
 match ip multicast-group 239.1.1.1
 match multicast-interface eth1
exit
route-map M permit 20
 match ip multicast-group prefix-list G
 match ip multicast-source 10.0.0.1
 match multicast-source-interface eth0
exit
";
        let f = load(text);
        assert_eq!(f.config(), text);
        let run = |s: &str, g: &str, i, o| {
            let g: IpAddr = g.parse().unwrap();
            let mut r = Route { sg: Some((s.parse().unwrap(), g)), ifname: o, source_ifname: i, ..Route::new(Prefix::host(g)) };
            f.route_map("M", &mut r).unwrap()
        };
        assert!(run("10.0.0.1", "239.1.1.1", "eth0", "eth2") && !run("10.0.0.1", "239.1.1.1", "eth0", "eth1"));
        assert!(!run("10.0.0.2", "239.1.1.1", "eth0", "eth2") && !run("10.0.0.1", "225.1.1.1", "eth0", "eth2") && !run("10.0.0.1", "239.1.1.1", "eth3", "eth2"));
        // Other routes match none of these clauses.
        for m in ["ip multicast-group 239.1.1.1", "ip multicast-group prefix-list G", "ip multicast-source 10.0.0.1", "multicast-interface eth1", "multicast-source-interface eth1"] {
            let f = load(&format!("ip prefix-list G permit any\nroute-map M permit 10\n match {m}"));
            let mut r = Route { ifname: "eth1", ..Route::new(p("239.1.1.1/32")) };
            assert_eq!(f.route_map("M", &mut r), Some(false), "{m}");
        }
    }

    #[test]
    fn route_maps() {
        let text = "ip prefix-list P seq 5 permit 10.0.0.0/8 le 32
route-map C permit 10
 set tag 9
exit
route-map D deny 10
exit
route-map M permit 10
 description to test
 match ip address prefix-list P
 match metric 10
 set metric +5
 set ip next-hop 192.0.2.1
 call C
 on-match next
exit
route-map M permit 20
 match tag 9
 set metric-type type-1
 on-match goto 40
exit
route-map M deny 30
exit
route-map M permit 40
 set max-metric 14
exit
route-map N permit 10
 set tag 3
 call D
exit
route-map O permit 10
 match ip address missing
exit
route-map Q permit 10
 on-match next
exit
route-map Q permit 20
 match tag 77
exit
";
        let mut f = load(text);
        assert_eq!(f.config(), text);
        let run = |f: &Filters, m: &str, pfx: &str| {
            let mut r = Route { metric: Some(10), ..Route::new(p(pfx)) };
            (f.route_map(m, &mut r), r)
        };
        let (ok, r) = run(&f, "M", "10.1.0.0/16");
        assert_eq!((ok, r.metric, r.tag, r.metric_type), (Some(true), Some(14), 9, Some(MetricType::Type1)));
        assert_eq!(r.nexthop, Some("192.0.2.1".parse().unwrap()));
        assert_eq!(run(&f, "M", "11.0.0.0/8").0, Some(false));
        // Denied by the called map, by a missing list, and, as in FRR, by an entry
        // that does not match after one that did.
        for m in ["N", "O", "Q"] {
            assert_eq!(run(&f, m, "10.0.0.0/8").0, Some(false), "{m}");
        }
        assert_eq!(run(&f, "none", "10.0.0.0/8").0, None);

        let r = change(&mut f, "route-map M permit 10\n match community X\n set metric igp\n no match metric\n no set metric\n no on-match\n no set community\nexit\nno route-map M deny 30\nno route-map Q");
        let u = Err(CmdError::Unknown);
        assert_eq!(r, [Ok(()), u.clone(), u.clone(), Ok(()), Ok(()), Ok(()), u, Ok(()), Ok(())]);
        assert_eq!(f.route_maps["M"].numbers().collect::<Vec<_>>(), [10, 20, 40]);
        assert!(!f.route_maps.contains_key("Q") && !f.config().contains("+5"));
        // Another way to write `on-match`.
        change(&mut f, "route-map R permit 1\n on-match next\n continue 3\nroute-map R permit 2\n continue\nroute-map R permit 3\n continue 4\n no continue");
        assert!(f.config().contains("route-map R permit 1\n on-match goto 3\nexit\nroute-map R permit 2\n on-match next\nexit\nroute-map R permit 3\nexit\n"), "{}", f.config());
        // One that only BGP knows takes the place of ours, which must not come back after it.
        let u = Err(CmdError::Unknown);
        let map = |t: &str| {
            let mut f = Filters::default();
            (change(&mut f, &format!("route-map S permit 1\n{t}")).split_off(1), f.config())
        };
        let empty = "route-map S permit 1\nexit\n";
        assert_eq!(map(" set metric 100\n set metric rtt"), (vec![Ok(()), u.clone()], empty.into()));
        assert_eq!(map(" set metric 100\n no set metric rtt"), (vec![Ok(()), u], empty.into()));
        assert_eq!(map(" on-match goto 20\n no on-match goto"), (vec![Ok(()), Ok(())], empty.into()));
    }

    #[test]
    fn endless_calls_end() {
        let f = load("route-map A permit 1\n call B\nroute-map B permit 1\n call A");
        assert_eq!(f.route_map("A", &mut Route::new(p("1.0.0.0/8"))), Some(false));
    }

    #[test]
    fn key_chains() {
        let text = "key chain K
 key 1
  key-string s 1
  accept-lifetime 00:00:00 1 Jan 2020 duration 60
 exit
 key 2
  key-string s2
  cryptographic-algorithm hmac-sha-256
  accept-lifetime 00:00:00 1 Feb 2020 00:00:00 Mar 1 2020
  send-lifetime 12:30:00 Feb 29 2024 infinite
 exit
 key 4
  key-string s4
  cryptographic-algorithm cleartext
 exit
exit
";
        let mut f = load(text);
        assert_eq!(f.config(), text);
        let k = &f.key_chains["K"];
        assert_eq!(k.send(1_709_209_799).unwrap().id, 1);
        assert_eq!(k.accepted(1_577_836_830).count(), 2);
        assert!(k.accept(1, 1_577_836_860).is_none() && k.accept(2, 1_580_515_200).is_some());
        assert_eq!(k.keys[&2].send.start, Some(1_709_209_800));
        let r = change(&mut f, "key chain K\n key 3\n  cryptographic-algorithm rot13\n  send-lifetime 25:00:00 1 Jan 2020 infinite\n  what\n exit\n no key 1\nexit\nno key chain K");
        assert!(matches!(&r[2..], [Err(CmdError::Failed(_)), Err(CmdError::Failed(_)), Err(CmdError::Unknown), Ok(()), Ok(())]), "{r:?}");
        assert_eq!(f, Filters::default());
    }

    /// Looking only at the entries of a route map that can match makes no difference.
    #[test]
    fn long_route_maps() {
        let mut x = 7u32;
        let mut below = |n: u32| {
            x = x.wrapping_mul(1664525).wrapping_add(1013904223);
            (x >> 8) % n
        };
        let (mut permitted, mut denied) = (0, 0);
        for round in 0..200 {
            let mut text = String::from("ip prefix-list ANY permit any\nip prefix-list NONE description x\n");
            for i in 0..12 {
                for r in 0..below(4) {
                    let act = ["permit", "deny"][below(4) as usize / 3];
                    text += &format!("ip prefix-list P{i} seq {} {act} 10.{}.0.0/16{}\n", r + 1, below(6), ["", " le 24", " le 32"][below(3) as usize]);
                    text += &format!("ipv6 prefix-list P{i} seq {} {act} 2001:db8:{}::/48 le 64\n", r + 1, below(6));
                    text += &format!("access-list P{i} seq {} {act} 10.{}.0.0/16\n", r + 1, below(6));
                }
            }
            for map in ["M", "N"] {
                for i in 0..2 + below(20) {
                    text += &format!("route-map {map} {} {}\n", ["permit", "deny"][below(5) as usize / 4], 10 * i + 10);
                    for _ in 0..below(3) {
                        let n = below(14);
                        text += &match below(9) {
                            0..4 => format!(" match ip address prefix-list P{n}\n"),
                            4 => format!(" match ipv6 address prefix-list P{n}\n"),
                            5 => format!(" match ip address P{n}\n"),
                            6 => format!(" match ip address prefix-list {}\n", ["ANY", "NONE"][below(2) as usize]),
                            _ => format!(" match tag {}\n", below(3) + 1),
                        };
                    }
                    text += &match below(4) {
                        0 => format!(" set tag {}\n", below(3) + 1),
                        1 => format!(" set metric +{}\n", i + 1),
                        _ => String::new(),
                    };
                    match below(5) {
                        0 | 1 => text += " on-match next\n",
                        2 => text += &format!(" on-match goto {}\n", 10 * i + 15 + below(50)),
                        _ => {}
                    }
                    if map == "M" && below(8) == 0 {
                        text += " call N\n";
                    }
                }
            }
            let f = load(&text);
            let mut all = f.clone();
            all.plans = Plans::none();
            for i in 0..60 {
                let prefix = match below(5) {
                    0 => format!("2001:db8:{}::/{}", below(6), 48 + below(20)),
                    _ => format!("10.{}.0.0/{}", below(6), 14 + below(12)),
                };
                let mut one = Route { tag: i % 4, ..Route::new(prefix.parse().unwrap()) };
                let mut other = one.clone();
                let r = [f.route_map("M", &mut one), all.route_map("M", &mut other)];
                assert!(r[0] == r[1] && one == other, "round {round}: {r:?}\n{one:?}\n{other:?}\n{text}");
                *(if r[0] == Some(true) { &mut permitted } else { &mut denied }) += 1;
            }
        }
        assert!(permitted > 2000 && denied > 2000, "{permitted} {denied}");
    }
}
