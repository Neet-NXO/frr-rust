//! A router is upgraded, or two are, while links fail, neighbours restart, routes come and go,
//! somebody changes the configuration and processes die. Afterwards everything has to be as it is
//! after a normal start with the same configuration in the same network.
//!
//! UPGRADE_SEEDS="7 100..120" for others than the usual ones. UPGRADE_CALM=1: the same without
//! any upgrade, to see what comes from the hand-over.

use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::process::{Child, Command};
use std::sync::{Condvar, Mutex};
use std::time::{Duration, Instant};
use testnet::*;

mod router;
use router::line::{has_tunnels, Line};
use router::Router;

/// SplitMix64
struct Dice(u64);
impl Dice {
    fn throw(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let z = (self.0 ^ (self.0 >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        let z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn upto(&mut self, n: u64) -> u64 {
        self.throw() % n
    }
    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.upto(of.len() as u64) as usize]
    }
    /// Milliseconds: from hardly any time to some seconds.
    fn moment(&mut self) -> u64 {
        let most = self.one(&[10, 100, 1000, 4000]);
        1 + self.upto(most)
    }
}

/// What each has beside the ordinary things.
fn more(r: u8) -> String {
    let mut s = String::from("log timestamp precision 3\nlog record-priority\nzebra nexthop-group keep 1\n");
    s += "ip prefix-list P seq 5 permit 198.51.0.0/16 le 32\nroute-map OUT permit 10\n match ip address prefix-list P\n set metric 5\nexit\nroute-map OUT permit 20\nexit\n";
    s += "router ospf\n redistribute static\nexit\nrouter isis one\n redistribute ipv4 static level-1\nexit\nrouter openfabric two\n redistribute ipv4 static\nexit\n";
    s += "router rip\n redistribute static\nexit\nrouter eigrp 7\n redistribute static\nexit\nrouter babel\n redistribute ipv4 static\nexit\n";
    s += "router pim\n keep-alive-timer 10\n rp keep-alive-timer 15\nexit\n";
    s += &format!("router bgp 6500{r}\n bgp bestpath compare-routerid\n");
    for n in [r - 1, r + 1].into_iter().filter(|n| (1..=3).contains(n)) {
        let link = r.min(n);
        if link == 2 {
            s += &format!(" neighbor 172.16.2.{n} remote-as 6500{n}\n");
        }
        for net in &["10.0", "172.16"][..link as usize] {
            s += &format!(" neighbor {net}.{link}.{n} timers connect 2\n neighbor {net}.{link}.{n} route-map OUT out\n");
        }
        if has_ipv6() {
            s += &format!(" address-family ipv6 unicast\n  neighbor 10.0.{link}.{n} activate\n  network 2001:db8:{r}0::/48\n exit-address-family\n");
        }
    }
    s += "exit\n";
    if has_ipv6() {
        s += "router ospf6\n redistribute static\nexit\nrouter ripng\n redistribute static\n no network ::/0\n network e0\n network e1\n timers basic 2 8 8\nexit\nrouter isis one\n redistribute ipv6 static level-1\nexit\n";
    }
    // Who is there first would be the designated router.
    if r != 2 {
        s += &format!("interface e0\n ip ospf priority 0\n{}exit\n", if has_ipv6() { " ipv6 ospf6 priority 0\n" } else { "" });
    }
    if r == 2 {
        s += "pbr-map M seq 5\n match dst-ip 203.0.113.0/24\n match dst-port 5001\n match ip-protocol udp\n set nexthop 10.0.2.3\nexit\ninterface f0\n pbr-policy M\nexit\n";
    }
    if r == 3 {
        s += "interface e0\n ip igmp join-group 239.1.1.1\nexit\n";
    }
    s
}

// ---- what happens ----

#[derive(Debug)]
enum Step {
    /// In the network namespace. It may fail: something else has happened too.
    Sh(String),
    /// Statements, or a command if there is one line that is none.
    Conf(String),
    Say(&'static str),
    /// The process of a module, the last one that there is: its successor if there is one.
    Kill(&'static str, Which),
    /// The whole program, with this signal, and a start after so many milliseconds.
    Restart(&'static str, u64),
    Wait(u64),
}
use Step::*;

#[derive(Clone, Copy, Debug)]
enum Which {
    Old,
    Successor,
}

/// Milliseconds after the beginning, or after the successor of a process of router 2 has been
/// started.
#[derive(Clone, Copy, Debug)]
enum When {
    At(u64),
    With(&'static str, u64),
}

struct Event {
    /// From 0.
    r: usize,
    when: When,
    steps: Vec<Step>,
    /// Links on which something may get lost: 0 is that between 1 and 2.
    cuts: &'static [usize],
}

const MODULES: [&str; 17] = ["zebra", "bfd", "ospf", "ospf6", "isis", "openfabric", "ldp", "srte", "bgp", "rip", "ripng", "eigrp", "babel", "pim", "pim6", "nhrp", "vrrp"];

const PORTS: [(usize, &str, &[usize]); 8] = [(0, "e0", &[0]), (1, "e0", &[0]), (1, "e1", &[1]), (2, "e0", &[1]), (0, "f0", &[0]), (1, "f0", &[0]), (1, "f1", &[1]), (2, "f0", &[1])];

fn repeat(n: u64, f: impl Fn(u64) -> String) -> String {
    (0..n).map(f).collect()
}

/// What can happen, each by its number.
const KINDS: u64 = 32;
fn event(kind: u64, d: &mut Dice) -> (usize, Vec<Step>, &'static [usize]) {
    let conf = |s: &str| Conf(s.into());
    let r = d.upto(3) as usize;
    let side = d.one(&[0, 2]);
    let many = d.one(&[1, 3, 100]);
    let n = d.upto(100);
    let wait = Wait(d.moment());
    let bgp = format!("router bgp 6500{}\n", r + 1);
    let (at, port, cuts) = d.one(&PORTS);
    let ether = d.one(&PORTS[..4]);
    match kind {
        0 | 1 => {
            let mut s = vec![Sh(format!("ip link set {port} down")), wait, Sh(format!("ip link set {port} up"))];
            if d.upto(3) == 0 {
                s.extend([Wait(d.moment()), Sh(format!("ip link set {port} down")), Wait(d.moment()), Sh(format!("ip link set {port} up"))]);
            }
            (at, s, cuts)
        }
        2 => {
            let a = format!("10.{}.{n}.1/24 dev {}", 210 + at, d.one(&[port, "lo"]));
            let mut s = vec![Sh(format!("ip addr add {a}"))];
            if d.upto(2) == 0 {
                s.extend([wait, Sh(format!("ip addr del {a}"))]);
            }
            (at, s, &[])
        }
        3 => {
            let (at, port, cuts) = ether;
            let a = format!("10.0.{}.{}/24 dev {port}", cuts[0] + 1, at + 1);
            (at, vec![Sh(format!("ip addr del {a}")), wait, Sh(format!("ip addr add {a}"))], cuts)
        }
        4 => {
            let net = |i: u64| format!("network 198.51.{}.0/24\n", 100 + i);
            (r, vec![Conf(bgp.clone() + &repeat(many, net)), wait, Conf(bgp + &repeat(many / 2, |i| format!("no {}", net(i))))], &[])
        }
        5 => {
            let one = |i: u64| format!("ip route 192.0.{}.{i}/32 Null0\n", 10 + r) + &(if has_ipv6() { format!("ipv6 route 2001:db8:f{r}::{i:x}/128 Null0\n") } else { String::new() });
            let mut s = vec![Conf(repeat(many, one)), wait];
            if d.upto(2) == 0 {
                s.push(Conf(repeat(many / 2 + 1, |i| one(i).replace("ip", "no ip"))));
            }
            (r, s, &[])
        }
        6 => {
            let (at, port, _) = ether;
            let v6 = if has_ipv6() { format!("ipv6 ospf6 cost {}\n", n + 1) } else { String::new() };
            (at, vec![Conf(format!("interface {port}\nip ospf cost {}\nisis metric {}\n{v6}exit\n", n + 5, n + 7)), wait, Conf(format!("interface {port}\nip ospf cost {}\n", d.upto(50) + 1))], &[])
        }
        7 => (r, vec![Conf(format!("route-map OUT permit 10\nset metric {n}\nexit\n")), wait, Conf(format!("route-map OUT permit 20\nset community 65000:{n}\nexit\n"))], &[]),
        8 => (r, vec![conf("no ip prefix-list P seq 5\n"), wait, Conf(format!("ip prefix-list P seq 7 permit 198.51.{}0.0/24\n", d.upto(3) + 1))], &[]),
        9 => (d.upto(3) as usize, vec![Say(d.one(&["clear bgp *", "clear bgp * soft in", "clear ip ospf process", "clear ip ospf neighbor", "clear ipv6 ospf6 process", "clear isis neighbor", "clear mpls ldp neighbor", "clear ip eigrp neighbors", "clear ip pim interfaces", "clear ip mroute"]))], &[0, 1]),
        10 => (side, vec![Kill(d.one(&MODULES), Which::Old)], &[0, 1]),
        11 => (side, vec![Restart(d.one(&["TERM", "KILL"]), d.moment())], &[0, 1]),
        12 => (1, vec![conf("router bgp 65002\nneighbor 10.0.1.77 remote-as 65077\n"), wait, conf("router bgp 65002\nneighbor 10.0.2.3 shutdown\n"), Wait(d.moment()), conf("router bgp 65002\nno neighbor 10.0.2.3 shutdown\n")], &[1]),
        13 => {
            let (off, on) = d.one(&[
                ("no router babel\n", "router babel\nnetwork e0\nnetwork e1\nredistribute ipv4 static\n"), ("no router rip\n", "router rip\nnetwork 10.0.0.0/8\ntimers basic 2 8 8\nredistribute static\n"),
                ("no router eigrp 7\n", "router eigrp 7\nnetwork 10.0.0.0/8\nredistribute static\n"), ("no router openfabric two\n", "router openfabric two\nnet 49.0002.0000.0000.0002.00\n"),
                ("no router ospf\n", "router ospf\nospf router-id 2.2.2.2\nredistribute static\n"), ("no router isis one\n", "router isis one\nnet 49.0001.0000.0000.0002.00\nis-type level-1\n"),
            ]);
            let mut s = vec![conf(off)];
            if d.upto(3) > 0 {
                s.extend([wait, conf(on)]);
            }
            (1, s, &[0, 1])
        }
        14 => {
            let l = d.one(&["ip ospf area 0\n", "ip pim\n", "ip router isis one\n", "ip igmp\n", "mpls enable\n"]);
            if l.contains("mpls") && !has_mpls() {
                return (1, vec![], &[]);
            }
            let (at, port, cuts) = ether;
            (at, vec![Conf(format!("interface {port}\nno {l}")), wait, Conf(format!("interface {port}\n{l}"))], cuts)
        }
        15 => {
            let group = format!("interface {}\nip igmp join-group 239.1.2.{n}\n", ether.1);
            let mut s = vec![Conf(group.clone())];
            if d.upto(2) == 0 {
                s.extend([wait, Conf(group.replace("ip ", "no ip "))]);
            }
            (ether.0, s, &[])
        }
        16 => (0, vec![Sh(format!("ping -q -c {} -i 0.1 -t 8 -I {} 239.1.{}", d.upto(100) + 1, d.one(&["198.51.10.1", "10.0.1.1"]), d.one(&["1.1", "3.3"])))], &[]),
        17 => (r, vec![Conf(bgp + &format!("address-family ipv4 unicast\nmaximum-paths {}\n", d.one(&[1, 2])))], &[]),
        18 => (1, vec![conf("no pbr-map M seq 5\n"), wait, Conf(format!("pbr-map M seq 5\nmatch dst-ip 203.0.113.0/24\nmatch dst-port {}\nmatch ip-protocol udp\nset nexthop 10.0.2.3\nexit\n", 5000 + n))], &[]),
        19 if has_mpls() => (at.min(1), vec![conf("mpls ldp\naddress-family ipv4\nno interface e0\n"), wait, conf("mpls ldp\naddress-family ipv4\ninterface e0\n")], &[0, 1]),
        20 => (at.min(1), vec![Conf(format!("interface f0\nvrrp 5 priority {}\n", d.upto(200) + 1)), wait, Conf(format!("interface f0\nvrrp 5 priority {}\n", d.upto(200) + 1))], &[0]),
        21 => (at, vec![Conf(format!("interface {port}\nshutdown\n")), wait, Conf(format!("interface {port}\nno shutdown\n"))], cuts),
        22 => (r, vec![Sh(format!("ip link add d0 type dummy; ip link set d0 up; ip addr add 10.99.{r}.1/24 dev d0")), wait, conf("interface d0\nip ospf area 0\n"), Wait(d.moment()), Sh(d.one(&["ip link del d0", "ip link set d0 down; sleep 0.1; ip link set d0 up", "true"]).into())], &[]),
        23 => (r, vec![Conf(format!("bfd\nprofile quick\ndetect-multiplier {}\n", 3 + d.upto(3)))], &[]),
        24 if has_ipv6() => {
            let (at, port, cuts) = ether;
            let a = format!("2001:db8:{}::{}/64 dev {port}", cuts[0] + 1, at + 1);
            (at, vec![Sh(format!("ip addr del {a}")), wait, Sh(format!("ip addr add {a}"))], cuts)
        }
        25 if has_ipv6() => {
            let group = format!("interface {}\nipv6 mld join-group ff15::{n:x}\n", ether.1);
            let ping = Sh(format!("ping -q -c {} -i 0.1 -t 8 -I 2001:db8:1::1 ff15::{n:x}", d.upto(50) + 1));
            (ether.0, vec![Conf(group.clone()), ping, Conf(group.replace("ipv6 mld", "no ipv6 mld"))], &[])
        }
        26 => (r, vec![Conf(format!("{bgp}bgp router-id 10.9.{n}.{r}\n"))], &[]),
        27 => (1, vec![Kill("mgmt", Which::Old)], &[]),
        // As a script does it, one after the other.
        28 => {
            let one = |i: u64| [format!("ip route 192.0.50.{i}/32 Null0\n"), format!("interface e0\nip ospf cost {}\n", i + 1), format!("{bgp}network 198.51.1{i:02}.0/24\n"), format!("no ip route 192.0.50.{}/32 Null0\n", i.saturating_sub(3))];
            (r, (0..40).flat_map(|i| [Conf(one(i)[i as usize % 4].clone()), Wait(n)]).collect(), &[])
        }
        // Routes that somebody else makes.
        29 => {
            let one = |i: u64, what: &str| Sh(format!("ip route {what} 10.77.{i}.0/24 dev {port}; ip rule {what} from 10.77.{i}.1 lookup main pref 77"));
            (at, (0..20).flat_map(|i| [one(i, "add"), one(i.saturating_sub(5), "del"), Wait(n)]).collect(), &[])
        }
        30 => {
            let make = format!("ip link add red type vrf table 77; ip link set red up; ip link add d1 type dummy; ip link set d1 master red; ip link set d1 up; ip addr add 10.98.{r}.1/24 dev d1");
            let routes = repeat(many, |i| format!("ip route 10.97.{i}.0/24 10.98.{r}.{}\n", i + 2));
            let mut s = vec![Sh(make), wait, Conf(format!("vrf red\n{routes}exit-vrf\nrouter bgp 6500{0} vrf red\naddress-family ipv4 unicast\nredistribute static\nrd vpn export 65000:{0}\nrt vpn both 65000:1\nexport vpn\nimport vpn\n", r + 1))];
            if d.upto(2) == 0 {
                s.extend([Wait(d.moment()), Sh(d.one(&["ip link set d1 nomaster", "ip link del d1", "ip link set red down; sleep 0.1; ip link set red up"]).into())]);
            }
            (r, s, &[])
        }
        // Resolved by what the neighbours announce.
        31 => {
            let one = |i: u64| format!("ip route 10.96.{i}.0/24 198.51.{}0.1\n", if r == 0 { 3 } else { 1 });
            (r, vec![Conf(repeat(many, one)), wait, Conf(repeat(many / 2, |i| format!("no {}", one(i))))], &[])
        }
        _ => (1, vec![], &[]),
    }
}

// ---- what is there ----

/// Kernel and program as they are, without what changes all the time.
type Picture = BTreeMap<String, Vec<String>>;

const KERNEL: [&str; 10] = [
    "ip route show table all", "ip -6 route show table all", "ip -f mpls route", "ip rule", "ip -6 rule", "ip -d addr", "ip mroute show table all", "ip -6 mroute show table all", "ip maddr", "nft -s list ruleset",
];

const SHOW: &[&str] = &[
    "running-config", "ip route json", "ip route vrf red json", "ipv6 route json", "mpls table json", "interface json", "static routes json", "pbr map json",
    "bgp summary json", "bgp ipv4 unicast json", "bgp ipv6 unicast json", "bgp ipv4 vpn json", "bgp vrf red ipv4 unicast json", "bgp nexthop", "bgp neighbors json",
    "bfd peers json", "ip ospf neighbor json", "ip ospf interface json", "ip ospf database router json", "ip ospf database network json", "ip ospf database external json", "ip ospf route json", "ip ospf json",
    "ipv6 ospf6 neighbor json", "ipv6 ospf6 interface json", "ipv6 ospf6 database detail json", "ipv6 ospf6 route json", "ipv6 ospf6 redistribute json",
    "isis neighbor json", "isis interface json", "isis database detail json", "isis route json", "openfabric neighbor json", "openfabric database detail json", "openfabric route json",
    "mpls ldp neighbor json", "mpls ldp binding json", "mpls ldp discovery json", "mpls ldp interface json",
    "ip pim neighbor json", "ip pim interface json", "ip pim upstream json", "ip pim join json", "ip pim state json", "ip pim rp-info json", "ip mroute json", "ip igmp groups json", "ip igmp sources json", "ip igmp interface json",
    "ipv6 pim neighbor json", "ipv6 pim interface json", "ipv6 pim upstream json", "ipv6 mroute json", "ipv6 mld groups json", "ipv6 mld interface json",
    "ip rip", "ipv6 ripng", "ip eigrp neighbors", "ip eigrp topology all-links", "babel neighbor", "babel route", "babel interface", "vrrp json", "ip nhrp cache", "ip nhrp nhs", "sr-te policy detail",
    "modules",
];

/// Times, counters and numbers that depend on what has happened before, and which of several
/// interfaces has a network that they all have.
fn passing(key: &str) -> bool {
    const PARTS: [&str; 35] = [
        "time", "msec", "age", "expire", "seq", "count", "packets", "bytes", "rcvd", "sent", "checksum", "chksum", "elapsed", "lastused", "hold", "reason", "version", "duration", "stats", "reset", "nexthopgroupid", "spf", "port",
        "index", "interfaceid", "groupid", "retrans", "memory", "loop", "uptodate", "connections", "lasterror", "pfxsnt", "querier", "pdulen",
    ];
    let k = key.to_lowercase();
    ["id", "remote-id", "nhid", "fe80::/64", "172.16.1.0/24"].contains(&&*k) || PARTS.iter().any(|x| k.contains(x))
}

/// LSAs of OSPFv3 without their names, which are numbers in the order in which they have come.
fn nameless(v: &mut Value) {
    match v {
        Value::Object(o) => {
            o.remove("linkStateId");
            o.values_mut().for_each(nameless);
        }
        Value::Array(l) => l.iter_mut().for_each(nameless),
        _ => {}
    }
}

/// One line for each value, and for each element of a list.
fn flat(at: &str, v: &Value, out: &mut Vec<String>) {
    match v {
        // What is in which part of an LSP depends on what has come first.
        Value::Object(o) if o.contains_key("pduLen") => o.iter().filter(|(k, _)| !passing(k) && *k != "lsp" && *k != "attPOl").for_each(|(k, v)| flat(k, v, out)),
        // link0, link1, ...: in the order in which they have come.
        Value::Object(o) if o.contains_key("link0") => flat(at, &o.values().cloned().collect(), out),
        Value::Object(o) => o.iter().filter(|(k, _)| !passing(k)).for_each(|(k, v)| flat(&format!("{at}/{}", word(k)), v, out)),
        Value::Array(l) => l.iter().for_each(|v| if v.get("pduLen").is_some() { flat(at, v, out) } else {
            let mut one = vec![];
            flat("", v, &mut one);
            one.sort();
            out.push(format!("{at}: {}", one.join(" ")));
        }),
        v => out.push(format!("{at} {}", word(v.to_string().trim_matches('"')))),
    }
}

/// Without what a clock or an allocator of labels has put there.
fn word(w: &str) -> String {
    let num = |s: &str| !s.is_empty() && s.chars().all(|c| c.is_ascii_digit() || c == '.');
    let time = w.split(':').count() > 1 && w.split(':').all(num) || w.strip_suffix("ms").or(w.strip_suffix('s')).is_some_and(num);
    let label = w.trim_end_matches(',').parse::<u32>().is_ok_and(|n| (24000..100_000).contains(&n));
    if time { "TIME".into() } else if label { "LABEL".into() } else { w.into() }
}

fn picture(r: &Router, main: u32) -> Picture {
    let mut all = Picture::new();
    for c in KERNEL {
        let t = r.ns.try_sh(c).unwrap_or_else(|e| e);
        let line = |l: &str| {
            let mut w: Vec<String> = l.split_whitespace().map(word).collect();
            // The numbers of nexthops and interfaces are not the same after a start.
            if let Some(i) = w.iter().position(|w| w == "nhid") {
                w.drain(i..i + 2);
            }
            let numbered = w.first().is_some_and(|w| w.ends_with(':')) && !c.ends_with("rule");
            w.split_off(numbered as usize).join(" ")
        };
        all.insert(c.into(), t.lines().map(line).collect());
    }
    for c in SHOW {
        let t = r.show(&format!("show {c}"));
        let mut lines = vec![];
        match serde_json::from_str(&t) {
            Ok(mut v) if c.ends_with("json") => {
                if c.starts_with("ipv6 ospf6 database") {
                    nameless(&mut v);
                }
                flat("", &v, &mut lines);
            }
            _ => lines = t.lines().map(|l| {
                let mut w: Vec<String> = l.split_whitespace().map(word).collect();
                match (*c, w.len()) {
                    // Process, number, time, restarts, last failure
                    ("modules", 3..) => w.truncate(2),
                    // Number, address, interface, hold time, uptime, SRTT, RTO, queue, sequence
                    ("ip eigrp neighbors", 9) => w = vec![w.remove(1), w.remove(1), w.remove(5)],
                    ("ip eigrp topology all-links", _) => w.truncate(w.iter().position(|w| w == "serno:").unwrap_or(w.len())),
                    ("ip nhrp cache", _) => w.iter_mut().filter(|w| *w == "UT").for_each(|w| *w = "T".into()),
                    // ... id ID seqno SEQNO age AGE ...
                    ("babel route", 12..) if w[5] == "id" => drop(w.drain(5..11)),
                    ("babel interface", _) if w.first().is_some_and(|w| w == "ifindex") => drop(w.drain(..2)),
                    _ => {}
                }
                w.join(" ")
            }).collect(),
        }
        lines.retain(|l| match *c {
            // One of several addresses, that which it has heard of last.
            "ip ospf interface json" => !l.starts_with("/interfaces/lo/"),
            // The rest comes with the first route and with the first address.
            "bgp ipv4 vpn json" | "bgp vrf red ipv4 unicast json" => l.starts_with("/routes"),
            _ => true,
        });
        all.insert(c.to_string(), lines);
    }
    all.insert("nexthops".into(), nexthops(r));
    // Connections of LDP whose other side has died are kept for a while.
    let ended = r.ns.try_sh("ss -Htnp state fin-wait-1 state fin-wait-2 '( sport = :646 or dport = :646 )'").map_or(0, |t| t.matches("frr-ldp").count() as u32);
    all.insert("processes".into(), processes(main, ended));
    all.values_mut().for_each(|v| v.sort());
    all
}

/// Nexthops in the kernel, without their numbers: those that routes use, and those that nobody
/// needs. In between are those of paths that were the best ones for a while.
fn nexthops(r: &Router) -> Vec<String> {
    let known = r.show("show nexthop-group rib");
    let used = r.ns.sh("ip route show table all; ip -6 route show table all");
    let all = r.ns.try_sh("ip nexthop").unwrap_or_default();
    let all: BTreeMap<&str, &str> = all.lines().filter_map(|l| l.strip_prefix("id ")?.split_once(' ')).collect();
    let members = |l: &str| l.strip_prefix("group ").map(|m| m.split(' ').next().unwrap().split('/').map(str::to_string).collect::<Vec<_>>());
    let grouped: BTreeSet<String> = all.values().filter_map(|l| members(l)).flatten().collect();
    all.iter().filter_map(|(id, l)| {
        let Some(m) = members(l) else {
            return (!grouped.contains(*id)).then(|| format!("alone: {l}"));
        };
        if !known.contains(&format!("ID: {id} ")) || known.contains(&format!("ID: {id} (kernel) VRF default paths 0")) {
            return Some(format!("unused: {id} {l}"));
        }
        let line = |l: &str| l.split_whitespace().map(word).collect::<Vec<_>>().join(" ");
        used.contains(&format!("nhid {id} ")).then(|| format!("group of {}", m.iter().map(|m| line(all.get(&**m).unwrap_or(&"?"))).collect::<Vec<_>>().join(", ")))
    }).collect()
}

/// What a router has in the kernel that nobody else puts there.
fn left_behind(r: &Router) -> Vec<String> {
    let t = r.ns.sh("ip route show table all; ip -6 route show table all; ip -f mpls route; ip nexthop; ip rule; ip -6 rule; nft list tables");
    let ours = |l: &&str| l.split_once("proto ").is_some_and(|(_, p)| !["kernel", "boot", "static"].contains(&p.split(' ').next().unwrap())) || l.starts_with("table ");
    t.lines().filter(ours).map(str::to_string).collect()
}

/// The children of a process with their names.
fn children(main: u32) -> Vec<(u32, String)> {
    let all = std::fs::read_dir("/proc").unwrap().filter_map(|e| e.ok()?.file_name().to_str()?.parse().ok());
    all.filter_map(|p: u32| {
        let t = std::fs::read_to_string(format!("/proc/{p}/stat")).ok()?;
        let (name, rest) = t.split_once(" (")?.1.rsplit_once(") ")?;
        (rest.split(' ').nth(1)?.parse() == Ok(main)).then(|| (p, name.trim_start_matches("frr-").to_string()))
    }).collect()
}

/// Threads and open files of the processes: how many of each kind.
fn processes(main: u32, ended: u32) -> Vec<String> {
    let mut out = vec![];
    for (p, name) in children(main) {
        let mut n: BTreeMap<String, u32> = BTreeMap::new();
        let dir = |d: &str| std::fs::read_dir(format!("/proc/{p}/{d}")).into_iter().flatten().filter_map(|e| Some(e.ok()?.path()));
        for t in dir("task").filter_map(|t| std::fs::read_to_string(t.join("comm")).ok()).filter(|t| t.trim() != "filters") {
            // That one is there after the first change of a filter.
            *n.entry(format!("thread {}", t.trim())).or_default() += 1;
        }
        for f in dir("fd").filter_map(|f| std::fs::read_link(f).ok()) {
            let f = f.to_string_lossy().into_owned();
            *n.entry(f.split(":[").next().unwrap().to_string()).or_default() += 1;
        }
        if name == "ldp" {
            *n.entry("socket".into()).or_default() -= ended;
        }
        out.extend(n.into_iter().map(|(k, n)| format!("{name}: {n} {k}")));
    }
    out
}

/// Lines that only one of two has.
fn differences(a: &Picture, b: &Picture) -> Vec<String> {
    let mut out = vec![];
    for (k, a) in a {
        let count = |v: &[String]| v.iter().fold(BTreeMap::<String, i32>::new(), |mut m, l| { *m.entry(l.clone()).or_default() += 1; m });
        let (a, b) = (count(a), count(&b[k]));
        let less = |x: &BTreeMap<String, i32>, y: &BTreeMap<String, i32>, sign: char| x.iter().filter(|(l, n)| y.get(*l).unwrap_or(&0) < n).map(|(l, _)| format!("{k}: {sign} {l}")).collect::<Vec<_>>();
        out.extend(less(&a, &b, '-'));
        out.extend(less(&b, &a, '+'));
    }
    out
}

// ---- the test ----

struct Net {
    l: Line,
    /// Those that a neighbour has been started again with, and what was in the log before.
    again: [Mutex<Option<Child>>; 3],
    logs: [Mutex<String>; 3],
    /// The configuration after the last statements. Only one gives some at a time.
    conf: [Mutex<Option<String>>; 3],
    begun: Instant,
    /// Processes of router 2 whose successors have been started, and whether there will be more.
    new: (Mutex<(BTreeMap<String, u32>, bool)>, Condvar),
    complaints: Mutex<Vec<String>>,
}

impl Net {
    fn main(&self, r: usize) -> u32 {
        self.again[r].lock().unwrap().as_ref().map_or(self.l.r[r].main.id(), Child::id)
    }

    fn say(&self, t: impl AsRef<str>) {
        println!("{:7.3} {}", self.begun.elapsed().as_secs_f32(), t.as_ref());
    }

    fn complain(&self, t: String) {
        self.say(&t);
        self.complaints.lock().unwrap().push(t);
    }

    /// Statements at the prompt. Whoever loses the connection says them again.
    fn configure(&self, r: usize, lines: &str) {
        let mut conf = self.conf[r].lock().unwrap();
        let x = &self.l.r[r];
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            let mut c = Command::new(env!("CARGO_BIN_EXE_vtysh"));
            c.arg("-s").arg(x.dir.join("vtysh.sock")).args(["-c", "configure terminal"]);
            c.args(lines.lines().flat_map(|l| ["-c", l]));
            let o = c.output().unwrap();
            let t = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
            if o.status.success() {
                break;
            }
            let gone = ["frr has ended", "cannot connect", "not running", "No such file", "refused"].iter().any(|w| t.contains(w));
            if !gone || Instant::now() > end {
                self.complain(format!("router {}: {}: {}", r + 1, lines.lines().take(3).collect::<Vec<_>>().join("; "), t.trim()));
                break;
            }
            self.say(format!("router {}: again: {}", r + 1, t.trim()));
            std::thread::sleep(Duration::from_millis(100));
        }
        // Nothing if the management has died in the meantime.
        *conf = Some(x.show("show running-config")).filter(|c| c.starts_with('!'));
    }

    fn step(&self, r: usize, s: &Step) {
        let x = &self.l.r[r];
        match s {
            Wait(ms) => std::thread::sleep(Duration::from_millis(*ms)),
            Sh(c) => drop(x.ns.try_sh(c).map_err(|e| self.say(e.trim()))),
            Conf(l) => self.configure(r, l),
            Say(c) => self.say(x.show(c).trim()),
            Kill(name, which) => {
                let mut all: Vec<u32> = children(self.main(r)).into_iter().filter(|c| c.1 == *name).map(|c| c.0).collect();
                all.sort();
                let p = match which {
                    Which::Old => all.first(),
                    Which::Successor => all.get(1),
                };
                self.say(format!("{name} {which:?}: {p:?} of {all:?}"));
                p.into_iter().for_each(|p| drop(sh(&format!("kill -KILL {p}"))));
            }
            Restart(signal, ms) => {
                let _conf = self.conf[r].lock().unwrap();
                let conf = x.show("show running-config");
                let p = self.main(r);
                sh(&format!("kill -{signal} {p}")).unwrap();
                let mut c = self.again[r].lock().unwrap();
                match &mut *c {
                    Some(c) => drop(c.wait()),
                    // Nobody waits for the first one before the end.
                    None => eventually("the end of a router", 30, || std::fs::read_to_string(format!("/proc/{p}/stat")).is_ok_and(|t| t.contains(") Z "))),
                }
                std::thread::sleep(Duration::from_millis(*ms));
                self.logs[r].lock().unwrap().push_str(&std::fs::read_to_string(x.dir.join("log")).unwrap());
                *c = Some(Router::run(&x.ns, &x.dir, &conf, &[]));
            }
        }
    }

    fn log(&self, r: usize) -> String {
        self.logs[r].lock().unwrap().clone() + &std::fs::read_to_string(self.l.r[r].dir.join("log")).unwrap()
    }

    fn upgrade(&self, r: usize) -> bool {
        let x = &self.l.r[r];
        self.say(format!("upgrade of router {}", r + 1));
        let o = Command::new(env!("CARGO_BIN_EXE_frr")).args(["upgrade", "--all", "-s"]).arg(x.dir.join("vtysh.sock")).arg("-R").arg(&x.dir).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        self.say(format!("upgrade of router {}: {}\n{t}", r + 1, o.status));
        o.status.success()
    }

    /// See whose successors are there, until there is nothing more to come.
    fn look_out(&self) {
        let mut all: BTreeSet<u32> = children(self.main(1)).into_iter().map(|c| c.0).collect();
        while !self.new.0.lock().unwrap().1 {
            for (p, name) in children(self.main(1)) {
                if !["frr", "exe", "ip"].contains(&&*name) && all.insert(p) {
                    self.new.0.lock().unwrap().0.insert(name, p);
                    self.new.1.notify_all();
                }
            }
            std::thread::sleep(Duration::from_millis(3));
        }
    }

    fn wait(&self, w: When) {
        match w {
            When::At(ms) => std::thread::sleep((self.begun + Duration::from_millis(ms)).saturating_duration_since(Instant::now())),
            When::With(name, ms) => {
                drop(self.new.1.wait_while(self.new.0.lock().unwrap(), |n| !n.1 && !n.0.contains_key(name)).unwrap());
                std::thread::sleep(Duration::from_millis(ms));
            }
        }
    }

    fn pictures(&self) -> Vec<Picture> {
        (0..3).map(|r| picture(&self.l.r[r], self.main(r))).collect()
    }
}

const NAMES: [&str; 3] = ["router 1", "router 2", "router 3"];

fn all_differences(a: &[Picture], b: &[Picture]) -> Vec<String> {
    a.iter().zip(b).zip(NAMES).flat_map(|((a, b), n)| differences(a, b).into_iter().map(move |d| format!("{n}: {d}"))).collect()
}

fn ready(l: &Line) -> bool {
    let of = |r: usize, c: &str, n: usize, w: &str| { let t = l.r[r].show(c); let k = t.matches(w).count(); if k != n { println!("NOT READY {r} {c}: {k} of {n}\n{t}"); } k == n };
    [1, 2, 1].into_iter().enumerate().all(|(r, n)| {
        of(r, "show bgp summary json", n + (r > 0) as usize + n * has_ipv6() as usize, "\"Established\"") && of(r, "show ip ospf neighbor", n, "Full/") && of(r, "show isis neighbor", n, " Up ")
            && of(r, "show openfabric neighbor", n, " Up ") && of(r, "show ip pim neighbor", n, " e") && (!has_mpls() || of(r, "show mpls ldp neighbor", n, "OPERATIONAL")) && of(r, "show bfd peers json", n, "\"up\"")
    })
}

/// Complaints that there have to be. `d0` can have gone before somebody hears of it.
fn expected(line: &str, dies: bool) -> bool {
    let has = |all: &[&str]| all.iter().any(|w| line.contains(w));
    has(&["saving the configuration", " on d0: "]) || dies && has(&["SIGKILL", "the process died", "another instance", "rib.sock: ", "the RIB has shut down", " upgrade"])
}

fn dump(net: &Net, seed: u64, ext: &str) {
    let Ok(dir) = std::env::var("VM_SHARE") else { return };
    for (r, x) in net.l.r.iter().enumerate() {
        let t = ["nexthop-group rib", "ip route", "ipv6 route", "mpls table", "mpls ldp neighbor detail", "mpls ldp discovery detail", "mpls ldp binding"].map(|c| format!("==== {c}\n{}\n", x.show(&format!("show {c}"))));
        let p = children(net.main(r)).into_iter().find(|c| c.1 == "ldp").unwrap().0;
        std::fs::write(format!("{dir}/{seed}-{}.{ext}", r + 1), t.concat() + &x.ns.sh(&format!("ip nexthop; ip route show table all; ip -6 route; ip -f mpls route; echo ==== ss; ss -anpO | grep pid={p},; ss -xanpO | sed 's/^/ALL /'; ss -tano; ls -l /proc/{p}/fd"))).unwrap();
    }
}

/// Returns what is wrong.
fn round(seed: u64, calm: bool) -> Vec<String> {
    let mut d = Dice(seed);
    println!("==== seed {seed}");
    let l = Line::with(|r| more(r) + &std::env::var("CHAOS_CONF").unwrap_or_default());
    let caps: Vec<Meanwhile> = std::env::var("SNIFF").iter().flat_map(|_| l.r.iter().map(|r| r.ns.meanwhile("python3 /home/user/frr-rust/.claude/worktrees/rv-chaos/target/snap/sniff.py"))).collect();
    let t = Instant::now();
    while !ready(&l) && t.elapsed() < Duration::from_secs(60) {
        std::thread::sleep(Duration::from_millis(500));
    }
    std::thread::sleep(Duration::from_secs(8));

    let mut events = vec![];
    let n = 2 + d.upto(5);
    let mut kinds: BTreeSet<u64> = std::env::var("CHAOS_KINDS").map(|k| k.split_whitespace().map(|k| k.parse().unwrap()).collect()).unwrap_or_default();
    while kinds.len() < n as usize {
        kinds.insert(d.upto(KINDS));
    }
    for k in kinds {
        let when = if d.upto(2) == 0 { When::At(d.upto(14_000)) } else { When::With(d.one(&MODULES), d.upto(600)) };
        let (r, steps, cuts) = event(k, &mut d);
        events.push(Event { r, when, steps, cuts });
    }
    // Each time one that fails and goes back, or one more.
    let mut upgrades = vec![vec![1; 1 + d.upto(2) as usize]];
    if d.upto(3) == 0 {
        upgrades.push(vec![d.one(&[0, 2])]);
    }
    // Those of which a process gets killed, or all.
    let mut dies: BTreeSet<usize> = events.iter().filter(|e| e.steps.iter().any(|s| matches!(s, Kill(..) | Restart(..)))).map(|e| e.r).collect();
    if d.upto(2) == 0 {
        let name = d.one(&MODULES);
        let which = d.one(&[Which::Old, Which::Successor]);
        let most = d.one(&[50, 150, 500]);
        events.push(Event { r: 1, when: When::With(name, d.upto(most)), steps: vec![Kill(name, which)], cuts: &[0, 1] });
        dies.insert(1);
    }
    for e in &events {
        println!("router {} {:?} {:?}: {}", e.r + 1, e.when, e.cuts, e.steps.iter().map(|s| format!("{s:?}").chars().take(160).collect::<String>()).collect::<Vec<_>>().join(" | "));
    }
    println!("upgrades: {upgrades:?}");
    let dies = &dies;
    let cut: BTreeSet<usize> = events.iter().flat_map(|e| e.cuts.iter().copied()).collect();

    let logs: Vec<usize> = l.r.iter().map(|r| std::fs::read_to_string(r.dir.join("log")).unwrap().len()).collect();
    let mut net = Net { l, again: Default::default(), logs: Default::default(), conf: Default::default(), begun: Instant::now(), new: Default::default(), complaints: Default::default() };
    let mut pings = vec![(0, "-I 1.1.1.1 3.3.3.3", vec![0, 1]), (0, "-I 198.51.10.1 198.51.30.1", vec![0, 1]), (0, "-I 1.1.1.1 2.2.2.2", vec![0]), (2, "-I 3.3.3.3 2.2.2.2", vec![1])];
    if has_ipv6() {
        pings.push((0, "-I 2001:db8:1::1 2001:db8:2::3", vec![0, 1]));
    }
    if has_mpls() {
        pings.push((0, "-I 10.0.1.1 9.9.9.9", vec![0, 1]));
    }
    if has_tunnels() {
        pings.push((0, "-I 172.31.0.1 172.31.0.2", vec![0]));
    }
    pings.retain(|p| !p.2.iter().any(|c| cut.contains(c)));
    let pings: Vec<(&str, Meanwhile)> = pings.into_iter().map(|(r, a, _)| (a, net.l.r[r].ns.meanwhile(&format!("ping -q -i 0.02 {a}")))).collect();
    std::thread::scope(|s| {
        let net = &net;
        s.spawn(|| net.look_out());
        let up: Vec<_> = if calm { vec![] } else { upgrades.into_iter().enumerate().map(|(i, u)| {
            let late = if i > 0 { d.upto(6000) } else { 1000 };
            s.spawn(move || {
                std::thread::sleep(Duration::from_millis(late));
                for r in u {
                    // Not as long as the RIB still keeps what a process that has died has left.
                    let later = || { std::thread::sleep(Duration::from_secs(300)); net.upgrade(r) };
                    if !(net.upgrade(r) || dies.contains(&r) && (net.upgrade(r) || later())) {
                        net.complain(format!("router {}: the upgrade fails", r + 1));
                    }
                }
            })
        }).collect() };
        let ev: Vec<_> = events.iter().map(|e| s.spawn(move || {
            net.wait(e.when);
            for x in &e.steps {
                net.say(format!("router {}: {}", e.r + 1, format!("{x:?}").chars().take(100).collect::<String>()));
                net.step(e.r, x);
            }
        })).collect();
        up.into_iter().for_each(|t| t.join().unwrap());
        net.new.0.lock().unwrap().1 = true;
        net.new.1.notify_all();
        ev.into_iter().for_each(|t| t.join().unwrap());
    });
    net.say("quiet");
    // What the kernel forgets when a link goes, and no router has to put back.
    if has_tunnels() {
        net.l.r[0].ns.sh("ip route replace 172.31.0.0/24 via 172.31.0.2 dev dm0 onlink");
    }
    if has_mpls() {
        net.l.r[0].ns.sh("ip route replace 9.9.9.9/32 encap mpls 1111 via 10.0.1.2 dev e0 onlink");
    }
    // The RIB keeps the labels of a process that has died for five minutes.
    std::thread::sleep(Duration::from_secs(if dies.is_empty() { 45 } else { 320 }));
    let mut bad = vec![];
    for (a, p) in pings {
        let t = p.end();
        let t = t.lines().find(|l| l.contains("transmitted")).unwrap_or("no ping");
        println!("ping {a}: {t}");
        if !t.contains(" 0% packet loss") {
            bad.push(format!("ping {a}: {t}"));
        }
    }
    let mut was = net.pictures();
    for i in 0.. {
        std::thread::sleep(Duration::from_secs(5));
        let now = net.pictures();
        let d = all_differences(&was, &now);
        was = now;
        if d.is_empty() {
            break;
        }
        if i == 6 {
            bad.extend(d.into_iter().map(|d| format!("does not come to rest: {d}")));
            break;
        }
    }
    // An address that goes on the system goes from the configuration as well.
    let gone: Vec<&str> = events.iter().flat_map(|e| &e.steps).filter_map(|s| if let Sh(s) = s { s.strip_prefix("ip addr del ")?.split(' ').next() } else { None }).collect();
    for r in 0..3 {
        if let Some(c) = &*net.conf[r].lock().unwrap() {
            let [was, now] = [c, &net.l.r[r].show("show running-config")].map(|c| c.lines().filter(|l| !gone.iter().any(|a| l.ends_with(a))).collect::<Vec<_>>().join("\n"));
            if now != was {
                bad.push(format!("router {}: configuration after the last statement: {was}\nand at the end: {now}", r + 1));
            }
        }
    }
    dump(&net, seed, "txt");
    for (i, c) in caps.into_iter().enumerate() {
        std::fs::write(format!("{}/{seed}-{}.cap", std::env::var("VM_SHARE").unwrap(), i + 1), c.end()).unwrap();
    }
    net.say("start again");
    let confs: Vec<String> = net.l.r.iter().map(|r| r.show("show running-config")).collect();
    let all: Vec<String> = (0..3).map(|r| net.log(r)).collect();
    for r in 0..3 {
        if let Some(c) = net.again[r].lock().unwrap().take() {
            let mut old = std::mem::replace(&mut net.l.r[r].main, c);
            let _ = old.wait();
        }
        net.l.r[r].stop();
        bad.extend(all[r][logs[r]..].lines().filter(|l| ["warn", "error", "panic"].iter().any(|w| l.contains(w)) && !expected(l, dies.contains(&r))).map(|l| format!("log of router {}: {l}", r + 1)));
    }
    std::thread::sleep(Duration::from_secs(10));
    for (r, n) in net.l.r.iter().zip(NAMES) {
        bad.extend(left_behind(r).into_iter().map(|t| format!("{n}: left behind: {t}")));
    }
    net.l.r.iter_mut().zip(&confs).for_each(|(r, c)| r.main = Router::run(&r.ns, &r.dir, c, &[]));
    std::thread::sleep(Duration::from_secs(40));
    let mut d = vec![];
    for _ in 0..8 {
        d = all_differences(&was, &net.pictures());
        if d.is_empty() {
            break;
        }
        std::thread::sleep(Duration::from_secs(5));
    }
    // The databases of the others keep what is out of reach until it is too old.
    let far = [("ospf", "ip ospf "), ("isis", "isis database"), ("openfabric", "openfabric database")];
    d.retain(|d| !far.iter().any(|(p, t)| !confs[1].contains(&format!("router {p}")) && d.contains(t)));
    dump(&net, seed, "ref");
    bad.extend(d);
    bad.extend(net.complaints.into_inner().unwrap());
    if !bad.is_empty() {
        if let Ok(dir) = std::env::var("VM_SHARE") {
            all.iter().enumerate().for_each(|(r, l)| std::fs::write(format!("{dir}/{seed}-{}.log", r + 1), l).unwrap());
        }
    }
    bad
}

#[test]
fn look() {
    // A second word for the family, the protocol and how to redistribute there.
    let of = [("router ospf", " redistribute static route-map T1"), ("router isis one", " redistribute ipv4 static level-1 route-map T2"), ("router rip", " redistribute static route-map T3"),
        ("router eigrp 7", " redistribute static route-map T4"), ("router openfabric two", " redistribute ipv4 static route-map T5"), ("router ospf6", " redistribute static route-map T6"), ("router isis one", " redistribute ipv6 static level-1 route-map T7"),
        ("router ripng", " redistribute static route-map T8")];
    let l = Line::with(|r| {
        let mut s = more(r);
        for (i, (a, b)) in of.iter().enumerate() {
            s += &format!("route-map T{0} permit 10\n match tag {0}\nexit\n{a}\n{b}\nexit\n", i + 1);
        }
        s + "router babel\n no redistribute ipv4 static\nexit\n"
    });
    for _ in 0..60 {
        if ready(&l) { println!("READY"); break; }
        std::thread::sleep(Duration::from_millis(500));
    }
    std::thread::sleep(Duration::from_secs(8));
    let net = Net { l, again: Default::default(), logs: Default::default(), conf: Default::default(), begun: Instant::now(), new: Default::default(), complaints: Default::default() };
    let m = net.l.r[2].ns.meanwhile("ip -ts monitor route");
    std::thread::sleep(Duration::from_secs(1));
    let calm = std::env::var_os("UPGRADE_CALM").is_some();
    let conf = |n: u32, no: &str| {
        let mut t = String::new();
        for i in 1..=5 { t += &format!("{no}ip route 10.10{i}.{n}.1/32 Null0 tag {i}\n"); }
        for i in 6..=8 { t += &format!("{no}ipv6 route 2001:db8:10{i}:{n}::/64 Null0 tag {i}\n"); }
        t + &format!("router bgp 65001\n{no}network 10.109.{n}.0/24\naddress-family ipv6 unicast\n{no}network 2001:db8:109:{n}::/64\n")
    };
    std::thread::scope(|s| {
        s.spawn(|| for _ in 0..2 { if calm { std::thread::sleep(Duration::from_secs(10)) } else { net.upgrade(1); } });
        for n in 1..=40u32 {
            let t = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap();
            println!("CONF {n} {:.3}", t.as_secs_f64());
            net.configure(0, &conf(n, ""));
            if n > 3 {
                net.configure(0, &conf(n - 3, "no "));
            }
            std::thread::sleep(Duration::from_millis(400));
        }
    });
    std::thread::sleep(Duration::from_secs(20));
    println!("==== monitor\n{}", m.end());
    for r in 0..3 {
        println!("==== log of router {}\n{}", r + 1, net.log(r).lines().filter(|l| l.contains("stood still")).collect::<Vec<_>>().join("\n"));
    }
}

#[test]
fn chaos() {
    if !available() {
        return;
    }
    let seeds = std::env::var("UPGRADE_SEEDS").unwrap_or("1 2 3".into());
    let seeds = seeds.split_whitespace().flat_map(|s| {
        let (a, b) = s.split_once("..").unwrap_or((s, s));
        a.parse::<u64>().unwrap()..=b.parse().unwrap()
    });
    let mut bad = vec![];
    for s in seeds {
        let b = round(s, std::env::var_os("UPGRADE_CALM").is_some());
        println!("seed {s}: {} complaints\n{}", b.len(), b.join("\n"));
        bad.extend(b);
    }
    assert!(bad.is_empty(), "{}", bad.len());
}
