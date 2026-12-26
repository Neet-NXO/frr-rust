//! Routers talking to each other in virtual time.
mod common;
use common::*;
use rib_api::{Encap, Locator, Prefix, Proto, SidAction};

/// Configuration of router `n` with IPv4 and IPv6 on these interfaces.
fn conf(n: usize, area: &str, ifs: &[&str], more: &str, each: &str) -> String {
    let mut s = String::new();
    for i in ifs {
        s += &format!("interface {i}\n ip router isis 1\n ipv6 router isis 1\n");
        if *i != "lo" {
            s += each;
        }
        s += "exit\n";
    }
    s + &format!("router isis 1\n net {area}.0000.0000.{n:04}.00\n{more}exit\n")
}

/// `n` routers with loopbacks 10.0.0.x and 2001:db8::x.
fn routers(net: &mut Net, n: usize, ifs: &[&str], more: &str, each: &str) {
    for i in 1..=n {
        let r = net.router(&conf(i, "49.0001", &[&["lo"], ifs].concat(), more, each));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
    }
}

fn wire(net: &mut Net, a: (usize, &str), b: (usize, &str)) -> usize {
    let (x, y) = (a.0.min(b.0) + 1, a.0.max(b.0) + 1);
    let addr = |i: usize| format!("10.{x}.{y}.{}/24", i + 1);
    let (p, q) = (addr(a.0), addr(b.0));
    net.link(&[(a.0, a.1, &[&p]), (b.0, b.1, &[&q])])
}

const P2P: &str = " isis network point-to-point\n";

#[test]
fn two_routers_on_a_link() {
    let mut net = Net::new();
    routers(&mut net, 2, &["eth0"], "", P2P);
    let l = wire(&mut net, (0, "eth0"), (1, "eth0"));
    net.run(5000);
    assert_eq!(net.adjacencies(0), 1);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    assert_eq!(net.route(0, "2001:db8::2/128"), "fe80::2:2 [20]");
    assert_eq!(net.route(0, "10.1.2.0/24"), "-");
    net.assert_synced(1, &[0, 1]);
    net.assert_synced(2, &[0, 1]);
    // The neighbour stops talking.
    net.set_up(l, false, true);
    net.run(31_000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "-");
    net.set_up(l, true, true);
    net.run(6000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    // Loss of carrier is noticed at once.
    net.set_up(l, false, false);
    net.run(300);
    assert_eq!(net.route(0, "10.0.0.2/32"), "-");
    // The one that is up first sends its list while the other still waits for a hello.
    let early = "SNP from a router that is no neighbor";
    assert_eq!(net.errors().into_iter().filter(|e| !e.contains(early)).collect::<Vec<_>>(), Vec::<String>::new());
}

#[test]
fn designated_router_on_a_lan() {
    let mut net = Net::new();
    routers(&mut net, 4, &["eth0"], " is-type level-2-only\n", "");
    let ends: Vec<_> = (0..4).map(|i| (i, format!("10.9.0.{}/24", i + 1))).collect();
    let addrs: Vec<[&str; 1]> = ends.iter().map(|e| [&e.1[..]]).collect();
    let l = net.link(&(0..4).map(|i| (i, "eth0", &addrs[i][..])).collect::<Vec<_>>());
    net.run(20_000);
    let dis = |net: &Net, i: usize| net.nodes[i].e.circuits[&2].lv[1].dis;
    // The highest MAC address wins.
    assert_eq!(dis(&net, 0)[5], 4);
    assert!((0..4).all(|i| dis(&net, i) == dis(&net, 0)));
    assert_eq!(net.route(0, "10.0.0.3/32"), "10.9.0.3 [20]");
    assert_eq!(net.route(3, "2001:db8::1/128"), "fe80::1:2 [20]");
    net.assert_synced(2, &[0, 1, 2, 3]);
    // Someone with a higher priority takes over.
    net.configure(1, &conf(2, "49.0001", &["lo", "eth0"], " is-type level-2-only\n", " isis priority 100\n"));
    net.run(20_000);
    assert_eq!(dis(&net, 0)[5], 2);
    assert_eq!(net.route(0, "10.0.0.3/32"), "10.9.0.3 [20]");
    net.assert_synced(2, &[0, 1, 2, 3]);
    // And vanishes.
    let gone = net.links[l].ends.remove(1);
    net.run(40_000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "-");
    assert_eq!(dis(&net, 0)[5], 4);
    net.links[l].ends.push(gone);
    net.run(30_000);
    assert!((0..4).all(|i| dis(&net, i)[5] == 2));
    net.assert_synced(2, &[0, 1, 2, 3]);
    assert_eq!(net.route(3, "10.0.0.2/32"), "10.9.0.2 [20]");
    let errors: Vec<String> = net.errors().into_iter().filter(|e| !e.contains("no neighbor")).collect();
    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn two_areas() {
    let mut net = Net::new();
    // r1 and r2 in area 1, r3 and r4 in area 2; r2 and r3 join them.
    for (i, a, t) in [(1, 1, "level-1"), (2, 1, "level-1-2"), (3, 2, "level-1-2"), (4, 2, "level-1")] {
        let r = net.router(&conf(i, &format!("49.000{a}"), &["lo", "eth0", "eth1"], &format!(" is-type {t}\n"), ""));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
    }
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    let core = wire(&mut net, (1, "eth1"), (2, "eth0"));
    wire(&mut net, (2, "eth1"), (3, "eth0"));
    net.run(30_000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    // The way out of the area.
    assert_eq!(net.route(0, "0.0.0.0/0"), "10.1.2.2 [10]");
    assert_eq!(net.route(0, "::/0"), "fe80::2:2 [10]");
    assert_eq!(net.route(0, "10.0.0.3/32"), "-");
    assert_eq!(net.route(1, "10.0.0.3/32"), "10.2.3.3 [20]");
    assert_eq!(net.route(1, "0.0.0.0/0"), "-");
    net.set_up(core, false, false);
    net.run(5000);
    assert_eq!(net.route(0, "0.0.0.0/0"), "-");
    let errors: Vec<String> = net.errors().into_iter().filter(|e| !e.contains("wrong level") && !e.contains("area mismatch")).collect();
    assert_eq!(errors, Vec::<String>::new());
}

#[test]
fn equal_paths_metrics_and_overload() {
    let mut net = Net::new();
    routers(&mut net, 4, &["eth0", "eth1"], "", P2P);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (0, "eth1"), (2, "eth0"));
    wire(&mut net, (1, "eth1"), (3, "eth0"));
    wire(&mut net, (2, "eth1"), (3, "eth1"));
    net.run(10_000);
    assert_eq!(net.route(0, "10.0.0.4/32"), "10.1.2.2 10.1.3.3 [30]");
    net.configure(1, &conf(2, "49.0001", &["lo", "eth0", "eth1"], " set-overload-bit\n", P2P));
    net.run(3000);
    assert_eq!(net.route(0, "10.0.0.4/32"), "10.1.3.3 [30]");
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    net.configure(1, &conf(2, "49.0001", &["lo", "eth0", "eth1"], " advertise-high-metrics\n", P2P));
    net.run(3000);
    assert_eq!(net.route(3, "10.0.0.1/32"), "10.3.4.3 [30]");
    net.configure(0, &conf(1, "49.0001", &["lo", "eth0", "eth1"], "", &format!("{P2P} isis metric 100\n")));
    net.run(8000);
    assert_eq!(net.route(0, "10.0.0.4/32"), "10.1.3.3 [120]");
}

#[test]
fn bfd_and_ldp_synchronization() {
    let mut net = Net::new();
    let each = format!("{P2P} isis bfd\n");
    let c = |i: usize, more: &str, each: &str| conf(i, "49.0001", &["lo", "eth0", "eth1"], &format!(" metric-style wide\n{more}"), each);
    for i in 1..=3 {
        let r = net.router(&c(i, if i == 1 { " mpls ldp-sync\n mpls ldp-sync holddown 100\n" } else { "" }, &each));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
    }
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (0, "eth1"), (2, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth1"));
    net.run(30_000);
    let ifindex = |net: &Net, name: &str| *net.nodes[0].e.circuits.iter().find(|(_, c)| c.name == name).unwrap().0;
    let sync = |net: &mut Net, name: &str, up| {
        let i = ifindex(net, name);
        net.nodes[0].e.now = net.now;
        net.nodes[0].e.ldp_synced(i, up);
        net.run(20_000);
    };
    sync(&mut net, "eth1", true);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.3.3 [30]");
    sync(&mut net, "eth0", true);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    sync(&mut net, "eth0", false);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.3.3 [30]");
    net.run(90_000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");

    let all = net.nodes[0].bfd.clone();
    assert_eq!(all.len(), 2);
    // IPv6 is preferred, as in FRR.
    let (i, peer) = (ifindex(&net, "eth0"), "fe80::2:2".parse().unwrap());
    assert!(all.contains(&peer), "{all:?}");
    net.nodes[0].e.now = net.now;
    net.nodes[0].e.bfd_down(i, peer);
    assert_eq!(net.adjacencies(0), 1);
    net.run(30_000);
    assert_eq!((net.adjacencies(0), &net.nodes[0].bfd), (2, &all));
    net.configure(0, &c(1, "", P2P));
    net.run(100);
    assert_eq!((net.adjacencies(0), net.nodes[0].bfd.len()), (2, 0));
}

/// LDP is lost and back before our LSP may say so, while others give a reason to calculate.
#[test]
fn a_short_break_of_ldp() {
    let mut net = Net::new();
    let c = |i: usize, more: &str| conf(i, "49.0001", &["lo", "eth0", "eth1"], &format!(" metric-style wide\n{more}"), P2P);
    for i in 1..=3 {
        let r = net.router(&c(i, if i == 1 { " mpls ldp-sync\n" } else { "" }));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
    }
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (0, "eth1"), (2, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth1"));
    net.run(30_000);
    let links: Vec<u32> = net.nodes[0].e.circuits.iter().filter(|(_, c)| c.name != "lo").map(|(i, _)| *i).collect();
    let ldp = |net: &mut Net, up| {
        net.nodes[0].e.now = net.now;
        links.iter().for_each(|i| net.nodes[0].e.ldp_synced(*i, up));
    };
    ldp(&mut net, true);
    net.run(20_000);
    for ms in (100..1500).step_by(100) {
        for i in 0..7 {
            net.run(ms);
            ldp(&mut net, false);
            if i == 6 {
                net.configure(2, &c(3, if ms % 200 == 0 { " set-overload-bit\n" } else { "" }));
            }
            net.run(ms);
            ldp(&mut net, true);
        }
        net.run(20_000);
        assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]", "{ms}");
    }
}

#[test]
fn segment_routing() {
    let mut net = Net::new();
    let more = |i: usize| {
        let how = ["", " no-php-flag", " explicit-null", ""][i - 1];
        // Another block on one of them.
        let block = if i == 2 { " segment-routing global-block 20000 20999\n" } else { "" };
        format!(" metric-style wide\n segment-routing on\n{block} segment-routing prefix 10.0.0.{i}/32 index {i}{how}\n segment-routing prefix 2001:db8::{i}/128 index 10{i}{how}\n")
    };
    for i in 1..=4 {
        let r = net.router(&conf(i, "49.0001", &["lo", "eth0", "eth1"], &more(i), if i > 2 { P2P } else { "" }));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32"), &format!("2001:db8::{i}/128")]);
    }
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    let last = wire(&mut net, (2, "eth1"), (3, "eth0"));
    // One LAN, one mismatch of circuit types, one point-to-point link.
    net.configure(1, &(conf(2, "49.0001", &["lo", "eth0"], &more(2), "") + "interface eth1\n ip router isis 1\n ipv6 router isis 1\n isis network point-to-point\nexit\n"));
    net.run(30_000);
    // By FRR's rules: swapped to the block of the next router, and popped before the last.
    assert_eq!([net.trace(0, 16004), net.trace(0, 16104), net.trace(3, 16001)], ["2 3 4 ip", "2 3 4 ip", "3 2 1 ip"]);
    assert_eq!(net.trace(3, 16002), "3 2 ip");
    assert!(net.nodes[1].labels.contains_key(&20002) && !net.nodes[2].labels.contains_key(&16003));
    let encap = |net: &Net, i: usize, p: &str| match net.nodes[i].fib[&p.parse().unwrap()].group.nexthops()[0].encap {
        Encap::Mpls(l) => l.as_slice().to_vec(),
        _ => vec![],
    };
    assert_eq!(encap(&net, 0, "10.0.0.4/32"), [20004]);
    assert_eq!(encap(&net, 0, "10.0.0.2/32"), [20002]);
    assert_eq!(encap(&net, 2, "10.0.0.4/32"), [0; 0]);
    assert_eq!((encap(&net, 3, "10.0.0.3/32"), encap(&net, 3, "2001:db8::3/128")), (vec![0], vec![2]));
    // Adjacency segments, for both families.
    let sids = |net: &Net, i: usize| net.nodes[i].labels.keys().filter(|l| **l < 16000).map(|l| net.trace(i, *l)).collect::<Vec<_>>();
    // The LAN has a neighbour for each level.
    assert_eq!(sids(&net, 1), ["1 ip", "1 ip", "1 ip", "1 ip", "3 ip", "3 ip"]);
    assert_eq!(sids(&net, 3), ["3 ip", "3 ip"]);
    let e = &net.nodes[0].e;
    let show = |w: &str| isis::show::show(&[e], &w.split(' ').collect::<Vec<_>>()).unwrap();
    assert!(show("segment-routing node").contains(" 0000.0000.0002  20000 - 20999  15000 - 15999  SPF        0    \n"), "{}", show("segment-routing node"));
    assert!(show("route level-1 prefix-sid").contains("Swap(16004, 20004)"), "{}", show("route prefix-sid"));
    // An index that two prefixes have belongs to the first one.
    net.configure(3, &conf(4, "49.0001", &["lo", "eth0"], &more(4).replace("index 4", "index 2"), P2P));
    net.run(10_000);
    assert_eq!((net.trace(0, 16002), encap(&net, 0, "10.0.0.4/32").len()), ("2 ip".to_string(), 0));
    net.set_up(last, false, false);
    net.run(10_000);
    assert_eq!((net.trace(0, 16104), sids(&net, 2).len()), ("lost 16104".to_string(), 2));
    net.configure(0, &conf(1, "49.0001", &["lo", "eth0", "eth1"], "", ""));
    net.run(10_000);
    assert!(net.nodes[0].labels.is_empty());
    assert!(net.nodes[0].fib.values().all(|a| a.group.nexthops().iter().all(|h| h.encap == Encap::None)));
}

#[test]
fn flexible_algorithm() {
    // A square; the short side is red.
    let mut net = Net::new();
    let map = "affinity-map red bit-position 3\naffinity-map far bit-position 70\n";
    let more = |i: usize, algo: &str| format!(" segment-routing on\n segment-routing prefix 10.0.0.{i}/32 index {i}\n segment-routing prefix 10.0.0.{i}/32 algorithm 128 index 20{i}\n flex-algo 128\n{algo}  dataplane sr-mpls\n exit\n");
    let def = "  advertise-definition\n  affinity exclude-any red far\n";
    for i in 1..=4 {
        let red = if i < 3 { "interface eth0\n link-params\n  affinity red\n exit-link-params\nexit\n" } else { "" };
        let r = net.router(&format!("{map}{}{red}", conf(i, "49.0001", &["lo", "eth0", "eth1"], &more(i, if i == 3 { def } else { "" }), P2P)));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32")]);
    }
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (0, "eth1"), (2, "eth0"));
    wire(&mut net, (2, "eth1"), (3, "eth1"));
    wire(&mut net, (3, "eth0"), (1, "eth1"));
    net.run(40_000);
    assert_eq!([net.trace(0, 16002), net.trace(0, 16202), net.trace(1, 16201)], ["2 ip", "3 4 2 ip", "4 3 1 ip"]);
    let e = &net.nodes[0].e;
    let show = |w: &str| isis::show::show(&[e], &w.split(' ').collect::<Vec<_>>()).unwrap();
    assert!(show("flex-algo").contains("Source: 0000.0000.0003\n  Priority: 128\n  Equal to local: no\n  Local state: enabled"), "{}", show("flex-algo"));
    assert!(show("segment-routing node algorithm 128").matches("Flex-Algo 128").count() == 8);
    assert!(show("route level-1 prefix-sid").contains(" 202  Swap(16202, 16202)  128 "), "{}", show("route level-1 prefix-sid"));
    assert!(show("route level-1 algorithm 128 prefix-sid").contains("Swap(16202, 16202)"));
    // A router that takes no part is not on the way.
    net.configure(3, &conf(4, "49.0001", &["lo", "eth0", "eth1"], " segment-routing on\n", P2P));
    net.run(10_000);
    assert_eq!([net.trace(0, 16202), net.trace(0, 16203)], ["lost 16202", "3 ip"]);
    // A better definition that nobody can carry out.
    net.configure(1, &format!("{map}{}", conf(2, "49.0001", &["lo", "eth0", "eth1"], &more(2, "  advertise-definition\n  priority 200\n  metric-type te\n"), P2P)));
    net.run(10_000);
    assert_eq!([net.trace(0, 16203), net.trace(0, 16003)], ["lost 16203", "3 ip"]);
}

#[test]
fn authentication() {
    let mut net = Net::new();
    let more = " area-password md5 a authenticate snp validate\n domain-password clear d authenticate snp send-only\n";
    routers(&mut net, 3, &["eth0", "eth1"], more, " isis password md5 x\n");
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    net.run(20_000);
    assert_eq!(net.route(0, "10.0.0.3/32"), "10.1.2.2 [30]");
    assert_eq!(net.errors(), Vec::<String>::new());
    net.configure(2, &conf(3, "49.0001", &["lo", "eth0"], more, " isis password md5 y\n"));
    net.run(40_000);
    assert_eq!(net.route(0, "10.0.0.3/32"), "-");
    assert!(!net.errors().is_empty());
}

#[test]
fn multi_topology() {
    let mut net = Net::new();
    let mt = " topology ipv6-unicast\n";
    routers(&mut net, 3, &["eth0", "eth1"], mt, P2P);
    let only4 = format!("{P2P} no isis topology ipv6-unicast\n");
    // IPv6 has to go the long way round.
    net.configure(0, &conf(1, "49.0001", &["lo", "eth0"], mt, P2P));
    let r1 = conf(1, "49.0001", &["lo", "eth1"], mt, P2P) + "interface eth0\n ip router isis 1\n ipv6 router isis 1\n" + &only4 + "exit\n";
    net.configure(0, &r1);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (0, "eth1"), (2, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth1"));
    net.run(10_000);
    assert_eq!(net.route(0, "10.0.0.2/32"), "10.1.2.2 [20]");
    assert_eq!(net.route(0, "2001:db8::2/128"), "fe80::3:2 [30]");
    assert_eq!(net.route(1, "2001:db8::1/128"), "fe80::3:3 [30]");
}

#[test]
fn many_external_routes() {
    let mut net = Net::new();
    let more = " redistribute ipv4 static level-2 metric 7\n default-information originate ipv4 level-2 always\n";
    routers(&mut net, 3, &["eth0", "eth1"], more, P2P);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    for i in 0..5000 {
        net.redist(0, Proto::Static, &format!("20.{}.{}.0/24", i / 256, i % 256), true);
    }
    net.run(40_000);
    let count = |net: &Net, i: usize| net.nodes[i].fib.keys().filter(|p| p.to_string().starts_with("20.")).count();
    assert_eq!(count(&net, 2), 5000);
    assert_eq!(net.route(2, "20.0.7.0/24"), "10.2.3.2 [27]");
    assert_eq!(net.route(2, "0.0.0.0/0"), "-");
    net.assert_synced(2, &[0, 1, 2]);
    let seqs = |net: &Net| net.nodes[2].e.lv(2).db.values().map(|x| x.view().seq()).collect::<Vec<_>>();
    let before = seqs(&net);
    assert!(before.len() > 25);
    // A change affects one fragment only.
    net.redist(0, Proto::Static, "20.0.7.0/24", false);
    net.run(3000);
    let changed = before.iter().zip(seqs(&net)).filter(|(a, b)| **a != *b).count();
    assert_eq!(changed, 1);
    assert_eq!(count(&net, 2), 4999);
    for i in 0..4900 {
        net.redist(0, Proto::Static, &format!("20.{}.{}.0/24", i / 256, i % 256), false);
    }
    net.run(100_000);
    assert_eq!(count(&net, 2), 100);
    net.assert_synced(2, &[0, 1, 2]);
    assert_eq!(net.errors(), Vec::<String>::new());
}

#[test]
fn changed_lists() {
    let mut net = Net::new();
    routers(&mut net, 3, &["eth0", "eth1"], "", P2P);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    let map = "route-map M permit 10\n match ip address prefix-list P\nexit\n";
    let c = |rule: &str| conf(1, "49.0001", &["lo", "eth0", "eth1"], " redistribute ipv4 static level-2 route-map M\n", P2P) + map + rule;
    let any = "ip prefix-list P seq 9 permit any\n";
    net.configure(0, &c(any));
    net.redist(0, Proto::Static, "20.0.0.0/16", true);
    net.redist(0, Proto::Static, "20.1.0.0/16", true);
    net.run(40_000);
    for (rule, other) in [(format!("{any}ip prefix-list P seq 5 deny 20.0.0.0/16\n"), true), (String::new(), false)] {
        assert_ne!(net.route(2, "20.0.0.0/16"), "-");
        net.configure(0, &c(&rule));
        net.run(1000);
        assert_eq!((net.route(2, "20.0.0.0/16").as_str(), net.route(2, "20.1.0.0/16") != "-"), ("-", other));
        net.configure(0, &c(any));
        net.run(20_000);
    }
}

#[test]
fn a_restarted_router_outbids_its_past() {
    let mut net = Net::new();
    routers(&mut net, 3, &["eth0", "eth1"], "", P2P);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    net.run(10_000);
    // New LSPs start at 1 again, without anybody told.
    for _ in 0..3 {
        net.nodes[2].e.now = net.now;
        net.nodes[2].e.restart();
        net.run(10_000);
        net.assert_synced(1, &[0, 1, 2]);
        net.assert_synced(2, &[0, 1, 2]);
        assert_eq!(net.route(0, "10.0.0.3/32"), "10.1.2.2 [30]");
        assert_eq!(net.route(2, "10.0.0.1/32"), "10.2.3.2 [30]");
    }
    // A clean stop removes its routes at once, not after the lifetime.
    net.nodes[2].e.now = net.now;
    net.nodes[2].e.stop();
    net.run(1000);
    assert_eq!(net.route(0, "10.0.0.3/32"), "-");
}

#[test]
fn stays_alive_for_hours() {
    let mut net = Net::new();
    routers(&mut net, 3, &["eth0", "eth1"], "", "");
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    wire(&mut net, (1, "eth1"), (2, "eth0"));
    for l in 0..2 {
        net.links[l].loss = 20;
    }
    net.run(30_000);
    for _ in 0..60 {
        net.run(120_000);
        assert_eq!(net.route(0, "10.0.0.3/32"), "10.1.2.2 [30]");
        assert_eq!(net.nodes[0].e.lv(2).purges, 0);
    }
    assert_eq!(net.errors(), Vec::<String>::new());
}

/// Random networks with losses and failures end with the shortest paths.
#[test]
fn random_networks() {
    for seed in 0..12 {
        let mut net = Net::new();
        net.rng = igp::timer::Rng::new(seed);
        let n = 8;
        let names: Vec<String> = (0..n).map(|i| format!("e{i}")).collect();
        let ifs: Vec<&str> = names.iter().map(|s| &s[..]).collect();
        routers(&mut net, n, &ifs, " is-type level-2-only\n", if seed % 2 == 0 { P2P } else { "" });
        let mut edges = vec![];
        for b in 1..n {
            let a = net.rng.u32() as usize % b;
            edges.push((a, b));
        }
        for _ in 0..6 {
            let (a, b) = (net.rng.u32() as usize % n, net.rng.u32() as usize % n);
            if a != b && !edges.contains(&(a.min(b), a.max(b))) {
                edges.push((a.min(b), a.max(b)));
            }
        }
        for (a, b) in &edges {
            let l = wire(&mut net, (*a, &names[*b]), (*b, &names[*a]));
            net.links[l].loss = 50;
        }
        for _ in 0..10 {
            let l = net.rng.u32() as usize % edges.len();
            let up = net.links[l].up;
            let silent = net.rng.u32() % 2 == 0;
            net.set_up(l, !up, silent);
            let t = net.rng.u32() as u64 % 20_000;
            net.run(t);
            all_shows(&net);
        }
        for l in 0..edges.len() {
            net.links[l].loss = 0;
            net.set_up(l, l < n - 1 || l % 2 == 0, false);
        }
        net.run(80_000);
        net.assert_synced(2, &(0..n).collect::<Vec<_>>());
        let mut d = vec![vec![1000; n]; n];
        for (l, (a, b)) in edges.iter().enumerate() {
            if net.links[l].up {
                (d[*a][*b], d[*b][*a]) = (10, 10);
            }
        }
        for k in 0..n {
            for i in 0..n {
                for j in 0..n {
                    d[i][j] = d[i][j].min(d[i][k] + d[k][j]);
                }
            }
        }
        for i in 0..n {
            for j in (0..n).filter(|j| *j != i) {
                for p in [format!("10.0.0.{}/32", j + 1), format!("2001:db8::{}/128", j + 1)] {
                    let r = net.route(i, &p);
                    assert!(r.ends_with(&format!("[{}]", d[i][j] + 10)), "seed {seed}: r{} to {p}: {r}, not {}", i + 1, d[i][j] + 10);
                }
            }
        }
    }
}

/// Every show command, over whatever state the network is in.
fn all_shows(net: &Net) {
    const CMDS: &[&str] = &[
        "summary", "interface", "interface detail", "neighbor", "neighbor detail", "database", "database detail", "topology", "topology level-1", "topology level-2",
        "route", "route level-1", "route level-2", "route prefix-sid", "hostname", "spf-delay-ietf", "mpls ldp-sync", "interface e1", "neighbor r1", "database r2",
        "mpls-te database", "mpls-te database vertex", "mpls-te database edge", "mpls-te database subnet",
    ];
    for n in &net.nodes {
        for c in CMDS {
            let w: Vec<&str> = c.split(' ').collect();
            assert!(isis::show::show(&[&n.e], &w).is_some(), "show {c}");
            let js: Vec<&str> = w.iter().copied().chain(["json"]).collect();
            if let Some(o) = isis::show::show(&[&n.e], &js) {
                let v: Result<serde_json::Value, _> = serde_json::from_str(&o);
                assert!(v.is_ok() || o.starts_with("Invalid system id") || o.starts_with("MPLS-TE is disabled"), "show {c} json: {o}");
            }
        }
    }
}

#[test]
fn show_commands() {
    let mut net = Net::new();
    routers(&mut net, 3, &["e0", "e1"], "", P2P);
    all_shows(&net);
    let l = wire(&mut net, (0, "e1"), (1, "e0"));
    wire(&mut net, (1, "e1"), (2, "e0"));
    // While the adjacencies form.
    for _ in 0..20 {
        net.run(100);
        all_shows(&net);
    }
    net.run(10_000);
    all_shows(&net);
    let show = |net: &Net, c: &str| isis::show::show(&[&net.nodes[0].e], &c.split(' ').collect::<Vec<_>>()).unwrap();
    let up = |s: &str| s.lines().filter(|l| l.contains(" Up ")).count();
    assert_eq!(up(&show(&net, "neighbor")), 1);
    let far = |s: &str| s.lines().any(|l| l.contains("10.0.0.3/32") && l.contains("30"));
    assert!(far(&show(&net, "route")), "{}", show(&net, "route"));
    assert!(show(&net, "hostname").contains("r3"));
    net.set_up(l, false, false);
    net.run(5000);
    all_shows(&net);
    assert_eq!(up(&show(&net, "neighbor")), 0);
    assert!(!far(&show(&net, "route")), "{}", show(&net, "route"));
}

#[test]
fn srv6() {
    let loc = |i: usize, usid: bool| {
        let prefix: Prefix = format!("fc00:0:{i}::/48").parse().unwrap();
        Locator { name: "L".into(), prefix, block_len: 32, node_len: 16, func_len: 16, usid, psp: i == 3 }
    };
    let sr = " segment-routing srv6\n  locator L\n  node-msd\n   max-end-d 9\n  exit\n exit\n";
    let mut net = Net::new();
    for i in 1..=3 {
        net.router(&conf(i, "49.0001", &["eth0", "eth1"], &format!(" is-type level-1\n topology ipv6-unicast\n{sr}"), if i == 3 { P2P } else { "" }));
        net.nodes[i - 1].e.set_locator("L", Some(loc(i, i != 1)));
    }
    let two = |lan: &str| conf(2, "49.0001", &["eth0"], &format!(" is-type level-1\n topology ipv6-unicast\n{sr}"), "") + &format!("interface eth1\n ipv6 router isis 1\n{lan}exit\n");
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    let last = wire(&mut net, (1, "eth1"), (2, "eth0"));
    net.configure(1, &two(" isis network point-to-point\n"));
    net.run(30_000);
    // The locator is the router's own segment, and a prefix that others can reach.
    let fib = |net: &Net, i: usize, p: &str| net.nodes[i].fib.get(&p.parse().unwrap()).map(|a| a.group.nexthops()[0].gateway.unwrap().to_string());
    assert_eq!(fib(&net, 0, "fc00:0:3::/48"), Some("fe80::2:1".into()));
    assert_eq!(fib(&net, 2, "fc00:0:1::/48"), Some("fe80::2:2".into()));
    let sids = |net: &Net, i: usize| net.nodes[i].sids.iter().map(|(s, a)| (s.to_string(), *a)).collect::<Vec<_>>();
    let x = |g: &str, ifindex| SidAction::EndX { gateway: g.parse().unwrap(), ifindex };
    assert_eq!(sids(&net, 0), [("fc00:0:1::".into(), SidAction::End), ("fc00:0:1:feff::".into(), x("fe80::2:1", 1))]);
    assert_eq!(sids(&net, 1), [("fc00:0:2::".into(), SidAction::End), ("fc00:0:2:fdfe::".into(), x("fe80::3:1", 2)), ("fc00:0:2:fdff::".into(), x("fe80::1:1", 1))]);
    let show = |net: &Net, w: &str| isis::show::show(&[&net.nodes[0].e], &w.split(' ').collect::<Vec<_>>()).unwrap();
    let db = show(&net, "database detail");
    for w in [
        "SRv6 Locator: fc00:0:2::/48 (Metric: 0) ipv6-unicast", "SRv6 End SID Endpoint Behavior: uN, SID value: fc00:0:2::",
        "SRv6 End SID Endpoint Behavior: End, SID value: fc00:0:1::", "Behavior: uN PSP, SID value: fc00:0:3::",
        "SRv6 Lan End.X SID: fc00:0:2:fdff::, Algorithm: SPF, Weight: 0, Endpoint Behavior: uA, Flags: B:0, S:0, P:0 Neighbor-ID: 0000.0000.0001",
        "SRv6 End.X SID: fc00:0:2:fdfe::, Algorithm: SPF, Weight: 0, Endpoint Behavior: uA, Flags: B:0, S:0, P:0\n",
        "Locator Block length: 32, Locator Node length: 16, Function length: 16, Argument length: 0",
    ] {
        assert!(db.contains(w), "{w}: {db}");
    }
    let nodes = show(&net, "segment-routing srv6 node");
    assert!(nodes.contains(" 0000.0000.0003  SPF        3           3                2                 9              \n"), "{nodes}");
    // A neighbour that is gone takes its segment along; a new one gets one.
    net.set_up(last, false, false);
    net.run(10_000);
    assert_eq!((sids(&net, 1).len(), fib(&net, 0, "fc00:0:3::/48")), (2, None));
    net.set_up(last, true, false);
    net.run(20_000);
    assert_eq!((sids(&net, 1).len(), fib(&net, 0, "fc00:0:3::/48").is_some()), (3, true));
    // Another locator, then none.
    let mut l = loc(7, true);
    l.name = "L".into();
    net.nodes[1].e.set_locator("L", Some(l));
    net.run(10_000);
    assert_eq!(sids(&net, 1)[1].0, "fc00:0:7:fdfe::");
    assert_eq!((fib(&net, 0, "fc00:0:2::/48"), fib(&net, 0, "fc00:0:7::/48").is_some()), (None, true));
    net.nodes[1].e.set_locator("L", None);
    net.run(10_000);
    assert_eq!((sids(&net, 1).len(), fib(&net, 0, "fc00:0:7::/48")), (0, None));
    assert!(!show(&net, "database detail").contains("fc00:0:7:"));
}

/// Links to other systems (RFC 9346). R1 (level 1) - R2 (both) - R3 (level 2) - R4 (both) -
/// R5 (level 1); R1 has a link to AS 65001.
#[test]
fn links_to_other_systems() {
    let mut net = Net::new();
    let out = " link-params\n  max-bw 1.25e+09\n  neighbor 192.0.2.9 as 65001\n exit-link-params\n";
    let level = ["level-1", "level-1-2", "level-2-only", "level-1-2", "level-1"];
    let first = |scope: &str| conf(1, "49.0001", &["lo", "eth0"], &format!(" is-type level-1\n mpls-te on\n mpls-te export\n mpls-te router-address 10.0.0.1\n{scope}"), "")
        + &format!("interface eth9\n ip router isis 1\n isis metric 7\n{out}exit\n");
    for i in 1..=5 {
        let area = if i > 3 { "49.0002" } else { "49.0001" };
        let c = if i == 1 { first("") } else { conf(i, area, &["lo", "eth0", "eth1"], &format!(" is-type {}\n", level[i - 1]), "") };
        let r = net.router(&c);
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32")]);
    }
    net.nodes[0].e.set_ted_wanted(true);
    net.iface(0, "eth9", &["192.0.2.1/24"]);
    for i in 0..4 {
        wire(&mut net, (i, if i == 0 { "eth0" } else { "eth1" }), (i + 1, "eth0"));
    }
    net.run(60_000);
    let seen = |net: &Net, i: usize| -> Vec<String> {
        let s = isis::show::show(&[&net.nodes[i].e], &["database", "detail"]).unwrap();
        s.lines().filter(|l| l.contains("Inter-AS Reach")).map(|l| l.trim().to_string()).collect()
    };
    // Not without having been asked for.
    assert!((0..5).all(|i| seen(&net, i).is_empty()));
    let entry = |s: u8, d: u8| format!("Inter-AS Reachability: 10.0.0.1 (Metric: 7) S:{s}, D:{d}");
    // For the area only.
    net.configure(0, &first(" mpls-te inter-as level-1\n"));
    net.run(60_000);
    assert_eq!((0..5).map(|i| seen(&net, i)).collect::<Vec<_>>(), [vec![entry(0, 0)], vec![entry(0, 0)], vec![], vec![], vec![]]);
    let all = isis::show::show(&[&net.nodes[1].e], &["database", "detail"]).unwrap();
    assert!(all.contains("Remote AS number: 65001") && all.contains("192.0.2.9"), "{all}");
    // It is in the database for others, with the router over there.
    let t = net.nodes[0].teds[&1].clone().unwrap();
    let (k, l) = t.links.iter().find(|l| l.1.remote_as.is_some()).unwrap();
    assert_eq!((k.to.to_string(), k.local, l.metric, l.remote_as), ("192.0.2.9".into(), Some("192.0.2.1".parse().unwrap()), 7, Some((65001, "192.0.2.9".parse().unwrap()))));
    // For the whole domain: up to level 2 and down again, but not back.
    net.configure(0, &first(" mpls-te inter-as level-1-2\n"));
    net.run(90_000);
    let both = vec![entry(1, 0), entry(1, 0)];
    assert_eq!((0..5).map(|i| seen(&net, i)).collect::<Vec<_>>(), [vec![entry(1, 0)], both, vec![entry(1, 0)], vec![entry(1, 1), entry(1, 0)], vec![entry(1, 1)]]);
    // Gone everywhere.
    net.configure(0, &first(""));
    net.run(90_000);
    assert!((0..5).all(|i| seen(&net, i).is_empty()));
}

/// Everybody who may know has the same, except for which router it is itself.
#[test]
fn traffic_engineering_database() {
    let params = " link-params\n  metric 77\n  max-bw 1.25e+09\n  delay 100 min 90 max 110\n  admin-grp 0x10\n exit-link-params\n";
    let more = |i: usize, how: &str| format!(" is-type level-2-only\n metric-style wide\n mpls-te on\n mpls-te router-address 10.0.0.{i}\n segment-routing on\n segment-routing prefix 10.0.0.{i}/32 index {i}\n{how}");
    let mut net = Net::new();
    for i in 1..=3 {
        let how = [" mpls-te export\n", " distribute link-state\n", ""][i - 1];
        let r = net.router(&conf(i, "49.0001", &["lo", "eth0", "eth1"], &more(i, how), &(if i == 3 { P2P } else { "" }.to_string() + params)));
        net.iface(r, "lo", &[&format!("10.0.0.{i}/32")]);
        net.nodes[r].e.set_ted_wanted(true);
    }
    let two = conf(2, "49.0001", &["lo", "eth0"], &more(2, " distribute link-state\n"), params) + &format!("interface eth1\n ip router isis 1\n{P2P}{params}exit\n");
    net.configure(1, &two);
    wire(&mut net, (0, "eth0"), (1, "eth0"));
    let last = wire(&mut net, (1, "eth1"), (2, "eth0"));
    net.run(30_000);
    let ted = |net: &Net, i: usize| net.nodes[i].teds[&2].clone();
    let id = |n: u8, circuit| ted_api::NodeId::Isis { system: [0, 0, 0, 0, 0, n], circuit };
    assert_eq!((ted(&net, 2), net.nodes[0].teds[&1].clone()), (None, None));
    let (a, mut b) = (ted(&net, 0).unwrap(), ted(&net, 1).unwrap());
    assert_eq!((a.local(), b.local()), (Some(id(1, 0)), Some(id(2, 0))));
    b.nodes.get_mut(&id(2, 0)).unwrap().local = false;
    b.nodes.get_mut(&id(1, 0)).unwrap().local = true;
    assert_eq!(a, b);
    assert_eq!(a.nodes.keys().filter(|n| n.is_network()).count(), 1);
    let (k, l) = a.links_from(id(3, 0)).next().unwrap();
    assert_eq!((k.to, k.local, k.remote), (id(2, 0), Some("10.2.3.3".parse().unwrap()), Some("10.2.3.2".parse().unwrap())));
    assert_eq!((l.metric, l.te_metric, l.admin_group, l.max_bandwidth.unwrap().bytes()), (10, Some(77), Some(16), 1.25e9));
    assert_eq!(l.delay, Some(ted_api::Delay { average: 100, range: Some((90, 110)) }));
    assert_eq!((l.adj_sids.len(), l.adj_sids[0].to), (1, None));
    // On the LAN the segment says where it leads.
    let lan = a.links_from(id(1, 0)).next().unwrap().1;
    assert_eq!(lan.adj_sids[0].to, Some(id(2, 0)));
    let r = &a.prefixes[&ted_api::PrefixKey { node: id(3, 0), prefix: "10.0.0.3/32".parse().unwrap() }];
    assert_eq!((r.node, r.sids[0].sid), (true, ted_api::Sid::Index(3)));
    assert_eq!((a.nodes[&id(3, 0)].router_v4, a.nodes[&id(3, 0)].label(3)), (Some("10.0.0.3".parse().unwrap()), Some(16003)));

    let show = |net: &Net, w: &str| isis::show::show(&[&net.nodes[0].e], &w.split(' ').collect::<Vec<_>>()).unwrap();
    let db = show(&net, "mpls-te database");
    assert!(db.contains("Total: 3 Vertices, 4 Edges, 7 Subnets") && db.contains("  Vertex (2): r2\tRouter Id: 10.0.0.2\tOrigin: ISIS_L2\tStatus: Sync\n\t2 Outgoing Edges, 2 Incoming Edges, 3 Subnets\n"), "{db}");
    assert!(show(&net, "mpls-te database edge 10.2.3.3 detail").contains("    Min/Max Link Delay: 90/110 (micro-sec)\n    IPv4 Adjacency-SID: "));
    assert_eq!(show(&net, "mpls-te database subnet 10.2.3.0/24").lines().nth(1), Some("  Subnet: 10.2.3.2/24\tAdv. Vertex: 0000.0000.0002\tMetric: 10\tStatus: Sync"));
    let v: serde_json::Value = serde_json::from_str(&show(&net, "mpls-te database vertex r3 json")).unwrap();
    assert_eq!((&v["vertex-id"], &v["segment-routing"]["srgb-lower"]), (&3.into(), &16000.into()));
    assert!(show(&net, "mpls-te interface eth0").contains("    Administrative Group: 0x10\n"));
    assert_eq!(show(&net, "mpls-te router"), "Area 1:\n  MPLS-TE IPv4 Router-Address: 10.0.0.1\n");
    net.set_up(last, false, false);
    net.run(10_000);
    assert_eq!(ted(&net, 0).unwrap().links_from(id(2, 0)).count(), 1);
    net.configure(0, &conf(1, "49.0001", &["lo", "eth0"], &more(1, ""), ""));
    net.run(1000);
    assert_eq!(ted(&net, 0), None);
}
