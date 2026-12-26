//! Networks of simulated routers, both versions.
pub mod common;
use common::Net;
use ospf::engine::{IfState, NbrState::*};
use rib_api::Proto;
use std::collections::BTreeSet;

/// Configuration for either version. Interfaces are given as `name:area[:extra;extra]`.
fn conf(v3: bool, router: &str, ifs: &[&str]) -> String {
    let (pre, head) = if v3 { ("ipv6 ospf6", "router ospf6") } else { ("ip ospf", "router ospf") };
    let mut s = String::new();
    for i in ifs {
        let mut p = i.splitn(3, ':');
        s += &format!("interface {}\n {pre} area {}\n", p.next().unwrap(), p.next().unwrap());
        for x in p.next().unwrap_or("").split(';').filter(|x| !x.is_empty()) {
            s += &format!(" {pre} {x}\n");
        }
    }
    s + head + "\n" + &router.replace(';', "\n") + "\n"
}

/// Address of router `i` (from 1) on network `n`.
fn a(v3: bool, n: usize, i: usize) -> String {
    if v3 { format!("2001:db8:{n:x}::{i}/64") } else { format!("10.0.{n}.{i}/24") }
}
fn net(v3: bool, n: usize) -> String {
    if v3 { format!("2001:db8:{n:x}::/64") } else { format!("10.0.{n}.0/24") }
}
pub fn lo(v3: bool, i: usize) -> String {
    if v3 { format!("2001:db8:ffff::{i}/128") } else { format!("{i}.{i}.{i}.{i}/32") }
}
fn ip(s: &str) -> &str {
    s.split('/').next().unwrap()
}
pub fn both(f: impl Fn(bool)) {
    for v3 in [false, true] {
        println!("version {}", if v3 { 3 } else { 2 });
        f(v3);
    }
}

/// `r1 - r2 - ... `, each link of cost 10, loopbacks in the area of the left link.
pub fn chain(v3: bool, routers: &[(&str, &[&str])]) -> Net {
    let mut n = Net::new(v3);
    for (i, (r, ifs)) in routers.iter().enumerate() {
        n.router(&conf(v3, r, ifs));
        n.iface(i, "lo", &[&lo(v3, i + 1)]);
    }
    for i in 1..routers.len() {
        n.link(&[(i - 1, "right", &a(v3, i, i)), (i, "left", &a(v3, i, i + 1))]);
    }
    n
}

pub fn all_reach(n: &Net, v3: bool) {
    for i in 0..n.nodes.len() {
        for j in 0..n.nodes.len() {
            assert_eq!(n.deliver_to(i, ip(&lo(v3, j + 1))), BTreeSet::from([j]));
        }
    }
}

#[test]
fn lan_election() {
    both(|v3| {
        let mut n = Net::new(v3);
        for i in 0..4 {
            let prio = ["eth:0:priority 5", "eth:0", "eth:0", "eth:0:priority 0"][i];
            n.router(&conf(v3, "", &["lo:0", prio]));
            n.iface(i, "lo", &[&lo(v3, i + 1)]);
        }
        let ends: Vec<String> = (0..4).map(|i| a(v3, 1, i + 1)).collect();
        n.link(&ends.iter().enumerate().map(|(i, x)| (i, "eth", x.as_str())).collect::<Vec<_>>());
        n.run(100_000);
        let state = |n: &Net, i: usize| n.nodes[i].e.ifs.values().find(|f| f.name == "eth").unwrap().state;
        assert_eq!([0, 1, 2, 3].map(|i| state(&n, i)), [IfState::Dr, IfState::DrOther, IfState::Backup, IfState::DrOther]);
        assert_eq!(n.state(1).iter().filter(|s| s.1 == Full).count(), 2);
        assert_eq!(n.state(1).iter().filter(|s| s.1 == TwoWay).count(), 1);
        n.check_sync();
        all_reach(&n, v3);
        // The DR vanishes without a word.
        n.links[0].ends.remove(0);
        n.run(60_000);
        assert_eq!([1, 2, 3].map(|i| state(&n, i)), [IfState::Backup, IfState::Dr, IfState::DrOther]);
        assert!(n.metric(1, &lo(v3, 1)).is_none());
        assert_eq!(n.deliver_to(1, ip(&lo(v3, 4))), BTreeSet::from([3]));
    });
}

#[test]
fn point_to_point_and_failure() {
    both(|v3| {
        // A square.
        let p = "network point-to-point";
        let mut n = Net::new(v3);
        for i in 0..4 {
            let left = format!("left:0:{p}");
            n.router(&conf(v3, "", &["lo:0", &format!("right:0:{p}"), &left]));
            n.iface(i, "lo", &[&lo(v3, i + 1)]);
        }
        let mut l = vec![];
        for i in 0..4 {
            let j = (i + 1) % 4;
            l.push(n.link(&[(i, "right", &a(v3, i + 1, i + 1)), (j, "left", &a(v3, i + 1, j + 1))]));
        }
        n.run(30_000);
        n.check_sync();
        all_reach(&n, v3);
        // Two ways to the opposite corner.
        let nh = |n: &Net, i: usize, j| n.nodes[i].fib[&lo(v3, j).parse().unwrap()].group.nexthops().len();
        assert_eq!(nh(&n, 0, 3), 2);
        assert_eq!(n.metric(0, &lo(v3, 3)), Some(2));
        n.set_up(l[0], false, false);
        n.run(6_000);
        assert_eq!(n.metric(0, &lo(v3, 2)), Some(3));
        n.check_sync();
        all_reach(&n, v3);
        n.set_up(l[0], true, false);
        n.run(20_000);
        assert_eq!(nh(&n, 0, 3), 2);
        n.check_sync();
    });
}

#[test]
fn three_areas() {
    both(|v3| {
        let mut n = chain(v3, &[
            ("", &["lo:1", "right:1"]),
            ("", &["lo:1", "left:1", "right:0"]),
            (if v3 { "area 2 range 2001:db8:3::/48" } else { "area 2 range 10.0.3.0/24 cost 77" }, &["lo:0", "left:0", "right:2"]),
            ("", &["lo:2", "left:2"]),
        ]);
        n.run(100_000);
        n.check_sync();
        all_reach(&n, v3);
        assert_eq!(n.metric(0, &lo(v3, 4)), Some(3));
        assert_eq!(n.nodes[0].e.routes.table[&lo(v3, 4).parse().unwrap()].kind, ospf::spf::Kind::Inter);
        if v3 {
            // Condensed.
            assert_eq!(n.metric(0, "2001:db8:3::/48"), Some(3));
            assert_eq!(n.metric(0, &net(v3, 3)), None);
        } else {
            assert_eq!(n.metric(0, &net(v3, 3)), Some(79));
        }
        // An area cut off from the backbone.
        n.set_up(1, false, false);
        n.run(50_000);
        assert_eq!(n.metric(0, &lo(v3, 4)), None);
        assert_eq!(n.metric(0, &lo(v3, 2)), Some(1));
    });
}

#[test]
fn stub_and_nssa() {
    both(|v3| {
        // r1 in NSSA 1, r4 in totally stubby 2.
        let ext = |i| if v3 { format!("2001:db8:e{i}::/48") } else { format!("192.168.{i}.0/24") };
        let mut n = chain(v3, &[
            ("redistribute static metric 7;area 1 nssa", &["lo:1", "right:1"]),
            ("area 1 nssa", &["lo:0", "left:1", "right:0"]),
            ("redistribute static metric-type 1;area 2 stub no-summary", &["lo:0", "left:0", "right:2"]),
            ("area 2 stub no-summary", &["lo:2", "left:2"]),
        ]);
        n.redist(0, Proto::Static, &ext(1), None);
        n.redist(2, Proto::Static, &ext(3), None);
        n.run(100_000);
        n.check_sync();
        // Type 7, translated by r2.
        assert_eq!(n.metric(1, &ext(1)), Some(7));
        assert_eq!(n.metric(2, &ext(1)), Some(7));
        // Type 1 adds up.
        assert_eq!(n.metric(1, &ext(3)), Some(21));
        // Not into the NSSA and not into the stub.
        assert_eq!(n.metric(0, &ext(3)), None);
        assert_eq!(n.metric(3, &ext(3)), None);
        assert_eq!(n.metric(3, &lo(v3, 1)), None);
        let d = if v3 { "::/0" } else { "0.0.0.0/0" };
        assert_eq!(n.metric(3, d), Some(2));
        assert_eq!(n.deliver_to(3, ip(&lo(v3, 1))), BTreeSet::from([0]));
        n.unredist(0, Proto::Static, &ext(1));
        n.run(10_000);
        assert_eq!(n.metric(2, &ext(1)), None);
    });
}

#[test]
fn external_and_default() {
    both(|v3| {
        let mut n = chain(v3, &[
            ("redistribute bgp route-map M;default-information originate always metric 3", &["lo:0", "right:0"]),
            ("", &["lo:0", "left:0", "right:5"]),
            ("", &["lo:5", "left:5"]),
        ]);
        let (x, y) = if v3 { ("2001:db8:aa::/48", "2001:db8:bb::/48") } else { ("172.16.0.0/16", "172.17.0.0/16") };
        let f = if v3 { "ipv6" } else { "ip" };
        let c = n.nodes[0].conf.clone();
        n.configure(0, &format!("{c}\nexit\n{f} prefix-list P permit {x}\nroute-map M permit 10\n match {f} address prefix-list P\n set metric 44\n set tag 9\n"));
        n.redist(0, Proto::Bgp, x, None);
        n.redist(0, Proto::Bgp, y, None);
        n.run(100_000);
        n.check_sync();
        // The area border router told area 5 where the boundary router is.
        assert_eq!(n.metric(2, x), Some(44));
        assert_eq!(n.nodes[2].fib[&x.parse().unwrap()].tag, 9);
        assert_eq!(n.metric(2, y), None);
        assert_eq!(n.metric(2, if v3 { "::/0" } else { "0.0.0.0/0" }), Some(3));
        // Many at once, then gone.
        n.configure(0, &conf(v3, "redistribute bgp", &["lo:0", "right:0"]));
        let p = |i: usize| if v3 { format!("2001:db9:{i:x}::/48") } else { format!("172.{}.{}.0/24", 20 + i / 256, i % 256) };
        for i in 0..2000 {
            n.redist(0, Proto::Bgp, &p(i), None);
        }
        n.run(20_000);
        assert_eq!(n.metric(2, &p(1999)), Some(20));
        n.check_sync();
        for i in 0..2000 {
            n.unredist(0, Proto::Bgp, &p(i));
        }
        n.run(20_000);
        assert_eq!(n.metric(2, &p(5)), None);
        assert!(n.nodes[2].e.as_db.0.len() <= 2, "left over: {}", n.nodes[2].e.as_db.0.len());
    });
}

#[test]
fn virtual_link() {
    let mut n = chain(false, &[
        ("", &["lo:0", "right:0"]),
        ("area 1 virtual-link 3.3.3.3", &["lo:0", "left:0", "right:1"]),
        ("area 1 virtual-link 2.2.2.2", &["lo:1", "left:1", "right:2"]),
        ("", &["lo:2", "left:2"]),
    ]);
    n.run(200_000);
    assert!(n.state(1).contains(&(0x03030303, Full)));
    assert_eq!(n.state(2).iter().filter(|s| **s == (0x02020202, Full)).count(), 2);
    all_reach(&n, false);
    n.check_sync();
}

#[test]
fn authentication() {
    let keys = "key chain K\n key 1\n  key-string sesame\n  cryptographic-algorithm hmac-sha-256\n";
    for (v3, extra) in [
        (false, "authentication;authentication-key secret"),
        (false, "authentication message-digest;message-digest-key 3 md5 secret"),
        (false, "authentication key-chain K"),
        (true, "authentication keychain K"),
        (true, "authentication key-id 5 hash-algo hmac-sha-1 key secret"),
        (true, "authentication key-id 5 hash-algo md5 key secret"),
    ] {
        let i = ["lo:0".to_string(), format!("right:0:{extra}"), format!("left:0:{extra}")];
        let i: Vec<&str> = i.iter().map(|s| s.as_str()).collect();
        let mut n = chain(v3, &[("", &i), ("", &i)]);
        for r in 0..2 {
            let c = format!("{keys}{}", conf(v3, "", &i));
            n.configure(r, &c);
        }
        n.run(100_000);
        assert_eq!(n.state(0), [(0x02020202, Full)], "{extra}");
        let c = format!("{keys}{}", conf(v3, "", &i)).replace("secret", "wrong").replace("sesame", "wrong");
        n.configure(1, &c);
        n.run(100_000);
        assert_eq!(n.state(0), [], "{extra}");
    }
}

/// They follow the clock, however much is said: another process that knows nothing of them is
/// heard at once.
#[test]
fn sequence_numbers_of_packets() {
    for (v3, extra) in [(false, "authentication message-digest;message-digest-key 3 md5 secret"), (true, "authentication key-id 5 hash-algo hmac-sha-1 key secret")] {
        let i = ["lo:0".to_string(), format!("right:0:{extra};hello-interval 1"), format!("left:0:{extra};hello-interval 1")];
        let i: Vec<&str> = i.iter().map(|s| s.as_str()).collect();
        let mut n = chain(v3, &[("", &i), ("", &i), ("", &i)]);
        let (mut last, mut count) = (0, 0);
        let step = if n.replacing { 20 } else { 1 };
        for _ in 0..100_000 / step {
            n.run(step);
            let s = n.nodes[1].e.crypt_seq;
            assert!(s >= last);
            count += (s > last) as u32;
            last = s;
        }
        assert_eq!(n.state(1).iter().filter(|x| x.1 == Full).count(), 2);
        // A successor begins with numbers that the old one would not have used for a while.
        let ahead = if n.replacing { 30_000 } else { 0 };
        let unix = 1_700_000_000_000 + n.now + ahead;
        assert!(last <= if v3 { unix * 1000 } else { unix / 1000 } && count > 50, "{last} {count}");
        n.nodes[1].e = ospf::engine::Engine::new(v3, rib_api::VrfId::DEFAULT, n.now, 1_700_000_000_000, 5);
        n.nodes[1].e.set_auto_rid(0x02020202);
        n.nodes[1].fib.clear();
        let c = n.nodes[1].conf.clone();
        n.configure(1, &c);
        for l in n.nodes[1].links.clone().into_values() {
            n.set_info(1, l);
        }
        let changes = |n: &Net| n.nodes[0].e.ifs.values().flat_map(|f| f.nbrs.values().map(|x| x.changes)).sum::<u32>();
        let before = changes(&n);
        n.run(1100 + ahead);
        assert!(changes(&n) > before);
    }
}

/// Routes that are the same go to the RIB again if they are to be used in another way.
#[test]
fn distance_and_number_of_ways() {
    both(|v3| {
        let mut n = chain(v3, &[("", &["lo:0", "right:0", "b:0"]), ("", &["lo:0", "left:0", "a:0"])]);
        n.link(&[(0, "b", &a(v3, 2, 1)), (1, "a", &a(v3, 2, 2))]);
        n.run(100_000);
        let route = |n: &Net| {
            let r = &n.nodes[0].fib[&lo(v3, 2).parse().unwrap()];
            (r.distance, r.group.nexthops().len())
        };
        assert_eq!(route(&n), (110, 2));
        for (line, want) in [("distance 77", (77, 2)), ("maximum-paths 1", (110, 1)), ("", (110, 2))] {
            n.configure(0, &conf(v3, line, &["lo:0", "right:0", "b:0"]));
            n.run(20_000);
            assert_eq!(route(&n), want, "{line}");
        }
    });
}

#[test]
fn non_broadcast() {
    // Unicast only, and a hub with spokes.
    let hub = |k: &str| conf(false, "neighbor 10.0.1.2;neighbor 10.0.1.3", &["lo:0", &format!("eth:0:{k};priority 9")]);
    let spoke = |k: &str| conf(false, "neighbor 10.0.1.1 priority 9", &["lo:0", &format!("eth:0:{k};priority 0")]);
    for k in ["network non-broadcast", "network point-to-multipoint non-broadcast", "network point-to-multipoint"] {
        let mut n = Net::new(false);
        for i in 0..3 {
            n.router(&if i == 0 { hub(k) } else { spoke(k) });
            n.iface(i, "lo", &[&lo(false, i + 1)]);
        }
        n.link(&[(0, "eth", "10.0.1.1/24"), (1, "eth", "10.0.1.2/24"), (2, "eth", "10.0.1.3/24")]);
        n.run(150_000);
        n.check_sync();
        assert_eq!(n.state(0).iter().filter(|s| s.1 == Full).count(), 2, "{k}");
        all_reach(&n, false);
    }
}

#[test]
fn unnumbered() {
    let mut n = Net::new(false);
    for i in 0..3 {
        n.router(&conf(false, "", &["lo:0", "a:0:network point-to-point", "b:0:network point-to-point"]));
        n.iface(i, "lo", &[&lo(false, i + 1)]);
    }
    n.link(&[(0, "a", "1.1.1.1/32"), (1, "a", "2.2.2.2/32")]);
    n.link(&[(1, "b", "2.2.2.2/32"), (2, "b", "3.3.3.3/32")]);
    n.link(&[(0, "b", "1.1.1.1/32"), (2, "a", "3.3.3.3/32")]);
    n.run(60_000);
    n.check_sync();
    all_reach(&n, false);
    assert_eq!(n.metric(0, "2.2.2.2/32"), Some(1));
}

#[test]
fn restart_with_old_lsas_about() {
    both(|v3| {
        let mut n = chain(v3, &[("", &["lo:0", "right:0"]), ("", &["lo:0", "left:0", "right:0"]), ("", &["lo:0", "left:0"])]);
        n.run(100_000);
        let seq = |n: &Net| n.nodes[2].e.areas[&0].db.0.iter().find(|(k, _)| k.adv == 0x01010101).unwrap().1.hdr().seq();
        let before = seq(&n);
        // r1 comes back without memory, its old LSAs are still at r3.
        let old = std::mem::replace(&mut n.nodes[0].e, ospf::engine::Engine::new(v3, rib_api::VrfId::DEFAULT, n.now, 1_700_000_000_000, 5));
        drop(old);
        n.nodes[0].e.set_auto_rid(0x01010101);
        n.nodes[0].fib.clear();
        let c = n.nodes[0].conf.clone();
        n.configure(0, &c);
        for l in n.nodes[0].links.clone().into_values() {
            n.set_info(0, l);
        }
        n.run(100_000);
        assert!(seq(&n) > before);
        n.check_sync();
        all_reach(&n, v3);
    });
}

#[test]
fn aging_and_refresh() {
    both(|v3| {
        let mut n = chain(v3, &[("", &["lo:0", "right:0"]), ("", &["lo:0", "left:0", "right:0"]), ("", &["lo:0", "left:0"])]);
        // A new instance goes out at once, also if nothing else happens.
        let seq = |n: &Net, i: usize| n.nodes[i].e.areas[&0].db.0.iter().filter(|(k, _)| k.adv == 0x01010101).map(|(_, l)| l.hdr().seq()).collect::<Vec<_>>();
        let mut new = 0;
        n.run(100_000);
        let step = if n.replacing { 10_000 } else { 100 };
        for _ in 0..4 * 3600 * 1000 / step {
            let before = seq(&n, 0);
            n.run(step);
            if seq(&n, 0) != before {
                n.run(5);
                assert!(seq(&n, 0) == seq(&n, 1) && seq(&n, 0) == seq(&n, 2));
                new += 1;
            }
        }
        assert!(new > 7, "{new}");
        all_reach(&n, v3);
        n.check_sync();
        let age = n.nodes[1].e.areas[&0].db.0.values().map(|l| l.age(n.now)).max().unwrap();
        assert!(age <= 1810, "{age}");
        assert!(n.nodes[1].e.stats.spf_runs < 20);
        // Silence: the other side's LSAs do not live longer than an hour.
        n.set_up(0, false, true);
        n.run(3700 * 1000);
        assert!(!n.nodes[1].e.areas[&0].db.0.keys().any(|k| k.adv == 0x01010101));
    });
}

#[test]
fn sequence_wrap() {
    let mut n = chain(false, &[("", &["lo:0", "right:0"]), ("", &["lo:0", "left:0"])]);
    n.run(60_000);
    let k = (ospf::lsa::Scope::Area(0), ospf::lsa::LsaKey { kind: 1, id: 0x01010101, adv: 0x01010101 });
    let l = n.nodes[0].e.lsa(&k).unwrap().clone();
    let last = ospf::lsa::build(false, k.1, 2, ospf::lsa::MAX_SEQ, 0, l.body());
    n.nodes[0].e.install(k, last, true);
    n.nodes[0].e.flood(k, None);
    n.run(5_000);
    // Something changes, and there is no number left.
    let c = conf(false, "", &["lo:0:cost 9", "right:0"]);
    n.configure(0, &c);
    n.run(30_000);
    assert_eq!(n.metric(1, "1.1.1.1/32"), Some(10));
    assert!(n.nodes[1].e.lsa(&k).unwrap().hdr().seq() < 0);
    n.check_sync();
}

#[test]
fn lossy_random_networks() {
    both(|v3| {
        // Fewer with other engines all the time, which takes longer.
        for seed in 1..if Net::new(v3).replacing { 10 } else { 40u64 } {
            let mut r = igp::timer::Rng::new(seed);
            let count = 9;
            let mut n = Net::new(v3);
            n.pausing = n.replacing;
            // Cost by interface number; everything in the backbone.
            let ifs: Vec<String> = (0..12).map(|i| format!("e{i}:0:cost {}{}", 1 + r.u32() % 20, if i % 2 == 0 { ";network point-to-point" } else { "" })).collect();
            let mut ifs: Vec<&str> = ifs.iter().map(|s| s.as_str()).collect();
            ifs.push("lo:0");
            for i in 0..count {
                n.router(&conf(v3, "", &ifs));
                n.iface(i, "lo", &[&lo(v3, i + 1)]);
            }
            let mut used = vec![[0usize; 2]; count];
            let mut nets = vec![];
            for k in 0..15 {
                let lan = k % 2;
                let members = if lan == 1 { 2 + r.u32() as usize % 3 } else { 2 };
                let mut m: BTreeSet<usize> = BTreeSet::new();
                if k > 0 && k < count {
                    m.insert(k);
                    m.insert(r.u32() as usize % k);
                }
                while m.len() < members {
                    m.insert(r.u32() as usize % count);
                }
                if m.iter().any(|i| used[*i][lan] >= 6) {
                    continue;
                }
                let e: Vec<(usize, String, String)> = m
                    .iter()
                    .map(|i| {
                        used[*i][lan] += 1;
                        (*i, format!("e{}", (used[*i][lan] - 1) * 2 + lan), a(v3, k + 1, i + 1))
                    })
                    .collect();
                let l = n.link(&e.iter().map(|x| (x.0, x.1.as_str(), x.2.as_str())).collect::<Vec<_>>());
                n.links[l].loss = 150;
                nets.push(l);
            }
            n.run(300_000);
            for round in 0..6 {
                let l = nets[r.u32() as usize % nets.len()];
                let up = n.links[l].up;
                n.set_up(l, !up, round % 2 == 0 && up);
                if !up {
                    n.set_up(l, true, false);
                }
                n.run(r.u32() as u64 % 60_000);
            }
            n.links.iter_mut().for_each(|l| l.loss = 0);
            n.run(200_000);
            n.check_sync();
            verify(&n, v3, count);
        }
    });
}

/// Two areas: a LAN with four routers, one of which also leads to a chain, and
/// external routes from two of them.
fn restartable(v3: bool, helper: &str) -> Net {
    let mut n = Net::new(v3);
    let r = format!("{}graceful-restart;graceful-restart helper enable{helper}", if v3 { "" } else { "capability opaque;" });
    for i in 0..6 {
        let ifs: &[&str] = match i {
            0 => &["lo:0", "eth:0:priority 9", "right:1:network point-to-point"],
            1..=3 => &["lo:0", "eth:0"],
            4 => &["lo:1", "left:1:network point-to-point", "right:1"],
            _ => &["lo:1", "left:1"],
        };
        n.router(&conf(v3, &format!("{r}{}", if i % 3 == 2 { ";redistribute static" } else { "" }), ifs));
        n.iface(i, "lo", &[&lo(v3, i + 1)]);
        if i % 3 == 2 {
            for k in 0..3 {
                n.redist(i, Proto::Static, &net(v3, 100 + i * 10 + k), None);
            }
        }
    }
    let ends: Vec<String> = (0..4).map(|i| a(v3, 1, i + 1)).collect();
    n.link(&ends.iter().enumerate().map(|(i, x)| (i, "eth", x.as_str())).collect::<Vec<_>>());
    n.link(&[(0, "right", &a(v3, 2, 1)), (4, "left", &a(v3, 2, 5))]);
    n.link(&[(4, "right", &a(v3, 3, 5)), (5, "left", &a(v3, 3, 6))]);
    n.run(100_000);
    n
}

#[test]
fn graceful_restart_keeps_all_routes() {
    both(|v3| {
        let mut n = restartable(v3, "");
        let fibs = |n: &Net| n.nodes.iter().map(|x| x.fib.clone()).collect::<Vec<_>>();
        let before = fibs(&n);
        for planned in [true, false] {
            for i in 0..6 {
                let roles = |n: &Net| n.nodes.iter().map(|x| x.e.ifs.values().map(|f| f.state).collect::<Vec<_>>()).collect::<Vec<_>>();
                let was = roles(&n);
                n.restart(i, planned, 3000);
                let mut took = 0;
                while n.nodes[i].e.restarting {
                    n.run(500);
                    took += 500;
                    assert_eq!(fibs(&n), before, "r{} after {took} ms", i + 1);
                    if took == 5000 {
                        assert!(n.nodes.iter().any(|x| x.e.ifs.values().any(|f| f.nbrs.values().any(|y| y.helper.is_some()))));
                    }
                }
                // On a LAN whoever is not the designated router waits first.
                assert!(took < if planned { 60_000 } else { 70_000 }, "{took}");
                for _ in 0..80 {
                    n.run(500);
                    assert_eq!(fibs(&n), before, "after the restart of r{}", i + 1);
                }
                assert!(n.nodes[i].stale.is_empty());
                assert_eq!(n.nodes[i].fib, before[i]);
                assert!(n.nodes.iter().all(|x| x.e.ifs.values().all(|f| f.nbrs.values().all(|y| y.helper.is_none()))));
                n.check_sync();
                if i == 0 {
                    assert_eq!(roles(&n)[0], was[0], "the designated router stays");
                }
            }
        }
    });
}

#[test]
fn graceful_restart_ends_when_the_topology_changes() {
    both(|v3| {
        let mut n = restartable(v3, "");
        n.restart(0, true, 3000);
        n.run(1000);
        let helping = |n: &Net| n.nodes.iter().flat_map(|x| x.e.ifs.values()).flat_map(|f| f.nbrs.values()).filter(|y| y.helper.is_some()).count();
        assert_eq!(helping(&n), 4);
        // Behind r5, in area 1.
        n.unredist(5, Proto::Static, &net(v3, 150));
        n.run(8000);
        assert_eq!(helping(&n), 0);
        assert_eq!(n.nodes[4].e.last_helped, Some("Topology Change"));
        n.run(150_000);
        assert!(!n.nodes[0].e.restarting);
        n.check_sync();
        all_reach(&n, v3);
        assert_eq!(n.metric(0, &net(v3, 150)), None);
        assert!(n.metric(0, &net(v3, 151)).is_some());

        // Without strict checking they go on.
        let less = if v3 { ";graceful-restart helper lsa-check-disable" } else { ";no graceful-restart helper strict-lsa-checking" };
        let mut n = restartable(v3, less);
        n.restart(0, true, 3000);
        n.run(1000);
        n.unredist(5, Proto::Static, &net(v3, 150));
        n.run(150_000);
        assert_eq!(n.nodes[4].e.last_helped, Some("Successful graceful restart"));
        n.check_sync();
        assert_eq!(n.metric(0, &net(v3, 150)), None);
    });
}

#[test]
fn a_router_that_does_not_come_back() {
    both(|v3| {
        let mut n = restartable(v3, ";graceful-restart helper supported-grace-time 30");
        let e = &mut n.nodes[4].e;
        e.now = n.now;
        e.prepare_restart();
        e.stop();
        n.run(100);
        assert_eq!(n.nodes[5].e.ifs.values().flat_map(|f| f.nbrs.values()).filter_map(|y| y.helper).map(|h| (h.period, h.actual)).collect::<Vec<_>>(), [(120, 30)]);
        n.links[1].up = false;
        n.links[2].up = false;
        n.run(25_000);
        assert!(n.metric(5, &lo(v3, 1)).is_some());
        n.run(20_000);
        assert_eq!(n.metric(5, &lo(v3, 1)), None);
        assert_eq!(n.metric(1, &lo(v3, 6)), None);
        assert_eq!(n.nodes[5].e.last_helped, Some("Grace timer expiry"));
    });
}

#[test]
fn restart_without_help() {
    both(|v3| {
        // Nobody helps, so that the neighbours start afresh and so must we.
        let mut n = restartable(v3, ";no graceful-restart helper enable");
        n.restart(4, false, 45_000);
        n.run(100_000);
        assert!(!n.nodes[4].e.restarting);
        n.check_sync();
        all_reach(&n, v3);
    });
}

#[test]
fn ldp_synchronization() {
    // A triangle, so that there is a way around.
    let ifs: &[&str] = &["lo:0", "a:0:network point-to-point", "b:0:network point-to-point"];
    let mut n = Net::new(false);
    for i in 0..3 {
        n.router(&conf(false, if i == 0 { "mpls ldp-sync;mpls ldp-sync holddown 100" } else { "" }, ifs));
        n.iface(i, "lo", &[&lo(false, i + 1)]);
    }
    n.link(&[(0, "a", &a(false, 1, 1)), (1, "a", &a(false, 1, 2))]);
    n.link(&[(0, "b", &a(false, 2, 1)), (2, "a", &a(false, 2, 3))]);
    n.link(&[(1, "b", &a(false, 3, 2)), (2, "b", &a(false, 3, 3))]);
    n.run(60_000);
    let ifindex = |n: &Net, name: &str| n.nodes[0].e.ifs.values().find(|f| f.name == name).unwrap().ifindex;
    let sync = |n: &mut Net, name: &str, up| {
        let i = ifindex(n, name);
        n.nodes[0].e.now = n.now;
        n.nodes[0].e.ldp_synced(i, up);
        n.run(20_000);
    };
    assert_eq!(n.metric(0, &lo(false, 2)), Some(0xffff));
    sync(&mut n, "b", true);
    assert_eq!(n.metric(0, &lo(false, 2)), Some(2));
    sync(&mut n, "a", true);
    assert_eq!(n.metric(0, &lo(false, 2)), Some(1));
    // It is lost, and does not come back.
    sync(&mut n, "a", false);
    assert_eq!(n.metric(0, &lo(false, 2)), Some(2));
    n.run(90_000);
    assert_eq!(n.metric(0, &lo(false, 2)), Some(1));
    // Switched off for one interface.
    sync(&mut n, "a", false);
    let c = n.nodes[0].conf.replace("interface a\n", "interface a\n no ip ospf mpls ldp-sync\n");
    n.configure(0, &c);
    n.run(20_000);
    assert_eq!(n.metric(0, &lo(false, 2)), Some(1));
}

#[test]
fn bfd() {
    both(|v3| {
        let mut n = Net::new(v3);
        for _ in 0..3 {
            n.router(&conf(v3, "", &["lan:0:bfd"]));
        }
        let ends: Vec<String> = (0..3).map(|i| a(v3, 1, i + 1)).collect();
        n.link(&ends.iter().enumerate().map(|(i, x)| (i, "lan", x.as_str())).collect::<Vec<_>>());
        n.run(100_000);
        let watched = |n: &Net| n.nodes[0].bfd.iter().filter(|x| *x.1).map(|x| *x.0).collect::<Vec<_>>();
        let peers = watched(&n);
        assert_eq!(peers.len(), 2);
        let e = &mut n.nodes[0].e;
        e.now = n.now;
        e.bfd_down(1, peers[1]);
        assert_eq!(e.ifs.values().map(|f| f.nbrs.len()).sum::<usize>(), 1);
        n.run(1);
        assert_eq!(watched(&n), [peers[0]]);
        // The next hello brings it back.
        n.run(60_000);
        assert_eq!(watched(&n), peers);
        let c = n.nodes[0].conf.replace(" bfd\n", " cost 7\n");
        n.configure(0, &c);
        n.run(100);
        assert!(watched(&n).is_empty());
        assert_eq!(n.state(0).len(), 2);
    });
}

/// `ip ospf bfd quick`: sessions stay when the neighbor goes, and as soon as BFD hears it
/// again the adjacency comes back, without waiting for hellos.
#[test]
fn bfd_quick() {
    for kind in ["", ";network point-to-point"] {
        let mut n = Net::new(false);
        for _ in 0..2 {
            n.router(&conf(false, "", &[&format!("lan:0:bfd 3 100 100 quick;hello-interval 30{kind}")]));
        }
        let l = n.link(&[(0, "lan", "10.0.1.1/24"), (1, "lan", "10.0.1.2/24")]);
        n.run(200_000);
        let (me, peer): (std::net::IpAddr, std::net::IpAddr) = ("10.0.1.1".parse().unwrap(), "10.0.1.2".parse().unwrap());
        let full = |n: &Net, i: usize| n.state(i).iter().map(|x| x.1).collect::<Vec<_>>() == [Full];
        assert!(full(&n, 0) && full(&n, 1));
        let event = |n: &mut Net, up: bool| {
            for (i, a) in [(0, peer), (1, me)] {
                let e = &mut n.nodes[i].e;
                e.now = n.now;
                if up { e.bfd_up(1, a) } else { e.bfd_down(1, a) }
            }
        };
        event(&mut n, true);
        // The path fails and comes back.
        n.set_up(l, false, true);
        event(&mut n, false);
        n.run(5000);
        assert!(n.state(0).is_empty() && n.nodes[0].bfd[&peer], "the session is kept");
        n.set_up(l, true, true);
        event(&mut n, true);
        n.run(500);
        assert!(full(&n, 0) && full(&n, 1), "{:?} {:?}", n.state(0), n.state(1));
        // The interfaces go down as well: no wait before the election.
        n.set_up(l, false, false);
        event(&mut n, false);
        n.run(5000);
        assert!(n.nodes[0].e.ifs.is_empty() && n.nodes[0].bfd[&peer]);
        n.set_up(l, true, false);
        event(&mut n, true);
        n.run(500);
        assert!(full(&n, 0) && full(&n, 1), "{:?} {:?}", n.state(0), n.state(1));
        // BFD can also be earlier than the interface.
        n.set_up(l, false, false);
        event(&mut n, false);
        n.run(1000);
        event(&mut n, true);
        n.set_up(l, true, false);
        n.run(500);
        assert!(full(&n, 0) && full(&n, 1), "{:?} {:?}", n.state(0), n.state(1));
        // No longer quick: without a neighbor there is no session.
        let c = n.nodes[0].conf.replace(" quick\n", "\n");
        n.configure(0, &c);
        assert!(n.nodes[0].e.quick.is_empty() && n.nodes[0].bfd[&peer]);
        event(&mut n, false);
        n.run(1);
        assert!(!n.nodes[0].bfd[&peer]);
    }
}

/// Compare with Floyd-Warshall over the links that are up.
fn verify(n: &Net, v3: bool, count: usize) {
    const INF: u32 = 1 << 30;
    let mut d = vec![vec![INF; count]; count];
    (0..count).for_each(|i| d[i][i] = 0);
    for l in n.links.iter().filter(|l| l.up) {
        for (i, x) in &l.ends {
            for (j, _) in l.ends.iter().filter(|e| e.0 != *i) {
                let c = n.nodes[*i].e.ifs.values().find(|f| f.ifindex == *x).unwrap().cost;
                d[*i][*j] = d[*i][*j].min(c);
            }
        }
    }
    for k in 0..count {
        for i in 0..count {
            for j in 0..count {
                d[i][j] = d[i][j].min(d[i][k] + d[k][j]);
            }
        }
    }
    for i in 0..count {
        for j in 0..count {
            let got = n.metric(i, &lo(v3, j + 1));
            // A loopback costs 0 (version 3) or, as in FRR, 0 in version 2 as well.
            // Not our own, which is up to the kernel.
            let want = (i != j && d[i][j] < INF).then_some(d[i][j]);
            assert_eq!(got, want, "r{} to r{}: {:?}", i + 1, j + 1, n.state(i));
            if want.is_some() {
                assert_eq!(n.deliver_to(i, ip(&lo(v3, j + 1))), BTreeSet::from([j]));
            }
        }
    }
}

/// Lists between areas are about the networks. A range is announced if one of its
/// networks passes, and with the cost of those that do. FRR filters OSPFv3 ranges less.
#[test]
fn filters_come_before_ranges() {
    both(|v3| {
        let (range, one, ip) = if v3 { ("2001:db8:ffff::/48", "2001:db8:ffff::1/128", "ipv6") } else { ("1.0.0.0/8", "1.1.1.1/32", "ip") };
        let metric = |lists: &str| {
            let mut n = chain(v3, &[
                ("", &["lo:1", "right:1"]),
                (&format!("area 1 range {range};area 1 filter-list prefix L out;exit;{lists}"), &["left:1", "lo:0", "right:0"]),
                ("", &["left:0", "lo:0"]),
            ]);
            n.run(100_000);
            n.check_sync();
            n.metric(2, range)
        };
        // The range itself is not in the list.
        assert!(metric(&format!("{ip} prefix-list L permit {one}")).is_some());
        // All its networks are denied, although the list permits the range.
        assert_eq!(metric(&format!("{ip} prefix-list L deny {one};{ip} prefix-list L permit any")), None);
    });
}

/// The contents of a list count at once when they change, and a list that is gone permits nothing.
#[test]
fn changed_lists() {
    both(|v3| {
        let (x, ip) = if v3 { ("2001:db8:aa::/48", "ipv6") } else { ("172.16.0.0/16", "ip") };
        let any = |l: &str| format!("{ip} prefix-list {l} seq 9 permit any");
        let map = format!("route-map M permit 10; match {ip} address prefix-list P");
        let c = |lists: &str| conf(v3, &format!("redistribute static route-map M;exit;{map};exit;{lists}"), &["lo:1", "right:1"]);
        let b = |lists: &str| conf(v3, &format!("area 1 filter-list prefix L out;exit;{lists}"), &["left:1", "lo:0", "right:0"]);
        let mut n = chain(v3, &[("", &["lo:1", "right:1"]), ("", &["left:1", "lo:0", "right:0"]), ("", &["left:0", "lo:0"])]);
        let lo1 = lo(v3, 1);
        n.configure(0, &c(&any("P")));
        n.configure(1, &b(&any("L")));
        n.redist(0, Proto::Static, x, None);
        n.run(100_000);
        assert!(n.metric(2, x).is_some() && n.metric(2, &lo1).is_some());
        for (i, deny) in [format!("{};{ip} prefix-list P seq 5 deny {x}", any("P")), String::new()].into_iter().enumerate() {
            n.configure(0, &c(&deny));
            n.run(1000);
            assert_eq!(n.metric(2, x), None, "{i}");
            n.configure(0, &c(&any("P")));
            n.run(20_000);
            assert!(n.metric(2, x).is_some());
        }
        for (i, deny) in [format!("{};{ip} prefix-list L seq 5 deny {lo1}", any("L")), String::new()].into_iter().enumerate() {
            n.configure(1, &b(&deny));
            n.run(1000);
            assert_eq!(n.metric(2, &lo1), None, "{i}");
            n.configure(1, &b(&any("L")));
            n.run(20_000);
            assert!(n.metric(2, &lo1).is_some());
        }
    });
}

/// Packets for the missing parts of an aggregate end where it was made.
#[test]
fn aggregates_do_not_loop() {
    both(|v3| {
        let (all, one) = if v3 { ("2001:db8:a000::/36", "2001:db8:a001::/48") } else { ("172.16.0.0/12", "172.16.1.0/24") };
        let mut n = chain(v3, &[(&format!("redistribute static;summary-address {all}"), &["lo:0", "right:0"]), ("", &["lo:0", "left:0"])]);
        n.run(100_000);
        assert_eq!((n.metric(0, all), n.metric(1, all)), (None, None));
        n.redist(0, Proto::Static, one, None);
        n.run(20_000);
        assert!(n.metric(1, all).is_some() && n.metric(1, one).is_none());
        let own = n.nodes[0].fib[&all.parse().unwrap()].group.clone();
        assert!(own.nexthops().iter().all(|h| h.blackhole), "{own:?}");
        n.unredist(0, Proto::Static, one);
        n.run(20_000);
        assert_eq!((n.metric(0, all), n.metric(1, all)), (None, None));
    });
}

/// `shutdown` ends the instance but not its configuration, and old forms of statements.
#[test]
fn shut_down() {
    let mut n = chain(false, &[("", &["lo:0", "right:0"]), ("", &["lo:0", "left:0"])]);
    n.run(100_000);
    assert!(n.metric(0, "2.2.2.2/32").is_some());
    let filters = Default::default();
    let conf = |t: &str| {
        let mut bad = vec![];
        let c = ospf::conf::compile(false, &ospf::conf::SCHEMA.parse(t), &filters, &mut bad);
        assert_eq!(bad, [""; 0]);
        c.len()
    };
    assert_eq!((conf("router ospf\n shutdown\n"), conf("router ospf\n network 10.0.0.0/8 area 0\n")), (0, 1));
    assert_eq!(conf("router ospf\n area 1 virtual-link 2.2.2.2 hello-interval 3 retransmit-interval 4 retransmit-window 50 transmit-delay 1 dead-interval 12\n"), 1);
}

/// An interface that has just come goes down and up again before the router may say so.
#[test]
fn a_short_break() {
    both(|v3| {
        for ms in [20, 100, 400, 2000] {
            let mut n = chain(v3, &[("", &["lo:0", "right:0", "new:0"]), ("", &["lo:0", "left:0"])]);
            n.run(100_000);
            let id = n.iface(0, "new", &[&a(v3, 9, 1)]);
            n.run(2000);
            let mut x = n.nodes[0].links[&id].clone();
            for (up, ms) in [(false, ms), (true, 10_000)] {
                x.oper_up = up;
                n.set_info(0, x.clone());
                n.run(ms);
            }
            assert_eq!([0, 1].map(|i| n.metric(i, &net(v3, 9))), [Some(1), Some(2)], "{ms}");
        }
    });
}
