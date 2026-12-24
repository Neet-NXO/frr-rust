//! OpenFabric in virtual time: two spines, and four leaves without addresses on their links.
mod common;
use common::*;

const SPINES: usize = 2;
const LEAVES: usize = 4;

/// Leaf `i` has interfaces `s0` and `s1`, spine `i` has `l0` to `l3`.
fn fabric(tiers: bool) -> Net {
    fabric_with(tiers, "")
}
fn fabric_with(tiers: bool, more: &str) -> Net {
    let mut net = Net::new();
    for i in 0..SPINES + LEAVES {
        let leaf = i >= SPINES;
        let mut s = String::from("interface lo\n ip router openfabric 1\n ipv6 router openfabric 1\nexit\n");
        for k in 0..if leaf { SPINES } else { LEAVES } {
            s += &format!("interface {}{k}\n ip router openfabric 1\n ipv6 router openfabric 1\nexit\n", if leaf { 's' } else { 'l' });
        }
        let tier = if leaf && tiers { " fabric-tier 0\n" } else { "" };
        s += &format!("router openfabric 1\n net 49.0001.0000.0000.{:04}.00\n{tier}{more}exit\n", i + 1);
        let r = net.router(&s);
        net.iface(r, "lo", &[&format!("10.0.0.{}/32", i + 1), &format!("2001:db8::{}/128", i + 1)]);
    }
    for s in 0..SPINES {
        for l in 0..LEAVES {
            net.link(&[(s, &format!("l{l}"), &[]), (SPINES + l, &format!("s{s}"), &[])]);
        }
    }
    net
}

fn show(net: &Net, i: usize, w: &str) -> String {
    isis::show::show(&[&net.nodes[i].e], &w.split(' ').collect::<Vec<_>>()).unwrap()
}

#[test]
fn a_fabric() {
    let mut net = fabric(true);
    // One neighbour comes first.
    net.run(4500);
    assert!((0..6).all(|i| net.adjacencies(i) <= 1), "{:?}", (0..6).map(|i| net.adjacencies(i)).collect::<Vec<_>>());
    net.run(400_000);
    assert_eq!((0..6).map(|i| net.adjacencies(i)).collect::<Vec<_>>(), [4, 4, 2, 2, 2, 2]);
    net.assert_synced(2, &[0, 1, 2, 3, 4, 5]);
    // Those that had to wait have been sent what they had no use for yet.
    let early = net.errors();
    // Both spines are used, by the addresses of their loopbacks.
    let hops = |net: &Net, i: usize, p: &str| net.nodes[i].fib.get(&p.parse().unwrap()).map_or(0, |a| {
        assert!(a.group.nexthops().iter().all(|h| h.onlink || h.gateway.unwrap().is_ipv6()));
        a.group.nexthops().len()
    });
    assert_eq!((hops(&net, 2, "10.0.0.6/32"), hops(&net, 2, "2001:db8::6/128"), hops(&net, 2, "10.0.0.1/32")), (2, 2, 1));
    // The spines find out where they are.
    assert_eq!((net.nodes[0].e.tier(), net.nodes[2].e.tier()), (1, 0));
    assert!(show(&net, 0, "summary").contains("  Tier: 1\n") && show(&net, 3, "database detail").contains("(Metric: 4094)"));
    let t = show(&net, 2, "topology");
    assert!(t.contains("IS-IS paths to level-2 routers with hop-by-hop metric\n") && t.lines().any(|l| l.split_whitespace().eq(["r6", "TE-IS", "2", "r1", "s0", "r1(4)"])), "{t}");

    // A leaf has news: one spine sends them on, the other keeps them.
    let sent = net.sent;
    let before = net.nodes[2].e.lv(2).db.len();
    net.iface(2, "lo", &["10.0.0.3/32", "10.9.9.9/32"]);
    net.run(40_000);
    assert!((0..6).all(|i| i == 2 || hops(&net, i, "10.9.9.9/32") > 0));
    assert_eq!(net.nodes[2].e.lv(2).db.len(), before);
    let f = show(&net, 2, "flooding r3");
    assert!(f.contains("    RF:\n        r2\n    DNR:\n        r1\n"), "{f}");
    assert!(show(&net, 0, "flooding r3.00-00").contains("Received as circuit-scoped LSP, so not flooded."));
    let (r1, r2) = (&net.nodes[0].e.stats, &net.nodes[1].e.stats);
    assert!(r1.rx[9] > 0 && r2.tx[9] > 0, "{r1:?} {r2:?}");
    assert!(net.sent > sent);

    // Without one spine the other does all the work.
    for l in 0..4 {
        net.set_up(l, false, false);
    }
    net.run(60_000);
    assert_eq!((hops(&net, 2, "10.0.0.6/32"), hops(&net, 2, "10.0.0.1/32")), (1, 0));
    net.assert_synced(2, &[1, 2, 3, 4, 5]);
    assert_eq!(net.errors(), early);
}

/// Without two leaves that say so nobody knows its tier.
#[test]
fn no_tiers() {
    let mut net = fabric(false);
    net.run(400_000);
    assert!(net.nodes.iter().all(|n| n.e.tier() == isis::fabric::NO_TIER));
    assert!(show(&net, 0, "summary").contains("  Tier: undefined\n"));
    net.assert_synced(2, &[0, 1, 2, 3, 4, 5]);
}

/// `topology ipv6-unicast`: IPv6 has paths of its own, as with IS-IS.
#[test]
fn another_topology() {
    let mut net = fabric_with(true, " topology ipv6-unicast\n");
    net.run(400_000);
    let db = show(&net, 2, "database detail");
    assert!(db.contains("ipv6-unicast") && db.contains("MT Reachability"), "{db}");
    let to = |a: &str| net.nodes[2].fib.keys().any(|p| p.to_string() == a);
    assert!(to("10.0.0.6/32") && to("2001:db8::6/128"));
}
