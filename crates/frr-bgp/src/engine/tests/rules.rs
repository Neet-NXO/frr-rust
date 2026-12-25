//! Changed rules (route maps and the lists they use) count for everything at once: what is in
//! the table, in the kernel, at the neighbours, and still on the way there.

use super::rib::{nh, start};
use super::*;

const P: &str = "10.1.0.0/16";
const Q: &str = "10.2.0.0/16";

/// Neighbour 11 with rules that let everything in.
const IN: &str = " address-family ipv4 unicast
  neighbor 10.0.0.11 route-map IN in
ip prefix-list L seq 5 permit 10.0.0.0/8 le 32
bgp as-path access-list A seq 5 permit .*
bgp community-list standard C seq 5 permit 1:1
route-map IN permit 10
 match ip address prefix-list L
 match as-path A
 match community C
";

#[test]
fn what_was_accepted_obeys() {
    for more in ["", " address-family ipv4 unicast\n neighbor 10.0.0.11 soft-reconfiguration inbound\n"] {
        for rule in [
            "ip prefix-list L seq 3 deny 10.1.0.0/16",
            "bgp as-path access-list A seq 3 deny _7$",
            "bgp community-list standard C seq 3 deny 7:7",
            "route-map IN permit 10\n match metric 5",
            "route-map IN deny 10",
            "no route-map IN",
            "router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.11 prefix-list NONE in",
        ] {
            let mut n = net(&[11, 12], &format!("{IN}router bgp 65000\n{more}"));
            n.send(11, P, "path=65011,7 comm=1:1,7:7 med=1");
            n.send(11, Q, "path=65011 comm=1:1 med=5");
            assert_eq!(n.sims[&12].adj.len(), 2);
            // The neighbour is not asked, and does not send anything.
            n.conf(rule);
            assert_eq!((n.best(P), n.adv(12, P)), ("-".into(), "-"), "{rule}");
            assert!(n.sims[&11].refresh.is_empty(), "{rule}");
            n.finish();
        }
    }
}

#[test]
fn refused_routes_are_asked_for() {
    let mut n = net(&[11, 12], IN);
    n.conf("ip prefix-list L seq 3 deny 10.1.0.0/16");
    n.send(11, P, "comm=1:1");
    n.send(11, Q, "comm=1:1");
    n.conf("no ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!((n.sims[&11].refresh.len(), n.best(Q)), (1, "11".into()));
    n.send(11, P, "comm=1:1");
    // Now there is nothing that is not known.
    n.conf("ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!((n.sims[&11].refresh.len(), n.adv(12, P)), (1, "-"));
    n.conf("no ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!(n.sims[&11].refresh.len(), 2);
    n.finish();
}

#[test]
fn rules_start_from_what_was_received() {
    let mut n = net(&[11, 2], " address-family ipv4 unicast\n neighbor 10.0.0.11 route-map IN in\nroute-map IN permit 10\n set metric +5\n set as-path prepend 9\n");
    n.send(11, P, "med=1");
    n.send(11, Q, "med=1");
    assert!(n.adv(2, P).contains("path=9,65011 med=6"), "{}", n.adv(2, P));
    n.log(2);
    n.conf("route-map IN permit 10\n set metric +7");
    assert!(n.adv(2, P).contains("path=9,65011 med=8"), "{}", n.adv(2, P));
    n.log(2);
    n.conf("route-map IN permit 10\n set metric 8");
    assert!(n.log(2).is_empty(), "the same result");
    n.conf("no route-map IN permit 10\nroute-map IN permit 10");
    assert!(n.adv(2, P).contains("path=65011 med=1"), "{}", n.adv(2, P));
    n.finish();
}

#[test]
fn stale_routes_obey_without_a_session() {
    let mut n = net(&[12], &format!(" neighbor 10.0.0.11 remote-as 65011\n{IN}"));
    n.up_with(11, features::gr);
    n.send(11, P, "comm=1:1");
    n.send(11, Q, "comm=1:1");
    n.lost(11);
    n.log(12);
    n.conf("ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!(n.log(12), ["-10.1.0.0/16"]);
    assert!(n.cmd("show bgp").contains("S>"), "still only kept");
    n.finish();
}

#[test]
fn rules_are_no_flaps() {
    let mut n = net(&[11, 12], &format!("{IN}router bgp 65000\n address-family ipv4 unicast\n  bgp dampening 1 750 2000 4\n"));
    n.send(11, P, "comm=1:1");
    for i in 0..10 {
        n.conf(&format!("route-map IN permit 10\n set metric {i}"));
    }
    assert_ne!(n.adv(12, P), "-");
    n.finish();
}

#[test]
fn dynamic_neighbours_obey() {
    let mut n = net(&[12], "
 bgp listen range 10.0.0.0/28 peer-group DYN
 neighbor DYN peer-group
 neighbor DYN remote-as external
 address-family ipv4 unicast
  neighbor DYN route-map IN in
ip prefix-list L seq 5 permit 10.0.0.0/8 le 32
route-map IN permit 10
 match ip address prefix-list L
");
    let (reply, _rx) = tokio::sync::oneshot::channel();
    n.e.handle(Event::Dynamic { inst: None, addr: ip(11), reply });
    n.up_with(11, |o| o.asn = 65011);
    n.send(11, P, "");
    n.send(11, Q, "");
    n.conf("ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!((n.adv(12, P), n.sims[&12].adj.len()), ("-", 1));
    // The group's other settings count for them as well.
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor DYN filter-list NONE in");
    assert_eq!(n.sims[&12].adj.len(), 0);
    assert!(n.sims[&11].closed.is_none());
    n.finish();
}

#[test]
fn the_kernel_obeys() {
    let (mut n, m) = start(&[11], " address-family ipv4 unicast\n  table-map T\nip prefix-list L seq 5 permit 10.0.0.0/8 le 32\nroute-map T permit 10\n match ip address prefix-list L\n");
    n.send(11, P, "");
    n.send(11, Q, "");
    nh(&mut n, 0, 11, true, true, 0);
    assert_ne!(m.get(0, P), "-");
    n.conf("ip prefix-list L seq 3 deny 10.1.0.0/16");
    assert_eq!((m.get(0, P).as_str(), m.get(0, Q).as_str() != "-"), ("-", true));
    n.finish();
}

const OUT: &str = " neighbor 10.0.0.12 advertisement-interval 600
 address-family ipv4 unicast
  neighbor 10.0.0.12 prefix-list O out
ip prefix-list O seq 5 permit 10.0.0.0/8 le 32
";

#[test]
fn withdrawals_by_rules_do_not_wait() {
    let mut n = net(&[11, 12], OUT);
    n.send(11, P, "");
    for g in &mut n.e.insts[0].tabs[0].as_mut().unwrap().groups {
        g.next = None;
    }
    n.send(11, Q, "");
    assert_eq!(n.sims[&12].adj.len(), 2);
    n.conf("ip prefix-list O seq 3 deny 10.1.0.0/16");
    assert_eq!((n.adv(12, P), n.sims[&12].adj.len()), ("-", 1));
    // Not only what is meant for this neighbour.
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.11 prefix-list NONE in");
    assert_eq!(n.sims[&12].adj.len(), 0);
    n.finish();
}

#[test]
fn what_is_on_the_way_is_held() {
    let mut n = net(&[11, 12, 13], "");
    n.send(11, "10.3.0.0/16", "");
    n.log(12);
    // The engine queues both, but they have not left when the rules change.
    let feed = |n: &mut Net, p: &str, on: bool| {
        let (f, i) = n.item(p);
        let a = attrs(11, true, "");
        let d = n.encode(11, f, &[i], on.then_some(&a));
        n.feed(11, &d);
        n.e.settle(true);
    };
    feed(&mut n, P, true);
    feed(&mut n, Q, true);
    feed(&mut n, "10.3.0.0/16", false);
    assert!(n.sims[&12].queued.load(Relaxed) > 0);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.12 prefix-list O out\nip prefix-list O seq 5 permit 10.2.0.0/16");
    let log = n.log(12);
    assert!(!log.contains(&"+10.1.0.0/16".into()), "{log:?}");
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), [Q], "the withdrawal arrives and the rest is sent again");
    assert_eq!(n.sims[&13].adj.len(), 2);
    assert_eq!(n.sims[&12].queued.load(Relaxed), 0);
    n.finish();
}

#[test]
fn conditions_are_looked_at_before_sending() {
    let mut n = net(&[11, 12], "ip prefix-list ADV seq 5 permit 10.1.0.0/16
ip prefix-list COND seq 5 permit 10.2.0.0/16
route-map ADV permit 10
 match ip address prefix-list ADV
route-map COND permit 10
 match ip address prefix-list COND
");
    n.send(11, P, "");
    n.send(11, Q, "");
    // No tick of the clock in between.
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.12 advertise-map ADV non-exist-map COND");
    assert_eq!((n.adv(12, P), n.sims[&12].adj.len()), ("-", 1));
    n.conf("ip prefix-list COND seq 3 deny 10.2.0.0/16");
    assert_eq!(n.sims[&12].adj.len(), 2);
    n.finish();
}
