//! IPv4 unicast behaviour, one test per feature.

use super::*;

const P: &str = "10.1.0.0/16";

#[test]
fn ebgp_propagation_and_withdraw() {
    let mut n = net(&[11, 12, 2], "");
    assert_eq!(n.sims[&12].eor, [V4Unicast]);
    n.send(11, P, "path=65011,100 med=7 comm=65011:1 lcomm=1:2:3 origin=2 lp=500");
    // eBGP: own AS prepended, next hop self, no MED and LOCAL_PREF.
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011,100 origin=2 comm=65011:1 lcomm=1:2:3");
    // iBGP: unchanged next hop, MED kept, default LOCAL_PREF.
    assert_eq!(n.adv(2, P), "nh=10.0.0.11 path=65011,100 origin=2 med=7 lp=100 comm=65011:1 lcomm=1:2:3");
    assert_eq!(n.adv(11, P), "-");
    n.withdraw(11, P);
    assert_eq!((n.adv(12, P), n.adv(2, P)), ("-", "-"));
    // Losing a session withdraws its routes.
    n.send(11, P, "");
    n.lost(11);
    assert_eq!(n.adv(12, P), "-");
    n.finish();
}

#[test]
fn best_path_switches_between_neighbours() {
    let mut n = net(&[11, 12, 13], "");
    n.send(11, P, "path=65011,1,2");
    n.send(12, P, "path=65012,2");
    assert_eq!(n.best(P), "12");
    // The best path's owner gets the withdrawal, the old owner the new path.
    assert_eq!(n.adv(12, P), "-");
    assert_eq!(n.adv(11, P), "nh=10.0.0.1 path=65000,65012,2");
    n.withdraw(12, P);
    assert_eq!((n.best(P).as_str(), n.adv(11, P)), ("11", "-"));
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011,1,2");
    assert_eq!(n.adv(13, P), n.adv(12, P));
    n.finish();
}

#[test]
fn unchanged_routes_are_not_sent_again() {
    let mut n = net(&[11, 12, 13], " address-family ipv4 unicast\n neighbor 10.0.0.12 route-map M out\nroute-map M permit 10\n set community none\n");
    n.send(11, P, "comm=1:1");
    n.log(12);
    n.log(13);
    n.send(11, P, "comm=1:1");
    assert!(n.log(13).is_empty());
    // Differs in a community that is stripped towards 12.
    n.send(11, P, "comm=1:2");
    assert_eq!(n.log(12), [""; 0]);
    assert_eq!(n.log(13), ["+10.1.0.0/16"]);
    n.finish();
}

#[test]
fn loops_and_as_checks() {
    let mut n = net(&[11, 12, 2], " neighbor 10.0.0.12 local-as 64999\n");
    n.send(11, P, "path=65011,65000,1");
    n.send(11, "10.2.0.0/16", "path=1,2"); // enforce-first-as
    n.send(12, "10.3.0.0/16", "path=65012,64999");
    n.send(11, "10.4.0.0/16", "nh=10.0.0.1");
    n.send(2, "10.5.0.0/16", "orig=10.0.0.1 cluster=9.9.9.9 path=1");
    n.send(2, "10.6.0.0/16", "orig=10.0.0.9 cluster=10.0.0.1 path=1");
    assert_eq!(n.sims[&11].adj.len() + n.sims[&2].adj.len(), 0);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.11 allowas-in 1");
    assert_eq!(n.sims[&11].refresh, [(V4Unicast, 0)], "policy change asks for the routes again");
    n.send(11, P, "path=65011,65000,1");
    assert_eq!(n.best(P), "11");
    n.send(11, P, "path=65011,65000,65000");
    assert_eq!(n.best(P), "-");
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 enforce-first-as\n address-family ipv4 unicast\n neighbor 10.0.0.11 allowas-in origin");
    n.send(11, P, "path=1,65011,65000,65000");
    assert_eq!(n.best(P), "11");
    n.send(11, P, "path=65011,65000,1");
    assert_eq!(n.best(P), "-");
    n.conf("router bgp 65000\n bgp reject-as-sets");
    n.finish();
}

#[test]
fn local_as_and_as_path_rewriting() {
    let mut n = net(&[11, 12, 13, 14, 15, 16], "
 neighbor 10.0.0.12 local-as 64000
 neighbor 10.0.0.13 local-as 64000 no-prepend replace-as
 address-family ipv4 unicast
  neighbor 10.0.0.14 remove-private-AS all
  neighbor 10.0.0.15 remove-private-AS all replace-AS
  neighbor 10.0.0.16 as-override
");
    n.send(11, P, "path=65011,3000,65016,64600");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=64000,65000,65011,3000,65016,64600");
    assert_eq!(n.adv(13, P), "nh=10.0.0.1 path=64000,65011,3000,65016,64600");
    assert_eq!(n.adv(14, P), "nh=10.0.0.1 path=65000,3000");
    assert_eq!(n.adv(15, P), "nh=10.0.0.1 path=65000,65000,3000,65000,65000");
    assert_eq!(n.adv(16, P), "nh=10.0.0.1 path=65000,65011,3000,65000,64600");
    n.send(12, "10.2.0.0/16", "");
    assert_eq!(n.adv(11, "10.2.0.0/16"), "nh=10.0.0.1 path=65000,64000,65012");
    n.send(13, "10.3.0.0/16", "");
    assert_eq!(n.adv(11, "10.3.0.0/16"), "nh=10.0.0.1 path=65000,65013");
    n.finish();
}

#[test]
fn next_hop_options() {
    let mut n = net(&[11, 12, 2, 3, 4], "
 address-family ipv4 unicast
  neighbor 10.0.0.2 next-hop-self
  neighbor 10.0.0.3 route-reflector-client
  neighbor 10.0.0.4 route-reflector-client
  neighbor 10.0.0.4 next-hop-self force
  neighbor 10.0.0.12 attribute-unchanged next-hop med
");
    n.send(11, P, "med=5");
    assert_eq!(n.adv(2, P), "nh=10.0.0.1 path=65011 med=5 lp=100");
    assert_eq!(n.adv(12, P), "nh=10.0.0.11 path=65000,65011 med=5");
    n.send(3, "10.2.0.0/16", "path=9");
    assert!(n.adv(2, "10.2.0.0/16").starts_with("nh=10.0.0.3 "));
    assert!(n.adv(4, "10.2.0.0/16").starts_with("nh=10.0.0.1 "));
    n.finish();
}

#[test]
fn route_reflection() {
    let mut n = net(&[2, 3, 4, 5, 11], " bgp cluster-id 7.7.7.7\n address-family ipv4 unicast\n neighbor 10.0.0.2 route-reflector-client\n neighbor 10.0.0.3 route-reflector-client\n");
    // From a non-client: to clients only.
    n.send(4, P, "lp=300");
    assert_eq!(n.adv(2, P), "nh=10.0.0.4 path= lp=300 orig=10.0.0.4 cluster=7.7.7.7");
    assert_eq!((n.adv(5, P), n.adv(4, P)), ("-", "-"));
    assert_eq!(n.adv(11, P), "nh=10.0.0.1 path=65000");
    // From a client: to everyone, cluster list grows.
    n.send(2, "10.2.0.0/16", "orig=1.1.1.1 cluster=8.8.8.8");
    let want = "nh=10.0.0.2 path= lp=100 orig=1.1.1.1 cluster=7.7.7.7,8.8.8.8";
    assert_eq!((n.adv(3, "10.2.0.0/16"), n.adv(4, "10.2.0.0/16")), (want, want));
    n.conf("router bgp 65000\n no bgp client-to-client reflection");
    assert_eq!((n.adv(3, "10.2.0.0/16"), n.adv(4, "10.2.0.0/16")), ("-", want));
    n.finish();
}

#[test]
fn route_server_is_transparent() {
    let mut n = net(&[11, 12], " address-family ipv4 unicast\n neighbor 10.0.0.11 route-server-client\n neighbor 10.0.0.12 route-server-client\n");
    n.send(11, P, "path=65011,5 med=9 comm=no-export");
    assert_eq!(n.adv(12, P), "nh=10.0.0.11 path=65011,5 med=9 comm=no-export");
    n.finish();
}

#[test]
fn confederation() {
    let mut n = net(&[], "");
    n.conf("router bgp 65000\n bgp confederation identifier 100\n bgp confederation peers 65012 65013\n neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.2 remote-as 65000");
    for p in [11, 12, 13, 2] {
        n.up(p);
    }
    n.send(11, P, "med=4");
    assert_eq!(n.adv(12, P), "nh=10.0.0.11 path=(65000),65011 med=4 lp=100");
    n.send(12, "10.2.0.0/16", "");
    // External neighbours only see the confederation identifier.
    let a = n.encode(12, V4Unicast, &[n.item("10.3.0.0/16").1], Some(&{
        let mut a = attrs(12, false, "lp=70");
        a.as_path = crate::blob::Blob::new(&aspath::prepend(&aspath::from_seq(&[9]), 65012, 1, aspath::CONFED_SEQ));
        a
    }));
    n.feed(12, &a);
    n.run();
    assert_eq!(n.adv(11, "10.3.0.0/16"), "nh=10.0.0.1 path=100,9");
    assert_eq!(n.adv(13, "10.3.0.0/16"), "nh=10.0.0.12 path=(65000,65012),9 lp=70");
    assert_eq!(n.adv(2, "10.3.0.0/16"), "nh=10.0.0.12 path=(65012),9 lp=70");
    n.finish();
}

#[test]
fn well_known_communities() {
    let mut n = net(&[11, 12, 2], "");
    n.send(11, "10.1.0.0/16", "comm=no-export");
    n.send(11, "10.2.0.0/16", "comm=no-advertise");
    n.send(11, "10.3.0.0/16", "comm=local-AS");
    n.send(11, "10.4.0.0/16", "comm=graceful-shutdown");
    let seen = |n: &Net, p: u8| n.sims[&p].adj.keys().map(|k| k[3..4].to_string()).collect::<String>();
    assert_eq!(seen(&n, 12), "4");
    assert_eq!(seen(&n, 2), "134");
    assert!(n.adv(2, "10.4.0.0/16").contains("lp=0"));
    // Our own maintenance mode.
    n.conf("router bgp 65000\n bgp graceful-shutdown");
    assert!(n.adv(2, "10.1.0.0/16").contains("lp=0 comm="), "{}", n.adv(2, "10.1.0.0/16"));
    assert!(n.adv(12, "10.4.0.0/16").contains("graceful-shutdown"));
    n.finish();
}

#[test]
fn send_community_switches() {
    let mut n = net(&[11, 12, 13], "
 address-family ipv4 unicast
  no neighbor 10.0.0.12 send-community
  no neighbor 10.0.0.13 send-community extended
");
    n.send(11, P, "comm=1:1 lcomm=1:2:3 rt=5:5");
    // Without a word this is about standard communities alone.
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011 lcomm=1:2:3 ecomm=RT:5:5");
    assert_eq!(n.adv(13, P), "nh=10.0.0.1 path=65000,65011 comm=1:1 lcomm=1:2:3");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  no neighbor 10.0.0.12 send-community all\n  neighbor 10.0.0.13 send-community all");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011");
    assert_eq!(n.adv(13, P), "nh=10.0.0.1 path=65000,65011 comm=1:1 lcomm=1:2:3 ecomm=RT:5:5");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  neighbor 10.0.0.12 send-community");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011 comm=1:1");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n  no neighbor 10.0.0.12 send-community all");
    // Unknown transitive attributes pass with the partial bit, others do not.
    n.send(11, P, "other=99");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011 other=99:0102");
    n.conf("router bgp 65000\n neighbor 10.0.0.11 path-attribute discard 99");
    n.up(11);
    n.send(11, P, "other=99");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011");
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 path-attribute discard 99\n neighbor 10.0.0.11 path-attribute treat-as-withdraw 99");
    n.up(11);
    n.send(11, P, "other=99");
    assert_eq!(n.adv(12, P), "-");
    n.finish();
}

const POLICY: &str = "
ip prefix-list PL seq 5 permit 10.0.0.0/8 le 16
ip prefix-list ONE seq 5 permit 10.1.0.0/16
access-list 7 permit 10.2.0.0/16
bgp as-path access-list AP permit _666_
bgp community-list standard CL permit 65011:1
route-map IN permit 10
 match community CL
 set local-preference 250
 set weight 9
 set community 65000:7 additive
route-map IN permit 20
 match ip address prefix-list ONE
 set metric 55
 set ip next-hop 10.0.0.99
route-map IN deny 30
route-map OUT permit 10
 match as-path AP
 set as-path prepend 65000 65000
 set metric 12
 set origin incomplete
";

#[test]
fn policy_in_and_out() {
    let mut n = net(&[11, 12, 13, 2], &format!("
 address-family ipv4 unicast
  neighbor 10.0.0.11 route-map IN in
  neighbor 10.0.0.12 route-map OUT out
  neighbor 10.0.0.12 prefix-list PL in
  neighbor 10.0.0.13 distribute-list 7 out
{POLICY}"));
    n.send(11, "10.1.0.0/16", "path=65011,666 comm=65011:1");
    n.send(11, "10.2.0.0/16", "path=65011,5 comm=65011:1");
    n.send(11, "10.3.0.0/16", "");
    n.send(12, "10.9.0.0/16", "");
    n.send(12, "10.9.1.0/24", "");
    assert_eq!(n.adv(2, "10.1.0.0/16"), "nh=10.0.0.11 path=65011,666 lp=250 comm=65000:7,65011:1");
    assert_eq!(n.adv(12, "10.1.0.0/16"), "nh=10.0.0.1 path=65000,65000,65000,65011,666 origin=2 med=12 comm=65000:7,65011:1");
    assert_eq!((n.adv(12, "10.2.0.0/16"), n.adv(2, "10.3.0.0/16")), ("-", "-"));
    assert_eq!(n.sims[&13].adj.keys().collect::<Vec<_>>(), ["10.2.0.0/16"]);
    assert_eq!((n.best("10.9.0.0/16"), n.best("10.9.1.0/24")), ("12".into(), "-".into()));
    n.send(11, "10.1.0.0/16", "");
    assert_eq!(n.adv(2, "10.1.0.0/16"), "nh=10.0.0.99 path=65011 med=55 lp=100");
    n.finish();
}

#[test]
fn policy_change_sends_only_differences() {
    let mut n = net(&[11, 12], &format!(" address-family ipv4 unicast\n neighbor 10.0.0.12 route-map OUT out\n{POLICY}"));
    n.send(11, "10.1.0.0/16", "path=65011,666");
    n.send(11, "10.2.0.0/16", "path=65011,667");
    n.send(11, "10.3.0.0/16", "path=65011,666,1");
    n.log(12);
    n.conf("bgp as-path access-list AP permit _667$");
    assert_eq!(n.log(12), ["+10.2.0.0/16"]);
    n.conf("no bgp as-path access-list AP permit _666_");
    assert_eq!(n.log(12), ["-10.1.0.0/16", "-10.3.0.0/16"]);
    n.conf("route-map OUT permit 10\n set metric 13");
    assert_eq!(n.log(12), ["+10.2.0.0/16"]);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no neighbor 10.0.0.12 route-map OUT out");
    assert_eq!(n.log(12).len(), 3);
    assert_eq!(n.adv(12, "10.3.0.0/16"), "nh=10.0.0.1 path=65000,65011,666,1");
    n.finish();
}

#[test]
fn soft_reconfiguration() {
    let mut n = net(&[11, 12], &format!(" address-family ipv4 unicast\n neighbor 10.0.0.11 soft-reconfiguration inbound\n neighbor 10.0.0.11 prefix-list ONE in\n{POLICY}"));
    n.send(11, "10.1.0.0/16", "med=1");
    n.send(11, "10.2.0.0/16", "med=2");
    assert_eq!(n.sims[&12].adj.len(), 1);
    assert!(n.cmd("show bgp neighbors 10.0.0.11 filtered-routes").contains("10.2.0.0/16"));
    n.conf("ip prefix-list ONE seq 10 permit 10.2.0.0/16");
    assert_eq!(n.sims[&12].adj.len(), 2);
    assert!(n.sims[&11].refresh.is_empty(), "applied from memory");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.11 route-map IN in");
    assert!(n.cmd("show bgp 10.2.0.0/16").contains("metric 55"));
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no neighbor 10.0.0.11 route-map IN in\n no neighbor 10.0.0.11 prefix-list ONE in");
    let j: serde_json::Value = serde_json::from_str(&n.cmd("show bgp 10.1.0.0/16 json")).unwrap();
    assert_eq!((&j["paths"][0]["metric"], &j["paths"][0]["nexthops"][0]["ip"]), (&1.into(), &"10.0.0.11".into()), "original attributes are back");
    n.finish();
}

#[test]
fn rfc8212_requires_policy() {
    let mut n = net(&[11, 12, 2], "");
    n.conf("router bgp 65000\n bgp ebgp-requires-policy");
    n.send(11, P, "");
    assert_eq!(n.best(P), "-");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.11 route-map ALL in\nroute-map ALL permit 10");
    n.send(11, P, "");
    assert_ne!(n.adv(2, P), "-");
    assert_eq!(n.adv(12, P), "-");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.12 route-map ALL out");
    assert_ne!(n.adv(12, P), "-");
    n.finish();
}

#[test]
fn medium_and_weight_options() {
    let mut n = net(&[11, 12, 13], " address-family ipv4 unicast\n neighbor 10.0.0.12 weight 10\n");
    n.send(11, P, "path=65011,9 med=5");
    n.send(12, P, "path=65012,9,9,9 med=1");
    assert_eq!(n.best(P), "12");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no neighbor 10.0.0.12 weight 10");
    assert_eq!(n.best(P), "11", "in effect at once");
    n.send(12, P, "path=65012 med=1");
    // Different neighbour AS: MED only counts with always-compare-med;
    // without it the current best external path stays.
    n.send(11, P, "path=65011 med=0");
    assert_eq!(n.best(P), "12");
    n.conf("router bgp 65000\n bgp always-compare-med");
    assert_eq!(n.best(P), "11");
    n.conf("router bgp 65000\n no bgp always-compare-med\n bgp default local-preference 80");
    n.finish();
}

#[test]
fn addpath_send_and_receive() {
    let ap = |o: &mut Open| o.addpath = vec![(V4Unicast, true, true)];
    let mut n = net(&[11], "");
    n.conf("router bgp 65000\n neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.2 remote-as 65000\n neighbor 10.0.0.3 remote-as 65000\n neighbor 10.0.0.4 remote-as 65000\n address-family ipv4 unicast\n neighbor 10.0.0.2 addpath-tx-all-paths\n neighbor 10.0.0.3 addpath-tx-bestpath-per-AS\n neighbor 10.0.0.4 addpath-tx-best-selected 2");
    n.up_with(12, ap);
    for p in [2, 3, 4] {
        n.up_with(p, ap);
    }
    n.send(12, &format!("{P}#1"), "path=65012,1");
    n.send(12, &format!("{P}#2"), "path=65012,1,2");
    n.send(12, &format!("{P}#3"), "path=65012,1,2,3");
    n.send(11, P, "path=65011,1,2,3,4");
    assert_eq!(n.best(P), "12");
    let paths = |n: &Net, p: u8| {
        let mut v: Vec<_> = n.sims[&p].adj.values().map(|s| s.split(' ').nth(1).unwrap().to_string()).collect();
        v.sort();
        v
    };
    assert_eq!(paths(&n, 2).len(), 4);
    assert_eq!(paths(&n, 3), ["path=65011,1,2,3,4", "path=65012,1"]);
    assert_eq!(paths(&n, 4), ["path=65012,1", "path=65012,1,2"]);
    n.log(2);
    n.withdraw(12, &format!("{P}#1"));
    assert_eq!(n.log(2).len(), 1, "other paths stay untouched");
    assert_eq!(paths(&n, 4), ["path=65012,1,2", "path=65012,1,2,3"]);
    assert_eq!(n.adv(11, P), "nh=10.0.0.1 path=65000,65012,1,2");
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.12 disable-addpath-rx");
    n.finish();
}

#[test]
fn multipath_marks_paths() {
    let mut n = net(&[11, 12, 13], " bgp bestpath as-path multipath-relax\n address-family ipv4 unicast\n maximum-paths 2\n");
    for p in [11, 12, 13] {
        n.send(p, P, &format!("path={},7", 65000 + p as u32));
    }
    assert_eq!(n.cmd("show bgp 10.1.0.0/16").matches("multipath").count(), 2);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n maximum-paths 8");
    assert_eq!(n.cmd("show bgp 10.1.0.0/16").matches("multipath").count(), 3);
    // Up to 16 paths are used if nothing is configured.
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no maximum-paths");
    assert_eq!(n.cmd("show bgp ipv4 unicast").matches(" *= ").count(), 2);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n maximum-paths 1");
    assert!(!n.cmd("show bgp 10.1.0.0/16").contains("multipath"));
    n.finish();
}

#[test]
fn marks_of_paths() {
    let mut n = net(&[11, 12], "
 bgp dampening 10 800 2000 30
 address-family ipv4 unicast
  aggregate-address 10.0.0.0/8 summary-only
bgp community alias 1:1 NAME
");
    n.send(11, P, "path=65011 comm=1:1,1:2");
    for _ in 0..3 {
        n.send(12, "20.0.0.0/8", "path=65012");
        n.withdraw(12, "20.0.0.0/8");
    }
    n.send(12, "20.0.0.0/8", "path=65012");
    let t = n.cmd("show bgp ipv4 unicast");
    assert!(t.contains(" s>  10.1.0.0/16") && t.contains(" *d  20.0.0.0/8"), "{t}");
    let t = n.cmd("show bgp 10.1.0.0/16");
    assert!(t.contains("suppressed by an aggregate") && t.contains("65011, (suppressed)") && t.contains("Community: NAME 1:2"), "{t}");
    assert!(n.cmd("show bgp 10.0.0.0/8").contains("aggregated (1), local"));
    assert!(n.cmd("show bgp 20.0.0.0/8").contains("Dampinfo: penalty"));
    assert!(n.cmd("show bgp summary").contains("Dampening enabled."));
    n.finish();
}

#[test]
fn aggregates() {
    let mut n = net(&[11, 12, 13], "
 no bgp reject-as-sets
 address-family ipv4 unicast
  aggregate-address 10.0.0.0/8 summary-only
  aggregate-address 20.0.0.0/8 as-set
  aggregate-address 30.0.0.0/8 suppress-map S
  neighbor 10.0.0.13 unsuppress-map S
ip prefix-list S seq 5 permit 30.1.0.0/16
ip prefix-list S seq 6 permit 10.2.0.0/16
route-map S permit 10
 match ip address prefix-list S
");
    n.send(11, "10.1.0.0/16", "path=65011,1");
    n.send(11, "10.2.0.0/16", "path=65011,2");
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), ["10.0.0.0/8"]);
    assert_eq!(n.adv(12, "10.0.0.0/8"), "nh=10.0.0.1 path=65000 med=0 agg=65000/10.0.0.1 atomic=1");
    assert_eq!(n.sims[&13].adj.keys().collect::<Vec<_>>(), ["10.0.0.0/8", "10.2.0.0/16"]);
    n.withdraw(11, "10.1.0.0/16");
    assert_ne!(n.adv(12, "10.0.0.0/8"), "-");
    n.withdraw(11, "10.2.0.0/16");
    assert_eq!(n.sims[&12].adj.len(), 0);
    n.send(11, "20.1.0.0/16", "path=65011,5,1 comm=1:1");
    n.send(11, "20.2.0.0/16", "path=65011,5,2 comm=1:2");
    assert_eq!(n.adv(12, "20.0.0.0/8"), "nh=10.0.0.1 path=65000,65011,5,{1,2} med=0 comm=1:1,1:2 agg=65000/10.0.0.1");
    n.send(11, "20.2.0.0/16", "path=65011,5,1 comm=1:1");
    assert_eq!(n.adv(12, "20.0.0.0/8"), "nh=10.0.0.1 path=65000,65011,5,1 med=0 comm=1:1 agg=65000/10.0.0.1");
    n.send(11, "30.1.0.0/16", "");
    n.send(11, "30.2.0.0/16", "");
    assert_eq!((n.adv(12, "30.1.0.0/16"), n.adv(12, "30.2.0.0/16") != "-"), ("-", true));
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no aggregate-address 30.0.0.0/8\n");
    assert_eq!((n.adv(12, "30.0.0.0/8"), n.adv(12, "30.1.0.0/16") != "-"), ("-", true));
    n.finish();
}

#[test]
fn networks_and_default_originate() {
    let mut n = net(&[11, 12], "
 address-family ipv4 unicast
  network 192.0.2.0/24
  network 198.51.100.0/24 route-map C
  neighbor 10.0.0.12 default-originate
route-map C permit 10
 set community 65000:1
 set metric 3
");
    assert_eq!(n.adv(11, "192.0.2.0/24"), "nh=10.0.0.1 path=65000 med=0");
    assert_eq!(n.adv(11, "198.51.100.0/24"), "nh=10.0.0.1 path=65000 med=3 comm=65000:1");
    assert_eq!((n.adv(11, "0.0.0.0/0"), n.adv(12, "0.0.0.0/0")), ("-", "nh=10.0.0.1 path=65000 med=0"));
    n.conf("router bgp 65000\n address-family ipv4 unicast\n no neighbor 10.0.0.12 default-originate\n neighbor 10.0.0.11 default-originate route-map C\n no network 192.0.2.0/24");
    assert_eq!((n.adv(12, "0.0.0.0/0"), n.adv(12, "192.0.2.0/24")), ("-", "-"));
    assert_eq!(n.adv(11, "0.0.0.0/0"), "nh=10.0.0.1 path=65000 med=3 comm=65000:1");
    n.finish();
}

#[test]
fn conditional_advertisement() {
    let mut n = net(&[11, 12], "
 address-family ipv4 unicast
  neighbor 10.0.0.12 advertise-map ADV non-exist-map COND
ip prefix-list ADV seq 5 permit 10.1.0.0/16
ip prefix-list COND seq 5 permit 10.99.0.0/16
route-map ADV permit 10
 match ip address prefix-list ADV
route-map COND permit 10
 match ip address prefix-list COND
");
    n.send(11, P, "");
    n.send(11, "10.2.0.0/16", "");
    n.e.tick();
    n.run();
    assert_eq!(n.sims[&12].adj.len(), 2);
    n.send(11, "10.99.0.0/16", "");
    n.e.tick();
    n.run();
    assert_eq!((n.adv(12, P), n.sims[&12].adj.len()), ("-", 2));
    n.withdraw(11, "10.99.0.0/16");
    n.e.tick();
    n.run();
    assert_ne!(n.adv(12, P), "-");
    n.finish();
}

#[test]
fn maximum_prefix() {
    let mut n = net(&[11, 12, 13], "
 address-family ipv4 unicast
  neighbor 10.0.0.11 maximum-prefix 2 restart 1
  neighbor 10.0.0.12 maximum-prefix 1 warning-only
  neighbor 10.0.0.13 maximum-prefix-out 2
");
    n.send(12, "10.1.0.0/16", "");
    n.send(12, "10.2.0.0/16", "");
    n.send(11, "10.3.0.0/16", "");
    n.send(11, "10.4.0.0/16", "");
    assert_eq!(n.sims[&12].adj.len(), 2);
    assert_eq!(n.sims[&13].adj.len(), 2, "outbound limit");
    n.send(11, "10.5.0.0/16", "");
    let c = n.sims[&11].closed.clone().unwrap();
    assert_eq!((c.code, c.sub, c.data), (6, 1, vec![0, 1, 1, 0, 0, 0, 2]));
    assert_eq!(n.sims[&12].adj.len(), 0);
    assert!(n.cmd("show bgp summary").contains("Idle (PfxCt)"));
    assert!(!n.started.contains_key(&n.sims[&11].id));
    n.sims.remove(&11);
    n.cmd("clear bgp 10.0.0.11");
    n.up(11);
    n.send(11, "10.3.0.0/16", "");
    assert_eq!(n.sims[&12].adj.len(), 1);
    n.finish();
}

pub(super) fn gr(o: &mut Open) {
    o.gr = Some(GrCap { restarting: false, notification: true, time: 100, families: vec![(V4Unicast, true)] });
}

/// The first neighbour of a kind sends its routes before there is a second one.
#[test]
fn the_second_gets_what_the_first_has_sent() {
    let mut n = net(&[11], " neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n");
    n.send(11, "10.1.0.0/16", "");
    n.run();
    n.up(12);
    n.run();
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), ["10.1.0.0/16"]);
    assert_eq!(n.sims[&12].eor, [V4Unicast]);
    n.send(12, "10.2.0.0/16", "");
    n.up(13);
    n.run();
    assert_eq!(n.sims[&13].adj.len(), 2);
    assert_eq!(n.sims[&11].adj.keys().collect::<Vec<_>>(), ["10.2.0.0/16"]);
}

/// Two more come at the same time, when the first has everything.
#[test]
fn the_third_gets_all_as_well() {
    let mut n = net(&[11], " neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n address-family ipv4 unicast\n  network 10.9.0.0/16\n");
    n.send(11, "10.1.0.0/16", "");
    n.run();
    n.up(12);
    let id = n.e.by_addr[&(0, ip(13))];
    n.up_on(13, id, SocketAddr::new(ip(1), 179), SocketAddr::new(ip(13), 30000), |_| {});
    n.run();
    for i in [12, 13] {
        assert_eq!(n.sims[&i].adj.keys().collect::<Vec<_>>(), ["10.1.0.0/16", "10.9.0.0/16"], "{i}");
        assert_eq!(n.sims[&i].eor, [V4Unicast]);
    }
}

#[test]
fn graceful_restart_helper() {
    let mut n = net(&[12], " neighbor 10.0.0.11 remote-as 65011\n");
    n.up_with(11, gr);
    n.send(11, "10.1.0.0/16", "");
    n.send(11, "10.2.0.0/16", "");
    n.log(12);
    n.lost(11);
    assert_eq!(n.sims[&12].adj.len(), 2, "routes are kept");
    assert!(n.cmd("show bgp").contains("S>"));
    n.up_with(11, gr);
    n.run();
    assert_eq!(n.sims[&12].adj.len(), 2, "until End-of-RIB");
    n.send(11, "10.1.0.0/16", "");
    n.eor(11, V4Unicast);
    assert_eq!(n.log(12), ["-10.2.0.0/16"], "only the missing route is withdrawn");
    // RFC 8538: an ordinary NOTIFICATION is survived, a hard reset is not.
    n.down(11, Down::Received(Notification::cease(4, "")));
    assert_eq!(n.sims[&12].adj.len(), 1);
    // Forwarding state lost: stale routes go at once.
    n.up_with(11, |o| {
        gr(o);
        o.gr.as_mut().unwrap().families[0].1 = false;
    });
    n.run();
    assert_eq!(n.sims[&12].adj.len(), 0);
    n.send(11, "10.1.0.0/16", "");
    n.down(11, Down::Received(Notification::cease(9, "")));
    assert_eq!(n.sims[&12].adj.len(), 0);
    // The restart timer ends the wait.
    n.up_with(11, gr);
    n.send(11, "10.1.0.0/16", "");
    n.lost(11);
    let id = n.e.by_addr[&(0, ip(11))];
    n.e.peer_mut(id).gr_until = Some(Instant::now());
    n.e.tick();
    n.run();
    assert_eq!(n.sims[&12].adj.len(), 0);
    n.finish();
}

#[test]
fn long_lived_graceful_restart() {
    let ll = |o: &mut Open| {
        gr(o);
        o.llgr = vec![(V4Unicast, true, 1000)];
    };
    let mut n = net(&[], " bgp long-lived-graceful-restart stale-time 500\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n");
    n.up_with(11, ll);
    n.up_with(12, ll);
    n.up(13);
    n.send(11, "10.1.0.0/16", "");
    n.send(11, "10.2.0.0/16", "comm=no-llgr");
    n.lost(11);
    let id = n.e.by_addr[&(0, ip(11))];
    n.e.peer_mut(id).gr_until = Some(Instant::now());
    n.e.tick();
    n.run();
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), ["10.1.0.0/16"]);
    assert!(n.adv(12, "10.1.0.0/16").contains("llgr-stale"), "{}", n.adv(12, "10.1.0.0/16"));
    assert_eq!(n.adv(13, "10.1.0.0/16"), "-", "not to peers without LLGR");
    // A fresh path is always better than a long-lived stale one.
    n.send(12, "10.1.0.0/16", "path=65012,1,2,3,4,5");
    assert_eq!(n.best("10.1.0.0/16"), "12");
    n.withdraw(12, "10.1.0.0/16");
    n.e.peer_mut(id).llgr[0] = Some(Instant::now());
    n.e.tick();
    n.run();
    assert_eq!(n.best("10.1.0.0/16"), "-");
    n.finish();
}

#[test]
fn restarting_speaker_waits_for_eor() {
    let mut n = net(&[], " bgp graceful-restart\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n");
    n.up_with(11, gr);
    n.up_with(12, gr);
    assert!(n.started[&n.sims[&11].id].1.gr_restarting);
    n.send(11, P, "");
    n.eor(12, V4Unicast);
    n.e.tick();
    n.run();
    assert_eq!((n.sims[&12].adj.len(), n.sims[&12].eor.len()), (0, 0));
    n.eor(11, V4Unicast);
    n.e.tick();
    n.run();
    assert_eq!((n.sims[&12].adj.len(), n.sims[&12].eor.len()), (1, 1));
    n.finish();
}

#[test]
fn restarting_speaker_ignores_others() {
    // Neighbours without graceful restart are not waited for, and get everything at once.
    let mut n = net(&[11, 12], " bgp graceful-restart\n");
    n.send(11, P, "");
    assert_eq!(n.sims[&12].adj.len(), 1);
    n.finish();
}

#[test]
fn only_restarting_speakers_name_families() {
    let mut n = net(&[11, 12], " neighbor 10.0.0.12 graceful-restart-helper\n");
    let named = |n: &Net, i: u8| {
        let c = &n.started[&n.sims[&i].id];
        crate::session::open_message(&c.0, &c.1).gr.map(|g| g.families.len())
    };
    assert_eq!((named(&n, 11), named(&n, 12)), (Some(0), Some(0)));
    // The new mode only counts from the next session on.
    n.cmd("configure\nrouter bgp 65000\nbgp graceful-restart");
    assert!(n.sims[&11].closed.is_some() && n.sims[&12].closed.is_none());
    n.up(11);
    assert_eq!((named(&n, 11), named(&n, 12)), (Some(1), Some(0)));
    n.finish();
}

#[test]
fn route_refresh_both_ways() {
    let mut n = net(&[11, 12], "");
    n.send(11, P, "");
    n.send(11, "10.2.0.0/16", "");
    n.log(12);
    let (id, ep) = (n.sims[&12].id, n.sims[&12].epoch);
    let ev = |r| Batch { runs: vec![r], ..Default::default() };
    n.e.handle(Event::Updates { peer: id, epoch: ep, batch: ev(Run::Refresh(V4Unicast, 0)), permit: None });
    n.run();
    assert_eq!(n.log(12).len(), 2);
    assert_eq!(n.sims[&12].refresh, [(V4Unicast, 1), (V4Unicast, 2)]);
    // Inbound enhanced refresh sweeps what was not sent again.
    n.cmd("clear bgp 10.0.0.11 soft in");
    assert_eq!(n.sims[&11].refresh, [(V4Unicast, 0)]);
    let (id, ep) = (n.sims[&11].id, n.sims[&11].epoch);
    n.e.handle(Event::Updates { peer: id, epoch: ep, batch: ev(Run::Refresh(V4Unicast, 1)), permit: None });
    n.send(11, P, "");
    n.e.handle(Event::Updates { peer: id, epoch: ep, batch: ev(Run::Refresh(V4Unicast, 2)), permit: None });
    n.run();
    assert_eq!(n.log(12), ["-10.2.0.0/16"]);
    n.cmd("clear bgp * soft out");
    assert_eq!(n.log(12).len(), 1);
    n.finish();
}

#[test]
fn outbound_route_filtering() {
    let mut n = net(&[11], " neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.13 remote-as 65013\n address-family ipv4 unicast\n neighbor 10.0.0.12 capability orf prefix-list both\n neighbor 10.0.0.12 prefix-list L in\nip prefix-list L seq 5 permit 10.0.0.0/8 ge 9\n");
    n.up_with(12, |o| o.orf = vec![(V4Unicast, true, true)]);
    n.up(13);
    n.run();
    assert_eq!(n.sims[&12].refresh, [(V4Unicast, 0)], "our filter is sent");
    n.send(11, P, "");
    n.send(11, "20.0.0.0/8", "");
    let (id, ep) = (n.sims[&12].id, n.sims[&12].epoch);
    let rule = crate::policy::PrefixRule { permit: true, prefix: "20.0.0.0/8".parse().unwrap(), ge: 8, le: 8, any: false, wild: None };
    n.e.handle(Event::Orf { peer: id, epoch: ep, family: V4Unicast, entries: vec![OrfOp::Add { seq: 5, rule }], defer: false });
    assert_eq!(n.sims[&12].adj.len(), 0, "waits for the filter");
    n.run();
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), ["20.0.0.0/8"]);
    assert_eq!(n.sims[&13].adj.len(), 2);
    // Another filter: only the difference is sent.
    let rule = crate::policy::PrefixRule { permit: true, prefix: "10.0.0.0/8".parse().unwrap(), ge: 8, le: 32, any: false, wild: None };
    n.e.handle(Event::Orf { peer: id, epoch: ep, family: V4Unicast, entries: vec![OrfOp::Clear, OrfOp::Add { seq: 5, rule }], defer: false });
    n.run();
    assert_eq!(n.sims[&12].adj.keys().collect::<Vec<_>>(), [P]);
    n.finish();
}

#[test]
fn roles_and_otc() {
    let mut n = net(&[11, 12, 13, 14], "
 neighbor 10.0.0.11 local-role customer
 neighbor 10.0.0.12 local-role provider
 neighbor 10.0.0.13 local-role peer
");
    // From our provider: marked, only to customers.
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011 otc=65011");
    assert_eq!(n.adv(13, P), "-");
    assert!(n.adv(14, P).ends_with("otc=65011"));
    // From a customer: to everyone, marked with our AS where required.
    n.send(12, "10.2.0.0/16", "");
    assert_eq!(n.adv(11, "10.2.0.0/16"), "nh=10.0.0.1 path=65000,65012");
    assert_eq!(n.adv(13, "10.2.0.0/16"), "nh=10.0.0.1 path=65000,65012 otc=65000");
    // Leaks are rejected.
    n.send(12, "10.3.0.0/16", "otc=1");
    n.send(13, "10.4.0.0/16", "otc=1");
    assert_eq!((n.best("10.3.0.0/16"), n.best("10.4.0.0/16")), ("-".into(), "-".into()));
    n.finish();
}

#[test]
fn flap_damping() {
    let mut n = net(&[11, 12], " address-family ipv4 unicast\n bgp dampening 1 750 2000 4\n");
    for _ in 0..3 {
        n.send(11, P, "");
        n.withdraw(11, P);
    }
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-", "suppressed");
    assert!(n.cmd("show bgp 10.1.0.0/16").contains("dampening"));
    // Three half lives later the penalty is below the reuse limit.
    n.e.start -= Duration::from_secs(180);
    n.e.tick();
    n.run();
    assert_ne!(n.adv(12, P), "-");
    n.e.start -= Duration::from_secs(600);
    n.e.tick();
    n.withdraw(11, P);
    n.e.start -= Duration::from_secs(600);
    n.e.tick();
    n.finish();
}

#[test]
fn rpki_changes_apply() {
    let mut n = net(&[11, 12], " address-family ipv4 unicast\n neighbor 10.0.0.11 route-map R in\n neighbor 10.0.0.11 soft-reconfiguration inbound\nroute-map R deny 10\n match rpki invalid\nroute-map R permit 20\n match rpki valid\n set local-preference 200\nroute-map R permit 30\nrpki\n rpki cache tcp a 323 preference 1\n");
    n.send(11, P, "");
    assert_ne!(n.adv(12, P), "-");
    let vrp = |asn| crate::rpki::Vrp { prefix: P.parse().unwrap(), max_len: 16, asn };
    let up = |add: Vec<_>, del: Vec<_>| Event::Rpki(crate::rpki::Update { vrf: None, run: 1, server: 0, what: crate::rpki::What::Data { reset: false, add, del, until: None } });
    n.e.handle(up(vec![vrp(1)], vec![]));
    n.run();
    assert_eq!(n.adv(12, P), "-", "invalid");
    n.e.handle(up(vec![vrp(65011)], vec![]));
    n.run();
    assert!(n.cmd("show bgp 10.1.0.0/16").contains("localpref 200"));
    n.e.handle(up(vec![], vec![vrp(1), vrp(65011)]));
    n.run();
    assert!(!n.cmd("show bgp 10.1.0.0/16").contains("localpref"));
    n.finish();
}

#[test]
fn neighbour_configuration_lifecycle() {
    let mut n = net(&[11, 12], "");
    n.send(11, P, "");
    n.conf("router bgp 65000\n neighbor 10.0.0.11 description x");
    assert!(n.sims[&11].closed.is_none(), "no reset for cosmetic changes");
    n.conf("router bgp 65000\n neighbor 10.0.0.11 shutdown message bye now");
    let c = n.sims[&11].closed.clone().unwrap();
    assert_eq!((c.code, c.sub, &c.data[1..]), (6, 2, &b"bye now"[..]));
    assert_eq!(n.adv(12, P), "-");
    assert!(n.cmd("show bgp summary").contains("Idle (Admin)"));
    n.sims.remove(&11);
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 shutdown");
    n.up(11);
    n.send(11, P, "");
    n.conf("router bgp 65000\n neighbor 10.0.0.11 timers 5 15");
    assert_eq!(n.sims[&11].closed.as_ref().unwrap().sub, 6);
    n.up(11);
    n.conf("router bgp 65000\n no neighbor 10.0.0.11");
    assert_eq!(n.sims[&11].closed.as_ref().unwrap().sub, 3);
    n.sims.remove(&11);
    n.cmd("clear bgp 10.0.0.12");
    assert_eq!(n.sims[&12].closed.as_ref().unwrap().sub, 4);
    n.sims.remove(&12);
    assert!(n.e.configure("router bgp 65000\n neighbor 10.0.0.12 remote-as nonsense").is_err());
    n.finish();
}

#[test]
fn dynamic_neighbours() {
    let mut n = net(&[12], "
 bgp listen range 10.0.0.0/28 peer-group DYN
 bgp listen limit 1
 neighbor DYN peer-group
 neighbor DYN remote-as external
");
    let ask = |n: &mut Net, a: IpAddr| {
        let (reply, mut rx) = tokio::sync::oneshot::channel();
        n.e.handle(Event::Dynamic { inst: None, addr: a, reply });
        n.run();
        rx.try_recv().unwrap()
    };
    assert!(!ask(&mut n, "10.0.1.1".parse().unwrap()));
    assert!(ask(&mut n, ip(11)));
    assert!(!ask(&mut n, ip(13)), "limit");
    n.up_with(11, |o| o.asn = 65011);
    n.send(11, P, "");
    assert_ne!(n.adv(12, P), "-");
    n.lost(11);
    assert_eq!(n.adv(12, P), "-");
    assert_eq!(n.e.live_peers().count(), 1);
    assert!(ask(&mut n, ip(13)));
    n.finish();
}

#[test]
fn slow_neighbours_do_not_block_others() {
    let mut n = net(&[11, 12, 13], "");
    n.sims[&13].queued.store(HIGH_WATER + 1, Relaxed);
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-", "the group is paused");
    let old = Instant::now() - Duration::from_secs(11);
    for g in &mut n.e.insts[0].tabs[0].as_mut().unwrap().groups {
        g.paused = Some(old);
    }
    n.e.mark();
    n.run();
    n.run();
    assert_ne!(n.adv(12, P), "-");
    assert_eq!(n.adv(13, P), "-");
    n.sims[&13].queued.store(0, Relaxed);
    n.e.handle(Event::Drained);
    n.run();
    assert_eq!(n.adv(13, P), n.adv(12, P));
    n.finish();
}

#[test]
fn update_groups_are_shared_and_split() {
    let mut n = net(&[11, 12, 13, 14], "");
    n.send(11, P, "");
    assert_eq!(n.cmd("show bgp update-groups").matches("Update-group").count(), 1);
    n.log(12);
    n.log(13);
    n.conf("router bgp 65000\n address-family ipv4 unicast\n neighbor 10.0.0.13 route-map X out\nroute-map X permit 10\n set metric 1");
    assert_eq!(n.cmd("show bgp update-groups").matches("Update-group").count(), 2);
    assert_eq!((n.log(12).len(), n.log(13).len()), (0, 1));
    n.conf("router bgp 65000\n neighbor 10.0.0.14 solo\n");
    n.up(14);
    assert_eq!(n.cmd("show bgp update-groups").matches("Update-group").count(), 3);
    assert_eq!(n.adv(14, P), n.adv(12, P));
    n.finish();
}

#[test]
fn malformed_updates_are_withdrawn_and_counted() {
    let mut n = net(&[11, 12], "");
    n.send(11, P, "");
    let mut d = n.encode(11, V4Unicast, &[n.item(P).1], Some(&attrs(11, true, "")));
    let at = d.windows(3).position(|w| w == [0x40, 1, 1]).unwrap();
    d[at + 3] = 9; // bad ORIGIN
    n.feed(11, &d);
    n.run();
    assert_eq!(n.adv(12, P), "-");
    assert!(n.cmd("show bgp neighbors 10.0.0.11").contains("Attributes discarded: 1\n"));
    n.finish();
}

#[test]
fn two_octet_as_neighbours() {
    let mut n = net(&[11], " neighbor 10.0.0.12 remote-as 65012\n");
    n.up_with(12, |o| o.as4 = false);
    n.send(11, P, "path=65011,4200000000,7");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011,4200000000,7", "restored from AS4_PATH");
    n.send(12, "10.2.0.0/16", "path=65012,4200000000");
    assert_eq!(n.adv(11, "10.2.0.0/16"), "nh=10.0.0.1 path=65000,65012,4200000000");
    n.finish();
}

#[test]
fn show_commands() {
    let mut n = net(&[11, 12], "ip prefix-list L permit 10.1.0.0/16\nroute-map M permit 10\n match ip address prefix-list L\n");
    n.send(11, P, "path=65011,77 comm=1:1");
    n.send(11, "10.1.2.0/24", "");
    for (c, want) in [
        ("show bgp summary", "65011"),
        ("show ip bgp", "Displayed 2 routes"),
        ("show bgp ipv4 unicast 10.1.0.0/16", "Community: 1:1"),
        ("show bgp 10.1.9.9", "10.1.0.0/16"),
        ("show bgp 10.0.0.0/8 longer-prefixes", "Displayed 2 routes"),
        ("show bgp community 1:1", "Displayed 1 routes"),
        ("show bgp regexp _77$", "Displayed 1 routes"),
        ("show bgp neighbors 10.0.0.12 advertised-routes", "Total number of prefixes 2"),
        ("show bgp neighbors 10.0.0.12 advertised-routes route-map M 10.1.0.0/16", "Total number of prefixes 1"),
        ("show bgp neighbors 10.0.0.12 advertised-routes route-map M", "Total number of prefixes 1"),
        ("show bgp neighbors 10.0.0.12 advertised-routes route-map M 10.1.2.0/24", "Total number of prefixes 0"),
        ("show bgp ipv4 unicast 10.1.0.0/16 internal bestpath", "Community: 1:1"),
        ("show bgp detail internal json", "10.1.2.0/24"),
        ("show bgp neighbors 10.0.0.11 flap-statistics detail", ""),
        ("show bgp neighbors 10.0.0.11 routes", "Displayed 2 routes"),
        ("show bgp neighbors", "Hold time is 90 seconds"),
        ("show bgp nexthop", "10.0.0.11 valid"),
        ("show running-config", "neighbor 10.0.0.11 remote-as 65011"),
        ("show memory", "2 prefixes, 2 paths"),
        ("show bgp 9.9.9.9", "not in table"),
        ("show nonsense", "Unknown command"),
        ("show bgp vrf nope", "not found"),
        ("clear bgp 1.2.3.4", "No such neighbor"),
        ("configure\nrouter bgp 65000\n neighbor 10.0.0.11 frobnicate", "%"),
    ] {
        let o = n.cmd(c);
        assert!(o.contains(want), "{c}: {o}");
    }
    let j: serde_json::Value = serde_json::from_str(&n.cmd("show bgp summary json")).unwrap();
    assert_eq!(j["ipv4Unicast"]["peers"]["10.0.0.11"]["pfxRcd"], 2, "{j}");
    for c in ["show bgp json", "show bgp all json", "show bgp all summary json", "show bgp all summary failed json", "show bgp vrf all summary json", "show bgp ipv4 all summary json"] {
        serde_json::from_str::<serde_json::Value>(&n.cmd(c)).unwrap_or_else(|e| panic!("{c}: {e}"));
    }
    for (c, want) in [("established", 2), ("failed", 0)] {
        let j: serde_json::Value = serde_json::from_str(&n.cmd(&format!("show bgp neighbors json brief {c}"))).unwrap();
        assert_eq!(j.as_object().unwrap().len(), want);
        assert_eq!(n.cmd(&format!("show bgp neighbors 10.0.0.11 json brief {c}")).contains("10.0.0.11"), want == 2);
    }
    serde_json::from_str::<serde_json::Value>(&n.cmd("show memory json")).unwrap();
    n.finish();
}

/// Every Adj-RIB-Out entry follows from the selected path and the policy.
fn verify(n: &Net) {
    let tab = n.e.insts[0].tabs[0].as_ref().unwrap();
    let v = n.e.view(0, V4Unicast, tab);
    for g in &tab.groups {
        for d in tab.t.iter() {
            let solo = g.members.len() == 1;
            let want = tab.t.best(d)
                .filter(|b| !(solo && g.members[0].id == b.peer))
                .map(|b| export::Entry { attr: b.attr, src: b.peer })
                .filter(|e| v.export(g, &g.p, d, *e).is_some());
            let have = g.entries(d).first().map(|x| x.1);
            // Equivalent attributes may be left in place.
            let out = |e: Option<export::Entry>| e.map(|e| (e.src, v.export(g, &g.p, d, e)));
            assert_eq!(out(have), out(want), "{}", tab.t.key(d).display(V4Unicast));
        }
    }
}

/// Random route changes, policies and session resets; afterwards every
/// neighbour's view must equal what a fresh session would be sent.
#[test]
fn random_churn_converges() {
    let mut seed = 7u64;
    let mut rnd = move |n: u64| {
        seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
        (seed >> 33) % n
    };
    let peers = [11u8, 12, 13, 14, 2, 3];
    let mut n = net(&peers, "
 address-family ipv4 unicast
  aggregate-address 10.0.0.0/12 summary-only
  neighbor 10.0.0.2 route-reflector-client
  neighbor 10.0.0.14 route-map M out
  neighbor 10.0.0.13 soft-reconfiguration inbound
ip prefix-list L seq 5 permit 10.0.0.0/8 ge 17
route-map M permit 10
 match ip address prefix-list L
");
    for step in 0..6000 {
        let p = peers[rnd(6) as usize];
        let pfx = format!("10.{}.{}.0/{}", rnd(32), rnd(2) * 128, 16 + 8 * rnd(2));
        let pfx = { let x: Prefix = pfx.parse::<Prefix>().unwrap(); format!("{}/{}", x.addr, x.len) };
        match rnd(100) {
            0 => {
                if rnd(2) == 0 { n.lost(p) } else { n.down(p, Down::Received(Notification::cease(2, ""))) }
                n.up(p);
            }
            1 => n.conf(&format!("route-map M permit 10\n set metric {}", rnd(5))),
            2 => n.conf(if rnd(2) == 0 { "ip prefix-list L seq 7 permit 10.0.0.0/8 le 16" } else { "ip prefix-list L seq 7 deny 10.0.0.0/8 le 16" }),
            3..=39 => n.withdraw(p, &pfx),
            _ => {
                let tail: String = (0..rnd(4)).map(|_| format!(",{}", 1 + rnd(9))).collect();
                let path = if p >= 10 { format!("path={}{tail}", 65000 + p as u32) } else { format!("path=8{tail}") };
                n.send(p, &pfx, &format!("{path} med={}", rnd(3)));
            }
        }
        if step % 1000 == 999 {
            verify(&n);
            for p in peers {
                let have = std::mem::take(&mut n.sims.get_mut(&p).unwrap().adj);
                n.cmd(&format!("clear bgp 10.0.0.{p} soft out"));
                assert_eq!(have, n.sims[&p].adj, "neighbour {p} after {step} steps");
            }
        }
    }
    n.finish();
}

/// Every way to write a command, each choice once: `a <b|c> [d]` gives
/// `a b`, `a c` and `a b d`.
fn forms(syntax: &str) -> Vec<String> {
    fn split(s: &str, at: char) -> Vec<&str> {
        let (mut v, mut depth, mut from) = (vec![], 0, 0);
        for (i, c) in s.char_indices() {
            match c {
                '<' | '[' | '(' => depth += 1,
                '>' | ']' | ')' => depth -= 1,
                c if c == at && depth == 0 => {
                    v.push(&s[from..i]);
                    from = i + 1;
                }
                _ => {}
            }
        }
        v.push(&s[from..]);
        v
    }
    fn word(w: &str) -> Vec<String> {
        let w = w.strip_suffix("...").unwrap_or(w);
        if let Some(x) = w.strip_prefix('[').and_then(|w| w.strip_suffix(']')) {
            return [String::new()].into_iter().chain(split(x, '|').into_iter().flat_map(forms)).collect();
        }
        if let Some(x) = w.strip_prefix('<').and_then(|w| w.strip_suffix('>')) {
            return split(x, '|').into_iter().flat_map(forms).collect();
        }
        vec![match w {
            "A.B.C.D" => "10.0.0.11",
            "A.B.C.D/M" => "10.1.0.0/16",
            "X:X::X:X" => "2001:db8::1",
            "X:X::X:X/M" => "2001:db8::/32",
            "X:X:X:X:X:X" => "00:01:02:03:04:05",
            "NAME" | "WORD" => "L",
            "COMMUNITY" => "1:1",
            "RD" | "RT" => "65000:1",
            "ESI" => "03:00:00:00:00:00:01:00:00:01",
            "ASN" => "65011",
            "LINE" => "77",
            "(1-16777215)" | "(1-4294967295)" => "1",
            w => w,
        }
        .into()]
    }
    let parts: Vec<Vec<String>> = split(syntax, ' ').into_iter().map(word).collect();
    let mut v = vec![];
    for (i, p) in parts.iter().enumerate() {
        for k in 0..p.len() {
            let l: Vec<&str> = parts.iter().enumerate().map(|(j, q)| &*q[if i == j { k } else { 0 }]).filter(|w| !w.is_empty()).collect();
            v.push(l.join(" "));
        }
    }
    v.sort();
    v.dedup();
    v
}

#[test]
fn every_command_is_known() {
    let mut n = net(&[11, 12], "");
    n.conf(
        "ip prefix-list L permit 10.0.0.0/8 le 32\naccess-list L permit any\nbgp as-path access-list L permit .*\nbgp community-list standard L permit 1:1\n\
         bgp large-community-list standard L permit 1:1:1\nroute-map L permit 10\nbgp community alias 1:1 L\nrouter bgp 65000 vrf L\n bgp router-id 1.1.1.1\n\
         neighbor 10.0.0.11 remote-as 65011\n neighbor L peer-group\n address-family ipv4 unicast\n network 10.1.0.0/16\n",
    );
    n.send(11, P, "path=65011,77 comm=1:1");
    let (mut count, mut bad) = (0, vec![]);
    for c in crate::commands::COMMANDS.iter().filter(|c| c.section == module_api::Section::Exec) {
        let list = forms(c.syntax);
        for l in list {
            if l.starts_with("rpki") || l.contains(" all") && l.contains("advertise-queue") {
                continue;
            }
            for l in [l.replace("vrf L", "vrf all"), l] {
                let o = n.cmd(&l);
                if o.contains("nknown command") {
                    bad.push(l);
                    continue;
                }
                if l.ends_with(" json") {
                    assert!(o.starts_with('%') || o.is_empty() || serde_json::from_str::<serde_json::Value>(&o).is_ok(), "{l}: {o}");
                }
                count += 1;
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
    assert!(count > 900, "{count}");
    crate::debug::command("", false).unwrap();
    n.finish();
}
