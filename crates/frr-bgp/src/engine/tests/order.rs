//! What applies before what: filters, route maps and the checks around them. The
//! expected results are those of FRR 10.7.1; see tests/interop/scenarios/order-*.

use super::*;

const P: &str = "10.1.0.0/16";
const Q: &str = "10.2.0.0/16";
const LISTS: &str = "
exit
ip prefix-list ONE seq 5 permit 10.1.0.0/16
ip prefix-list TWO seq 5 permit 10.2.0.0/16
bgp community-list standard NEW seq 5 permit 65000:1
";

fn v4(more: &str) -> String {
    format!(" address-family ipv4 unicast\n{more}{LISTS}")
}

#[test]
fn a_chain_ends_with_its_last_entry() {
    let mut n = net(&[11, 2], &(v4("  neighbor 10.0.0.11 route-map IN in\n") + "route-map IN permit 10
 set metric 1
 on-match next
exit
route-map IN permit 20
 match ip address prefix-list ONE
 on-match goto 40
exit
route-map IN deny 30
exit
"));
    // Past the end of the map: permitted. The last entry did not match: denied.
    n.send(11, P, "");
    n.send(11, Q, "");
    assert!(n.adv(2, P).contains("med=1"));
    assert_eq!(n.adv(2, Q), "-");
    n.finish();
}

#[test]
fn called_maps() {
    let mut n = net(&[11, 2], &(v4("  neighbor 10.0.0.11 route-map IN in\n") + "route-map IN permit 10
 match ip address prefix-list ONE
 call MISSING
exit
route-map IN permit 20
 call LOOP
exit
route-map LOOP permit 10
 call LOOP
exit
"));
    n.send(11, P, "");
    n.send(11, Q, "");
    assert_ne!(n.adv(2, P), "-", "a map that is not there changes nothing");
    assert_eq!(n.adv(2, Q), "-", "endless recursion denies");
    n.finish();
}

#[test]
fn lists_without_rules() {
    let mut n = net(&[11, 12, 13, 2], &(v4("  neighbor 10.0.0.11 prefix-list WORDS in
  neighbor 10.0.0.12 prefix-list MISSING in
  neighbor 10.0.0.13 distribute-list 5 in
") + "ip prefix-list WORDS description nothing here\naccess-list 5 remark nothing here\n"));
    n.send(11, P, "");
    n.send(12, Q, "");
    n.send(13, "10.3.0.0/16", "");
    assert_ne!(n.adv(2, P), "-");
    assert_eq!((n.adv(2, Q), n.adv(2, "10.3.0.0/16")), ("-", "-"));
    n.finish();
}

#[test]
fn next_hop_is_checked_after_the_route_map() {
    let mut n = net(&[11, 2], &(v4("  neighbor 10.0.0.11 route-map IN in\n") + "route-map IN permit 10
 match ip address prefix-list ONE
 set ip next-hop 10.0.0.11
exit
route-map IN permit 20
 match ip address prefix-list TWO
 set ip next-hop 10.0.0.1
exit
route-map IN permit 30
exit
"));
    n.send(11, P, "nh=10.0.0.1");
    n.send(11, Q, "");
    n.send(11, "10.3.0.0/16", "nh=10.0.0.1");
    assert!(n.adv(2, P).starts_with("nh=10.0.0.11"));
    assert_eq!((n.adv(2, Q), n.adv(2, "10.3.0.0/16")), ("-", "-"));
    n.finish();
}

#[test]
fn attributes_that_are_not_there() {
    let mut n = net(&[11, 2], &(v4("  neighbor 10.0.0.11 route-map IN in\n") + "route-map IN deny 10
 match local-preference 100
exit
route-map IN permit 20
 match local-preference 0
 match metric 0
exit
"));
    n.send(11, P, "");
    n.send(11, Q, "med=1");
    assert_ne!(n.adv(2, P), "-");
    assert_eq!(n.adv(2, Q), "-");
    n.finish();
}

#[test]
fn who_a_route_is_for() {
    let mut n = net(&[11, 2], "");
    n.send(11, P, "ecomm=01090a0000010000");
    n.send(11, Q, "ecomm=01090a0000090000");
    assert_ne!(n.adv(2, P), "-");
    assert_eq!(n.adv(2, Q), "-");
    n.finish();
}

#[test]
fn a_reflector_only_filters() {
    let mut n = net(&[2, 3, 11], &(v4("  neighbor 10.0.0.2 route-reflector-client
  neighbor 10.0.0.3 route-map OUT out
") + "route-map OUT deny 10
 match ip address prefix-list TWO
exit
route-map OUT permit 20
 set local-preference 333
 set community 65000:1
 set metric 9
 set as-path prepend 7
exit
"));
    n.send(2, P, "lp=50");
    n.send(2, Q, "");
    n.send(11, "10.3.0.0/16", "");
    assert_eq!(n.adv(3, P), "nh=10.0.0.2 path= lp=50 orig=10.0.0.2 cluster=10.0.0.1");
    assert_eq!(n.adv(3, Q), "-");
    // Others are changed, and with this all are.
    assert!(n.adv(3, "10.3.0.0/16").contains("med=9 lp=333 comm=65000:1"));
    n.conf("router bgp 65000\n bgp route-reflector allow-outbound-policy");
    assert!(n.adv(3, P).contains("path=7 med=9 lp=333 comm=65000:1"), "{}", n.adv(3, P));
    n.finish();
}

#[test]
fn checks_after_the_outbound_map() {
    let mut n = net(&[11, 12, 13], &(v4("  neighbor 10.0.0.12 soo 65000:5
  neighbor 10.0.0.12 route-map SITE out
  neighbor 10.0.0.13 route-map STALE out
") + "route-map SITE permit 10
 match ip address prefix-list ONE
 set extcommunity soo 65000:5
exit
route-map SITE permit 20
exit
route-map STALE permit 10
 match ip address prefix-list ONE
 set community llgr-stale
exit
route-map STALE permit 20
 set community none
exit
"));
    n.send(11, P, "");
    n.send(11, Q, "comm=llgr-stale");
    assert_eq!((n.adv(12, P), n.adv(13, P)), ("-", "-"));
    assert_ne!(n.adv(13, Q), "-", "the map has taken the community away");
    n.finish();
}

#[test]
fn policy_is_required() {
    let head = "router bgp 65000\n bgp ebgp-requires-policy\n";
    let mut n = net(&[11, 12, 13, 14], &(v4("  aggregate-address 10.1.0.0/16 summary-only
  neighbor 10.0.0.11 prefix-list ANY in
  neighbor 10.0.0.12 unsuppress-map SHOW
  neighbor 10.0.0.13 default-originate
") + "ip prefix-list ANY permit any\nroute-map SHOW permit 10\nexit\n" + head));
    n.send(11, "10.1.1.0/24", "");
    // An unsuppress map is a policy; a default route that we are told to send needs none.
    assert_ne!(n.adv(12, "10.1.1.0/24"), "-");
    assert_ne!(n.adv(13, "0.0.0.0/0"), "-");
    assert_eq!((n.adv(13, P), n.adv(14, P), n.adv(14, "0.0.0.0/0")), ("-", "-", "-"));
    n.finish();
}

#[test]
fn conditional_advertisement_replaces_the_outbound_map() {
    let mut n = net(&[11, 12], &(v4("  neighbor 10.0.0.12 advertise-map ADV exist-map WHEN
  neighbor 10.0.0.12 route-map OUT out
") + "route-map ADV permit 10
 match ip address prefix-list ONE
 set community 65000:1
exit
route-map WHEN permit 10
 match ip address prefix-list TWO
exit
route-map OUT deny 10
 match ip address prefix-list ONE
exit
route-map OUT permit 20
 set community 65000:2
exit
"));
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-");
    n.send(11, Q, "");
    n.e.conditional_tick();
    n.run();
    assert!(n.adv(12, P).contains("comm=65000:1"), "{}", n.adv(12, P));
    assert!(n.adv(12, Q).contains("comm=65000:2"));
    n.finish();
}

#[test]
fn our_own_routes() {
    let mut n = net(&[11, 2], "");
    n.conf("router bgp 65000
 no bgp network import-check
 bgp graceful-shutdown
 address-family ipv4 unicast
  network 10.1.0.0/16 route-map OWN
  aggregate-address 10.2.0.0/16 as-set
route-map OWN deny 10
 match source-protocol static
exit
route-map OWN permit 20
 match peer local
 set local-preference 200
 set community none
exit");
    // The mark comes after the route map.
    assert!(n.adv(2, P).contains("lp=0 comm=graceful-shutdown"), "{}", n.adv(2, P));
    // That of a part does not pass to the whole.
    n.conf("router bgp 65000\n no bgp graceful-shutdown");
    n.send(11, "10.2.1.0/24", "comm=graceful-shutdown,65011:1");
    assert!(n.adv(2, Q).contains("comm=65011:1"), "{}", n.adv(2, Q));
    assert!(n.adv(2, P).contains("lp=200") && !n.adv(2, P).contains("comm="));
    n.finish();
}
