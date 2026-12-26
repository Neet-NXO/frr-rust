//! Less common options of instances, neighbours and route maps.

use super::*;

const P: &str = "10.1.0.0/16";
const Q: &str = "10.2.0.0/16";

#[test]
fn same_administrative_domain() {
    let mut n = net(&[11, 12, 13, 2], " neighbor 10.0.0.11 oad\n neighbor 10.0.0.12 oad\n");
    // Kept towards the domain: MED, LOCAL_PREF, NO_EXPORT, non-transitive communities.
    n.send(11, P, "med=7 lp=300 comm=no-export ecomm=4004000000000001");
    let want = "path=65000,65011 med=7 lp=300 comm=no-export";
    assert!(n.adv(12, P).contains(want), "{}", n.adv(12, P));
    assert_eq!(n.adv(13, P), "-");
    n.send(2, P, "lp=400");
    assert!(n.adv(12, P).contains("lp=400"));
    assert!(!n.adv(13, P).contains("lp="));
    n.finish();
}

#[test]
fn accumulated_igp_metric() {
    let mut n = net(&[11, 12, 13, 2], " neighbor 10.0.0.11 aigp\n neighbor 10.0.0.12 aigp\n");
    n.send(11, P, "aigp=50");
    assert!(n.adv(12, P).ends_with("aigp=50"));
    assert!(!n.adv(13, P).contains("aigp"));
    assert!(n.adv(2, P).ends_with("aigp=50"));
    // Not accepted from others.
    n.send(13, Q, "aigp=50");
    assert!(!n.adv(12, Q).contains("aigp"));
    n.finish();
}

#[test]
fn graceful_shutdown_of_one_neighbour() {
    let mut n = net(&[11, 12, 2], " neighbor 10.0.0.11 graceful-shutdown\n");
    n.send(11, P, "");
    assert!(n.adv(2, P).contains("lp=0 comm=graceful-shutdown"), "{}", n.adv(2, P));
    n.send(12, Q, "");
    assert!(n.adv(11, Q).contains("graceful-shutdown"));
    assert!(!n.adv(2, Q).contains("graceful-shutdown"));
    // Taking it back applies without a new session.
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 graceful-shutdown");
    assert!(!n.adv(11, Q).contains("graceful-shutdown"));
    assert!(n.sims[&11].closed.is_none());
    n.finish();
}

#[test]
fn blackhole_stays_inside() {
    let mut n = net(&[11, 12, 2], "");
    n.send(11, P, "comm=blackhole");
    assert_eq!(n.adv(12, P), "-");
    assert!(n.adv(2, P).contains("comm=blackhole,no-export"));
    n.finish();
}

#[test]
fn site_of_origin() {
    let mut n = net(&[11, 12, 13], " address-family ipv4 unicast\n  neighbor 10.0.0.11 soo 65000:5\n  neighbor 10.0.0.12 soo 65000:5\n");
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-");
    assert!(n.adv(13, P).contains("SoO:65000:5"), "{}", n.adv(13, P));
    n.finish();
}

#[test]
fn own_as_by_route_map() {
    let mut n = net(&[11, 12], "
 address-family ipv4 unicast
  neighbor 10.0.0.11 allowas-in route-map ONLY 2
ip prefix-list L permit 10.1.0.0/16
route-map ONLY permit 10
 match ip address prefix-list L
");
    for p in [P, Q] {
        n.send(11, p, "path=65011,65000");
    }
    assert_eq!((n.best(P), n.best(Q)), ("11".into(), "-".into()));
    n.send(11, P, "path=65011,65000,65000,65000");
    assert_eq!(n.best(P), "-");
    n.finish();
}

#[test]
fn high_med() {
    let mut n = net(&[11, 12, 2], " bgp max-med administrative 1000\n");
    n.send(11, P, "med=5");
    assert!(n.adv(12, P).contains("med=1000"));
    assert!(n.adv(2, P).contains("med=1000"));
    n.conf("router bgp 65000\n no bgp max-med administrative 1000\n bgp max-med on-startup 60 77");
    assert!(!n.adv(12, P).contains("med="), "sessions were up before: {}", n.adv(12, P));
    n.finish();
    let mut n = net(&[11, 12], " bgp max-med on-startup 60 77\n");
    n.send(11, P, "med=5");
    assert!(n.adv(12, P).contains("med=77"));
    n.e.insts[0].max_med_until = Some(Instant::now());
    n.e.tick();
    n.run();
    assert!(!n.adv(12, P).contains("med="));
    n.finish();
}

#[test]
fn advertisement_delay() {
    let mut n = net(&[11, 12], " bgp advertisement-delay 60\n");
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-");
    n.e.insts[0].adv_until = Some(Instant::now());
    n.e.tick();
    n.run();
    assert_ne!(n.adv(12, P), "-");
    n.finish();
}

#[test]
fn link_bandwidth_is_added_up() {
    let mut n = net(&[11, 12, 13, 14], "
 bgp bestpath as-path multipath-relax
 neighbor 10.0.0.14 extended-link-bandwidth
 address-family ipv4 unicast
  maximum-paths 4
");
    // 1 and 3 Gbit/s; 65011 = fdf3.
    n.send(11, P, "ecomm=0004fdf34cee6b28");
    n.send(12, P, "ecomm=0004fdf34db2d05e");
    assert!(n.adv(13, P).contains("ecomm=LB:65000:500000000"), "{}", n.adv(13, P));
    assert!(n.adv(14, P).contains("other=25"), "{}", n.adv(14, P));
    // The sum follows although the best path stays the same.
    n.withdraw(12, P);
    assert!(n.adv(13, P).contains("LB:65011:125000000"), "{}", n.adv(13, P));
    n.send(12, P, "");
    assert!(n.adv(13, P).contains("LB:65011:125000000"), "one path has none: {}", n.adv(13, P));
    n.conf("router bgp 65000\n bgp bestpath bandwidth skip-missing");
    assert!(n.adv(13, P).contains("LB:65000:125000000"), "{}", n.adv(13, P));
    n.finish();
}

#[test]
fn next_hop_characteristics() {
    let mut n = net(&[11, 12, 13, 14], "
 bgp bestpath as-path multipath-relax
 neighbor 10.0.0.13 send-nexthop-characteristics
 address-family ipv4 unicast
  maximum-paths 4
");
    n.send(11, P, "");
    assert!(!n.adv(13, P).contains("other="));
    n.send(12, P, "");
    assert!(n.adv(13, P).contains("other=39"), "{}", n.adv(13, P));
    assert!(!n.adv(14, P).contains("other="));
    n.finish();
}

#[test]
fn unsuppress_map_replaces_the_outbound_map() {
    let mut n = net(&[11, 12], "
 address-family ipv4 unicast
  aggregate-address 10.0.0.0/8 summary-only
  neighbor 10.0.0.12 unsuppress-map U
  neighbor 10.0.0.12 route-map O out
ip prefix-list L permit 10.1.0.0/16
route-map U permit 10
 match ip address prefix-list L
 set community 1:1
route-map O permit 10
 set community 2:2
");
    n.send(11, P, "");
    n.send(11, Q, "");
    assert!(n.adv(12, P).contains("comm=1:1"), "{}", n.adv(12, P));
    assert_eq!(n.adv(12, Q), "-");
    assert!(n.adv(12, "10.0.0.0/8").contains("comm=2:2"));
    n.finish();
}

#[test]
fn hard_reset_and_capability_changes() {
    let mut n = net(&[12], " neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.11 capability dynamic\n");
    n.up_with(11, |o| {
        o.gr = Some(GrCap { notification: true, time: 10, ..Default::default() });
        o.dynamic = true;
    });
    let (peer, epoch) = (n.sims[&11].id, n.sims[&11].epoch);
    n.e.handle(Event::Capability { peer, epoch, caps: vec![(true, 73, b"\x02r9\0".to_vec())], done: tokio::sync::oneshot::channel().0 });
    assert!(n.cmd("show bgp neighbors 10.0.0.11").contains("Hostname: r9"));
    n.e.handle(Event::Capability { peer, epoch, caps: vec![(false, 1, vec![0, 1, 0, 1])], done: tokio::sync::oneshot::channel().0 });
    n.run();
    assert_eq!(n.sims[&11].closed.as_ref().unwrap().sub, 6);
    n.sims.remove(&11);
    n.up_with(11, |o| o.gr = Some(GrCap { notification: true, time: 10, ..Default::default() }));
    n.conf("router bgp 65000\n neighbor 10.0.0.11 shutdown message bye");
    let c = n.sims[&11].closed.clone().unwrap();
    assert_eq!((c.code, c.sub, &c.data[..]), (6, 9, &b"\x06\x02\x03bye"[..]));
    n.finish();
}

#[test]
fn shutdown_by_default() {
    let mut n = Net::new(None, &conf(&[], " bgp default shutdown\n neighbor 10.0.0.11 remote-as 65011\n"));
    assert!(n.started.is_empty());
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 shutdown");
    assert_eq!(n.started.len(), 1);
    assert!(n.e.tree.to_text().contains("no neighbor 10.0.0.11 shutdown"));
    n.finish();
}

#[test]
fn as_number_from_the_neighbour() {
    let mut n = Net::new(None, &conf(&[], " neighbor 10.0.0.2 remote-as auto\n neighbor 10.0.0.11 remote-as auto\n neighbor 10.0.0.3 remote-as 65000\n"));
    n.up_with(2, |o| o.asn = 65000);
    n.up_with(11, |o| o.asn = 65011);
    n.up(3);
    let kind = |n: &Net, x: u8| n.e.peer(n.sims[&x].id).kind;
    assert_eq!((kind(&n, 2), kind(&n, 11)), (PeerKind::Ibgp, PeerKind::Ebgp));
    n.send(3, P, "");
    assert_eq!(n.adv(2, P), "-", "iBGP routes are not passed on");
    assert!(n.adv(11, P).contains("path=65000"));
    n.finish();
}

#[test]
fn route_map_clauses() {
    let mut n = net(&[11, 12, 13], "
 address-family ipv4 unicast
  neighbor 10.0.0.12 route-map OUT out
  neighbor 10.0.0.13 route-map SRC out
bgp community alias 65011:7 seven
bgp as-path access-list PRIV permit ^6451
route-map OUT deny 5
 match as-path-count 1
route-map OUT deny 6
 match community-limit 0
route-map OUT permit 10
 match alias seven
 set as-path exclude as-path-access-list PRIV
 set extcommunity color 01:100
 set metric +5
route-map OUT permit 20
 set as-path replace any 9
 set extcommunity nt 1.2.3.4
route-map SRC permit 10
 match src-peer 10.0.0.11
");
    n.send(11, P, "path=65011,64512,5 comm=65011:7");
    assert_eq!(n.adv(12, P), "nh=10.0.0.1 path=65000,65011,5 med=5 comm=65011:7 ecomm=Color:01:100");
    assert_ne!(n.adv(13, P), "-");
    n.send(11, P, "path=65011,3,4 comm=1:1");
    assert!(n.adv(12, P).contains("path=65000,9,9,9") && n.adv(12, P).contains("NT:1.2.3.4"), "{}", n.adv(12, P));
    n.send(11, P, "path=65011 comm=1:1");
    assert_eq!(n.adv(12, P), "-");
    n.send(11, P, "");
    assert_eq!(n.adv(12, P), "-");
    n.send(12, Q, "");
    assert_eq!(n.adv(13, Q), "-");
    n.finish();
}

#[test]
fn as_notation_and_names() {
    let mut n = Net::new(None, "router bgp 1.10 as-notation dot\n bgp router-id 10.0.0.1\n neighbor 10.0.0.11 remote-as 2.5\n");
    n.up(11);
    let o = n.cmd("show bgp summary");
    assert!(o.contains("local AS number 1.10") && o.contains(" 2.5 "), "{o}");
    // The same instance, whatever the notation.
    n.conf("router bgp 1.10\n bgp cluster-id 1.1.1.1");
    assert_eq!(n.e.insts.len(), 1);
}

#[test]
fn rpki_state_for_internal_neighbours() {
    let mut n = net(&[11, 2], " address-family ipv4 unicast\n  neighbor 10.0.0.2 send-community extended rpki\nrpki\n rpki cache tcp a 323 preference 1\n");
    n.send(11, P, "");
    assert!(!n.adv(2, P).contains("ecomm"));
    let rpki = |add| Event::Rpki(crate::rpki::Update { vrf: None, run: 1, server: 0, what: crate::rpki::What::Data { reset: true, add, del: vec![], until: None } });
    let vrp = |asn| crate::rpki::Vrp { prefix: P.parse().unwrap(), max_len: 16, asn };
    n.e.handle(rpki(vec![vrp(65011)]));
    n.run();
    let valid = n.adv(2, P).to_string();
    assert!(valid.contains("ecomm"));
    n.e.handle(rpki(vec![vrp(1)]));
    n.run();
    assert!(n.adv(2, P).contains("ecomm") && n.adv(2, P) != valid);
    n.finish();
}

#[test]
fn rpki_caches_by_vrf_and_commands() {
    use crate::rpki::{Update, What};
    const RPKI: &str = "rpki
 rpki polling_period 100
 rpki cache tcp 192.0.2.1 323 source 192.0.2.9 preference 2
 rpki cache ssh rtr.example 22 user /key /hosts preference 1
exit
vrf red
 rpki
  rpki cache tcp 192.0.2.7 323 preference 1
";
    let mut n = net(&[11], RPKI);
    let vrp = |p: &str, asn| crate::rpki::Vrp { prefix: p.parse().unwrap(), max_len: 24, asn };
    let red = Some("red".to_string());
    let up = |vrf: &Option<String>, run, server, add| Event::Rpki(Update { vrf: vrf.clone(), run, server, what: What::Data { reset: true, add, del: vec![], until: None } });
    assert_eq!(n.cmd("show rpki prefix-table"), "No connection to RPKI cache server.\n");
    n.e.handle(up(&None, 1, 0, vec![vrp("10.0.0.0/8", 1), vrp("2001:db8::/20", 2)]));
    n.e.handle(up(&red, 2, 0, vec![vrp("10.2.0.0/16", 3)]));
    assert!(n.cmd("show rpki prefix-count").contains("IPv4 Prefixes: 1\nNumber of IPv6 Prefixes: 1"));
    let row = format!("{:<40}    16 -  24   3", "10.2.0.0");
    assert!(n.cmd("show rpki prefix-table vrf red").contains(&row), "{}", n.cmd("show rpki prefix-table vrf red"));
    assert!(n.cmd("show rpki as-number 2").contains("2001::"));
    assert!(n.cmd("show rpki prefix 10.9.0.0/16").contains("10.0.0.0"));
    assert!(!n.cmd("show rpki prefix 10.9.0.0/16 5").contains("10.0.0.0"));
    assert!(!n.cmd("show rpki prefix 10.9.0.0/25").contains("10.0.0.0"));
    let o = n.cmd("show rpki cache-connection");
    assert!(o.contains("group 2") && o.contains("192.0.2.1 323 pref 2 (connected)") && o.contains("rpki ssh cache rtr.example 22 pref 1\n"), "{o}");
    assert!(n.cmd("show rpki cache-server").contains("source: 192.0.2.9"));
    assert!(n.cmd("show rpki configuration json").contains("\"pollingPeriodSeconds\": 100"));
    // What a stopped client still sends does not count.
    n.cmd("rpki stop");
    n.e.handle(up(&None, 1, 0, vec![vrp("10.0.0.0/8", 1)]));
    assert_eq!(n.cmd("show rpki prefix-table"), "No connection to RPKI cache server.\n");
    n.cmd("rpki start");
    n.e.handle(up(&None, 3, 1, vec![vrp("10.0.0.0/8", 1)]));
    assert!(n.cmd("show rpki cache-connection").contains("group 1"));
    n.conf("vrf red\n no rpki");
    assert_eq!(n.cmd("show rpki prefix-table vrf red"), "");
    assert!(crate::config::Tree::parse("rpki\n rpki cache tcp a 0x3 preference 1").unwrap().compile().is_err());
    n.finish();
}

#[test]
fn aggregate_survives_other_changes() {
    let mut n = net(&[11, 12], "
 neighbor 10.0.0.11 graceful-shutdown
 bgp max-med administrative 1000
 address-family ipv4 unicast
  aggregate-address 10.20.0.0/16 summary-only
");
    n.send(12, "10.20.1.0/24", "");
    assert!(n.adv(11, "10.20.0.0/16").contains("med=1000"), "{}", n.adv(11, "10.20.0.0/16"));
    n.conf("router bgp 65000\n no neighbor 10.0.0.11 graceful-shutdown\n no bgp max-med administrative");
    assert_ne!(n.adv(11, "10.20.0.0/16"), "-");
    n.finish();
}

#[test]
fn names_of_neighbours_hosts() {
    let mut n = net(&[], " no bgp ebgp-requires-policy\n bgp default show-hostname\n bgp default show-nexthop-hostname\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n");
    n.up_with(11, |o| o.hostname = Some("spine".into()));
    n.up_with(12, |o| o.hostname = Some("leaf".into()));
    n.send(11, "10.1.0.0/16", "");
    let has = |n: &mut Net, c: &str, w: &str| {
        let o = n.cmd(c);
        assert!(o.contains(w), "{c}: {o}");
    };
    has(&mut n, "show bgp ipv4 unicast", "10.0.0.11(spine)\n");
    has(&mut n, "show bgp ipv4 unicast 10.1.0.0/16", "    10.0.0.11(spine) from spine(10.0.0.11) (");
    has(&mut n, "show bgp ipv4 unicast 10.1.0.0/16", " leaf(10.0.0.12)");
    has(&mut n, "show bgp ipv4 unicast 10.1.0.0/16 json", "\"hostname\": \"leaf\"");
    has(&mut n, "show bgp summary", "\nspine(10.0.0.11) 4 ");
    n.conf("router bgp 65000\n no bgp default show-hostname\n no bgp default show-nexthop-hostname\n");
    has(&mut n, "show bgp ipv4 unicast 10.1.0.0/16", "    10.0.0.11 from 10.0.0.11 (");
    n.finish();
}

/// `frr defaults datacenter` before or after the instance, and each of its settings the other way.
#[test]
fn the_other_profile() {
    let conf = |t: &str| {
        let i = crate::config::Tree::parse(t).unwrap().compile().unwrap().0.instances.remove(0);
        let p = i.peers.values().next().unwrap().clone();
        (i.ebgp_requires_policy, i.deterministic_med, i.show_hostname, p.cap_dynamic, (p.keepalive, p.hold, p.connect_retry))
    };
    let bgp = "router bgp 1\n neighbor 10.0.0.2 remote-as 2\n";
    assert_eq!(conf(bgp), (true, false, false, false, (60, 180, 30)));
    let other = (false, true, true, true, (3, 9, 10));
    assert_eq!(conf(&format!("frr defaults datacenter\n{bgp}")), other);
    assert_eq!(conf(&format!("{bgp}exit\nfrr defaults datacenter\n")), other);
    assert_eq!(conf(&format!("{bgp}exit\nfrr defaults traditional\n")), conf(bgp));
    let back = " bgp ebgp-requires-policy\n no bgp deterministic-med\n no bgp default show-hostname\n no bgp default dynamic-capability\n timers bgp 60 180\n neighbor 10.0.0.2 timers connect 30\n";
    assert_eq!(conf(&format!("frr defaults datacenter\n{bgp}{back}")), conf(bgp));
}

/// A file that an old FRR has written keeps the defaults of that time.
#[test]
fn defaults_of_old_versions() {
    let conf = |v: &str| {
        let t = format!("{v}\nrouter bgp 1\n neighbor 10.0.0.2 remote-as 2\n");
        let i = crate::config::Tree::parse(&t).unwrap().compile().unwrap().0.instances.remove(0);
        let first_as = i.peers.values().next().unwrap().enforce_first_as;
        [i.ebgp_requires_policy, i.import_check, i.suppress_duplicates, i.gr_notification, i.hard_admin_reset, first_as]
    };
    for v in ["!", "frr version 10.7.1", "frr version 9.1", "frr version 9.1.3-0~deb12u1", "frr version unknown"] {
        assert_eq!(conf(v), [true; 6], "{v}");
    }
    assert_eq!(conf("frr version 9.0.2"), [true, true, true, true, true, false]);
    assert_eq!(conf("frr version 8.4_git"), [true, true, true, true, true, false]);
    assert_eq!(conf("frr version 8.1"), [true, true, true, false, false, false]);
    assert_eq!(conf("frr version 7.5.1"), [true, true, false, false, false, false]);
    assert_eq!(conf("frr version 7.3"), [false; 6]);
    assert_eq!(conf("frr version 7.3\nfrr defaults datacenter"), [false, true, false, false, false, false]);
}

/// Neighbours without an AS are kept and wait for one, as in FRR.
#[test]
fn without_an_as() {
    let mut n = net(&[11], "");
    n.conf("router bgp 65000\n neighbor G peer-group\n neighbor 10.0.0.12 peer-group G\n neighbor 10.0.0.12 description x\n neighbor eth9 interface\n neighbor 10.0.0.13 remote-as 13");
    let s = n.cmd("show bgp summary");
    let state = |s: &str, who: &str| s.lines().find(|l| l.starts_with(who)).map(|l| l.contains(" Idle ")).unwrap_or_else(|| panic!("{who}: {s}"));
    assert!(state(&s, "10.0.0.12") && state(&s, "eth9") && !s.contains("(Admin)"), "{s}");
    assert!(!n.cmd("show bgp neighbors 10.0.0.12").contains("Administratively"));
    // They stay when somebody else goes.
    n.conf("router bgp 65000\n no neighbor 10.0.0.13 remote-as 13");
    assert!(n.cmd("show bgp summary").contains("10.0.0.12"));
    n.conf("router bgp 65000\n neighbor 10.0.0.12 remote-as 65012");
    n.up(12);
    // Now it goes with its AS.
    n.conf("router bgp 65000\n no neighbor 10.0.0.12 remote-as 65012");
    n.sims.remove(&12);
    let s = n.cmd("show bgp summary");
    assert!(!s.contains("10.0.0.12") && s.contains("eth9"), "{s}");
    // Alone, or in a group that does not exist, it is a mistake.
    for l in ["neighbor 10.0.0.14 description x", "neighbor 10.0.0.14 peer-group NONE"] {
        assert!(n.e.configure(&format!("router bgp 65000\n {l}")).is_err(), "{l}");
    }
    n.finish();
}

#[test]
fn statements_for_all_instances() {
    let conf = |t: &str| crate::config::Tree::parse(t).unwrap().compile().map(|c| c.0.instances);
    let two = "router bgp 1\n bgp router-id 1.1.1.1\nexit\nrouter bgp 1 vrf RED\n bgp session-dscp 10\nexit\n";
    let i = conf(&format!("bgp graceful-shutdown\nbgp session-dscp 8\nbgp suppress-fib-pending\n{two}no bgp ipv6-auto-ra\n")).unwrap();
    assert!(i.iter().all(|i| i.graceful_shutdown && i.suppress_fib_pending && !i.ipv6_auto_ra));
    let i = conf(two).unwrap();
    assert!(i.iter().all(|i| !i.graceful_shutdown && !i.suppress_fib_pending && i.ipv6_auto_ra));
    // Mistakes are found without an instance.
    assert!(conf("bgp session-dscp 99999").is_err());
}
