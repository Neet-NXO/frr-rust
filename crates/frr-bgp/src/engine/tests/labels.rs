//! Labels of our own, as the routing information base sees them.

use super::rib::{link, nh, start, Mock};
use super::*;
use crate::wire::nlri::vpn_key;
use rib_api::VrfInfo;

const P: &str = "10.1.0.0/16";

impl Mock {
    fn label(&self, l: u32) -> String {
        self.labels.lock().unwrap().get(&l).cloned().unwrap_or("-".into())
    }
}

pub(super) fn give(n: &mut Net, start: u32, size: u32) {
    n.e.handle(Event::Rib(RibEvent::Labels { start, size }));
    n.run();
}

fn vrf(n: &mut Net, id: u32, name: &str) {
    n.e.handle(Event::Rib(RibEvent::Vrf(VrfInfo { id: VrfId(id), name: name.into(), table: 1000 + id, router_id: None })));
    n.run();
}

fn send(n: &mut Net, p: u8, f: Family, key: Key, label: u32, a: Option<&str>) {
    let i = Nlri { key, path_id: 0, label: label << 4 | 1 };
    let a = a.map(|a| attrs(p, p > 10, a));
    let d = n.encode(p, f, &[i], a.as_ref());
    n.feed(p, &d);
    n.run();
}

fn only(n: &Net, p: u8) -> String {
    let v: Vec<_> = n.sims[&p].adj.values().cloned().collect();
    v.join(" | ")
}

fn labeled(peers: &[u8]) -> String {
    let mut s = String::from(" no bgp default ipv4-unicast\n address-family ipv4 labeled-unicast\n");
    for p in peers {
        s += &format!("  neighbor 10.0.0.{p} activate\n");
    }
    s + " exit-address-family\n"
}

#[test]
fn labeled_unicast_swaps() {
    let (mut n, m) = start(&[11, 12], &labeled(&[11, 12]));
    let p: Prefix = P.parse().unwrap();
    send(&mut n, 11, V4Labeled, p.key(), 77, Some(""));
    assert!(m.ranges.lock().unwrap().is_empty(), "no label for a route that is not usable");
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(*m.ranges.lock().unwrap(), ["allocate 64"]);
    // Not announced before there is a label.
    assert_eq!((m.get(0, P), only(&n, 12)), ("10.0.0.11/[77] [20/0]".into(), String::new()));
    give(&mut n, 5000, 64);
    assert_eq!(m.label(5000), "10.0.0.11/[77]");
    assert_eq!(only(&n, 12), "nh=10.0.0.1 path=65000,65011 label=5000");
    // Their label changes, ours does not.
    n.log(12);
    send(&mut n, 11, V4Labeled, p.key(), 78, Some(""));
    assert_eq!((m.label(5000).as_str(), n.log(12).len()), ("10.0.0.11/[78]", 0));
    // Implicit null: nothing is pushed.
    send(&mut n, 11, V4Labeled, p.key(), 3, Some(""));
    assert_eq!((m.label(5000), m.get(0, P)), ("10.0.0.11".into(), "10.0.0.11 [20/0]".into()));
    send(&mut n, 11, V4Labeled, p.key(), 0, None);
    assert_eq!((m.label(5000), only(&n, 12)), ("-".into(), String::new()));
    n.finish();
}

/// Labeled routes are in the same table as others, but have a restart of their own.
#[test]
fn neighbours_restart() {
    let (mut n, m) = start(&[12], &(labeled(&[11, 12]) + " neighbor 10.0.0.11 remote-as 65011\n bgp long-lived-graceful-restart stale-time 500\n"));
    let gr = |o: &mut Open| {
        o.gr = Some(GrCap { restarting: false, notification: true, time: 100, families: vec![(V4Labeled, true)] });
        o.llgr = vec![(V4Labeled, true, 1000)];
    };
    n.up_with(11, gr);
    let p: Prefix = P.parse().unwrap();
    send(&mut n, 11, V4Labeled, p.key(), 77, Some(""));
    nh(&mut n, 0, 11, true, true, 0);
    let stale = |n: &mut Net| n.cmd("show bgp ipv4 labeled-unicast").contains(" S>  10.1.0.0/16");
    let id = n.e.by_addr[&(0, ip(11))];
    n.lost(11);
    n.up_with(11, gr);
    n.run();
    assert!(stale(&mut n), "until End-of-RIB");
    n.lost(11);
    n.e.peer_mut(id).gr_until = Some(Instant::now());
    n.e.tick();
    n.run();
    assert!(stale(&mut n), "for long");
    n.up_with(11, gr);
    n.eor(11, V4Labeled);
    assert_eq!(m.get(0, P), "-");
    n.finish();
}

#[test]
fn label_index_uses_the_global_block() {
    let (mut n, m) = start(&[11, 12], &(labeled(&[11, 12]) + "mpls label global-block 16000 16999\n"));
    assert_eq!(*m.ranges.lock().unwrap(), ["reserve 16000+1000"]);
    n.e.handle(Event::Rib(RibEvent::Labels { start: 16000, size: 1000 }));
    let mut a = attrs(11, true, "");
    attr::set_label_index(&mut a, 7);
    let i = Nlri { key: P.parse::<Prefix>().unwrap().key(), path_id: 0, label: 77 << 4 | 1 };
    let d = n.encode(11, V4Labeled, &[i], Some(&a));
    n.feed(11, &d);
    n.run();
    nh(&mut n, 0, 11, true, true, 0);
    assert_eq!(m.label(16007), "10.0.0.11/[77]");
    assert!(only(&n, 12).contains("label=16007"), "{}", only(&n, 12));
    n.conf("mpls label global-block 20000 20999");
    assert_eq!((m.label(16007).as_str(), m.label(20007).as_str()), ("-", "10.0.0.11/[77]"));
    assert_eq!(m.ranges.lock().unwrap()[1..], ["release 16000+1000", "reserve 20000+1000"]);
    n.finish();
}

const VRFS: &str = " address-family ipv4 vpn
  neighbor 10.0.0.2 activate
 exit-address-family
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.11 remote-as 65011
 address-family ipv4 unicast
  rd vpn export 65000:1
  rt vpn both 65000:100
  label vpn export auto
  export vpn
  import vpn
";

pub(super) fn pe() -> (Net, Arc<Mock>) {
    let (mut n, m) = start(&[2], VRFS);
    vrf(&mut n, 7, "RED");
    n.up_in(11, 1, |_| {});
    n.run();
    (n, m)
}

#[test]
fn vrf_label() {
    let (mut n, m) = pe();
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(only(&n, 2), "", "waits for a label");
    give(&mut n, 100, 64);
    assert_eq!(m.label(100), "vrf 7");
    assert_eq!(only(&n, 2), "nh=10.0.0.1 path=65011 lp=100 ecomm=RT:65000:100 label=100");
    // The other direction: push the label of the other end.
    let k = vpn_key("65009:1".parse().unwrap(), &"10.9.0.0/16".parse().unwrap());
    send(&mut n, 2, V4Vpn, k.clone(), 55, Some("rt=65000:100"));
    n.e.handle(Event::Rib(RibEvent::NextHop(rib_api::NextHopStatus {
        vrf: VrfId::DEFAULT, addr: ip(2), reachable: true, connected: false, metric: 10, ifindexes: vec![3], color: 0,
        labels: rib_api::Labels::new(&[900]).unwrap(), nexthops: vec![], distance: 110, prefix: None, gateways: vec![], learned: None,
    })));
    n.run();
    assert_eq!(m.get(7, "10.9.0.0/16"), "10.0.0.2@0/[55] [200/0] recursive");
    n.conf("router bgp 65000 vrf RED\n address-family ipv4 unicast\n label vpn export 2000");
    assert_eq!((m.label(100).as_str(), m.label(2000).as_str()), ("-", "vrf 7"));
    assert!(only(&n, 2).contains("label=2000"));
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "RED".into() }));
    n.run();
    assert_eq!((m.label(2000), only(&n, 2)), ("-".into(), String::new()));
    n.finish();
}

#[test]
fn label_per_next_hop() {
    let (mut n, m) = pe();
    n.conf("router bgp 65000 vrf RED\n address-family ipv4 unicast\n label vpn export allocation-mode per-nexthop");
    give(&mut n, 100, 64);
    n.send(11, P, "");
    n.send(11, "10.2.0.0/16", "nh=10.0.0.50");
    n.send(11, "10.3.0.0/16", "");
    assert_eq!(only(&n, 2), "");
    nh(&mut n, 7, 11, true, true, 0);
    nh(&mut n, 7, 50, true, true, 0);
    let got = only(&n, 2);
    assert_eq!((got.matches("label=101").count(), got.matches("label=102").count()), (2, 1), "{got}");
    assert_eq!((m.label(100).as_str(), m.label(101).as_str(), m.label(102).as_str()), ("vrf 7", "10.0.0.11@7", "10.0.0.50@7"));
    n.finish();
}

#[test]
fn vpn_label_is_swapped_between_domains() {
    let (mut n, m) = start(&[2, 11], " address-family ipv4 vpn\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.2 next-hop-self\n  neighbor 10.0.0.11 activate\n exit-address-family\ninterface eth0\n mpls bgp forwarding\n mpls bgp l3vpn-multi-domain-switching\n");
    link(&mut n, 3, "eth0", &[], true);
    n.e.handle(Event::Rib(RibEvent::NextHop(rib_api::NextHopStatus {
        vrf: VrfId::DEFAULT, addr: ip(11), reachable: true, connected: true, metric: 0, ifindexes: vec![3], color: 0,
        labels: Default::default(), nexthops: vec![], distance: 0, prefix: None, gateways: vec![], learned: None,
    })));
    give(&mut n, 300, 64);
    let k = vpn_key("65009:1".parse().unwrap(), &"10.9.0.0/16".parse().unwrap());
    send(&mut n, 11, V4Vpn, k, 55, Some("rt=65000:100"));
    n.e.handle(Event::Rib(RibEvent::NextHop(rib_api::NextHopStatus {
        vrf: VrfId::DEFAULT, addr: ip(11), reachable: true, connected: true, metric: 0, ifindexes: vec![3], color: 0,
        labels: Default::default(), nexthops: vec![], distance: 0, prefix: None, gateways: vec![], learned: None,
    })));
    n.run();
    assert_eq!(m.label(300), "10.0.0.11/[55]");
    assert!(only(&n, 2).starts_with("nh=10.0.0.1 ") && only(&n, 2).ends_with("label=300"), "{}", only(&n, 2));
    n.finish();
}

#[test]
fn suppressed_routes_are_not_exported() {
    let (mut n, _) = pe();
    n.conf("router bgp 65000 vrf RED\n address-family ipv4 unicast\n label vpn export 99\n aggregate-address 10.0.0.0/8 summary-only");
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(n.sims[&2].adj.keys().filter(|k| k.contains("10.1.0.0/16")).count(), 0);
    assert_eq!(n.sims[&2].adj.len(), 1);
    n.conf("router bgp 65000 vrf RED\n address-family ipv4 unicast\n no aggregate-address 10.0.0.0/8 summary-only");
    assert!(n.sims[&2].adj.keys().all(|k| k.contains("10.1.0.0/16")) && n.sims[&2].adj.len() == 1, "{:?}", n.sims[&2].adj);
    n.finish();
}

/// `mpls label bind`
#[test]
fn labels_from_the_configuration() {
    let (mut n, m) = start(&[11, 12], &labeled(&[11, 12]));
    let p: Prefix = P.parse().unwrap();
    let bind = |n: &mut Net, l: &[u32]| {
        let all = l.iter().map(|l| (P.parse().unwrap(), *l)).collect();
        n.e.handle(Event::Rib(RibEvent::LabelBindings(all)));
        n.run();
    };
    bind(&mut n, &[100]);
    send(&mut n, 11, V4Labeled, p.key(), 77, Some(""));
    nh(&mut n, 0, 11, true, true, 0);
    // Without asking for labels.
    assert!(m.ranges.lock().unwrap().is_empty());
    assert_eq!((m.label(100).as_str(), only(&n, 12).as_str()), ("10.0.0.11/[77]", "nh=10.0.0.1 path=65000,65011 label=100"));
    bind(&mut n, &[101]);
    assert_eq!((m.label(100).as_str(), m.label(101).as_str(), only(&n, 12).as_str()), ("-", "10.0.0.11/[77]", "nh=10.0.0.1 path=65000,65011 label=101"));
    // A null label has no entry in the label table.
    bind(&mut n, &[3]);
    assert_eq!((m.label(101).as_str(), m.label(3).as_str(), only(&n, 12).as_str()), ("-", "-", "nh=10.0.0.1 path=65000,65011 label=3"));
    // No longer: one from the pool.
    bind(&mut n, &[]);
    give(&mut n, 5000, 64);
    assert_eq!((m.label(5000).as_str(), only(&n, 12).as_str()), ("10.0.0.11/[77]", "nh=10.0.0.1 path=65000,65011 label=5000"));
    bind(&mut n, &[100]);
    assert_eq!((m.label(5000).as_str(), m.label(100).as_str()), ("-", "10.0.0.11/[77]"));
    n.finish();
}

#[test]
fn statements_in_the_labeled_family() {
    let mut n = net(&[], " no bgp default ipv4-unicast\n neighbor 10.0.0.11 remote-as 65011\n address-family ipv4 labeled-unicast\n neighbor 10.0.0.11 activate\n network 10.5.0.0/16\n");
    n.up(11);
    n.run();
    assert_eq!(only(&n, 11), "nh=10.0.0.1 path=65000 med=0 label=3");
    let mut t = crate::config::Tree::default();
    t.set(&["router bgp 1"], "neighbor 10.0.0.1 remote-as 2").unwrap();
    t.set(&["router bgp 1", "address-family ipv4 labeled-unicast"], "neighbor 10.0.0.1 activate").unwrap();
    assert!(t.compile().unwrap_err().contains("cannot activate both"));
    n.finish();
}

/// Router with the VRF RED, which exports into SRv6. RED's own segment is `sid`.
fn srv6(sid: &str) -> (Net, Arc<Mock>) {
    let more = VRFS.replace("  label vpn export auto\n", &format!("  {sid}\n")).replace(" address-family ipv4 vpn", " segment-routing srv6\n  locator MAIN\n exit\n address-family ipv4 vpn");
    let (mut n, m) = start(&[2], &more);
    vrf(&mut n, 7, "RED");
    n.up_in(11, 1, |_| {});
    n.run();
    (n, m)
}

fn locator(n: &mut Net, prefix: &str) {
    n.e.handle(Event::Rib(RibEvent::Locator(rib_api::Locator {
        name: "MAIN".into(), prefix: prefix.parse().unwrap(), block_len: 32, node_len: 16, func_len: 16, usid: true, psp: false,
    })));
    n.run();
}

fn sids(m: &Mock) -> String {
    m.sids.lock().unwrap().iter().map(|(s, a)| format!("{s} {a}")).collect::<Vec<_>>().join(" | ")
}

fn psid(sid: &str, transposed: bool) -> String {
    let s: std::net::Ipv6Addr = sid.parse().unwrap();
    let s: String = s.octets().iter().map(|b| format!("{b:02x}")).collect();
    format!("psid=0500220001001e00{s}00003f0001000620101000{}", if transposed { "1030" } else { "0000" })
}

#[test]
fn srv6_vpn_exports_a_segment() {
    let (mut n, m) = srv6("sid vpn export 300");
    assert!(m.sub.lock().unwrap().as_ref().unwrap().locators);
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!((only(&n, 2), sids(&m)), (String::new(), String::new()), "waits for the locator");
    locator(&mut n, "fc00:0:1::/48");
    assert_eq!(sids(&m), "fc00:0:1:12c:: EndDt4(VrfId(7))");
    let a = only(&n, 2);
    assert!(a.contains("fc000000000100000000000000000000") && a.ends_with("label=4800"), "{a}");
    // The locator moves, and the segment with it.
    locator(&mut n, "fc00:0:2::/48");
    assert_eq!(sids(&m), "fc00:0:2:12c:: EndDt4(VrfId(7))");
    assert!(only(&n, 2).contains("fc000000000200000000000000000000"));
    // The RIB refuses it.
    n.e.handle(Event::Rib(RibEvent::SidFailed { sid: "fc00:0:2:12c::".parse().unwrap(), error: "in use".into() }));
    n.run();
    n.e.handle(Event::Rib(RibEvent::LocatorGone { name: "MAIN".into() }));
    n.run();
    assert_eq!((only(&n, 2), sids(&m)), (String::new(), String::new()));
    n.finish();
}

#[test]
fn srv6_per_vrf_and_explicit_segments() {
    let (mut n, m) = srv6("exit\n sid vpn per-vrf export auto\n address-family ipv4 unicast");
    locator(&mut n, "fc00:0:1::/48");
    n.send(11, P, "");
    nh(&mut n, 7, 11, true, true, 0);
    assert_eq!(sids(&m), "fc00:0:1:e000:: EndDt46(VrfId(7))");
    assert!(only(&n, 2).ends_with("label=917504"), "{}", only(&n, 2));
    n.conf("router bgp 65000 vrf RED\n no sid vpn per-vrf export auto\n address-family ipv4 unicast\n sid vpn export explicit fc00:0:1:fe01::");
    assert_eq!(sids(&m), "fc00:0:1:fe01:: EndDt4(VrfId(7))");
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "RED".into() }));
    n.run();
    assert_eq!((only(&n, 2), sids(&m)), (String::new(), String::new()));
    n.finish();
}

#[test]
fn srv6_import_encapsulates() {
    let (mut n, m) = srv6("sid vpn export 300");
    locator(&mut n, "fc00:0:1::/48");
    let k = vpn_key("65009:1".parse().unwrap(), &"10.9.0.0/16".parse().unwrap());
    send(&mut n, 2, V4Vpn, k.clone(), 0xe0010, Some(&format!("rt=65000:100 {}", psid("fc00:0:9::", true))));
    let sid: IpAddr = "fc00:0:9:e001::".parse().unwrap();
    let reach = |n: &mut Net, reachable| {
        n.e.handle(Event::Rib(RibEvent::NextHop(rib_api::NextHopStatus {
            vrf: VrfId::DEFAULT, addr: sid, reachable, connected: false, metric: 10, ifindexes: vec![3], color: 0,
            labels: Default::default(), nexthops: vec![], distance: 110, prefix: None, gateways: vec![], learned: None,
        })));
        n.run();
    };
    // It is the segment that has to be reachable, not the BGP next hop.
    nh(&mut n, 0, 2, true, true, 0);
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    reach(&mut n, true);
    assert_eq!(m.get(7, "10.9.0.0/16"), "seg6 [fc00:0:9:e001::] [200/0] recursive");
    n.conf("router bgp 65000\n segment-routing srv6\n encap-behavior H_Encaps_Red");
    assert_eq!(m.get(7, "10.9.0.0/16"), "seg6 [fc00:0:9:e001::] reduced [200/0] recursive");
    reach(&mut n, false);
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    // Complete, without a part in the label.
    reach(&mut n, true);
    send(&mut n, 2, V4Vpn, k.clone(), 3, Some(&format!("rt=65000:100 {}", psid("fc00:0:9:e001::", false))));
    assert_eq!(m.get(7, "10.9.0.0/16"), "seg6 [fc00:0:9:e001::] reduced [200/0] recursive");
    send(&mut n, 2, V4Vpn, k, 0, None);
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    n.finish();
}

#[test]
fn srv6_statements_that_exclude_each_other() {
    let vrf = "router bgp 1 vrf X\n address-family ipv4 unicast\n  sid vpn export auto\n exit-address-family\n sid vpn per-vrf export auto\n";
    let default = "router bgp 1\n address-family ipv4 unicast\n  sid export auto\n  sid vpn export auto\n";
    let other = "router bgp 1 vrf X\n address-family ipv4 unicast\n  sid export auto\n";
    for (c, e) in [(vrf, "per-vrf"), (default, "mutually exclusive"), (other, "default VRF")] {
        let r = crate::config::Tree::parse(c).and_then(|t| t.compile().map(|_| ()));
        assert!(r.as_ref().is_err_and(|x| x.to_string().contains(e)), "{r:?}");
    }
}
