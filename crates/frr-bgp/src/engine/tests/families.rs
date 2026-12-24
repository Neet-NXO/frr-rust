//! Address families other than IPv4 unicast, and VRF route leaking.

use super::*;
use crate::wire::nlri::vpn_key;

#[test]
fn ipv6_unicast() {
    let mut n = net(&[11, 12, 2], " address-family ipv6 unicast\n neighbor 10.0.0.11 activate\n neighbor 10.0.0.12 activate\n neighbor 10.0.0.2 activate\n network 2001:db8:f::/48\n");
    n.send(11, "2001:db8:1::/48", "nh=fd00::11 med=2");
    assert_eq!(n.adv(2, "2001:db8:1::/48"), "nh=fd00::11 path=65011 med=2 lp=100");
    assert_eq!(n.adv(12, "2001:db8:1::/48"), "nh=::ffff:10.0.0.1 path=65000,65011");
    assert_ne!(n.adv(12, "2001:db8:f::/48"), "-");
    assert_eq!(n.sims[&12].eor.len(), 2);
    n.withdraw(11, "2001:db8:1::/48");
    assert_eq!(n.adv(12, "2001:db8:1::/48"), "-");
    n.finish();
}

#[test]
fn ipv4_routes_with_ipv6_next_hop() {
    let mut n = net(&[], " neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.12 remote-as 65012\n neighbor 10.0.0.2 remote-as 65000\n neighbor 10.0.0.11 capability extended-nexthop\n neighbor 10.0.0.2 capability extended-nexthop\n");
    for p in [11, 12, 2] {
        n.up(p);
    }
    assert_eq!(n.sims[&11].neg.enhe, [V4Unicast]);
    n.send(11, "10.1.0.0/16", "nh=fd00::11");
    assert_eq!(n.adv(2, "10.1.0.0/16"), "nh=fd00::11 path=65011 lp=100");
    assert!(n.adv(12, "10.1.0.0/16").starts_with("nh=10.0.0.1 "));
    n.finish();
}

fn af(f: &str, peers: &[u8]) -> String {
    let mut s = format!(" address-family {f}\n");
    for p in peers {
        s += &format!("  neighbor 10.0.0.{p} activate\n");
    }
    s + " exit-address-family\n"
}

/// Send one route of any family, expect it at 12 and 2, then withdraw it.
fn relay(name: &str, f: Family, item: Nlri, sent: &str, at12: &str, at2: &str) {
    let mut n = net(&[11, 12, 2], &format!(" no bgp default ipv4-unicast\n{}", af(name, &[11, 12, 2])));
    let a = attrs(11, true, sent);
    let d = n.encode(11, f, std::slice::from_ref(&item), Some(&a));
    n.feed(11, &d);
    n.run();
    let key = item.key.as_ref().display(f);
    let got = |n: &Net, p: u8| n.sims[&p].adj.values().next().cloned().unwrap_or_else(|| format!("nothing for {key}"));
    assert_eq!(got(&n, 12), at12, "{name}");
    assert_eq!(got(&n, 2), at2, "{name}");
    assert!(n.cmd(&format!("show bgp {name}")).contains("Displayed 1 routes"), "{name}");
    let d = n.encode(11, f, &[item], None);
    n.feed(11, &d);
    n.run();
    assert!(n.sims[&12].adj.is_empty() && n.sims[&2].adj.is_empty(), "{name}: withdraw");
    n.finish();
}

#[test]
fn other_families_are_relayed() {
    let p4: Prefix = "10.1.0.0/16".parse().unwrap();
    let p6: Prefix = "2001:db8::/32".parse().unwrap();
    let rd = "65000:1".parse().unwrap();
    let it = |key: Key, label: u32| Nlri { key, path_id: 0, label };
    relay("ipv4 multicast", V4Multicast, it(p4.key(), 0), "", "nh=10.0.0.1 path=65000,65011", "nh=10.0.0.11 path=65011 lp=100");
    relay("ipv6 multicast", V6Multicast, it(p6.key(), 0), "nh=fd00::11", "nh=::ffff:10.0.0.1 path=65000,65011", "nh=fd00::11 path=65011 lp=100");
    relay("ipv4 labeled-unicast", V4Labeled, it(p4.key(), 77 << 4 | 1), "", "nh=10.0.0.1 path=65000,65011 label=16", "nh=10.0.0.11 path=65011 lp=100 label=16");
    relay("ipv6 labeled-unicast", V6Labeled, it(p6.key(), 78 << 4 | 1), "nh=fd00::11", "nh=::ffff:10.0.0.1 path=65000,65011 label=16", "nh=fd00::11 path=65011 lp=100 label=16");
    relay("ipv4 vpn", V4Vpn, it(vpn_key(rd, &p4), 79 << 4 | 1), "rt=65000:5", "nh=10.0.0.1 path=65000,65011 ecomm=RT:65000:5 label=79", "nh=10.0.0.11 path=65011 lp=100 ecomm=RT:65000:5 label=79");
    relay("ipv6 vpn", V6Vpn, it(vpn_key(rd, &p6), 80 << 4 | 1), "rt=65000:5 nh=fd00::11", "nh=10.0.0.1 path=65000,65011 ecomm=RT:65000:5 label=80", "nh=fd00::11 path=65011 lp=100 ecomm=RT:65000:5 label=80");
}

/// EVPN type 5 route: RD, ESI, tag, prefix, gateway, label.
fn evpn5(net: [u8; 4], label: u32) -> Vec<u8> {
    let mut v = vec![5, 34, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1];
    v.extend([0; 10]);
    v.extend([0, 0, 0, 0, 24]);
    v.extend(net);
    v.extend([0; 4]);
    v.extend(&label.to_be_bytes()[1..]);
    v
}

#[test]
fn evpn_routes_keep_their_payload() {
    let mut n = net(&[11, 12, 2], &af("l2vpn evpn", &[11, 12, 2]));
    let send = |n: &mut Net, raw: Vec<u8>, a: Option<&str>| {
        let i = Nlri { key: Key::Raw(raw.into()), path_id: 0, label: 0 };
        let a = a.map(|a| attrs(11, true, a));
        let d = n.encode(11, Evpn, &[i], a.as_ref());
        n.feed(11, &d);
        n.run();
    };
    send(&mut n, evpn5([10, 9, 8, 0], 5000), Some("rt=65000:5"));
    assert_eq!(n.sims[&12].adj.len(), 1);
    // eBGP keeps the next hop for EVPN (as FRR does).
    assert!(n.sims[&12].adj.values().next().unwrap().starts_with("nh=10.0.0.11 path=65000,65011"), "{:?}", n.sims[&12].adj);
    // A new label replaces the route instead of adding a second one.
    n.log(2);
    send(&mut n, evpn5([10, 9, 8, 0], 6000), Some("rt=65000:5"));
    assert_eq!((n.sims[&2].adj.len(), n.log(2).len()), (1, 1));
    assert!(n.cmd("show bgp l2vpn evpn").contains("10.9.8.0"));
    send(&mut n, evpn5([10, 9, 8, 0], 0), None);
    assert!(n.sims[&12].adj.is_empty());
    n.finish();
}

#[test]
fn flowspec_routes() {
    // Destination 10.0.1.0/24, protocol 6 (components 1 and 3).
    let raw = vec![1, 24, 10, 0, 1, 3, 0x81, 6];
    let mut n = net(&[11, 12, 2], &af("ipv4 flowspec", &[11, 12, 2]).replacen("  neighbor", "  no neighbor 10.0.0.11 flowspec-validation\n  neighbor", 1));
    let mut a = attrs(11, true, "ecomm=8006000000000000");
    a.flags &= !attr::F_NEXTHOP;
    a.nexthop = attr::NO_NEXTHOP;
    let i = Nlri { key: Key::Raw(raw.into()), path_id: 0, label: 0 };
    let d = n.encode(11, V4Flowspec, std::slice::from_ref(&i), Some(&a));
    n.feed(11, &d);
    n.run();
    assert_eq!((n.sims[&12].adj.len(), n.sims[&2].adj.len()), (1, 1));
    let d = n.encode(11, V4Flowspec, &[i], None);
    n.feed(11, &d);
    n.run();
    assert_eq!(n.sims[&12].adj.len(), 0);
    n.finish();
}

const VRFS: &str = "
 address-family ipv4 vpn
  neighbor 10.0.0.2 activate
 exit-address-family
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.11 remote-as 65011
 address-family ipv4 unicast
  rd vpn export 65000:1
  rt vpn both 65000:100
  label vpn export 1001
  export vpn
  import vpn
router bgp 65000 vrf BLUE
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.12 remote-as 65012
 address-family ipv4 unicast
  rd vpn export 65000:2
  rt vpn import 65000:100
  rt vpn export 65000:200
  import vpn
";

#[test]
fn vrf_leaking_through_vpn() {
    let mut n = net(&[2], VRFS);
    n.up_in(11, 1, |_| {});
    n.up_in(12, 2, |_| {});
    n.send(11, "10.1.0.0/16", "med=4 comm=1:1");
    // Into the VPN table and to the provider edge neighbour.
    assert_eq!(n.sims[&2].adj.len(), 1);
    let (k, v) = n.sims[&2].adj.iter().next().unwrap();
    assert!(k.contains("65000:1") && k.contains("10.1.0.0/16"), "{k}");
    assert_eq!(v, "nh=10.0.0.1 path=65011 med=4 lp=100 comm=1:1 ecomm=RT:65000:100 label=1001");
    // Into the other VRF by route target, then out to its neighbour.
    assert!(n.adv(12, "10.1.0.0/16").starts_with("nh=10.0.0.1 path=65000,65011 med=4 comm=1:1 ecomm=RT:65000:100"), "{}", n.adv(12, "10.1.0.0/16"));
    // BLUE does not export.
    n.send(12, "10.2.0.0/16", "");
    assert_eq!((n.adv(11, "10.2.0.0/16"), n.sims[&2].adj.len()), ("-", 1));
    // A VPN route from the core reaches both importing VRFs.
    let i = Nlri { key: vpn_key("65009:9".parse().unwrap(), &"10.3.0.0/16".parse().unwrap()), path_id: 0, label: 55 << 4 | 1 };
    let d = n.encode(2, V4Vpn, std::slice::from_ref(&i), Some(&attrs(2, false, "rt=65000:100 path=7")));
    n.feed(2, &d);
    n.run();
    assert!(n.adv(11, "10.3.0.0/16").starts_with("nh=10.0.0.1 path=65000,7"));
    assert_ne!(n.adv(12, "10.3.0.0/16"), "-");
    let d = n.encode(2, V4Vpn, &[i], None);
    n.feed(2, &d);
    n.run();
    assert_eq!((n.adv(11, "10.3.0.0/16"), n.adv(12, "10.3.0.0/16")), ("-", "-"));
    // Changed route targets take effect at once.
    n.conf("router bgp 65000 vrf BLUE\n address-family ipv4 unicast\n no rt vpn import 65000:100\n rt vpn import 65000:300");
    assert_eq!(n.adv(12, "10.1.0.0/16"), "-");
    n.withdraw(11, "10.1.0.0/16");
    assert_eq!(n.sims[&2].adj.len(), 0);
    n.finish();
}

#[test]
fn vrf_import_by_name() {
    let mut n = net(&[13], "
router bgp 65000 vrf RED
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.11 remote-as 65011
router bgp 65000 vrf BLUE
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 10.0.0.12 remote-as 65012
 address-family ipv4 unicast
  import vrf RED
  import vrf default
");
    n.up_in(11, 1, |_| {});
    n.up_in(12, 2, |_| {});
    n.send(11, "10.1.0.0/16", "");
    n.send(13, "10.2.0.0/16", "");
    assert_eq!(n.adv(12, "10.1.0.0/16"), "nh=10.0.0.1 path=65000,65011");
    assert!(n.adv(12, "10.2.0.0/16").starts_with("nh=10.0.0.1 path=65000,65013"));
    assert_eq!(n.adv(13, "10.1.0.0/16"), "-");
    n.lost(11);
    assert_eq!(n.adv(12, "10.1.0.0/16"), "-");
    n.finish();
}
