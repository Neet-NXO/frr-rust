//! EVPN: routes for local networks, and what remote ones lead to.

use super::rib::{nh, start, Mock};
use super::*;
use crate::engine::evpn::{Kind, Nlri as Route};
use rib_api::{Esi, LocalMac, MacFlags, SegmentInfo, VniInfo, VrfInfo};

const M1: rib_api::Mac = [2, 0, 0, 0, 0, 1];
const M2: rib_api::Mac = [2, 0, 0, 0, 0, 2];
const ES: Esi = [0, 1, 2, 3, 4, 5, 6, 0, 0, 7];

fn vtep(n: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(10, 0, 0, n))
}

fn vni(v: u32, l3: bool, vrf: u32) -> RibEvent {
    let router_mac = Some(if l3 { [2, 0, 0, 0, 1, v as u8] } else { [2, 0, 0, 0, 2, v as u8] });
    RibEvent::Vni(VniInfo { vni: v, l3, up: true, vrf: VrfId(vrf), local_vtep: Some(vtep(1)), svi: 100 + v, router_mac, prefixes_only: false })
}

fn mac(v: u32, mac: rib_api::Mac, ip: Option<&str>, seq: u32) -> LocalMac {
    LocalMac { vni: v, mac, ip: ip.map(|i| i.parse().unwrap()), flags: MacFlags::default(), seq, esi: None }
}

/// Networks 10 (in VRF red with 50 between routers) and 20.
fn setup(more: &str) -> (Net, Arc<Mock>) {
    let af = " address-family l2vpn evpn\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.3 activate\n  neighbor 10.0.0.11 activate\n  advertise-all-vni\n";
    let (mut n, m) = start(&[2, 3, 11], &format!("{af}{more}"));
    assert!(m.sub.lock().unwrap().as_ref().unwrap().evpn);
    n.e.handle(Event::Rib(RibEvent::Vrf(VrfInfo { id: VrfId(7), name: "red".into(), ..vrf0() })));
    for v in [vni(10, false, 7), vni(20, false, 0), vni(50, true, 7)] {
        n.e.handle(Event::Rib(v));
    }
    n.run();
    (n, m)
}

fn vrf0() -> VrfInfo {
    VrfInfo { id: VrfId(0), name: "default".into(), table: 254, router_id: None }
}

impl Net {
    fn rib(&mut self, e: RibEvent) {
        self.e.handle(Event::Rib(e));
        self.run();
    }
    fn evpn(&mut self, from: u8, r: &Route, a: Option<&str>) {
        let i = Nlri { key: Key::Raw(r.encode().into()), path_id: 0, label: 0 };
        let a = a.map(|a| attrs(from, self.sims[&from].ebgp, a));
        let d = self.encode(from, Evpn, &[i], a.as_ref());
        self.feed(from, &d);
        self.run();
        nh(self, 0, from, true, true, 0);
    }
    fn evpn_adv(&self, to: u8) -> String {
        self.sims[&to].adj.iter().filter(|x| x.0.contains(":[")).map(|(k, v)| format!("{k} {v}\n")).collect()
    }
}

fn route(kind: Kind) -> Route {
    Route { rd: "10.0.0.2:5".parse().unwrap(), esi: [0; 10], tag: 0, kind }
}

fn host(m: rib_api::Mac, ip: Option<&str>, vni: u32, l3: u32) -> Route {
    route(Kind::Host { mac: m, ip: ip.map(|i| i.parse().unwrap()), vni, l3 })
}

#[test]
fn nlri_round_trip() {
    for k in [
        Kind::Ead { label: 7 },
        Kind::Host { mac: M1, ip: None, vni: 5, l3: 0 },
        Kind::Host { mac: M1, ip: Some(vtep(4)), vni: 5, l3: 9 },
        Kind::Host { mac: M1, ip: Some("2001:db8::1".parse().unwrap()), vni: 5, l3: 9 },
        Kind::Flood { ip: vtep(4) },
        Kind::Prefix { prefix: "10.0.0.0/8".parse().unwrap(), gateway: None, vni: 3 },
        Kind::Prefix { prefix: "2001:db8::/32".parse().unwrap(), gateway: Some("2001:db8::1".parse().unwrap()), vni: 3 },
    ] {
        let r = Route { tag: 3, ..route(k) };
        assert_eq!(Route::parse(&r.encode()), Some(r));
    }
    let r = Route { esi: ES, ..route(Kind::Es { ip: vtep(4) }) };
    assert_eq!(Route::parse(&r.encode()), Some(r));
    assert_eq!(Route::parse(&[2, 3, 0, 0, 0]), None);
}

#[test]
fn local_networks_and_hosts_are_announced() {
    let (mut n, m) = setup("");
    let a = n.evpn_adv(2);
    assert_eq!(a.lines().count(), 2, "{a}");
    assert!(a.contains(":[3]:[0]:[32]:[10.0.0.1] nh=10.0.0.1 path=") && a.contains("RT:65000:10") && a.contains("ET:8"), "{a}");
    // eBGP neighbours get the same next hop.
    assert!(n.evpn_adv(11).contains("nh=10.0.0.1 path=65000 "), "{}", n.evpn_adv(11));
    n.rib(RibEvent::LocalMac(mac(10, M1, None, 0)));
    n.rib(RibEvent::LocalMac(mac(10, M1, Some("192.168.1.5"), 3)));
    let a = n.evpn_adv(2);
    let l: Vec<&str> = a.lines().filter(|l| l.contains(":[2]:")).collect();
    assert!(l[0].contains("[48]:[02:00:00:00:00:01] ") && l[0].contains("RT:65000:10") && !l[0].contains("RT:65000:50"), "{a}");
    // With an address also for the VRF.
    assert!(l[1].contains("[32]:[192.168.1.5]") && l[1].contains("RT:65000:50") && l[1].contains("Rmac:02:00:00:00:01:32") && l[1].contains("MM:3"), "{a}");
    n.rib(RibEvent::LocalMacGone { vni: 10, mac: M1, ip: Some("192.168.1.5".parse().unwrap()) });
    assert_eq!(n.evpn_adv(2).matches(":[2]:").count(), 1);
    // Configured values.
    n.conf("router bgp 65000\n address-family l2vpn evpn\n vni 10\n rd 1:1\n route-target import 5:5\n route-target export 6:6 7:7\n exit-vni\n mac-vrf soo 9:9");
    let a = n.evpn_adv(2);
    let l: Vec<&str> = a.lines().filter(|l| l.starts_with("1:1:")).collect();
    assert_eq!(l.len(), 2, "{a}");
    assert!(l.iter().all(|l| l.contains("RT:6:6") && l.contains("RT:7:7") && l.contains("SoO:9:9") && !l.contains("RT:65000:10")), "{a}");
    n.conf("router bgp 65000\n address-family l2vpn evpn\n flooding disable");
    assert_eq!(n.evpn_adv(2).matches(":[3]:").count(), 0);
    n.conf("router bgp 65000\n address-family l2vpn evpn\n no flooding disable");
    n.rib(RibEvent::VniGone { vni: 10 });
    assert_eq!(n.evpn_adv(2).lines().count(), 1);
    n.conf("router bgp 65000\n address-family l2vpn evpn\n no advertise-all-vni");
    assert_eq!(n.evpn_adv(2), "");
    assert_eq!(m.overlay(), "");
    n.finish();
}

#[test]
fn gateway_addresses() {
    let (mut n, _m) = setup("  advertise-svi-ip\n");
    super::rib::link(&mut n, 110, "br10", &["192.168.1.1/24", "fe80::1/64"], true);
    let a = n.evpn_adv(2);
    let l: Vec<&str> = a.lines().filter(|l| l.contains(":[2]:")).collect();
    assert!(l.len() == 1 && l[0].contains("[02:00:00:00:02:0a]:[32]:[192.168.1.1]") && !l[0].contains("Default"), "{a}");
    n.conf("router bgp 65000\n address-family l2vpn evpn\n vni 10\n advertise-default-gw");
    assert!(n.evpn_adv(2).contains("Default,Gateway"));
    n.finish();
}

#[test]
fn remote_hosts_and_endpoints() {
    let (mut n, m) = setup("");
    n.evpn(2, &route(Kind::Flood { ip: vtep(2) }), Some("rt=65000:10"));
    assert_eq!(m.overlay(), "10 flood 10.0.0.2=\n");
    // Any AS number will do for an automatic target.
    n.evpn(11, &host(M1, None, 10, 0), Some("rt=65011:10"));
    n.evpn(11, &host(M1, Some("192.168.1.9"), 10, 50), Some("rt=65011:10"));
    assert_eq!(m.overlay(), "10 02:00:00:00:00:01=10.0.0.11 seq 0\n10 02:00:00:00:00:01 192.168.1.9=10.0.0.11 seq 0\n10 flood 10.0.0.2=\n");
    // The host moved: a higher sequence number wins.
    n.evpn(2, &host(M1, None, 10, 0), Some("rt=65000:10 ecomm=0600000000000004"));
    assert!(m.overlay().contains("10 02:00:00:00:00:01=10.0.0.2 seq 4\n"), "{}", m.overlay());
    // It is here with a yet higher one, and then moves away again.
    n.rib(RibEvent::LocalMac(mac(10, M1, None, 5)));
    assert!(!m.overlay().contains("10 02:00:00:00:00:01=") && n.evpn_adv(3).contains("MM:5"), "{}", m.overlay());
    n.evpn(2, &host(M1, None, 10, 0), Some("rt=65000:10 ecomm=0600000000000006"));
    assert!(m.overlay().contains("10 02:00:00:00:00:01=10.0.0.2 seq 6\n"), "{}", m.overlay());
    assert!(!n.evpn_adv(3).contains("MM:5"), "{}", n.evpn_adv(3));
    n.rib(RibEvent::LocalMacGone { vni: 10, mac: M1, ip: None });
    // Sticky ones do not move.
    n.evpn(11, &host(M1, None, 10, 0), Some("rt=65011:10 ecomm=0600010000000000"));
    assert!(m.overlay().contains("10 02:00:00:00:00:01=10.0.0.11 seq 0 sticky\n"), "{}", m.overlay());
    // The address is used by another host.
    n.evpn(2, &host(M2, Some("192.168.1.9"), 10, 50), Some("rt=65000:10 ecomm=0600000000000001"));
    assert!(m.overlay().contains("10 02:00:00:00:00:02 192.168.1.9=10.0.0.2 seq 1\n") && !m.overlay().contains(":01 192"), "{}", m.overlay());
    // Unreachable endpoints are of no use.
    nh(&mut n, 0, 2, false, false, 0);
    assert!(!m.overlay().contains("10.0.0.2"), "{}", m.overlay());
    nh(&mut n, 0, 2, true, true, 0);
    // Import another target only.
    n.conf("router bgp 65000\n address-family l2vpn evpn\n vni 10\n route-target import 5:5");
    assert_eq!(m.overlay(), "");
    n.conf("router bgp 65000\n address-family l2vpn evpn\n vni 10\n no route-target import 5:5");
    assert_eq!(m.overlay().lines().count(), 4, "{}", m.overlay());
    n.conf("router bgp 65000\n address-family l2vpn evpn\n flooding disable");
    assert!(!m.overlay().contains("flood"));
    n.lost(2);
    n.lost(11);
    assert_eq!(m.overlay(), "");
    n.finish();
}

#[test]
fn routes_between_vrfs() {
    let (mut n, m) = setup("router bgp 65000 vrf red\n address-family ipv4 unicast\n  network 172.16.0.0/16\n exit-address-family\n address-family l2vpn evpn\n  advertise ipv4 unicast\n");
    n.conf("router bgp 65000 vrf red\n no bgp network import-check");
    let own = n.evpn_adv(2).lines().find(|l| l.contains(":[5]:")).unwrap_or("-").to_string();
    assert!(own.contains("[5]:[0]:[16]:[172.16.0.0] nh=10.0.0.1 path=") && own.contains("RT:65000:50") && own.contains("Rmac:02:00:00:00:01:32"), "{own}");
    let p = |g: Option<&str>| route(Kind::Prefix { prefix: "10.9.0.0/16".parse().unwrap(), gateway: g.map(|g| g.parse().unwrap()), vni: 50 });
    n.evpn(2, &p(None), Some("rt=65000:50 ecomm=0603020000000022"));
    assert_eq!(m.get(7, "10.9.0.0/16"), "10.0.0.2/vni 50 02:00:00:00:00:22 [200/0] recursive");
    // It does not go back.
    assert!(!n.evpn_adv(3).contains("10.9.0.0"));
    n.evpn(11, &host(M1, Some("192.168.1.9"), 10, 50), Some("rt=65011:50 ecomm=0603020000000033"));
    assert_eq!(m.get(7, "192.168.1.9/32"), "10.0.0.11/vni 50 02:00:00:00:00:33 [20/0]");
    // Through a gateway in the VRF.
    n.evpn(2, &p(Some("192.168.1.9")), Some("rt=65000:50"));
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    let there = || RibEvent::NextHop(rib_api::NextHopStatus { vrf: VrfId(7), addr: "192.168.1.9".parse().unwrap(), reachable: true, connected: true, metric: 0, ifindexes: vec![], color: 0, labels: Default::default(), nexthops: vec![], distance: 0, prefix: None, gateways: vec![], learned: None });
    n.rib(there());
    assert!(m.get(7, "10.9.0.0/16").starts_with("192.168.1.9 [200/0]"), "{}", m.get(7, "10.9.0.0/16"));
    n.conf("router bgp 65000\n address-family l2vpn evpn\n enable-resolve-overlay-index");
    assert_eq!(m.get(7, "10.9.0.0/16"), "-", "not a remote host");
    n.evpn(3, &host(M1, Some("192.168.1.9"), 10, 50), Some("rt=65000:10"));
    n.rib(there());
    assert!(m.get(7, "10.9.0.0/16").starts_with("192.168.1.9 [200/0]"));
    // Without a prefix route's essentials.
    n.evpn(2, &route(Kind::Prefix { prefix: "10.9.0.0/16".parse().unwrap(), gateway: None, vni: 0 }), Some("rt=65000:50"));
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    n.conf("router bgp 65000 vrf red\n address-family l2vpn evpn\n default-originate ipv6\n no advertise ipv4 unicast");
    let a = n.evpn_adv(3);
    assert!(a.contains("[5]:[0]:[0]:[::] nh=10.0.0.1") && !a.contains("172.16"), "{a}");
    n.rib(RibEvent::VniGone { vni: 50 });
    assert_eq!(n.evpn_adv(3).matches(":[5]:").count(), 0);
    assert_eq!(m.get(7, "192.168.1.9/32"), "-");
    n.finish();
}

#[test]
fn a_vrf_needs_no_configuration() {
    let (mut n, m) = setup("");
    n.evpn(2, &route(Kind::Prefix { prefix: "10.9.0.0/16".parse().unwrap(), gateway: None, vni: 50 }), Some("rt=65000:50 ecomm=0603020000000022"));
    assert!(m.get(7, "10.9.0.0/16").starts_with("10.0.0.2/vni 50"));
    n.conf("router bgp 65000 vrf red\n address-family l2vpn evpn\n route-target import *:77\n route-target import 5:5");
    assert_eq!(m.get(7, "10.9.0.0/16"), "-");
    n.evpn(2, &route(Kind::Prefix { prefix: "10.9.0.0/16".parse().unwrap(), gateway: None, vni: 50 }), Some("rt=3:77 ecomm=0603020000000022"));
    assert!(m.get(7, "10.9.0.0/16").starts_with("10.0.0.2/vni 50"));
    n.finish();
}

#[test]
fn segments() {
    let (mut n, m) = setup("");
    n.rib(RibEvent::Segment(SegmentInfo { esi: ES, ifindex: 9, up: true, df_preference: 100, vnis: vec![10, 20], bypass: false }));
    let a = n.evpn_adv(2);
    let one = |s: &str| a.lines().filter(|l| l.contains(s)).collect::<Vec<_>>();
    let es = one(":[4]:");
    assert!(es.len() == 1 && es[0].contains("[00:01:02:03:04:05:06:00:00:07]:[32]:[10.0.0.1]") && es[0].contains("ES-Import-Rt:01:02:03:04:05:06") && es[0].contains("pref:,100"), "{a}");
    let ead = one(":[1]:[4294967295]:");
    assert!(ead.len() == 1 && ead[0].contains("RT:65000:10") && ead[0].contains("RT:65000:20") && ead[0].contains("ESI-label-Rt:AA"), "{a}");
    assert_eq!(one(":[1]:[0]:").len(), 2, "{a}");
    // Elected after the others had time to answer.
    assert!(m.overlay().contains("es 7 df=false"), "{}", m.overlay());
    n.e.evpn.es.get_mut(&ES).unwrap().age();
    n.e.evpn_tick();
    assert!(m.overlay().contains("es 7 df=true"), "{}", m.overlay());
    // One with the same preference and a higher address, then a better one.
    let seg = |k: Kind, tag: u32, rd: &str| Route { rd: rd.parse().unwrap(), esi: ES, tag, kind: k };
    n.evpn(2, &seg(Kind::Es { ip: vtep(2) }, 0, "10.0.0.2:1"), Some("ecomm=0602010203040506 ecomm=0606020000000064"));
    assert!(m.overlay().contains("es 7 df=true"), "{}", m.overlay());
    n.evpn(2, &seg(Kind::Es { ip: vtep(2) }, 0, "10.0.0.2:1"), Some("ecomm=0602010203040506 ecomm=0606020000000065"));
    assert!(m.overlay().contains("es 7 df=false"), "{}", m.overlay());
    // Its other endpoints count with both kinds of route.
    n.evpn(2, &seg(Kind::Ead { label: 0 }, u32::MAX, "10.0.0.2:1"), Some("rt=65000:10"));
    assert!(!m.overlay().contains("es 7=["), "{}", m.overlay());
    n.evpn(2, &seg(Kind::Ead { label: 10 }, 0, "10.0.0.2:5"), Some("rt=65000:10"));
    assert!(m.overlay().contains("es 7=[10.0.0.2]"), "{}", m.overlay());
    // A host behind it.
    n.evpn(2, &Route { esi: ES, ..host(M1, None, 10, 0) }, Some("rt=65000:10"));
    assert!(m.overlay().contains("10 02:00:00:00:00:01=es 7 seq 0"), "{}", m.overlay());
    n.rib(RibEvent::Segment(SegmentInfo { esi: ES, ifindex: 9, up: false, df_preference: 100, vnis: vec![10, 20], bypass: false }));
    assert_eq!((n.evpn_adv(3).matches(":[4]:[00").count(), n.evpn_adv(3).matches(":[1]:[4294967295]").count()), (0, 0), "{}", n.evpn_adv(3));
    n.rib(RibEvent::SegmentGone { esi: ES });
    n.lost(2);
    assert!(!m.overlay().contains("es 7=["), "{}", m.overlay());
    n.finish();
}

/// Of a host on a shared segment the RIB hears from the others too, whatever it has itself.
#[test]
fn hosts_on_a_shared_segment() {
    let (mut n, m) = setup("");
    n.rib(RibEvent::Segment(SegmentInfo { esi: ES, ifindex: 9, up: true, df_preference: 100, vnis: vec![10], bypass: false }));
    let there = |p: u8, ip| Route { esi: ES, rd: format!("10.0.0.{p}:5").parse().unwrap(), ..host(M1, ip, 10, 0) };
    let told = |m: &Mock, s: &str| assert_eq!(m.overlay().lines().filter(|l| l.contains(&nlri::octets(&M1))).collect::<Vec<_>>().join(";"), s);
    n.evpn(2, &there(2, None), Some("rt=65000:10"));
    told(&m, "10 02:00:00:00:00:01=es 7 seq 0");
    // Announced on behalf of the other one, which keeps what it is told.
    let proxy = LocalMac { esi: Some(ES), flags: MacFlags { proxy: true, ..Default::default() }, ..mac(10, M1, None, 0) };
    n.rib(RibEvent::LocalMac(proxy));
    let mine = |n: &Net| n.evpn_adv(3).lines().filter(|l| l.contains(":[2]:") && l.contains("nh=10.0.0.1 ")).collect::<Vec<_>>().join(";");
    assert!(mine(&n).contains("ND:") || mine(&n).contains("Proxy") || mine(&n).contains("0608"), "{}", mine(&n));
    told(&m, "10 02:00:00:00:00:01=es 7 seq 0");
    // The one that has heard it itself counts more than one that repeats it.
    n.evpn(2, &there(2, None), Some("rt=65000:10 ecomm=0608040000000000"));
    told(&m, "10 02:00:00:00:00:01=es 7 seq 0 proxy");
    n.evpn(3, &there(3, None), Some("rt=65000:10"));
    told(&m, "10 02:00:00:00:00:01=es 7 seq 0");
    n.rib(RibEvent::LocalMac(LocalMac { flags: MacFlags::default(), ..proxy }));
    told(&m, "10 02:00:00:00:00:01=es 7 seq 0");
    n.evpn(3, &there(3, None), None);
    n.evpn(2, &there(2, None), None);
    told(&m, "");
    assert!(mine(&n).contains("[02:00:00:00:00:01]"));
    n.finish();
}

/// A segment in bypass is one of others: nobody gets to its hosts through this router.
#[test]
fn segment_in_bypass() {
    let (mut n, m) = setup("");
    let s = SegmentInfo { esi: ES, ifindex: 9, up: true, df_preference: 100, vnis: vec![10], bypass: false };
    let seg = |k: Kind, tag: u32, rd: &str| Route { rd: rd.parse().unwrap(), esi: ES, tag, kind: k };
    n.rib(RibEvent::Segment(s.clone()));
    n.evpn(2, &Route { esi: ES, ..host(M1, None, 10, 0) }, Some("rt=65000:10"));
    let count = |n: &Net| [":[4]:", ":[1]:[4294967295]:", ":[1]:[0]:"].map(|s| n.evpn_adv(3).lines().filter(|l| l.contains(s) && l.contains("nh=10.0.0.1 ")).count());
    assert_eq!(count(&n), [1, 1, 1]);
    assert!(m.overlay().contains("10 02:00:00:00:00:01=es 7 seq 0"), "{}", m.overlay());
    n.rib(RibEvent::Segment(SegmentInfo { bypass: true, ..s.clone() }));
    assert_eq!(count(&n), [0, 0, 1]);
    // Gets everything that is flooded, and the host is over there.
    assert!(m.overlay().contains("es 7 df=true") && m.overlay().contains("10 02:00:00:00:00:01=10.0.0.2 seq 0"), "{}", m.overlay());
    n.evpn(2, &seg(Kind::Ead { label: 0 }, u32::MAX, "10.0.0.2:1"), Some("rt=65000:10"));
    n.evpn(2, &seg(Kind::Ead { label: 10 }, 0, "10.0.0.2:5"), Some("rt=65000:10"));
    assert!(m.overlay().contains("10 02:00:00:00:00:01=es 7 seq 0"), "{}", m.overlay());
    let es = n.cmd("show bgp l2vpn evpn es detail");
    assert!(es.contains(" Bypass: on\n"), "{es}");
    n.rib(RibEvent::Segment(s));
    assert_eq!(count(&n), [1, 1, 1]);
    let es = n.cmd("show bgp l2vpn evpn es detail");
    assert!(es.contains(" RD: 10.0.0.1:") && !es.contains("Bypass"), "{es}");
    n.finish();
}

/// The default VRF can have a network between routers as well, and that one can be left
/// out of routes for hosts.
#[test]
fn network_of_the_default_vrf() {
    let (mut n, m) = setup("  advertise ipv4 unicast\n");
    let RibEvent::Vni(v) = vni(60, true, 0) else { unreachable!() };
    n.conf("router bgp 65000\n no bgp network import-check\n address-family ipv4 unicast\n  network 172.16.0.0/16");
    n.rib(RibEvent::Vni(v.clone()));
    let a = n.evpn_adv(3);
    assert!(a.contains("[5]:[0]:[16]:[172.16.0.0] nh=10.0.0.1") && a.contains("RT:65000:60"), "{a}");
    n.evpn(2, &route(Kind::Prefix { prefix: "10.9.0.0/16".parse().unwrap(), gateway: None, vni: 60 }), Some("rt=65000:60 ecomm=0603020000000022"));
    assert!(m.get(0, "10.9.0.0/16").starts_with("10.0.0.2/vni 60"), "{}", m.get(0, "10.9.0.0/16"));
    n.rib(RibEvent::LocalMac(mac(20, M1, Some("192.168.2.5"), 0)));
    let host = |n: &Net| n.evpn_adv(3).lines().find(|l| l.contains("[192.168.2.5]")).unwrap().to_string();
    assert!(host(&n).contains("RT:65000:60") && host(&n).contains("Rmac:"), "{}", host(&n));
    n.rib(RibEvent::Vni(VniInfo { prefixes_only: true, ..v }));
    assert!(!host(&n).contains("RT:65000:60") && !host(&n).contains("Rmac:"), "{}", host(&n));
    assert!(n.evpn_adv(3).contains("[172.16.0.0]"));
    n.finish();
}

#[test]
fn remote_segment_with_two_routers() {
    let (mut n, m) = setup("");
    let seg = |k: Kind, tag: u32, rd: &str| Route { rd: rd.parse().unwrap(), esi: ES, tag, kind: k };
    for p in [2, 3] {
        n.evpn(p, &seg(Kind::Ead { label: 0 }, u32::MAX, &format!("10.0.0.{p}:1")), Some("rt=65000:10"));
        n.evpn(p, &seg(Kind::Ead { label: 10 }, 0, &format!("10.0.0.{p}:5")), Some("rt=65000:10"));
        let h = Route { esi: ES, rd: format!("10.0.0.{p}:5").parse().unwrap(), ..host(M1, Some("192.168.1.9"), 10, 50) };
        n.evpn(p, &h, Some(&format!("rt=65000:10 rt=65000:50 ecomm=06030200000000{p}{p}")));
    }
    assert!(m.overlay().contains("es 7=[10.0.0.2, 10.0.0.3]") && m.overlay().contains("192.168.1.9=es 7"), "{}", m.overlay());
    assert_eq!(m.get(7, "192.168.1.9/32"), "10.0.0.2/vni 50 02:00:00:00:00:22,10.0.0.3/vni 50 02:00:00:00:00:33 [200/0] recursive");
    n.evpn(3, &seg(Kind::Ead { label: 0 }, u32::MAX, "10.0.0.3:1"), None);
    assert_eq!(m.get(7, "192.168.1.9/32"), "10.0.0.2/vni 50 02:00:00:00:00:22 [200/0] recursive");
    n.conf("router bgp 65000\n address-family l2vpn evpn\n disable-ead-evi-rx");
    n.evpn(2, &seg(Kind::Ead { label: 0 }, u32::MAX, "10.0.0.2:1"), None);
    assert!(m.overlay().contains("192.168.1.9=10.0.0.2 seq"), "{}", m.overlay());
    n.finish();
}

#[test]
fn configuration_is_kept_as_written() {
    let text = "router bgp 65000
 address-family l2vpn evpn
  advertise-all-vni
  vni 10
   rd 1:1
   route-target import 5:5
   route-target export 5:5
   advertise-svi-ip
  exit-vni
  autort rfc8365-compatible
  no dup-addr-detection
  advertise ipv4 unicast gateway-ip route-map X
  ead-es-frag evi-limit 5
  network 10.0.0.0/8 rd 1:2 ethtag 0 label 5 esi 0 gwip 0.0.0.0 routermac 02:00:00:00:00:01
 exit-address-family
exit
!
";
    let t = Tree::parse(&text.replace("   route-target import 5:5\n   route-target export", "   route-target both")).unwrap();
    assert_eq!(t.to_text(), text);
    let (c, w) = t.compile().unwrap();
    assert!(w.is_empty(), "{w:?}");
    let e = &c.instances[0].evpn;
    assert!(e.all_vni && e.vnis[&10].svi_ip && !e.dup.on && e.advertise[0].as_ref().unwrap().gateway && e.ead_fragment == 5 && e.networks[0].router_mac == M1);
}

#[test]
fn show_commands() {
    let (mut n, _m) = setup("");
    n.evpn(2, &route(Kind::Host { mac: M1, ip: Some("192.0.2.1".parse().unwrap()), vni: 10, l3: 50 }), Some("rt=65000:10,65000:50 ecomm=0603020000000009"));
    n.evpn(2, &route(Kind::Flood { ip: vtep(2) }), Some("rt=65000:10"));
    n.evpn(3, &Route { esi: ES, tag: 0, ..route(Kind::Ead { label: 10 }) }, Some("rt=65000:10"));
    n.evpn(3, &Route { esi: ES, tag: u32::MAX, ..route(Kind::Ead { label: 0 }) }, Some("rt=65000:10"));
    let mut bad = String::new();
    for (c, want) in [
        ("l2vpn evpn", "Route Distinguisher: "),
        ("l2vpn evpn summary", "10.0.0.2"),
        ("l2vpn evpn vni", "Number of L3 VNIs: 1"),
        ("l2vpn evpn vni 10", "Import Route Target:\n    65000:10\n"),
        ("l2vpn evpn vni 50", "Tenant VRF: red"),
        ("l2vpn evpn es", "10.0.0.3(A)"),
        ("l2vpn evpn update-groups subgroup-id 3", "Update-group 3:"),
        ("l2vpn evpn es detail", "Remote VNI Count: 1"),
        ("l2vpn evpn es-evi", "10.0.0.3(EV)"),
        ("l2vpn evpn es-evi vni 10 detail", "VNI: 10 ESI: "),
        ("l2vpn evpn es-vrf", "red "),
        ("l2vpn evpn next-hops", "02:00:00:00:00:09 1"),
        ("l2vpn evpn import-rt", "Route-target: 0:20"),
        ("l2vpn evpn vrf-import-rt", "red"),
        ("vrf red vni", "L3-VNI: 50"),
        ("l2vpn evpn route type 3", "Displayed 3 prefixes (3 paths)"),
        ("l2vpn evpn route rd all type macip", "Displayed 1 prefixes"),
        ("l2vpn evpn route rd all mac 02:00:00:00:00:01 ip 192.0.2.1", "VNI 10/50"),
        ("l2vpn evpn route esi 00:01:02:03:04:05:06:00:00:07", "Displayed 2 prefixes"),
        ("l2vpn evpn route vni 10", "Displayed 5 prefixes"),
        ("l2vpn evpn route vni 10 multicast 10.0.0.2", "best #1"),
        ("l2vpn evpn route vni all vtep 10.0.0.2", "Displayed 2 prefixes"),
        ("vni 10", "MAC Table:"),
        ("vni 10 type 2 mac 02:00:00:00:00:01", "Imported from"),
        ("vni 10 type 2 ip 192.0.2.1", "Imported from"),
        ("vni 10 type 1", "Displayed 2 prefixes"),
        ("l2vpn evpn rt 65000:50", "Displayed 1 prefixes"),
        ("l2vpn evpn rt 65000:50 exact-match", "No EVPN prefixes"),
        ("l2vpn evpn 192.0.2.1", "[192.0.2.1]"),
        ("l2vpn evpn neighbors 10.0.0.2 routes", "Displayed 2 prefixes"),
        ("l2vpn evpn neighbors 10.0.0.11 advertised-routes", "Total number of prefixes 6"),
        ("vrf red ipv4", "192.0.2.1/32"),
        ("vrf red ipv4 192.0.2.1", "Imported from"),
        ("evpn route", "Displayed 6 prefixes"),
    ] {
        let o = n.cmd(&format!("show bgp {c}"));
        if !o.contains(want) {
            bad += &format!("{c}: no '{want}' in\n{o}");
        }
        let o = n.cmd(&format!("show bgp {c} json"));
        if serde_json::from_str::<serde_json::Value>(&o).is_err() {
            bad += &format!("{c} json:\n{o}");
        }
    }
    assert!(bad.is_empty(), "{bad}");
    assert!(n.cmd("show bgp l2vpn evpn all tags").contains("notag/10"));
    assert!(n.cmd("show bgp l2vpn evpn all overlay").contains("/02:00:00:00:00:09"));
    assert!(n.cmd("show bgp l2vpn evpn route bad").contains("Unknown command"));
    assert!(n.cmd("show bgp l2vpn evpn route rd x").contains("Malformed"));
}

#[test]
fn addresses_that_are_used_twice() {
    let (mut n, m) = setup("  dup-addr-detection max-moves 3 time 100\n");
    let dup = "show evpn mac vni all duplicate json";
    let away = |n: &mut Net, seq: u32| {
        for ip in [None, Some("192.168.1.9")] {
            n.evpn(2, &host(M1, ip, 10, 0), Some(&format!("rt=65000:10 ecomm=06000000{seq:08x}")));
        }
    };
    let here = |n: &mut Net, seq: u32| {
        n.rib(RibEvent::LocalMac(mac(10, M1, None, seq)));
        n.rib(RibEvent::LocalMac(mac(10, M1, Some("192.168.1.9"), seq)));
    };
    // Moving away does not start anything, only coming back does.
    here(&mut n, 0);
    away(&mut n, 1);
    here(&mut n, 2);
    away(&mut n, 3);
    // Too slow.
    n.e.dup_age(Duration::from_secs(101));
    here(&mut n, 4);
    away(&mut n, 5);
    assert_eq!(n.e.command(dup), "{}\n");
    here(&mut n, 6);
    // Without `freeze` there is only a warning.
    assert!(n.e.command(dup).contains("02:00:00:00:00:01") && n.evpn_adv(3).contains("MM:6"));
    n.conf("router bgp 65000\n address-family l2vpn evpn\n dup-addr-detection freeze 60");
    assert!(!n.evpn_adv(3).contains("MM:6"), "{}", n.evpn_adv(3));
    assert!(!m.overlay().contains(":01="));
    away(&mut n, 7);
    assert!(!m.overlay().contains(":01="), "{}", m.overlay());
    // After a while it gets another chance.
    n.e.dup_age(Duration::from_secs(61));
    n.e.tick();
    n.run();
    assert!(m.overlay().contains("10 02:00:00:00:00:01=10.0.0.2 seq 7"), "{}", m.overlay());
    here(&mut n, 8);
    away(&mut n, 9);
    here(&mut n, 10);
    assert!(!n.evpn_adv(3).contains("MM:10"));
    assert!(n.e.command("clear evpn dup-addr vni 10 mac 02:00:00:00:00:02").contains("not a duplicate"));
    let neighbors = "show evpn arp-cache vni 10 duplicate";
    assert!(n.e.command(neighbors).contains("192.168.1.9"));
    assert_eq!(n.e.command("clear evpn dup-addr vni 10 mac 02:00:00:00:00:01"), "");
    assert!(!n.e.command(neighbors).contains("192.168.1.9"));
    n.run();
    assert_eq!(n.evpn_adv(3).matches("MM:10").count(), 2, "{}", n.evpn_adv(3));
    n.finish();
}

#[test]
fn primary_address_of_routers_that_share_one() {
    let (mut n, _) = setup("  advertise-svi-ip\nrouter bgp 65000 vrf red\n no bgp network import-check\n address-family ipv4 unicast\n  network 172.16.0.0/16\n exit-address-family\n address-family l2vpn evpn\n  advertise ipv4 unicast\n");
    let shared = [0, 0, 0x5e, 0, 1, 1];
    let link = |ifindex: u32, parent: u32, mac: [u8; 6], addr: &str| {
        let i = super::rib::link_info(7, ifindex, &format!("if{ifindex}"), &[&format!("{addr}/24")], true);
        RibEvent::Interface(rib_api::InterfaceInfo { parent, mac: mac.to_vec(), kind: if parent > 0 { "macvlan" } else { "bridge" }.into(), ..i })
    };
    n.rib(link(110, 0, [2, 0, 0, 0, 2, 10], "192.168.1.1"));
    n.rib(RibEvent::LocalMac(mac(10, M1, Some("192.168.1.9"), 0)));
    let line = |n: &Net, w: &str| n.evpn_adv(2).lines().find(|l| l.contains(w)).unwrap_or("-").to_string();
    assert!(line(&n, "172.16.0.0").contains("Rmac:02:00:00:00:01:32"));
    let RibEvent::Vni(v) = vni(50, true, 7) else { unreachable!() };
    n.rib(RibEvent::Vni(VniInfo { local_vtep: Some(vtep(100)), ..v }));
    n.rib(link(151, 150, shared, "192.168.50.1"));
    // Prefixes and our own address lead only here, hosts to both.
    let own = [line(&n, "172.16.0.0"), line(&n, "192.168.1.1]")];
    assert!(own.iter().all(|l| l.contains("nh=10.0.0.1 ") && l.contains("Rmac:02:00:00:00:01:32")), "{own:?}");
    assert!(line(&n, "192.168.1.9]").contains("Rmac:00:00:5e:00:01:01"), "{}", n.evpn_adv(2));
    let show = n.e.command("show bgp l2vpn evpn vni 50");
    assert!(show.contains("  System-IP: 10.0.0.1\n  System-MAC: 02:00:00:00:01:32\n  Router-MAC: 00:00:5e:00:01:01\n"), "{show}");
    // The other router: its prefixes are of use, as it announces its own MAC.
    let r = route(Kind::Prefix { prefix: "172.17.0.0/16".parse().unwrap(), gateway: None, vni: 50 });
    n.evpn(2, &r, Some("rt=65000:50 ecomm=060300005e000101"));
    assert!(n.e.command("show bgp vrf red ipv4 unicast json").contains("172.17"));
    n.conf("router bgp 65000 vrf red\n address-family l2vpn evpn\n  advertise-pip ip 10.0.0.200 mac 02:00:00:00:00:99");
    assert!(line(&n, "172.16.0.0").contains("nh=10.0.0.200 ") && line(&n, "172.16.0.0").contains("Rmac:02:00:00:00:00:99"));
    n.conf("router bgp 65000 vrf red\n address-family l2vpn evpn\n  no advertise-pip");
    assert!(line(&n, "172.16.0.0").contains("nh=10.0.0.100 ") && line(&n, "172.16.0.0").contains("Rmac:00:00:5e:00:01:01"));
    n.finish();
}

/// Without routes there is no head either, however long it took to find none.
#[test]
fn nothing_of_that_kind() {
    let mut n = net(&[2, 3], " address-family l2vpn evpn\n  neighbor 10.0.0.2 activate\n  neighbor 10.0.0.3 activate\n");
    for i in 0..9 {
        n.evpn(2, &host([2, 0, 0, 0, 0, i], None, 10, 0), Some("rt=65000:10"));
    }
    for line in ["neighbors 10.0.0.3 routes", "rd 1:1", "rd 1:1 tags", "route type 5"] {
        assert_eq!(n.cmd(&format!("show bgp l2vpn evpn {line}")), "No EVPN prefixes exist that match\n", "{line}");
    }
    let o = n.cmd("show bgp l2vpn evpn");
    assert_eq!((o.matches("Network").count(), o.matches("Route Distinguisher").count()), (1, 1), "{o}");
}
