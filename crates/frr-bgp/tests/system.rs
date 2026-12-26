//! BGP with zebra and BFD in network namespaces, between routers of our own: what neighbours,
//! the kernel and packets notice of a router whose BGP is replaced.

use frr_bgp::module::BgpModule;
use module_api::kernel::Feature;
use module_api::Module;
use std::time::Duration;
use testnet::*;
use zebra::module::ZebraModule;

const ZEBRA: ZebraModule = ZebraModule { graceful: Duration::ZERO, retain: false };
const MODULES: &[&dyn Module] = &[&bfd::MODULE, &BgpModule];

fn has(ns: &Ns, route: &str) -> bool {
    !ns.ip(&format!("route show {route}")).is_empty()
}

fn neighbor(h: &Host, vrf: &str, n: &str) -> serde_json::Value {
    let o = h.show(&format!("show bgp{vrf} neighbors {n} json"));
    serde_json::from_str::<serde_json::Value>(&o).unwrap_or_default()[n].take()
}

/// Without the times: the state, how often it was up, and the messages other than KEEPALIVEs.
fn session(h: &Host, vrf: &str, n: &str) -> (String, String) {
    let v = neighbor(h, vrf, n);
    let stats: Vec<_> = ["opensRecv", "notificationsRecv", "updatesRecv", "routeRefreshRecv"].iter().map(|k| (k, v["messageStats"][k].to_string())).collect();
    (format!("{} {} {}", v["bgpState"], v["connectionsEstablished"], v["connectionsDropped"]), format!("{stats:?}"))
}

#[track_caller]
fn up(h: &Host, vrf: &str, n: &str) {
    eventually(&format!("session with {n}"), 40, || session(h, vrf, n).0.starts_with("\"Established\""));
}

/// a - b - c; b and c are in the same AS, and c knows a's link by a static route.
#[test]
fn nobody_notices() {
    if !available() {
        return;
    }
    let [a, b, c] = ["a", "b", "c"].map(Ns::new);
    link((&a, "eth0", "10.0.1.1/24"), (&b, "eth0", "10.0.1.2/24"));
    link((&b, "eth1", "10.0.2.2/24"), (&c, "eth0", "10.0.2.3/24"));
    for (n, i) in [(&a, 1), (&c, 3)] {
        n.ip(&format!("addr add 10.0.0.{i}/32 dev lo"));
    }
    let conf = |i: u8, asn: u32, more: &str| format!("bfd\n profile fast\n  transmit-interval 100\n  receive-interval 100\n exit\nexit\nrouter bgp {asn}\n bgp router-id 10.0.0.{i}\n no bgp ebgp-requires-policy\n timers bgp 1 3\n{more}exit\n");
    let ha = Host::start_apart(&a, MODULES, &conf(1, 65001, " neighbor 10.0.1.2 remote-as external\n neighbor 10.0.1.2 bfd profile fast\n address-family ipv4 unicast\n  network 10.0.0.1/32\n exit-address-family\n"));
    let hb = Host::start_apart(&b, MODULES, &conf(2, 65002, " neighbor 10.0.1.1 remote-as external\n neighbor 10.0.1.1 bfd profile fast\n neighbor 10.0.2.3 remote-as internal\n address-family ipv4 unicast\n  redistribute connected\n exit-address-family\n"));
    let hc = Host::start_apart(&c, MODULES, &("ip route 10.0.1.0/24 10.0.2.2\n".to_string() + &conf(3, 65002, " neighbor 10.0.2.2 remote-as internal\n address-family ipv4 unicast\n  network 10.0.0.3/32\n exit-address-family\n")));
    eventually("routes", 40, || has(&a, "10.0.0.3") && has(&c, "10.0.0.1"));
    eventually("BFD", 20, || neighbor(&ha, "", "10.0.1.2")["peerBfdInfo"]["status"] == "Up");
    std::thread::sleep(Duration::from_secs(4));
    let all = || [session(&ha, "", "10.0.1.2"), session(&hb, "", "10.0.1.1"), session(&hb, "", "10.0.2.3"), session(&hc, "", "10.0.2.2")];
    let before = all();
    let w = Unnoticed::start(&[&a, &b, &c], &[(&a, "-I 10.0.0.1 10.0.0.3")]);
    for _ in 0..2 {
        for h in [&hb, &ha, &hc] {
            // BGP follows BFD to its next process, and that of the RIB takes the connection over.
            for m in [&ZEBRA as &dyn Module, &bfd::MODULE, &BgpModule] {
                h.replace(m);
                assert_eq!(all(), before, "{}", m.name());
            }
        }
    }
    // The next one fails, and it takes longer than the hold time.
    let r = hb.try_replace(&BgpModule, || {
        std::thread::sleep(Duration::from_secs(5));
        Err("no".into())
    });
    assert_eq!(r.unwrap_err(), "no");
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(all(), before);
    // What changes in the network at that time counts afterwards.
    hb.try_replace(&BgpModule, || {
        b.ip("link add d0 type veth peer name d1");
        b.ip("addr add 10.7.0.1/24 dev d0");
        b.sh("ip link set d0 up; ip link set d1 up");
        std::thread::sleep(Duration::from_millis(300));
        Ok(())
    })
    .unwrap();
    eventually("a new network", 10, || has(&a, "10.7.0.0/24") && has(&c, "10.7.0.0/24"));
    b.ip("link del d0");
    eventually("no network", 10, || !has(&a, "10.7.0.0/24") && !has(&c, "10.7.0.0/24"));
    ha.conf("router bgp 65001\n address-family ipv4 unicast\n  network 10.0.0.9/32\n exit-address-family\nexit\nip route 10.0.0.9/32 blackhole");
    eventually("another network", 10, || has(&c, "10.0.0.9"));
    drop(w);
    // BFD tells the new one that the neighbour is gone, long before the hold time is over.
    hb.conf("router bgp 65002\n neighbor 10.0.1.1 timers 60 180\nexit");
    hb.replace(&BgpModule);
    b.sh("ip addr del 10.0.1.2/24 dev eth0; ip addr add 10.0.1.9/24 dev eth0");
    eventually("the session ends", 3, || !session(&hb, "", "10.0.1.1").0.starts_with("\"Established\""));
    eventually("no route", 5, || !has(&c, "10.0.0.1"));
    drop(ha);
}

/// IPv6, link-local addresses only, VRFs and neighbours that are not configured one by one.
#[test]
fn all_kinds_of_sessions() {
    if !available() || !have("IPv6", has_ipv6()) || !have("VRF", can(Feature::Vrf)) {
        return;
    }
    let [a, b] = ["a", "b"].map(Ns::new);
    link((&a, "eth0", "2001:db8:1::1/64"), (&b, "eth0", "2001:db8:1::2/64"));
    link((&a, "eth1", ""), (&b, "eth1", ""));
    link((&a, "eth2", "10.0.3.1/24 2001:db8:3::1/64"), (&b, "eth2", "10.0.3.2/24 2001:db8:3::2/64"));
    for (n, i) in [(&a, 1), (&b, 2)] {
        n.sh(&format!(
            "ip link add red type vrf table 10; ip link set red up; ip link set eth2 master red
             ip addr add 10.0.3.{i}/24 dev eth2 2>/dev/null; ip -6 addr add 2001:db8:3::{i}/64 dev eth2 nodad 2>/dev/null
             ip link add d0 type dummy; ip link set d0 up; ip addr add 10.8.{i}.1/24 dev d0; ip -6 addr add 2001:db8:8{i}::1/64 dev d0 nodad
             ip link add d1 type dummy; ip link set d1 master red; ip link set d1 up; ip addr add 10.9.{i}.1/24 dev d1; ip -6 addr add 2001:db8:9{i}::1/64 dev d1 nodad"
        ));
    }
    let conf = |i: u8, red: &str| {
        let o = 3 - i;
        let both = |n: &str| format!(" address-family ipv4 unicast\n  redistribute connected\n exit-address-family\n address-family ipv6 unicast\n  redistribute connected\n{n} exit-address-family\n");
        format!(
            "router bgp 6500{i}\n bgp router-id 10.0.0.{i}\n no bgp ebgp-requires-policy\n timers bgp 1 3\n neighbor 2001:db8:1::{o} remote-as external\n neighbor eth1 interface remote-as external\n{}exit\nrouter bgp 6500{i} vrf red\n bgp router-id 10.0.0.{i}\n no bgp ebgp-requires-policy\n timers bgp 1 3\n{red}{}exit\n",
            both(&format!("  neighbor 2001:db8:1::{o} activate\n  neighbor eth1 activate\n")),
            both("  neighbor R activate\n"),
        )
    };
    // In the VRF, one waits for the other.
    let ha = Host::start(&a, MODULES, &conf(1, " neighbor R peer-group\n neighbor R remote-as external\n bgp listen range 10.0.3.0/24 peer-group R\n bgp listen range 2001:db8:3::/64 peer-group R\n"));
    let hb = Host::start(&b, MODULES, &conf(2, " neighbor R peer-group\n neighbor R remote-as external\n neighbor 10.0.3.1 peer-group R\n neighbor 2001:db8:3::1 peer-group R\n"));
    let sessions: [(&Host, &str, &str); 8] = [
        (&ha, "", "2001:db8:1::2"),
        (&ha, "", "eth1"),
        (&ha, " vrf red", "10.0.3.2"),
        (&ha, " vrf red", "2001:db8:3::2"),
        (&hb, "", "2001:db8:1::1"),
        (&hb, "", "eth1"),
        (&hb, " vrf red", "10.0.3.1"),
        (&hb, " vrf red", "2001:db8:3::1"),
    ];
    for (h, vrf, n) in sessions {
        up(h, vrf, n);
    }
    let table = |n: &Ns| n.sh("ip route show; ip -6 route show; ip route show vrf red; ip -6 route show vrf red");
    eventually("routes", 20, || {
        let t = table(&a);
        ["10.8.2.0", "10.9.2.0", "2001:db8:82::", "2001:db8:92::"].iter().all(|r| t.contains(r))
    });
    std::thread::sleep(Duration::from_secs(5));
    let all = || sessions.map(|(h, vrf, n)| session(h, vrf, n));
    let (before, ta, tb) = (all(), table(&a), table(&b));
    let w = Unnoticed::start(
        &[&a, &b],
        &[(&a, "-I 10.8.1.1 10.8.2.1"), (&a, "-I 2001:db8:81::1 2001:db8:82::1"), (&a, "-I red 10.9.2.1"), (&a, "-I red 2001:db8:92::1")],
    );
    for _ in 0..3 {
        ha.replace(&BgpModule);
        assert_eq!(all(), before);
        hb.replace(&BgpModule);
        assert_eq!(all(), before);
    }
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!((all(), table(&a), table(&b)), (before, ta, tb));
    w.end();
    // The listeners go on, also in the VRF, and the interfaces are known.
    hb.show("clear bgp *");
    hb.show("clear bgp vrf red *");
    for (h, vrf, n) in sessions {
        // Who is not configured counts from one again.
        let least = if n == "10.0.3.2" || n == "2001:db8:3::2" { 1 } else { 2 };
        eventually(&format!("session with {n} again"), 40, || {
            let s = neighbor(h, vrf, n);
            s["bgpState"] == "Established" && s["connectionsEstablished"].as_u64() >= Some(least)
        });
    }
    b.ip("link set eth1 down");
    eventually("the interface is down", 10, || !session(&ha, "", "eth1").0.starts_with("\"Established\""));
}

/// The databases of a link state protocol whose process is replaced as well: a - b - c, IS-IS
/// between the first two, and c hears of it from b.
#[test]
fn link_state() {
    if !available() {
        return;
    }
    let [a, b, c] = ["a", "b", "c"].map(Ns::new);
    link((&a, "eth0", "10.0.1.1/24"), (&b, "eth0", "10.0.1.2/24"));
    link((&b, "eth1", "10.0.2.2/24"), (&c, "eth0", "10.0.2.3/24"));
    let igp = |i: u8| format!("interface lo\n ip router isis A\nexit\ninterface eth0\n ip router isis A\n isis network point-to-point\n isis hello-interval 1\nexit\nrouter isis A\n net 49.0001.0000.0000.000{i}.00\n metric-style wide\n mpls-te on\n mpls-te router-address 10.0.0.{i}\n distribute link-state\nexit\n");
    let bgp = |i: u8, o: u8| format!("router bgp 6500{i}\n bgp router-id 10.0.0.{i}\n no bgp ebgp-requires-policy\n timers bgp 1 3\n neighbor 10.0.2.{o} remote-as external\n address-family link-state link-state\n  neighbor 10.0.2.{o} activate\n exit-address-family\nexit\n");
    a.ip("addr add 10.0.0.1/32 dev lo");
    b.ip("addr add 10.0.0.2/32 dev lo");
    let all: &[&dyn Module] = &[&bfd::MODULE, &isis::Isis, &BgpModule];
    let _ha = Host::start(&a, all, &igp(1));
    let hb = Host::start(&b, all, &(igp(2) + &bgp(2, 3)));
    let hc = Host::start(&c, MODULES, &bgp(3, 2));
    let table = || hc.show("show bgp link-state link-state");
    eventually("both routers and their networks", 40, || ["0000.0000.0001", "0000.0000.0002", "10.0.0.1", "10.0.0.2"].iter().all(|w| table().contains(w)));
    std::thread::sleep(Duration::from_secs(8));
    let (before, was) = (session(&hc, "", "10.0.2.2"), table());
    for m in [&isis::Isis as &dyn Module, &BgpModule, &isis::Isis, &BgpModule] {
        hb.replace(m);
        std::thread::sleep(Duration::from_secs(1));
        assert_eq!((session(&hc, "", "10.0.2.2"), table()), (before.clone(), was.clone()), "{}", m.name());
    }
    a.ip("addr del 10.0.0.1/32 dev lo");
    eventually("a network goes", 10, || !table().contains("10.0.0.1/32"));
}

/// VRFs that are connected by labels, segments and EVPN (see `vpn.sh`).
#[test]
fn vpns() {
    use Feature::{Evpn, Mpls, SegmentsV4, Usid, Vrf};
    if !available() || !have("IPv6", has_ipv6()) || ![("VRF", Vrf), ("MPLS", Mpls), ("micro-segments", Usid), ("SRv6", SegmentsV4), ("EVPN", Evpn)].iter().all(|(n, f)| have(n, can(*f))) {
        return;
    }
    let [a, b] = ["a", "b"].map(Ns::new);
    link((&a, "v0", "10.0.0.1/24 fd00::1/64"), (&b, "v0", "10.0.0.2/24 fd00::2/64"));
    let vrfs = [("LAB", 11, 1), ("SEG", 12, 2), ("TUN", 13, 3)];
    let start = |n: &Ns, i: u8| {
        let o = 3 - i;
        n.sh(&format!(
            "sysctl -qw net.mpls.platform_labels=100000 net.mpls.conf.v0.input=1 net.ipv6.conf.all.seg6_enabled=1 net.ipv6.conf.v0.seg6_enabled=1
             ip link add br0 type bridge vlan_filtering 1 vlan_default_pvid 0
             ip link add vx0 type vxlan external local 10.0.0.{i} dstport 4789 nolearning
             ip link set vx0 master br0
             bridge link set dev vx0 vlan_tunnel on learning off neigh_suppress on
             bridge vlan add dev vx0 vid 50
             bridge vlan add dev vx0 vid 50 tunnel_info id 50{i}
             bridge vlan add dev br0 vid 50 self
             ip link add link br0 name br0.50 type vlan id 50
             ip link add TUN type vrf table 13
             ip link set br0.50 master TUN
             for d in TUN br0 vx0 br0.50; do ip link set $d up; done"
        ));
        let mut more = String::new();
        for (v, table, t) in vrfs {
            n.sh(&format!(
                "[ {v} = TUN ] || ip link add {v} type vrf table {table}
                 ip link add d{v} type dummy; ip link set d{v} master {v}; ip link set {v} up; ip link set d{v} up
                 ip addr add 172.16.{t}{i}.1/24 dev d{v}; ip -6 addr add 2001:db8:{t}{i}::1/64 dev d{v} nodad"
            ));
            let own = match v {
                "TUN" => "  redistribute connected\n".into(),
                _ => format!(
                    "  redistribute connected\n  rd vpn export 10.0.0.{i}:{t}\n  rt vpn both 65000:{t}\n  {} vpn export auto\n  export vpn\n  import vpn\n",
                    if v == "LAB" { "label" } else { "sid" }
                ),
            };
            more += &format!("router bgp 6500{i} vrf {v}\n");
            if v == "LAB" {
                // Else it would export segments only, as there is a locator.
                more += " segment-routing srv6\n  no srv6-only\n exit\n";
            }
            for f in ["ipv4", "ipv6"] {
                more += &format!(" address-family {f} unicast\n{own} exit-address-family\n");
            }
            if v == "TUN" {
                more += " address-family l2vpn evpn\n  route-target both 65000:50\n  advertise ipv4 unicast\n  advertise ipv6 unicast\n exit-address-family\n";
            }
            more += "exit\n";
        }
        let families: String = ["ipv4 vpn", "ipv6 vpn", "l2vpn evpn"].map(|f| format!(" address-family {f}\n  neighbor 10.0.0.{o} activate\n{} exit-address-family\n", if f == "l2vpn evpn" { "  advertise-all-vni\n" } else { "" })).concat();
        Host::start_apart(
            n,
            MODULES,
            &format!(
                "vrf TUN
 vni 50{i}
exit-vrf
interface v0
 mpls enable
 mpls bgp forwarding
exit
ipv6 route fc00:0:{o}::/48 fd00::{o}
segment-routing
 srv6
  encapsulation
   source-address fd00::{i}
  exit
  locators
   locator MAIN
    prefix fc00:0:{i}::/48 block-len 32 node-len 16 func-bits 16
    behavior usid
   exit
  exit
 exit
exit
router bgp 6500{i}
 bgp router-id 10.0.0.{i}
 no bgp ebgp-requires-policy
 no bgp default ipv4-unicast
 neighbor 10.0.0.{o} remote-as external
 neighbor 10.0.0.{o} timers 1 3
 segment-routing srv6
  locator MAIN
 exit
{families}exit
{more}"
            ),
        )
    };
    let (ha, hb) = (start(&a, 1), start(&b, 2));
    let pings: Vec<String> = vrfs.iter().flat_map(|(v, _, t)| [format!("-I {v} 172.16.{t}2.1"), format!("-I {v} 2001:db8:{t}2::1")]).collect();
    for p in &pings {
        eventually(p, 60, || a.try_sh(&format!("ping -c1 -W1 {p}")).is_ok());
    }
    std::thread::sleep(Duration::from_secs(5));
    let tables = |n: &Ns| {
        let mut s = n.sh("ip -f mpls route show; ip -6 route show; bridge fdb show; ip neigh show");
        for (v, ..) in vrfs {
            s += &n.sh(&format!("ip route show vrf {v}; ip -6 route show vrf {v}"));
        }
        let mut l: Vec<_> = s.lines().filter(|l| l.contains("proto bgp") || l.contains("extern") || l.contains("NOARP")).map(String::from).collect();
        l.sort();
        l
    };
    let views = |h: &Host| ["show bgp ipv4 vpn", "show bgp ipv6 vpn", "show bgp l2vpn evpn", "show bgp vrf all ipv4 unicast"].map(|c| h.show(c));
    let all = || (session(&ha, "", "10.0.0.2"), session(&hb, "", "10.0.0.1"), tables(&a), tables(&b), views(&ha), views(&hb));
    let before = all();
    assert!(before.2.iter().any(|l| l.contains("encap mpls")) && before.2.iter().any(|l| l.contains("encap seg6")) && before.2.iter().any(|l| l.contains("id 502")), "{:#?}", before.2);
    let w = Unnoticed::start(&[&a, &b], &pings.iter().map(|p| (&a, p.as_str())).collect::<Vec<_>>());
    for _ in 0..3 {
        for h in [&ha, &hb] {
            for m in [&ZEBRA as &dyn Module, &BgpModule] {
                h.replace(m);
                assert_eq!(all(), before, "{}", m.name());
            }
        }
    }
    std::thread::sleep(Duration::from_secs(4));
    assert_eq!(all(), before);
    w.end();
    // The labels and segments are the new one's own: they can be given back.
    hb.conf("no router bgp 65002 vrf LAB\nno router bgp 65002 vrf SEG\nno router bgp 65002 vrf TUN\nno router bgp 65002");
    eventually("nothing is left", 20, || {
        let left = tables(&b);
        !left.iter().any(|l| l.contains("proto bgp")) && !tables(&a).iter().any(|l| l.contains("proto bgp") && l.contains("172.16."))
    });
}
