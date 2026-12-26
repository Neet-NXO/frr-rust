//! What people who come from FRR have in their fingers, with the commands of all protocols:
//! abbreviations stand for what they stand for in vtysh of FRR 10.7.1, where each of
//! these was tried out.

use frr::core::Core;
use frr::grammar::{Grammar, Match};
use module_api::{Cursor, Module, Section};
use std::time::Duration;

fn grammar() -> Grammar {
    let all: Vec<Box<dyn Module>> = vec![
        Box::new(Core { names_machine: false }),
        Box::new(zebra::module::ZebraModule { graceful: Duration::from_secs(1), retain: false }),
        Box::new(bfd::MODULE),
        Box::new(frr_bgp::module::BgpModule),
        Box::new(ldp::MODULE),
        Box::new(rip::RIP),
        Box::new(rip::RIPNG),
        Box::new(ospf::Ospf { api: None }),
        Box::new(ospf::Ospf6),
        Box::new(isis::Isis),
        Box::new(isis::OpenFabric),
        Box::new(vrrp::MODULE),
        Box::new(mlag::MODULE),
        Box::new(frr_pim::run::PimModule::<false>),
        Box::new(frr_pim::run::PimModule::<true>),
        Box::new(nhrp::MODULE),
        Box::new(eigrp::MODULE),
        Box::new(babel::MODULE),
        Box::new(srte::MODULE),
    ];
    Grammar::of(&all).unwrap()
}

/// `?`: ambiguous.
const COMMANDS: &[(&str, &str)] = &[
    ("q", "quit"),
    ("ex", "exit"),
    ("en", "enable"),
    ("dis", "disable"),
    ("conf t", "configure terminal"),
    ("conf", "configure"),
    ("w", "write"),
    ("wr", "write"),
    ("wr mem", "write memory"),
    ("wr t", "write terminal"),
    ("cop run st", "copy running-config startup-config"),
    ("sh ru", "show running-config"),
    ("sh run bgpd", "show running-config bgpd"),
    ("sh st", "show startup-config"),
    ("sh ver", "show version"),
    ("sh mem bgpd", "show memory bgpd"),
    ("sh hist", "show history"),
    ("sh log", "show logging"),
    ("sh dae", "show daemons"),
    ("sh int", "show interface"),
    ("sh int br", "show interface brief"),
    ("sh int de", "show interface description"),
    ("sh int eth0", "show interface eth0"),
    ("sh ip ro", "show ip route"),
    ("sh ip ro sum", "show ip route summary"),
    ("sh ip ro 10.0.0.0/8 lo", "show ip route 10.0.0.0/8 longer-prefixes"),
    ("sh ipv6 ro", "show ipv6 route"),
    ("sh ip fib", "show ip fib"),
    ("sh ip nht", "show ip nht"),
    ("sh ip pre", "show ip prefix-list"),
    ("sh ip acc", "show ip access-list"),
    ("sh ip as", "show ip as-path-access-list"),
    ("sh route-map", "show route-map"),
    ("sh ro", "?"),
    ("sh ip b s", "?"),
    ("sh bgp su", "show bgp summary"),
    ("sh ip bgp su", "show ip bgp summary"),
    ("sh ip bgp 10.0.0.0/8", "show ip bgp 10.0.0.0/8"),
    ("sh ip bgp nei", "show ip bgp neighbors"),
    ("sh bgp nei 10.0.0.1 adv", "show bgp neighbors 10.0.0.1 advertised-routes"),
    ("sh bgp ipv4 uni su", "show bgp ipv4 unicast summary"),
    ("sh bgp l2 ev su", "show bgp l2vpn evpn summary"),
    ("cle bgp *", "clear bgp *"),
    ("cl ip bgp * so in", "clear ip bgp * soft in"),
    ("sh ip os ne", "show ip ospf neighbor"),
    ("sh ip o i", "show ip ospf interface"),
    ("sh ip ospf da", "show ip ospf database"),
    ("sh ipv6 os ne", "show ipv6 ospf6 neighbor"),
    ("sh isis ne", "show isis neighbor"),
    ("sh isis da det", "show isis database detail"),
    ("sh bfd pe", "show bfd peers"),
    ("sh ip pim nei", "show ip pim neighbor"),
    ("sh ip pim ne", "?"),
    ("sh ip rip st", "show ip rip status"),
    ("deb ospf pac hel", "debug ospf packet hello"),
    ("no deb zebra rib", "no debug zebra rib"),
    ("term len 0", "terminal length 0"),
    ("term mon", "terminal monitor"),
    ("tr 10.0.0.1", "traceroute 10.0.0.1"),
];

/// Where, what is typed, and what it stands for.
const STATEMENTS: &[(&[&str], &str, &str)] = &[
    (&[], "q", "quit"),
    (&[], "int eth0", "interface eth0"),
    (&[], "ro bgp 65000", "router bgp 65000"),
    (&[], "rou o", "?"),
    (&[], "rou ospf", "router ospf"),
    (&[], "ip pre P seq 5 per 10.0.0.0/8 le 24", "ip prefix-list P seq 5 permit 10.0.0.0/8 le 24"),
    (&[], "ip ro 10.0.0.0/8 bl", "ip route 10.0.0.0/8 blackhole"),
    (&[], "no ip ro 10.0.0.0/8 bl", "no ip route 10.0.0.0/8 blackhole"),
    (&[], "route-m X per 10", "route-map X permit 10"),
    (&["interface eth0"], "q", "quit"),
    (&["interface eth0"], "no sh", "no shutdown"),
    (&["interface eth0"], "ip add 10.0.0.1/24", "ip address 10.0.0.1/24"),
    (&["interface eth0"], "ip os a 0", "ip ospf area 0"),
    (&["interface eth0"], "desc to the core", "description to the core"),
    // A name is one even if it is the beginning of a keyword.
    (&["interface eth0"], "router bgp 65000", "router bgp 65000"),
    (&["router bgp 65000"], "q", "quit"),
    (&["router bgp 65000"], "ex", "exit"),
    (&["router bgp 65000"], "nei 10.0.0.1 rem 65001", "neighbor 10.0.0.1 remote-as 65001"),
    (&["router bgp 65000"], "nei 10.0.0.1 desc x", "neighbor 10.0.0.1 description x"),
    (&["router bgp 65000"], "nei 10.0.0.1 upd lo", "neighbor 10.0.0.1 update-source lo"),
    (&["router bgp 65000"], "nei 10.0.0.1 shut", "neighbor 10.0.0.1 shutdown"),
    (&["router bgp 65000"], "no nei 10.0.0.1", "no neighbor 10.0.0.1"),
    (&["router bgp 65000"], "add ipv4 u", "address-family ipv4 unicast"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "q", "quit"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "nei 10.0.0.1 act", "neighbor 10.0.0.1 activate"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "nei 10.0.0.1 route-map X in", "neighbor 10.0.0.1 route-map X in"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "red conn", "redistribute connected"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "exit-a", "exit-address-family"),
    // Not known here, so it is for the section around it, or for the top.
    (&["router bgp 65000", "address-family ipv4 unicast"], "nei 10.0.0.1 rem 65001", "neighbor 10.0.0.1 remote-as 65001"),
    (&["router bgp 65000", "address-family ipv4 unicast"], "int eth0", "interface eth0"),
    (&["router ospf"], "q", "quit"),
    (&["router ospf"], "net 10.0.0.0/8 a 0", "network 10.0.0.0/8 area 0"),
    (&["router ospf"], "red st", "redistribute static"),
    (&["router isis A"], "q", "quit"),
    (&["router isis A"], "net 49.0001.0000.0000.0001.00", "net 49.0001.0000.0000.0001.00"),
    (&["route-map X permit 10"], "q", "quit"),
    (&["route-map X permit 10"], "ma ip add pre P", "match ip address prefix-list P"),
    (&["route-map X permit 10"], "set loc 200", "set local-preference 200"),
    (&["line vty"], "q", "quit"),
    (&["bfd", "peer 10.0.0.1"], "q", "quit"),
];

#[test]
fn abbreviations() {
    let g = grammar();
    let shown = |m: Match| match m {
        Match::Complete(l, _) => l,
        Match::Ambiguous => "?".into(),
        m => format!("{m:?}"),
    };
    let words = |l: &'static str| l.split(' ').collect::<Vec<_>>();
    let mut wrong = vec![];
    for (l, full) in COMMANDS {
        let r = shown(g.resolve(Section::Exec, &words(l), false));
        if r != *full {
            wrong.push(format!("{l}: {r}"));
        }
    }
    for (path, l, full) in STATEMENTS {
        let mut c = Cursor::default();
        path.iter().for_each(|p| drop(c.feed(p)));
        let r = shown(g.statement(&c.path(), &words(l)));
        if r != *full {
            wrong.push(format!("{path:?} {l}: {r}"));
        }
    }
    assert!(wrong.is_empty(), "{wrong:#?}");
}

/// `q`, `ex` and `end` leave every section, whatever is known there.
#[test]
fn ways_out() {
    let g = grammar();
    let sections = "interface e|interface e/link-params|vrf V|vrf V/rpki|nexthop-group G|route-map M permit 1|pbr-map M seq 1|key chain K|key chain K/key 1|line vty|rpki|mlag|\
        router bgp 1|router bgp 1/address-family ipv4 unicast|router bgp 1/address-family l2vpn evpn/vni 1|router bgp 1/segment-routing srv6|router bgp 1/bmp targets T|\
        router ospf|router ospf6|router isis A|router isis A/flex-algo 128|router isis A/segment-routing srv6/node-msd|router openfabric A|router rip|router ripng|router eigrp 1|\
        router babel|router pim|router pim6|mpls ldp|mpls ldp/address-family ipv4/interface e|l2vpn L type vpls/member pseudowire p|bfd|bfd/peer 10.0.0.1|bfd/profile P|\
        segment-routing/traffic-eng/segment-list S|segment-routing/traffic-eng/policy color 1 endpoint 10.0.0.1/candidate-path preference 1 name N dynamic|\
        segment-routing/traffic-eng/pcep/pce-config C|segment-routing/traffic-eng/pcep/pcc|segment-routing/srv6/locators/locator L|segment-routing/srv6/encapsulation|segment-routing/srv6/static-sids";
    for s in sections.split('|') {
        let mut c = Cursor::default();
        s.split('/').for_each(|l| drop(c.feed(l)));
        let path = c.path();
        assert_eq!(path.len(), s.split('/').count(), "{s}");
        for d in 1..=path.len() {
            for (l, full) in [("q", "quit"), ("ex", "exit"), ("end", "end")] {
                assert!(matches!(g.statement(&path[..d], &[l]), Match::Complete(m, _) if m == full), "{l} in {s}");
            }
        }
    }
}
