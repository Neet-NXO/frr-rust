//! Which statements a module's process is started for, with the real modules.

use module_api::*;

fn modules() -> Vec<Box<dyn Module>> {
    vec![
        Box::new(bfd::MODULE), Box::new(frr_bgp::module::BgpModule), Box::new(ldp::MODULE), Box::new(rip::RIP), Box::new(rip::RIPNG),
        Box::new(ospf::Ospf { api: None }), Box::new(ospf::Ospf6), Box::new(isis::Isis), Box::new(isis::OpenFabric), Box::new(vrrp::MODULE), Box::new(mlag::MODULE),
        Box::new(frr_pim::run::PimModule::<false>), Box::new(frr_pim::run::PimModule::<true>), Box::new(nhrp::MODULE), Box::new(eigrp::MODULE),
        Box::new(babel::MODULE), Box::new(srte::MODULE),
    ]
}

fn need(m: &dyn Module, l: &ConfigLine) -> Need {
    (m.demand().expect("a demand").need)(l)
}

/// The beginning of a command, up to what is optional, with values.
fn example(syntax: &str) -> String {
    let mut depth = 0;
    let mut skip = false;
    let mut w = vec![];
    let apart = syntax.replace('<', " < ").replace('>', " > ").replace('|', " | ");
    for t in apart.split_whitespace() {
        match t {
            _ if t.starts_with(['[', '{']) => break,
            "<" => (depth, skip) = (depth + 1, false),
            ">" => (depth, skip) = (depth - 1, false),
            "|" => skip = depth > 0,
            _ if skip => {}
            "A.B.C.D/M" => w.push("10.0.0.0/8"),
            "A.B.C.D" => w.push("192.0.2.1"),
            _ if t.starts_with('(') => w.push(&t[1..t.find('-').unwrap()]),
            _ => w.push(t),
        }
    }
    w.join(" ")
}

/// A statement that a module lists must not be unknown because it does not run.
#[test]
fn every_listed_statement_is_claimed() {
    for m in modules() {
        for c in m.commands() {
            let head = match c.section {
                Section::Top => "",
                Section::Interface => "interface eth0\n ",
                Section::LinkParams => "interface eth0\n link-params\n  ",
                Section::Vrf => "vrf RED\n ",
                Section::VrfRpki => "vrf RED\n rpki\n  ",
                Section::Rpki => "rpki\n ",
                Section::RouteMap => "route-map R permit 10\n ",
                // Below something that makes it run.
                _ => continue,
            };
            for no in ["", "no "] {
                let l = config::parse(&format!("{head}{no}{}", example(c.syntax))).pop().unwrap();
                assert!(need(&*m, &l) >= Need::Shared, "{}: {} ({})", m.name(), l.line, c.syntax);
            }
        }
    }
}

/// What is configured for whom.
#[test]
fn what_makes_protocols_run() {
    let run = |text: &str| -> Vec<&str> {
        let l = config::parse(text);
        modules().iter().filter(|m| l.iter().any(|l| need(&***m, l) == Need::Run)).map(|m| m.name()).collect()
    };
    for (text, who) in [
        ("router bgp 65000\n neighbor 192.0.2.1 bfd", "bgp"),
        ("router ospf", "ospf"),
        ("router ospf6 vrf RED", "ospf6"),
        ("router isis A\n segment-routing srv6\n  locator X", "isis"),
        ("router openfabric A", "openfabric"),
        ("router rip", "rip"),
        ("router ripng", "ripng"),
        ("router eigrp 5", "eigrp"),
        ("router babel", "babel"),
        ("router pim", "pim"),
        ("interface eth0\n ip pim", "pim"),
        ("interface eth0\n ip igmp", "pim"),
        ("ip mroute 10.0.0.0/8 192.0.2.1", "pim"),
        ("interface eth0\n ipv6 mld", "pim6"),
        ("mpls ldp", "ldp"),
        ("l2vpn A type vpls", "ldp"),
        ("interface eth0\n vrrp 5", "vrrp"),
        ("vrrp autoconfigure", "vrrp"),
        ("mlag", "mlag"),
        ("mlag\n peer-link peerlink", "mlag"),
        ("interface gre1\n ip nhrp network-id 1", "nhrp"),
        ("bfd\n peer 192.0.2.1", "bfd"),
        ("bfd\n profile A\n  detect-multiplier 5\n peer 192.0.2.1\n  profile A", "bfd"),
        ("segment-routing\n traffic-eng\n  segment-list A", "srte"),
        // Nothing comes of these alone.
        ("bfd\n profile A\n  detect-multiplier 5", ""),
        ("segment-routing\n srv6\n  locators", ""),
        ("vrrp default priority 5", ""),
        ("interface bond1\n mlag id 1", ""),
        ("interface eth0\n ip ospf area 0\n isis passive\n ip router isis A\n ip address 192.0.2.1/24\n link-params\n  metric 5", ""),
        ("bgp community-list standard A permit 1:1\nroute-map R permit 10\n set community 1:1\nrpki\n rpki polling_period 5", ""),
        ("debug bgp updates\ndebug ospf nsm\nip route 10.0.0.0/8 192.0.2.1\nkey chain K\n key 1", ""),
    ] {
        assert_eq!(run(text).join(" "), who, "{text}");
    }
}
