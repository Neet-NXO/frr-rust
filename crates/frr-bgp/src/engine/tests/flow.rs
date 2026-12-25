//! Flowspec rules on their way to the packet filters.

use super::rib::{nh, start, Mock};
use super::*;
use rib_api::{FlowActions, FlowMatch, VrfInfo};

const AF: &str = " address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.11 activate
  no neighbor 10.0.0.11 flowspec-validation
 address-family ipv6 flowspec
  neighbor 10.0.0.2 activate
";
const RED: &str = "router bgp 65000 vrf red
 bgp router-id 10.0.0.1
 address-family ipv4 unicast
  rt redirect import 65000:1 65000:2
";

impl Net {
    pub(super) fn rule(&mut self, from: u8, f: Family, raw: &[u8], a: Option<&str>) {
        let i = Nlri { key: Key::Raw(raw.into()), path_id: 0, label: 0 };
        let a = a.map(|a| attrs(from, self.sims[&from].ebgp, a));
        let d = self.encode(from, f, &[i], a.as_ref());
        self.feed(from, &d);
        self.run();
    }
}

/// Destination ports and actions of the rules of a VRF.
fn installed(m: &Mock, vrf: u32) -> Vec<(u16, FlowActions)> {
    let f = m.flows.lock().unwrap();
    f.get(&vrf).into_iter().flatten().map(|r| match r.matches[..] {
        [FlowMatch::DestinationPort(ref p)] => (p[0].0, r.actions.clone()),
        _ => panic!("{r:?}"),
    }).collect()
}

fn port(n: u8) -> [u8; 3] {
    [5, 0x81, n]
}

#[test]
fn rules_are_installed_in_order() {
    let (mut n, m) = start(&[2, 11], AF);
    n.rule(11, V4Flowspec, &port(80), Some("ecomm=8006000000000000"));
    n.rule(2, V4Flowspec, &port(25), Some("ecomm=8006fde84974240080090000000000088007000000000001"));
    n.rule(2, V4Flowspec, &port(90), Some("ecomm=010c0a0000630000"));
    n.rule(2, V4Flowspec, &port(91), None);
    // Without an action: these packets are left alone.
    n.rule(2, V4Flowspec, &port(70), Some(""));
    let drop = FlowActions { rate_bytes: Some(0), ..Default::default() };
    let limit = FlowActions { rate_bytes: Some(1_000_000), set_dscp: Some(8), continue_: true, ..Default::default() };
    let to = FlowActions { redirect_to: Some("10.0.0.99".parse().unwrap()), ..Default::default() };
    assert_eq!(installed(&m, 0), [(25, limit), (70, FlowActions::default()), (80, drop.clone()), (90, to.clone())]);
    let shown = n.cmd("show bgp ipv4 flowspec detail");
    let (_, one) = shown.split_once("\tDestination Port = 80 \n\tFS:rate 0.000000\n\treceived for 00:00:0").expect("the rule");
    assert_eq!(one.lines().nth(1), Some("\tinstalled in PBR"));
    // The better path decides.
    n.rule(2, V4Flowspec, &port(80), Some("ecomm=010c0a0000630000"));
    assert_eq!(installed(&m, 0)[2].1, to);
    n.rule(2, V4Flowspec, &port(80), None);
    assert_eq!(installed(&m, 0)[2].1, drop);
    // IPv6 to 2001:db8::/32: next to the others.
    n.rule(2, V6Flowspec, &[1, 32, 0, 0x20, 1, 0xd, 0xb8], Some("ecomm=8006000000000000"));
    let v6 = m.flows.lock().unwrap()[&0][4].clone();
    assert!(v6.ipv6 && v6.matches == [FlowMatch::Destination("2001:db8::/32".parse().unwrap())]);
    assert!(n.cmd("show bgp ipv6 flowspec").contains("to 2001:db8::/32/off 0"));
    // Bits in the middle of an address, and the flow label.
    n.rule(2, V6Flowspec, &[2, 40, 24, 0xab, 0xcd, 13, 0x01, 5, 0xa2, 0, 0xf, 0xff, 0xf0], Some("ecomm=8006000000000000"));
    let v6 = m.flows.lock().unwrap()[&0][5].matches.clone();
    let bits = FlowMatch::SourceBits { mask: "0:ff:ff00::".parse().unwrap(), value: "0:ab:cd00::".parse().unwrap() };
    assert_eq!(v6, [bits, FlowMatch::FlowLabel(vec![(5, 5), (0xffff1, 0xfffff)])]);
    // A condition that cannot be checked: this TCP flag.
    n.rule(2, V6Flowspec, &[9, 0x91, 1, 0], Some("ecomm=8006000000000000"));
    assert_eq!(m.flows.lock().unwrap()[&0].len(), 6);
    assert!(n.cmd("show bgp ipv6 flowspec detail").contains("\tnot installed in PBR\n"));
    n.finish();
}

#[test]
fn redirection_to_a_vrf() {
    let (mut n, m) = start(&[2, 11], &format!("{AF}{RED}"));
    n.rule(11, V4Flowspec, &port(80), Some("ecomm=8008fde800000002"));
    n.rule(11, V4Flowspec, &port(81), Some("ecomm=8008fde800000003"));
    assert_eq!(installed(&m, 0), []);
    n.e.handle(Event::Rib(RibEvent::Vrf(VrfInfo { id: VrfId(7), name: "red".into(), table: 7, router_id: None })));
    n.run();
    assert_eq!(installed(&m, 0), [(80, FlowActions { redirect_vrf: Some(VrfId(7)), ..Default::default() })]);
    n.e.handle(Event::Rib(RibEvent::VrfGone { id: VrfId(7), name: "red".into() }));
    n.run();
    assert_eq!(installed(&m, 0), []);
    n.finish();
}

#[test]
fn interfaces() {
    let (mut n, m) = start(&[2, 11], &AF.replacen("  neighbor", "  local-install eth0\n  local-install eth1\n  neighbor", 1));
    n.rule(11, V4Flowspec, &port(80), Some("ecomm=8006000000000000"));
    assert_eq!(m.flows.lock().unwrap()[&0][0].interfaces, ["eth0", "eth1"]);
    n.rule(11, V4Flowspec, &port(80), None);
    assert_eq!(installed(&m, 0), []);
    n.finish();
}

/// RFC 8955, section 6, and RFC 9117.
#[test]
fn only_about_own_addresses() {
    let conf = " address-family ipv4 flowspec
  neighbor 10.0.0.2 activate
  neighbor 10.0.0.3 activate
  neighbor 10.0.0.11 activate
  neighbor 10.0.0.12 activate
";
    let (mut n, m) = start(&[2, 3, 11, 12], conf);
    for p in [2, 3, 11, 12] {
        // Keeps the next hop in use.
        n.send(p, &format!("192.168.{p}.0/24"), "");
        nh(&mut n, 0, p, true, true, 0);
    }
    let flows = |m: &Mock| m.flows.lock().unwrap().get(&0).map_or(0, |f| f.len());
    // To 10.1.0.0/16, port 80.
    let rule = [1, 16, 10, 1, 5, 0x81, 80];
    let drop = Some("ecomm=8006000000000000");
    n.rule(11, V4Flowspec, &rule, drop);
    assert_eq!((flows(&m), n.sims[&12].adj.len(), n.sims[&2].adj.len()), (0, 3, 2));
    assert!(n.cmd("show bgp ipv4 flowspec detail").contains("refused by flowspec-validation"));
    // It has the best route, longer or not, or somebody else has.
    n.send(11, "10.0.0.0/8", "");
    assert_eq!((flows(&m), n.sims[&2].adj.len()), (1, 4));
    n.send(12, "10.1.0.0/16", "");
    assert_eq!(flows(&m), 0);
    n.send(11, "10.1.0.0/16", "path=65011");
    n.send(12, "10.1.0.0/16", "path=65012,1,2");
    assert_eq!(flows(&m), 1);
    n.withdraw(11, "10.1.0.0/16");
    assert_eq!(flows(&m), 0);
    n.withdraw(12, "10.1.0.0/16");
    assert_eq!(flows(&m), 1);
    // Within the destination there is a network of somebody else, or one of its own.
    n.send(12, "10.1.7.0/24", "");
    assert_eq!(flows(&m), 0);
    n.withdraw(12, "10.1.7.0/24");
    n.send(11, "10.1.8.0/24", "");
    assert_eq!(flows(&m), 1);
    n.withdraw(11, "10.0.0.0/8");
    assert_eq!(flows(&m), 0);
    // Without a destination nobody can tell.
    n.rule(11, V4Flowspec, &port(80), drop);
    assert_eq!(flows(&m), 0);

    // Our own domain may do everything, but only for itself.
    n.rule(2, V4Flowspec, &port(81), drop);
    assert_eq!(flows(&m), 1);
    n.rule(2, V4Flowspec, &rule, Some("ecomm=8006000000000000 path=65020"));
    assert_eq!(flows(&m), 1);
    n.send(2, "10.1.0.0/16", "path=65020");
    assert_eq!(flows(&m), 1);
    n.withdraw(11, "10.1.8.0/24");
    assert_eq!(flows(&m), 2);
    // From a reflector: who announced it first counts.
    n.rule(3, V4Flowspec, &rule, Some("ecomm=8006000000000000 path=65020 orig=9.9.9.9"));
    n.rule(2, V4Flowspec, &rule, None);
    assert_eq!(flows(&m), 1);

    // Without the check.
    let mut text = super::conf(&[2, 3, 11, 12], conf);
    text += "  no neighbor 10.0.0.11 flowspec-validation\n";
    n.conf(&text);
    assert_eq!(flows(&m), 3);
    assert!(n.cmd("show running-config").contains("  no neighbor 10.0.0.11 flowspec-validation\n"));
    n.conf(&text.replace("  no neighbor", "  neighbor"));
    assert_eq!(flows(&m), 1);
    assert!(!n.cmd("show running-config").contains("no neighbor 10.0.0.11 flowspec-validation"));
    n.finish();
}
