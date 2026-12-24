use super::*;
use module_api::snmp::Value;

const BGP4: &[u32] = &[1, 3, 6, 1, 2, 1, 15];
const V2: &[u32] = &[1, 3, 6, 1, 3, 5, 1];
const VPN: &[u32] = &[1, 3, 6, 1, 2, 1, 10, 166, 11];

/// Everything below `root`, as an SNMP walk sees it. Keys without the root.
fn walk(n: &Net, root: &[u32]) -> BTreeMap<String, Value> {
    let mut o = BTreeMap::new();
    let mut at = root.to_vec();
    while let Some((oid, v)) = n.e.mib(&at, true) {
        assert!(oid > at, "{oid:?} after {at:?}");
        assert_eq!(n.e.mib(&oid, false), Some((oid.clone(), v.clone())));
        if !oid.starts_with(root) {
            break;
        }
        o.insert(oid[root.len()..].iter().map(u32::to_string).collect::<Vec<_>>().join("."), v);
        at = oid;
    }
    o
}

fn text(s: &str) -> Value {
    Value::OctetString(s.into())
}

#[test]
fn bgp4_mib() {
    let mut n = net(&[2, 11, 12], " neighbor 10.0.0.12 description far\n");
    n.send(11, "10.1.0.0/16", "med=5");
    n.send(12, "10.1.0.0/16", "");
    n.send(2, "10.1.0.0/16", "lp=200");
    n.send(11, "9.0.0.0/8", "");
    n.send(11, "10.1.0.0/24", "");
    n.lost(12);
    let w = walk(&n, BGP4);
    let i = Value::Integer;
    assert_eq!(w["1.0"], Value::OctetString(vec![0x10]));
    assert_eq!(w["2.0"], i(65000));
    assert_eq!(w["4.0"], n.e.insts[0].router_id.into());
    assert_eq!(w["3.1.2.10.0.0.11"], i(6));
    assert!(w["3.1.2.10.0.0.12"] != i(6));
    assert_eq!(w["3.1.9.10.0.0.11"], i(65011));
    assert_eq!(w["3.1.18.10.0.0.11"], i(90));
    assert_eq!(w["3.1.15.10.0.0.12"], Value::Counter32(1));
    // Routes by prefix, length and neighbour.
    let rows: Vec<&String> = w.keys().filter(|k| k.starts_with("6.1.1.")).collect();
    assert_eq!(rows, ["6.1.1.10.1.0.0.16.10.0.0.11", "6.1.1.10.1.0.0.16.10.0.0.2", "6.1.1.10.1.0.0.24.10.0.0.11", "6.1.1.9.0.0.0.8.10.0.0.11"]);
    assert_eq!((&w["6.1.7.10.1.0.0.16.10.0.0.11"], &w["6.1.7.10.1.0.0.16.10.0.0.2"]), (&i(5), &i(-1)));
    assert_eq!((&w["6.1.8.10.1.0.0.16.10.0.0.11"], &w["6.1.8.10.1.0.0.16.10.0.0.2"]), (&i(-1), &i(200)));
    assert_eq!((&w["6.1.13.10.1.0.0.16.10.0.0.11"], &w["6.1.13.10.1.0.0.16.10.0.0.2"]), (&i(1), &i(2)));
    // A sequence of one number with two octets.
    assert_eq!(w["6.1.5.9.0.0.0.8.10.0.0.11"], Value::OctetString(vec![2, 1, 0xfd, 0xf3]));
    // From somewhere between the rows, and after a route is gone.
    let next = |n: &Net, o: &str| {
        let o: Vec<u32> = o.split('.').map(|x| x.parse().unwrap()).collect();
        n.e.mib(&[BGP4, &o].concat(), true).unwrap().0[BGP4.len()..].to_vec()
    };
    assert_eq!(next(&n, "6.1.1.9.5"), [6, 1, 1, 10, 1, 0, 0, 16, 10, 0, 0, 2]);
    n.withdraw(11, "10.1.0.0/24");
    assert_eq!(next(&n, "6.1.1.10.1.0.0.16.10.0.0.11"), [6, 1, 2, 9, 0, 0, 0, 8, 10, 0, 0, 11]);

    let w = walk(&n, V2);
    assert_eq!(w["1.2.1.13.1.1.10.0.0.11"], i(6));
    assert_eq!(w["1.2.1.14.1.1.10.0.0.12"], text("far"));
    assert!(!w.contains_key("1.2.1.14.1.1.10.0.0.11"));
    assert_eq!(w["1.9.1.7.1.1.1.1.10.1.0.0.16.1.10.0.0.2.1"], i(1));
    assert_eq!(w["1.9.1.7.1.1.1.1.10.1.0.0.16.1.10.0.0.11.1"], i(2));
    assert_eq!(w["1.9.1.23.1.1.1.1.9.0.0.0.8.1.10.0.0.11.1"], text("65011"));
}

#[test]
fn traps() {
    let mut n = net(&[11], "bgp snmp traps bgp4-mibv2\n");
    let id = n.sims[&11].id;
    n.down(11, Down::Received(Notification::cease(2, "bye")));
    let t = n.e.peer_trap_list(id, false);
    assert_eq!(t.len(), 2);
    assert_eq!(t[0].oid, [BGP4, &[0, 2]].concat());
    assert_eq!(t[0].objects[1], ([BGP4, &[3, 1, 14, 10, 0, 0, 11]].concat(), Value::OctetString(vec![6, 2])));
    assert_eq!(t[1].objects.len(), 6);
    assert_eq!(t[1].objects[5], ([V2, &[1, 3, 1, 4, 1, 1, 10, 0, 0, 11]].concat(), text("bye")));
    n.conf("no bgp snmp traps rfc4273\nno bgp snmp traps bgp4-mibv2");
    assert!(n.e.peer_trap_list(id, true).is_empty());
    assert!(n.e.tree.to_text().contains("no bgp snmp traps rfc4273\n"));
    n.conf("bgp snmp traps rfc4273");
    assert_eq!(n.e.peer_trap_list(id, true)[0].oid, [BGP4, &[0, 1]].concat());
}

#[test]
fn l3vpn_mib() {
    let (mut n, _m) = labels::pe();
    n.send(11, "10.1.0.0/16", "");
    n.send(11, "10.2.0.0/16", "");
    n.withdraw(11, "10.2.0.0/16");
    rib::link_in(&mut n, 7, 5, "eth5", &[], false);
    let w = walk(&n, VPN);
    let (i, g) = (Value::Integer, Value::Gauge32);
    // "RED"
    assert_eq!((&w["1.1.1.0"], &w["1.1.2.0"], &w["1.1.3.0"]), (&g(1), &g(0), &g(1)));
    assert_eq!(w["1.2.1.1.5.82.69.68.0.0.0.5"], i(1));
    assert_eq!(w["1.2.2.1.4.82.69.68"], text("65000:1"));
    assert_eq!(w["1.2.2.1.6.82.69.68"], i(2));
    assert_eq!(w["1.2.3.1.4.82.69.68.0.0.0.1.3"], text("65000:100"));
    assert_eq!(w["1.2.3.1.5.82.69.68.0.0.0.1.3"], text("RT both for VRF RED"));
    assert_eq!((&w["1.3.1.1.1.82.69.68"], &w["1.3.1.1.2.82.69.68"], &w["1.3.1.1.3.82.69.68"]), (&Value::Counter32(2), &Value::Counter32(1), &g(1)));
    let r = "82.69.68.1.10.1.0.0.16.0.0.1.10.0.0.11";
    assert_eq!(w[&format!("1.4.1.1.9.{r}")], i(14));
    assert_eq!(w[&format!("1.4.1.1.11.{r}")], g(65011));
    // The first interface comes up, or the last one goes down.
    n.e.vrf_trap_list(None, 5);
    rib::link_in(&mut n, 7, 5, "eth5", &[], true);
    assert_eq!(walk(&n, VPN)["1.2.2.1.6.82.69.68"], i(1));
    rib::link_in(&mut n, 7, 5, "eth5", &[], false);
    n.e.vrf_trap_list(None, 0);
    n.e.ifaces.get_mut(&5).unwrap().oper_up = true;
    let t = n.e.vrf_trap_list(Some(VrfId(7)), 5);
    assert_eq!(t[0].oid, [VPN, &[0, 1]].concat());
    assert_eq!(t[0].objects[0].0, [VPN, &[1, 2, 1, 1, 5, 82, 69, 68, 0, 0, 0, 5]].concat());
}

/// Numbers with 32 bits do not fit into the BGP4-MIB.
#[test]
fn long_as_numbers() {
    let mut n = Net::new(None, "router bgp 4200000000\n bgp router-id 10.0.0.1\n neighbor 10.0.0.11 remote-as 65011\n neighbor 10.0.0.13 remote-as 4200000013\n");
    n.run();
    let w = walk(&n, BGP4);
    assert_eq!([&w["2.0"], &w["3.1.9.10.0.0.11"], &w["3.1.9.10.0.0.13"]], [23456, 65011, 23456].map(Value::Integer).each_ref());
}
