//! OSPF-MIB and OSPFV3-MIB, and their notifications.
mod common;
use common::Net;
use module_api::snmp::Value;
use ospf::engine::Engine;
use std::collections::BTreeMap;

fn dump(n: &mut Net, i: usize) -> BTreeMap<Vec<u32>, Value> {
    let (v3, now) = (n.v3, n.now);
    igp::mib::dump(&ospf::mib::mib(v3, |e: &mut Engine| Some(&*e)), &mut n.nodes[i].e, now)
}

fn oid(s: &str) -> Vec<u32> {
    s.split('.').map(|x| x.parse().unwrap()).collect()
}

fn ip(s: &str) -> Value {
    s.parse::<std::net::Ipv4Addr>().unwrap().into()
}

/// Notifications since the last call: number and last object.
fn traps(n: &mut Net, i: usize) -> Vec<(u32, Vec<u32>, Value)> {
    std::mem::take(&mut n.nodes[i].traps)
        .into_iter()
        .map(|t| {
            let (o, v) = t.objects.last().unwrap().clone();
            assert!(t.objects.iter().all(|(o, _)| o.starts_with(&t.oid[..7])));
            (*t.oid.last().unwrap(), o[7..].to_vec(), v)
        })
        .collect()
}

/// Two routers on a LAN, the first one with an area behind it.
fn net(v3: bool) -> Net {
    let mut n = Net::new(v3);
    let p = if v3 { "ipv6 ospf6" } else { "ip ospf" };
    let router = if v3 { "router ospf6\n" } else { "router ospf\n" };
    let iface = |n: &str, area: u32| format!("interface {n}\n {p} area {area}\n");
    let range = if v3 { "2001:db8:9::/48" } else { "10.9.0.0/16" };
    let prio = format!(" {p} priority 7\n");
    n.router(&(iface("lan", 0) + &prio + &iface("back", 9) + router + &format!(" area 9 stub no-summary\n area 9 range {range} not-advertise\n")));
    n.router(&(iface("lan", 0) + router));
    let a = |i| if v3 { format!("2001:db8:1::{i}/64") } else { format!("10.0.1.{i}/24") };
    n.link(&[(0, "lan", &a(1)), (1, "lan", &a(2))]);
    n.iface(0, "back", &[if v3 { "2001:db8:9::1/64" } else { "10.9.0.1/24" }]);
    n
}

#[test]
fn version_2() {
    let mut n = net(false);
    n.run(60_000);
    let d = dump(&mut n, 0);
    let is = |o: &str, v: Value| assert_eq!(d.get(&oid(o)), Some(&v), "{o}");
    is("1.1.0", ip("1.1.1.1"));
    is("1.4.0", true.into());
    is("2.1.3.0.0.0.0", Value::Integer(1));
    is("2.1.3.0.0.0.9", Value::Integer(2));
    is("2.1.9.0.0.0.9", Value::Integer(1));
    is("2.1.6.0.0.0.0", Value::Gauge32(0));
    is("3.1.3.0.0.0.9.0", Value::Integer(1));
    is("5.1.3.0.0.0.9.10.9.0.0", ip("255.255.0.0"));
    is("14.1.6.0.0.0.9.3.10.9.0.0.255.255.0.0", Value::Integer(2));
    is("7.1.12.10.0.1.1.0", Value::Integer(5));
    is("7.1.13.10.0.1.1.0", ip("10.0.1.1"));
    is("7.1.14.10.0.1.1.0", ip("10.0.1.2"));
    is("8.1.4.10.0.1.1.0.0", Value::Integer(1));
    is("10.1.6.10.0.1.2.0", Value::Integer(8));
    is("10.1.3.10.0.1.2.0", ip("2.2.2.2"));
    let Some(Value::OctetString(lsa)) = d.get(&oid("4.1.8.0.0.0.0.1.2.2.2.2.2.2.2.2")) else { panic!() };
    let Some(Value::Integer(age)) = d.get(&oid("4.1.6.0.0.0.0.1.2.2.2.2.2.2.2.2")) else { panic!() };
    assert!(*age > 10, "{age}");
    assert_eq!((lsa[1], lsa[3], lsa.len()), (*age as u8, 1, 36));

    // The way up: waiting is not reported, but the designated router and the adjacency are.
    let t = traps(&mut n, 0);
    let state = |t: u32, c: &str, v| (t, oid(c), Value::Integer(v));
    let (iface, nbr) = ("7.1.12.10.0.1.1.0", "10.1.6.10.0.1.2.0");
    assert_eq!(t.iter().filter(|t| t.0 == 2).cloned().collect::<Vec<_>>(), [state(2, nbr, 4), state(2, nbr, 8)]);
    assert_eq!(t.iter().filter(|t| t.1 == oid(iface)).cloned().collect::<Vec<_>>(), [state(16, iface, 5)]);
    // Only the designated router reports adjacencies.
    assert!(!traps(&mut n, 1).iter().any(|t| t.0 == 2 && t.2 == Value::Integer(8)));
    n.links[0].ends.remove(1);
    n.run(45_000);
    assert_eq!(traps(&mut n, 0), [state(2, nbr, 1)]);
    let i = n.links[0].ends[0].1;
    let mut info = n.nodes[0].links[&i].clone();
    info.oper_up = false;
    n.set_info(0, info);
    n.run(100);
    assert_eq!(traps(&mut n, 0), [state(16, iface, 1)]);
}

#[test]
fn version_3() {
    let mut n = net(true);
    n.run(60_000);
    let d = dump(&mut n, 0);
    let is = |o: &str, v: Value| assert_eq!(d.get(&oid(o)), Some(&v), "{o}");
    is("1.1.1.0", Value::Gauge32(0x01010101));
    is("1.1.3.0", Value::Integer(3));
    is("1.2.1.2.9", Value::Integer(2));
    is("1.7.1.12.1.0", Value::Integer(5));
    is("1.7.1.13.1.0", Value::Gauge32(0x01010101));
    is("1.7.1.3.2.0", Value::Gauge32(9));
    is("1.7.1.19.1.0", Value::Gauge32(2));
    is(&format!("1.9.1.8.1.0.{}", 0x02020202), Value::Integer(8));
    let Some(Value::OctetString(a)) = d.get(&oid(&format!("1.9.1.5.1.0.{}", 0x02020202))) else { panic!() };
    assert_eq!((a.len(), &a[..2]), (16, &[0xfe, 0x80][..]));
    // The router LSA of the other one, and the link LSAs.
    assert!(matches!(d.get(&oid(&format!("1.4.1.8.0.{}.{}.0", 0x2001, 0x02020202))), Some(Value::OctetString(l)) if l.len() == 40));
    assert_eq!(d.keys().filter(|k| k.starts_with(&oid("1.5.1.10.1.0.8"))).count(), 2);
    let nbr = oid(&format!("1.9.1.8.1.0.{}", 0x02020202));
    let t = traps(&mut n, 0);
    assert_eq!(t.iter().filter(|t| t.0 == 2).map(|t| (t.1 == nbr, t.2.clone())).collect::<Vec<_>>(), [(true, Value::Integer(4)), (true, Value::Integer(8))]);
    assert!(t.iter().any(|t| t.0 == 10));
}

#[test]
fn other_instances() {
    let mut n = net(false);
    let c = n.nodes[0].conf.replace("router ospf\n", "router ospf vrf red\n");
    assert_ne!(c, n.nodes[0].conf);
    n.nodes[0].e.vrf = rib_api::VrfId(7);
    n.nodes[0].traps.clear();
    n.run(60_000);
    // Nobody could tell whose they are.
    assert_eq!(traps(&mut n, 0), []);
    assert!(!traps(&mut n, 1).is_empty());
}
