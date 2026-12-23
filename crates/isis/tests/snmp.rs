//! ISIS-MIB and its notifications.
mod common;
use common::*;
use isis::engine::Engine;
use module_api::snmp::{Trap, Value};
use std::collections::BTreeMap;

fn dump(n: &mut Net, i: usize) -> BTreeMap<Vec<u32>, Value> {
    let now = n.now;
    igp::mib::dump(&isis::mib::mib(|e: &mut Engine| Some(&*e)), &mut n.nodes[i].e, now)
}

fn oid(s: &str) -> Vec<u32> {
    s.split('.').map(|x| x.parse().unwrap()).collect()
}

fn traps(n: &mut Net, i: usize) -> Vec<Trap> {
    std::mem::take(&mut n.nodes[i].traps)
}
fn kinds(t: &[Trap]) -> Vec<u32> {
    t.iter().map(|t| *t.oid.last().unwrap()).collect()
}

fn conf(i: usize, area: &str, each: &str, more: &str) -> String {
    format!("interface lan\n ip router isis A\n{each}exit\nrouter isis A\n net {area}.0000.0000.000{i}.00\n{more}exit\n")
}

/// Two routers on a LAN.
fn net(each: &str, a: &str, b: &str) -> Net {
    let mut n = Net::new();
    n.router(&conf(1, "49.0001", each, a));
    n.router(&conf(2, "49.0001", each, b));
    n.link(&[(0, "lan", &["10.0.1.1/24"]), (1, "lan", &["10.0.1.2/24"])]);
    n
}

#[test]
fn tables() {
    let mut n = net("", "", " is-type level-1\n");
    n.run(30_000);
    let d = dump(&mut n, 0);
    let is = |o: &str, v: Value| assert_eq!(d.get(&oid(o)), Some(&v), "{o}");
    let text = |b: &[u8]| Value::OctetString(b.into());
    is("1.1.1.2.0", Value::Integer(3));
    is("1.1.1.3.0", text(&[0, 0, 0, 0, 0, 1]));
    is("1.1.2.1.2.3.73.0.1", Value::Integer(1));
    is("1.1.6.1.3.6.0.0.0.0.0.2.1", "r2".into());
    is("1.2.1.1.4.2", Value::Integer(2));
    is("1.3.2.1.7.1", Value::Integer(3));
    is("1.4.1.1.3.1.1", Value::Gauge32(10));
    is("1.5.2.1.3.1.1", Value::Gauge32(1));
    is("1.5.2.1.3.1.2", Value::Gauge32(0));
    is("1.6.1.1.2.1.1", Value::Integer(3));
    is("1.6.1.1.6.1.1", text(&[0, 0, 0, 0, 0, 2]));
    is("1.6.2.1.2.1.1.1", text(&[0x49, 0, 1]));
    is("1.6.3.1.3.1.1.1", text(&[10, 0, 1, 2]));
    assert!(matches!(d.get(&oid("1.6.1.1.9.1.1")), Some(Value::Gauge32(20..=30))), "{:?}", d.get(&oid("1.6.1.1.9.1.1")));
    // The other one has level 1 only.
    let d = dump(&mut n, 1);
    assert_eq!(d.get(&oid("1.2.1.1.4.2")), Some(&Value::Integer(1)));
    assert!(!d.contains_key(&oid("1.4.1.1.2.1.2")));
}

#[test]
fn adjacencies() {
    let mut n = net("", " is-type level-1\n", " is-type level-1\n");
    n.run(30_000);
    let t = traps(&mut n, 0);
    assert_eq!(kinds(&t), [17, 17]);
    let root = [1, 3, 6, 1, 2, 1, 138, 1, 10, 1];
    let at = |o: u32| [&root[..], &[o, 0]].concat();
    let id = Value::OctetString(vec![0, 0, 0, 0, 0, 2, 0, 0]);
    let up = vec![(at(1), Value::Integer(1)), (at(2), Value::Gauge32(1)), (at(3), id), (at(12), Value::Integer(3))];
    assert_eq!(t[1].objects, up);
    n.set_up(0, false, true);
    n.run(40_000);
    let t = traps(&mut n, 0);
    assert_eq!((kinds(&t), &t[0].objects[3].1), (vec![17], &Value::Integer(4)));
}

#[test]
fn trouble() {
    // Passwords do not match.
    let mut n = net("", " area-password md5 one\n", " area-password md5 two\n");
    n.run(30_000);
    let (d, t) = (dump(&mut n, 0), traps(&mut n, 0));
    let count = |d: &BTreeMap<_, _>, o: &str| match d.get(&oid(o)) {
        Some(Value::Counter32(n)) => *n,
        x => panic!("{o}: {x:?}"),
    };
    assert!(count(&d, "1.5.1.1.4.1") > 0 && count(&d, "1.5.1.1.4.2") == 0);
    let failed = kinds(&t).iter().filter(|k| **k == 10).count();
    // No more than one in five seconds.
    assert!((1..=7).contains(&failed), "{failed} notifications");
    let pdu = &t.iter().find(|t| t.oid.last() == Some(&10)).unwrap().objects[2].1;
    assert!(matches!(pdu, Value::OctetString(p) if p.len() == 64 && p[0] == 0x83), "{pdu:?}");

    // Another area.
    n.configure(1, &conf(2, "49.0002", "", " is-type level-1\n"));
    n.run(10_000);
    assert!(kinds(&traps(&mut n, 0)).contains(&12));

    // A strange packet.
    let mut p = vec![0x83, 27, 1, 5, 15, 1, 0, 0];
    p.resize(60, 0);
    n.nodes[0].e.rx(1, [2, 0, 0, 0, 9, 9], &p);
    p[3] = 0;
    p[2] = 2;
    n.nodes[0].e.rx(1, [2, 0, 0, 0, 9, 9], &p);
    n.run(10);
    let t = traps(&mut n, 0);
    assert_eq!(kinds(&t), [5, 11]);
    assert_eq!((&t[0].objects[1].1, &t[1].objects[2].1), (&Value::Gauge32(5), &Value::Gauge32(2)));
    assert_eq!(count(&dump(&mut n, 0), "1.5.2.1.6.1.1"), 1);
}

#[test]
fn overload_and_sequence_numbers() {
    let mut n = net("", " is-type level-1\n", " is-type level-1\n");
    n.run(30_000);
    traps(&mut n, 0);
    n.configure(0, &conf(1, "49.0001", "", " is-type level-1\n set-overload-bit\n"));
    n.run(100);
    let t = traps(&mut n, 0);
    assert_eq!((kinds(&t), &t[0].objects[1].1), (vec![1], &Value::Integer(4)));
    assert_eq!(t[0].objects[1].0[7..], oid("1.2.1.1.4.1"));
    // Its successor finds what it left behind.
    let c = conf(1, "49.0001", "", " is-type level-1\n");
    n.run(10_000);
    n.replace(0, &c);
    n.run(30_000);
    let t = traps(&mut n, 0);
    assert!(kinds(&t).contains(&8), "{:?}", kinds(&t));
    let d = dump(&mut n, 0);
    assert!(matches!(d[&oid("1.5.1.1.8.1")], Value::Counter32(1..)));
}
