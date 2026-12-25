//! All that the other tests do, with engines that are replaced again and again.
#[path = "api.rs"]
mod api;
#[path = "basic.rs"]
mod basic;
#[path = "lfa.rs"]
mod lfa;
#[path = "snmp.rs"]
mod snmp;
#[path = "sr.rs"]
mod sr;

use basic::{all_reach, both, chain};
use basic::common::*;
use ospf::engine::NbrState;
use ospf::handover::Around;
use ospf::lsa::LsaKey;
use rib_api::*;
use std::collections::BTreeMap;

const SECRET: [&str; 2] = ["authentication message-digest;message-digest-key 3 md5 secret", "authentication key-id 5 hash-algo hmac-sha-256 key secret"];

/// Four routers in a row, in three areas, with passwords.
fn row(v3: bool) -> Net {
    let a = SECRET[v3 as usize];
    let ifs = [["lo:1", "right:1:"].map(String::from).to_vec(), vec!["lo:1".into(), "left:1:".into(), "right:0:".into()], vec!["lo:0".into(), "left:0:".into(), "right:2:".into()], vec!["lo:2".into(), "left:2:".into()]];
    let ifs: Vec<Vec<String>> = ifs.iter().map(|v| v.iter().map(|x| if x.ends_with(':') { format!("{x}{a}") } else { x.clone() }).collect()).collect();
    let ifs: Vec<Vec<&str>> = ifs.iter().map(|v| v.iter().map(|x| &x[..]).collect()).collect();
    let mut n = chain(v3, &[0, 1, 2, 3].map(|i| ("redistribute static", &ifs[i][..])));
    n.replacing = false;
    n.redist(1, Proto::Static, if v3 { "2001:db8:a::/48" } else { "10.10.0.0/16" }, None);
    n.run(100_000);
    n
}

/// Of all routers: neighbors with the number of changes, and LSAs with their sequence numbers.
type Seen = (Vec<(u32, NbrState, u32)>, Vec<BTreeMap<LsaKey, i32>>);

fn seen(n: &Net) -> Seen {
    let nbrs = n.nodes.iter().flat_map(|r| r.e.ifs.values().flat_map(|f| f.nbrs.values().map(|x| (x.rid, x.state, x.changes))));
    let lsas = |r: &Node| r.e.areas.values().map(|a| &a.db).chain([&r.e.as_db]).flat_map(|d| d.0.iter().map(|(k, l)| (*k, l.hdr().seq()))).collect();
    (nbrs.collect(), n.nodes.iter().map(lsas).collect())
}

#[test]
fn only_hellos_for_a_while() {
    both(|v3| {
        let mut n = row(v3);
        let before = seen(&n);
        assert_eq!(before.0.iter().filter(|x| x.1 == NbrState::Full).count(), 6);
        for (ms, ok) in [(0, true), (1000, false), (12_000, true), (29_000, false), (29_000, true)] {
            for i in 0..4 {
                n.hold(i, 0);
                n.run(ms);
                n.go(ok);
                n.run(1000);
                assert_eq!(seen(&n), before, "r{} after {ms} ms, {ok}", i + 1);
            }
        }
        all_reach(&n, v3);
    });
}

#[test]
fn changes_in_the_meantime() {
    both(|v3| {
        let mut n = row(v3);
        let before = seen(&n).0;
        let net = |i: usize| if v3 { format!("2001:db8:{:x}::/64", 0xb00 + i) } else { format!("10.11.{i}.0/24") };
        let mut count = 0;
        for (round, ok) in [true, false, true, false, true].into_iter().enumerate() {
            for i in 0..4 {
                n.hold(i, 0);
                n.run(700);
                // At this router, and at others; the last ones begin while it does not answer.
                (0..4).for_each(|k| n.redist(k, Proto::Static, &net(4 * count + k), None));
                n.iface(i, &format!("lo{round}"), &[&net(4 * count + 4).replace(".0/24", ".1/24").replace("::/64", "::1/64")]);
                n.run(700 + 6000 * round as u64);
                n.go(ok);
                count += 1;
                n.run(40_000);
                for r in &n.nodes {
                    let missing: Vec<_> = (0..4).map(|k| net(4 * (count - 1) + k)).filter(|p| !r.fib.contains_key(&p.parse().unwrap())).collect();
                    assert!(missing.len() == 1, "{}: {missing:?}", r.name);
                }
                n.check_sync();
                assert_eq!(seen(&n).0, before);
            }
        }
        // They go again, while nobody is there to see it, and an address does.
        n.hold(1, 0);
        (0..4 * count).for_each(|k| n.unredist(k % 4, Proto::Static, &net(k)));
        n.run(5000);
        n.go(true);
        n.run(40_000);
        assert!(n.nodes.iter().all(|r| (0..4 * count).all(|k| !r.fib.contains_key(&net(k).parse().unwrap()))));
        assert_eq!(seen(&n).0, before);
        all_reach(&n, v3);
    });
}

#[test]
fn a_neighbor_goes_meanwhile() {
    both(|v3| {
        for ok in [true, false] {
            let mut n = row(v3);
            n.hold(1, 0);
            n.set_up(0, false, false);
            n.run(3000);
            n.go(ok);
            n.run(10_000);
            assert_eq!(n.state(1).len(), 1);
            assert!(n.nodes[3].fib.keys().all(|p| *p != basic::lo(v3, 1).parse().unwrap()));
            n.set_up(0, true, false);
            n.run(100_000);
            all_reach(&n, v3);
        }
    });
}

fn around(n: &Node) -> Around {
    Around { links: n.links.clone(), auto_rid: n.e.auto_rid, redist: vec![], now: n.e.now, wall: 0, seed: 1 }
}

#[test]
fn refusals() {
    both(|v3| {
        let mut n = row(v3);
        n.settle(1);
        let all = write(&n.nodes[1].e).unwrap();
        let (conf, r) = (n.nodes[1].e.conf.clone(), records(&all).unwrap());
        assert!(read(&all).unwrap().engine(conf.clone(), around(&n.nodes[1])).is_ok());
        // Something else is configured.
        let mut other = conf.clone();
        other.router_id = Some(7);
        assert!(read(&all).unwrap().engine(other, around(&n.nodes[1])).is_err());
        // Something is missing.
        for skip in 1..r.len() {
            let mut i = ospf::handover::Import::new(&r[0]).unwrap();
            r.iter().enumerate().skip(1).filter(|x| x.0 != skip).for_each(|x| assert!(i.read(x.1).unwrap()));
            assert!(r[skip].kind() != "state" || i.engine(conf.clone(), around(&n.nodes[1])).is_err());
        }
        // Damage is found, or does no harm.
        let mut rng = igp::timer::Rng::new(5);
        for _ in 0..2000 {
            let mut bad = all.clone();
            let at = rng.u32() as usize % bad.len();
            if rng.u32() % 8 == 0 { bad.truncate(at) } else { bad[at] ^= 1 << (rng.u32() % 8) }
            let Ok(r) = records(&bad) else { continue };
            let Some(Ok(mut i)) = r.first().map(ospf::handover::Import::new) else { continue };
            if r[1..].iter().all(|r| i.read(r).is_ok()) {
                let _ = i.engine(conf.clone(), around(&n.nodes[1]));
            }
        }
        // Its neighbors expect a restart.
        let mut c = n.nodes[1].conf.clone() + " graceful-restart\n";
        if !v3 {
            c += " capability opaque\n";
        }
        n.configure(1, &c);
        n.nodes[1].e.prepare_restart();
        n.settle(1);
        assert!(write(&n.nodes[1].e).is_err());
    });
}
