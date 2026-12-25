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

/// What it takes, for the largest networks.
#[test]
#[ignore = "to be read"]
fn how_long() {
    both(|v3| {
        let mut n = chain(v3, &[("redistribute static", &["lo:0", "right:0"]), ("", &["lo:0", "left:0"])]);
        n.replacing = false;
        for i in 0..100_000 {
            n.redist(0, Proto::Static, &if v3 { format!("2001:db9:{:x}:{:x}::/64", i >> 16, i & 0xffff) } else { format!("20.{}.{}.{}/32", i >> 16, i >> 8 & 255, i & 255) }, None);
        }
        n.run(300_000);
        assert!(n.nodes[1].fib.len() > 100_000);
        for (i, what) in ["all routes are its own", "all are of others"].into_iter().enumerate() {
            n.settle(i);
            let t = std::time::Instant::now();
            let all = write(&n.nodes[i].e).unwrap();
            let (written, t) = (t.elapsed(), std::time::Instant::now());
            let e = read(&all).unwrap().engine(n.nodes[i].e.conf.clone(), around(&n.nodes[i])).unwrap();
            assert!(e.out.iter().all(|o| !matches!(o, ospf::engine::Out::Routes(_))));
            println!("{what}: {} bytes, written in {written:?}, taken over in {:?}", all.len(), t.elapsed());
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
        for (from, to) in [("area 1", "area 5"), ("authentication", "network point-to-point\n authentication"), ("", "")] {
            let pre = if v3 { "ipv6 ospf6 " } else { "ip ospf " };
            let text = n.nodes[1].conf.replacen(from, &to.replace('\n', &format!("\n {pre}")), if from.is_empty() { 0 } else { 9 });
            let e = read(&all).unwrap().engine(compiled(v3, &text), around(&n.nodes[1]));
            assert_eq!(e.is_ok(), from.is_empty(), "{text}");
        }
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
            if rng.u32().is_multiple_of(8) { bad.truncate(at) } else { bad[at] ^= 1 << (rng.u32() % 8) }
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

/// The network in which [`recorded`] engines have been written, by the second router: it has
/// something of everything, and there is an exchange with a neighbor that restarts. This has
/// to stay as it is.
fn everything(v3: bool) -> Net {
    use ospf::api::*;
    let mut n = row(v3);
    let more = if v3 { "" } else {
        " capability opaque\n segment-routing on\n segment-routing prefix 2.2.2.2/32 index 2\n mpls-te on\n mpls-te export\n mpls ldp-sync\n"
    };
    let gr = " graceful-restart\n graceful-restart helper enable\n";
    for i in 0..4 {
        let c = n.nodes[i].conf.clone();
        let bfd = if v3 { " ipv6 ospf6 bfd\n" } else { " ip ospf bfd\n" };
        let c = if i == 1 { c.replace("interface left\n", &format!("interface left\n{bfd}")) + more } else { c };
        n.configure(i, &(c + if v3 || i == 1 { "" } else { " capability opaque\n" } + gr));
    }
    if !v3 {
        n.nodes[1].e.ldp_synced(2, true);
        let r = &mut n.nodes[1];
        r.api.open(1);
        r.api.engine(Some(&mut r.e), true);
        let lsa = ospf::lsa::build(false, LsaKey { kind: 10, id: 140 << 24 | 1, adv: 0 }, 0, 0, 0, b"some");
        r.api.request(1, REGISTER_TYPE, 1, &[10, 140, 0, 0], Some(&mut r.e));
        r.api.request(1, ORIGINATE, 2, &[&[0; 8][..], &lsa].concat(), Some(&mut r.e));
    }
    n.run(100_000);
    n.restart(2, true, 3000);
    let busy = |n: &Net| n.nodes[1].e.ifs.values().flat_map(|f| f.nbrs.values()).any(|x| x.helper.is_some() && x.state == NbrState::Exchange);
    for _ in 0..30_000 {
        if busy(&n) {
            break;
        }
        n.run(1);
    }
    assert!(busy(&n));
    n.settle(1);
    n
}

/// What releases have written can be read. `GOLDEN=1` in the environment writes it for this one.
#[test]
fn recorded() {
    let dir = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/written");
    if std::env::var_os("GOLDEN").is_some() {
        for v3 in [false, true] {
            let hex: String = write(&everything(v3).nodes[1].e).unwrap().iter().map(|b| format!("{b:02x}")).collect();
            std::fs::write(format!("{dir}/{}-v{}.hex", env!("CARGO_PKG_VERSION"), if v3 { 3 } else { 2 }), hex + "\n").unwrap();
        }
    }
    let files: Vec<_> = std::fs::read_dir(dir).unwrap().map(|f| f.unwrap().path()).collect();
    assert!(files.len() >= 2);
    for f in files {
        let v3 = f.to_str().unwrap().ends_with("-v3.hex");
        let hex = std::fs::read_to_string(&f).unwrap();
        let all: Vec<u8> = hex.trim().as_bytes().chunks(2).map(|x| u8::from_str_radix(std::str::from_utf8(x).unwrap(), 16).unwrap()).collect();
        let mut n = everything(v3);
        let before = seen(&n);
        let e = read(&all).unwrap().engine(n.nodes[1].e.conf.clone(), Around { wall: 1_700_000_000_000, ..around(&n.nodes[1]) }).unwrap();
        n.take_over(1, e);
        assert_eq!(seen(&n).1[1].keys().collect::<Vec<_>>(), before.1[1].keys().collect::<Vec<_>>(), "{f:?}");
        n.run(200_000);
        assert_eq!(n.state(1).iter().map(|x| x.1).collect::<Vec<_>>(), [NbrState::Full; 2]);
        n.check_sync();
        all_reach(&n, v3);
        // The one of the client is still there.
        assert_eq!(n.nodes[2].e.areas[&0].db.0.keys().filter(|k| k.id == 140 << 24 | 1).count(), !v3 as usize);
    }
}
