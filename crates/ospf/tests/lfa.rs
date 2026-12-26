//! Backup paths: what happens to packets while only the router next to a failure
//! knows of it.

mod common;
#[path = "../../igp/tests/forwarding/mod.rs"]
mod forwarding;

use common::Net;
use forwarding::{connected, follow, random, Failure, Packet, Router, View, Wire};
use igp::timer::Rng;
use rib_api::*;
use std::fmt::Write;
use std::net::IpAddr;

/// First label of a router.
fn base(i: usize) -> u32 {
    16000 + 1000 * (i as u32 % 2)
}

fn lo(i: usize) -> IpAddr {
    format!("10.0.0.{}", i + 1).parse().unwrap()
}

/// Routers with a loopback address and a segment for it, on the given links with
/// their areas. Some of them have other labels, or want their own segments on all
/// packets.
fn net(n: usize, wires: &[Wire], area: &dyn Fn(usize) -> u32, how: &str) -> Net {
    let mut net = Net::new(false);
    for i in 0..n {
        let on: Vec<(usize, u32)> = wires.iter().enumerate().filter_map(|(k, w)| Some((k, w.iter().find(|e| e.0 == i)?.1))).collect();
        let home = on.iter().map(|(k, _)| area(*k)).min().unwrap_or(0);
        let mut c = format!("interface lo\n ip ospf area {home}\n");
        for (k, m) in on {
            let p2p = if wires[k].len() == 2 { " ip ospf network point-to-point\n" } else { "" };
            let _ = write!(c, "interface e{k}\n ip ospf area {}\n ip ospf cost {m}\n{p2p}", area(k));
        }
        let (flag, block) = (["", " no-php-flag", " explicit-null"][i % 3], base(i));
        let _ = write!(
            c,
            "router ospf\n ospf router-id 10.0.0.{}\n capability opaque\n redistribute static\n segment-routing on\n segment-routing global-block {block} {}\n segment-routing prefix 10.0.0.{}/32 index {}{flag}\n{how}",
            i + 1, block + 999, i + 1, i + 1
        );
        net.router(&c);
        net.iface(i, "lo", &[&format!("10.0.0.{}/32", i + 1)]);
    }
    for (k, w) in wires.iter().enumerate() {
        let names: Vec<(String, String)> = w.iter().map(|(i, _)| (format!("e{k}"), format!("10.1.{k}.{}/24", i + 1))).collect();
        net.link(&w.iter().zip(&names).map(|(e, n)| (e.0, &n.0[..], &n.1[..])).collect::<Vec<_>>());
    }
    net
}

fn view(net: &Net) -> View<'_> {
    View { routers: net.nodes.iter().map(|n| Router { links: &n.links, fib: &n.fib, labels: &n.labels }).collect(), wires: net.links.iter().map(|l| &l.ends[..]).collect() }
}

const LINK: &str = " fast-reroute ti-lfa\n";
const NODE: &str = " fast-reroute ti-lfa node-protection\n";

#[test]
fn segments_lead_around_every_link() {
    let mut r = Rng::new(1);
    for _ in 0..12 {
        let (n, wires) = random(&mut r);
        let mut net = net(n, &wires, &|_| 0, LINK);
        net.run(120_000);
        let v = view(&net);
        let mut through = 0;
        for (down, w) in wires.iter().enumerate() {
            for (a, _) in w {
                let f = Failure { link: down, knows: *a, gone: None };
                for b in (0..n).filter(|b| b != a) {
                    for stack in [vec![], vec![base(*a) + b as u32 + 1]] {
                        let what = format!("{} to {} without {down}, {stack:?}: {wires:?}", a + 1, b + 1);
                        match follow(&v, *a, Packet { stack, dst: lo(b) }, f, 40) {
                            Ok(()) => through += 1,
                            Err(e) => assert!(e == "no backup" && !connected(&wires, *a, b, down), "{what}: {e}"),
                        }
                    }
                }
                // Packets for a neighbour itself, with the segment of the link to it.
                let e = &net.nodes[*a].e;
                for ((i, k), sids) in &e.sr.adj {
                    let Some(x) = e.ifs.get(i).filter(|x| x.addr == format!("10.1.{down}.{}", a + 1).parse::<IpAddr>().unwrap()) else { continue };
                    let to = (x.nbrs[k].rid & 0xff) as usize - 1;
                    assert_eq!(sids[1].is_some(), connected(&wires, *a, to, down), "{} to {} without {down}: {wires:?}", a + 1, to + 1);
                    let Some(label) = sids[1] else { continue };
                    let p = Packet { stack: vec![label], dst: lo(to) };
                    let marked = Packet { stack: vec![9, label], ..p.clone() };
                    follow(&v, *a, p, f, 40).unwrap();
                    let err = follow(&v, *a, marked, f, 40).unwrap_err();
                    assert!(err.ends_with(&format!("no label 9 at {}", to + 1)), "{err}");
                }
            }
        }
        assert!(through > 40);
    }
}

#[test]
fn segments_lead_around_routers() {
    let mut r = Rng::new(3);
    let (mut through, mut open) = (0, 0);
    for _ in 0..12 {
        let (n, wires) = random(&mut r);
        let mut net = net(n, &wires, &|_| 0, NODE);
        net.run(120_000);
        for (link, w) in wires.iter().enumerate().filter(|w| w.1.len() == 2) {
            for (a, gone) in [(w[0].0, w[1].0), (w[1].0, w[0].0)] {
                for b in (0..n).filter(|b| *b != a && *b != gone) {
                    let group = &net.nodes[a].fib[&Prefix::host(lo(b))].group;
                    if group.nexthops().iter().any(|h| !h.backup && !net.links[link].ends.contains(&(a, h.ifindex))) {
                        continue;
                    }
                    let rest: Vec<Wire> = wires.iter().map(|w| w.iter().filter(|e| e.0 != gone).copied().collect()).collect();
                    let what = format!("{} to {} without {}: {wires:?}", a + 1, b + 1, gone + 1);
                    match follow(&view(&net), a, Packet { stack: vec![], dst: lo(b) }, Failure { link, knows: a, gone: Some(gone) }, 40) {
                        Ok(()) => through += 1,
                        Err(e) => {
                            assert!(!connected(&rest, a, b, link), "{what}: {e}");
                            open += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(through > 50 && open > 0, "{through} {open}");
}

/// Routes from other areas and other protocols.
#[test]
fn borders_and_externals() {
    let mut r = Rng::new(4);
    let (mut through, mut open) = (0, 0);
    for round in 0..12 {
        // The backbone, and an area with two or three ways into it.
        let (n, mut wires) = random(&mut r);
        let (m, other) = random(&mut r);
        let split = wires.len();
        wires.extend(other.into_iter().map(|w| w.into_iter().map(|(i, c)| (n + i, c)).collect::<Wire>()));
        let area = |k: usize| u32::from(k >= split);
        for k in 0..2 + round % 2 {
            wires.push(vec![(k, 1 + r.u32() % 5), (n + k, 1 + r.u32() % 5)]);
        }
        let all = n + m;
        let mut net = net(all, &wires, &area, LINK);
        // The same from two routers, and one with a forwarding address.
        for i in [n - 1, all - 1] {
            net.redist(i, Proto::Static, "10.9.0.0/32", None);
        }
        net.redist(0, Proto::Static, "10.9.0.1/32", None);
        net.run(150_000);
        for i in 0..all {
            for d in ["10.9.0.0/32", "10.9.0.1/32"] {
                let p: Prefix = d.parse().unwrap();
                let from: &[usize] = if d.ends_with("0/32") { &[n - 1, all - 1] } else { &[0] };
                if from.contains(&i) {
                    // Arrives there.
                    net.nodes[i].links.get_mut(&1).unwrap().addrs.push(InterfaceAddr { addr: p.addr(), len: 32, peer: None });
                }
            }
        }
        let v = view(&net);
        for (down, w) in wires.iter().enumerate() {
            for (a, _) in w {
                let ext = [("10.9.0.0", vec![n - 1, all - 1]), ("10.9.0.1", vec![0])];
                let dests = (0..all).map(|b| (lo(b), vec![b])).chain(ext.into_iter().map(|(d, at)| (d.parse().unwrap(), at)));
                for (dst, at) in dests.filter(|d| !d.1.contains(a)) {
                    match follow(&v, *a, Packet { stack: vec![], dst }, Failure { link: down, knows: *a, gone: None }, 60) {
                        Ok(()) => through += 1,
                        // An area can fall apart although there is a way through others.
                        Err(e) if e == "no backup" => {
                            let same: Vec<Wire> = wires.iter().enumerate().map(|(k, w)| if area(k) == area(down) { w.clone() } else { vec![] }).collect();
                            let on = |i: usize, there: bool| wires.iter().enumerate().any(|(k, w)| (area(k) == area(down)) == there && w.iter().any(|e| e.0 == i));
                            // Loopback interfaces of border routers are in the backbone.
                            let inside = |i: usize| on(i, true) && (area(down) == 0 || !on(i, false) || !dst.to_string().starts_with("10.0"));
                            let to: Vec<usize> = if at.iter().any(|i| inside(*i)) { at.clone() } else { (0..all).filter(|i| on(*i, true) && on(*i, false)).collect() };
                            assert!(!to.iter().any(|t| connected(&same, *a, *t, down)), "{} to {dst} without {down}: {split} {wires:?}", a + 1);
                            open += 1;
                        }
                        Err(e) => panic!("{} to {dst} without {down}: {e}: {split} {wires:?}", a + 1),
                    }
                }
            }
        }
    }
    assert!(through > 5 * open && open > 0, "{through} {open}");
}

/// A neighbour is lost although the interface stays up.
#[test]
fn backups_are_used_at_once() {
    let wires = vec![vec![(0, 1), (1, 1)], vec![(1, 1), (2, 1)], vec![(2, 1), (0, 5)]];
    let mut net = net(3, &wires, &|_| 0, &format!("{LINK} timers throttle spf 10000 10000 10000\n"));
    net.run(200_000);
    let to = Prefix::host(lo(1));
    let hops = |net: &Net| net.nodes[0].fib[&to].group.nexthops().iter().map(|h| (h.gateway.unwrap().to_string(), h.backup)).collect::<Vec<_>>();
    let (direct, round) = ("10.1.0.2".to_string(), "10.1.2.3".to_string());
    assert_eq!(hops(&net), [(direct.clone(), false), (round.clone(), true)]);
    // Another engine would not wait with the calculation.
    let replacing = std::mem::replace(&mut net.replacing, false);
    net.set_up(0, false, true);
    let mut waited = 0;
    while hops(&net).len() > 1 {
        net.run(1000);
        waited += 1;
        assert!(waited < 50);
    }
    assert_eq!(hops(&net), [(round.clone(), true)]);
    let LabelAction::Forward(g) = &net.nodes[0].labels[&(base(0) + 2)] else { panic!() };
    assert!(g.nexthops().iter().all(|h| h.backup));
    net.run(30_000);
    assert_eq!(hops(&net), [(round.clone(), false)]);
    net.replacing = replacing;
    net.set_up(0, true, true);
    net.run(100_000);
    assert_eq!(hops(&net), [(direct, false), (round, true)]);
}
