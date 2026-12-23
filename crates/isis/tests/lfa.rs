//! Backup paths: what happens to packets while only the router next to a failure
//! knows of it.

mod common;

use common::Net;
use igp::timer::Rng;
use rib_api::*;
use std::collections::BTreeSet;
use std::fmt::Write;
use std::net::IpAddr;

/// First label of a router.
fn base(i: usize) -> u32 {
    16000 + 1000 * (i as u32 % 2)
}

/// A link: routers, and the metric in each direction. More than two: a network.
type Wire = Vec<(usize, u32)>;

fn lo(i: usize, v6: bool) -> IpAddr {
    if v6 { format!("2001:db8::{}", i + 1) } else { format!("10.0.0.{}", i + 1) }.parse().unwrap()
}

/// Routers with a loopback address and a segment for it, on the given links.
/// Some of them have other labels, or want their own segments on all packets.
fn net(n: usize, wires: &[Wire], router: &str, iface: &str) -> Net {
    let mut net = Net::new();
    let conf = |i: usize| {
        let mut c = format!("interface lo\n ip router isis 1\n ipv6 router isis 1\n isis passive\n");
        for (k, w) in wires.iter().enumerate() {
            if let Some((_, m)) = w.iter().find(|e| e.0 == i) {
                let p2p = if w.len() == 2 { " isis network point-to-point\n" } else { "" };
                let _ = write!(c, "interface e{k}\n ip router isis 1\n ipv6 router isis 1\n isis hello-interval 1\n isis metric {m}\n{p2p}{iface}");
            }
        }
        let how = ["", " no-php-flag", " explicit-null"][i % 3];
        let block = base(i);
        let _ = write!(
            c,
            "router isis 1\n net 49.0001.0000.0000.{:04x}.00\n is-type level-1\n metric-style wide\n lsp-gen-interval 1\n spf-interval 1\n segment-routing on\n segment-routing global-block {block} {}\n \
             segment-routing prefix 10.0.0.{}/32 index {}{how}\n segment-routing prefix 2001:db8::{}/128 index {}{how}\n{router}",
            i + 1, block + 999, i + 1, i + 1, i + 1, i + 101,
        );
        c
    };
    for i in 0..n {
        net.router(&conf(i));
        net.iface(i, "lo", &[&format!("10.0.0.{}/32", i + 1), &format!("2001:db8::{}/128", i + 1)]);
    }
    for (k, w) in wires.iter().enumerate() {
        let names: Vec<(String, String)> = w.iter().map(|(i, _)| (format!("e{k}"), format!("10.1.{k}.{}/24", i + 1))).collect();
        let addrs: Vec<[&str; 1]> = names.iter().map(|n| [&n.1[..]]).collect();
        let ends: Vec<(usize, &str, &[&str])> = w.iter().zip(&names).zip(&addrs).map(|((e, n), a)| (e.0, &n.0[..], &a[..])).collect();
        net.link(&ends);
    }
    net
}

#[derive(Clone, Debug)]
struct Packet {
    stack: Vec<u32>,
    dst: IpAddr,
}

#[derive(Clone, Copy)]
struct Failure {
    link: usize,
    /// The router that has noticed.
    knows: usize,
    /// The router that has failed.
    gone: Option<usize>,
}

/// Follows a packet over all paths before the failure is known everywhere. Says where it arrives, or what went wrong.
fn follow(net: &Net, i: usize, mut p: Packet, f: Failure, left: usize) -> Result<(), String> {
    if left == 0 {
        return Err("a loop".into());
    }
    let Failure { link: down, knows, gone } = f;
    if gone == Some(i) {
        return Err("which has failed".into());
    }
    let n = &net.nodes[i];
    let group;
    loop {
        match p.stack.pop() {
            None if n.links.values().flat_map(|l| &l.addrs).any(|a| a.addr == p.dst) => return Ok(()),
            None => {
                let r = n.fib.get(&Prefix::host(p.dst)).ok_or(format!("no route at {}", i + 1))?;
                group = r.group.clone();
                break;
            }
            // Explicit null.
            Some(0 | 2) => {}
            Some(l) => match n.labels.get(&l) {
                None => return Err(format!("no label {l} at {}", i + 1)),
                Some(LabelAction::PopToVrf(_)) => {}
                Some(LabelAction::Forward(g)) => {
                    group = g.clone();
                    break;
                }
            },
        }
    }
    let wire = |h: &NextHop| net.links.iter().position(|l| l.ends.contains(&(i, h.ifindex))).unwrap();
    let all = group.nexthops();
    let lives = |h: &&NextHop| i != knows || wire(h) != down;
    let mut hops: Vec<&NextHop> = all.iter().filter(|h| !h.backup).filter(lives).collect();
    if hops.is_empty() {
        hops = all.iter().filter(|h| h.backup).collect();
    }
    if hops.is_empty() {
        return Err("no backup".into());
    }
    for h in hops {
        let w = wire(h);
        if w == down && (i == knows || net.links[w].ends.len() == 2) {
            return Err(format!("{} uses the link", i + 1));
        }
        let to = net.links[w].ends.iter().find(|(n, x)| net.nodes[*n].links[x].addrs.iter().any(|a| Some(a.addr) == h.gateway)).unwrap().0;
        if w == down && to == knows {
            return Err(format!("{} uses the link", i + 1));
        }
        let mut q = p.clone();
        if let Encap::Mpls(l) = h.encap {
            q.stack.extend(l.as_slice().iter().rev());
        }
        follow(net, to, q, f, left - 1).map_err(|e| format!("{} {e}", to + 1))?;
    }
    Ok(())
}

/// Can `a` reach `b` without the link of `a`, or without the whole of its far end?
fn connected(wires: &[Wire], a: usize, b: usize, down: usize) -> bool {
    let mut seen = BTreeSet::from([a]);
    loop {
        let new: Vec<usize> = wires
            .iter()
            .enumerate()
            .flat_map(|(k, w)| {
                let on: Vec<usize> = w.iter().map(|e| e.0).filter(|n| k != down || *n != a).collect();
                if on.iter().any(|n| seen.contains(n)) { on } else { vec![] }
            })
            .filter(|n| !seen.contains(n))
            .collect();
        if new.is_empty() {
            return seen.contains(&b);
        }
        seen.extend(new);
    }
}

fn random(r: &mut Rng) -> (usize, Vec<Wire>) {
    let n = 5 + r.u32() as usize % 4;
    let mut out: Vec<Wire> = vec![];
    let cost = |r: &mut Rng| 1 + r.u32() % 5;
    for i in 0..n + 1 + r.u32() as usize % 4 {
        let (a, b) = if i > 0 && i < n { (i, r.u32() as usize % i) } else { (r.u32() as usize % n, r.u32() as usize % n) };
        if a != b {
            out.push(vec![(a, cost(r)), (b, cost(r))]);
        }
    }
    if r.u32() % 2 == 0 {
        let first = r.u32() as usize % (n - 2);
        out.push((first..first + 3).map(|i| (i, cost(r))).collect());
    }
    (n, out)
}

/// Tries all failures. Returns the numbers of packets that got through, and of
/// those for which there was no backup.
fn try_all(net: &Net, n: usize, wires: &[Wire], all: bool) -> (usize, usize) {
    let (mut through, mut open) = (0, 0);
    for (down, w) in wires.iter().enumerate() {
        for (a, _) in w {
            for b in (0..n).filter(|b| b != a) {
                for v6 in [false, true] {
                    let label = base(*a) + b as u32 + 1 + if v6 { 100 } else { 0 };
                    for stack in [vec![], vec![label]] {
                        let what = format!("{} to {} without {down}, {v6} {stack:?}: {wires:?}", a + 1, b + 1);
                        match follow(net, *a, Packet { stack, dst: lo(b, v6) }, Failure { link: down, knows: *a, gone: None }, 40) {
                            Ok(()) => through += 1,
                            Err(e) if e == "no backup" => {
                                assert!(!all || !connected(wires, *a, b, down), "{what}: {e}");
                                open += 1;
                            }
                            Err(e) => panic!("{what}: {e}\n{:?}", net.nodes[*a].fib.get(&Prefix::host(lo(b, v6))).unwrap().group),
                        }
                    }
                }
            }
        }
    }
    (through, open)
}

#[test]
fn segments_lead_around_every_link() {
    let mut r = Rng::new(1);
    for _ in 0..12 {
        let (n, wires) = random(&mut r);
        let mut net = net(n, &wires, "", " isis fast-reroute ti-lfa\n");
        net.run(40_000);
        let (through, _) = try_all(&net, n, &wires, true);
        assert!(through > 50);
        // Packets for a neighbour itself, with the segment of the link to it.
        for (down, w) in wires.iter().enumerate() {
            for (a, _) in w {
                let e = &net.nodes[*a].e;
                for x in e.circuits.values().filter(|c| c.name == format!("e{down}")).flat_map(|c| c.adjs.values()) {
                    let to = x.sys[5] as usize - 1;
                    assert_eq!(x.sids[2].is_some(), connected(&wires, *a, to, down), "{} to {} without {down}: {wires:?}", a + 1, to + 1);
                    let Some(label) = x.sids[2] else { continue };
                    let f = Failure { link: down, knows: *a, gone: None };
                    let p = Packet { stack: vec![label], dst: lo(to, false) };
                    // It must arrive with nothing left: an inner label is for the neighbour.
                    let marked = Packet { stack: vec![9, label], ..p.clone() };
                    follow(&net, *a, p, f, 40).unwrap();
                    let err = follow(&net, *a, marked, f, 40).unwrap_err();
                    assert!(err.ends_with(&format!("no label 9 at {}", to + 1)), "{err}");
                }
            }
        }
    }
}

#[test]
fn neighbours_take_over() {
    let mut r = Rng::new(2);
    let (mut through, mut open) = (0, 0);
    for _ in 0..12 {
        let (n, wires) = random(&mut r);
        let mut net = net(n, &wires, "", " isis fast-reroute lfa\n");
        net.run(40_000);
        let (a, b) = try_all(&net, n, &wires, false);
        through += a;
        open += b;
    }
    assert!(through > open && open > 0, "{through} {open}");
}

#[test]
fn segments_lead_around_routers() {
    let mut r = Rng::new(3);
    let (mut through, mut open) = (0, 0);
    for _ in 0..12 {
        let (n, wires) = random(&mut r);
        let mut net = net(n, &wires, "", " isis fast-reroute ti-lfa node-protection\n");
        net.run(40_000);
        for (link, w) in wires.iter().enumerate().filter(|w| w.1.len() == 2) {
            for (a, gone) in [(w[0].0, w[1].0), (w[1].0, w[0].0)] {
                for b in (0..n).filter(|b| *b != a && *b != gone) {
                    let group = &net.nodes[a].fib[&Prefix::host(lo(b, false))].group;
                    if group.nexthops().iter().any(|h| !h.backup && !net.links[link].ends.contains(&(a, h.ifindex))) {
                        continue;
                    }
                    let rest: Vec<Wire> = wires.iter().map(|w| w.iter().filter(|e| e.0 != gone).copied().collect()).collect();
                    let what = format!("{} to {} without {}: {wires:?}", a + 1, b + 1, gone + 1);
                    match follow(&net, a, Packet { stack: vec![], dst: lo(b, false) }, Failure { link, knows: a, gone: Some(gone) }, 40) {
                        Ok(()) => through += 1,
                        Err(e) => {
                            assert!(e == "no backup" && !connected(&rest, a, b, link), "{what}: {e}");
                            open += 1;
                        }
                    }
                }
            }
        }
    }
    assert!(through > 50 && open > 0, "{through} {open}");
}
