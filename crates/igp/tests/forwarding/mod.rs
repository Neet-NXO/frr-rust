//! For tests of backup paths, for all protocols: what happens to packets while only
//! the router next to a failure knows of it.

use igp::timer::Rng;
use rib_api::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// A link: routers, and the metric in each direction. More than two: a network.
pub type Wire = Vec<(usize, u32)>;

/// What a router does with packets.
pub struct Router<'a> {
    pub links: &'a BTreeMap<u32, InterfaceInfo>,
    pub fib: &'a BTreeMap<Prefix, RouteAttrs>,
    pub labels: &'a BTreeMap<u32, LabelAction>,
}

/// A network at one moment.
pub struct View<'a> {
    pub routers: Vec<Router<'a>>,
    /// Routers and interfaces at the ends of each link.
    pub wires: Vec<&'a [(usize, u32)]>,
}

#[derive(Clone, Debug)]
pub struct Packet {
    pub stack: Vec<u32>,
    pub dst: IpAddr,
}

#[derive(Clone, Copy)]
pub struct Failure {
    pub link: usize,
    /// The router that has noticed.
    pub knows: usize,
    /// The router that has failed.
    pub gone: Option<usize>,
}

/// Follows a packet over all paths before the failure is known everywhere. Says where it arrives, or what went wrong.
pub fn follow(net: &View, i: usize, mut p: Packet, f: Failure, left: usize) -> Result<(), String> {
    if left == 0 {
        return Err("a loop".into());
    }
    let Failure { link: down, knows, gone } = f;
    if gone == Some(i) {
        return Err("which has failed".into());
    }
    let n = &net.routers[i];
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
    let wire = |h: &NextHop| net.wires.iter().position(|l| l.contains(&(i, h.ifindex))).unwrap();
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
        if w == down && (i == knows || net.wires[w].len() == 2) {
            return Err(format!("{} uses the link", i + 1));
        }
        let to = net.wires[w].iter().find(|(n, x)| net.routers[*n].links[x].addrs.iter().any(|a| Some(a.addr) == h.gateway)).unwrap().0;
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
pub fn connected(wires: &[Wire], a: usize, b: usize, down: usize) -> bool {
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

pub fn random(r: &mut Rng) -> (usize, Vec<Wire>) {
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
