//! Ways round a failure that this router can use at once, before the others know
//! of it: RFC 5286, RFC 7490 and RFC 9855.
//!
//! A [`Failure`] is what goes when one interface of the root fails: its links and,
//! to protect against a whole router, the neighbours behind it. [`Around`] has the
//! paths that everybody will use in the end. [`Around::repair`] finds the segments
//! that keep a packet on such a path until it reaches a router from where all
//! others, who do not know of the failure, forward it to the destination.

use crate::graph::{Edge, Graph, Hop, Spt, INF, NONE};
use rib_api::Labels;
use std::cell::RefCell;
use std::collections::HashMap;
use std::rc::Rc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Seg {
    /// The shortest paths to the router.
    Node(u32),
    /// The link from the first router to the second one.
    Adj(u32, u32),
}

/// Segments to add to a packet that leaves over `hop`; after them it is at `end`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Repair {
    pub hop: Hop,
    pub segs: Vec<Seg>,
    pub end: u32,
}

/// A backup next hop: a repair in labels.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Way<N> {
    pub nh: N,
    /// Labels for the way, the outermost first.
    pub labels: Vec<u32>,
    /// The label that the prefix segment has after those.
    pub inner: Option<u32>,
}

impl<N> Way<N> {
    /// All labels. `segment`: for packets of the prefix segment.
    pub fn stack(&self, segment: bool) -> Option<Labels> {
        if segment && self.inner.is_none() {
            return None;
        }
        let all: Vec<u32> = self.labels.iter().copied().chain(self.inner.filter(|l| *l != Labels::IMPLICIT_NULL)).collect();
        Labels::new(&all)
    }
}

/// Where a prefix is.
#[derive(Clone, Copy, Debug)]
pub struct Dest<'a> {
    /// The routers that are the nearest ones after the failure, and what the prefix
    /// costs there.
    pub at: &'a [(u32, u32)],
    /// All that have it, or nothing if that is not known.
    pub all: &'a [(u32, u32)],
    /// Its cost from the root before the failure.
    pub cost: u32,
}

/// Shortest paths before the failure, from and to the routers around.
pub struct Before<'a> {
    pub g: &'a Graph,
    pub spt: &'a Spt,
    rev: Graph,
    from: RefCell<HashMap<u32, Rc<Spt>>>,
    to: RefCell<HashMap<u32, Rc<Spt>>>,
}

impl<'a> Before<'a> {
    /// `spt`: the paths from the root.
    pub fn new(g: &'a Graph, spt: &'a Spt) -> Before<'a> {
        Before { g, spt, rev: g.reverse(), from: Default::default(), to: Default::default() }
    }
    pub fn from(&self, n: u32) -> Rc<Spt> {
        self.from.borrow_mut().entry(n).or_insert_with(|| Rc::new(self.g.spt(n))).clone()
    }
    fn to(&self, n: u32) -> Rc<Spt> {
        self.to.borrow_mut().entry(n).or_insert_with(|| Rc::new(self.rev.spt(n))).clone()
    }
}

/// What fails.
struct Failure {
    root: u32,
    /// The interface of the root.
    link: u32,
    /// Networks and routers at its other end.
    ends: Vec<u32>,
    /// Routers that fail as well.
    gone: Vec<bool>,
}

impl Failure {
    fn new(b: &Before, link: u32, node: bool) -> Failure {
        let root = b.spt.root;
        let ends: Vec<u32> = b.g.edges(root).iter().filter(|e| e.link == link).map(|e| e.to).collect();
        let mut gone = vec![false; b.g.len()];
        if node {
            let far = |n: &u32| if b.g.flags(*n).pseudo { b.g.edges(*n).iter().map(|e| e.to).collect() } else { vec![*n] };
            for r in ends.iter().flat_map(far) {
                gone[r as usize] = r != root && b.spt.reached(r) && b.spt.hops(r).iter().any(|h| h.link == link);
            }
        }
        Failure { root, link, ends, gone }
    }
    /// Is the link from `a` unusable?
    fn hits(&self, a: u32, e: &Edge) -> bool {
        a == self.root && e.link == self.link || self.gone[e.to as usize] || self.gone[a as usize] || e.to == self.root && self.ends.contains(&a)
    }

    /// The nodes that no shortest path of `s` reaches by way of the failure.
    /// `back`: the graph has all links turned round.
    fn clean(&self, g: &Graph, s: &Spt, back: bool) -> Vec<bool> {
        let mut ok = vec![false; g.len()];
        s.order.iter().for_each(|n| ok[*n as usize] = !self.gone[*n as usize]);
        links(g, s, |a, e| {
            let hit = if back { self.hits(e.to, &Edge { to: a, ..*e }) } else { self.hits(a, e) };
            if hit || !ok[a as usize] {
                ok[e.to as usize] = false;
            }
        });
        ok
    }
}

/// Calls `f` for every link of the shortest paths, the nearest first.
fn links(g: &Graph, s: &Spt, mut f: impl FnMut(u32, &Edge)) {
    let mut done = vec![false; g.len()];
    for &a in &s.order {
        done[a as usize] = true;
        if a != s.root && g.flags(a).no_transit {
            continue;
        }
        for e in g.edges(a) {
            if !done[e.to as usize] && s.dist[a as usize].saturating_add(e.cost) == s.dist[e.to as usize] {
                f(a, e);
            }
        }
    }
}

const NO: u16 = u16::MAX;

/// How to bring a packet to each node on the way after the failure.
struct Steer {
    /// Who can be reached from the first router with the paths of before.
    safe: Vec<bool>,
    /// Number of segments, or `NO`.
    segs: Vec<u16>,
    /// The router before, from where an adjacency segment leads here. `NONE`: this
    /// is where the paths of before lead to.
    prev: Vec<u32>,
}

/// The best place on the way to each node to let go of a packet.
type Release = Rc<Vec<(u16, u32)>>;

/// Paths after one failure.
pub struct Around<'a> {
    b: &'a Before<'a>,
    f: Failure,
    node: bool,
    /// The paths that all routers will use in the end.
    pub spt: Spt,
    before: Vec<Vec<u32>>,
    can_node: &'a dyn Fn(u32, u32) -> bool,
    can_adj: &'a dyn Fn(u32, u32) -> bool,
    steer: RefCell<HashMap<Hop, Rc<Steer>>>,
    release: RefCell<HashMap<(Hop, Vec<u32>), Release>>,
}

impl<'a> Around<'a> {
    /// The interface `link` fails and, with `node`, the routers that are reached
    /// over it. `can_node(router, distance)` and `can_adj(from, to)` tell which
    /// segments there are.
    pub fn new(b: &'a Before<'a>, link: u32, node: bool, can_node: &'a dyn Fn(u32, u32) -> bool, can_adj: &'a dyn Fn(u32, u32) -> bool) -> Around<'a> {
        let f = Failure::new(b, link, node);
        let g = b.g.filter(|_, e| e.link != link && !f.gone[e.to as usize]);
        let spt = g.spt(b.spt.root);
        let mut before = vec![vec![]; g.len()];
        links(&g, &spt, |a, e| before[e.to as usize].push(a));
        Around { b, f, node, spt, before, can_node, can_adj, steer: Default::default(), release: Default::default() }
    }

    fn steer(&self, h: Hop) -> Rc<Steer> {
        if let Some(s) = self.steer.borrow().get(&h) {
            return s.clone();
        }
        let n = self.b.g.len();
        let mut s = Steer { safe: self.f.clean(self.b.g, &self.b.from(h.node), false), segs: vec![NO; n], prev: vec![NONE; n] };
        for &v in &self.spt.order {
            let i = v as usize;
            if v == h.node {
                s.segs[i] = 0;
                continue;
            }
            if v == self.f.root || !self.spt.hops(v).contains(&h) {
                continue;
            }
            let pseudo = self.b.g.flags(v).pseudo;
            if !pseudo && s.safe[i] && (self.can_node)(v, self.spt.dist[i]) {
                s.segs[i] = 1;
                continue;
            }
            for &u in &self.before[i] {
                if s.segs[u as usize] == NO {
                    continue;
                }
                let (c, u) = if self.b.g.flags(u).pseudo { (s.segs[u as usize], s.prev[u as usize]) } else { (s.segs[u as usize], u) };
                // A network only passes on where the packet comes from.
                let c = if pseudo { c } else { c.saturating_add(1) };
                if c < s.segs[i] && (pseudo || (self.can_adj)(u, v)) {
                    (s.segs[i], s.prev[i]) = (c, u);
                }
            }
        }
        let s = Rc::new(s);
        self.steer.borrow_mut().insert(h, s.clone());
        s
    }

    /// For a destination that the root has reached by `via`: from which routers all
    /// paths of before avoid the failure.
    fn release(&self, h: Hop, s: &Steer, via: &[u32]) -> Release {
        let key = (h, via.to_vec());
        if let Some(r) = self.release.borrow().get(&key) {
            return r.clone();
        }
        let n = self.b.g.len();
        // Whoever reaches the first routers without the failure also reaches so
        // what is behind them. If they are gone themselves that is no help.
        let mut ok = vec![!self.node && !via.is_empty(); n];
        for v in via.iter().filter(|_| !self.node) {
            let one = self.f.clean(&self.b.rev, &self.b.to(*v), true);
            ok.iter_mut().zip(one).for_each(|(a, b)| *a &= b);
        }
        let mut out = vec![(NO, NONE); n];
        for &v in &self.spt.order {
            let i = v as usize;
            let mut best = (NO, NONE);
            for &u in &self.before[i] {
                let o = out[u as usize];
                if o.0 < best.0 || o.0 == best.0 && o.0 != NO && self.spt.dist[o.1 as usize] > self.spt.dist[best.1 as usize] {
                    best = o;
                }
            }
            if ok[i] && !self.b.g.flags(v).pseudo && s.segs[i] != NO && s.segs[i] <= best.0 {
                best = (s.segs[i], v);
            }
            out[i] = best;
        }
        let out = Rc::new(out);
        self.release.borrow_mut().insert(key, out.clone());
        out
    }

    fn segs(&self, s: &Steer, h: Hop, to: u32) -> Vec<Seg> {
        let (mut v, mut out) = (to, vec![]);
        while s.prev[v as usize] != NONE {
            let u = s.prev[v as usize];
            out.push(Seg::Adj(u, v));
            v = u;
        }
        if v != h.node {
            out.push(Seg::Node(v));
        }
        out.reverse();
        out
    }

    /// The routers through which the root reaches something before the failure.
    fn via(&self, hops: &[Hop]) -> Vec<u32> {
        let mut v: Vec<u32> = hops.iter().map(|h| h.node).filter(|n| *n != NONE).collect();
        v.sort_unstable();
        v.dedup();
        v
    }

    /// A repair for `d` over `h`, one of the first hops after the failure towards
    /// one of the routers that have it. `hops` are those of before.
    pub fn repair(&self, h: Hop, hops: &[Hop], d: &Dest) -> Option<Repair> {
        if h.node == NONE {
            return None;
        }
        let s = self.steer(h);
        let from = self.b.from(h.node);
        let to_root = from.dist[self.f.root as usize];
        let release = self.release(h, &s, &self.via(hops));
        let mut best: Option<(u16, u32)> = None;
        // The first router may prefer another place than we do, and go there by way
        // of us or of what has failed.
        let there = |n: u32, m: u32| from.dist[n as usize].saturating_add(m);
        let near = d.all.iter().map(|(n, m)| there(*n, *m)).min().unwrap_or(INF);
        let free = near != INF && d.all.iter().all(|(n, m)| there(*n, *m) != near || s.safe[*n as usize]);
        for (n, m) in d.at.iter().filter(|(n, _)| self.spt.hops(*n).contains(&h)) {
            let i = *n as usize;
            let guess = d.all.is_empty() && !self.node && s.safe[i] && there(*n, *m) < to_root.saturating_add(d.cost);
            if free || guess {
                return Some(Repair { hop: h, segs: vec![], end: h.node });
            }
            for o in [(s.segs[i], *n), release[i]] {
                if o.0 != NO && best.is_none_or(|b| o.0 < b.0) {
                    best = Some(o);
                }
            }
        }
        let (_, end) = best?;
        Some(Repair { hop: h, segs: self.segs(&s, h, end), end })
    }

    /// As `repair`, for packets that must arrive at the router `n` itself.
    pub fn repair_to(&self, h: Hop, n: u32) -> Option<Repair> {
        if h.node == NONE || !self.spt.hops(n).contains(&h) {
            return None;
        }
        let s = self.steer(h);
        let (direct, near) = (s.segs[n as usize], self.release(h, &s, &[n])[n as usize]);
        if near.0 != NO && near.1 != n && near.0 + 1 < direct && (self.can_node)(n, 0) {
            let mut segs = self.segs(&s, h, near.1);
            segs.push(Seg::Node(n));
            return Some(Repair { hop: h, segs, end: n });
        }
        (direct != NO).then(|| Repair { hop: h, segs: self.segs(&s, h, n), end: n })
    }

    /// Do we need a repair: is the failure on all paths of before?
    pub fn affects(&self, hops: &[Hop]) -> bool {
        !hops.is_empty() && hops.iter().all(|h| h.link == self.f.link)
    }
}

/// A neighbour that could take over for the primary next hop, RFC 5286.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Alternate {
    pub hop: Hop,
    /// Cost of the whole path.
    pub cost: u32,
    /// Nearer to the destination than we are.
    pub downstream: bool,
    /// Does not need the primary next hop either.
    pub node: bool,
}

/// Checks the neighbour at `hop`, which costs `link`, for a prefix at all of `at`,
/// routers and what it costs there. We reach it at `cost` over `primary`, and
/// `net` is the network that this is on, if it is one.
pub fn alternate(b: &Before, hop: Hop, link: u32, at: &[(u32, u32)], cost: u32, primary: Hop, net: Option<u32>) -> Option<Alternate> {
    let to = |s: &Spt| at.iter().filter(|a| s.reached(a.0)).map(|(n, m)| s.dist[*n as usize].saturating_add(*m)).min().unwrap_or(INF);
    let n = b.from(hop.node);
    let there = to(&n);
    let root = b.spt.root as usize;
    // On a network it is not enough to avoid us: the network has failed.
    let (over, rest) = match net {
        Some(p) => (n.dist[p as usize], cost - b.spt.dist[p as usize].min(cost)),
        None => (n.dist[root], cost),
    };
    if there == INF || over != INF && there >= over.saturating_add(rest) {
        return None;
    }
    let e = b.from(primary.node);
    let node = n.dist[primary.node as usize];
    Some(Alternate { hop, cost: link.saturating_add(there), downstream: there < cost, node: node == INF || there < node.saturating_add(to(&e)) })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::graph::{Builder, NodeFlags};
    use crate::timer::Rng;

    /// Routers 0..n, then the networks. Returns also the number of links of router 0.
    fn random(r: &mut Rng, same: bool) -> (Graph, u32, u32) {
        let n = 6 + r.u32() % 8;
        let nets = r.u32() % 3;
        let mut e: Vec<(u32, u32, u32)> = vec![];
        let cost = |r: &mut Rng| 1 + r.u32() % 6;
        for i in 0..n + r.u32() % 10 {
            let (a, b) = if i > 0 && i < n { (i, r.u32() % i) } else { (r.u32() % n, r.u32() % n) };
            if a != b {
                let c = cost(r);
                e.push((a, b, c));
                e.push((b, a, if same { c } else { cost(r) }));
            }
        }
        for p in n..n + nets {
            let mut on: Vec<u32> = (0..n).filter(|_| r.u32() % 3 == 0).collect();
            on.truncate(4);
            for a in on {
                e.push((a, p, cost(r)));
                e.push((p, a, 0));
            }
        }
        let mut b = Builder::default();
        let mut own = 0;
        for i in 0..n + nets {
            b.node(NodeFlags { pseudo: i >= n, no_transit: i < n && i > 0 && r.u32() % 12 == 0 });
            for (_, to, cost) in e.iter().filter(|e| e.0 == i) {
                let link = if i == 0 {
                    own += 1;
                    own - 1
                } else {
                    NONE
                };
                b.edge(Edge { to: *to, cost: *cost, link });
            }
        }
        (b.build().two_way(), n, own)
    }

    /// Everybody but the root uses the paths of before.
    fn follow(b: &Before, f: &Failure, r: &Repair) {
        let mut at = r.hop.node;
        for s in &r.segs {
            match *s {
                Seg::Node(n) => {
                    assert!(f.clean(b.g, &b.from(at), false)[n as usize], "{r:?}: {at} does not reach {n}");
                    at = n;
                }
                Seg::Adj(u, v) => {
                    assert_eq!(at, u, "{r:?}");
                    let net = |e: &Edge| b.g.flags(e.to).pseudo && b.g.edges(e.to).iter().any(|e| e.to == v);
                    assert!(b.g.edges(u).iter().any(|e| !f.hits(u, e) && (e.to == v || net(e))));
                    at = v;
                }
            }
        }
        assert_eq!(at, r.end);
    }

    /// Where the packet for the prefix goes from `n`, over all paths.
    fn lands(b: &Before, f: &Failure, n: u32, at: &[(u32, u32)]) -> bool {
        let s = b.from(n);
        let ok = f.clean(b.g, &s, false);
        let best = at.iter().filter(|a| s.reached(a.0)).map(|a| s.dist[a.0 as usize] + a.1).min().unwrap();
        at.iter().filter(|a| s.reached(a.0) && s.dist[a.0 as usize] + a.1 == best).all(|a| ok[a.0 as usize])
    }

    #[test]
    fn repairs_work() {
        let mut r = Rng::new(5);
        let (mut found, mut free, mut most) = (0, 0, 0);
        for round in 0..600 {
            let (g, n, own) = random(&mut r, round % 2 == 0);
            let spt = g.spt(0);
            let b = Before::new(&g, &spt);
            for link in 0..own {
                for node in [false, true] {
                    let a = Around::new(&b, link, node, &|_, _| true, &|_, _| true);
                    for d in 1..n {
                        // Sometimes a second router has the prefix, too.
                        let mut all = vec![(d, r.u32() % 4)];
                        if r.u32() % 3 == 0 {
                            all.push((1 + r.u32() % (n - 1), r.u32() % 4));
                        }
                        let near = |s: &Spt| -> (u32, Vec<(u32, u32)>) {
                            let c = |x: &(u32, u32)| s.dist[x.0 as usize].saturating_add(x.1);
                            let best = all.iter().map(c).min().unwrap();
                            (best, all.iter().filter(|x| s.reached(x.0) && c(x) == best).copied().collect())
                        };
                        let (cost, old) = near(&spt);
                        let mut hops: Vec<Hop> = old.iter().flat_map(|x| spt.hops(x.0)).copied().collect();
                        hops.sort();
                        hops.dedup();
                        if old.iter().any(|x| x.0 == 0) || !a.affects(&hops) {
                            continue;
                        }
                        let (_, new) = near(&a.spt);
                        for h in new.iter().flat_map(|x| a.spt.hops(x.0)) {
                            let rep = a.repair(*h, &hops, &Dest { at: &new, all: &all, cost }).expect("a repair");
                            follow(&b, &a.f, &rep);
                            // Whoever has the prefix does not send it elsewhere.
                            assert!(new.iter().any(|x| x.0 == rep.end) || lands(&b, &a.f, rep.end, &all), "{rep:?} to {all:?} without {link}");
                            found += 1;
                            let less = a.repair(*h, &hops, &Dest { at: &new, all: &[], cost }).expect("a repair");
                            follow(&b, &a.f, &less);
                            assert!(new.iter().any(|x| x.0 == less.end) || lands(&b, &a.f, less.end, &all));
                            free += rep.segs.is_empty() as usize;
                            most = most.max(rep.segs.len());
                        }
                        if spt.hops(d).iter().all(|h| h.node == d) && !node {
                            for h in a.spt.hops(d) {
                                let rep = a.repair_to(*h, d).expect("a repair");
                                follow(&b, &a.f, &rep);
                                assert_eq!(rep.end, d);
                            }
                        }
                    }
                }
            }
        }
        assert!(found > 5000 && free > 1000 && free < found && most >= 3, "{found} {free} {most}");
    }

    #[test]
    fn alternates_are_loop_free() {
        let mut r = Rng::new(6);
        let (mut found, mut nodes) = (0, 0);
        for round in 0..600 {
            let (g, n, own) = random(&mut r, round % 2 == 0);
            let spt = g.spt(0);
            let b = Before::new(&g, &spt);
            for link in 0..own {
                let (f, whole) = (Failure::new(&b, link, false), Failure::new(&b, link, true));
                for d in 1..n {
                    let [primary] = spt.hops(d) else { continue };
                    if primary.link != link {
                        continue;
                    }
                    let net = f.ends.iter().copied().find(|e| g.flags(*e).pseudo);
                    let mut cands: Vec<(Hop, u32)> = vec![];
                    for e in g.edges(0).iter().filter(|e| e.link != link) {
                        if g.flags(e.to).pseudo {
                            cands.extend(g.edges(e.to).iter().filter(|x| x.to != 0).map(|x| (Hop { link: e.link, node: x.to }, e.cost)));
                        } else {
                            cands.push((Hop { link: e.link, node: e.to }, e.cost));
                        }
                    }
                    for (h, c) in cands {
                        if let Some(a) = alternate(&b, h, c, &[(d, 0)], spt.dist[d as usize], *primary, net) {
                            assert!(lands(&b, &f, h.node, &[(d, 0)]), "{h:?} for {d} without {link}");
                            found += 1;
                            if a.node && net.is_none() && h.node != primary.node && d != primary.node {
                                assert!(lands(&b, &whole, h.node, &[(d, 0)]), "{h:?} for {d} without {primary:?}");
                                nodes += 1;
                            }
                        }
                    }
                }
            }
        }
        assert!(found > 3000 && nodes > 300, "{found} {nodes}");
    }
}
