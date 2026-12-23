//! Shortest paths over a compact graph.
//!
//! The protocols turn their database into a [`Graph`]: routers and
//! pseudonodes (broadcast networks) become numbered nodes, links become edges.
//! Everything after that (shortest path trees, first hops, loop-free
//! alternates, constrained paths) does not know which protocol it serves.

use std::cmp::Reverse;
use std::collections::{BinaryHeap, HashMap};

pub const INF: u32 = u32::MAX;
pub const NONE: u32 = u32::MAX;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Edge {
    pub to: u32,
    pub cost: u32,
    /// Chosen by the protocol. For edges of the root it names the interface.
    pub link: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NodeFlags {
    pub pseudo: bool,
    /// Reachable itself, but not used on the way to others (overload bit, R bit).
    pub no_transit: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Graph {
    off: Vec<u32>,
    edges: Vec<Edge>,
    flags: Vec<NodeFlags>,
}

/// Where traffic leaves the root: over `link`, to the router `node`, or
/// `NONE` for something attached to the link itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Hop {
    pub link: u32,
    pub node: u32,
}

/// Result of [`Graph::spt`].
#[derive(Clone, Debug, Default)]
pub struct Spt {
    pub root: u32,
    pub dist: Vec<u32>,
    hops: Vec<u32>,
    sets: Vec<Vec<Hop>>,
    /// Reachable nodes by distance.
    pub order: Vec<u32>,
}

impl Spt {
    pub fn reached(&self, n: u32) -> bool {
        self.dist[n as usize] != INF
    }
    /// First hops towards `n`, sorted; empty for the root.
    pub fn hops(&self, n: u32) -> &[Hop] {
        &self.sets[self.hops[n as usize] as usize]
    }
    /// Nodes with the same set id have the same first hops.
    pub fn set_id(&self, n: u32) -> u32 {
        self.hops[n as usize]
    }
}

/// Builds a graph from per-node edge lists, given in node order.
#[derive(Default)]
pub struct Builder(Graph);

impl Builder {
    pub fn node(&mut self, f: NodeFlags) -> u32 {
        self.0.off.push(self.0.edges.len() as u32);
        self.0.flags.push(f);
        self.0.flags.len() as u32 - 1
    }
    /// Add an edge to the node added last.
    pub fn edge(&mut self, e: Edge) {
        self.0.edges.push(e);
    }
    pub fn build(mut self) -> Graph {
        self.0.off.push(self.0.edges.len() as u32);
        self.0
    }
}

impl Graph {
    pub fn len(&self) -> usize {
        self.flags.len()
    }
    pub fn is_empty(&self) -> bool {
        self.flags.is_empty()
    }
    pub fn flags(&self, n: u32) -> NodeFlags {
        self.flags[n as usize]
    }
    pub fn range(&self, n: u32) -> std::ops::Range<usize> {
        self.off[n as usize] as usize..self.off[n as usize + 1] as usize
    }
    pub fn edges(&self, n: u32) -> &[Edge] {
        &self.edges[self.range(n)]
    }
    pub fn edge(&self, i: usize) -> &Edge {
        &self.edges[i]
    }
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Drop edges whose far end does not point back, as both protocols demand.
    pub fn two_way(self) -> Graph {
        let keep: Vec<bool> = (0..self.len() as u32)
            .flat_map(|n| self.edges(n).iter().map(move |e| (n, e.to)))
            .map(|(n, to)| self.edges(to).iter().any(|b| b.to == n))
            .collect();
        self.filter(|i, _| keep[i])
    }

    /// Keep the edges for which `f(index, edge)` is true.
    pub fn filter(&self, f: impl Fn(usize, &Edge) -> bool) -> Graph {
        let mut b = Builder::default();
        for n in 0..self.len() as u32 {
            b.node(self.flags[n as usize]);
            for i in self.range(n) {
                if f(i, &self.edges[i]) {
                    b.edge(self.edges[i]);
                }
            }
        }
        b.build()
    }

    /// All edges turned round, each keeping the cost of the original direction:
    /// distances from the root become distances to it.
    pub fn reverse(&self) -> Graph {
        let mut deg = vec![0u32; self.len() + 1];
        for e in &self.edges {
            deg[e.to as usize + 1] += 1;
        }
        for i in 1..deg.len() {
            deg[i] += deg[i - 1];
        }
        let off = deg.clone();
        let mut edges = vec![Edge { to: 0, cost: 0, link: NONE }; self.edges.len()];
        for n in 0..self.len() as u32 {
            for e in self.edges(n) {
                let at = &mut deg[e.to as usize];
                edges[*at as usize] = Edge { to: n, cost: e.cost, link: e.link };
                *at += 1;
            }
        }
        Graph { off, edges, flags: self.flags.clone() }
    }

    /// Dijkstra's algorithm with all equal-cost first hops.
    pub fn spt(&self, root: u32) -> Spt {
        self.spt_if(root, |_, _| true)
    }

    /// As `spt`, over the edges for which `f(index, edge)` is true.
    pub fn spt_if(&self, root: u32, f: impl Fn(usize, &Edge) -> bool) -> Spt {
        let n = self.len();
        let mut s = Spt { root, dist: vec![INF; n], hops: vec![0; n], sets: vec![vec![]], order: vec![] };
        let mut ids: HashMap<Vec<Hop>, u32> = HashMap::from([(vec![], 0)]);
        let mut unions: HashMap<(u32, u32), u32> = HashMap::new();
        let mut done = vec![false; n];
        let mut heap = BinaryHeap::new();
        s.dist[root as usize] = 0;
        // Pseudonodes first among equals: they add equal-cost paths at no cost.
        heap.push(Reverse((0u32, true, root)));
        while let Some(Reverse((d, _, u))) = heap.pop() {
            if std::mem::replace(&mut done[u as usize], true) {
                continue;
            }
            s.order.push(u);
            if self.flags[u as usize].no_transit && u != root {
                continue;
            }
            let via = s.hops[u as usize];
            // On a network attached to the root: the next router is the first hop.
            let net = match s.sets[via as usize].as_slice() {
                _ if u == root => false,
                h => h.iter().any(|h| h.node == NONE),
            };
            for i in self.range(u) {
                let e = &self.edges[i];
                if done[e.to as usize] || !f(i, e) {
                    continue;
                }
                let nd = d.saturating_add(e.cost).min(INF - 1);
                let old = s.dist[e.to as usize];
                if nd > old {
                    continue;
                }
                let set = if u == root {
                    let node = if self.flags[e.to as usize].pseudo { NONE } else { e.to };
                    intern(&mut s.sets, &mut ids, vec![Hop { link: e.link, node }])
                } else if net {
                    let mut v: Vec<Hop> = s.sets[via as usize]
                        .iter()
                        .map(|h| if h.node == NONE { Hop { link: h.link, node: e.to } } else { *h })
                        .collect();
                    v.sort_unstable();
                    v.dedup();
                    intern(&mut s.sets, &mut ids, v)
                } else {
                    via
                };
                if nd < old {
                    s.dist[e.to as usize] = nd;
                    s.hops[e.to as usize] = set;
                    heap.push(Reverse((nd, !self.flags[e.to as usize].pseudo, e.to)));
                } else {
                    let a = s.hops[e.to as usize];
                    if a != set {
                        let key = (a.min(set), a.max(set));
                        let u = match unions.get(&key) {
                            Some(u) => *u,
                            None => {
                                let mut v = [&s.sets[a as usize][..], &s.sets[set as usize][..]].concat();
                                v.sort_unstable();
                                v.dedup();
                                let u = intern(&mut s.sets, &mut ids, v);
                                unions.insert(key, u);
                                u
                            }
                        };
                        s.hops[e.to as usize] = u;
                    }
                }
            }
        }
        s
    }

    /// One shortest path as edge indexes, or `None`. `dist` must be the distances
    /// from `from` over the same edges.
    pub fn path(&self, from: u32, to: u32, f: impl Fn(usize, &Edge) -> bool) -> Option<Vec<usize>> {
        let s = self.spt_if(from, &f);
        if !s.reached(to) {
            return None;
        }
        // Walk back over the reversed graph's idea of predecessors.
        let mut pred = vec![usize::MAX; self.len()];
        let mut owner = vec![NONE; self.len()];
        for &u in &s.order {
            if self.flags[u as usize].no_transit && u != from {
                continue;
            }
            for i in self.range(u) {
                let e = &self.edges[i];
                let v = e.to as usize;
                if e.to != from
                    && pred[v] == usize::MAX
                    && f(i, e)
                    && s.dist[u as usize].saturating_add(e.cost) == s.dist[v]
                {
                    pred[v] = i;
                    owner[v] = u;
                }
            }
        }
        let mut out = vec![];
        let mut at = to;
        while at != from {
            if out.len() > self.len() {
                return None;
            }
            out.push(pred[at as usize]);
            at = owner[at as usize];
        }
        out.reverse();
        Some(out)
    }
}

fn intern(sets: &mut Vec<Vec<Hop>>, ids: &mut HashMap<Vec<Hop>, u32>, v: Vec<Hop>) -> u32 {
    if let Some(i) = ids.get(&v) {
        return *i;
    }
    sets.push(v.clone());
    ids.insert(v, sets.len() as u32 - 1);
    sets.len() as u32 - 1
}

#[cfg(test)]
mod tests {
    use super::*;

    fn graph(n: u32, pseudo: &[u32], edges: &[(u32, u32, u32)]) -> Graph {
        let mut b = Builder::default();
        for i in 0..n {
            b.node(NodeFlags { pseudo: pseudo.contains(&i), no_transit: false });
            for (k, (a, z, c)) in edges.iter().enumerate() {
                if *a == i {
                    b.edge(Edge { to: *z, cost: *c, link: k as u32 });
                }
            }
        }
        b.build()
    }

    #[test]
    fn lan_and_ecmp() {
        // 0 and 1, 2 on LAN 3; 1 and 2 both reach 4.
        let g = graph(5, &[3], &[
            (0, 3, 10), (1, 3, 10), (2, 3, 10), (3, 0, 0), (3, 1, 0), (3, 2, 0),
            (1, 4, 5), (2, 4, 5), (4, 1, 5), (4, 2, 5),
        ]).two_way();
        let s = g.spt(0);
        assert_eq!(s.dist, [0, 10, 10, 10, 15]);
        assert_eq!(s.hops(3), [Hop { link: 0, node: NONE }]);
        assert_eq!(s.hops(4), [Hop { link: 0, node: 1 }, Hop { link: 0, node: 2 }]);
        assert_eq!(g.reverse().spt(4).dist, [15, 5, 5, 15, 0]);
        assert_eq!(g.path(0, 4, |_, _| true).unwrap().len(), 3);
    }

    #[test]
    fn one_way_edges_are_dropped() {
        let g = graph(3, &[], &[(0, 1, 1), (1, 0, 1), (1, 2, 1)]).two_way();
        assert!(!g.spt(0).reached(2));
    }

    #[test]
    fn same_as_brute_force() {
        let mut r = crate::timer::Rng::new(7);
        for _ in 0..50 {
            let n = 12;
            let mut e = vec![];
            for _ in 0..20 {
                let (a, b, c) = (r.u32() % n, r.u32() % n, 1 + r.u32() % 4);
                if a != b {
                    e.push((a, b, c));
                    e.push((b, a, c));
                }
            }
            let g = graph(n, &[], &e);
            let s = g.spt(0);
            // Bellman-Ford
            let mut d = vec![INF; n as usize];
            d[0] = 0;
            for _ in 0..n {
                for (a, b, c) in &e {
                    if d[*a as usize] != INF {
                        d[*b as usize] = d[*b as usize].min(d[*a as usize] + c);
                    }
                }
            }
            assert_eq!(s.dist, d);
            // First hop h is right iff cost(h) + dist(h, t) == dist(t).
            for t in 1..n {
                let mut want: Vec<Hop> = vec![];
                for x in g.edges(0) {
                    let from = g.spt(x.to).dist[t as usize];
                    if from != INF && x.cost + from == s.dist[t as usize] {
                        want.push(Hop { link: x.link, node: x.to });
                    }
                }
                want.sort_unstable();
                assert_eq!(s.hops(t), want);
            }
        }
    }
}
