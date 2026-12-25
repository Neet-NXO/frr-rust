//! Several routers in simulated time.

use crate::config::{load, IfConf, Instance};
use crate::dual::From;
use crate::engine::*;
use crate::packet::*;
use filter::Filters;
use proto_rt::{Ifaces, Rng};
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

thread_local! {
    /// Whether a new engine takes over from each old one again and again, even while something
    /// is under way.
    static SWITCH: Cell<bool> = const { Cell::new(false) };
}

struct Node {
    e: Engine,
    ifaces: Ifaces,
    conf: Instance,
    filters: Arc<Filters>,
    ifs: BTreeMap<String, (String, IfConf)>,
    links: BTreeMap<u32, usize>,
    fib: BTreeMap<Prefix, RouteAttrs>,
    joined: BTreeSet<u32>,
}

fn state(e: &Engine) -> Vec<u8> {
    rmp_serde::to_vec_named(e).unwrap()
}

impl Node {
    /// One that goes on with what another one was.
    fn successor(&self, of: &[u8]) -> Engine {
        let mut e: Engine = rmp_serde::from_slice(of).unwrap();
        e.rng = self.e.rng.clone();
        e.adopt(&self.conf, &self.filters, &self.ifaces, &self.ifs, &self.joined);
        assert!(state(&e) == of && e.out.is_empty());
        e
    }
    /// Let a new engine take over. Nobody notices.
    fn replace(&mut self, now: Instant) {
        let before = state(&self.e);
        let mut e = self.successor(&before);
        assert_eq!(e.deadline(), self.e.deadline());
        // What it finds out later is the same.
        e.configure(&self.conf, &self.filters, &self.ifaces, &self.ifs, now);
        assert!(state(&e) == before && e.out.is_empty(), "{:?}", e.out);
        self.e = e;
    }
}

struct Net {
    now: Instant,
    rng: Rng,
    nodes: Vec<Node>,
    cut: BTreeSet<usize>,
    /// Routers that neither receive nor do anything.
    dead: BTreeSet<usize>,
    /// Those that are being replaced, and what they get only afterwards.
    busy: BTreeSet<usize>,
    kept: Vec<(usize, u32, Ipv4Addr, bool, Vec<u8>)>,
    /// Percentage of packets that get lost.
    loss: u64,
    /// Check at each step that packets go nowhere in circles.
    check: bool,
    log: Vec<(usize, usize, Option<Ipv4Addr>, Packet)>,
    replaced: usize,
}

fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn v4(s: &str) -> Ipv4Addr {
    s.parse().unwrap()
}
fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

/// `10.0.L.N/24` for the router N on link L; links from 100 on are stubs.
fn iface(ifindex: u32, addr: String) -> InterfaceInfo {
    let (a, l) = addr.split_once('/').unwrap();
    InterfaceInfo {
        ifindex,
        name: format!("eth{ifindex}"),
        vrf: VrfId::DEFAULT,
        mtu: 1500,
        mac: vec![],
        admin_up: true,
        oper_up: true,
        kind: String::new(),
        parent: 0,
        speed: None,
        loopback: false,
        broadcast: true,
        pointopoint: false,
        multicast: true,
        addrs: vec![InterfaceAddr { addr: a.parse().unwrap(), len: l.parse().unwrap(), peer: None }],
    }
}

const BASIC: &str = "router eigrp 1\n network 10.0.0.0/8\n";

impl Net {
    fn new() -> Net {
        Net { now: Instant::now(), rng: Rng::new(7), nodes: vec![], cut: BTreeSet::new(), dead: BTreeSet::new(), busy: BTreeSet::new(), kept: vec![], loss: 0, check: true, log: vec![], replaced: 0 }
    }
    fn add(&mut self, links: &[usize], conf: &str) -> usize {
        let n = self.nodes.len();
        let mut node = Node { e: Engine::new(1, VrfId::DEFAULT, Rng::new(n as u64)), ifaces: Ifaces::default(), conf: Instance::default(), filters: Arc::default(), ifs: BTreeMap::new(), links: BTreeMap::new(), fib: BTreeMap::new(), joined: BTreeSet::new() };
        for (i, l) in links.iter().enumerate() {
            let i = i as u32 + 1;
            node.ifaces.update(&RibEvent::Interface(iface(i, format!("10.{}.{}.{}/24", l / 256, l % 256, n + 1))));
            node.links.insert(i, *l);
        }
        self.nodes.push(node);
        self.conf(n, conf);
        n
    }
    fn conf(&mut self, n: usize, text: &str) {
        let mut f = Filters::default();
        // Each statement is for one of the two.
        let lists = module_api::config::parse(text).iter().filter(|l| f.configure(l).is_ok()).count();
        let (mut c, e) = load(text);
        assert_eq!(e.len(), lists, "{e:?}");
        let now = self.now;
        let node = &mut self.nodes[n];
        (node.conf, node.filters, node.ifs) = (c.instances.remove(&(1, "default".into())).unwrap(), Arc::new(f), c.ifs);
        node.e.configure(&node.conf, &node.filters, &node.ifaces, &node.ifs, now);
        self.settle();
    }
    /// An interface goes down, up or changes.
    fn change(&mut self, n: usize, ifindex: u32, conf: &str, f: impl FnOnce(&mut InterfaceInfo)) {
        f(self.nodes[n].ifaces.ifs.get_mut(&ifindex).unwrap());
        self.conf(n, conf);
    }

    /// Deliver until nothing is under way.
    fn settle(&mut self) {
        let mut queue = VecDeque::new();
        let mut delivered = 0;
        loop {
            for n in 0..self.nodes.len() {
                for o in std::mem::take(&mut self.nodes[n].e.out) {
                    let node = &mut self.nodes[n];
                    match o {
                        Out::Join { ifindex, on } => assert!(if on { node.joined.insert(ifindex) } else { node.joined.remove(&ifindex) }),
                        Out::Routes(b) => {
                            for op in b.ops() {
                                match op.attrs {
                                    Some(a) => drop(node.fib.insert(op.prefix, b.all_attrs()[a.index()].clone())),
                                    None => assert!(node.fib.remove(&op.prefix).is_some(), "{}", op.prefix),
                                }
                            }
                        }
                        Out::Send { ifindex, src, to, data } => {
                            let link = node.links[&ifindex];
                            assert!(data.len() <= 1480);
                            self.log.push((n, link, to, Packet::decode(&data).unwrap()));
                            if !self.dead.contains(&n) {
                                queue.push_back((n, link, src, to, data));
                            }
                        }
                    }
                }
            }
            if self.check {
                self.no_loops();
            }
            let Some((from, link, src, to, data)) = queue.pop_front() else { return };
            delivered += 1;
            assert!(delivered < 100_000, "they do not stop talking");
            // One after the other, but not while there are only hellos.
            if SWITCH.get() && (data[1] != Op::Hello as u8 || data[15] != 0) {
                self.replaced += 1;
                let n = self.replaced % self.nodes.len();
                self.nodes[n].replace(self.now);
            }
            if self.cut.contains(&link) {
                continue;
            }
            self.now += Duration::from_micros(50);
            for n in 0..self.nodes.len() {
                if n == from || self.dead.contains(&n) || (self.loss > 0 && self.rng.range(1, 100) <= self.loss) {
                    continue;
                }
                let node = &mut self.nodes[n];
                let Some(i) = node.links.iter().find(|l| *l.1 == link).map(|l| *l.0) else { continue };
                let mine = node.ifaces.ifs[&i].addrs.iter().any(|a| Some(a.addr) == to.map(IpAddr::V4));
                if node.ifaces.ifs[&i].oper_up && (mine || (to.is_none() && node.joined.contains(&i))) {
                    if self.busy.contains(&n) {
                        self.kept.push((n, i, src, to.is_none(), data.clone()));
                    } else {
                        node.e.receive(src, i, to.is_none(), &data, self.now);
                    }
                }
            }
        }
    }

    fn run(&mut self, d: Duration) {
        if SWITCH.get() {
            self.nodes.iter_mut().for_each(|n| n.replace(self.now));
        }
        let end = self.now + d;
        loop {
            let next = (0..self.nodes.len()).filter(|n| !self.dead.contains(n)).filter_map(|n| Some((if self.busy.contains(&n) { self.nodes[n].e.next_hello()? } else { self.nodes[n].e.deadline()? }, n))).min();
            let Some((t, n)) = next.filter(|n| n.0 <= end) else { break };
            self.now = self.now.max(t);
            let now = self.now;
            if self.busy.contains(&n) {
                self.nodes[n].e.hellos(now);
            } else {
                self.nodes[n].e.tick(now);
            }
            self.settle();
        }
        self.now = self.now.max(end);
    }

    /// Follow all routes: the main promise of DUAL.
    fn no_loops(&self) {
        let owner: BTreeMap<IpAddr, usize> = self.nodes.iter().enumerate().flat_map(|(n, x)| x.ifaces.ifs.values().flat_map(move |i| i.addrs.iter().map(move |a| (a.addr, n)))).collect();
        let all: BTreeSet<Prefix> = self.nodes.iter().flat_map(|n| n.fib.keys().copied()).collect();
        for p in all {
            // Remove those whose next hops all lead out of the set; nothing may be left.
            let mut left: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
            for (n, x) in self.nodes.iter().enumerate() {
                if let Some(r) = x.fib.get(&p) {
                    left.insert(n, r.group.nexthops().iter().filter_map(|h| owner.get(&h.gateway?).copied()).collect());
                }
            }
            loop {
                let free: Vec<usize> = left.iter().filter(|(_, h)| !h.iter().any(|h| left.contains_key(h))).map(|x| *x.0).collect();
                if free.is_empty() {
                    break;
                }
                free.iter().for_each(|n| drop(left.remove(n)));
            }
            assert!(left.is_empty(), "{p} runs in circles: {left:?}");
        }
    }

    /// Next hops and metric, as `10.0.1.2 10.0.2.3 30720`.
    fn route(&self, n: usize, p: &str) -> String {
        let Some(r) = self.nodes[n].fib.get(&pfx(p)) else { return "none".into() };
        let mut h: Vec<String> = r.group.nexthops().iter().map(|h| h.gateway.map_or("blackhole".into(), |g| g.to_string())).collect();
        h.sort();
        format!("{} {}", h.join(" "), r.metric)
    }
    fn settled(&self) {
        for (n, x) in self.nodes.iter().enumerate().filter(|n| !self.dead.contains(&n.0)) {
            assert!(x.e.is_settled(), "router {n}: {:#?}", x.e.table.iter().filter(|t| t.1.active.is_some()).collect::<Vec<_>>());
        }
    }
    fn count(&self, f: impl Fn(&Packet) -> bool) -> usize {
        self.log.iter().filter(|l| f(&l.3)).count()
    }
}

/// 0 -1- 1 -2- 2, and a stub behind the last one.
fn line() -> Net {
    let mut t = Net::new();
    t.add(&[1], BASIC);
    t.add(&[1, 2], BASIC);
    t.add(&[2, 100], BASIC);
    t.run(secs(6));
    t.settled();
    t
}

#[test]
fn a_line() {
    let mut t = line();
    assert_eq!(t.route(0, "10.0.2.0/24"), "10.0.1.2 30720");
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    assert_eq!(t.route(1, "10.0.100.0/24"), "10.0.2.3 30720");
    assert_eq!(t.route(1, "10.0.1.0/24"), "none", "it is connected");
    assert_eq!(t.nodes[0].fib[&pfx("10.0.2.0/24")].distance, 90);
    // Nothing happens when nothing changes.
    t.log.clear();
    t.run(secs(100));
    assert_eq!(t.count(|p| p.op != Op::Hello || p.ack != 0), 0);
    // Withdrawal.
    t.change(2, 2, BASIC, |i| i.oper_up = false);
    assert_eq!((t.route(0, "10.0.100.0/24"), t.route(1, "10.0.100.0/24")), ("none".into(), "none".into()));
    assert!(t.nodes.iter().all(|n| !n.e.table.contains_key(&pfx("10.0.100.0/24"))));
    t.settled();
    t.change(2, 2, BASIC, |i| i.oper_up = true);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
}

#[test]
fn neighbors_go() {
    // Quietly: after the hold time.
    let mut t = line();
    t.dead.insert(2);
    t.run(secs(9));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    t.run(secs(7));
    assert_eq!(t.route(0, "10.0.100.0/24"), "none");
    assert_eq!(t.nodes[1].e.neighbors.len(), 1);
    // It comes back, and has not noticed anything.
    t.dead.clear();
    t.run(secs(6));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    t.settled();
    // With goodbye: at once.
    t.nodes[2].e.stop();
    t.settle();
    assert_eq!(t.route(0, "10.0.100.0/24"), "none");
    // Quietly started again.
    let mut t = line();
    t.nodes[2].e = Engine::new(1, VrfId::DEFAULT, Rng::new(99));
    t.nodes[2].joined.clear();
    t.nodes[2].fib.clear();
    t.conf(2, BASIC);
    t.run(secs(6));
    assert_eq!((t.route(0, "10.0.100.0/24"), t.route(2, "10.0.1.0/24")), ("10.0.1.2 33280".into(), "10.0.2.2 30720".into()));
    t.settled();
}

/// After a link has failed for a moment, one can get a first packet that was sent before it has
/// started again itself. Then both think that the other one has started again.
#[test]
fn a_late_first_packet() {
    let mut t = line();
    t.log.clear();
    let old = Packet { flags: flag::INIT, seq: 9999, ..Packet::new(Op::Update, 1) }.encode(None);
    t.nodes[0].e.receive(v4("10.0.1.2"), 1, false, &old, t.now);
    t.settle();
    let first = t.count(|p| p.flags & flag::INIT != 0);
    assert!(first <= 3, "{first}");
    t.run(secs(1));
    assert_eq!((t.route(0, "10.0.100.0/24"), t.route(1, "10.0.100.0/24")), ("10.0.1.2 33280".into(), "10.0.2.3 30720".into()));
    t.settled();
}

#[test]
fn feasible_successor() {
    // Two ways from 0 to the stub of 3: over 1, and with more delay over 2.
    let slow = "interface eth2\n delay 20\nrouter eigrp 1\n network 10.0.0.0/8\n";
    let build = |conf: &str| {
        let mut t = Net::new();
        t.add(&[1, 2], conf);
        t.add(&[1, 3], BASIC);
        t.add(&[2, 4], BASIC);
        t.add(&[3, 4, 100], BASIC);
        t.run(secs(6));
        t.settled();
        t
    };
    let mut t = build(slow);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    let d = &t.nodes[0].e.table[&pfx("10.0.100.0/24")];
    assert_eq!((d.feasible, d.paths.len(), d.successors.len()), (33280, 2, 1));
    // The other way is known to be free of loops: no questions.
    t.log.clear();
    t.change(0, 1, slow, |i| i.oper_up = false);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.2.3 35840");
    assert!(!t.log.iter().any(|l| l.0 == 0 && l.3.op == Op::Query && l.3.routes.iter().any(|r| r.prefix == pfx("10.0.100.0/24"))));
    t.settled();

    // Equal ways.
    let t = build(BASIC);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 10.0.2.3 33280");
    let t = build(&format!("{BASIC} maximum-paths 1\n"));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    // Unequal ones.
    let mut t = build(&format!("{slow} variance 2\n"));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 10.0.2.3 33280");
    let w: Vec<u8> = t.nodes[0].fib[&pfx("10.0.100.0/24")].group.nexthops().iter().map(|h| h.weight).collect();
    assert_eq!(w, [240, 222]);
    t.conf(0, slow);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
}

/// Routers in a ring; the stub is at 0.
#[test]
fn diffusing_computation() {
    let mut t = Net::new();
    for n in 0..6 {
        let links = if n == 0 { vec![1, 6, 100] } else { vec![n, n + 1] };
        t.add(&links, BASIC);
    }
    t.run(secs(6));
    t.settled();
    assert_eq!(t.route(1, "10.0.100.0/24"), "10.0.1.1 30720");
    assert_eq!(t.route(3, "10.0.100.0/24"), "10.0.3.3 10.0.4.5 35840");
    t.log.clear();
    // 1 has to go around, and nobody can promise before that this is without loops.
    t.cut.insert(1);
    t.change(1, 1, BASIC, |i| i.oper_up = false);
    t.change(0, 1, BASIC, |i| i.oper_up = false);
    t.run(secs(1));
    t.settled();
    assert_eq!(t.route(1, "10.0.100.0/24"), "10.0.2.3 40960");
    assert!(t.count(|p| p.op == Op::Query) > 0);
    // All gone.
    t.change(0, 3, BASIC, |i| i.oper_up = false);
    t.run(secs(1));
    t.settled();
    assert!(t.nodes.iter().all(|n| !n.fib.contains_key(&pfx("10.0.100.0/24"))));
}

#[test]
fn random_changes() {
    for seed in 0..if SWITCH.get() { 2 } else { 16 } {
        let mut t = Net::new();
        t.rng = Rng::new(seed);
        t.loss = [0, 10][seed as usize % 2];
        // If a goodbye gets lost, a neighbor may stay on a dead way for the hold time.
        t.check = t.loss == 0;
        // A ring with chords, and a shared network of three.
        let mut links: Vec<Vec<usize>> = (0..8).map(|n| vec![10 + n, 10 + (n + 1) % 8, 100 + n]).collect();
        for c in 0..4 {
            let (a, b) = (t.rng.range(0, 7) as usize, t.rng.range(0, 7) as usize);
            if a != b {
                links[a].push(30 + c);
                links[b].push(30 + c);
            }
        }
        for n in [0, 3, 6] {
            links[n].push(50);
        }
        for l in &links {
            t.add(l, BASIC);
        }
        t.run(secs(10));
        let mut conf = vec![BASIC.to_string(); 8];
        for _ in 0..30 {
            let n = t.rng.range(0, 7) as usize;
            let i = t.rng.range(1, links[n].len() as u64) as u32;
            if t.rng.range(0, 2) == 0 {
                conf[n] = format!("interface eth{i}\n delay {}\n{BASIC}", t.rng.range(1, 50));
                let c = conf[n].clone();
                t.conf(n, &c);
            } else {
                let c = conf[n].clone();
                t.change(n, i, &c, |i| i.oper_up = !i.oper_up);
            }
            let pause = t.rng.range(0, 3000);
            t.run(Duration::from_millis(pause));
        }
        t.loss = 0;
        t.run(secs(60));
        t.settled();
        t.no_loops();
        // Everybody has found the shortest way.
        for (n, x) in t.nodes.iter().enumerate() {
            for (p, want) in shortest(&t, n) {
                let d = x.e.table.get(&p).unwrap_or_else(|| panic!("seed {seed}, router {n}: no {p}"));
                assert_eq!(d.distance, want, "seed {seed}, router {n}, {p}");
            }
            assert_eq!(x.e.table.len(), shortest(&t, n).len(), "seed {seed}, router {n}");
        }
    }
}

/// By adding up delays, from the interfaces as they are.
fn shortest(t: &Net, start: usize) -> BTreeMap<Prefix, u32> {
    let links = |n: usize| t.nodes[n].e.links.iter().filter(|l| l.1.running).map(move |(i, l)| (t.nodes[n].links[i], l.metric.delay));
    // To a network from each router.
    let mut dist: BTreeMap<(usize, usize), u32> = BTreeMap::new();
    for n in 0..t.nodes.len() {
        dist.extend(links(n).map(|(l, d)| ((n, l), d)));
    }
    loop {
        let mut better = vec![];
        for n in 0..t.nodes.len() {
            for (l, cost) in links(n) {
                for m in (0..t.nodes.len()).filter(|m| *m != n && links(*m).any(|x| x.0 == l)) {
                    for ((_, net), d) in dist.range((m, 0)..(m + 1, 0)) {
                        if dist.get(&(n, *net)).is_none_or(|x| *x > d + cost) {
                            better.push(((n, *net), d + cost));
                        }
                    }
                }
            }
        }
        if better.is_empty() {
            break;
        }
        for (k, d) in better {
            let x = dist.entry(k).or_insert(d);
            *x = d.min(*x);
        }
    }
    dist.range((start, 0)..(start + 1, 0)).map(|((_, l), d)| (pfx(&format!("10.0.{l}.0/24")), d + 25600)).collect()
}

#[test]
fn stuck_in_active() {
    // 0 loses its stub, and 2 does not answer.
    let mut t = Net::new();
    let short = "router eigrp 1\n network 10.0.0.0/8\n timers active-time 10\n";
    t.add(&[1, 100], short);
    t.add(&[1, 2], short);
    t.add(&[2], short);
    t.run(secs(6));
    t.check = false;
    t.dead.insert(2);
    t.change(0, 2, short, |i| i.oper_up = false);
    assert!(t.nodes[0].e.table[&pfx("10.0.100.0/24")].active.is_some());
    assert!(t.nodes[1].e.table[&pfx("10.0.100.0/24")].active.is_some());
    // 1 answers that it is waiting itself, until 2 is given up.
    t.run(secs(9));
    assert!(t.log.iter().any(|l| l.0 == 0 && l.3.op == Op::SiaQuery));
    assert!(t.log.iter().any(|l| l.0 == 1 && l.3.op == Op::SiaReply && l.3.routes[0].flags & ROUTE_ACTIVE != 0));
    assert_eq!(t.nodes[0].e.neighbors.len(), 1);
    t.run(secs(8));
    assert_eq!(t.nodes[1].e.neighbors.len(), 1);
    assert_eq!(t.nodes[0].e.neighbors.len(), 1);
    assert!(!t.nodes[0].e.table.contains_key(&pfx("10.0.100.0/24")));
}

#[test]
fn shared_network() {
    let mut t = Net::new();
    for n in 0..4 {
        t.add(&[1, 100 + n], BASIC);
    }
    t.run(secs(6));
    t.settled();
    assert_eq!(t.nodes[0].e.neighbors.len(), 3);
    assert_eq!(t.route(3, "10.0.100.0/24"), "10.0.1.1 30720");
    // One packet for all, and one confirmation from each.
    t.log.clear();
    t.change(0, 2, &format!("interface eth2\n delay 5\n{BASIC}"), |_| ());
    let sent: Vec<_> = t.log.iter().filter(|l| l.0 == 0 && l.3.op == Op::Update).collect();
    assert_eq!((sent.len(), sent[0].2), (1, None));
    assert_eq!(t.count(|p| p.ack != 0), 3);
    // With loss, those that have not got it get it alone.
    t.loss = 40;
    for d in [6, 7, 8, 9] {
        t.change(0, 2, &format!("interface eth2\n delay {d}\n{BASIC}"), |_| ());
        t.run(secs(1));
    }
    t.loss = 0;
    t.run(secs(20));
    t.settled();
    assert_eq!(t.route(3, "10.0.100.0/24"), "10.0.1.1 30464");
    // Packets for those that keep up are ignored by others.
    let e = &mut t.nodes[1].e;
    let mut p = Packet { flags: flag::CONDITIONAL, seq: 77, ..Packet::new(Op::Update, 1) };
    let now = t.now;
    e.receive(v4("10.0.1.1"), 1, true, &p.encode(None), now);
    assert!(e.out.is_empty());
    let mut h = Packet::new(Op::Hello, 1);
    h.hello.next_multicast = Some(77);
    h.hello.busy = vec![v4("10.0.1.3")];
    e.receive(v4("10.0.1.1"), 1, true, &h.encode(None), now);
    p.ack = 0;
    e.receive(v4("10.0.1.1"), 1, true, &p.encode(None), now);
    assert_eq!(e.out.len(), 1);
}

#[test]
fn many_routes() {
    let many = if SWITCH.get() { 300 } else { 5000 };
    let mut t = Net::new();
    t.check = false;
    t.add(&[1], &format!("{BASIC} redistribute static\n"));
    t.add(&[1, 2], BASIC);
    t.add(&[2], BASIC);
    let a = RouteAttrs::new(NextHopGroup::new(vec![NextHop::interface(1)], false), 1);
    let now = t.now;
    for i in 0..many {
        t.nodes[0].e.redistributed(Prefix::v4(0x1400_0000 + (i << 8), 24), Proto::Static, Some(&a), now);
    }
    t.nodes[0].e.done(now);
    t.run(secs(8));
    t.settled();
    assert_eq!((t.nodes[1].fib.len(), t.nodes[2].fib.len()), (many as usize, many as usize + 1));
    let r = &t.nodes[2].fib[&pfx("20.0.0.0/24")];
    assert_eq!(r.distance, 170);
    let e = &t.nodes[2].e.table[&pfx("20.0.0.0/24")].paths[&From::Neighbor((1, v4("10.0.2.2")))];
    assert_eq!(e.route.external, Some(External { router: v4("10.0.1.1"), asn: 0, tag: 0, metric: 0, proto: 3, flags: 0 }));
    let now = t.now;
    for i in 0..many {
        t.nodes[0].e.redistributed(Prefix::v4(0x1400_0000 + (i << 8), 24), Proto::Static, None, now);
    }
    t.nodes[0].e.done(now);
    t.run(secs(1));
    assert_eq!((t.nodes[1].fib.len(), t.nodes[2].fib.len()), (0, 1));
    t.settled();
}

#[test]
fn redistribution_follows_the_configuration() {
    let mut t = line();
    let mut a = RouteAttrs::new(NextHopGroup::new(vec![NextHop::interface(1)], false), 1).metric(5);
    a.tag = 9;
    let now = t.now;
    let p = pfx("20.0.0.0/8");
    t.nodes[2].e.redistributed(p, Proto::Static, Some(&a), now);
    t.nodes[2].e.redistributed(pfx("127.0.0.0/8"), Proto::Static, Some(&a), now);
    t.nodes[2].e.done(now);
    t.settle();
    assert_eq!(t.route(0, "20.0.0.0/8"), "none");
    t.conf(2, &format!("{BASIC} redistribute static\n"));
    assert_eq!((t.route(0, "20.0.0.0/8"), t.nodes[0].fib[&p].tag, t.nodes[0].fib[&p].distance), ("10.0.1.2 33280".into(), 9, 170));
    t.conf(2, &format!("{BASIC} redistribute static metric 1000 100 255 1 1500\n"));
    assert_eq!(t.route(0, "20.0.0.0/8"), "10.0.1.2 2590720");
    t.conf(2, BASIC);
    assert_eq!(t.route(0, "20.0.0.0/8"), "none");
    t.settled();
}

#[test]
fn filters() {
    let mut t = line();
    let list = "ip prefix-list L seq 5 deny 10.0.100.0/24\nip prefix-list L seq 10 permit any\n";
    let p = "10.0.100.0/24";
    for (n, conf) in [
        (0, format!("{list}{BASIC} distribute-list prefix L in\n")),
        (0, format!("{list}{BASIC} distribute-list prefix L in eth1\n")),
        (1, format!("{list}{BASIC} distribute-list prefix L out eth1\n")),
        (1, format!("{list}{BASIC} distribute-list prefix L out\n")),
        (0, format!("access-list A seq 5 deny 10.0.100.0/24\naccess-list A seq 10 permit any\n{BASIC} distribute-list A in\n")),
    ] {
        t.conf(n, &conf);
        t.run(secs(1));
        assert_eq!((t.route(0, p), t.route(0, "10.0.2.0/24")), ("none".into(), "10.0.1.2 30720".into()), "{conf}");
        t.conf(n, BASIC);
        t.run(secs(1));
        assert_eq!(t.route(0, p), "10.0.1.2 33280", "{conf}");
        t.settled();
    }
    assert!(t.nodes[0].e.neighbors.values().all(|n| n.is_up()));
}

#[test]
fn summary() {
    let mut t = line();
    let conf = format!("interface eth1\n ip summary-address eigrp 1 10.0.64.0/18\n{BASIC}");
    t.conf(1, &conf);
    t.run(secs(1));
    assert_eq!((t.route(0, "10.0.100.0/24"), t.route(0, "10.0.64.0/18")), ("none".into(), "10.0.1.2 33280".into()));
    assert_eq!(t.route(1, "10.0.64.0/18"), "blackhole 30720");
    assert_eq!(t.nodes[1].fib[&pfx("10.0.64.0/18")].distance, 5);
    assert_eq!(t.route(2, "10.0.64.0/18"), "none", "only on that interface");
    // It ends with the last part of it.
    t.change(2, 2, BASIC, |i| i.oper_up = false);
    assert_eq!((t.route(0, "10.0.64.0/18"), t.route(1, "10.0.64.0/18")), ("none".into(), "none".into()));
    t.change(2, 2, BASIC, |i| i.oper_up = true);
    assert_eq!(t.route(0, "10.0.64.0/18"), "10.0.1.2 33280");
    t.conf(1, BASIC);
    t.run(secs(1));
    assert_eq!((t.route(0, "10.0.100.0/24"), t.route(0, "10.0.64.0/18")), ("10.0.1.2 33280".into(), "none".into()));
    t.settled();
}

#[test]
fn who_becomes_a_neighbor() {
    let pair = |a: &str, b: &str| {
        let mut t = Net::new();
        t.add(&[1], a);
        t.add(&[1], b);
        t.run(secs(20));
        (t.nodes[0].e.up_count(), t.nodes[1].e.up_count())
    };
    assert_eq!(pair(BASIC, BASIC), (1, 1));
    assert_eq!(pair(BASIC, "router eigrp 1\n"), (0, 0));
    assert_eq!(pair(BASIC, "router eigrp 1\n network 10.0.0.0/8\n metric weights 1 1 1 0 0\n"), (0, 0));
    assert_eq!(pair(BASIC, "router eigrp 1\n network 10.0.0.0/8\n passive-interface eth1\n"), (0, 0));
    let fixed = |n| format!("router eigrp 1\n network 10.0.0.0/8\n passive-interface eth1\n neighbor 10.0.1.{n}\n");
    assert_eq!(pair(&fixed(2), &fixed(1)), (1, 1));
    assert_eq!(pair(&fixed(3), &fixed(1)), (0, 0));
    let auth = |mode: &str, id: u32, key: &str| {
        format!("key chain K\n key {id}\n  key-string {key}\ninterface eth1\n ip authentication mode eigrp 1 {mode}\n ip authentication key-chain eigrp 1 K\n{BASIC}")
    };
    for m in ["md5", "hmac-sha-256"] {
        assert_eq!(pair(&auth(m, 1, "secret"), &auth(m, 1, "secret")), (1, 1));
        assert_eq!(pair(&auth(m, 1, "secret"), &auth(m, 1, "other")), (0, 0));
        assert_eq!(pair(&auth(m, 1, "secret"), &auth(m, 2, "secret")), (0, 0));
        assert_eq!(pair(&auth(m, 1, "secret"), BASIC), (0, 0));
    }
    // Without a key nothing is sent.
    assert_eq!(pair(&format!("interface eth1\n ip authentication mode eigrp 1 md5\n{BASIC}"), BASIC), (0, 0));
}

#[test]
fn configuration_changes() {
    let mut t = line();
    // Neighbors stay with other timers and lose nothing with another cost.
    let c = format!("interface eth1\n ip hello-interval eigrp 1\n ip hold-time eigrp 3\n delay 100\n{BASIC}");
    t.conf(0, &c);
    t.run(secs(30));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 56320");
    assert_eq!(t.nodes[1].e.neighbors[&(1, v4("10.0.1.1"))].hold, secs(3));
    let since = t.nodes[0].e.neighbors.values().next().unwrap().since;
    // Other weights: all neighbors go, and come back when all agree.
    let w = "router eigrp 1\n network 10.0.0.0/8\n metric weights 0 0 1 0 0\n";
    t.conf(0, w);
    assert_eq!(t.nodes[0].fib.len(), 0);
    t.conf(1, w);
    t.conf(2, w);
    t.run(secs(10));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 7680");
    assert!(t.nodes[0].e.neighbors.values().next().unwrap().since > since);
    // Passive: gone at once on both sides.
    t.conf(1, "router eigrp 1\n network 10.0.0.0/8\n metric weights 0 0 1 0 0\n passive-interface eth1\n");
    assert_eq!((t.nodes[0].e.neighbors.len(), t.nodes[1].e.neighbors.len(), t.nodes[1].joined.len()), (0, 1, 1));
    assert_eq!(t.route(2, "10.0.1.0/24"), "10.0.2.2 5120", "but still known");
    // Another address.
    t.conf(1, w);
    t.change(1, 1, w, |i| i.addrs[0].addr = "10.0.1.200".parse().unwrap());
    t.run(secs(10));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.200 7680");
    t.settled();
}

#[test]
fn clear() {
    let mut t = line();
    let since = t.nodes[1].e.neighbors[&(1, v4("10.0.1.1"))].since;
    // Soft: 0 sends all it has again, and 1 forgets what is not among it.
    let now = t.now;
    t.log.clear();
    assert_eq!(t.nodes[1].e.clear(None, Some(v4("10.0.1.1")), true, now).len(), 1);
    t.settle();
    assert_eq!(t.count(|p| p.op == Op::Update && p.flags == flag::INIT | flag::RESTART | flag::END_OF_TABLE), 1);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    // A resynchronization that lacks one.
    let mut p = Packet { flags: flag::INIT | flag::RESTART | flag::END_OF_TABLE, seq: 5, ..Packet::new(Op::Update, 1) };
    p.routes = vec![Route { prefix: pfx("10.0.2.0/24"), nexthop: Ipv4Addr::UNSPECIFIED, metric: Metric::new(100_000, 10, 255, 1, 1500), tag: 0, flags: 0, external: None }];
    t.nodes[0].e.receive(v4("10.0.1.2"), 1, false, &p.encode(None), now);
    t.settle();
    // It asks before it gives up, and 1 has it after all.
    let asked = |p: &str| t.log.iter().any(|l| l.0 == 0 && l.3.op == Op::Query && l.3.routes.iter().any(|r| r.prefix == pfx(p)));
    assert!(asked("10.0.100.0/24") && !asked("10.0.2.0/24"));
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    assert_eq!(t.nodes[1].e.neighbors[&(1, v4("10.0.1.1"))].since, since);
    // Hard: the other side knows at once.
    assert_eq!(t.nodes[1].e.clear(Some(1), None, false, now), [(1, v4("10.0.1.1"))]);
    t.settle();
    t.run(secs(6));
    assert!(t.nodes[1].e.neighbors[&(1, v4("10.0.1.1"))].since > since);
    assert_eq!(t.route(0, "10.0.100.0/24"), "10.0.1.2 33280");
    t.settled();
}

#[test]
fn nonsense() {
    let mut t = line();
    let mut rng = Rng::new(3);
    let good: Vec<Packet> = t.log.iter().map(|l| l.3.clone()).collect();
    let now = t.now;
    for i in 0..20_000 {
        let p = &good[i % good.len()];
        let mut b = p.encode(None);
        for _ in 0..rng.range(1, 4) {
            let k = rng.range(4, b.len() as u64 - 1) as usize;
            b[k] = rng.u64() as u8;
        }
        b[2..4].fill(0);
        let c = proto_rt::wire::checksum(&[&b]);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        t.nodes[0].e.receive(v4("10.0.1.2"), 1, i % 2 == 0, &b, now);
    }
    // From elsewhere, or from ourselves.
    let n = t.nodes[0].e.neighbors.len();
    let h = good.iter().find(|p| p.op == Op::Hello && p.ack == 0).unwrap().encode(None);
    for a in ["10.0.2.9", "10.0.1.1", "224.0.0.10", "0.0.0.0"] {
        t.nodes[0].e.receive(v4(a), 1, true, &h, now);
    }
    assert_eq!(t.nodes[0].e.neighbors.len(), n);
    t.nodes[0].e.out.clear();
}

thread_local! {
    /// They are sent from the thread of the test.
    static TRAPS: std::cell::RefCell<Vec<module_api::snmp::Trap>> = const { std::cell::RefCell::new(vec![]) };
}

#[test]
fn mib() {
    use module_api::snmp::Value::{self, *};
    module_api::snmp::set_trap_sink(Box::new(|t| TRAPS.with_borrow_mut(|v| v.push(t))));
    let mut t = line();
    let walk = |t: &Net, n: usize| {
        let mut o = proto_rt::mib::Objects::default();
        t.nodes[n].e.mib("default", t.now, &mut o);
        o.0
    };
    let bytes = |b: &[u8]| OctetString(b.to_vec());
    let text = |s: &str| Value::from(s);
    let row = |o: &BTreeMap<Vec<u32>, Value>, table: u32, index: &[u32]| -> BTreeMap<u32, Value> {
        let of = |(k, v): (&Vec<u32>, &Value)| (k[0] == table && k[1..3] == [1, 1] && k[4..] == *index).then(|| (k[3], v.clone()));
        o.iter().filter_map(of).collect()
    };
    let o = walk(&t, 1);
    assert_eq!(o[&vec![1, 1, 1, 2, 0]], text("default"));
    // The traffic is what was seen on the wire.
    let mine = |f: &dyn Fn(&Packet) -> bool| Counter32(t.log.iter().filter(|l| l.0 == 1 && f(&l.3)).count() as u32);
    let r = row(&o, 2, &[0, 1]);
    assert_eq!(r.keys().copied().collect::<Vec<_>>(), (2..24).collect::<Vec<_>>());
    assert_eq!(r[&2], Gauge32(2));
    assert_eq!(r[&3], mine(&|p| p.op == Op::Hello && p.ack == 0));
    assert_eq!(r[&5], mine(&|p| p.op == Op::Update));
    assert_eq!(r[&11], mine(&|p| p.op == Op::Hello && p.ack != 0));
    assert!(matches!((&r[&4], &r[&6], &r[&12]), (Counter32(1..), Counter32(1..), Counter32(1..))));
    assert_eq!((&r[&17], &r[&18]), (&Integer(1), &bytes(&t.nodes[1].e.id.octets())));
    assert_eq!((&r[&19], &r[&22]), (&Counter32(3), &Gauge32(0)));
    let (Counter64(head), Counter64(next)) = (&r[&20], &r[&21]) else { panic!() };
    assert!(head < next);
    // The stub behind the neighbor, and a network of our own.
    let r = row(&o, 3, &[0, 1, 1, 4, 10, 0, 100, 0, 24]);
    let what = [Integer(2), Integer(2), Gauge32(1), Gauge32(30720), text("Internal"), Integer(1), bytes(&[10, 0, 2, 3]), Integer(1), bytes(&[10, 0, 2, 3])];
    let what = what.into_iter().chain([text("eth2"), Gauge32(30720), Gauge32(28160), Counter64(30720), Counter64(30720), Counter64(28160)]);
    assert_eq!(r, (5..).zip(what).collect());
    let r = row(&o, 3, &[0, 1, 1, 4, 10, 0, 1, 0, 24]);
    assert_eq!((&r[&9], &r[&12], &r[&13], &r[&14]), (&text("Connected"), &Integer(0), &text(""), &text("eth1")));
    // The neighbors.
    let r = row(&o, 4, &[0, 1, 1]);
    assert_eq!(r.keys().copied().collect::<Vec<_>>(), (2..14).collect::<Vec<_>>());
    let again = t.nodes[1].e.neighbors[&(2, v4("10.0.2.3"))].retransmits as u32;
    assert_eq!((&r[&3], &r[&4], &r[&9], &r[&12]), (&bytes(&[10, 0, 2, 3]), &Integer(2), &Gauge32(0), &Counter32(again)));
    assert!(matches!(r[&5], Gauge32(10..=15)) && matches!(&r[&6], OctetString(s) if s.len() == 8 && s.starts_with(b"00:00:0")), "{r:?}");
    // The interfaces.
    let r = row(&o, 5, &[0, 1, 2]);
    assert_eq!(r.keys().copied().collect::<Vec<_>>(), (3..24).collect::<Vec<_>>());
    assert_eq!((&r[&3], &r[&11], &r[&20], &r[&22], &r[&23]), (&Gauge32(1), &Gauge32(5), &Counter32(again), &Integer(1), &text("")));
    let sent = |seq: bool, all: bool| Counter32(t.log.iter().filter(|l| l.0 == 1 && l.1 == 2 && (l.3.seq != 0) == seq && l.2.is_none() == all).count() as u32);
    assert_eq!([&r[&13], &r[&14], &r[&15], &r[&16]], [&sent(false, true), &sent(true, true), &sent(false, false), &sent(true, false)]);

    // Nobody answers the query for a route that is gone.
    t.check = false;
    t.dead.insert(2);
    let short = "router eigrp 1\n network 10.0.0.0/8\n timers active-time 10\n";
    let auth = "interface eth1\n ip authentication mode eigrp 1 md5\n ip authentication key-chain eigrp 1 K\n";
    t.conf(1, short);
    t.add(&[1, 200], short);
    t.run(secs(6));
    t.log.clear();
    t.change(3, 2, short, |i| i.oper_up = false);
    t.run(secs(3));
    let lost = [0, 1, 1, 4, 10, 0, 200, 0, 24];
    let o = walk(&t, 1);
    let r = row(&o, 3, &lost);
    assert_eq!((&r[&5], &r[&6], &r[&7]), (&Integer(1), &Integer(2), &Gauge32(0)));
    let r = row(&o, 2, &[0, 1]);
    assert_eq!((&r[&2], &r[&22]), (&Gauge32(3), &Gauge32(1)));
    let r = row(&o, 5, &[0, 1, 2]);
    assert!(matches!(&r[&20], Counter32(n) if *n > again) && matches!((&r[&4], &r[&10]), (Gauge32(1..), Gauge32(1..))), "{r:?}");
    t.run(secs(3));
    let o = walk(&t, 1);
    assert_eq!(row(&o, 3, &lost)[&6], Integer(1));
    // The one who has asked us is reminded that we are still waiting ourselves.
    assert_eq!(row(&o, 2, &[0, 1])[&16], Counter32(1));
    assert_eq!(row(&walk(&t, 3), 2, &[0, 1])[&15], Counter32(1));
    // Authentication. Nobody is there any more who knows the key.
    t.conf(1, &format!("{auth}{short}"));
    t.run(secs(40));
    let o = walk(&t, 1);
    let r = row(&o, 5, &[0, 1, 1]);
    assert_eq!((&r[&3], &r[&22], &r[&23]), (&Gauge32(0), &Integer(2), &text("K")));
    // The three notifications.
    let traps = TRAPS.take();
    let root = "1.3.6.1.4.1.9.9.449";
    let object = |t: &str, index: &str, v: Value| (format!("{root}.1.{t}.{index}").split('.').map(|n| n.parse().unwrap()).collect::<Vec<u32>>(), v);
    for (number, addr, more) in [
        (1, [10, 0, 1, 1], None),
        // By the router that asks: ours does not answer it without the key.
        (2, [10, 0, 1, 2], Some(object("3.1.1.6", "0.1.1.4.10.0.200.0.24", Integer(1)))),
        (3, [10, 0, 2, 3], None),
    ] {
        let t = traps.iter().find(|t| {
            t.oid.ends_with(&[449, 0, number]) && t.objects.len() == 2 + more.is_some() as usize && t.objects[1].1 == bytes(&addr) && more.as_ref().is_none_or(|m| t.objects[2] == *m)
        });
        let t = t.unwrap_or_else(|| panic!("no notification {number}: {:?}", traps.iter().map(|t| (&t.oid, &t.objects)).collect::<Vec<_>>()));
        assert_eq!(t.objects[0].1, Integer(1));
        assert!(t.objects[0].0.starts_with(&object("4.1.1.2", "0.1", Integer(0)).0));
    }
}

#[test]
fn everything_again_with_new_engines() {
    SWITCH.set(true);
    let all: [fn(); 16] = [a_line, neighbors_go, feasible_successor, diffusing_computation, random_changes, stuck_in_active, shared_network, many_routes, redistribution_follows_the_configuration, filters, summary, who_becomes_a_neighbor, configuration_changes, clear, nonsense, mib];
    all.iter().for_each(|f| f());
}

/// While a new one begins, the old one only sends hellos, and the new one gets everything else
/// later, even much later. Or it does not get there, and the old one goes on.
#[test]
fn it_takes_long() {
    for ms in [0, 1, 700, 4000, 9000, 25000] {
        for fails in [false, true] {
            let mut t = Net::new();
            t.add(&[1, 100], &format!("{BASIC} redistribute static\n"));
            t.add(&[1, 2], BASIC);
            t.add(&[2, 101], BASIC);
            t.run(secs(20));
            t.settled();
            let since = |t: &Net| t.nodes.iter().flat_map(|n| n.e.neighbors.values().map(|n| n.since)).collect::<Vec<_>>();
            let before = since(&t);
            t.log.clear();
            let old = state(&t.nodes[1].e);
            t.busy.insert(1);
            // It is told of a new route, and asked about one that is gone.
            let a = RouteAttrs::new(NextHopGroup::new(vec![NextHop::interface(1)], false), 1);
            let now = t.now;
            t.nodes[0].e.redistributed(pfx("20.0.0.0/8"), Proto::Static, Some(&a), now);
            t.nodes[0].e.done(now);
            t.change(2, 2, BASIC, |i| i.oper_up = false);
            t.run(Duration::from_millis(ms));
            assert!(t.nodes[1].fib.contains_key(&pfx("10.0.101.0/24")) && !t.nodes[2].fib.contains_key(&pfx("20.0.0.0/8")));
            t.busy.clear();
            if !fails {
                t.nodes[1].e = t.nodes[1].successor(&old);
            }
            for (n, i, src, multicast, data) in std::mem::take(&mut t.kept) {
                t.nodes[n].e.receive(src, i, multicast, &data, t.now);
            }
            t.settle();
            t.run(secs(30));
            t.settled();
            assert!(!t.nodes.iter().any(|n| n.fib.contains_key(&pfx("10.0.101.0/24"))) && t.nodes[2].fib.contains_key(&pfx("20.0.0.0/8")));
            assert_eq!(since(&t), before, "{ms} {fails}");
            assert_eq!(t.count(|p| p.flags & flag::INIT != 0 || !p.hello.terminated.is_empty()), 0);
        }
    }
}
