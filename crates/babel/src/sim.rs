//! Several routers in simulated time.

use crate::config::{load, IfConf, Instance};
use crate::engine::*;
use crate::packet::*;
use filter::Filters;
use proto_rt::{Ifaces, Rng};
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

thread_local! {
    /// Whether a new engine takes over from each old one again and again.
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

/// Sender, link, addresses, data.
type Packet = (usize, usize, Ipv6Addr, Option<Ipv6Addr>, Vec<u8>);

struct Net {
    now: Instant,
    rng: Rng,
    nodes: Vec<Node>,
    dead: BTreeSet<usize>,
    /// Those that are being replaced, and what they get only afterwards.
    busy: BTreeSet<usize>,
    kept: Vec<(usize, u32, Ipv6Addr, Vec<u8>)>,
    /// Percentage of packets that get lost.
    loss: u64,
    /// How long packets take, by link.
    delay: BTreeMap<usize, Duration>,
    /// Sorted by the time of arrival.
    queue: BTreeMap<(Instant, u64), Packet>,
    count: u64,
    steps: usize,
    log: Vec<(Instant, usize, usize, Option<Ipv6Addr>, Msg)>,
}

fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}
/// The link-local address of a router on its interface.
fn ll(n: usize, i: u32) -> Ipv6Addr {
    Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, n as u16 + 1, i as u16)
}

fn iface(n: usize, i: u32, link: usize) -> InterfaceInfo {
    let addr = |a: String, len| InterfaceAddr { addr: a.parse().unwrap(), len, peer: None };
    InterfaceInfo {
        ifindex: i,
        name: format!("eth{i}"),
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
        addrs: vec![addr(ll(n, i).to_string(), 64), addr(format!("10.0.{link}.{}", n + 1), 24)],
    }
}

/// All interfaces with a cable, and `redistribute`.
const WIRED: &str = "interface eth1\n babel wired\ninterface eth2\n babel wired\ninterface eth3\n babel wired\ninterface eth4\n babel wired\ninterface eth5\n babel wired\ninterface eth6\n babel wired\nrouter babel\n network eth1\n network eth2\n network eth3\n network eth4\n network eth5\n network eth6\n redistribute ipv4 static\n redistribute ipv6 static\n";

impl Net {
    fn new() -> Net {
        Net { now: Instant::now(), rng: Rng::new(5), nodes: vec![], dead: BTreeSet::new(), busy: BTreeSet::new(), kept: vec![], loss: 0, delay: BTreeMap::new(), queue: BTreeMap::new(), count: 0, steps: 0, log: vec![] }
    }
    fn add(&mut self, links: &[usize], conf: &str) -> usize {
        let n = self.nodes.len();
        let mut node = Node { e: Engine::new(VrfId::DEFAULT, Rng::new(n as u64), self.now), ifaces: Ifaces::default(), conf: Instance::default(), filters: Arc::default(), ifs: BTreeMap::new(), links: BTreeMap::new(), fib: BTreeMap::new(), joined: BTreeSet::new() };
        for (i, l) in links.iter().enumerate() {
            let i = i as u32 + 1;
            node.ifaces.update(&RibEvent::Interface(iface(n, i, *l)));
            node.links.insert(i, *l);
        }
        self.nodes.push(node);
        self.conf(n, conf);
        n
    }
    fn conf(&mut self, n: usize, text: &str) {
        let mut f = Filters::default();
        let lists = module_api::config::parse(text).iter().filter(|l| f.configure(l).is_ok()).count();
        let (c, e) = load(text);
        assert_eq!(e.len(), lists, "{e:?}");
        let now = self.now;
        let node = &mut self.nodes[n];
        (node.conf, node.filters, node.ifs) = (c.instance.unwrap_or_default(), Arc::new(f), c.ifs);
        node.e.configure(&node.conf, &node.filters, &node.ifaces, &node.ifs, now);
        self.collect();
    }
    fn change(&mut self, n: usize, i: u32, conf: &str, f: impl FnOnce(&mut InterfaceInfo)) {
        f(self.nodes[n].ifaces.ifs.get_mut(&i).unwrap());
        self.conf(n, conf);
    }
    /// A static route of a router.
    fn own(&mut self, n: usize, p: &str, on: bool) {
        let a = RouteAttrs::new(NextHopGroup::new(vec![NextHop::blackhole()], false), 1);
        let now = self.now;
        self.nodes[n].e.redistributed(pfx(p), Proto::Static, on.then_some(&a), now);
        self.collect();
    }

    fn collect(&mut self) {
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
                        assert!(data.len() <= 1452);
                        self.log.extend(decode(&data, src).unwrap().into_iter().map(|m| (self.now, n, link, to, m)));
                        if !self.dead.contains(&n) {
                            let at = self.now + self.delay.get(&link).copied().unwrap_or(Duration::from_micros(100));
                            self.count += 1;
                            self.queue.insert((at, self.count), (n, link, src, to, data));
                        }
                    }
                }
            }
        }
        self.no_loops();
    }

    fn deliver(&mut self, (from, link, src, to, data): Packet) {
        for n in 0..self.nodes.len() {
            if n == from || self.dead.contains(&n) || (self.loss > 0 && self.rng.range(1, 100) <= self.loss) {
                continue;
            }
            let node = &mut self.nodes[n];
            let Some(i) = node.links.iter().find(|l| *l.1 == link).map(|l| *l.0) else { continue };
            let up = node.ifaces.ifs[&i].oper_up;
            if up && to.map_or(node.joined.contains(&i), |t| t == ll(n, i)) {
                if self.busy.contains(&n) {
                    self.kept.push((n, i, src, data.clone()));
                } else {
                    node.e.receive(src, i, &data, self.now);
                }
            }
        }
        self.collect();
    }

    fn run(&mut self, d: Duration) {
        let end = self.now + d;
        loop {
            let packet = self.queue.first_key_value().map(|q| q.0 .0);
            let timer = (0..self.nodes.len()).filter(|n| !self.dead.contains(n)).filter_map(|n| Some((if self.busy.contains(&n) { self.nodes[n].e.next_hello()? } else { self.nodes[n].e.deadline()? }, n))).min();
            let next = packet.into_iter().chain(timer.map(|t| t.0)).min();
            let Some(t) = next.filter(|t| *t <= end) else { break };
            self.now = self.now.max(t);
            if packet.is_some_and(|p| p <= t) {
                let (_, q) = self.queue.pop_first().unwrap();
                self.deliver(q);
            } else if let Some((_, n)) = timer {
                let now = self.now;
                if self.busy.contains(&n) {
                    self.nodes[n].e.hellos(now);
                } else {
                    self.nodes[n].e.tick(now);
                }
                self.collect();
            }
            if SWITCH.get() {
                // One after the other. More often would take long.
                self.steps += 1;
                if self.steps.is_multiple_of(5) {
                    let n = self.steps / 5 % self.nodes.len();
                    self.nodes[n].replace(self.now);
                }
            }
        }
        self.now = end;
    }

    /// Follow all routes: at no time may one lead back.
    fn no_loops(&self) {
        let mut owner: BTreeMap<IpAddr, usize> = BTreeMap::new();
        for (n, x) in self.nodes.iter().enumerate() {
            owner.extend(x.ifaces.ifs.values().flat_map(|i| i.addrs.iter().map(move |a| (a.addr, n))));
        }
        let all: BTreeSet<Prefix> = self.nodes.iter().flat_map(|n| n.fib.keys().copied()).collect();
        for p in all {
            for start in 0..self.nodes.len() {
                let mut path = vec![start];
                while let Some(g) = self.nodes[*path.last().unwrap()].fib.get(&p).and_then(|r| r.group.nexthops()[0].gateway) {
                    let next = owner[&g];
                    assert!(!path.contains(&next), "{p} runs in circles: {path:?} and {next}");
                    path.push(next);
                }
            }
        }
    }

    /// The router that a route leads to, and its metric.
    fn route(&self, n: usize, p: &str) -> String {
        let Some(r) = self.nodes[n].fib.get(&pfx(p)) else { return "none".into() };
        let h = &r.group.nexthops()[0];
        let Some(g) = h.gateway else { return "unreachable".into() };
        let to = self.nodes.iter().position(|x| x.ifaces.ifs.values().any(|i| i.addrs.iter().any(|a| a.addr == g))).unwrap();
        format!("{to} {}", r.metric)
    }
    fn sent(&self, n: usize, f: impl Fn(&Msg) -> bool) -> usize {
        self.log.iter().filter(|l| l.1 == n && f(&l.4)).count()
    }
}

const P4: &str = "192.0.2.0/24";
const P6: &str = "2001:db8::/32";

/// 0 -1- 1 -2- 2, and two routes from the last one.
fn line(conf: &str) -> Net {
    let mut t = Net::new();
    t.add(&[1], conf);
    t.add(&[1, 2], conf);
    t.add(&[2], conf);
    t.own(2, P4, true);
    t.own(2, P6, true);
    t
}

#[test]
fn a_line() {
    let mut t = line(WIRED);
    t.run(secs(6));
    for p in [P4, P6] {
        assert_eq!((t.route(0, p), t.route(1, p), t.route(2, p)), ("1 192".into(), "2 96".into(), "none".into()));
    }
    assert_eq!(t.nodes[0].fib[&pfx(P6)].distance, 100);
    // An hour later nothing has changed.
    t.run(secs(3600));
    assert_eq!(t.route(0, P6), "1 192");
    // The end of a route.
    t.own(2, P6, false);
    t.run(secs(1));
    assert_eq!((t.route(0, P6), t.route(1, P6), t.route(0, P4)), ("unreachable".into(), "unreachable".into(), "1 192".into()));
    // Later, less specific ones may be used again, and nobody knows it any more.
    t.run(secs(120));
    assert_eq!((t.route(0, P6), t.route(1, P6)), ("none".into(), "none".into()));
    assert!(t.nodes.iter().all(|n| !n.e.table.contains_key(&pfx(P6))));
    t.own(2, P6, true);
    t.run(secs(2));
    assert_eq!(t.route(0, P6), "1 192");
}

#[test]
fn wireless() {
    let conf = WIRED.replace(" babel wired\n", " babel hello-interval 1000\n");
    let mut t = line(&conf);
    t.run(secs(60));
    assert_eq!(t.route(0, P6), "1 512");
    // The more gets lost, the higher the cost.
    t.loss = 30;
    t.run(secs(300));
    let m = t.nodes[0].e.neighbors.values().next().unwrap().cost;
    assert!((300..2000).contains(&m), "{m}");
    t.loss = 0;
    t.run(secs(60));
    assert_eq!(t.route(0, P6), "1 512");
}

#[test]
fn neighbors_go() {
    let mut t = line(WIRED);
    t.run(secs(20));
    t.dead.insert(2);
    t.run(secs(15));
    assert_eq!(t.route(0, P6), "unreachable");
    t.run(secs(120));
    assert_eq!((t.route(0, P6), t.nodes[1].e.neighbors.len()), ("none".into(), 1));
    t.dead.clear();
    t.run(secs(20));
    assert_eq!(t.route(0, P6), "1 192");
    // With goodbye: at once.
    t.nodes[2].e.stop();
    t.collect();
    t.dead.insert(2);
    t.run(Duration::from_millis(200));
    assert_eq!(t.route(0, P6), "unreachable");
    t.dead.clear();
    // It starts again under another number.
    t.nodes[2].e = Engine::new(VrfId::DEFAULT, Rng::new(77), t.now);
    t.nodes[2].joined.clear();
    t.conf(2, WIRED);
    t.own(2, P6, true);
    t.run(secs(10));
    assert_eq!(t.route(0, P6), "1 192");
    // The interface goes.
    t.change(1, 2, WIRED, |i| i.oper_up = false);
    t.run(Duration::from_millis(200));
    assert_eq!((t.route(0, P6), t.route(1, P6)), ("unreachable".into(), "unreachable".into()));
}

/// What a neighbor has taken back is not kept longer because it has gone in the meantime.
#[test]
fn a_goodbye_and_the_end() {
    let mut t = line(&WIRED.replace(" babel wired\n", " babel wired\n babel hello-interval 1000\n"));
    t.run(secs(20));
    t.nodes[2].e.stop();
    t.collect();
    t.dead.insert(2);
    // 3.5 times the interval of updates
    t.run(secs(55));
    assert_eq!((t.route(1, P6), t.nodes[1].e.neighbors.len()), ("unreachable".into(), 1));
    t.run(secs(2));
    assert_eq!(t.route(1, P6), "none");
}

/// The better way breaks, and the other one is not feasible: this needs a new number.
#[test]
fn starvation() {
    // 0 is behind 1 and 2; the source is 3. 0-1 1-3 are short, 0-2 is long.
    let mut t = Net::new();
    let slow = WIRED.replacen("eth2\n babel wired\n", "eth2\n babel wired\n babel rxcost 1000\n", 1);
    t.add(&[1, 2], &slow);
    t.add(&[1, 3], WIRED);
    t.add(&[2, 4], &slow.replace("eth2", "x").replacen("eth1\n babel wired\n", "eth1\n babel wired\n babel rxcost 1000\n", 1).replace("network x", "network eth2"));
    t.add(&[3, 4], WIRED);
    t.own(3, P6, true);
    t.run(secs(60));
    assert_eq!((t.route(0, P6), t.route(2, P6)), ("1 192".into(), "3 256".into()));
    t.log.clear();
    t.dead.insert(1);
    t.run(secs(20));
    assert_eq!(t.route(0, P6), "2 1256");
    assert!(t.sent(0, |m| matches!(m, Msg::SeqnoRequest { .. })) > 0);
    // Both ways again: the better one needs some time.
    t.dead.clear();
    t.run(secs(9));
    assert_eq!(t.route(0, P6), "2 1256");
    t.run(secs(60));
    assert_eq!(t.route(0, P6), "1 192");
    t.conf(0, &format!("{slow} babel smoothing-half-life 0\n"));
    t.dead.insert(1);
    t.run(secs(20));
    assert_eq!(t.route(0, P6), "2 1256");
}

#[test]
fn random_changes() {
    for seed in if SWITCH.get() { 1..2 } else { 0..8 } {
        let mut t = Net::new();
        t.rng = Rng::new(seed);
        t.loss = [0, 10][seed as usize % 2];
        let mut links: Vec<Vec<usize>> = (0..7).map(|n| vec![10 + n, 10 + (n + 1) % 7]).collect();
        for c in 0..3 {
            let (a, b) = (t.rng.range(0, 6) as usize, t.rng.range(0, 6) as usize);
            if a != b {
                links[a].push(30 + c);
                links[b].push(30 + c);
            }
        }
        for n in [0, 3, 5] {
            links[n].push(50);
        }
        for (n, l) in links.iter().enumerate() {
            t.add(l, WIRED);
            t.own(n, &format!("2001:db8:{n}::/48"), true);
            t.own(n, &format!("10.1.{n}.0/24"), true);
        }
        // The same from two.
        t.own(1, "2001:db8:ffff::/48", true);
        t.own(4, "2001:db8:ffff::/48", true);
        t.run(secs(20));
        for _ in 0..40 {
            let n = t.rng.range(0, 6) as usize;
            match t.rng.range(0, 3) {
                0 => {
                    let on = t.rng.range(0, 1) == 0;
                    t.own(n, &format!("2001:db8:{n}::/48"), on);
                }
                1 => {
                    let i = t.rng.range(1, links[n].len() as u64);
                    let cost = t.rng.range(1, 2000);
                    t.conf(n, &WIRED.replacen(&format!("eth{i}\n babel wired\n"), &format!("eth{i}\n babel wired\n babel rxcost {cost}\n"), 1));
                }
                _ => {
                    let i = t.rng.range(1, links[n].len() as u64) as u32;
                    t.change(n, i, WIRED, |i| i.oper_up = !i.oper_up);
                }
            }
            let pause = t.rng.range(0, 8000);
            t.run(Duration::from_millis(pause));
        }
        t.loss = 0;
        for n in 0..7 {
            t.conf(n, WIRED);
        }
        t.run(secs(400));
        for n in 0..7 {
            assert_eq!(routes(&t, n), shortest(&t, n), "seed {seed}, router {n}");
        }
    }
}

fn routes(t: &Net, n: usize) -> BTreeMap<Prefix, u32> {
    t.nodes[n].fib.iter().map(|(p, r)| (*p, r.metric)).collect()
}

/// By counting links.
fn shortest(t: &Net, start: usize) -> BTreeMap<Prefix, u32> {
    let up = |n: usize| t.nodes[n].links.iter().filter(move |l| t.nodes[n].ifaces.ifs[l.0].oper_up).map(|l| *l.1).collect::<BTreeSet<_>>();
    let mut dist = BTreeMap::from([(start, 0)]);
    let mut queue = VecDeque::from([start]);
    while let Some(n) = queue.pop_front() {
        for m in (0..t.nodes.len()).filter(|m| !up(n).is_disjoint(&up(*m))) {
            if !dist.contains_key(&m) {
                dist.insert(m, dist[&n] + 96);
                queue.push_back(m);
            }
        }
    }
    let mut out = BTreeMap::new();
    for (n, d) in dist {
        for (p, _) in t.nodes[n].e.table.iter().filter(|x| x.1.local.is_some()) {
            let x = out.entry(*p).or_insert(d);
            *x = d.min(*x);
        }
    }
    out.retain(|p, _| t.nodes[start].e.table.get(p).is_none_or(|d| d.local.is_none()));
    out
}

#[test]
fn split_horizon() {
    let mut t = line(WIRED);
    t.run(secs(30));
    let back = |t: &Net| t.log.iter().filter(|l| l.1 == 1 && l.2 == 2 && matches!(&l.4, Msg::Update(u) if u.prefix == Some(pfx(P6)) && u.metric != INFINITY)).count();
    assert_eq!(back(&t), 0);
    t.conf(1, &WIRED.replace(" babel wired\n", " babel wired\n no babel split-horizon\n"));
    t.run(secs(30));
    assert!(back(&t) > 0);
}

#[test]
fn filters() {
    let mut t = line(WIRED);
    t.run(secs(10));
    let list = "ipv6 prefix-list L seq 5 deny 2001:db8::/32\nipv6 prefix-list L seq 10 permit any\n";
    for (n, conf) in [
        (0, format!("{list}{WIRED} ipv6 distribute-list prefix L in\n")),
        (0, format!("{list}{WIRED} ipv6 distribute-list prefix L in eth1\n")),
        (1, format!("{list}{WIRED} ipv6 distribute-list prefix L out eth1\n")),
        (1, format!("{list}{WIRED} ipv6 distribute-list prefix L out\n")),
    ] {
        t.conf(n, &conf);
        t.run(secs(2));
        assert_eq!((t.route(0, P6), t.route(0, P4)), ("unreachable".into(), "1 192".into()), "{conf}");
        t.conf(n, WIRED);
        t.run(secs(4));
        assert_eq!(t.route(0, P6), "1 192", "{conf}");
    }
    t.conf(2, &WIRED.replace(" redistribute ipv6 static\n", ""));
    t.run(secs(1));
    assert_eq!((t.route(0, P6), t.route(0, P4)), ("unreachable".into(), "1 192".into()));
}

#[test]
fn round_trip_times() {
    let conf = WIRED.replace(" babel wired\n", " babel wired\n babel enable-timestamps\n");
    let mut t = line(&conf);
    t.delay.insert(1, Duration::from_millis(30));
    t.run(secs(120));
    let n = t.nodes[0].e.neighbors.values().next().unwrap();
    // 60 ms are 50 of the 110 between the limits, at a price of 150.
    // It takes some time until the average is there.
    assert!((54..=60).contains(&(n.rtt / 1000)), "{}", n.rtt);
    assert_eq!(n.cost as u32, 96 + 150 * (n.rtt - 10_000) / 110_000);
    assert_eq!(t.route(0, P6), format!("1 {}", n.cost + 96));
    assert!(t.nodes[1].e.neighbors.values().any(|n| n.rtt < 1000 && n.cost == 96));
}

#[test]
fn diversity() {
    let conf = |a: &str, b: &str| {
        WIRED
            .replacen("eth1\n babel wired\n", &format!("eth1\n babel wired\n babel channel {a}\n"), 1)
            .replacen("eth2\n babel wired\n", &format!("eth2\n babel wired\n babel channel {b}\n"), 1)
            + " babel diversity\n babel diversity-factor 128\n"
    };
    for (a, b, want) in [("1", "2", "1 144"), ("1", "1", "1 192"), ("1", "interfering", "1 192"), ("noninterfering", "2", "1 144")] {
        let mut t = line(&conf(a, b));
        t.run(secs(10));
        assert_eq!(t.route(0, P6), want, "{a} {b}");
        let c = t.nodes[0].e.table[&pfx(P6)].routes.values().next().unwrap().channels[0];
        assert_eq!(c, if b == "interfering" { 255 } else { b.parse().unwrap() });
    }
}

#[test]
fn messages() {
    let mut t = line(&WIRED.replace(" babel wired\n", " babel wired\n no babel split-horizon\n"));
    t.run(secs(10));
    let (src, now) = (ll(9, 1), t.now);
    let mut say = |src, m: &[Msg]| {
        let mut w = Writer::new(1400, src);
        m.iter().for_each(|m| w.add(m));
        let e = &mut t.nodes[0].e;
        w.finish().iter().for_each(|b| e.receive(src, 1, b, now));
        let mut all = vec![];
        for o in std::mem::take(&mut e.out) {
            if let Out::Send { src, data, .. } = o {
                all.extend(decode(&data, src).unwrap());
            }
        }
        all
    };
    let hello = Msg::Hello { unicast: false, seqno: 1, interval: 400, sent: None };
    // Nothing from strangers, from ourselves, or from other networks.
    let ask = Msg::AckRequest { nonce: 5, interval: 10 };
    assert_eq!(say(src, std::slice::from_ref(&ask)), []);
    assert_eq!(say("2001:db8::9".parse().unwrap(), &[hello.clone(), ask.clone()]), []);
    assert_eq!(say(ll(0, 1), &[hello.clone(), ask.clone()]), []);
    assert_eq!(say(src, &[hello, ask]), [Msg::Ack { nonce: 5 }]);
    // One route, one that does not exist, and all.
    let got = say(src, &[Msg::RouteRequest(Some(pfx(P6)))]);
    assert!(matches!(got[..], [Msg::Update(Update { metric: 192, .. })]), "{got:?}");
    let got = say(src, &[Msg::RouteRequest(Some(pfx("::/0")))]);
    assert!(matches!(got[..], [Msg::Update(Update { metric: INFINITY, .. })]), "{got:?}");
    assert_eq!(say(src, &[Msg::RouteRequest(None)]).len(), 2);
    // Not that often.
    assert_eq!(say(src, &[Msg::RouteRequest(None)]), []);
    // Requests for a number: what is there already is said, others are passed on once.
    let (id, seqno) = {
        let r = t.nodes[0].e.table[&pfx(P6)].routes.values().next().unwrap();
        (r.id, r.seqno)
    };
    let mut say = |m: Msg| {
        let mut w = Writer::new(1400, src);
        w.add(&m);
        t.nodes[0].e.receive(src, 1, &w.finish()[0], now);
        std::mem::take(&mut t.nodes[0].e.out).into_iter().filter_map(|o| if let Out::Send { src, to, data, .. } = o { Some((to, decode(&data, src).unwrap())) } else { None }).collect::<Vec<_>>()
    };
    let ask = |seqno, hops| Msg::SeqnoRequest { prefix: pfx(P6), seqno, hops, id };
    assert!(matches!(say(ask(seqno, 9))[0].1[..], [Msg::Update(_)]));
    assert_eq!(say(ask(seqno.wrapping_add(1), 1)), []);
    assert_eq!(say(ask(seqno.wrapping_add(1), 9)), [(Some(ll(1, 1)), vec![ask(seqno.wrapping_add(1), 8)])]);
    assert_eq!(say(ask(seqno.wrapping_add(1), 9)), []);
}

#[test]
fn nonsense() {
    let mut t = line(WIRED);
    t.run(secs(20));
    let mut w = Writer::new(1400, ll(1, 1));
    t.log.iter().filter(|l| l.1 == 1 && l.2 == 1).take(30).for_each(|l| w.add(&l.4));
    let good = w.finish();
    let mut rng = Rng::new(3);
    let now = t.now;
    for i in 0..2_000 {
        let mut b = good[i % good.len()].clone();
        for _ in 0..rng.range(1, 4) {
            let k = rng.range(4, b.len() as u64 - 1) as usize;
            b[k] = rng.u64() as u8;
        }
        t.nodes[0].e.receive(ll(1, 1), 1, &b, now);
        t.nodes[0].e.out.clear();
    }
}

#[test]
fn everything_again_with_new_engines() {
    SWITCH.set(true);
    let all: [fn(); 11] = [a_line, wireless, neighbors_go, starvation, random_changes, split_horizon, filters, round_trip_times, diversity, messages, nonsense];
    all.iter().for_each(|f| f());
}

/// While a new one begins, the old one only sends hellos, and the new one gets everything else
/// later. Or it does not get there, and the old one goes on.
#[test]
fn it_takes_long() {
    for conf in [WIRED.to_string(), WIRED.replace(" babel wired\n", " babel hello-interval 1000\n")] {
        for ms in [0, 1, 99, 101, 700, 2500, 5000, 13000] {
            for fails in [false, true] {
                let mut t = line(&conf);
                t.run(secs(70));
                let fibs = |t: &Net| t.nodes.iter().map(|n| n.fib.clone()).collect::<Vec<_>>();
                let costs = |t: &Net| t.nodes.iter().flat_map(|n| n.e.neighbors.values().map(|n| (n.cost, Engine::reach(n)))).collect::<Vec<_>>();
                let before = (fibs(&t), costs(&t));
                assert!(before.1.iter().all(|c| c.1 == 0xffff), "{:x?}", before.1);
                t.log.clear();
                let old = state(&t.nodes[1].e);
                t.busy.insert(1);
                t.run(Duration::from_millis(ms));
                t.busy.clear();
                if !fails {
                    let mut e = t.nodes[1].successor(&old);
                    e.go(t.now);
                    t.nodes[1].e = e;
                }
                for (n, i, src, data) in std::mem::take(&mut t.kept) {
                    t.nodes[n].e.receive(src, i, &data, t.now);
                }
                t.collect();
                for _ in 0..40 {
                    t.run(Duration::from_millis(500));
                    assert!((fibs(&t), costs(&t)) == before, "{ms} {fails} {:x?}", costs(&t));
                }
                // No more than one number is used twice, and none is left out.
                for link in [1, 2] {
                    let all: Vec<u16> = t.log.iter().filter(|l| (l.1, l.2) == (1, link)).filter_map(|l| if let Msg::Hello { seqno, .. } = l.4 { Some(seqno) } else { None }).collect();
                    let steps: Vec<u16> = all.windows(2).map(|w| w[1].wrapping_sub(w[0])).collect();
                    assert!(steps.iter().all(|s| *s <= 1) && steps.iter().filter(|s| **s == 0).count() <= 1, "{ms} {all:?}");
                }
                // They are told everything again, but nothing is taken back.
                assert_eq!(t.sent(1, |m| matches!(m, Msg::Update(u) if u.metric == INFINITY || u.prefix.is_none())), 0);
            }
        }
    }
}
