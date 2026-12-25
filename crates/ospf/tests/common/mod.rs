//! A network of routers in virtual time.
#![allow(dead_code)]

use filter::Filters;
use module_api::handover;
use ospf::conf::{compile, Conf, SCHEMA};
use ospf::engine::{all_dr, all_spf, Engine, NbrState, Out, T};
use ospf::handover::{Around, Import};
use rib_api::*;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::io::{self, Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;

/// The Unix time in milliseconds when that of the network is 0.
const WALL: i64 = 1_700_000_000_000;

/// A router whose engine has been written, and says nothing but hello.
struct Held {
    node: usize,
    written: Vec<u8>,
    /// If it has read everything already.
    next: Option<Engine>,
    until: u64,
    /// What it has not read yet.
    packets: Vec<(u32, IpAddr, IpAddr, Vec<u8>)>,
    links: Vec<InterfaceInfo>,
    redist: Vec<RedistributedRoute>,
}

#[derive(PartialEq, Eq)]
struct Flight {
    at: u64,
    n: u64,
    link: usize,
    from: (usize, u32),
    src: IpAddr,
    dst: IpAddr,
    pkt: Vec<u8>,
}
impl Ord for Flight {
    fn cmp(&self, o: &Self) -> std::cmp::Ordering {
        (o.at, o.n).cmp(&(self.at, self.n))
    }
}
impl PartialOrd for Flight {
    fn partial_cmp(&self, o: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(o))
    }
}

pub struct Node {
    pub name: String,
    pub e: Engine,
    pub conf: String,
    pub fib: BTreeMap<Prefix, RouteAttrs>,
    pub links: BTreeMap<u32, InterfaceInfo>,
    pub groups: BTreeSet<(u32, IpAddr)>,
    pub bfd: BTreeMap<IpAddr, bool>,
    pub labels: BTreeMap<u32, LabelAction>,
    pub traps: Vec<module_api::snmp::Trap>,
    /// What it lets others know, by level or area.
    pub teds: BTreeMap<u32, Option<ted_api::Topology>>,
    pub api: ospf::api::Server,
    /// Routes from before a restart.
    pub stale: BTreeSet<Prefix>,
}

#[derive(Default)]
pub struct Link {
    pub ends: Vec<(usize, u32)>,
    pub up: bool,
    /// Per mille.
    pub loss: u32,
}

pub struct Net {
    pub v3: bool,
    pub now: u64,
    pub nodes: Vec<Node>,
    pub links: Vec<Link>,
    flights: BinaryHeap<Flight>,
    n: u64,
    rng: igp::timer::Rng,
    pub sent: u64,
    /// Whether other engines take over again and again, as `handover.rs` wants it.
    pub replacing: bool,
    /// Whether that takes seconds sometimes, or fails.
    pub pausing: bool,
    held: Option<Held>,
    choice: igp::timer::Rng,
}

pub fn info(ifindex: u32, name: &str, addrs: &[&str]) -> InterfaceInfo {
    let addrs = addrs
        .iter()
        .map(|a| {
            let (x, l) = a.split_once('/').unwrap();
            let (addr, peer) = x.split_once('>').map_or((x, None), |(a, p)| (a, Some(p.parse().unwrap())));
            InterfaceAddr { addr: addr.parse().unwrap(), len: l.parse().unwrap(), peer }
        })
        .collect();
    InterfaceInfo {
        ifindex, name: name.into(), vrf: VrfId::DEFAULT, mtu: 1500, mac: vec![2, 0, 0, 0, 0, ifindex as u8], admin_up: true,
        oper_up: true, kind: String::new(), parent: 0, speed: Some(100_000), loopback: name == "lo", broadcast: true, pointopoint: false,
        multicast: true, addrs,
    }
}

pub fn compiled(v3: bool, conf: &str) -> Conf {
    let mut bad = vec![];
    let lines = module_api::config::parse(conf);
    let c = compile(v3, &SCHEMA.parse(conf), &Filters::parse(&lines).0.into(), &mut bad);
    assert!(bad.is_empty(), "{bad:?}");
    c.into_iter().next().expect("an instance")
}

impl Net {
    pub fn new(v3: bool) -> Net {
        Net { v3, now: 100_000_000, nodes: vec![], links: vec![], flights: BinaryHeap::new(), n: 0, rng: igp::timer::Rng::new(99), sent: 0, replacing: env!("CARGO_CRATE_NAME") == "handover", pausing: false, held: None, choice: igp::timer::Rng::new(7) }
    }

    pub fn router(&mut self, conf: &str) -> usize {
        let i = self.nodes.len();
        let mut e = Engine::new(self.v3, VrfId::DEFAULT, self.now, WALL, 1000 + i as u64);
        e.set_auto_rid(0x01010101 * (i as u32 + 1));
        self.nodes.push(Node {
            name: format!("r{}", i + 1), e, conf: String::new(), fib: BTreeMap::new(), links: BTreeMap::new(), groups: BTreeSet::new(), bfd: BTreeMap::new(), labels: BTreeMap::new(), traps: vec![], teds: BTreeMap::new(), api: Default::default(),
            stale: BTreeSet::new(),
        });
        self.configure(i, conf);
        i
    }

    pub fn configure(&mut self, i: usize, conf: &str) {
        self.nodes[i].conf = conf.into();
        self.nodes[i].e.now = self.now;
        self.nodes[i].e.configure(compiled(self.v3, conf));
    }

    pub fn iface(&mut self, i: usize, name: &str, addrs: &[&str]) -> u32 {
        let ifindex = self.nodes[i].links.len() as u32 + 1;
        let ll = format!("fe80::{}:{ifindex}/64", i + 1);
        let mut a = addrs.to_vec();
        if self.v3 {
            a.push(&ll);
        }
        self.set_info(i, info(ifindex, name, &a));
        ifindex
    }

    pub fn set_info(&mut self, i: usize, x: InterfaceInfo) {
        let n = &mut self.nodes[i];
        n.links.insert(x.ifindex, x.clone());
        n.e.now = self.now;
        match &mut self.held {
            Some(h) if h.node == i => h.links.push(x),
            _ => n.e.set_link(x),
        }
    }

    /// Connect interfaces, given as (router, name, address).
    pub fn link(&mut self, ends: &[(usize, &str, &str)]) -> usize {
        let e = ends.iter().map(|(i, n, a)| (*i, self.iface(*i, n, &[*a]))).collect();
        self.links.push(Link { ends: e, up: true, loss: 0 });
        self.links.len() - 1
    }

    /// Carrier for all ends, or, with `silent`, just no packets.
    pub fn set_up(&mut self, l: usize, up: bool, silent: bool) {
        self.links[l].up = up;
        if !silent {
            for (i, x) in self.links[l].ends.clone() {
                let mut info = self.nodes[i].links[&x].clone();
                info.oper_up = up;
                self.set_info(i, info);
            }
        }
    }

    pub fn redist(&mut self, i: usize, proto: Proto, p: &str, nh: Option<&str>) {
        let g = nh.map_or(NextHopGroup::new(vec![NextHop::blackhole()], false), |n| NextHopGroup::gateway(n.parse().unwrap()));
        self.redistribute(i, RedistributedRoute { prefix: p.parse().unwrap(), proto, route: Some(RouteAttrs::new(g, 1)) });
    }
    pub fn unredist(&mut self, i: usize, proto: Proto, p: &str) {
        self.redistribute(i, RedistributedRoute { prefix: p.parse().unwrap(), proto, route: None });
    }
    fn redistribute(&mut self, i: usize, r: RedistributedRoute) {
        match &mut self.held {
            Some(h) if h.node == i => h.redist.push(r),
            _ => self.nodes[i].e.redistributed(vec![r]),
        }
    }

    /// The process ends and another takes its place after `away`. Routes stay.
    pub fn restart(&mut self, i: usize, planned: bool, away: u64) {
        let now = self.now;
        let old = &mut self.nodes[i].e;
        old.now = now;
        let conf = old.conf.clone();
        let (auto, period) = (old.auto_rid, conf.gr.restart.unwrap());
        if planned {
            old.prepare_restart();
            old.stop();
            self.collect(i);
        }
        let mut e = Engine::new(self.v3, VrfId::DEFAULT, now, WALL, now);
        std::mem::swap(&mut self.nodes[i].e, &mut e);
        self.nodes[i].groups.clear();
        self.run(away);
        self.nodes[i].stale = self.nodes[i].fib.keys().copied().collect();
        let n = &mut self.nodes[i];
        n.e.now = self.now;
        n.e.set_auto_rid(auto);
        n.e.enter_restart(period, period as u64 * 1000 - if planned { away } else { 0 }, if planned { 1 } else { 0 });
        n.e.timers.set(ospf::engine::T::Sweep, self.now + period as u64 * 1000 + 60_000);
        n.e.configure(conf);
        for l in n.links.values().cloned().collect::<Vec<_>>() {
            n.e.set_link(l);
        }
        for (p, m) in e.redist {
            for (proto, a) in m {
                n.e.redistributed(vec![RedistributedRoute { prefix: p, proto, route: Some(a) }]);
            }
        }
    }

    /// All that can be done now, as it is before an engine is written.
    pub fn settle(&mut self, i: usize) {
        while self.nodes[i].e.deadline().is_some_and(|d| d <= self.now) {
            self.nodes[i].e.tick(self.now);
            self.collect(i);
        }
        self.nodes[i].e.now = self.now;
    }

    /// An engine that knows what this one has written, and `more` of other protocols.
    fn successor(&mut self, i: usize, written: &[u8], more: &[RedistributedRoute]) -> Engine {
        let (n, seed) = (&self.nodes[i], self.choice.u32() as u64);
        let mut redist: Vec<_> = n.e.redist.iter().flat_map(|(p, m)| m.iter().map(|(x, a)| RedistributedRoute { prefix: *p, proto: *x, route: Some(a.clone()) })).collect();
        redist.extend_from_slice(more);
        let around = Around { links: n.links.clone(), auto_rid: n.e.auto_rid, now: self.now, wall: WALL, seed, redist };
        read(written).unwrap().engine(n.e.conf.clone(), around).unwrap()
    }

    /// Another engine takes the place of this one, as in an upgrade. Nobody may notice.
    pub fn replace(&mut self, i: usize) {
        self.settle(i);
        let first = write(&self.nodes[i].e).unwrap();
        let mut e = self.successor(i, &first, &[]);
        let n = &mut self.nodes[i];
        // It calculates at once what the old one would have calculated soon. Our own links count
        // as they are, even if the LSA about them has to wait.
        let settled = !n.e.timers.active(T::Spf) && n.e.pending.is_empty();
        let mut bfd: BTreeSet<IpAddr> = BTreeSet::new();
        for o in std::mem::take(&mut e.out) {
            match o {
                Out::Bfd { peer, conf: Some(_), .. } => drop(bfd.insert(peer)),
                Out::Routes(_) | Out::Labels(_) | Out::Api(_) if !settled => e.out.push(o),
                o => panic!("r{}: {o:?}", i + 1),
            }
        }
        assert_eq!(bfd, n.bfd.iter().filter(|x| *x.1).map(|x| *x.0).collect());
        if settled {
            e.tick(self.now);
            assert!(e.out.is_empty(), "r{}: {:?}", i + 1, e.out);
            compare(&first, &write(&e).unwrap());
        }
        self.take_over(i, e);
        self.nodes[i].e.tick(self.now);
        self.collect(i);
    }

    pub fn take_over(&mut self, i: usize, mut e: Engine) {
        e.set_ted_wanted(self.nodes[i].e.ted_wanted);
        self.nodes[i].e = e;
        self.collect(i);
    }

    /// The same, but it takes that long. In the meantime the old one only says hello.
    pub fn hold(&mut self, i: usize, ms: u64) {
        self.settle(i);
        let written = write(&self.nodes[i].e).unwrap();
        let next = self.choice.u32().is_multiple_of(2).then(|| self.successor(i, &written, &[]));
        self.held = Some(Held { node: i, written, next, until: self.now + ms, packets: vec![], links: vec![], redist: vec![] });
    }

    /// The new one goes on, or the old one after all.
    pub fn go(&mut self, ok: bool) {
        let mut h = self.held.take().unwrap();
        let i = h.node;
        if ok {
            let e = h.next.take().unwrap_or_else(|| {
                h.links.clear();
                self.successor(i, &h.written, &std::mem::take(&mut h.redist))
            });
            self.take_over(i, e);
        }
        let e = &mut self.nodes[i].e;
        e.now = self.now;
        h.links.into_iter().for_each(|l| e.set_link(l));
        e.redistributed(h.redist);
        h.packets.iter().for_each(|(x, src, dst, p)| e.rx(*x, *src, *dst, p));
    }

    fn collect(&mut self, i: usize) {
        for o in std::mem::take(&mut self.nodes[i].e.out) {
            match o {
                Out::Send { ifindex, src, dst, pkt } => {
                    self.sent += 1;
                    let Some(l) = self.links.iter().position(|l| l.ends.contains(&(i, ifindex))) else { continue };
                    if !self.links[l].up || self.rng.u32() % 1000 < self.links[l].loss {
                        continue;
                    }
                    self.n += 1;
                    self.flights.push(Flight { at: self.now + 1, n: self.n, link: l, from: (i, ifindex), src: src.unwrap(), dst, pkt });
                }
                Out::Member { ifindex, group, on } => {
                    if on {
                        self.nodes[i].groups.insert((ifindex, group));
                    } else {
                        self.nodes[i].groups.remove(&(ifindex, group));
                    }
                }
                Out::Routes(b) => {
                    for op in b.ops() {
                        self.nodes[i].stale.remove(&op.prefix);
                        match op.attrs {
                            Some(a) => drop(self.nodes[i].fib.insert(op.prefix, b.all_attrs()[a.index()].clone())),
                            None => assert!(self.nodes[i].fib.remove(&op.prefix).is_some(), "withdrawn twice: {}", op.prefix),
                        }
                    }
                }
                Out::Bfd { peer, conf, .. } => drop(self.nodes[i].bfd.insert(peer, conf.is_some())),
                Out::Reserve(a, n) => self.nodes[i].e.sr_reserved(a, n),
                Out::Release(..) => {}
                Out::Ted(a, t) => drop(self.nodes[i].teds.insert(a, t)),
                Out::Api(e) => self.nodes[i].api.event(e),
                Out::Trap(t) => self.nodes[i].traps.push(t),
                Out::Labels(v) => {
                    for (l, a) in v {
                        match a {
                            Some(a) => drop(self.nodes[i].labels.insert(l, a)),
                            None => assert!(self.nodes[i].labels.remove(&l).is_some(), "label {l} withdrawn twice"),
                        }
                    }
                }
                Out::Sweep => {
                    let n = &mut self.nodes[i];
                    std::mem::take(&mut n.stale).iter().for_each(|p| drop(n.fib.remove(p)));
                }
            }
        }
    }

    /// The way of a packet with this label from a router: `2 3 pop` or `2 3/16003 lost`.
    pub fn trace(&self, i: usize, label: u32) -> String {
        let (mut i, mut stack, mut out) = (i, vec![label], vec![]);
        for _ in 0..20 {
            let Some(top) = stack.pop() else {
                out.push("ip".to_string());
                break;
            };
            match self.nodes[i].labels.get(&top) {
                None => {
                    out.push(format!("lost {top}"));
                    break;
                }
                Some(LabelAction::PopToVrf(_)) => {}
                Some(LabelAction::Forward(g)) => {
                    let h = g.nexthops()[0];
                    if let Encap::Mpls(l) = h.encap {
                        stack.extend(l.as_slice().iter().rev());
                    }
                    let l = self.links.iter().find(|l| l.ends.contains(&(i, h.ifindex))).unwrap();
                    let has = |n: usize, x: &u32| self.nodes[n].links[x].addrs.iter().any(|a| Some(a.addr) == h.gateway);
                    i = l.ends.iter().find(|(n, x)| has(*n, x)).unwrap().0;
                    out.push((i + 1).to_string());
                }
            }
        }
        out.join(" ")
    }

    pub fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        loop {
            for i in 0..self.nodes.len() {
                if let Some(h) = self.held.as_ref().filter(|h| h.node == i) {
                    if !self.pausing || h.until > self.now {
                        self.nodes[i].e.greet(self.now);
                        self.collect(i);
                        continue;
                    }
                    let ok = self.choice.u32().is_multiple_of(2);
                    self.go(ok);
                }
                if self.nodes[i].e.deadline().is_some_and(|d| d <= self.now) {
                    self.nodes[i].e.tick(self.now);
                }
                self.collect(i);
                // Less often where it takes longer.
                if self.replacing && (self.choice.u32() as usize).is_multiple_of(3 * self.nodes.len().pow(2)) && !self.nodes[i].e.is_prepared() {
                    self.replace(i);
                    if self.pausing && self.held.is_none() && self.choice.u32().is_multiple_of(100) {
                        let ms = self.choice.u32() as u64 % 20_000;
                        self.hold(i, ms);
                    }
                }
            }
            let held = self.held.as_ref().map(|h| (h.node, h.until));
            let next = |(i, n): (usize, &Node)| match held {
                Some((h, until)) if h == i => [n.e.next_hello().map(|x| x.1), self.pausing.then_some(until)].into_iter().flatten().min(),
                _ => n.e.deadline(),
            };
            let t = self.flights.peek().map(|f| f.at).into_iter().chain(self.nodes.iter().enumerate().filter_map(next)).min().unwrap_or(end + 1);
            if t > end {
                self.now = end;
                return;
            }
            self.now = self.now.max(t);
            while self.flights.peek().is_some_and(|f| f.at <= self.now) {
                let f = self.flights.pop().unwrap();
                if self.links[f.link].up {
                    self.deliver(f);
                }
            }
        }
    }

    fn deliver(&mut self, f: Flight) {
        let multicast = f.dst == all_spf(self.v3) || f.dst == all_dr(self.v3);
        for (i, x) in self.links[f.link].ends.clone() {
            if (i, x) == f.from {
                continue;
            }
            let n = &mut self.nodes[i];
            let mine = n.links[&x].addrs.iter().any(|a| a.addr == f.dst);
            if if multicast { n.groups.contains(&(x, f.dst)) } else { mine } {
                if let Some(h) = self.held.as_mut().filter(|h| h.node == i) {
                    h.packets.push((x, f.src, f.dst, f.pkt.clone()));
                    continue;
                }
                n.e.now = self.now;
                n.e.rx(x, f.src, f.dst, &f.pkt);
                self.collect(i);
            } else if !multicast {
                // Routed onwards, as packets of virtual links are.
                self.forward(i, &f);
            }
        }
    }

    fn forward(&mut self, i: usize, f: &Flight) {
        if self.links[f.link].ends.len() > 2 && !self.links[f.link].ends.iter().all(|e| !self.nodes[e.0].links[&e.1].addrs.iter().any(|a| a.addr == f.dst)) {
            return;
        }
        let Some((_, a)) = lookup(&self.nodes[i].fib, f.dst) else { return };
        let ifindex = a.group.nexthops()[0].ifindex;
        let Some(l) = self.links.iter().position(|l| l.ends.contains(&(i, ifindex))) else { return };
        if l != f.link {
            self.n += 1;
            self.flights.push(Flight { at: self.now + 1, n: self.n, link: l, from: (i, ifindex), src: f.src, dst: f.dst, pkt: f.pkt.clone() });
        }
    }

    pub fn state(&self, i: usize) -> Vec<(u32, NbrState)> {
        self.nodes[i].e.ifs.values().flat_map(|f| f.nbrs.values().map(|n| (n.rid, n.state))).collect()
    }

    /// Follow all next hops from router `i` to an address. Returns the routers
    /// that deliver it; panics on loops and black holes.
    pub fn deliver_to(&self, i: usize, dst: &str) -> BTreeSet<usize> {
        let dst: IpAddr = dst.parse().unwrap();
        let mut out = BTreeSet::new();
        self.walk(i, dst, &mut vec![], &mut out);
        out
    }

    fn walk(&self, i: usize, dst: IpAddr, seen: &mut Vec<usize>, out: &mut BTreeSet<usize>) {
        assert!(!seen.contains(&i), "loop to {dst} at r{}: {seen:?}", i + 1);
        let n = &self.nodes[i];
        if n.links.values().any(|l| l.oper_up && l.addrs.iter().any(|a| a.addr == dst)) {
            out.insert(i);
            return;
        }
        let Some((p, a)) = lookup(&n.fib, dst) else { panic!("no route to {dst} at r{} via {seen:?}: {:?}", i + 1, n.fib.keys().map(|p| p.to_string()).collect::<Vec<_>>()) };
        seen.push(i);
        for h in a.group.nexthops().iter().filter(|h| !h.backup) {
            let l = self.links.iter().find(|l| l.ends.contains(&(i, h.ifindex))).unwrap_or_else(|| panic!("{p} at r{} has no link: {h:?}", i + 1));
            let to = h.gateway.unwrap_or(dst);
            let next = l.ends.iter().find(|e| self.nodes[e.0].links[&e.1].addrs.iter().any(|a| a.addr == to));
            let next = next.unwrap_or_else(|| panic!("r{}: gateway {to} for {p} is not on the link", i + 1));
            self.walk(next.0, dst, seen, out);
        }
        seen.pop();
    }

    pub fn metric(&self, i: usize, p: &str) -> Option<u32> {
        self.nodes[i].fib.get(&p.parse().unwrap()).map(|a| a.metric)
    }

    fn area_db(&self, i: usize, area: u32) -> Vec<(ospf::lsa::LsaKey, i32, u16)> {
        let db = &self.nodes[i].e.areas[&area].db;
        db.0.iter().filter(|(_, l)| !l.max_aged(self.now)).map(|(k, l)| (*k, l.hdr().seq(), l.hdr().cksum())).collect()
    }

    /// Routers on a link must have the same database for its area.
    pub fn check_sync(&self) {
        for l in self.links.iter().filter(|l| l.up) {
            let area = |e: &(usize, u32)| self.nodes[e.0].e.ifs.values().find(|f| f.ifindex == e.1).map(|f| f.area);
            for w in l.ends.windows(2) {
                let (Some(a), Some(b)) = (area(&w[0]), area(&w[1])) else { continue };
                assert_eq!(a, b);
                let (x, y) = (self.area_db(w[0].0, a), self.area_db(w[1].0, a));
                assert!(x == y, "area {a}: r{} and r{} differ\n{x:x?}\n{y:x?}", w[0].0 + 1, w[1].0 + 1);
            }
        }
    }
}

/// `f` writes, `g` reads. A connection keeps something, so there is mostly no need for a thread.
fn connected<T, U>(large: bool, f: impl FnOnce(UnixStream) -> io::Result<T> + Send, g: impl FnOnce(UnixStream) -> io::Result<U>) -> io::Result<U>
where
    T: Send,
{
    let (a, b) = UnixStream::pair()?;
    std::thread::scope(|s| {
        let t = if large { Err(s.spawn(move || f(a).map(drop))) } else { Ok(f(a).map(drop)) };
        let r = g(b);
        t.unwrap_or_else(|t| t.join().unwrap()).and(r)
    })
}

/// All that an engine gives to its successor.
pub fn write(e: &Engine) -> io::Result<Vec<u8>> {
    let lsas = e.as_db.len() + e.areas.values().map(|a| a.db.len()).sum::<usize>();
    let f = |a| {
        let mut o = handover::Out::new(a, 1)?;
        e.export(&mut o)?;
        o.finish()
    };
    connected(lsas > 200, f, |mut b| {
        let mut all = vec![];
        b.read_to_end(&mut all).map(|_| all)
    })
}

pub fn records(all: &[u8]) -> io::Result<Vec<handover::Record>> {
    connected(all.len() > 100_000, |mut a| a.write_all(all), |b| {
        let mut i = handover::In::new(b)?;
        std::iter::from_fn(|| i.next().transpose()).collect()
    })
}

pub fn read(all: &[u8]) -> io::Result<Import> {
    let r = records(all)?;
    let mut i = Import::new(&r[0])?;
    for r in &r[1..] {
        assert!(i.read(r)?, "{}", r.kind());
    }
    Ok(i)
}

fn compare(a: &[u8], b: &[u8]) {
    if a != b {
        let all = |x| records(x).unwrap().iter().map(|r| format!("{} {}", r.kind(), r.get::<serde_json::Value>().map_or_else(|e| e.to_string(), |v| v.to_string()))).collect::<Vec<_>>();
        for (x, y) in all(a).iter().zip(&all(b)) {
            assert_eq!(x, y);
        }
        panic!("{} and {} bytes", a.len(), b.len());
    }
}

pub fn lookup(t: &BTreeMap<Prefix, RouteAttrs>, a: IpAddr) -> Option<(Prefix, &RouteAttrs)> {
    let max = if a.is_ipv4() { 32 } else { 128 };
    (0..=max).rev().find_map(|n| t.get_key_value(&Prefix::new(a, n))).map(|(p, a)| (*p, a))
}
