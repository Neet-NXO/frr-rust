//! A network of routers in virtual time.
//!
//! `handover.rs` has all tests once more. In these the engines are replaced all the time, each
//! by another one that has got everything from it in the way in which one process gives it to
//! the next. The old one goes on for a while as the `twin` of the new one: from the same input
//! both have to make the same at the same time.
#![allow(dead_code)]

use filter::Filters;
use isis::conf::{compile, SCHEMA};
use isis::engine::{Engine, Out};
use ldp_api::RemoteLabels;
use module_api::handover::{In, Out as Successor};
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};

#[derive(PartialEq, Eq)]
struct Flight {
    at: u64,
    n: u64,
    link: usize,
    from: (usize, u32),
    pdu: Vec<u8>,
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

/// An engine that others have to do without for a while.
struct Pause {
    until: u64,
    /// The one that is about to take its place; `None` if that has failed.
    new: Option<Engine>,
    waiting: Vec<(u32, [u8; 6], Vec<u8>)>,
}

pub struct Node {
    twin: Option<Engine>,
    /// Steps until it is replaced again.
    countdown: u32,
    pause: Option<Pause>,
    pub traps: Vec<module_api::snmp::Trap>,
    /// What it lets others know, by level or area.
    pub teds: BTreeMap<u8, Option<ted_api::Topology>>,
    pub e: Engine,
    pub fib: BTreeMap<Prefix, RouteAttrs>,
    pub labels: BTreeMap<u32, LabelAction>,
    pub sids: BTreeMap<std::net::Ipv6Addr, SidAction>,
    pub links: BTreeMap<u32, InterfaceInfo>,
    pub bfd: BTreeSet<IpAddr>,
}

pub struct Link {
    pub ends: Vec<(usize, u32)>,
    pub up: bool,
    /// Per mille.
    pub loss: u32,
}

pub struct Net {
    pub now: u64,
    pub nodes: Vec<Node>,
    pub links: Vec<Link>,
    flights: BinaryHeap<Flight>,
    n: u64,
    pub rng: igp::timer::Rng,
    pub sent: u64,
    chance: igp::timer::Rng,
    /// How often an engine was replaced, and what the last one has handed over.
    pub replaced: u32,
    pub bytes: usize,
}

thread_local! {
    /// How often any engine of a test was replaced.
    static REPLACED: Cell<u32> = const { Cell::new(0) };
}

/// Everything that an engine hands over.
pub fn export(e: &Engine) -> Vec<u8> {
    let (a, mut b) = UnixStream::pair().unwrap();
    let t = std::thread::spawn(move || {
        let mut v = vec![];
        b.read_to_end(&mut v).unwrap();
        v
    });
    let mut out = Successor::new(a, 1).unwrap();
    e.export(&mut out).unwrap();
    drop(out.finish().unwrap());
    t.join().unwrap()
}

/// An engine that knows what the old one does from elsewhere, and the rest from `bytes`.
pub fn adopt(old: &Engine, bytes: &[u8], now: u64) -> std::io::Result<Engine> {
    let mut e = Engine::new(old.vrf, now, old.wall, now);
    e.set_hostname(&old.hostname);
    e.set_router_id(old.rid);
    old.links.values().for_each(|l| e.set_link(l.clone()));
    (e.conf, e.redist, e.srv6.locators) = (old.conf.clone(), old.redist.clone(), old.srv6.locators.clone());
    e.srv6.pool = Arc::new(Mutex::new(old.srv6.pool.lock().unwrap().clone()));
    let (mut a, b) = UnixStream::pair().unwrap();
    let bytes = bytes.to_vec();
    let t = std::thread::spawn(move || drop(a.write_all(&bytes)));
    let mut from = In::new(b)?;
    let mut read = || -> std::io::Result<()> {
        while let Some(r) = from.next()? {
            e.adopt(&r)?;
        }
        Ok(())
    };
    let r = read();
    drop(from);
    t.join().unwrap();
    r?;
    e.derive(now);
    Ok(e)
}

/// What users see of it.
fn looks(e: &mut Engine) -> Vec<String> {
    let all = [
        "summary", "summary json", "interface detail", "interface detail json", "neighbor detail", "neighbor detail json", "hostname", "spf-delay-ietf", "mpls ldp-sync",
        "database detail", "database detail json", "segment-routing node", "segment-routing node algorithm", "mpls-te router", "mpls-te interface",
        "mpls-te database", "mpls-te database json", "flooding", "segment-routing srv6 node", "flex-algo", "fast-reroute summary", "topology", "topology algorithm 128", "route", "route json",
        "route prefix-sid", "route backup", "route algorithm 128",
    ];
    let show = |w: &str| isis::show::show(&[e], &w.split(' ').collect::<Vec<_>>()).unwrap_or_else(|| panic!("no command {w}"));
    let mut out: Vec<String> = all.iter().map(|w| format!("{w}: {}", show(w))).collect();
    let now = e.now;
    out.push(format!("{:?}", igp::mib::dump(&isis::mib::mib(|e: &mut Engine| Some(&*e)), e, now)));
    out
}

pub fn assert_same(a: &[u8], b: &[u8]) {
    if a != b {
        let at = a.iter().zip(b).take_while(|(a, b)| a == b).count();
        let part = |v: &[u8]| String::from_utf8_lossy(&v[at.saturating_sub(200)..(at + 100).min(v.len())]).into_owned();
        panic!("not the same from byte {at} of {} and {} on:\n{}\n{}", a.len(), b.len(), part(a), part(b));
    }
}

impl Drop for Net {
    fn drop(&mut self) {
        if self.replaced > 0 {
            println!("{} engines replaced, {} so far", self.replaced, REPLACED.get());
        }
    }
}

impl Net {
    pub fn new() -> Net {
        Net { now: 100_000_000, nodes: vec![], links: vec![], flights: BinaryHeap::new(), n: 0, rng: igp::timer::Rng::new(99), sent: 0, chance: igp::timer::Rng::new(7), replaced: 0, bytes: 0 }
    }

    pub fn router(&mut self, conf: &str) -> usize {
        let i = self.nodes.len();
        let mut e = Engine::new(VrfId::DEFAULT, self.now, 1_700_000_000_000, 1000 + i as u64);
        e.set_hostname(&format!("r{}", i + 1));
        e.set_router_id(Some((0x01010101 * (i as u32 + 1)).into()));
        self.nodes.push(Node { e, fib: BTreeMap::new(), labels: BTreeMap::new(), sids: BTreeMap::new(), links: BTreeMap::new(), bfd: BTreeSet::new(), traps: vec![], teds: BTreeMap::new(), twin: None, countdown: 1, pause: None });
        self.configure(i, conf);
        i
    }

    /// Another process takes the place of this router.
    pub fn replace(&mut self, i: usize, conf: &str) {
        let mut e = Engine::new(VrfId::DEFAULT, self.now, 1_700_000_000_000, self.now);
        e.set_hostname(&format!("r{}", i + 1));
        let n = &mut self.nodes[i];
        n.links.values().for_each(|l| e.set_link(l.clone()));
        n.e = e;
        n.fib.clear();
        self.configure(i, conf);
    }

    pub fn configure(&mut self, i: usize, conf: &str) {
        let mut bad = vec![];
        let lines = module_api::config::parse(conf);
        let fabric = conf.contains("openfabric");
        let c = compile(fabric, &SCHEMA.parse(conf), &Filters::parse(&lines).0.into(), &mut bad);
        assert!(bad.is_empty(), "{bad:?}");
        self.nodes[i].e.now = self.now;
        self.nodes[i].e.configure(c.into_iter().next().expect("an instance"));
    }

    pub fn iface(&mut self, i: usize, name: &str, addrs: &[&str]) -> u32 {
        let ifindex = self.nodes[i].links.len() as u32 + 1;
        let ll = format!("fe80::{}:{ifindex}/64", i + 1);
        let addrs = addrs
            .iter()
            .copied()
            .chain((name != "lo").then_some(&ll[..]))
            .map(|a| {
                let (x, l) = a.split_once('/').unwrap();
                InterfaceAddr { addr: x.parse().unwrap(), len: l.parse().unwrap(), peer: None }
            })
            .collect();
        let info = InterfaceInfo {
            ifindex, name: name.into(), vrf: VrfId::DEFAULT, mtu: 1500, mac: vec![2, 0, 0, 0, i as u8, ifindex as u8], admin_up: true,
            oper_up: true, kind: String::new(), parent: 0, speed: None, loopback: name == "lo", broadcast: true, pointopoint: false,
            multicast: true, addrs,
        };
        self.set_info(i, info);
        ifindex
    }

    pub fn set_info(&mut self, i: usize, x: InterfaceInfo) {
        let n = &mut self.nodes[i];
        n.links.insert(x.ifindex, x.clone());
        n.e.now = self.now;
        n.e.set_link(x);
    }

    /// Connect interfaces, given as (router, name, addresses).
    pub fn link(&mut self, ends: &[(usize, &str, &[&str])]) -> usize {
        let e = ends.iter().map(|(i, n, a)| (*i, self.iface(*i, n, a))).collect();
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

    pub fn redist(&mut self, i: usize, proto: Proto, p: &str, on: bool) {
        let g = NextHopGroup::new(vec![NextHop::blackhole()], false);
        let r = RedistributedRoute { prefix: p.parse().unwrap(), proto, route: on.then(|| RouteAttrs::new(g, 1)) };
        self.nodes[i].e.redistributed(vec![r]);
    }

    /// Another engine goes on in the place of this one, with everything that it has.
    pub fn hand_over(&mut self, i: usize) {
        self.collect(i);
        self.nodes[i].twin = None;
        self.nodes[i].e.tick(self.now);
        self.collect(i);
        let (now, seed) = (self.now, self.chance.u64());
        let old = &mut self.nodes[i].e;
        let bytes = export(old);
        let mut new = adopt(old, &bytes, now).unwrap();
        assert!(new.out.is_empty(), "{:?}", new.out);
        assert_same(&bytes, &export(&new));
        // Work that is due will be done at once by the new one, so the old one has to do it too.
        old.derive(now);
        if self.replaced & 15 == 0 {
            for (a, b) in looks(old).into_iter().zip(looks(&mut new)) {
                assert_eq!(a, b);
            }
        }
        for e in [&mut *old, &mut new] {
            e.go(now);
            e.rng = igp::timer::Rng::new(seed);
        }
        if old.ted_wanted {
            [&mut *old, &mut new].into_iter().for_each(|e| e.set_ted_wanted(true));
        }
        self.nodes[i].twin = Some(std::mem::replace(old, new));
        self.replaced += 1;
        self.bytes = bytes.len();
    }

    /// The same, but until the new one goes on the others hear nothing but hellos. `works`:
    /// otherwise the new one fails, and the old one has to go on after all.
    pub fn hand_over_slowly(&mut self, i: usize, pause: u64, works: bool) {
        self.collect(i);
        self.nodes[i].twin = None;
        self.nodes[i].e.tick(self.now);
        self.collect(i);
        let n = &mut self.nodes[i];
        let bytes = export(&n.e);
        let new = adopt(&n.e, if works { &bytes } else { &bytes[..bytes.len() / 2] }, self.now);
        assert_eq!(new.is_ok(), works);
        self.replaced += works as u32;
        n.pause = Some(Pause { until: self.now + pause, new: new.ok(), waiting: vec![] });
    }

    fn end_pause(&mut self, i: usize) {
        let now = self.now;
        let n = &mut self.nodes[i];
        let Some(p) = n.pause.take_if(|p| p.until <= now) else { return };
        if let Some(mut new) = p.new {
            new.go(now);
            new.set_ted_wanted(n.e.ted_wanted);
            n.e = new;
        }
        n.e.now = now;
        p.waiting.iter().for_each(|(x, src, pdu)| n.e.rx(*x, *src, pdu));
        n.e.tick(now);
    }

    /// When it has something to do.
    fn due(&self, i: usize) -> Option<u64> {
        let n = &self.nodes[i];
        match &n.pause {
            Some(p) => Some(n.e.overlap_deadline().map_or(p.until, |t| t.min(p.until))),
            None => n.e.deadline(),
        }
    }

    fn step(&mut self, i: usize) {
        let now = self.now;
        if self.due(i).is_some_and(|d| d <= now) {
            let n = &mut self.nodes[i];
            if n.pause.is_some() {
                n.e.overlap(now);
                self.end_pause(i);
            } else {
                if let Some(t) = &mut n.twin {
                    assert_eq!(t.deadline(), n.e.deadline());
                    t.tick(now);
                }
                n.e.tick(now);
            }
        }
        self.collect(i);
        if !module_path!().starts_with("handover::") || self.nodes[i].pause.is_some() {
            return;
        }
        let n = &mut self.nodes[i];
        n.countdown -= 1;
        if n.countdown == 0 {
            // Sometimes at every step, sometimes long after; and not for ever that often.
            let so_far = REPLACED.replace(REPLACED.get() + 1);
            n.countdown = (1 << (self.chance.u32() % 6)) * (1 + so_far / 30);
            self.hand_over(i);
            self.collect(i);
        }
    }

    fn collect(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        if let Some(t) = &mut n.twin {
            assert_eq!(std::mem::take(&mut t.out), n.e.out, "r{} at {}", i + 1, self.now);
        }
        for o in std::mem::take(&mut n.e.out) {
            match o {
                Out::Send { ifindex, pdu, .. } => {
                    self.sent += 1;
                    assert!(pdu.len() <= 1497);
                    let Some(l) = self.links.iter().position(|l| l.ends.contains(&(i, ifindex))) else { continue };
                    if !self.links[l].up || self.rng.u32() % 1000 < self.links[l].loss {
                        continue;
                    }
                    self.n += 1;
                    self.flights.push(Flight { at: self.now + 1, n: self.n, link: l, from: (i, ifindex), pdu });
                }
                Out::Routes(b) => {
                    for op in b.ops() {
                        match op.attrs {
                            Some(a) => drop(self.nodes[i].fib.insert(op.prefix, b.all_attrs()[a.index()].clone())),
                            None => assert!(self.nodes[i].fib.remove(&op.prefix).is_some(), "withdrawn twice: {}", op.prefix),
                        }
                    }
                }
                Out::Reserve(a, n) => {
                    let x = &mut self.nodes[i];
                    [Some(&mut x.e), x.twin.as_mut()].into_iter().flatten().for_each(|e| e.sr_reserved(a, n));
                }
                Out::Release(..) => {}
                Out::Sids(s) => self.nodes[i].sids = s,
                Out::Remote(want) => {
                    // Labels as in the tests of FRR.
                    for (pq, p) in want {
                        let hops = self.nodes[i].e.circuits.values().flat_map(|c| c.adjs.values()).flat_map(|a| a.says.addrs4.iter().map(|x| IpAddr::V4(*x)).chain(a.says.addrs6.iter().map(|x| IpAddr::V6(*x))));
                        let r = RemoteLabels { label: 50000 + 100 * pq.octets()[3] as u32, hops: hops.map(|a| (a, 3)).collect() };
                        let x = &mut self.nodes[i];
                        [Some(&mut x.e), x.twin.as_mut()].into_iter().flatten().for_each(|e| e.remote_labels((pq, p), Some(r.clone())));
                    }
                }
                Out::Ted(a, t) => drop(self.nodes[i].teds.insert(a, t)),
                Out::Trap(t) => self.nodes[i].traps.push(t),
                Out::Labels(v) => {
                    for (l, a) in v {
                        match a {
                            Some(a) => drop(self.nodes[i].labels.insert(l, a)),
                            None => assert!(self.nodes[i].labels.remove(&l).is_some(), "label {l} withdrawn twice"),
                        }
                    }
                }
                Out::Bfd { peer, conf, .. } => {
                    if conf.is_some() {
                        self.nodes[i].bfd.insert(peer);
                    } else {
                        assert!(self.nodes[i].bfd.remove(&peer));
                    }
                }
            }
        }
    }

    pub fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        // Whoever has called this can have changed the engines.
        self.nodes.iter_mut().for_each(|n| n.twin = None);
        loop {
            (0..self.nodes.len()).for_each(|i| self.step(i));
            let t = self.flights.peek().map(|f| f.at).into_iter().chain((0..self.nodes.len()).filter_map(|i| self.due(i))).min().unwrap_or(end);
            if t > end {
                self.now = end;
                return;
            }
            self.now = self.now.max(t);
            while self.flights.peek().is_some_and(|f| f.at <= self.now) {
                let f = self.flights.pop().unwrap();
                if !self.links[f.link].up {
                    continue;
                }
                let src = self.nodes[f.from.0].links[&f.from.1].mac[..].try_into().unwrap();
                for (i, x) in self.links[f.link].ends.clone() {
                    let n = &mut self.nodes[i];
                    if (i, x) == f.from {
                        continue;
                    }
                    if let Some(p) = &mut n.pause {
                        p.waiting.push((x, src, f.pdu.clone()));
                        continue;
                    }
                    for e in [Some(&mut n.e), n.twin.as_mut()].into_iter().flatten() {
                        e.now = self.now;
                        e.rx(x, src, &f.pdu);
                    }
                }
            }
        }
    }

    /// Next hops of a route: "10.0.12.2 10.0.13.3 metric".
    pub fn route(&self, i: usize, p: &str) -> String {
        match self.nodes[i].fib.get(&p.parse().unwrap()) {
            None => "-".into(),
            Some(a) => {
                let mut v: Vec<String> = a.group.nexthops().iter().filter(|n| !n.backup).filter_map(|n| n.gateway).map(|g| g.to_string()).collect();
                v.sort();
                v.push(format!("[{}]", a.metric));
                v.join(" ")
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

    pub fn adjacencies(&self, i: usize) -> usize {
        self.nodes[i].e.circuits.values().flat_map(|c| c.adjs.values()).filter(|a| a.up()).count()
    }

    /// Everybody has the same live LSPs of a level.
    pub fn assert_synced(&self, level: u8, routers: &[usize]) {
        let db = |i: usize| -> Vec<_> {
            let e = &self.nodes[i].e;
            e.lv(level).db.values().filter(|x| !x.dead()).map(|x| (isis::tlv::Id(&x.view().id()).to_string(), x.view().seq(), x.view().cksum())).collect()
        };
        let first = db(routers[0]);
        assert!(!first.is_empty());
        for i in &routers[1..] {
            assert_eq!(db(*i), first, "r{} and r{}", routers[0] + 1, i + 1);
        }
    }

    pub fn errors(&self) -> Vec<String> {
        self.nodes.iter().enumerate().flat_map(|(i, n)| n.e.stats.errors.iter().map(move |(e, c)| format!("r{}: {e}: {c}", i + 1))).collect()
    }
}
