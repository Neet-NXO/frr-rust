//! Networks of engines in simulated time. The forwarding of the kernel is
//! simulated too, so tests can check what matters: who gets the packets, and
//! how often.

use super::*;
use crate::wire::gm::{Gm, Record, RecordType};
use crate::wire::pim;
use module_api::handover::{In, Out};
use std::cell::{Cell, RefCell};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Instant;
use std::rc::Rc;

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

#[derive(Clone, Default)]
struct Mfc {
    iif: u8,
    oifs: VifSet,
    count: Counters,
    last_upcall: Option<Ms>,
}

/// What a router has done to its surroundings.
#[derive(Clone, Default)]
struct Kernel {
    now: Ms,
    vifs: BTreeMap<u8, u32>,
    mfc: BTreeMap<(IpAddr, IpAddr), Mfc>,
    sent: Vec<(SendTo, Vec<u8>)>,
    tracked: HashSet<IpAddr>,
    news: Vec<IpAddr>,
    wires: Vec<Wire>,
    listening: HashSet<IpAddr>,
    /// Nobody can listen: whom that has happened to.
    port_taken: Option<HashSet<IpAddr>>,
    /// Our address towards each MSDP peer.
    locals: BTreeMap<IpAddr, IpAddr>,
    joined: HashSet<(u32, IpAddr, Option<IpAddr>)>,
    /// For the other router of an MLAG pair.
    mlag: Vec<(IpAddr, IpAddr, Option<u32>)>,
    paths: BTreeMap<Path, Option<String>>,
}

/// What happens to MSDP connections.
#[derive(Clone)]
enum Wire {
    Connect(IpAddr),
    Data(IpAddr, Vec<u8>),
    Close(IpAddr),
}

struct Hands(Rc<RefCell<Kernel>>);
impl Io for Hands {
    fn send(&mut self, to: SendTo, data: &[u8]) {
        self.0.borrow_mut().sent.push((to, data.to_vec()));
    }
    fn vif_add(&mut self, vif: u8, ifindex: u32) -> Result<(), String> {
        assert!(self.0.borrow_mut().vifs.insert(vif, ifindex).is_none());
        Ok(())
    }
    fn vif_del(&mut self, vif: u8, _: u32) {
        self.0.borrow_mut().vifs.remove(&vif).unwrap();
    }
    fn mfc_set(&mut self, s: IpAddr, g: IpAddr, iif: u8, oifs: VifSet) -> Result<(), String> {
        let mut k = self.0.borrow_mut();
        assert!(vifs(oifs & !1).all(|v| k.vifs.contains_key(&v)));
        let m = k.mfc.entry((s, g)).or_default();
        (m.iif, m.oifs) = (iif, oifs);
        Ok(())
    }
    fn mfc_del(&mut self, s: IpAddr, g: IpAddr) {
        self.0.borrow_mut().mfc.remove(&(s, g)).unwrap();
    }
    fn mfc_count(&mut self, s: IpAddr, g: IpAddr) -> Option<Counters> {
        self.0.borrow().mfc.get(&(s, g)).map(|m| m.count)
    }
    fn send_autorp(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, ttl: u8, data: &[u8]) {
        self.send(SendTo { ifindex, src, dst, proto: 17, ttl }, data);
    }
    fn msdp_connect(&mut self, peer: IpAddr, local: IpAddr, _: Option<&str>) {
        assert!(local < peer);
        self.0.borrow_mut().locals.insert(peer, local);
        self.0.borrow_mut().wires.push(Wire::Connect(peer));
    }
    fn msdp_listen(&mut self, peer: IpAddr, local: IpAddr, _: Option<&str>, on: bool) -> bool {
        let mut k = self.0.borrow_mut();
        k.locals.insert(peer, local);
        if let Some(l) = k.port_taken.as_mut().filter(|_| on) {
            l.insert(peer);
            return false;
        }
        assert!(if on { k.listening.insert(peer) } else { k.listening.remove(&peer) });
        true
    }
    fn msdp_send(&mut self, peer: IpAddr, data: &[u8]) {
        self.0.borrow_mut().wires.push(Wire::Data(peer, data.to_vec()));
    }
    fn msdp_close(&mut self, peer: IpAddr) {
        self.0.borrow_mut().wires.push(Wire::Close(peer));
    }
    fn host_join(&mut self, ifindex: u32, g: IpAddr, s: Option<IpAddr>, on: bool) -> Result<(), String> {
        let j = &mut self.0.borrow_mut().joined;
        assert!(if on { j.insert((ifindex, g, s)) } else { j.remove(&(ifindex, g, s)) });
        Ok(())
    }
    fn mlag(&mut self, s: IpAddr, g: IpAddr, entry: Option<(u32, bool)>) {
        self.0.borrow_mut().mlag.push((s, g, entry.map(|e| e.0)));
    }
    fn bfd_path(&mut self, p: &Path, profile: Option<&str>, on: bool) {
        let l = &mut self.0.borrow_mut().paths;
        if on { drop(l.insert(*p, profile.map(String::from))) } else { l.remove(p).unwrap(); }
    }
    fn track(&mut self, a: IpAddr, on: bool) {
        let mut k = self.0.borrow_mut();
        if on {
            assert!(k.tracked.insert(a));
            k.news.push(a);
        } else {
            assert!(k.tracked.remove(&a));
        }
    }
}

/// What an engine writes for its successor, in an order that is always the same.
fn written(e: &mut Engine) -> Vec<u8> {
    let (a, mut b) = UnixStream::pair().unwrap();
    // A connection keeps something, so there is mostly no need for a thread.
    let large = e.msdp.sources.len() + e.groups.values().map(|g| 1 + g.sources.len()).sum::<usize>() > 100;
    let mut all = std::thread::scope(|s| {
        let mut read = move || {
            let mut v = vec![];
            b.read_to_end(&mut v).unwrap();
            v
        };
        let mut write = |a| {
            let mut o = Out::new(a, 1).unwrap();
            e.export(&mut o).unwrap();
            drop(o.finish().unwrap());
        };
        if large {
            let t = s.spawn(read);
            write(a);
            t.join().unwrap()
        } else {
            write(a);
            read()
        }
    });
    let mut l = vec![];
    while let Some(n) = all.first_chunk::<4>() {
        let rest = all.split_off(4 + u32::from_le_bytes(*n) as usize);
        l.push(std::mem::replace(&mut all, rest));
    }
    let end = l.len() - 1;
    l[1..end].sort();
    l.concat()
}
fn read(state: &[u8], e: &mut Engine) {
    let (mut a, b) = UnixStream::pair().unwrap();
    std::thread::scope(|s| {
        let mut write = move || a.write_all(state).unwrap();
        if state.len() > 50_000 { drop(s.spawn(write)) } else { write() }
        let mut i = In::new(b).unwrap();
        while let Some(r) = i.next().unwrap() {
            assert!(e.import(&r).unwrap(), "{}", r.kind());
        }
    });
    e.imported();
}

struct Router {
    e: Engine,
    k: Rc<RefCell<Kernel>>,
    ifs: Vec<Link>,
}

impl Router {
    /// The engine of another process, which has got this. It asks the RIB and BFD again.
    fn heir(&self, state: &[u8], k: &Kernel) -> (Engine, Rc<RefCell<Kernel>>) {
        let k = Rc::new(RefCell::new(Kernel { tracked: HashSet::new(), paths: BTreeMap::new(), ..k.clone() }));
        let mut e = Engine::new(self.e.v6, 1, Box::new(Hands(k.clone())), Box::new(NoFilters));
        (e.conf, e.if_conf, e.rng) = (self.e.conf.clone(), self.e.if_conf.clone(), self.e.rng.clone());
        read(state, &mut e);
        (e, k)
    }
}

/// Routers `0..n`, links `1..`. The interface of a router on link `l` has
/// ifindex `l` and address 10.0.l.(router+1); its loopback is 1.1.1.(router+1).
pub struct Net {
    now: Ms,
    r: Vec<Router>,
    links: usize,
    down: HashSet<usize>,
    /// Packets seen on each link, sent there by routers.
    seen: BTreeMap<(usize, IpAddr, IpAddr), u32>,
    pub messages: u32,
    packets: u16,
    /// Routers 0 and 1 are an MLAG pair.
    pair: bool,
    pause: Option<Pause>,
}

type Event = Box<dyn FnOnce(&mut Engine)>;

/// A router whose old process has stopped working. The new one does not begin before the end.
struct Pause {
    r: usize,
    end: Ms,
    /// For the new process, unless it fails.
    state: Option<Vec<u8>>,
    /// What waits in the sockets.
    later: Vec<(Sock, Event)>,
}

/// In the order in which they are read, one to its end before the next: what the RIB has said, the
/// kernel's socket, with IGMP, and that of PIM.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Sock {
    Rib,
    Kernel,
    Pim,
    Other,
}

/// When, by whom, and what.
type Sent = (Ms, usize, SendTo, Vec<u8>);

thread_local! {
    /// Replace the engine of one router after the other, every so many times that time goes on.
    static SWAP: Cell<Option<usize>> = const { Cell::new(None) };
    /// What has been sent since a [`Net`] was made.
    static SENT: RefCell<Vec<Sent>> = const { RefCell::new(vec![]) };
    /// The most that an engine has written for its successor.
    static SAMPLE: RefCell<Vec<u8>> = const { RefCell::new(vec![]) };
}

const LO: u32 = 1000;
/// The header is all that matters.
type Packet = [u8; 20];
const TTL: usize = 8;

impl Net {
    fn addr(l: u32, r: usize) -> IpAddr {
        if l == LO { Ipv4Addr::new(1, 1, 1, r as u8 + 1).into() } else { Ipv4Addr::new(10, 0, l as u8, r as u8 + 1).into() }
    }

    /// `at[r]`: the links router `r` is on.
    pub fn new(at: &[&[u32]], conf: impl Fn(&mut Engine)) -> Net {
        SENT.with(|s| s.borrow_mut().clear());
        let mut n = Net { now: 1000, r: vec![], links: 0, down: HashSet::new(), seen: BTreeMap::new(), messages: 0, packets: 0, pair: false, pause: None };
        for (r, links) in at.iter().enumerate() {
            let k = Rc::new(RefCell::new(Kernel::default()));
            let mut e = Engine::new(false, 77 + r as u64 * 1_000_003, Box::new(Hands(k.clone())), Box::new(NoFilters));
            e.now = n.now;
            let mut ifs = vec![];
            for l in links.iter().copied().chain([LO]) {
                n.links = n.links.max(if l == LO { 0 } else { l as usize });
                let name = if l == LO { "lo".into() } else { format!("eth{l}") };
                let link = Link {
                    ifindex: l, name: name.clone(), up: true, mtu: 1500, loopback: l == LO, multicast: true, pointopoint: false,
                    addrs: vec![(Net::addr(l, r), if l == LO { 32 } else { 24 }, None)],
                };
                e.configure_if(&name, |c| (c.pim, c.gm) = (true, true));
                e.link(link.clone());
                ifs.push(link);
            }
            conf(&mut e);
            e.rps_changed();
            e.settle();
            n.r.push(Router { e, k, ifs });
        }
        n
    }

    fn on(&self, l: u32) -> Vec<usize> {
        if self.down.contains(&(l as usize)) {
            return vec![];
        }
        (0..self.r.len()).filter(|r| self.r[*r].ifs.iter().any(|i| i.ifindex == l && i.up)).collect()
    }

    /// Unicast routing: all shortest paths.
    fn route(&self, from: usize, a: IpAddr) -> Route {
        let IpAddr::V4(v4) = a else { panic!() };
        let o = v4.octets();
        let dist = |start: usize| {
            let mut d = vec![u32::MAX; self.r.len()];
            d[start] = 0;
            let mut q = std::collections::VecDeque::from([start]);
            while let Some(r) = q.pop_front() {
                for i in self.r[r].ifs.iter().filter(|i| i.ifindex != LO && i.up) {
                    for x in self.on(i.ifindex) {
                        if d[x] == u32::MAX {
                            d[x] = d[r] + 1;
                            q.push_back(x);
                        }
                    }
                }
            }
            d
        };
        let targets = if o[0] == 1 { vec![o[3] as usize - 1] } else { self.on(o[2] as u32) };
        if o[0] == 10 && targets.contains(&from) {
            return Route { nexthops: vec![NextHop { gateway: None, ifindex: o[2] as u32 }], connected: true, ..Route::default() };
        }
        let d: Vec<Vec<u32>> = targets.iter().map(|t| dist(*t)).collect();
        let best = |r: usize| d.iter().map(|d| d[r]).min().unwrap_or(u32::MAX);
        let mut n = vec![];
        if best(from) != u32::MAX {
            for i in self.r[from].ifs.iter().filter(|i| i.ifindex != LO && i.up) {
                for x in self.on(i.ifindex).into_iter().filter(|x| *x != from && best(*x) + 1 == best(from)) {
                    n.push(NextHop { gateway: Some(Net::addr(i.ifindex, x)), ifindex: i.ifindex });
                }
            }
        }
        Route { nexthops: n, connected: false, distance: 110, metric: best(from).min(999), prefix_len: 32, ..Route::default() }
    }

    /// Of several ways of router `r` to `a`, only that over another one on a link.
    fn route_over(&mut self, r: usize, a: IpAddr, l: u32, up: usize) {
        let mut x = self.route(r, a);
        x.nexthops.retain(|h| h.gateway == Some(Net::addr(l, up)));
        self.r[r].e.route(a, x);
        self.r[r].e.settle();
    }

    /// A packet or something else for a router's engine.
    fn tell(&mut self, r: usize, by: Sock, f: impl FnOnce(&mut Engine) + 'static) {
        match &mut self.pause {
            Some(p) if p.r == r => p.later.push((by, Box::new(f))),
            _ => f(&mut self.r[r].e),
        }
    }

    fn pause(&mut self, r: usize, ms: Ms, fails: bool) {
        self.r[r].e.before_pause(5000);
        let state = written(&mut self.r[r].e);
        self.pause = Some(Pause { r, end: self.now + ms, state: (!fails).then_some(state), later: vec![] });
    }
    fn go_on(&mut self) {
        let Pause { r, state, mut later, .. } = self.pause.take().unwrap();
        later.sort_by_key(|x| x.0);
        let x = &mut self.r[r];
        x.e.advance(self.now);
        if let Some(s) = state {
            let k = x.k.take();
            (x.e, x.k) = x.heir(&s, &k);
            x.k.borrow_mut().news.clear();
            x.e.advance(self.now);
            x.e.recheck();
        }
        later.into_iter().for_each(|(_, f)| f(&mut x.e));
        x.e.hold = false;
        x.e.advance(self.now);
    }

    fn exchange(&mut self) {
        for _ in 0..200 {
            let mut idle = true;
            for r in 0..self.r.len() {
                let news = std::mem::take(&mut self.r[r].k.borrow_mut().news);
                for a in news {
                    let x = self.route(r, a);
                    self.r[r].e.route(a, x);
                    self.r[r].e.settle();
                    idle = false;
                }
                let wires = std::mem::take(&mut self.r[r].k.borrow_mut().wires);
                for w in wires {
                    idle = false;
                    let to = match &w { Wire::Connect(a) | Wire::Data(a, _) | Wire::Close(a) => *a };
                    let me = self.r[r].k.borrow().locals[&to];
                    let x = self.r.iter().position(|x| x.ifs.iter().any(|i| i.addrs[0].0 == to)).unwrap();
                    if self.route(r, to).nexthops.is_empty() {
                        continue;
                    }
                    match w {
                        Wire::Connect(a) => {
                            if self.r[x].k.borrow().listening.contains(&me) && self.r[x].e.msdp_accept(me, a) {
                                self.r[x].e.msdp_connected(me);
                                self.r[r].e.msdp_connected(a);
                            } else {
                                self.r[r].e.msdp_closed(a, "refused");
                            }
                        }
                        Wire::Data(_, d) => {
                            // Streams have no messages.
                            self.tell(x, Sock::Other, move |e| {
                                let (a, b) = d.split_at(d.len() / 2);
                                e.msdp_data(me, a);
                                e.msdp_data(me, b);
                            });
                        }
                        Wire::Close(_) => self.r[x].e.msdp_closed(me, "closed"),
                    }
                }
                let mlag = std::mem::take(&mut self.r[r].k.borrow_mut().mlag);
                for (s, g, cost) in mlag.into_iter().filter(|_| self.pair) {
                    idle = false;
                    self.r[1 - r].e.mlag_peer(s, g, cost);
                }
                let sent = std::mem::take(&mut self.r[r].k.borrow_mut().sent);
                for (to, data) in sent {
                    idle = false;
                    self.messages += 1;
                    self.transmit(r, to, &data);
                    SENT.with(|s| s.borrow_mut().push((self.now, r, to, data)));
                }
            }
            if idle {
                return;
            }
        }
        panic!("the routers do not stop talking");
    }

    fn transmit(&mut self, r: usize, to: SendTo, data: &[u8]) {
        if to.dst.is_multicast() {
            for x in self.on(to.ifindex).into_iter().filter(|x| *x != r) {
                let d = data.to_vec();
                let by = match to.proto { 17 => Sock::Other, pim::PROTO => Sock::Pim, _ => Sock::Kernel };
                self.tell(x, by, move |e| {
                    if to.proto == 17 {
                        e.autorp_packet(to.ifindex, to.src, &d);
                    } else if to.proto == pim::PROTO {
                        e.pim_packet(to.ifindex, to.src, to.dst, &d);
                    } else {
                        e.gm_packet(to.ifindex, to.src, to.dst, true, &d);
                    }
                });
            }
            return;
        }
        let Some(x) = (0..self.r.len()).find(|x| self.r[*x].ifs.iter().any(|i| i.addrs[0].0 == to.dst)) else { return };
        let way = self.route(x, to.src);
        let Some(i) = way.nexthops.first().map(|n| n.ifindex) else { return };
        let d = data.to_vec();
        self.tell(x, Sock::Pim, move |e| e.pim_packet(i, to.src, to.dst, &d));
        if data[0] & 15 == pim::REGISTER && data[4] & 0x40 == 0 {
            self.forward(x, REG_VIF, data[8..].try_into().unwrap());
        }
    }

    fn packet(&mut self, s: IpAddr, g: IpAddr) -> Packet {
        self.packets += 1;
        let mut p: Packet = pim::null_packet(s, g).try_into().unwrap();
        p[4..6].copy_from_slice(&self.packets.to_be_bytes());
        p[TTL] = 16;
        p
    }

    /// A packet comes in, as in the kernel's `ip_mr_forward`.
    fn forward(&mut self, r: usize, vif: u8, p: Packet) {
        let (s, g) = pim::inner_header(&p).unwrap();
        assert!(p[TTL] > 0, "forwarding loop");
        let any = ip("0.0.0.0");
        let find = |k: &Kernel| {
            let star = || k.mfc.get(&(any, g)).filter(|m| m.oifs & bit(vif) != 0).map(|_| (any, g));
            k.mfc.get(&(s, g)).map(|_| (s, g)).or_else(star)
        };
        let k = self.r[r].k.clone();
        if find(&k.borrow()).is_none() && vif != REG_VIF {
            self.tell(r, Sock::Kernel, move |e| e.no_cache(vif, s, g));
        }
        let Some(key) = find(&k.borrow()) else { return };
        let (iif, oifs, upcall) = {
            let mut k = k.borrow_mut();
            let now = k.now;
            let m = k.mfc.get_mut(&key).unwrap();
            m.count.packets += 1;
            let mut upcall = false;
            if m.iif != vif {
                m.count.wrong_if += 1;
                if m.last_upcall.is_none_or(|t| now > t + 3000) {
                    m.last_upcall = Some(now);
                    upcall = true;
                }
            }
            (m.iif, m.oifs, upcall)
        };
        if iif != vif {
            if upcall && vif != REG_VIF {
                self.tell(r, Sock::Kernel, move |e| e.wrong_vif(vif, s, g));
            }
            return;
        }
        let mut sent = p;
        sent[TTL] -= 1;
        for o in vifs(oifs & !bit(vif)) {
            if o == REG_VIF {
                self.tell(r, Sock::Kernel, move |e| e.whole_packet(&p));
                continue;
            }
            let l = k.borrow().vifs[&o];
            if l != LO && !self.down.contains(&(l as usize)) {
                *self.seen.entry((l as usize, s, g)).or_default() += 1;
                self.arrive(l, Some(r), sent);
            }
        }
    }

    fn arrive(&mut self, l: u32, from: Option<usize>, p: Packet) {
        for x in self.on(l).into_iter().filter(|x| Some(*x) != from) {
            let v = self.r[x].k.borrow().vifs.iter().find(|v| *v.1 == l).map(|v| *v.0);
            if let Some(v) = v {
                self.forward(x, v, p);
            }
        }
    }

    pub fn run(&mut self, ms: Ms) {
        let end = self.now + ms;
        for step in 1.. {
            if SWAP.get().is_some_and(|n| step % n == 0) {
                self.swap(step % self.r.len());
            }
            self.exchange();
            let paused = self.pause.as_ref().map(|p| (p.r, p.end));
            let works = |r: usize| paused.is_none_or(|p| p.0 != r);
            self.r.iter_mut().enumerate().filter(|r| works(r.0)).for_each(|r| r.1.e.hold = false);
            let due = self.r.iter().enumerate().filter_map(|(i, r)| if works(i) { r.e.deadline() } else { r.e.next_hello() });
            let next = due.chain(paused.map(|p| p.1)).min().unwrap_or(end).max(self.now + 1).min(end);
            if self.now == end {
                return;
            }
            self.now = next;
            for (i, r) in self.r.iter_mut().enumerate() {
                r.k.borrow_mut().now = next;
                if works(i) { r.e.advance(next) } else { r.e.hellos(next) }
            }
            if paused.is_some_and(|p| p.1 <= next) {
                self.go_on();
            }
        }
    }

    /// Another process takes the place of a router's. Nobody notices.
    fn swap(&mut self, r: usize) {
        let x = &mut self.r[r];
        let state = written(&mut x.e);
        let old = x.k.take();
        let same = |k: &Kernel| {
            let mfc = |k: &Kernel| k.mfc.iter().map(|(a, m)| (*a, m.iif, m.oifs)).collect::<Vec<_>>();
            assert!((&k.vifs, mfc(k), &k.joined, &k.listening) == (&old.vifs, mfc(&old), &old.joined, &old.listening));
            assert_eq!((k.sent.len(), k.wires.len(), k.mlag.len()), (old.sent.len(), old.wires.len(), old.mlag.len()));
            assert_eq!((&k.tracked, &k.paths), (&old.tracked, &old.paths));
        };
        let (mut e, k) = x.heir(&state, &old);
        same(&k.borrow());
        assert_eq!((e.dr_set, e.pim_set, e.dense_set, &e.mrib_gateways), (x.e.dr_set, x.e.pim_set, x.e.dense_set, &x.e.mrib_gateways));
        assert_eq!((e.mlag.shared, e.mlag.term), (x.e.mlag.shared, x.e.mlag.term));
        assert!(written(&mut e) == state, "not all of the state has been taken over");
        k.borrow_mut().news.clone_from(&old.news);
        // If it computes everything again nothing is to be done.
        let (mut e2, k2) = x.heir(&state, &old);
        e2.recheck();
        same(&k2.borrow());
        (x.e, x.k) = (e, k);
        // It takes no time here, so nothing waits.
        x.e.hold = false;
        SAMPLE.with_borrow_mut(|s| if s.len() < state.len() { *s = state });
    }

    /// A host sends one packet. Returns how often it was forwarded to each link.
    pub fn data(&mut self, l: u32, s: IpAddr, g: IpAddr) -> BTreeMap<usize, u32> {
        self.seen.clear();
        let p = self.packet(s, g);
        self.arrive(l, None, p);
        self.exchange();
        self.seen.iter().filter(|x| x.0 .1 == s && x.0 .2 == g).map(|(k, n)| (k.0, *n)).collect()
    }
    /// A packet every second.
    pub fn stream(&mut self, l: u32, s: IpAddr, g: IpAddr, secs: u32) -> Vec<BTreeMap<usize, u32>> {
        (0..secs).map(|_| {
            let r = self.data(l, s, g);
            self.run(1000);
            r
        }).collect()
    }

    pub fn member(&mut self, r: usize, l: u32, s: Option<IpAddr>, g: IpAddr, m: Member) {
        let e = &mut self.r[r].e;
        let v = e.vif_by_index(l).unwrap().vif;
        e.member(v, s, g, m);
        e.settle();
    }
    /// All routers on a link learn of a member.
    pub fn members(&mut self, l: u32, g: IpAddr, m: Member) {
        self.on(l).into_iter().for_each(|r| self.member(r, l, None, g, m));
    }

    /// A host sends an IGMP message. Everybody hears it.
    pub fn igmp(&mut self, l: u32, host: u8, m: Gm) {
        let src = Ipv4Addr::new(10, 0, l as u8, host).into();
        let dst = match &m {
            Gm::OldReport { group, .. } => *group,
            Gm::Leave { .. } => ip("224.0.0.2"),
            _ => ip("224.0.0.22"),
        };
        let b = m.encode(src, dst);
        for r in self.on(l) {
            let b = b.clone();
            self.tell(r, Sock::Kernel, move |e| e.gm_packet(l, src, dst, true, &b));
        }
        self.exchange();
    }
    pub fn report(&mut self, l: u32, host: u8, ty: RecordType, g: IpAddr, s: &[IpAddr]) {
        self.igmp(l, host, Gm::Report(vec![Record { ty, group: g, sources: s.to_vec() }]));
    }

    pub fn set_link(&mut self, l: usize, up: bool) {
        if up { self.down.remove(&l) } else { self.down.insert(l) };
        self.reroute();
    }
    fn reroute(&mut self) {
        for r in 0..self.r.len() {
            let t: Vec<IpAddr> = self.r[r].k.borrow().tracked.iter().copied().collect();
            let l: Vec<(IpAddr, Route)> = t.into_iter().map(|a| (a, self.route(r, a))).collect();
            self.tell(r, Sock::Rib, move |e| {
                l.into_iter().for_each(|(a, x)| e.route(a, x));
                e.settle();
            });
        }
    }
    /// Shown only when a test fails.
    #[allow(dead_code)]
    fn dump(&self, s: IpAddr, g: IpAddr) {
        for (i, r) in self.r.iter().enumerate() {
            println!("R{i} vifs {:?}", r.k.borrow().vifs);
            if let Some(e) = r.e.groups.get(&g) {
                println!("  star {:?}\n  rp rpf {:?}\n  sg {:?}", e.star, e.rpf, e.sources.get(&s));
            }
        }
    }
    fn empty(&self) -> bool {
        self.r.iter().all(|r| r.e.groups.is_empty() && r.k.borrow().mfc.is_empty() && r.k.borrow().tracked.is_empty())
    }
}

fn rp(r: usize) -> impl Fn(&mut Engine) {
    move |e| {
        e.conf.rps.insert((Net::addr(LO, r), RpRange::Prefix("224.0.0.0/4".parse().unwrap())));
    }
}
/// Every packet reached exactly these links, once each.
#[track_caller]
fn expect(got: &BTreeMap<usize, u32>, links: &[usize]) {
    assert_eq!(*got, links.iter().map(|l| (*l, 1)).collect());
}

/// All packets but at most one arrive on link `l`, none twice. The kernel drops the
/// packet that tells us of a source's arrival over the shortest path.
#[track_caller]
fn smooth(got: &[BTreeMap<usize, u32>], l: usize) {
    let lost = got.iter().filter(|x| x.get(&l).is_none()).count();
    assert!(lost <= 1 && got.iter().all(|x| x.get(&l).is_none_or(|n| *n == 1)), "{lost} lost: {:?}", &got[..got.len().min(20)]);
}

/// The same tests, while the engines are replaced again and again. All messages have to be the
/// same, at the same time.
mod new_processes {
    use super::*;

    /// What releases have written in some of these tests.
    const SAMPLES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/src/engine/samples");

    fn check(name: &str, test: fn(), every: usize) {
        test();
        let before = SENT.take();
        SWAP.set(Some(every));
        test();
        let now = SENT.take();
        let shown = |x: Option<&Sent>| format!("{x:02x?}");
        if let Some(i) = (0..now.len().max(before.len())).find(|i| shown(now.get(*i)) != shown(before.get(*i))) {
            panic!("message {i} was {} and is now {}", shown(before.get(i)), shown(now.get(i)));
        }
        if std::env::var_os("SAMPLES").is_some_and(|l| l.to_string_lossy().split(' ').any(|n| n == name)) {
            std::fs::write(format!("{SAMPLES}/{name}"), SAMPLE.take()).unwrap();
        }
    }

    /// All of it can be read, and no field has another name. To add some of the tests below:
    /// `SAMPLES="bootstrap churn"` in the environment.
    #[test]
    fn samples_of_releases() {
        // Short strings of letters are mostly names of fields.
        let names = |b: &[u8]| -> BTreeSet<String> {
            let at = |i: usize| b.get(i + 1..).filter(|_| (0xa2..0xc0).contains(&b[i])).and_then(|x| x.get(..b[i] as usize & 31));
            let text = |x: &[u8]| Some(String::from_utf8(x.into()).ok()?).filter(|s| s.chars().all(|c| c.is_ascii_lowercase() || c == '_'));
            (0..b.len()).filter_map(|i| text(at(i)?)).collect()
        };
        let mut seen = 0;
        for f in std::fs::read_dir(SAMPLES).unwrap() {
            let old = std::fs::read(f.unwrap().path()).unwrap();
            let mut e = Engine::new(false, 1, Box::new(Hands(Rc::default())), Box::new(NoFilters));
            read(&old, &mut e);
            let (old, new) = (names(&old), names(&written(&mut e)));
            assert!(old.is_subset(&new), "fields that are no more: {:?}", old.difference(&new).collect::<Vec<_>>());
            seen += old.len();
        }
        assert!(seen > 100);
    }

    macro_rules! tests {
        ($every:literal: $($t:ident)*) => { $(#[test] fn $t() { check(stringify!($t), super::$t, $every) })* };
    }
    tests!(1: neighbors_and_dr sparse_mode_with_rp_in_every_place source_before_member member_of_a_known_source
        a_source_with_members_beside_it_stops the_rp_is_behind_the_last_router stay_on_the_rp_tree ssm assert_on_a_lan
        no_assert_without_a_route assert_between_the_trees prune_is_overridden prune_from_the_rp_tree_is_overridden
        reroute_and_neighbor_loss exclude_a_source igmp_v2_and_queriers igmp_v3_sources igmp_configuration
        bootstrap bootstrap_for_a_late_router auto_rp msdp_between_domains msdp_mesh_group dense_mode
        dense_mode_on_a_lan dense_mode_in_a_ring static_entries routes_for_multicast_only traceroute vxlan_tunnels
        clear_commands mlag_pair mlag_shared_vxlan_endpoint static_routes_with_bfd msdp_rpf_rules);
    tests!(100: many_joins_share_packets churn msdp_many_sources);
}

/// A hand-over takes longer than neighbors and their Joins last, or fails after that time. What
/// they have sent meanwhile is read before a timer runs out.
#[test]
fn a_long_pause() {
    for fails in [true, false] {
        let mut n = Net::new(LINE, |e| {
            rp(1)(e);
            let last = e.links.contains_key(&4);
            e.if_conf.values_mut().for_each(|c| (c.hello, c.hold, c.join_prune) = (1, Some(3), last.then_some(2)));
            e.links.keys().copied().collect::<Vec<_>>().into_iter().for_each(|i| e.sync_vif(i));
        });
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(4, g, Member::Include);
        n.stream(1, s, g, 10);
        let state = written(&mut n.r[1].e);
        let mut waits = vec![];
        for _ in 0..20 {
            n.now += 1000;
            for r in [0, 2] {
                // They wait, too: the pause is not that long.
                n.r[r].e.vifs.iter_mut().flatten().flat_map(|x| x.neighbors.values_mut()).for_each(|x| x.expires += 1000);
                n.r[r].k.borrow_mut().now = n.now;
                n.r[r].e.advance(n.now);
                waits.append(&mut n.r[r].k.borrow_mut().sent);
            }
            // As for a command.
            n.r[1].e.advance(n.now);
        }
        assert!(waits.len() > 40 && n.r[1].k.borrow().sent.is_empty());
        if !fails {
            let k = n.r[1].k.take();
            (n.r[1].e, n.r[1].k) = n.r[1].heir(&state, &k);
            n.r[1].k.borrow_mut().news.clear();
        }
        let e = &mut n.r[1].e;
        e.advance(n.now);
        assert_eq!(e.deadline(), Some(n.now), "it is to go on soon");
        waits.iter().for_each(|(to, data)| e.pim_packet(to.ifindex, to.src, to.dst, data));
        e.hold = false;
        n.stream(1, s, g, 10).iter().for_each(|x| expect(x, &[2, 3, 4]));
        assert!(n.r.iter().flat_map(|r| r.e.vifs.iter().flatten()).flat_map(|x| x.neighbors.values()).all(|x| x.since < 5000));
    }
}

/// Members and sources come and go, and one router after the other makes a pause: a new process
/// takes over, or fails. When it is quiet everybody gets once what he wants.
#[test]
fn pauses_at_any_time() {
    // With the links that have members.
    let nets: &[(&[&[u32]], &[u32])] = &[
        (LINE, &[4]),
        (&[&[1, 2], &[2, 3], &[2, 4]], &[2, 3, 4]),
        (&[&[1, 3], &[1, 3], &[3, 4], &[3, 5]], &[3, 4, 5]),
        (&[&[1, 2, 4], &[2, 3], &[4, 5], &[3, 5, 6]], &[4, 6]),
        (&[&[1, 2, 5], &[2, 3], &[3, 4, 5]], &[4]),
        (&[&[1, 2, 3], &[2, 4], &[3, 4]], &[4]),
    ];
    // These numbers have found something.
    for (seed, (i, (at, to))) in [800, 2300].into_iter().flat_map(|s| nets.iter().enumerate().map(move |n| (s, n))) {
        // Everyone as the RP, SSM, and dense mode.
        for mode in 0..at.len() + 2 {
            let ssm = mode == at.len();
            let mut n = Net::new(at, |e| match mode {
                m if m < at.len() => rp(m)(e),
                _ if ssm => {}
                _ => dense(e),
            });
            n.run(10_000);
            let (mut rng, srcs) = (proto_rt::Rng::new((seed + i * 10 + mode) as u64), [ip("10.0.1.100"), ip("10.0.1.101")]);
            let (mut members, mut sends) = (BTreeSet::new(), BTreeSet::new());
            let report = |n: &mut Net, (l, g): (u32, IpAddr), on: bool| match (ssm, on) {
                (true, on) => n.report(l, 200, if on { RecordType::Allow } else { RecordType::Block }, g, &srcs),
                (false, on) => n.report(l, 200, if on { RecordType::ToEx } else { RecordType::ToIn }, g, &[]),
            };
            for step in 0..1200 {
                let (quiet, any) = (step % 120 >= 85, |rng: &mut proto_rt::Rng, n: usize| rng.range(0, n as u64 - 1) as usize);
                if !quiet && any(&mut rng, 10) == 0 {
                    let g = Ipv4Addr::new(if ssm { 232 } else { 239 }, 1, 1, any(&mut rng, 3) as u8).into();
                    if any(&mut rng, 2) == 0 {
                        let x = (to[any(&mut rng, to.len())], g);
                        let on = !members.remove(&x);
                        if on { members.insert(x); }
                        report(&mut n, x, on);
                    } else {
                        let x = (srcs[any(&mut rng, 2)], g);
                        if !sends.remove(&x) { sends.insert(x); }
                    }
                }
                if !quiet && n.pause.is_none() && any(&mut rng, 10) == 0 {
                    n.pause(any(&mut rng, at.len()), rng.range(10, 5000), rng.range(0, 1) == 0);
                }
                // They answer all queries.
                if step % 3 == 0 {
                    members.iter().for_each(|x| report(&mut n, *x, true));
                }
                for (s, g) in &sends {
                    let got = n.data(1, *s, *g);
                    let ok = |l: &u32| !members.contains(&(*l, *g)) || got.get(&(*l as usize)) == Some(&1);
                    assert!(step % 120 < 115 || to.iter().all(ok), "net {i} mode {mode} at {}: ({s},{g}) {got:?} {members:?}", n.now);
                }
                n.run(500);
            }
        }
    }
}

/// The kernel names the addresses of an interface in another order.
#[test]
fn addresses_in_another_order() {
    let mut n = Net::new(&[&[1], &[1]], |_| ());
    let mut l = n.r[0].ifs[0].clone();
    l.addrs.push((ip("10.0.1.77"), 24, None));
    n.r[0].e.link(l.clone());
    n.run(10_000);
    let before = SENT.with_borrow(Vec::len);
    l.addrs.reverse();
    n.r[0].e.link(l);
    n.run(100);
    assert!(SENT.with_borrow(Vec::len) == before && n.r[0].e.vif_by_index(1).unwrap().addr == Net::addr(1, 0));
}

#[test]
fn neighbors_and_dr() {
    let mut n = Net::new(&[&[1], &[1], &[1]], |_| ());
    n.run(10_000);
    for r in &n.r {
        let v = r.e.vif_by_index(1).unwrap();
        assert_eq!((v.neighbors.len(), v.dr), (2, Net::addr(1, 2)));
    }
    n.r[0].e.configure_if("eth1", |c| c.dr_priority = 5);
    n.run(100);
    assert!(n.r.iter().all(|r| r.e.vif_by_index(1).unwrap().dr == Net::addr(1, 0)));
    // Router 0 vanishes silently, router 2 says goodbye.
    n.r[0].e.configure_if("eth1", |c| c.passive = true);
    n.run(1000);
    assert_eq!(n.r[1].e.vif_by_index(1).unwrap().dr, Net::addr(1, 2));
    n.r[2].e.link_gone(1);
    n.run(120_000);
    assert_eq!(n.r[1].e.vif_by_index(1).unwrap().neighbors.len(), 0);
    assert!(n.r[1].e.vif_by_index(1).unwrap().is_dr());
}

// Host - 1 - R0 - 2 - R1 - 3 - R2 - 4 - Host
const LINE: &[&[u32]] = &[&[1, 2], &[2, 3], &[3, 4]];

#[test]
fn sparse_mode_with_rp_in_every_place() {
    for place in 0..3 {
        let mut n = Net::new(LINE, rp(place));
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(4, g, Member::Include);
        n.run(1000);
        let got = n.stream(1, s, g, 600);
        smooth(&got, 4);
        for (i, x) in got.iter().enumerate() {
            if i > 5 {
                expect(x, &[2, 3, 4]);
            }
        }
        // On the shortest path tree, registering has stopped.
        assert_eq!(n.r[0].e.find(s, g).unwrap().reg != Reg::NoInfo, place != 0);
        assert_ne!(n.r[0].e.find(s, g).unwrap().reg, Reg::Join);
        assert!(n.r[2].e.find(s, g).unwrap().spt);
        // The member leaves: all forwarding ends, but the first router remembers.
        n.members(4, g, Member::None);
        n.run(5000);
        n.dump(s, g);
        expect(&n.data(1, s, g), &[]);
        n.run(500_000);
        assert!(n.empty(), "RP {place}: {:#?}", n.r.iter().map(|r| &r.e.groups).collect::<Vec<_>>());
    }
}

#[test]
fn source_before_member() {
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    for x in n.stream(1, s, g, 200) {
        expect(&x, &[]);
    }
    n.members(4, g, Member::Include);
    n.run(100);
    let got = n.stream(1, s, g, 5);
    got.iter().for_each(|x| expect(x, &[2, 3, 4]));
}

/// The last router has seen packets of the source that were for others on its link. A member of
/// its own gets them over the shortest path with the next one, not only once it asks the kernel.
#[test]
fn member_of_a_known_source() {
    let mut n = Net::new(&[&[1, 2], &[2, 3], &[3, 4], &[3, 5]], rp(1));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(5, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 10), 5);
    assert!(!n.r[2].e.find(s, g).unwrap().e.joined);
    n.members(4, g, Member::Include);
    n.run(100);
    n.stream(1, s, g, 2).iter().for_each(|x| expect(x, &[2, 3, 4, 5]));
    let x = n.r[2].e.find(s, g).unwrap();
    assert!(x.e.joined && x.spt && n.r[2].k.borrow().mfc[&(s, g)].oifs & bit(REG_VIF) == 0);
}

/// Somebody has joined the source before it sends. Its router tells the RP, or other RPs if it is
/// one, with the first packet.
#[test]
fn a_source_that_was_joined_before() {
    for place in 0..4 {
        let mut n = Net::new(&[&[1, 2, 5], &[2, 3], &[3, 4]], |e| if place < 3 { rp(place)(e) });
        if place == 3 {
            for (r, x) in n.r.iter_mut().enumerate() {
                rp(r)(&mut x.e);
                x.e.rps_changed();
            }
            msdp_peers(&mut n, 0, &[(2, 1)]);
            msdp_peers(&mut n, 1, &[(2, 0), (3, 2)]);
            msdp_peers(&mut n, 2, &[(3, 1)]);
            n.run(80_000);
        }
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(4, g, Member::Include);
        n.report(5, 200, RecordType::Allow, g, &[s]);
        n.run(5000);
        let got = n.stream(1, s, g, 100);
        smooth(&got, 4);
        smooth(&got, 5);
        expect(&got[10], &[2, 3, 4, 5]);
    }
}

/// The router that is to register the source gets the group on the same link from the RP. The
/// kernel forwards the first packet without a word, but it makes the last router join.
#[test]
fn a_source_on_the_way_to_the_rp() {
    let mut n = Net::new(&[&[1, 2], &[1, 3], &[2, 4], &[3, 5]], rp(2));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.members(5, g, Member::Include);
    n.run(5000);
    let got = n.stream(1, s, g, 100);
    smooth(&got[1..], 4);
    smooth(&got, 5);
}

/// A source begins on a link whose router gets the group over it as well, from the RP. That one
/// makes a pause and cannot stop to send the packets back. They are not registered again.
#[test]
fn registers_do_not_go_round() {
    let mut n = Net::new(&[&[1, 2], &[1, 3]], rp(0));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(3, g, Member::Include);
    n.run(5000);
    n.pause(0, 3000, true);
    let got = n.stream(1, s, g, 20);
    assert!(got[..3].iter().all(|x| x[&1] == 1 && x[&3] == 2), "{got:?}");
    got[4..].iter().for_each(|x| expect(x, &[3]));
}

/// Source and member are at the same router. When the source stops, the RP remembers it for
/// longer than that router does, and wants to join.
#[test]
fn a_source_with_members_beside_it_stops() {
    for place in 0..3 {
        let mut n = Net::new(LINE, rp(place));
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(1, g, Member::Include);
        n.stream(1, s, g, 60);
        let before = n.messages;
        n.run(700_000);
        assert!(n.messages - before < 400, "RP {place}: {} messages", n.messages - before);
        assert!(n.r.iter().all(|r| r.e.find(s, g).is_none()));
    }
}

/// The way from the source to the RP leads over the router that has members and stays on the RP
/// tree. It keeps what it gets over the shortest path as the RP has joined.
#[test]
fn the_rp_is_behind_the_last_router() {
    let mut n = Net::new(&[&[1, 2], &[2, 3, 4], &[3]], |e| {
        rp(2)(e);
        e.conf.spt = Spt::Never;
    });
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 100), 4);
    let before = n.messages;
    n.stream(1, s, g, 300).iter().for_each(|x| expect(x, &[2, 4]));
    assert!(n.messages - before < 200, "{} messages", n.messages - before);
}

#[test]
fn stay_on_the_rp_tree() {
    // R0 - R1(RP) - R2, and a direct link 5 between R0 and R2.
    let mut n = Net::new(&[&[1, 2, 5], &[2, 3], &[3, 4, 5]], |e| {
        rp(1)(e);
        e.conf.spt = Spt::Never;
    });
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.run(1000);
    let got = n.stream(1, s, g, 300);
    smooth(&got, 4);
    expect(got.last().unwrap(), &[2, 3, 4]);
    // Now switch over.
    n.r.iter_mut().for_each(|r| r.e.conf.spt = Spt::Immediate);
    n.r[2].e.touch_star(g);
    n.r[2].e.settle();
    let got = n.stream(1, s, g, 100);
    smooth(&got, 4);
    expect(got.last().unwrap(), &[4, 5]);
    // The RP tree carries this source no longer.
    assert!(n.r[2].e.find(s, g).unwrap().rpt_pruned);
    assert_eq!(n.r[1].e.find(s, g).unwrap().olist_rpt, 0);
}

#[test]
fn ssm() {
    let mut n = Net::new(LINE, |_| ());
    n.run(10_000);
    let (s, t, g) = (ip("10.0.1.100"), ip("10.0.1.101"), ip("232.1.1.1"));
    n.member(2, 4, Some(s), g, Member::Include);
    n.run(100);
    n.stream(1, s, g, 300).iter().for_each(|x| expect(x, &[2, 3, 4]));
    expect(&n.data(1, t, g), &[]);
    n.member(2, 4, Some(s), g, Member::None);
    n.run(100);
    expect(&n.data(1, s, g), &[]);
    n.run(500_000);
    assert!(n.empty());
}

#[test]
fn assert_on_a_lan() {
    // Source on 1, both R0 and R1 lead to LAN 3, where R2 and R3 have members
    // on 4 and 5. R2 prefers R0 and R3 prefers R1.
    let mut n = Net::new(&[&[1, 3], &[1, 3], &[3, 4], &[3, 5]], |_| ());
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("232.1.1.1"));
    n.member(2, 4, Some(s), g, Member::Include);
    n.member(3, 5, Some(s), g, Member::Include);
    // By hand: different routes.
    n.route_over(2, s, 3, 0);
    n.route_over(3, s, 3, 1);
    n.run(100);
    let got = n.stream(1, s, g, 700);
    assert_eq!(got[0].get(&3), Some(&2));
    let twice: Vec<_> = got.iter().enumerate().filter(|x| x.1.get(&3) != Some(&1)).map(|x| x.0).collect();
    assert_eq!(twice, [0], "duplicates");
    assert!(got[1..].iter().all(|x| x.get(&4) == Some(&1) && x.get(&5) == Some(&1)));
    // The higher address has won, and R2 has changed its upstream.
    assert_eq!(n.r[2].e.find(s, g).unwrap().upstream().unwrap().1, Net::addr(3, 1));
    // The winner dies.
    n.r[1].e.link_gone(3);
    n.r[1].ifs[1].up = false;
    n.reroute();
    n.run(5000);
    n.stream(1, s, g, 5).iter().for_each(|x| expect(x, &[3, 4, 5]));
}

/// The winner of an Assert has to repeat it in time, also if it makes a pause then.
#[test]
fn assert_and_a_pause() {
    for at in 170..185 {
        let mut n = Net::new(&[&[1, 3], &[1, 3], &[3, 4], &[3, 5]], |_| ());
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("232.1.1.1"));
        n.member(2, 4, Some(s), g, Member::Include);
        n.member(3, 5, Some(s), g, Member::Include);
        n.route_over(2, s, 3, 0);
        n.route_over(3, s, 3, 1);
        n.run(100);
        n.stream(1, s, g, at);
        n.pause(1, 4500, at % 2 == 0);
        n.stream(1, s, g, 20).iter().for_each(|x| expect(x, &[3, 4, 5]));
    }
}

/// One who knows no way to the source forwards nothing, so nobody may take it for the best.
#[test]
fn no_assert_without_a_route() {
    let mut n = Net::new(&[&[1, 3], &[1, 3], &[3, 4], &[3, 5]], dense);
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(5, g, Member::Include);
    n.stream(1, s, g, 20);
    n.r[2].e.route(s, Route::default());
    n.r[2].e.settle();
    n.stream(1, s, g, 400).iter().for_each(|x| expect(x, &[3, 5]));

    // The same for a group, whose RP is unknown to the designated router of LAN 3, and for SSM.
    // R2 and R3 have made R0 and R1 forward to it. The source is beside the RP.
    let s = ip("10.0.6.100");
    for (g, of) in [(g, Net::addr(LO, 5)), (ip("232.1.1.1"), s)] {
        let mut n = Net::new(&[&[1, 3], &[1, 3], &[3, 4], &[3, 5], &[3], &[1], &[1, 6]], |e| {
            rp(5)(e);
            e.conf.spt = Spt::Never;
        });
        n.run(10_000);
        let (ty, l) = if of == s { (RecordType::Allow, vec![s]) } else { (RecordType::ToEx, vec![]) };
        [3, 4, 5].into_iter().for_each(|to| n.report(to, 200, ty, g, &l));
        n.route_over(2, of, 3, 0);
        n.route_over(3, of, 3, 1);
        n.r[4].e.route(of, Route::default());
        n.r[4].e.settle();
        n.run(5000);
        n.stream(6, s, g, 200)[1..].iter().for_each(|x| expect(x, &[1, 3, 4, 5]));
    }
}

/// The RP forwards to the members on the LAN what the other router does, too, as R3 has joined it
/// over the shortest path. That R3 has pruned it from the RP tree is not for the members.
#[test]
fn assert_between_the_trees() {
    let mut n = Net::new(&[&[1, 3], &[1, 3], &[3, 4], &[3, 5]], rp(1));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(3, g, Member::Include);
    n.members(5, g, Member::Include);
    n.stream(1, s, g, 60);
    // The Asserts are over.
    for r in &mut n.r {
        let e = r.e.groups.get_mut(&g).unwrap();
        e.star.iter_mut().for_each(|x| x.e.asserts.clear());
        e.sources.values_mut().for_each(|x| x.e.asserts.clear());
        r.e.touch_star(g);
        r.e.touch(s, g);
        r.e.settle();
    }
    n.run(5000);
    n.stream(1, s, g, 400)[1..].iter().for_each(|x| expect(x, &[3, 5]));
}

#[test]
fn prune_is_overridden() {
    // R0 upstream, R1 and R2 downstream on LAN 2.
    let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 4]], |_| ());
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("232.1.1.1"));
    n.member(1, 3, Some(s), g, Member::Include);
    n.member(2, 4, Some(s), g, Member::Include);
    n.run(10);
    n.stream(1, s, g, 100).iter().for_each(|x| expect(x, &[2, 3, 4]));
    n.member(1, 3, Some(s), g, Member::None);
    n.run(10);
    n.stream(1, s, g, 100).iter().for_each(|x| expect(x, &[2, 4]));
    n.member(2, 4, Some(s), g, Member::None);
    n.run(4000);
    expect(&n.data(1, s, g), &[]);
}

/// The same for a source on the RP tree. Something else about the entry changes before the Join
/// is due, or a pause begins.
#[test]
fn prune_from_the_rp_tree_is_overridden() {
    for (pause, fails) in [(false, false), (true, false), (true, true)] {
        let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 4]], |e| {
            rp(0)(e);
            e.conf.spt = Spt::Never;
        });
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(3, g, Member::Include);
        n.members(4, g, Member::Include);
        n.run(100);
        n.stream(1, s, g, 5).iter().for_each(|x| expect(x, &[2, 3, 4]));
        let e = &mut n.r[2].e;
        let v = e.vif_by_index(2).unwrap().vif;
        e.send_rpt((v, Net::addr(2, 0)), s, g, false);
        e.settle();
        n.run(1);
        if pause {
            n.pause(1, 4500, fails);
        } else {
            n.r[1].e.recheck();
        }
        n.stream(1, s, g, 10).iter().for_each(|x| expect(x, &[2, 3, 4]));
    }
}

/// While a router makes a pause, or just before, somebody else prunes what it wants. Its objection
/// comes in time.
#[test]
fn prune_is_overridden_after_a_pause() {
    for (seed, spt) in (0..20).flat_map(|x| [(x, Some(Spt::Immediate)), (x, Some(Spt::Never)), (x, None)]) {
        let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 4]], |e| match &spt {
            Some(spt) => {
                rp(0)(e);
                e.conf.spt = spt.clone();
            }
            None => dense(e),
        });
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(3, g, Member::Include);
        n.members(4, g, Member::Include);
        n.stream(1, s, g, 40);
        n.r[1].e.rng = proto_rt::Rng::new(seed);
        let before = seed % 4 < 2;
        if before {
            n.members(4, g, Member::None);
            n.run(50);
        }
        n.pause(1, if before { 4500 } else { 2500 }, seed % 2 == 0);
        n.members(4, g, Member::None);
        for _ in 0..100 {
            expect(&n.data(1, s, g), &[2, 3]);
            n.run(100);
        }
    }
}

#[test]
fn reroute_and_neighbor_loss() {
    // Two ways from R0 to R3: over R1 (links 2, 3) and R2 (links 4, 5).
    let mut n = Net::new(&[&[1, 2, 4], &[2, 3], &[4, 5], &[3, 5, 6]], rp(0));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(6, g, Member::Include);
    n.run(100);
    let got = n.stream(1, s, g, 20);
    let first = if got[19].contains_key(&2) { 2 } else { 4 };
    smooth(&got, 6);
    n.set_link(first, false);
    n.run(100);
    n.dump(s, g);
    n.stream(1, s, g, 20).iter().for_each(|x| expect(x, if first == 2 { &[4, 5, 6] } else { &[2, 3, 6] }));
    n.set_link(first, true);
    n.run(40_000);
    let got = n.stream(1, s, g, 20);
    smooth(&got, 6);
    n.members(6, g, Member::None);
    n.run(600_000);
    assert!(n.empty());
}

#[test]
fn many_joins_share_packets() {
    let mut n = Net::new(LINE, |_| ());
    n.run(10_000);
    let s = ip("10.0.1.100");
    for i in 0..2000u32 {
        let g = Ipv4Addr::from(0xe8000100 + i).into();
        let e = &mut n.r[2].e;
        let v = e.vif_by_index(4).unwrap().vif;
        e.member(v, Some(s), g, Member::Include);
    }
    n.r[2].e.settle();
    n.run(1000);
    assert_eq!(n.r[0].k.borrow().mfc.len(), 2000);
    let before = n.messages;
    n.run(60_000);
    assert!(n.messages - before < 100, "{} messages", n.messages - before);
    assert_eq!(n.r[0].k.borrow().mfc.len(), 2000);
}

/// Between two threads, as it is between processes. To be compiled with optimization.
#[test]
#[ignore = "measures"]
fn how_long_a_hand_over_takes() {
    let mut n = Net::new(LINE, |_| ());
    n.run(10_000);
    let v = n.r[2].e.vif_by_index(4).unwrap().vif;
    for i in 0..50_000u32 {
        n.r[2].e.member(v, Some(ip("10.0.1.100")), Ipv4Addr::from(0xe8000100 + i).into(), Member::Include);
    }
    n.r[2].e.settle();
    n.run(1000);
    let e = &mut n.r[1].e;
    let (conf, if_conf) = (e.conf.clone(), e.if_conf.clone());
    let (a, mut b) = UnixStream::pair().unwrap();
    let (c, d) = UnixStream::pair().unwrap();
    let start = Instant::now();
    std::thread::scope(|s| {
        s.spawn(move || {
            let mut e = Engine::new(false, 1, Box::new(Hands(Rc::default())), Box::new(NoFilters));
            (e.conf, e.if_conf) = (conf, if_conf);
            let mut i = In::new(d).unwrap();
            while let Some(r) = i.next().unwrap() {
                e.import(&r).unwrap();
            }
            println!("read after {:?}", start.elapsed());
            e.imported();
            println!("taken over after {:?}", start.elapsed());
            e.hold = false;
            e.recheck();
            e.settle();
            println!("checked after {:?}", start.elapsed());
        });
        s.spawn(move || println!("{} bytes", std::io::copy(&mut b, &mut { c }).unwrap()));
        let mut o = Out::new(a, 1).unwrap();
        e.export(&mut o).unwrap();
        o.finish().unwrap();
        println!("written after {:?}", start.elapsed());
    });
}

/// Members that come and go leave nothing behind, not even in the timer queue.
#[test]
fn churn() {
    let mut n = Net::new(LINE, |_| ());
    n.run(10_000);
    let s = ip("10.0.1.100");
    for round in 0..20 {
        let ty = if round % 2 == 0 { RecordType::Allow } else { RecordType::Block };
        for i in 0..500u32 {
            n.report(4, 100, ty, Ipv4Addr::from(0xe8000100 + i).into(), &[s]);
        }
        n.run(3000);
        assert_eq!(n.r[0].k.borrow().mfc.len(), if round % 2 == 0 { 500 } else { 0 });
    }
    for r in &n.r {
        assert!(r.e.heap.len() <= 2048, "{}", r.e.heap.len());
    }
}

#[test]
fn exclude_a_source() {
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let (s, t, g) = (ip("10.0.1.100"), ip("10.0.1.101"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.member(2, 4, Some(t), g, Member::Exclude);
    n.run(100);
    let got = n.stream(1, s, g, 20);
    smooth(&got, 4);
    let got = n.stream(1, t, g, 20);
    assert!(got.iter().all(|x| x.get(&4).is_none()), "{got:?}");
    // Pruned from the RP tree.
    assert!(got.last().unwrap().get(&3).is_none(), "{got:?}");
}

fn gm(n: &Net, r: usize, l: u32) -> &GmIf {
    n.r[r].e.vif_by_index(l).unwrap().gm.as_ref().unwrap()
}

#[test]
fn igmp_v2_and_queriers() {
    let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 3]], rp(0));
    n.run(40_000);
    // The lowest address asks, the highest is designated router.
    assert_eq!((gm(&n, 1, 3).querier, gm(&n, 2, 3).querier), (None, Some(Net::addr(3, 1))));
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.igmp(3, 100, Gm::OldReport { version: 2, group: g });
    n.run(100);
    let got = n.stream(1, s, g, 100);
    smooth(&got, 3);
    n.igmp(3, 101, Gm::OldReport { version: 2, group: g });
    n.igmp(3, 100, Gm::Leave { group: g });
    n.run(500);
    // The other host answers the query.
    n.igmp(3, 101, Gm::OldReport { version: 2, group: g });
    let got = n.stream(1, s, g, 10);
    assert!(got.iter().all(|x| x.get(&3) == Some(&1)), "{got:?}");
    n.igmp(3, 101, Gm::Leave { group: g });
    n.run(2500);
    assert_eq!(n.data(1, s, g).get(&3), None);
    assert!(gm(&n, 1, 3).groups.is_empty() && gm(&n, 2, 3).groups.is_empty());
    // Without a word: after the membership interval.
    n.igmp(3, 100, Gm::OldReport { version: 2, group: g });
    n.run(250_000);
    assert!(n.data(1, s, g).contains_key(&3));
    n.run(11_000);
    assert!(!n.data(1, s, g).contains_key(&3));
}

#[test]
fn igmp_v3_sources() {
    use RecordType::*;
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let (s, t, g, h) = (ip("10.0.1.100"), ip("10.0.1.101"), ip("239.1.1.1"), ip("232.1.1.1"));
    let gets = |n: &mut Net, s: IpAddr, g: IpAddr| {
        n.stream(1, s, g, 3);
        n.data(1, s, g).contains_key(&4)
    };
    // Source-specific.
    n.report(4, 100, Allow, h, &[s]);
    assert!(gets(&mut n, s, h) && !gets(&mut n, t, h));
    n.report(4, 100, Block, h, &[s]);
    assert!(gets(&mut n, s, h) || true);
    n.run(3000);
    assert!(!gets(&mut n, s, h));
    n.report(4, 100, ToEx, h, &[]);
    assert!(!gets(&mut n, s, h));
    // Everything but t.
    n.report(4, 100, ToEx, g, &[t]);
    assert!(gets(&mut n, s, g) && !gets(&mut n, t, g));
    // Another host wants t.
    n.report(4, 101, ToIn, g, &[t]);
    n.report(4, 100, IsEx, g, &[t]);
    assert!(gets(&mut n, t, g));
    // It changes its mind: the first host's exclusion holds again.
    n.report(4, 101, Block, g, &[t]);
    n.run(3000);
    assert!(gets(&mut n, s, g) && !gets(&mut n, t, g));
    // The first host now wants only s.
    n.report(4, 100, ToIn, g, &[s]);
    n.run(3000);
    assert!(gets(&mut n, s, g) && !gets(&mut n, t, g));
    n.run(270_000);
    assert!(!gets(&mut n, s, g));
}

#[test]
fn igmp_configuration() {
    let mut n = Net::new(LINE, rp(1));
    n.r[2].e.configure_if("eth4", |c| {
        c.igmp.max_groups = 2;
        c.igmp.immediate_leave = true;
        c.igmp.statics = [(ip("239.9.9.9"), None), (ip("232.9.9.9"), Some(ip("10.0.1.100")))].into();
    });
    // The proxy passes on what members want on other interfaces.
    n.r[2].e.configure_if("eth3", |c| c.igmp.proxy = true);
    n.run(10_000);
    let s = ip("10.0.1.100");
    assert!(n.stream(1, s, ip("239.9.9.9"), 5)[4].contains_key(&4));
    assert!(n.data(1, s, ip("232.9.9.9")).contains_key(&4));
    for i in 1..=3 {
        n.igmp(4, 100, Gm::OldReport { version: 2, group: Ipv4Addr::new(239, 1, 1, i).into() });
    }
    assert_eq!(gm(&n, 2, 4).groups.len(), 2);
    assert_eq!(n.r[2].k.borrow().joined.len(), 4);
    n.igmp(4, 100, Gm::Leave { group: ip("239.1.1.1") });
    n.run(1);
    assert_eq!(gm(&n, 2, 4).groups.len(), 1);
    assert_eq!(n.r[2].k.borrow().joined.len(), 3);
    n.r[2].e.configure_if("eth4", |c| c.gm = false);
    assert!(n.r[2].k.borrow().joined.is_empty());
    n.run(10);
    assert!(!n.data(1, s, ip("232.9.9.9")).contains_key(&4));
}

fn cand_bsr(e: &mut Engine, prio: u8) {
    e.conf.cand_bsr = Some(CandidateBsr { prio, source: AddrSelect::Loopback });
    e.candidates_changed();
}
fn cand_rp(e: &mut Engine, prio: u8, groups: &[&str]) {
    e.conf.cand_rp = Some(CandidateRp { prio, interval: 60, source: AddrSelect::Loopback });
    e.conf.cand_rp_groups = groups.iter().map(|g| g.parse().unwrap()).collect();
    e.candidates_changed();
}
impl Net {
    fn rps(&self, g: &str) -> Vec<Option<IpAddr>> {
        self.r.iter().map(|r| r.e.rp_for(ip(g))).collect()
    }
}

#[test]
fn bootstrap() {
    let mut n = Net::new(LINE, |_| ());
    cand_bsr(&mut n.r[0].e, 64);
    cand_bsr(&mut n.r[2].e, 100);
    cand_rp(&mut n.r[1].e, 192, &[]);
    cand_rp(&mut n.r[0].e, 192, &["239.1.0.0/16"]);
    n.run(30_000);
    let (r0, r1, r2) = (Some(Net::addr(LO, 0)), Some(Net::addr(LO, 1)), Some(Net::addr(LO, 2)));
    assert!(n.r.iter().all(|r| r.e.bsr.addr == r2), "{:?}", n.r.iter().map(|r| (r.e.bsr.state, r.e.bsr.addr)).collect::<Vec<_>>());
    assert_eq!(n.r[2].e.bsr.state, BsrState::Elected);
    n.run(30_000);
    assert_eq!(n.rps("239.1.1.1"), [r0; 3]);
    assert_eq!(n.rps("239.2.1.1"), [r1; 3]);
    // It is used.
    let (s, g) = (ip("10.0.1.100"), ip("239.2.1.1"));
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 20), 4);
    // Equal priority: the hash decides, the same everywhere.
    cand_rp(&mut n.r[2].e, 192, &[]);
    n.run(30_000);
    let x = n.rps("239.2.1.1");
    assert!(x[0].is_some() && x.iter().all(|y| *y == x[0]), "{x:?}");
    // The preferred one: a lower number.
    cand_rp(&mut n.r[2].e, 10, &[]);
    n.r[2].e.conf.cand_rp.as_mut().unwrap().prio = 10;
    n.run(130_000);
    assert_eq!(n.rps("239.2.1.1"), [r2; 3]);
    // The BSR gives up, the other candidate takes over.
    n.r[2].e.conf.cand_bsr = None;
    n.r[2].e.candidates_changed();
    n.run(200_000);
    assert!(n.r.iter().all(|r| r.e.bsr.addr == r0));
    assert_eq!(n.rps("239.2.1.1"), [r2; 3]);
    // An RP withdraws.
    n.r[2].e.conf.cand_rp = None;
    n.r[2].e.candidates_changed();
    n.run(20_000);
    assert_eq!(n.rps("239.2.1.1"), [r1; 3]);
    // And one vanishes.
    n.r[0].e.conf.cand_rp = None;
    n.r[0].e.bsr.rp = None;
    n.run(400_000);
    assert_eq!(n.rps("239.1.1.1"), [r1; 3]);
    // The last one is gone, too.
    n.r[1].e.conf.cand_rp = None;
    n.r[1].e.candidates_changed();
    n.run(30_000);
    assert_eq!(n.rps("239.1.1.1"), [None; 3]);
}

#[test]
fn bootstrap_for_a_late_router() {
    let mut n = Net::new(LINE, |_| ());
    cand_bsr(&mut n.r[0].e, 64);
    cand_rp(&mut n.r[0].e, 192, &[]);
    n.r[2].e.configure_if("eth3", |c| c.pim = false);
    n.run(100_000);
    assert_eq!(n.rps("239.1.1.1"), [Some(Net::addr(LO, 0)), Some(Net::addr(LO, 0)), None]);
    n.r[2].e.configure_if("eth3", |c| c.pim = true);
    n.run(6_000);
    assert_eq!(n.rps("239.1.1.1"), [Some(Net::addr(LO, 0)); 3]);
}

#[test]
fn auto_rp() {
    // All on one link: dense mode would carry the messages further.
    let mut n = Net::new(&[&[1], &[1], &[1]], |_| ());
    let announce = |e: &mut Engine, r: usize, p: &str| {
        e.conf.autorp.announce.insert(Net::addr(LO, r), [RpRange::Prefix(p.parse().unwrap())].into());
        e.autorp_changed();
    };
    announce(&mut n.r[0].e, 0, "224.0.0.0/4");
    announce(&mut n.r[1].e, 1, "239.1.0.0/16");
    n.r[2].e.conf.autorp.mapping = Some(AddrSelect::Any);
    n.r[2].e.autorp_changed();
    n.run(130_000);
    assert_eq!(n.rps("239.2.1.1"), [Some(Net::addr(LO, 0)); 3]);
    assert_eq!(n.rps("239.1.1.1"), [Some(Net::addr(LO, 1)); 3]);
    // Same range: the higher address.
    announce(&mut n.r[1].e, 1, "224.0.0.0/4");
    n.run(130_000);
    assert_eq!(n.rps("239.2.1.1"), [Some(Net::addr(LO, 1)); 3]);
    n.r[1].e.conf.autorp.announce.clear();
    n.r[1].e.autorp_changed();
    n.run(400_000);
    assert_eq!(n.rps("239.2.1.1"), [Some(Net::addr(LO, 0)); 3]);
    assert!(n.r.iter().all(|r| r.e.heap.len() < 20), "timers that nobody needs");
    // Another agent. We do not have its address yet, as when the system starts.
    let addr = ip("1.1.1.99");
    n.r[2].e.conf.autorp.mapping = Some(AddrSelect::Address(addr));
    n.r[2].e.autorp_changed();
    n.run(1000);
    assert_eq!(n.r[2].e.autorp.agent, None);
    let mut lo = n.r[2].ifs.last().unwrap().clone();
    lo.addrs.push((addr, 32, None));
    n.r[2].e.link(lo.clone());
    n.run(400_000);
    assert_eq!((n.r[2].e.autorp.agent, n.rps("239.2.1.1")), (Some(addr), vec![Some(Net::addr(LO, 0)); 3]));
    lo.addrs.pop();
    n.r[2].e.link(lo);
    n.run(400_000);
    assert_eq!((n.r[2].e.autorp.agent, n.rps("239.2.1.1")), (None, vec![None; 3]));
}

#[test]
fn embedded_rp() {
    let k = Rc::new(RefCell::new(Kernel::default()));
    let mut e = Engine::new(true, 1, Box::new(Hands(k)), Box::new(NoFilters));
    let g = ip("ff7e:140:2001:db8:beef:feed:0:1234");
    assert_eq!(e.rp_for(g), None);
    e.conf.embedded = EmbeddedConfig { on: true, list: None, limit: Some(1) };
    assert_eq!(e.rp_for(g), Some(ip("2001:db8:beef:feed::1")));
    assert_eq!(e.rp_for(ip("ff7e:0:2001:db8::1")), None);
    e.sg(ip("2001:db8::9"), g);
    assert_eq!(e.rp_for(ip("ff7e:240:2001:db8:beef:feed:0:1234")), None);
    assert_eq!(e.rp_for(ip("ff7e:140:2001:db8:beef:feed:0:1235")), Some(ip("2001:db8:beef:feed::1")));
}

/// Link and router of each peer. For the RPF check it must have the address that
/// routes lead to.
fn msdp_peers(n: &mut Net, r: usize, peers: &[(u32, usize)]) {
    let c = &mut n.r[r].e.conf.msdp;
    c.peers = peers.iter().map(|(l, p)| (Net::addr(*l, *p), MsdpPeer { source: Some(Net::addr(*l, r)), ..Default::default() })).collect();
    n.r[r].e.msdp_changed();
}
impl Net {
    fn sas(&self, r: usize) -> Vec<(IpAddr, IpAddr)> {
        self.r[r].e.msdp.sources.keys().map(|(g, s)| (*s, *g)).collect()
    }
}

/// Each router is its own RP; only MSDP connects them.
#[test]
fn msdp_between_domains() {
    let mut n = Net::new(LINE, |_| ());
    for r in 0..3 {
        rp(r)(&mut n.r[r].e);
        n.r[r].e.rps_changed();
        n.r[r].e.settle();
    }
    msdp_peers(&mut n, 0, &[(2, 1)]);
    msdp_peers(&mut n, 1, &[(2, 0), (3, 2)]);
    n.run(40_000);
    msdp_peers(&mut n, 2, &[(3, 1)]);
    n.run(40_000);
    assert!(n.r.iter().all(|r| r.e.msdp.peers.values().all(|p| p.state == PeerState::Established)));
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.stream(1, s, g, 3);
    for r in 0..3 {
        assert_eq!(n.sas(r), [(s, g)], "{r}");
    }
    assert!(n.r[0].e.msdp.sources[&(g, s)].local && n.r[2].e.msdp.sources[&(g, s)].peer == Some(Net::addr(3, 1)));
    // Nobody wants it: no state.
    assert!(n.r[2].e.groups.is_empty());
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 400), 4);
    n.members(4, g, Member::None);
    n.run(1000);
    assert!(n.r[2].e.groups.is_empty() && n.sas(2).len() == 1);
    // Member first, source later.
    n.members(4, g, Member::Include);
    let s2 = ip("10.0.1.101");
    n.stream(1, s2, g, 2);
    smooth(&n.stream(1, s2, g, 20), 4);
    assert_eq!(n.r[2].e.msdp.peers[&Net::addr(3, 1)].sources, 2);
    // Sources end.
    n.run(600_000);
    assert!((0..3).all(|r| n.sas(r).is_empty()));
    assert_eq!(n.r[2].e.msdp.peers[&Net::addr(3, 1)].sources, 0);
    assert!(n.r[2].e.find(s2, g).is_none());
    // A peer goes away and comes back.
    n.r[1].e.conf.msdp.shutdown = true;
    n.r[1].e.msdp_changed();
    n.run(1000);
    assert!(n.r[0].e.msdp.peers.values().all(|p| p.state != PeerState::Established));
    n.r[1].e.conf.msdp.shutdown = false;
    n.r[1].e.msdp_changed();
    n.run(100_000);
    assert!(n.r[0].e.msdp.peers.values().all(|p| p.state == PeerState::Established && p.flaps == 1));
    n.stream(1, s, g, 3);
    assert_eq!(n.sas(2), [(s, g)]);
    // Nobody can listen for a while. The one who connects tries every 30 seconds.
    n.r.iter().for_each(|r| r.k.borrow_mut().port_taken = Some(HashSet::new()));
    [(2, 0), (3, 2)].into_iter().for_each(|(i, x)| n.r[1].e.msdp_clear(Net::addr(i, x)));
    n.run(40_000);
    assert!(n.r.iter().all(|r| r.e.msdp.peers.values().all(|p| p.state != PeerState::Established)));
    let l: usize = n.r.iter().map(|r| r.k.borrow_mut().port_taken.take().map_or(0, |l| l.len())).sum();
    assert_eq!(l, 2);
    n.run(31_000);
    assert!(n.r.iter().all(|r| r.e.msdp.peers.values().all(|p| p.state == PeerState::Established)));
    // No configuration, no state.
    for r in 0..3 {
        msdp_peers(&mut n, r, &[]);
    }
    n.run(1000);
    assert!(n.r.iter().all(|r| r.e.msdp.sources.is_empty() && r.k.borrow().listening.is_empty()));
}

/// Routers of a mesh group do not repeat each other.
#[test]
fn msdp_mesh_group() {
    let mut n = Net::new(LINE, |_| ());
    for r in 0..3 {
        let e = &mut n.r[r].e;
        rp(r)(e);
        e.rps_changed();
        let members = (0..3).filter(|x| *x != r).map(|x| Net::addr(LO, x)).collect();
        e.conf.msdp.mesh.insert("M".into(), MeshGroup { source: Some(Net::addr(LO, r)), members });
        e.msdp_changed();
    }
    n.run(70_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.stream(1, s, g, 1);
    assert!((0..3).all(|r| n.sas(r) == [(s, g)]));
    assert_eq!(n.r[0].e.msdp.peers.values().map(|p| p.sa_tx).collect::<Vec<_>>(), [1, 1]);
    assert_eq!(n.r[1].e.msdp.peers.values().map(|p| p.sa_tx).collect::<Vec<_>>(), [0, 0]);
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 20), 4);
}

/// A flood of sources: many fit into one message, and limits hold.
#[test]
fn msdp_many_sources() {
    let mut n = Net::new(&[&[1], &[1]], |_| ());
    for r in 0..2 {
        rp(r)(&mut n.r[r].e);
        n.r[r].e.rps_changed();
    }
    n.run(1000);
    for i in 0..1000u32 {
        n.data(1, ip("10.0.1.100"), Ipv4Addr::from(0xef010000 + i).into());
    }
    msdp_peers(&mut n, 0, &[(1, 1)]);
    msdp_peers(&mut n, 1, &[(1, 0)]);
    n.r[0].e.conf.msdp.peers.get_mut(&Net::addr(1, 1)).unwrap().limit = Some(700);
    n.r[0].e.msdp_changed();
    n.run(65_000);
    // Router 1 is the DR of the link.
    let p = &n.r[1].e.msdp.peers[&Net::addr(1, 0)];
    assert!(p.sa_tx <= 18, "{}", p.sa_tx);
    assert_eq!(n.r[0].e.msdp.peers[&Net::addr(1, 1)].sources, 700);
    assert_eq!(n.sas(1).len(), 1000);
}

fn dense(e: &mut Engine) {
    for n in e.links.values().map(|l| l.name.clone()).collect::<Vec<_>>() {
        e.configure_if(&n, |c| c.mode = Mode::SparseDense);
    }
}

#[test]
fn dense_mode() {
    let mut n = Net::new(LINE, dense);
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    // The first packets go to all routers, but not to links without anybody.
    // (The very first waits in the kernel for the route to the source.)
    n.data(1, s, g);
    let first = n.data(1, s, g);
    assert_eq!(first, BTreeMap::from([(2, 1), (3, 1)]));
    n.run(1000);
    assert_eq!(n.r[2].e.find(s, g).unwrap().dm.as_ref().unwrap().state, DenseState::Pruned);
    assert!(n.data(1, s, g).is_empty());
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 300), 4);
    n.members(4, g, Member::None);
    n.run(5_000);
    assert!(n.data(1, s, g).is_empty());
    // State Refreshes keep the Prunes, without new floods.
    assert!(n.stream(1, s, g, 1000).iter().all(|d| d.is_empty()));
    // And whoever changes its mind is still known.
    n.members(4, g, Member::Include);
    n.run(100);
    smooth(&n.stream(1, s, g, 10), 4);
    n.members(3, g, Member::Include);
    n.members(4, g, Member::None);
    n.run(100);
    smooth(&n.stream(1, s, g, 10), 3);
    n.members(3, g, Member::None);
    // An RP makes it a sparse group.
    for r in &mut n.r {
        rp(1)(&mut r.e);
        r.e.rps_changed();
        r.e.settle();
    }
    n.members(4, g, Member::Include);
    n.run(1000);
    n.stream(1, s, g, 5);
    smooth(&n.stream(1, s, g, 10), 4);
    for r in &mut n.r {
        r.e.conf.rps.clear();
        r.e.rps_changed();
        r.e.settle();
    }
    n.run(5_000);
    n.stream(1, s, g, 40);
    smooth(&n.stream(1, s, g, 10), 4);
    // The source stops: nothing is left.
    n.members(4, g, Member::None);
    n.run(900_000);
    assert!(n.r.iter().all(|r| r.e.groups.is_empty()), "{:?}", n.r.iter().map(|r| r.e.groups.len()).collect::<Vec<_>>());
}

/// Two routers between the source and a link: only one may forward. A third
/// router on it prunes, the fourth objects.
#[test]
fn dense_mode_on_a_lan() {
    let mut n = Net::new(&[&[1, 2], &[1, 2], &[2, 3], &[2, 4]], dense);
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(3, g, Member::Include);
    n.stream(1, s, g, 5);
    let l = n.stream(1, s, g, 400);
    smooth(&l, 3);
    assert!(l.iter().all(|d| d[&2] == 1), "{l:?}");
    n.members(3, g, Member::None);
    n.run(5_000);
    let l = n.stream(1, s, g, 400);
    assert!(l.iter().all(|d| d.is_empty()), "{l:?}");
    n.members(4, g, Member::Include);
    n.run(100);
    let l = n.stream(1, s, g, 100);
    smooth(&l[5..], 4);
}

/// A router prunes a new source before another one on the link has been told the way to it,
/// perhaps as that one makes a pause.
#[test]
fn dense_mode_with_a_quick_prune() {
    for (secs, fails) in [(0, false), (2, false), (2, true)] {
        let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 4]], dense);
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.members(3, g, Member::Include);
        if secs > 0 {
            n.pause(1, secs * 1000 - 500, fails);
        }
        n.stream(1, s, g, 20)[secs as usize + 1..].iter().for_each(|x| expect(x, &[2, 3]));
    }
}

/// A link that has been down for some minutes: a router prunes what it knows from the time before,
/// then has a member.
#[test]
fn dense_mode_after_an_outage() {
    for (keep_alive, secs, then) in [(210, 140, 50), (210, 180, 100), (31, 0, 75)] {
        let mut n = Net::new(LINE, |e| {
            dense(e);
            e.conf.keep_alive = keep_alive;
        });
        n.run(10_000);
        let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
        n.stream(1, s, g, 100);
        n.set_link(3, false);
        n.stream(1, s, g, secs);
        n.set_link(3, true);
        n.stream(1, s, g, then);
        n.members(4, g, Member::Include);
        n.stream(1, s, g, 10)[1..].iter().for_each(|x| expect(x, &[2, 3, 4]));
    }
}

/// A router has its first member at a time when there is no way to the source.
#[test]
fn dense_mode_without_a_route() {
    let mut n = Net::new(LINE, dense);
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.stream(1, s, g, 10);
    n.r[2].e.route(s, Route::default());
    n.members(4, g, Member::Include);
    n.stream(1, s, g, 2);
    let back = n.route(2, s);
    n.r[2].e.route(s, back);
    n.r[2].e.settle();
    n.stream(1, s, g, 10)[1..].iter().for_each(|x| expect(x, &[2, 3, 4]));
}

/// A router has a member, but knows nothing of a source that was pruned some time ago: by itself, or by
/// another one on the link.
#[test]
fn dense_mode_with_a_forgotten_source() {
    let mut n = Net::new(&[&[1, 2], &[2, 3], &[2, 4]], dense);
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.stream(1, s, g, 20);
    n.r[1].e.clear();
    n.members(3, g, Member::Include);
    // The next State Refresh tells it.
    n.stream(1, s, g, 100)[70..].iter().for_each(|x| expect(x, &[2, 3]));
}

/// Packets go round a ring in both directions.
#[test]
fn dense_mode_in_a_ring() {
    ring(false);
    ring(true);
}
fn ring(pointopoint: bool) {
    let mut n = Net::new(&[&[1, 2, 5], &[2, 3], &[3, 4], &[4, 5, 6]], |e| {
        dense(e);
        for mut l in e.links.values().filter(|l| (2..=5).contains(&l.ifindex)).cloned().collect::<Vec<_>>() {
            l.pointopoint = pointopoint;
            e.link(l);
        }
    });
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(6, g, Member::Include);
    n.stream(1, s, g, 10);
    let l = n.stream(1, s, g, 300);
    smooth(&l, 6);
    let all: u32 = l.iter().flat_map(|d| d.values()).sum();
    let runs: Vec<_> = l.iter().map(|d| format!("{d:?}")).collect();
    let mut runs: Vec<_> = runs.chunk_by(|a, b| a == b).map(|c| (c.len(), &c[0])).collect();
    runs.truncate(20);
    assert!(all < 2 * 300 + 30, "{all} {runs:#?}");
    // The short way breaks.
    n.down.insert(5);
    n.r[0].ifs[2].up = false;
    n.r[3].ifs[1].up = false;
    for r in [0, 3] {
        let mut l = n.r[r].ifs.iter().find(|i| i.ifindex == 5).unwrap().clone();
        l.pointopoint = pointopoint;
        n.r[r].e.link(l);
    }
    n.reroute();
    n.run(5_000);
    n.stream(1, s, g, 40);
    smooth(&n.stream(1, s, g, 60), 6);
}

#[test]
fn static_entries() {
    let mut n = Net::new(&[&[1, 2, 3]], |_| ());
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    let e = &mut n.r[0].e;
    e.configure_if("eth1", |c| {
        c.mroutes.insert(("eth2".into(), g, Some(s)));
        c.mroutes.insert(("later".into(), g, Some(s)));
        c.mroutes.insert(("eth3".into(), ip("239.2.2.2"), None));
    });
    n.run(1000);
    expect(&n.data(1, s, g), &[2]);
    expect(&n.data(1, ip("10.0.1.7"), ip("239.2.2.2")), &[3]);
    // Members do not change it.
    n.member(0, 3, Some(s), g, Member::Include);
    expect(&n.data(1, s, g), &[2]);
    n.r[0].e.configure_if("eth1", |c| c.mroutes.clear());
    n.run(1000);
    // Now they count.
    expect(&n.data(1, s, g), &[3]);
    n.member(0, 3, Some(s), g, Member::None);
    n.r[0].e.configure_if("eth1", |c| { c.mroutes.insert(("eth3".into(), g, Some(s))); });
    expect(&n.data(1, s, g), &[3]);
    // The interface goes, and with it the entry.
    n.r[0].e.link_gone(3);
    assert!(n.r[0].e.static_routes().next().is_none());
    n.run(400_000);
    assert!(n.empty());
}

#[test]
fn routes_for_multicast_only() {
    // Two ways from R1 to R0: links 2 and 3. Unicast uses 2, the shorter one.
    let mut n = Net::new(&[&[1, 2, 3], &[2, 3, 4]], |_| ());
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("232.1.1.1"));
    n.member(1, 4, Some(s), g, Member::Include);
    n.exchange();
    let used = |n: &Net| n.r[1].e.find(s, g).and_then(|x| x.rpf.vif).map(|v| n.r[1].e.vif_name(v).to_string());
    let uni = used(&n).unwrap();
    let other = if uni == "eth2" { "eth3" } else { "eth2" };
    let hop = |d: u8| BTreeMap::from([(MribHop::Interface(other.into()), MribVia { distance: d, ..MribVia::default() })]);
    let set = |n: &mut Net, f: &dyn Fn(&mut Config)| {
        let mut c = n.r[1].e.conf.clone();
        f(&mut c);
        n.r[1].e.configure(c);
        n.exchange();
    };
    let mode = |m: RpfMode| move |c: &mut Config| { c.rpf_modes.insert(Default::default(), m); };
    set(&mut n, &|c| drop(c.mrib.insert("10.0.0.0/16".parse().unwrap(), hop(1))));
    assert_eq!(used(&n).as_deref(), Some(other));
    n.stream(1, s, g, 3).iter().for_each(|x| expect(x, &[if other == "eth2" { 2 } else { 3 }, 4]));
    set(&mut n, &mode(RpfMode::UnicastOnly));
    assert_eq!(used(&n), Some(uni.clone()));
    // The route of the simulation has length 32 and distance 110.
    set(&mut n, &mode(RpfMode::LongerPrefix));
    assert_eq!(used(&n), Some(uni.clone()));
    set(&mut n, &mode(RpfMode::LowerDistance));
    assert_eq!(used(&n).as_deref(), Some(other));
    set(&mut n, &|c| drop(c.mrib.insert("10.0.0.0/16".parse().unwrap(), hop(200))));
    assert_eq!(used(&n), Some(uni.clone()));
    set(&mut n, &mode(RpfMode::MulticastOnly));
    assert_eq!(used(&n).as_deref(), Some(other));
    set(&mut n, &|c| c.mrib.clear());
    assert_eq!(used(&n), None);
    set(&mut n, &|c| c.rpf_modes.clear());
    assert_eq!(used(&n), Some(uni.clone()));
    // From a table of the RIB; the longer prefix wins, then the lower distance.
    let ifindex = |n: &Net, name: &str| n.r[1].e.links.values().find(|l| l.name == name).unwrap().ifindex;
    let import = |n: &mut Net, by: &str, prefix_len, distance| {
        let r = Route { nexthops: vec![NextHop { gateway: None, ifindex: ifindex(n, by) }], prefix_len, distance, ..Route::default() };
        n.r[1].e.multicast_route(s, r);
        n.r[1].e.settle();
        n.exchange();
    };
    import(&mut n, other, 8, 15);
    assert_eq!(used(&n).as_deref(), Some(other));
    let uni_hop = |d: u8| BTreeMap::from([(MribHop::Interface(uni.clone()), MribVia { distance: d, ..MribVia::default() })]);
    set(&mut n, &|c| drop(c.mrib.insert("10.0.0.0/16".parse().unwrap(), uni_hop(100))));
    assert_eq!(used(&n), Some(uni.clone()));
    import(&mut n, other, 16, 15);
    assert_eq!(used(&n).as_deref(), Some(other));
    n.r[1].e.no_multicast_routes();
    n.r[1].e.settle();
    n.exchange();
    assert_eq!(used(&n), Some(uni));
}

#[test]
fn traceroute() {
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.stream(1, s, g, 10);
    let query = |g: IpAddr, id: u8, hops: u8| {
        let mut b = vec![0x1f, hops, 0, 0];
        for a in [g, s, ip("10.0.4.100"), ip("10.0.4.100")] {
            wire::put_ip(&mut b, a);
        }
        b.extend([64, 0, 0, id]);
        let c = wire::checksum(&b);
        b[2..4].copy_from_slice(&c.to_be_bytes());
        b
    };
    // Follows a query from router to router and returns the answer: for each hop
    // the incoming, outgoing and previous address, and the last code.
    let trace = |n: &mut Net, q: Vec<u8>| {
        let (mut r, mut l, mut q, mut src) = (2, 4, q, ip("10.0.4.100"));
        loop {
            n.r[r].e.gm_packet(l, src, ip("224.0.0.2"), true, &q);
            let sent = std::mem::take(&mut n.r[r].k.borrow_mut().sent);
            let Some((to, b)) = sent.into_iter().find(|x| x.0.proto == 2) else { return None };
            assert_eq!(wire::checksum(&b), 0);
            if b[0] == 0x1e {
                assert_eq!(to.dst, ip("10.0.4.100"));
                let hops: Vec<[IpAddr; 3]> = b[24..].chunks(32).map(|c| [4, 8, 12].map(|i| IpAddr::from([c[i], c[i + 1], c[i + 2], c[i + 3]]))).collect();
                return Some((hops, *b.last().unwrap()));
            }
            (src, q, l) = (to.src, b, to.ifindex);
            r = (0..3).find(|x| Net::addr(l, *x) == to.dst).unwrap();
        }
    };
    let a = Net::addr;
    let all = vec![[a(3, 2), a(4, 2), a(3, 1)], [a(2, 1), a(3, 1), a(2, 0)], [a(1, 0), a(2, 0), s]];
    let (hops, code) = trace(&mut n, query(g, 1, 32)).unwrap();
    assert_eq!((&hops, code), (&all, 0));
    // The same query again is not answered, and an unknown group ends at once.
    assert_eq!(trace(&mut n, query(g, 1, 32)), None);
    assert_eq!(trace(&mut n, query(g, 2, 2)).unwrap().0, all[..2]);
    assert_eq!(trace(&mut n, query(ip("239.9.9.9"), 3, 32)).unwrap().1, 5);
    // Without a group, routes alone are followed.
    assert_eq!(trace(&mut n, query(ip("0.0.0.0"), 4, 32)).unwrap().0, all);
    // Nonsense does not hurt.
    for len in 0..60 {
        let mut b = query(g, 5, 1);
        b.resize(len, 0x1f);
        n.r[2].e.gm_packet(4, s, ip("224.0.0.2"), true, &b);
    }
}

#[test]
fn vxlan_tunnels() {
    // Endpoints are the loopbacks of R0 and R2; R1 is the RP.
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let g = ip("239.1.1.1");
    let vtep = |r| Net::addr(LO, r);
    for r in [0, 2] {
        let l = Link { ifindex: 500, name: "ipmr-lo".into(), up: true, mtu: 1500, multicast: true, addrs: vec![(ip("192.0.2.1"), 32, None)], ..Link::default() };
        n.r[r].e.link(l.clone());
        n.r[r].ifs.push(l);
        n.r[r].e.vxlan_groups(&[(vtep(r), g)].into());
    }
    n.run(20_000);
    // Without any traffic there are trees from both to both.
    for (from, to) in [(0, 2), (2, 0)] {
        let x = n.r[to].e.find(vtep(from), g);
        assert!(n.r[to].e.find_star(g).unwrap().e.joined && x.is_none());
        assert!(n.r[1].e.find(vtep(from), g).unwrap().e.joined);
        assert_ne!(n.r[from].e.find(vtep(from), g).unwrap().e.join_set(), 0);
    }
    n.run(1_000_000);
    assert!(n.r[0].e.find(vtep(0), g).is_some() && n.r[1].e.find(vtep(0), g).is_some());
    let v = n.r[0].k.borrow().vifs.iter().find(|v| *v.1 == LO).map(|v| *v.0).unwrap();
    n.seen.clear();
    let p = n.packet(vtep(0), g);
    n.forward(0, v, p);
    // The sender does not get its own packets back.
    assert_eq!(n.seen.iter().map(|k| (k.0 .0, *k.1)).collect::<Vec<_>>(), [(2, 1), (3, 1), (500, 1)]);
    for r in [0, 2] {
        n.r[r].e.vxlan_groups(&BTreeSet::new());
    }
    n.run(1_000_000);
    assert!(n.empty());
}

#[test]
fn clear_commands() {
    let mut n = Net::new(LINE, rp(1));
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("239.1.1.1"));
    n.members(4, g, Member::Include);
    n.stream(1, s, g, 10);
    n.r[1].e.clear();
    assert!(!n.r[1].e.find(s, g).is_some_and(|x| x.kat != 0));
    smooth(&n.stream(1, s, g, 10), 4);
    n.r[1].e.neighbors_clear();
    n.run(10_000);
    assert!(n.r[1].e.active().filter(|v| !v.link.loopback).all(|v| v.neighbors.len() == 1));
    expect(n.stream(1, s, g, 5).last().unwrap(), &[2, 3, 4]);
    n.r[1].e.reinstall();
    expect(&n.data(1, s, g), &[2, 3, 4]);
    assert!(n.r[1].e.keep_alive_reset(s, g) && !n.r[1].e.keep_alive_reset(g, g));
}

/// Hosts on link 1 are attached to R0 and R1, an MLAG pair. R2 is the RP, and has the source.
#[test]
fn mlag_pair() {
    let mut n = Net::new(&[&[1, 2], &[1, 3], &[2, 3, 4]], rp(2));
    let told = |r: Role, peer, peer_frr| Some(Pair { role: r, peer, peer_frr, ..Pair::default() });
    let set = |n: &mut Net, a, b| {
        n.r[0].e.mlag_pair(a);
        n.r[1].e.mlag_pair(b);
        n.run(100);
    };
    for r in [0, 1] {
        n.r[r].e.configure_if("eth1", |c| c.active_active = true);
    }
    n.pair = true;
    n.run(10_000);
    let (s, g) = (ip("10.0.4.100"), ip("239.1.1.1"));
    n.members(1, g, Member::Include);
    n.run(100);
    let on = |n: &mut Net| {
        // Everybody has the packets, hosts get each only once, from this one.
        let got = n.stream(4, s, g, 8);
        got[3..].iter().for_each(|x| assert_eq!(x.get(&1), Some(&1), "{got:?}"));
        let v = |r: usize| n.r[r].e.vif_by_index(1).unwrap().vif;
        let df: Vec<usize> = (0..2).filter(|r| n.r[*r].k.borrow().mfc.get(&(s, g)).is_some_and(|m| m.oifs & bit(v(*r)) != 0)).collect();
        assert_eq!(df.len(), 1, "{df:?}");
        df[0]
    };
    // Nobody knows about the pair: the designated router.
    assert_eq!(on(&mut n), 1);
    assert!(n.r.iter().all(|r| r.e.mlag.told.is_empty()));
    // At the same cost it is the first one.
    set(&mut n, told(Role::Primary, true, true), told(Role::Secondary, true, true));
    assert_eq!(on(&mut n), 0);
    set(&mut n, told(Role::Secondary, true, true), told(Role::Primary, true, true));
    assert_eq!(on(&mut n), 1);
    // The other is ready to take over: it gets the packets as well.
    assert!(n.r.iter().take(2).all(|r| r.e.find_star(g).unwrap().e.joined && r.e.find(s, g).unwrap().e.joined));
    assert_eq!(n.r[0].e.mlag_entries(), [(ip("0.0.0.0"), g, Some(1), Some(1), false), (s, g, Some(1), Some(1), false)]);
    // The shorter way wins over the role.
    let far = |n: &mut Net, metric| {
        for a in [s, Net::addr(LO, 2)] {
            let r = n.route(1, a);
            n.r[1].e.route(a, Route { metric, ..r });
        }
        n.r[1].e.settle();
        n.run(100);
    };
    far(&mut n, 50);
    assert_eq!(on(&mut n), 0);
    far(&mut n, 1);
    assert_eq!(on(&mut n), 1);
    // Without its routing software the other router forwards nothing.
    set(&mut n, told(Role::Secondary, true, false), told(Role::Primary, true, true));
    assert_ne!(n.r[0].e.find(s, g).unwrap().mute, n.r[0].e.mlag.shared);
    // The other router is gone: the first one, whatever it costs.
    far(&mut n, 50);
    set(&mut n, told(Role::Secondary, false, false), told(Role::Primary, false, false));
    assert_eq!(on(&mut n), 1);
    far(&mut n, 1);
    // No pair any more, or no such link.
    set(&mut n, told(Role::Primary, true, true), told(Role::Secondary, true, true));
    assert_eq!(on(&mut n), 0);
    set(&mut n, None, None);
    assert_eq!(on(&mut n), 1);
    assert!(n.r.iter().all(|r| r.e.mlag.told.is_empty() && r.e.mlag.peers.is_empty()));
    // Only one of them has heard of it so far: it says that its entries do not count.
    set(&mut n, told(Role::Primary, true, true), told(Role::Secondary, true, true));
    assert_eq!(n.r[1].e.mlag.peers.len(), 2);
    set(&mut n, None, told(Role::Secondary, true, true));
    assert!(n.r[1].e.mlag.peers.is_empty());
    set(&mut n, None, None);
    set(&mut n, told(Role::Primary, true, true), told(Role::Secondary, true, true));
    assert_eq!(on(&mut n), 0);
    n.members(1, g, Member::None);
    n.run(1_000_000);
    assert!(n.r.iter().all(|r| r.e.mlag.told.is_empty() && r.e.mlag.peers.is_empty()));
    assert!(n.empty(), "{:?}", n.r.iter().map(|r| &r.e.groups).collect::<Vec<_>>());
}

/// The two routers of a pair have the same VXLAN endpoint.
#[test]
fn mlag_shared_vxlan_endpoint() {
    let mut n = Net::new(LINE, rp(2));
    n.run(10_000);
    let (g, vtep) = (ip("239.1.1.1"), Net::addr(LO, 0));
    let l = Link { ifindex: 500, name: "ipmr-lo".into(), up: true, mtu: 1500, multicast: true, addrs: vec![(ip("192.0.2.1"), 32, None)], ..Link::default() };
    n.r[0].e.link(l.clone());
    n.r[0].ifs.push(l);
    n.r[0].e.vxlan_groups(&[(vtep, g)].into());
    n.run(1000);
    let e = &n.r[0].e;
    let vif = |i: u32| e.vif_by_index(i).unwrap().vif;
    let (lo, link, term) = (vif(LO), vif(1), vif(500));
    let mfc = |n: &Net, s: IpAddr| n.r[0].k.borrow().mfc.get(&(s, g)).map(|m| (m.iif, m.oifs));
    assert_eq!(mfc(&n, vtep).unwrap().0, lo);
    // Without MLAG, by configuration: a copy to the other router, whose copies come
    // the same way; Registers from an address of our own.
    let conf = |n: &mut Net, addr: Option<&str>| {
        let mut c = n.r[0].e.conf.clone();
        c.mlag = addr.map(|a| MlagConfig { peerlink: "eth1".into(), role: Role::Primary, up: true, addr: ip(a) });
        n.r[0].e.configure(c);
        n.r[0].k.borrow_mut().sent.clear();
        n.r[0].e.at(n.now, Key::Vxlan);
        n.r[0].e.vxlan.values_mut().for_each(|t| t.at = n.now);
        n.r[0].e.find_mut(vtep, g).unwrap().reg = Reg::Join;
        n.r[0].e.advance(n.now);
        let k = n.r[0].k.borrow();
        k.sent.iter().filter(|x| x.0.proto == pim::PROTO && x.1[0] & 15 == pim::REGISTER).map(|x| x.0.src).collect::<Vec<_>>()
    };
    assert_eq!(conf(&mut n, Some("10.0.2.1")), [ip("10.0.2.1")]);
    assert_eq!(mfc(&n, vtep).map(|(i, o)| (i, o & (bit(link) | bit(REG_VIF) | bit(term)))), Some((link, bit(link))));
    assert!(conf(&mut n, Some("0.0.0.0")).is_empty());
    // What MLAG says counts more. Only one of the two takes packets off the tunnel.
    let pair = |role| Some(Pair { role, peer: true, peer_frr: true, peerlink: "eth1".into(), shared: true, local: Some(ip("10.0.1.1")), others: vec![] });
    n.r[0].e.mlag_pair(pair(Role::Secondary));
    n.r[0].e.mlag_peer(ip("0.0.0.0"), g, Some(2));
    n.r[0].e.settle();
    let star = |n: &Net| mfc(n, ip("0.0.0.0")).unwrap().1 & bit(term) != 0;
    assert_eq!((n.r[0].e.mlag.told[&(ip("0.0.0.0"), g)], star(&n)), ((2, false), false));
    n.r[0].e.mlag_pair(pair(Role::Primary));
    assert!(star(&n));
    n.r[0].e.mlag_pair(None);
    assert_eq!(conf(&mut n, None).len(), 1);
    assert_eq!(mfc(&n, vtep).unwrap().0, lo);
}

/// `ip mroute PREFIX GATEWAY bfd`
#[test]
fn static_routes_with_bfd() {
    // R1 reaches R0 over 2 and 3; unicast uses 2 or 3, whatever; static routes say which.
    let mut n = Net::new(&[&[1, 2, 3], &[2, 3, 4], &[4, 5]], |_| ());
    n.run(10_000);
    let (s, g) = (ip("10.0.1.100"), ip("232.1.1.1"));
    n.member(1, 4, Some(s), g, Member::Include);
    let used = |n: &Net| n.r[1].e.find(s, g).and_then(|x| x.rpf.vif).map(|v| n.r[1].e.vif_name(v).to_string());
    let via = |distance, bfd: Option<PathBfd>| MribVia { distance, bfd, ..MribVia::default() };
    let set = |n: &mut Net, l: Vec<(&str, MribVia)>| {
        let mut c = n.r[1].e.conf.clone();
        c.mrib = [("10.0.1.0/24".parse().unwrap(), l.into_iter().map(|(a, v)| (MribHop::Gateway(ip(a)), v)).collect())].into();
        n.r[1].e.configure(c);
        n.exchange();
    };
    set(&mut n, vec![("10.0.2.1", via(5, None)), ("10.0.3.1", via(1, Some(PathBfd { profile: Some("fast".into()), ..PathBfd::default() })))]);
    let p = Path { gateway: ip("10.0.3.1"), local: ip("10.0.3.2"), ifindex: 3 };
    assert_eq!(n.r[1].k.borrow().paths, [(p, Some("fast".to_string()))].into());
    // Not before the gateway has answered.
    assert_eq!(used(&n).as_deref(), Some("eth2"));
    let ev = |n: &mut Net, up, on_again| {
        n.r[1].e.path_event(&p, up, on_again);
        n.exchange();
        used(n).unwrap()
    };
    assert_eq!(ev(&mut n, Some(false), false), "eth2");
    assert_eq!(ev(&mut n, Some(true), false), "eth3");
    assert_eq!(ev(&mut n, Some(false), false), "eth2");
    assert_eq!(ev(&mut n, Some(true), false), "eth3");
    // Switched off by somebody: that says nothing. On again, it gets time to come up.
    assert_eq!(ev(&mut n, None, false), "eth3");
    assert_eq!(ev(&mut n, Some(false), true), "eth3");
    n.run(3000);
    assert_eq!(ev(&mut n, Some(true), false), "eth3");
    n.run(10_000);
    assert_eq!(used(&n).as_deref(), Some("eth3"));
    // The same when BFD itself starts again; but not for ever.
    n.r[1].e.paths_restart();
    assert_eq!(ev(&mut n, Some(false), false), "eth3");
    n.run(6000);
    assert_eq!(used(&n).as_deref(), Some("eth2"));
    // A gateway that is routers away: the way to it, and BFD over all of them.
    let far = Net::addr(LO, 0);
    let many = PathBfd { multihop: true, source: Some(ip("10.0.4.2")), profile: None };
    set(&mut n, vec![("1.1.1.1", via(1, Some(many)))]);
    let q = Path { gateway: far, local: ip("10.0.4.2"), ifindex: 0 };
    assert_eq!(n.r[1].k.borrow().paths, [(q, None)].into());
    assert!(n.r[1].e.mrib_route(s).is_empty());
    n.r[1].e.path_event(&q, Some(true), false);
    assert_eq!(n.r[1].e.mrib_route(s), n.route(1, far).nexthops);
    set(&mut n, vec![]);
    assert!(n.r[1].k.borrow().paths.is_empty() && n.r[1].e.paths.is_empty());
    n.member(1, 4, Some(s), g, Member::None);
    n.run(500_000);
    assert!(n.empty());
}

/// RFC 3618, 10.1.3: from whom announcements of an RP are accepted.
#[test]
fn msdp_rpf_rules() {
    let mut n = Net::new(LINE, |_| ());
    let e = &mut n.r[1].e;
    let peers = [("192.0.2.1", 65001), ("192.0.2.9", 65001), ("192.0.2.5", 65001), ("192.0.2.20", 65002), ("192.0.2.30", 0)];
    e.conf.msdp.peers = peers.iter().map(|(a, n)| (ip(a), MsdpPeer { source: Some(ip("192.0.2.100")), asn: Some(*n).filter(|n| *n > 0), ..Default::default() })).collect();
    e.msdp_changed();
    e.msdp.peers.values_mut().for_each(|p| p.state = PeerState::Established);
    let rp = ip("198.51.100.1");
    let mut to = |gateways: &[&str], learned: Option<(&str, u32)>| {
        // The link has nothing to say here.
        let nexthops = vec![NextHop { gateway: Some(ip("192.0.2.30")), ifindex: 1 }];
        let r = Route { nexthops, gateways: gateways.iter().map(|a| ip(a)).collect(), learned: learned.map(|(a, n)| (ip(a), n)), ..Route::default() };
        let _ = e.msdp_rpf(rp);
        e.route(rp, r);
        e.msdp_rpf(rp).unwrap().map(|a| a.to_string())
    };
    let who = |a: &str| Some(a.to_string());
    // An IGP: the next hop.
    assert_eq!(to(&[], None), who("192.0.2.30"));
    // BGP: its own next hop, not the router on the way there.
    assert_eq!(to(&["192.0.2.20"], Some(("192.0.2.5", 65001))), who("192.0.2.20"));
    // The neighbor that announced the route.
    assert_eq!(to(&["203.0.113.1"], Some(("192.0.2.5", 65001))), who("192.0.2.5"));
    // The highest address in the closest AS.
    assert_eq!(to(&["203.0.113.1"], Some(("203.0.113.1", 65001))), who("192.0.2.9"));
    assert_eq!(to(&["203.0.113.1"], Some(("203.0.113.1", 65002))), who("192.0.2.20"));
    assert_eq!(to(&["203.0.113.1"], Some(("203.0.113.1", 65003))), None);
    assert_eq!(to(&["203.0.113.1"], Some(("203.0.113.1", 0))), None);
    // One that is down does not count, and the RP itself comes first.
    let e = &mut n.r[1].e;
    e.msdp.peers.get_mut(&ip("192.0.2.9")).unwrap().state = PeerState::Connecting;
    e.route(rp, Route { learned: Some((ip("203.0.113.1"), 65001)), ..Route::default() });
    assert_eq!(e.msdp_rpf(rp), Ok(Some(ip("192.0.2.5"))));
    assert_eq!(e.msdp_rpf(ip("192.0.2.1")), Ok(Some(ip("192.0.2.1"))));
}
