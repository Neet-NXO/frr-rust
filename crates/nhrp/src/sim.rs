//! Hubs and spokes on one network in simulated time.

use crate::config::Config;
use crate::engine::{Engine, Gre, Kind, Out, Sa, To};
use crate::handover::{read, write, Local};
use crate::packet::{ext, Kind as Pk, Packet, ETHERTYPE, IPV4};
use module_api::config::parse;
use proto_rt::records::{golden, handed, records};
use proto_rt::Ifaces;
use rib_api::{InterfaceAddr, InterfaceInfo, NextHop, NextHopGroup, Prefix, Proto, RedistributedRoute, RibEvent, RouteAttrs, VrfId};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

const ETH: u32 = 1;
const GRE: u32 = 2;
const LAN: u32 = 3;
const HUB: &str = "interface gre0\n ip nhrp network-id 1\n ip nhrp holdtime 60\n ip nhrp redirect\n ip nhrp shortcut\n ip nhrp map multicast dynamic\n";
const SPOKE: &str = "interface gre0\n ip nhrp network-id 1\n ip nhrp holdtime 60\n ip nhrp shortcut\n ip nhrp nhs dynamic nbma 192.0.2.1\n ip nhrp map multicast 192.0.2.1\n";

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn nbma(r: usize) -> IpAddr {
    ip(&format!("192.0.2.{r}"))
}
fn tun(r: usize) -> IpAddr {
    ip(&format!("10.255.0.{r}"))
}
fn lan(r: usize) -> Prefix {
    format!("192.168.{r}.0/24").parse().unwrap()
}
fn host(r: usize) -> IpAddr {
    ip(&format!("192.168.{r}.9"))
}

struct Node {
    e: Engine,
    ifaces: Ifaces,
    conf: Config,
    gre: BTreeMap<u32, Gre>,
    neighbors: BTreeMap<IpAddr, IpAddr>,
    routes: BTreeMap<Prefix, To>,
    /// The address of the NAT that it is behind.
    nat: Option<IpAddr>,
    /// What strongSwan was asked for.
    ipsec: Vec<Out>,
    events: Vec<String>,
    multicast: usize,
    prepared: usize,
    /// There is traffic to the neighbors, but so many times the kernel does not see it.
    busy: Option<usize>,
    /// How often neighbors and routes have been set.
    changes: usize,
    /// Another process is about to take over; what it will find in the socket.
    held: Option<Vec<(IpAddr, Vec<u8>)>>,
}

thread_local! {
    /// Before every step, a new process takes the place of the one that is to make it.
    static HANDOVERS: Cell<bool> = const { Cell::new(false) };
}

struct Net {
    now: Instant,
    nodes: Vec<Node>,
    cut: BTreeSet<usize>,
    /// Names in the DNS.
    names: BTreeMap<String, Vec<IpAddr>>,
    /// All NHRP packets: from, to, content.
    log: Vec<(usize, usize, Packet)>,
}

fn iface(ifindex: u32, name: &str, addr: &str) -> InterfaceInfo {
    let (a, l) = addr.split_once('/').unwrap();
    InterfaceInfo {
        ifindex,
        name: name.into(),
        vrf: VrfId::DEFAULT,
        mtu: 1500,
        mac: vec![],
        admin_up: true,
        oper_up: true,
        kind: String::new(),
        parent: 0,
        speed: None,
        loopback: false,
        broadcast: false,
        pointopoint: false,
        multicast: true,
        addrs: vec![InterfaceAddr { addr: ip(a), len: l.parse().unwrap(), peer: None }],
    }
}

fn selected(prefix: Prefix, via: Option<(Option<IpAddr>, u32)>) -> RedistributedRoute {
    let nh = |(g, i)| match g {
        Some(g) => NextHop { ifindex: i, ..NextHop::gateway(g) },
        None => NextHop::interface(i),
    };
    let route = via.map(|v| RouteAttrs::new(NextHopGroup::new(vec![nh(v)], false), 1));
    RedistributedRoute { prefix, proto: Proto::Static, route }
}

impl Net {
    /// The first is the hub.
    fn new(confs: &[&str]) -> Net {
        let mut n = Net { now: Instant::now(), nodes: vec![], cut: BTreeSet::new(), names: BTreeMap::new(), log: vec![] };
        for (i, c) in confs.iter().enumerate() {
            let r = i + 1;
            let mut ifaces = Ifaces::default();
            let all = [iface(ETH, "eth0", &format!("192.0.2.{r}/24")), iface(GRE, "gre0", &format!("10.255.0.{r}/32")), iface(LAN, "lan0", &format!("192.168.{r}.1/24"))];
            all.into_iter().for_each(|x| ifaces.update(&RibEvent::Interface(x)));
            let mut e = Engine::default();
            e.seed(r as u64);
            let mut routes = vec![selected(lan(r), Some((None, LAN))), selected("192.0.2.0/24".parse().unwrap(), Some((None, ETH)))];
            if i == 0 {
                routes.extend((2..=confs.len()).map(|r| selected(lan(r), Some((Some(tun(r)), GRE)))));
            } else {
                routes.extend(["192.168.0.0/16", "10.255.0.0/24"].map(|p| selected(p.parse().unwrap(), Some((Some(tun(1)), GRE)))));
            }
            e.redistributed(&routes, n.now);
            let gre = [(GRE, Gre { link: ETH, local: Some(format!("192.0.2.{r}").parse().unwrap()) })].into();
            let (neighbors, routes) = Default::default();
            n.nodes.push(Node { e, ifaces, conf: Config::default(), gre, neighbors, routes, nat: None, ipsec: vec![], events: vec![], multicast: 0, prepared: 0, busy: None, changes: 0, held: None });
            n.conf(i, c);
        }
        n
    }

    /// The engine of another process, that knows what the RIB says.
    fn successor(&self, i: usize) -> Engine {
        let old = &self.nodes[i].e;
        let mut e = Engine::default();
        (e.ask, e.debug) = (old.ask, old.debug.clone());
        e.seed(i as u64 + 1);
        // It does not tell of routes behind ours.
        old.routes.iter().filter(|r| !old.installed.contains_key(r.0)).for_each(|(p, r)| e.routes.set(*p, Some(*r)));
        e
    }

    /// Another process goes on with it.
    fn replace(&mut self, i: usize) {
        let mut e = self.successor(i);
        let n = &mut self.nodes[i];
        read(&mut handed(|to| write(to, &n.e)), &mut e, &n.conf, self.now, |r| panic!("{}", r.kind())).unwrap();
        assert_eq!(e.all(), n.e.all());
        assert!(e.out.is_empty(), "{:?}", e.out);
        n.e = e;
    }

    /// The same, if it is always to be so.
    fn step(&mut self, i: usize) {
        if HANDOVERS.get() && self.nodes[i].e.out.is_empty() {
            self.replace(i);
            let n = &mut self.nodes[i];
            let before = n.e.all();
            n.e.refresh(&n.conf, &n.ifaces, &n.gre, self.now);
            assert!(n.e.out.is_empty(), "{:?}", n.e.out);
            assert_eq!(n.e.all(), before);
        }
    }

    /// Replace the configuration.
    fn conf(&mut self, i: usize, t: &str) {
        self.step(i);
        let mut c = Config::default();
        parse(t).iter().filter(|l| !l.line.starts_with("interface")).for_each(|l| c.configure(l).unwrap());
        self.nodes[i].e.ask = c.event_socket.is_some();
        self.nodes[i].conf = c;
        self.refresh(i);
    }
    fn refresh(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        n.e.refresh(&n.conf, &n.ifaces, &n.gre, self.now);
        self.settle();
    }
    fn change(&mut self, i: usize, ifindex: u32, f: impl FnOnce(&mut InterfaceInfo)) {
        self.step(i);
        f(self.nodes[i].ifaces.ifs.get_mut(&ifindex).unwrap());
        self.refresh(i);
    }
    /// The engine of a node, whose output is acted on.
    fn at<T>(&mut self, i: usize, f: impl FnOnce(&mut Engine, Instant) -> T) -> T {
        self.step(i);
        let r = f(&mut self.nodes[i].e, self.now);
        self.settle();
        r
    }

    fn outside(&self, i: usize) -> IpAddr {
        self.nodes[i].nat.unwrap_or(match self.nodes[i].gre[&GRE].local {
            Some(a) => a.into(),
            None => self.nodes[i].ifaces.get(ETH).unwrap().addrs[0].addr,
        })
    }

    fn settle(&mut self) {
        while let Some(i) = self.nodes.iter().position(|n| !n.e.out.is_empty()) {
            for o in std::mem::take(&mut self.nodes[i].e.out) {
                self.nodes[i].changes += matches!(o, Out::Neighbor { .. } | Out::Route { .. }) as usize;
                match o {
                    Out::Send { ifindex, to, ethertype, data } => {
                        assert_eq!(ifindex, GRE);
                        let from = self.outside(i);
                        let Some(j) = (0..self.nodes.len()).find(|j| self.outside(*j) == to) else { continue };
                        if ethertype != ETHERTYPE {
                            self.nodes[j].multicast += 1;
                            continue;
                        }
                        self.log.push((i, j, Packet::decode(&data).unwrap()));
                        if !self.cut.contains(&i) && !self.cut.contains(&j) {
                            if let Some(h) = &mut self.nodes[j].held {
                                h.push((from, data));
                                continue;
                            }
                            self.step(j);
                            self.nodes[j].e.receive(GRE, from, &data, self.now);
                        }
                    }
                    Out::Neighbor { addr, nbma, .. } => match nbma {
                        Some(n) => drop(self.nodes[i].neighbors.insert(addr, n)),
                        None => drop(self.nodes[i].neighbors.remove(&addr)),
                    },
                    Out::Usage(k) => {
                        let used = match &mut self.nodes[i].busy {
                            Some(0) => true,
                            Some(n) => {
                                *n -= 1;
                                false
                            }
                            None => self.nodes[i].e.cache[&k].used,
                        };
                        self.nodes[i].e.idle(&k, Duration::from_secs(if used { 1 } else { 50 }), self.now);
                    }
                    Out::Route { prefix, to } => {
                        let was = self.nodes[i].routes.contains_key(&prefix);
                        match to {
                            Some(t) => drop(self.nodes[i].routes.insert(prefix, t)),
                            None => assert!(was && self.nodes[i].routes.remove(&prefix).is_some()),
                        }
                    }
                    Out::Resolve { ifindex, id, name } => {
                        let a = name.parse().ok().map(|a| vec![a]).or_else(|| self.names.get(&name).cloned());
                        self.nodes[i].e.resolved(ifindex, id, a, self.now);
                    }
                    Out::Prepare { .. } => self.nodes[i].prepared += 1,
                    Out::Link { ifindex, link } => {
                        self.nodes[i].gre.get_mut(&ifindex).unwrap().link = link;
                        self.refresh(i);
                    }
                    Out::Event(t) => self.nodes[i].events.push(t),
                    o => self.nodes[i].ipsec.push(o),
                }
            }
        }
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + Duration::from_millis(ms);
        let mut steps = 0;
        while let Some(t) = self.nodes.iter().filter(|n| n.held.is_none()).filter_map(|n| n.e.deadline()).min().filter(|t| *t <= end) {
            steps += 1;
            assert!(steps < 100_000, "it never rests");
            self.now = self.now.max(t);
            for i in (0..self.nodes.len()).filter(|i| self.nodes[*i].held.is_none()).collect::<Vec<_>>() {
                self.at(i, |e, now| e.tick(now));
            }
        }
        self.now = end;
    }

    /// The hub has passed on a packet between LANs, back into the tunnel.
    fn redirect(&mut self, from: usize, to: IpAddr) {
        let mut p = vec![0x45; 28];
        let IpAddr::V4(a) = host(from) else { unreachable!() };
        let IpAddr::V4(b) = to else { unreachable!() };
        p[12..16].copy_from_slice(&a.octets());
        p[16..20].copy_from_slice(&b.octets());
        self.at(0, |e, _| e.redirect(GRE, &p));
    }

    fn kind(&self, i: usize, a: IpAddr) -> Kind {
        self.nodes[i].e.cache.get(&(GRE, a)).map_or(Kind::Invalid, |e| e.cur.kind)
    }
    fn count(&self, k: Pk) -> usize {
        self.log.iter().filter(|p| p.2.kind == k).count()
    }
    fn route(&self, i: usize, p: Prefix) -> Option<To> {
        self.nodes[i].routes.get(&p).cloned()
    }
}

fn via(r: usize) -> Option<To> {
    Some(To::Via { gateway: tun(r), ifindex: GRE })
}

#[test]
fn registration() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    assert_eq!((n.nodes[1].prepared, n.kind(1, tun(2))), (1, Kind::Local));
    n.run(1000);
    for i in [1, 2] {
        assert_eq!(n.kind(0, tun(i + 1)), Kind::Dynamic);
        assert_eq!(n.nodes[0].neighbors[&tun(i + 1)], nbma(i + 1));
        assert_eq!(n.route(0, Prefix::host(tun(i + 1))), Some(To::Interface { ifindex: GRE, mtu: 0 }));
        assert_eq!(n.kind(i, tun(1)), Kind::Nhs);
        assert_eq!(n.nodes[i].neighbors, [(tun(1), nbma(1))].into());
    }
    // Every third of the hold time.
    n.log.clear();
    n.run(200_000);
    assert_eq!((n.count(Pk::RegistrationRequest), n.count(Pk::RegistrationReply)), (20, 20));

    // A spoke that is gone is forgotten after the hold time; the hub, when it has not
    // answered for a while.
    n.cut.insert(1);
    n.run(61_000);
    assert_eq!((n.kind(0, tun(2)), n.kind(0, tun(3)), n.kind(1, tun(1))), (Kind::Invalid, Kind::Dynamic, Kind::Invalid));
    assert!(n.nodes[1].neighbors.is_empty() && n.nodes[1].routes.is_empty());
    assert_eq!(n.nodes[0].routes.len(), 1);
    n.log.clear();
    n.run(600_000);
    let tries = n.log.iter().filter(|p| p.0 == 1).count();
    assert!((20..40).contains(&tries), "{tries}");
    n.cut.clear();
    n.run(65_000);
    assert_eq!((n.kind(0, tun(2)), n.kind(1, tun(1))), (Kind::Dynamic, Kind::Nhs));

    // Off: nothing is left.
    n.conf(1, "interface gre0\n ip nhrp holdtime 60\n");
    assert!(n.nodes[1].e.cache.is_empty() && n.nodes[1].e.peers.is_empty() && n.nodes[1].routes.is_empty());
    assert_eq!(n.nodes[1].e.deadline(), None);
    n.conf(1, SPOKE);
    n.conf(1, "");
    assert!(n.nodes[1].e.ifs.is_empty() && n.nodes[1].e.cache.is_empty());
    assert_eq!(n.nodes[1].e.deadline(), None);
}

#[test]
fn interfaces() {
    let mut n = Net::new(&[HUB, SPOKE]);
    n.run(1000);
    n.change(1, GRE, |i| i.oper_up = false);
    assert!(n.nodes[1].e.cache.is_empty() && n.nodes[1].neighbors.is_empty());
    n.change(1, GRE, |i| i.oper_up = true);
    n.run(1000);
    assert_eq!((n.kind(1, tun(1)), n.nodes[1].prepared), (Kind::Nhs, 2));

    // Another address inside, and then outside.
    n.change(1, GRE, |i| i.addrs[0].addr = tun(12));
    n.run(1000);
    assert_eq!((n.kind(1, tun(2)), n.kind(1, tun(12)), n.kind(0, tun(12))), (Kind::Invalid, Kind::Local, Kind::Dynamic));
    n.nodes[1].gre.get_mut(&GRE).unwrap().local = Some("192.0.2.77".parse().unwrap());
    n.refresh(1);
    n.run(1000);
    assert_eq!(n.nodes[0].neighbors[&tun(12)], ip("192.0.2.77"));

    // The address comes from the interface below if the tunnel has none.
    n.nodes[1].gre.get_mut(&GRE).unwrap().local = None;
    n.refresh(1);
    n.run(1000);
    assert_eq!(n.nodes[0].neighbors[&tun(12)], nbma(2));
    n.nodes[1].gre.get_mut(&GRE).unwrap().link = 0;
    n.refresh(1);
    assert!(n.nodes[1].e.cache.is_empty());
    n.conf(1, &format!("{SPOKE} tunnel source eth0\n"));
    n.run(1000);
    assert_eq!((n.nodes[1].gre[&GRE].link, n.kind(1, tun(1))), (ETH, Kind::Nhs));

    // The interface is gone.
    n.nodes[1].ifaces.update(&RibEvent::InterfaceGone { ifindex: GRE, name: "gre0".into() });
    n.refresh(1);
    assert!(n.nodes[1].e.ifs.is_empty() && n.nodes[1].e.peers.is_empty() && n.nodes[1].routes.is_empty());
}

#[test]
fn maps_and_mtu() {
    let map = "interface gre0\n ip nhrp network-id 1\n ip nhrp map 10.255.0.2 192.0.2.2\n ip nhrp map 10.255.0.50 local\n ip nhrp mtu 1400\n";
    let mut n = Net::new(&[map, &SPOKE.replace("shortcut", "mtu opennhrp")]);
    n.run(1000);
    assert_eq!((n.kind(0, tun(2)), n.kind(0, tun(50))), (Kind::Static, Kind::Local));
    assert_eq!(n.nodes[0].neighbors[&tun(2)], nbma(2));
    // Better than what the other one says.
    let reply = n.log.iter().find(|p| p.2.kind == Pk::RegistrationReply).unwrap().2.clone();
    assert_eq!((reply.cies()[0].code, n.kind(1, tun(1))), (crate::packet::code::PROHIBITED, Kind::Invalid));
    n.conf(0, "interface gre0\n ip nhrp network-id 1\n ip nhrp mtu 1400\n");
    assert_eq!((n.kind(0, tun(2)), n.kind(0, tun(50))), (Kind::Invalid, Kind::Invalid));
    n.run(70_000);
    assert_eq!((n.kind(0, tun(2)), n.kind(1, tun(1))), (Kind::Dynamic, Kind::Nhs));
    // It has 1500 below, which is nothing to tell.
    n.change(1, ETH, |i| i.mtu = 1476);
    n.run(1000);
    assert_eq!(n.route(0, Prefix::host(tun(2))), Some(To::Interface { ifindex: GRE, mtu: 1392 }));
}

#[test]
fn shortcuts() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE, SPOKE]);
    n.run(1000);
    n.log.clear();
    n.redirect(2, host(3));
    n.run(100);
    assert_eq!((n.count(Pk::TrafficIndication), n.route(1, lan(3))), (1, via(3)));
    assert_eq!(n.nodes[1].neighbors[&tun(3)], nbma(3));
    // The other one knows the way to the tunnel address, but not to the LAN.
    assert_eq!((n.nodes[2].neighbors[&tun(2)], n.route(2, lan(2))), (nbma(2), None));
    n.redirect(3, host(2));
    n.run(100);
    assert_eq!(n.route(2, lan(2)), via(2));
    assert_eq!(n.log.iter().filter(|p| p.2.kind == Pk::ResolutionReply && p.0 == 0).count(), 1);
    // What was asked for by itself goes, and the prefix stays.
    n.run(5000);
    assert_eq!(n.nodes[1].e.shortcuts.keys().copied().collect::<Vec<_>>(), [lan(3)]);

    // With traffic it is renewed, by the hub as before: it knows if the place is another one.
    n.at(1, |e, now| e.neighbor_state(&(GRE, tun(3)), false, true, now));
    n.log.clear();
    n.run(200_000);
    assert_eq!(n.route(1, lan(3)), via(3));
    assert!(n.log.iter().any(|p| (p.0, p.1, p.2.kind) == (1, 0, Pk::ResolutionRequest)));
    // The kernel is mistaken about it.
    n.nodes[1].neighbors.clear();
    n.at(1, |e, _| e.neighbor_at(&(GRE, tun(3)), nbma(3)));
    assert!(n.nodes[1].neighbors.is_empty());
    n.at(1, |e, _| e.neighbor_at(&(GRE, tun(3)), ip("0.0.0.0")));
    assert_eq!(n.nodes[1].neighbors[&tun(3)], nbma(3));
    // Now and then the kernel does not know better than that it has not been used for long.
    for _ in 0..5 {
        n.nodes[1].busy = Some(2);
        n.run(60_000);
        assert_eq!((n.route(1, lan(3)), n.nodes[1].busy), (via(3), Some(0)));
    }
    n.nodes[1].busy = None;
    // Without, it ends.
    n.at(1, |e, now| e.neighbor_state(&(GRE, tun(3)), false, false, now));
    n.run(130_000);
    assert_eq!((n.route(1, lan(3)), n.route(2, lan(2))), (None, None));
    assert_eq!((n.kind(1, tun(3)), n.kind(1, tun(1))), (Kind::Invalid, Kind::Nhs));
    assert!(n.nodes[1].e.shortcuts.is_empty());

    // Nobody answers; then nothing stays.
    n.cut.insert(3);
    n.redirect(2, host(4));
    n.run(29_000);
    assert_eq!(n.nodes[1].e.shortcuts.len(), 1);
    n.run(2000);
    assert!(n.nodes[1].e.shortcuts.is_empty());

    // Not wanted: no request, and no answer.
    n.cut.clear();
    n.conf(2, &SPOKE.replace(" ip nhrp shortcut\n", ""));
    n.run(1000);
    n.log.clear();
    n.redirect(3, host(2));
    n.redirect(2, host(3));
    n.run(100);
    assert_eq!((n.count(Pk::TrafficIndication), n.count(Pk::ResolutionReply)), (2, 0));
    n.conf(0, &HUB.replace(" ip nhrp redirect\n", ""));
    n.redirect(2, host(3));
    assert_eq!(n.count(Pk::TrafficIndication), 2);
}

#[test]
fn changed_routes() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE, SPOKE]);
    n.run(1000);
    n.redirect(2, host(3));
    n.redirect(2, host(4));
    n.run(2000);
    assert_eq!((n.route(1, lan(3)), n.route(1, lan(4))), (via(3), via(4)));
    // Our own route being selected is nothing new.
    let ours = RedistributedRoute { proto: Proto::Nhrp, ..selected(lan(3), Some((Some(tun(3)), GRE))) };
    n.at(1, |e, now| e.redistributed(&[ours], now));
    n.run(5000);
    assert_eq!(n.route(1, lan(3)), via(3));

    // A changed route: those with traffic are asked for again, others go.
    n.at(1, |e, now| e.neighbor_state(&(GRE, tun(3)), false, true, now));
    n.at(1, |e, now| e.redistributed(&[selected("192.168.0.0/16".parse().unwrap(), Some((Some(tun(1)), GRE)))], now));
    n.run(5000);
    assert_eq!((n.route(1, lan(3)), n.route(1, lan(4))), (via(3), None));
    // Withdrawn.
    n.at(1, |e, now| e.redistributed(&[selected("192.168.0.0/16".parse().unwrap(), None)], now));
    assert_eq!(n.route(1, lan(3)), None);

    // The commands.
    n.at(1, |e, now| e.redistributed(&[selected("192.168.0.0/16".parse().unwrap(), Some((Some(tun(1)), GRE)))], now));
    n.redirect(2, host(3));
    n.run(2000);
    assert_eq!((n.at(1, |e, now| e.clear_shortcuts(true, now)), n.at(1, |e, now| e.clear_shortcuts(false, now))), (0, 1));
    assert!(n.nodes[1].e.shortcuts.is_empty() && n.route(1, lan(3)).is_none());
    assert_eq!((n.at(0, |e, now| e.clear_cache(false, now)), n.kind(0, tun(2))), (3, Kind::Invalid));
    n.run(21_000);
    assert_eq!(n.kind(0, tun(2)), Kind::Dynamic);
    n.at(1, |e, _| e.stop());
    assert!(n.nodes[1].neighbors.is_empty());
}

/// Also after a change, which may lead elsewhere, traffic is noticed in time.
#[test]
fn use_noticed_after_a_change() {
    for busy in [None, Some(2)] {
        let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
        n.run(1000);
        n.redirect(2, host(3));
        n.run(100);
        n.nodes[1].busy = busy;
        n.at(1, |e, now| e.purge(lan(3), false, now));
        n.run(5000);
        assert_eq!(n.route(1, lan(3)), busy.and(via(3)));
    }
}

#[test]
fn purge() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.run(1000);
    n.redirect(2, host(3));
    n.run(2000);
    let mut q = Packet::new(Pk::PurgeRequest, nbma(3), tun(3), tun(2));
    q.body = crate::packet::Cie { prefix: 24, proto: Some(host(3)), ..Default::default() }.bytes();
    let data = q.encode(None);
    n.at(1, |e, now| e.receive(GRE, nbma(3), &data, now));
    assert_eq!((n.route(1, lan(3)), n.count(Pk::PurgeReply)), (None, 1));
    // The address itself, and only by the one that it is at.
    q.body = crate::packet::Cie { proto: Some(tun(3)), ..Default::default() }.bytes();
    let data = q.encode(None);
    n.at(1, |e, now| e.receive(GRE, nbma(9), &data, now));
    assert_eq!(n.kind(1, tun(3)), Kind::Dynamic);
    n.at(1, |e, now| e.receive(GRE, nbma(3), &data, now));
    assert_eq!(n.kind(1, tun(3)), Kind::Invalid);
}

#[test]
fn network_address_translation() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.nodes[1].nat = Some(ip("198.51.100.1"));
    n.nodes[2].nat = Some(ip("198.51.100.2"));
    n.run(1000);
    let e = &n.nodes[0].e.cache[&(GRE, tun(2))].cur;
    assert_eq!((e.peer, e.nat, e.claimed), (n.nodes[1].nat, n.nodes[1].nat, Some(nbma(2))));
    assert_eq!(n.nodes[1].e.ifs[&GRE].nat, n.nodes[1].nat);
    n.redirect(2, host(3));
    n.run(1000);
    assert_eq!((n.route(1, lan(3)), n.nodes[1].neighbors[&tun(3)]), (via(3), ip("198.51.100.2")));
    assert_eq!(n.nodes[2].neighbors[&tun(2)], ip("198.51.100.1"));
    let e = &n.nodes[1].e.cache[&(GRE, tun(3))].cur;
    assert_eq!(e.claimed, Some(nbma(3)));
    // And when it is renewed.
    n.at(1, |e, now| e.neighbor_state(&(GRE, tun(3)), false, true, now));
    n.run(200_000);
    assert_eq!((n.route(1, lan(3)), n.nodes[1].neighbors[&tun(3)]), (via(3), ip("198.51.100.2")));
}

#[test]
fn authentication() {
    let with = |c: &str, p: &str| format!("{c} ip nhrp authentication {p}\n");
    let mut n = Net::new(&[&with(HUB, "secret"), &with(SPOKE, "secret"), &with(SPOKE, "wrong"), SPOKE]);
    n.run(10_000);
    assert_eq!([1, 2, 3].map(|i| n.kind(i, tun(1))), [Kind::Nhs, Kind::Invalid, Kind::Invalid]);
    assert_eq!([2, 3, 4].map(|r| n.kind(0, tun(r))), [Kind::Dynamic, Kind::Invalid, Kind::Invalid]);
    assert!(n.log.iter().any(|p| (p.0, p.1, p.2.kind, p.2.error_code()) == (0, 2, Pk::Error, 11)));
    n.conf(2, &with(SPOKE, "secret"));
    n.run(65_000);
    assert_eq!(n.kind(2, tun(1)), Kind::Nhs);
    // Requests that the hub passes on have it once.
    n.redirect(2, host(3));
    n.run(1000);
    assert_eq!(n.route(1, lan(3)), via(3));
    assert!(n.log.iter().all(|p| p.2.exts.iter().filter(|e| e.0 & 0x3fff == ext::AUTHENTICATION).count() <= 1));
}

fn sa(l: IpAddr, r: IpAddr, ike: u32, child: u32) -> Sa {
    Sa { local: Some(l), remote: Some(r), id: format!("CN={r}"), cert: vec![0xab, 1], local_cert: vec![], ike, child }
}

#[test]
fn ipsec() {
    let with = |c: &str| format!("{c} tunnel protection vici profile dmvpn fallback-profile old\n");
    let mut n = Net::new(&[&with(HUB), &with(SPOKE)]);
    n.run(60_000);
    // Nothing is sent without it, and it is asked for, for the hub with priority.
    assert!(n.log.is_empty());
    let first = Out::Initiate { profile: "dmvpn".into(), local: nbma(2), remote: nbma(1), prio: true };
    assert!((2..=4).contains(&n.nodes[1].ipsec.len()) && n.nodes[1].ipsec.iter().all(|o| *o == first), "{:?}", n.nodes[1].ipsec);
    n.at(0, |e, now| e.sa_up(sa(nbma(1), nbma(2), 1, 10), now));
    n.at(1, |e, now| e.sa_up(sa(nbma(2), nbma(1), 2, 20), now));
    n.run(1000);
    assert_eq!((n.kind(0, tun(2)), n.kind(1, tun(1))), (Kind::Dynamic, Kind::Nhs));
    let (t, j) = n.nodes[0].e.show_dmvpn();
    assert!(t.contains("192.0.2.1                192.0.2.2                n      1    CN=192.0.2.2"), "{t}");
    assert_eq!(j[0]["sas"], 1);
    // A new key: both exist for a while.
    n.at(1, |e, now| e.sa_up(sa(nbma(2), nbma(1), 2, 21), now));
    n.at(1, |e, now| e.sa_down(20, now));
    n.run(1000);
    assert_eq!(n.kind(1, tun(1)), Kind::Nhs);
    // It is gone.
    n.at(1, |e, now| e.sa_down(21, now));
    assert_eq!((n.kind(1, tun(1)), n.nodes[1].neighbors.len()), (Kind::Invalid, 0));
    n.at(0, |e, now| e.sas_lost(now));
    assert_eq!((n.kind(0, tun(2)), n.nodes[0].e.vcs.len()), (Kind::Invalid, 0));

    // Without priority: the second profile after 15 s.
    n.nodes[0].ipsec.clear();
    n.conf(0, &format!("{} ip nhrp map 10.255.0.2 192.0.2.2\n", with(HUB)));
    n.run(1100);
    assert_eq!(n.nodes[0].ipsec.len(), 1);
    assert!(!n.nodes[0].neighbors.contains_key(&tun(2)));
    n.run(15_000);
    assert_eq!(n.nodes[0].ipsec[1], Out::Initiate { profile: "old".into(), local: nbma(1), remote: nbma(2), prio: false });
    n.at(0, |e, now| e.sa_up(sa(nbma(1), nbma(2), 3, 30), now));
    n.run(100);
    assert_eq!(n.nodes[0].neighbors[&tun(2)], nbma(2));
    // A static one stays known.
    n.at(0, |e, now| e.sa_down(30, now));
    assert_eq!((n.kind(0, tun(2)), n.nodes[0].neighbors.len()), (Kind::Static, 0));

    n.nodes[0].ipsec.clear();
    n.conf(0, HUB);
    assert_eq!(n.nodes[0].ipsec, ["dmvpn", "old"].map(|p| Out::Terminate { profile: p.into() }));
}

#[test]
fn ipsec_address_change() {
    let with = |c: &str| format!("{c} tunnel protection vici profile dmvpn\n");
    let mut n = Net::new(&[&with(HUB), &with(SPOKE)]);
    n.at(0, |e, now| e.sa_up(sa(nbma(1), nbma(2), 1, 10), now));
    n.at(1, |e, now| e.sa_up(sa(nbma(2), nbma(1), 2, 20), now));
    n.run(1000);
    assert_eq!(n.kind(0, tun(2)), Kind::Dynamic);
    // MOBIKE: the hub ends it, so that the spoke starts again from its new address.
    n.nodes[0].ipsec.clear();
    n.at(0, |e, now| e.sa_up(sa(nbma(1), nbma(7), 1, 10), now));
    assert_eq!((&n.nodes[0].ipsec[..], n.kind(0, tun(2))), (&[Out::TerminateIke(1)][..], Kind::Invalid));
    // A hub that does not answer for long: maybe because of IPsec.
    n.cut.insert(0);
    n.nodes[1].ipsec.clear();
    n.run(200_000);
    assert_eq!(n.nodes[1].ipsec, [Out::TerminateIke(2)]);
}

#[test]
fn authorization() {
    let mut n = Net::new(&[&format!("nhrp event socket /run/events\n{HUB}"), SPOKE]);
    n.run(1000);
    let t = n.nodes[0].events[0].clone();
    for l in ["event=authorize-binding", "type=dynamic", "old_type=invalid", "num_nhs=0", "interface=gre0", "local_addr=10.255.0.1", "local_nbma=192.0.2.1", "remote_addr=10.255.0.2", "remote_nbma=192.0.2.2"] {
        assert!(t.lines().any(|x| x == l), "{l}: {t}");
    }
    assert!(t.ends_with("\n\n") && n.nodes[0].neighbors.is_empty());
    let id = |n: &Net| n.nodes[0].events.last().unwrap().lines().next().unwrap()[8..].parse::<u32>().unwrap();
    // No answer is a no; the next registration asks again.
    n.run(10_000);
    assert_eq!(n.kind(0, tun(2)), Kind::Invalid);
    n.run(11_000);
    assert_eq!(n.nodes[0].events.len(), 2);
    let i = id(&n);
    n.at(0, |e, now| e.authorized(i, false, now));
    assert!(n.nodes[0].e.cache.keys().all(|k| k.1 != tun(2)));
    n.run(20_000);
    let i = id(&n);
    n.at(0, |e, now| e.authorized(i + 9, true, now));
    assert!(n.nodes[0].neighbors.is_empty());
    n.at(0, |e, now| e.authorized(i, true, now));
    assert_eq!(n.nodes[0].neighbors[&tun(2)], nbma(2));
    // Known: no more questions.
    let k = n.nodes[0].events.len();
    n.run(100_000);
    assert_eq!((n.nodes[0].events.len(), n.kind(0, tun(2))), (k, Kind::Dynamic));
}

#[test]
fn multicast() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.run(1000);
    let mut p = vec![0x45; 28];
    p[12..20].copy_from_slice(&[10, 255, 0, 1, 224, 0, 0, 5]);
    n.at(0, |e, _| e.multicast(GRE, &p));
    assert_eq!([0, 1, 2].map(|i| n.nodes[i].multicast), [0, 1, 1]);
    n.nodes[1].e.multicast(GRE, &p);
    assert!(matches!(&n.nodes[1].e.out[..], [Out::Send { ethertype: IPV4, data, .. }] if *data == p));
    n.settle();
    assert_eq!([0, 1, 2].map(|i| n.nodes[i].multicast), [1, 1, 1]);
}

#[test]
fn servers_by_name() {
    let c = SPOKE.replace("nbma 192.0.2.1", "nbma hubs.example");
    let mut n = Net::new(&[HUB, HUB, &c]);
    n.run(4000);
    assert_eq!(n.nodes[2].e.peers.len(), 0);
    // It is asked for again, and all addresses are used; both hubs may have the same name.
    n.names.insert("hubs.example".into(), vec![nbma(1), nbma(2)]);
    n.run(3000);
    assert_eq!([1, 2].map(|r| n.kind(2, tun(r))), [Kind::Nhs, Kind::Nhs]);
    assert_eq!([0, 1].map(|i| n.kind(i, tun(3))), [Kind::Dynamic, Kind::Dynamic]);
    let (t, j) = n.nodes[2].e.show("nhs", false).unwrap();
    assert!(t.contains("gre0     hubs.example             192.0.2.2        10.255.0.2"), "{t}");
    assert_eq!(j["attr"]["entriesCount"], 2);
    n.names.insert("hubs.example".into(), vec![nbma(2)]);
    n.run((2 * 3600 + 60) * 1000);
    assert_eq!([1, 2].map(|r| n.kind(2, tun(r))), [Kind::Invalid, Kind::Nhs]);
}

#[test]
fn errors() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.run(1000);
    let mut q = Packet::new(Pk::ResolutionRequest, nbma(2), tun(2), host(3));
    q.hops = 0;
    let data = q.encode(None);
    n.log.clear();
    n.at(0, |e, now| e.receive(GRE, nbma(2), &data, now));
    assert_eq!((n.log.len(), n.log[0].2.kind, n.log[0].2.error_code()), (1, Pk::Error, 15));
    // An extension that must be known, and is not.
    (q.hops, q.exts) = (9, vec![(0x8000 | 77, vec![])]);
    let data = q.encode(None);
    n.at(0, |e, now| e.receive(GRE, nbma(2), &data, now));
    assert_eq!(n.log.len(), 1);
    // Round and round it goes.
    (q.dst, q.exts) = (host(3), vec![(0x8000 | ext::FORWARD_NHS, crate::packet::Cie { nbma: Some(nbma(3)), proto: Some(tun(3)), ..Default::default() }.bytes())]);
    let data = q.encode(None);
    n.at(0, |e, now| e.receive(GRE, nbma(2), &data, now));
    assert_eq!(n.log.len(), 1);

    // A server says that there is no such place: do not ask for a while.
    n.at(1, |e, now| e.initiate_shortcut(ip("192.168.99.1"), now));
    let q = n.log.iter().rev().find(|p| p.2.kind == Pk::ResolutionRequest).unwrap().2.clone();
    let mut e = Packet::new(Pk::Error, nbma(1), tun(1), tun(2));
    (e.id, e.body) = ((crate::packet::error::UNREACHABLE as u32) << 16, q.quote());
    let data = e.encode(None);
    n.at(1, |e, now| e.receive(GRE, nbma(1), &data, now));
    assert_eq!(n.route(1, Prefix::host(ip("192.168.99.1"))), Some(To::Reject));
    let (t, _) = n.nodes[1].e.show("shortcut", false).unwrap();
    assert!(t.contains("negative 192.168.99.1/32"), "{t}");
    n.run(100_000);
    assert!(!n.nodes[1].routes.values().any(|r| *r == To::Reject));

    for l in 0..data.len() {
        n.at(1, |e, now| e.receive(GRE, nbma(1), &data[..l], now));
    }
    n.at(0, |e, now| e.receive(9, nbma(2), &data, now));
}

#[test]
fn ipv6_inside() {
    let v6 = |c: &str| c.replace(" ip nhrp", " ipv6 nhrp");
    let mut n = Net::new(&["", ""]);
    for i in 0..2 {
        n.nodes[i].ifaces.ifs.get_mut(&GRE).unwrap().addrs.push(InterfaceAddr { addr: ip(&format!("2001:db8::{}", i + 1)), len: 128, peer: None });
        n.conf(i, &v6([HUB, SPOKE][i]));
    }
    n.run(1000);
    assert_eq!((n.kind(0, ip("2001:db8::2")), n.kind(1, ip("2001:db8::1"))), (Kind::Dynamic, Kind::Nhs));
    assert_eq!(n.nodes[1].neighbors, [(ip("2001:db8::1"), nbma(1))].into());
    assert!(n.nodes[0].routes.contains_key(&Prefix::host(ip("2001:db8::2"))));
    let e = &n.nodes[1].e;
    assert_eq!((&e.show("cache", false).unwrap().0[..], e.show("cache", true).unwrap().1["attr"]["entriesCount"].clone()), ("% No entries\n", 2.into()));
}

#[test]
fn displays() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.run(1000);
    n.redirect(2, host(3));
    n.run(100);
    let e = &n.nodes[1].e;
    let (t, j) = e.show("cache", false).unwrap();
    let want = "Iface    Type     Protocol                 NBMA                     Claimed NBMA             Flags  Identity\n\
                gre0     nhs      10.255.0.1               192.0.2.1                192.0.2.1                 T     \n\
                gre0     local    10.255.0.2               192.0.2.2                192.0.2.2                       -\n\
                gre0     dynamic  10.255.0.3               192.0.2.3                192.0.2.3                 T     \n";
    assert_eq!(t, want);
    assert_eq!((j["attr"]["entriesCount"].as_u64(), j["table"][2]["type"].as_str(), j["table"][2]["timeout"].as_bool()), (Some(3), Some("dynamic"), Some(true)));
    let (t, j) = e.show("shortcut", false).unwrap();
    assert!(t.contains("dynamic  192.168.3.0/24           10.255.0.3"), "{t}");
    assert_eq!(j["table"][0]["via"], "10.255.0.3");
    let (t, j) = e.show("opennhrp", false).unwrap();
    assert!(t.starts_with("Status: ok\n\nType: nhs\nFlags: up\nProtocol-Address: 10.255.0.1/32\nNBMA-Address: 192.0.2.1\n\nType: local\n"), "{t}");
    assert_eq!(j["attr"]["status"], "ok");
    assert!(e.show("nonsense", false).is_none());
}

/// Everything above, with a new process before every step.
#[test]
fn processes_come_and_go() {
    HANDOVERS.set(true);
    registration();
    interfaces();
    maps_and_mtu();
    shortcuts();
    changed_routes();
    use_noticed_after_a_change();
    purge();
    network_address_translation();
    authentication();
    ipsec();
    ipsec_address_change();
    authorization();
    multicast();
    servers_by_name();
    errors();
    ipv6_inside();
}

impl Net {
    /// Nobody works for so long; then a new process goes on, or the old one.
    fn pause(&mut self, i: usize, ms: u64, new: bool) {
        self.nodes[i].held = Some(vec![]);
        self.run(ms);
        if new {
            self.replace(i);
        }
        let h = self.nodes[i].held.take().unwrap();
        self.refresh(i);
        for (from, data) in h {
            self.at(i, |e, now| e.receive(GRE, from, &data, now));
        }
    }
}

#[test]
fn between_two_processes() {
    let mut n = Net::new(&[HUB, SPOKE, SPOKE]);
    n.run(1000);
    n.redirect(2, host(3));
    n.redirect(3, host(2));
    n.run(5000);
    let changes = |n: &Net| n.nodes.iter().map(|n| n.changes).collect::<Vec<_>>();
    let before = changes(&n);
    for i in [0, 1, 2] {
        for new in [false, true] {
            n.pause(i, 5000, new);
            for i in [1, 2] {
                n.at(i, |e, now| e.neighbor_state(&(GRE, tun(4 - i)), false, true, now));
            }
            n.run(30_000);
            assert_eq!(changes(&n), before, "{i} {new}");
        }
    }
    assert_eq!((n.route(1, lan(3)), n.route(2, lan(2))), (via(3), via(2)));
    // Nobody has registered more often than usual.
    let registered = n.log.iter().filter(|p| p.2.kind == Pk::RegistrationRequest).count();
    assert!((20..=24).contains(&registered), "{registered}");

    // The route that a shortcut is about has changed, and the old process did not hear of it.
    let mut e = n.successor(1);
    let n1 = &n.nodes[1];
    e.routes.set(lan(3), Some((Some(tun(1)), GRE)));
    read(&mut handed(|to| write(to, &n1.e)), &mut e, &n1.conf, n.now, |_| Ok(())).unwrap();
    n.nodes[1].e = e;
    n.log.clear();
    n.run(3000);
    // It asks again, by the hub, and has the way until then.
    assert_eq!((n.count(Pk::ResolutionRequest), n.route(1, lan(3))), (2, via(3)));
    assert_eq!(n.nodes[1].changes, before[1]);
}

/// The answer to a question for the DNS goes to the old process.
#[test]
fn between_question_and_answer() {
    let mut n = Net::new(&[HUB, ""]);
    let mut c = Config::default();
    parse(SPOKE).iter().filter(|l| !l.line.starts_with("interface")).for_each(|l| c.configure(l).unwrap());
    let i = &mut n.nodes[1];
    i.conf = c;
    i.e.refresh(&i.conf, &i.ifaces, &i.gre, n.now);
    assert!(std::mem::take(&mut i.e.out).iter().any(|o| matches!(o, Out::Resolve { .. })));
    let mut e = Engine::default();
    read(&mut handed(|to| write(to, &i.e)), &mut e, &i.conf, n.now, |_| Ok(())).unwrap();
    i.e = e;
    n.run(1000);
    assert_eq!(n.kind(1, tun(1)), Kind::Nhs);
}

#[test]
fn records_of_the_first_version() {
    let with = |c: &str| format!("{c} tunnel protection vici profile dmvpn fallback-profile old\n ip nhrp map 10.255.0.8 192.0.2.8\n ip nhrp authentication secret\n");
    let mut n = Net::new(&[&with(HUB), &with(SPOKE), &with(SPOKE)]);
    for (i, j, c) in [(0, 1, 10), (0, 2, 11), (1, 0, 20), (2, 0, 30), (1, 2, 21), (2, 1, 31)] {
        n.at(i, |e, now| e.sa_up(sa(nbma(i + 1), nbma(j + 1), c, c + 100), now));
    }
    n.run(3000);
    n.redirect(2, host(3));
    n.run(50);
    // One that is asked for in vain, and a binding that is to be judged.
    n.cut.insert(0);
    n.at(1, |e, now| e.initiate_shortcut(ip("192.168.77.1"), now));
    n.nodes[1].e.ask = true;
    let mut q = Packet::new(Pk::RegistrationRequest, nbma(3), tun(9), tun(2));
    (q.id, q.body) = (7, crate::packet::Cie { hold: 60, ..Default::default() }.bytes());
    let data = q.encode(Some(b"\0\0\0\x01secret"));
    n.at(1, |e, now| e.receive(GRE, nbma(3), &data, now));
    let i = &n.nodes[1];
    let e = &i.e;
    assert!(e.cache.values().any(|e| e.new.is_some() && e.event.is_some()) && e.shortcuts.len() > 1 && e.vcs.len() == 2 && e.requests.len() == 1, "{}", e.all());
    let (s, _t) = std::os::unix::net::UnixStream::pair().unwrap();
    let local = Local { out: vec![1, 2], partial: vec![3], retry: Some(n.now) };
    let sockets = |to: &mut module_api::handover::Out, l: &Local| {
        ["tunnels", "netlink", "neighbors"].iter().try_for_each(|k| to.put_with(k, &(), &[s.as_fd()]))?;
        to.put_with("nflog", &5u16, &[s.as_fd()])?;
        to.put_with("multicast nflog", &6u16, &[s.as_fd()])?;
        to.put_with("vici", l, &[s.as_fd()])?;
        to.put_with("events", l, &[])
    };
    let now = records(|to| sockets(to, &local).and_then(|()| write(to, e)));
    golden("src/handover.json", &now, s.as_fd(), |from| {
        let mut e = n.successor(1);
        let mut l = None;
        read(from, &mut e, &i.conf, n.now, |r| {
            if r.kind() == "vici" {
                l = Some(r.get::<Local>()?);
            }
            Ok(())
        })
        .unwrap();
        assert!(e.out.is_empty());
        records(|to| sockets(to, &l.unwrap()).and_then(|()| write(to, &e)))
    });
}
