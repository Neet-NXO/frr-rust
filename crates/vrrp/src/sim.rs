//! Several routers on one network in simulated time.

use crate::config::Config;
use crate::engine::{Engine, Out, State};
use crate::handover::{read, write};
use crate::packet::{virtual_mac, Advert};
use module_api::config::parse;
use proto_rt::records::{golden, handed, records};
use proto_rt::{Ifaces, Sock};
use rib_api::{InterfaceAddr, InterfaceInfo, RibEvent, VrfId};
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::time::{Duration, Instant};

const BASE: u32 = 1;
const V4: u32 = 2;
const V6: u32 = 3;

struct Node {
    e: Engine,
    ifaces: Ifaces,
    conf: Config,
    joined: BTreeSet<(u32, bool)>,
    /// Shared interfaces that are held down.
    down: BTreeMap<u32, bool>,
    ra: BTreeSet<u32>,
    announced: Vec<Vec<u8>>,
    /// Sending fails.
    broken: bool,
    /// Another process is about to take over; what it will find in the socket.
    held: Option<Vec<(bool, IpAddr, Vec<u8>)>>,
}

thread_local! {
    /// Before every step, a new process takes the place of the one that is to make it.
    static HANDOVERS: Cell<bool> = const { Cell::new(false) };
}

const NONE: [Option<Sock>; 2] = [None, None];

/// Everything but what is to be done.
fn all(e: &Engine) -> String {
    format!("{:?}\n{:?}\n{:?}", e.groups, e.joined, e.timers.iter().collect::<Vec<_>>())
}

struct Net {
    now: Instant,
    nodes: Vec<Node>,
    cut: BTreeSet<usize>,
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn iface(ifindex: u32, name: &str, mac: [u8; 6], parent: u32, addrs: &[String]) -> InterfaceInfo {
    let a = addrs.iter().map(|a| {
        let (a, l) = a.split_once('/').unwrap();
        InterfaceAddr { addr: ip(a), len: l.parse().unwrap(), peer: None }
    });
    InterfaceInfo {
        ifindex,
        name: name.into(),
        vrf: VrfId::DEFAULT,
        mtu: 1500,
        mac: mac.to_vec(),
        admin_up: true,
        oper_up: true,
        kind: String::new(),
        parent,
        speed: None,
        loopback: false,
        broadcast: true,
        pointopoint: false,
        multicast: true,
        addrs: a.collect(),
    }
}

const CONF: &str = "interface eth0\n vrrp 5\n vrrp 5 ip 10.0.0.100\n vrrp 5 ipv6 2001:db8::100\n";

impl Net {
    fn new(confs: &[&str]) -> Net {
        let mut n = Net { now: Instant::now(), nodes: vec![], cut: BTreeSet::new() };
        for (i, c) in confs.iter().enumerate() {
            let r = i + 1;
            let mut ifaces = Ifaces::default();
            for x in [
                iface(BASE, "eth0", [2, 0, 0, 0, 0, r as u8], 0, &[format!("10.0.0.{r}/24"), format!("fe80::{r}/64")]),
                iface(V4, "vr4", virtual_mac(false, 5), BASE, &["10.0.0.100/24".into()]),
                iface(V6, "vr6", virtual_mac(true, 5), BASE, &["2001:db8::100/64".into(), format!("fe80::a:{r}/64")]),
            ] {
                ifaces.update(&RibEvent::Interface(x));
            }
            let (joined, down, ra) = Default::default();
            n.nodes.push(Node { e: Engine::default(), ifaces, conf: Config::default(), joined, down, ra, announced: vec![], broken: false, held: None });
            n.conf(i, c);
        }
        n
    }

    /// Replace the configuration.
    fn conf(&mut self, i: usize, t: &str) {
        let mut c = Config::default();
        for l in parse(t).iter().filter(|l| !l.line.starts_with("interface")) {
            c.configure(l).unwrap();
        }
        self.nodes[i].conf = c;
        self.refresh(i);
        self.settle();
    }

    /// Another process goes on with it.
    fn replace(&mut self, i: usize) {
        let n = &mut self.nodes[i];
        let mut e = Engine::default();
        read(&mut handed(|to| write(to, &n.e, &NONE)), &mut e, &mut [None, None]).unwrap();
        assert_eq!(all(&e), all(&n.e));
        n.e = e;
    }

    /// The same, if it is always to be so.
    fn step(&mut self, i: usize) {
        if HANDOVERS.get() && self.nodes[i].e.out.is_empty() {
            let owes = all(&self.nodes[i].e).contains("pending: true");
            self.replace(i);
            let n = &mut self.nodes[i];
            n.e.refresh(&n.conf, &n.ifaces, self.now);
            // It has nothing to say but what the old one could not say.
            assert!(n.e.out.is_empty() || owes, "{:?}", n.e.out);
        }
    }

    fn receive(&mut self, i: usize, v6: bool, src: IpAddr, data: Vec<u8>) {
        if let Some(h) = &mut self.nodes[i].held {
            return h.push((v6, src, data));
        }
        self.step(i);
        self.nodes[i].e.receive(v6, src, BASE, Some(255), &data, self.now);
    }

    /// The old process waits for a new one.
    fn hold(&mut self, i: usize) {
        self.nodes[i].held = Some(vec![]);
    }

    /// The new one goes on, or the old one does.
    fn release(&mut self, i: usize, new: bool) {
        if new {
            self.replace(i);
            self.refresh(i);
            assert!(self.nodes[i].e.out.is_empty());
        }
        for (v6, src, data) in self.nodes[i].held.take().unwrap() {
            self.receive(i, v6, src, data);
        }
        self.settle();
    }

    fn refresh(&mut self, i: usize) {
        if HANDOVERS.get() && self.nodes[i].e.out.is_empty() {
            self.replace(i);
        }
        let n = &mut self.nodes[i];
        n.e.refresh(&n.conf, &n.ifaces, self.now);
    }

    fn change(&mut self, i: usize, ifindex: u32, f: impl FnOnce(&mut InterfaceInfo)) {
        f(self.nodes[i].ifaces.ifs.get_mut(&ifindex).unwrap());
        self.refresh(i);
        self.settle();
    }

    fn settle(&mut self) {
        while let Some(i) = self.nodes.iter().position(|n| !n.e.out.is_empty()) {
            for o in std::mem::take(&mut self.nodes[i].e.out) {
                match o {
                    Out::Join { ifindex, v6, on: true } => assert!(self.nodes[i].joined.insert((ifindex, v6))),
                    Out::Join { ifindex, v6, on: false } => assert!(self.nodes[i].joined.remove(&(ifindex, v6))),
                    Out::RouterAdverts { ifindex, on: true } => assert!(self.nodes[i].ra.insert(ifindex)),
                    Out::RouterAdverts { ifindex, on: false } => assert!(self.nodes[i].ra.remove(&ifindex)),
                    Out::Protodown { ifindex, on } => {
                        self.nodes[i].down.insert(ifindex, on);
                        if let Some(x) = self.nodes[i].ifaces.ifs.get_mut(&ifindex) {
                            x.oper_up = !on;
                        }
                        self.refresh(i);
                    }
                    Out::Frame { key, data, .. } => {
                        if self.nodes[i].broken {
                            self.nodes[i].e.failed(&key, true, self.now);
                        } else {
                            self.nodes[i].announced.push(data);
                        }
                    }
                    Out::Advert { key, src, data, .. } => {
                        if self.nodes[i].broken {
                            self.nodes[i].e.failed(&key, false, self.now);
                            continue;
                        }
                        for j in (0..self.nodes.len()).filter(|j| *j != i) {
                            if !self.cut.contains(&i) && !self.cut.contains(&j) && self.nodes[j].joined.contains(&(BASE, key.2)) {
                                self.receive(j, key.2, src, data.clone());
                            }
                        }
                    }
                }
            }
        }
    }

    fn run(&mut self, ms: u64) {
        let end = self.now + Duration::from_millis(ms);
        let mut steps = 0;
        let deadline = |n: &Node| if n.held.is_some() { n.e.overlap_deadline() } else { n.e.deadline() };
        while let Some(t) = self.nodes.iter().filter_map(deadline).min().filter(|t| *t <= end) {
            steps += 1;
            assert!(steps < 100_000, "it never rests");
            self.now = self.now.max(t);
            for i in 0..self.nodes.len() {
                if self.nodes[i].held.is_some() {
                    self.nodes[i].e.overlap(self.now);
                } else {
                    self.step(i);
                    self.settle();
                    self.nodes[i].e.tick(self.now);
                }
                self.settle();
            }
        }
        self.now = end;
    }

    fn state(&self, i: usize, v6: bool) -> State {
        self.nodes[i].e.groups[&("eth0".to_string(), 5)].routers[v6 as usize].state
    }
    /// Masters for IPv4 and IPv6.
    fn masters(&self) -> [Vec<usize>; 2] {
        [false, true].map(|v6| (0..self.nodes.len()).filter(|i| self.state(*i, v6) == State::Master).collect())
    }
    fn stats(&self, i: usize, v6: bool) -> crate::engine::Stats {
        self.nodes[i].e.groups[&("eth0".to_string(), 5)].routers[v6 as usize].stats.clone()
    }
}

fn with(s: &str) -> String {
    s.split(';').fold(CONF.to_string(), |c, l| c + " vrrp 5 " + l.trim() + "\n")
}

use State::*;

#[test]
fn election_and_failure() {
    let mut n = Net::new(&[&with("priority 200"), &with("priority 100"), CONF]);
    assert_eq!((n.state(0, false), n.state(0, true)), (Backup, Backup));
    assert_eq!(n.nodes[0].down, [(V4, true), (V6, true)].into());
    // 3 s and a skew that is less for the higher priority.
    n.run(3200);
    assert!(n.masters().concat().is_empty());
    n.run(20);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    assert_eq!(n.nodes[0].down, [(V4, false), (V6, false)].into());
    assert_eq!(n.nodes[0].ra, [V6].into());
    assert_eq!((n.nodes[0].announced.len(), n.stats(0, false).announced), (2, 1));
    n.run(20_000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    assert_eq!((n.stats(0, false).sent, n.stats(1, false).received), (21, 21));

    // It is gone without a word. Of two equal ones, the first wins.
    n.cut.insert(0);
    n.run(3700);
    assert_eq!(n.masters(), [vec![0, 1], vec![0, 1]]);
    // It returns, and has not noticed anything.
    n.cut.clear();
    n.run(1100);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    assert!(n.nodes[1].ra.is_empty() && n.nodes[1].down[&V6]);

    // A farewell makes it quick.
    n.conf(0, &with("shutdown"));
    assert_eq!((n.state(0, false), n.nodes[0].down[&V4]), (Initialize, true));
    n.run(620);
    assert_eq!([n.masters()[0].len(), n.masters()[1].len()], [1, 1]);
}

#[test]
fn preemption() {
    let mut n = Net::new(&[&with("priority 200; shutdown"), CONF]);
    n.run(5000);
    assert_eq!(n.masters(), [vec![1], vec![1]]);
    // No join while shut down.
    assert!(n.nodes[0].joined.is_empty());
    n.conf(0, "interface eth0\n vrrp 5 priority 200\n vrrp 5 ip 10.0.0.100\n vrrp 5 ipv6 2001:db8::100\n no vrrp 5 preempt\n");
    n.run(20_000);
    assert_eq!(n.masters(), [vec![1], vec![1]]);
    n.conf(0, &with("priority 200"));
    n.run(5000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    // A lower priority hands over in time.
    n.conf(0, &with("priority 50"));
    n.run(5000);
    assert_eq!(n.masters(), [vec![1], vec![1]]);
    // Without its configuration it is out, and the interface stays down.
    n.conf(1, "");
    assert!(n.nodes[1].down[&V4] && n.nodes[1].joined.is_empty());
    n.run(1000);
    assert_eq!(n.state(0, false), Master);
}

#[test]
fn intervals() {
    // The backup follows the interval of the master in version 3.
    let mut n = Net::new(&[&with("priority 200; advertisement-interval 100"), CONF]);
    n.run(5000);
    let g = &n.nodes[1].e.groups[&("eth0".to_string(), 5)];
    assert_eq!((g.routers[0].master_interval, g.times(false)), (10, (6, 36)));
    n.cut.insert(0);
    n.run(370);
    assert_eq!(n.state(1, false), Master);
    n.cut.clear();
    // It sends more often from now on.
    n.conf(0, &with("priority 200; advertisement-interval 40000"));
    n.run(100_000);
    let before = n.stats(0, false).sent;
    n.conf(0, &with("priority 200; advertisement-interval 100"));
    n.run(1010);
    assert_eq!(n.stats(0, false).sent, before + 10);

    // In version 2 the intervals have to be the same.
    let v2 = |s: &str| format!("interface eth0\n vrrp 5 version 2\n vrrp 5 ip 10.0.0.100\n vrrp 5 {s}\n");
    let mut n = Net::new(&[&v2("priority 200"), &v2("advertisement-interval 2000")]);
    n.run(20_000);
    assert_eq!(n.masters()[0], [0, 1]);
    n.conf(1, &v2("advertisement-interval 1000"));
    n.run(2000);
    assert_eq!(n.masters()[0], [0]);
    assert_eq!(n.state(0, true), Initialize);
    // Version 3 does not understand it.
    n.conf(1, CONF);
    n.run(20_000);
    assert_eq!(n.masters()[0], [0, 1]);
}

#[test]
fn checksums() {
    let mut n = Net::new(&[&with("priority 200"), &CONF.replace(" vrrp 5\n", " vrrp 5\n no vrrp 5 checksum-with-ipv4-pseudoheader\n")]);
    n.run(10_000);
    // It only matters for IPv4.
    assert_eq!(n.masters(), [vec![0, 1], vec![0]]);
}

#[test]
fn interfaces() {
    let mut n = Net::new(&[&with("priority 200"), CONF]);
    // Without an address on the interface below, there is no IPv4.
    n.change(0, BASE, |i| {
        i.addrs.remove(0);
    });
    assert_eq!((n.state(0, false), n.state(0, true)), (Initialize, Backup));
    n.run(4000);
    assert_eq!(n.masters(), [vec![1], vec![0]]);
    n.change(0, BASE, |i| i.addrs.push(InterfaceAddr { addr: ip("10.0.0.1"), len: 24, peer: None }));
    n.run(4000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);

    // The link fails: nothing is sent, and all is said again afterwards.
    n.change(0, V4, |i| i.oper_up = false);
    let (sent, said) = (n.stats(0, false).sent, n.stats(0, false).announced);
    n.run(10_000);
    assert_eq!((n.stats(0, false).sent, n.masters()[0].len()), (sent, 2));
    n.change(0, V4, |i| i.oper_up = true);
    assert_eq!(n.stats(0, false).announced, said + 1);
    n.run(1000);
    assert_eq!(n.masters()[0], [0]);

    // The shared interface goes and returns under another index.
    let mut i = n.nodes[0].ifaces.ifs.remove(&V4).unwrap();
    n.refresh(0);
    n.settle();
    assert_eq!(n.state(0, false), Initialize);
    i.ifindex = 9;
    n.nodes[0].ifaces.ifs.insert(9, i);
    n.refresh(0);
    n.settle();
    n.run(4000);
    assert_eq!((n.masters()[0].clone(), n.nodes[0].down[&9]), (vec![0], false));

    // Another address is announced at once.
    let said = n.stats(0, false).announced;
    n.conf(0, &with("priority 200; ip 10.0.0.101"));
    assert_eq!(n.stats(0, false).announced, said + 1);
    n.conf(0, "interface eth0\n vrrp 5 priority 200\n");
    assert_eq!((n.state(0, false), n.state(0, true)), (Initialize, Initialize));
}

#[test]
fn unusable_for_a_while() {
    // Addresses cannot be used right after the interface has come up.
    let mut n = Net::new(&[CONF]);
    n.nodes[0].broken = true;
    n.run(4500);
    assert_eq!((n.state(0, true), n.stats(0, true).sent, n.stats(0, true).announced), (Master, 0, 0));
    n.nodes[0].broken = false;
    n.run(300);
    assert_eq!((n.stats(0, true).sent, n.stats(0, true).announced), (1, 1));
}

#[test]
fn autoconfiguration() {
    let mut n = Net::new(&["vrrp default priority 150\nvrrp autoconfigure\n", CONF]);
    n.run(5000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    let g = &n.nodes[0].e.groups[&("eth0".to_string(), 5)];
    assert!(g.auto && g.conf.priority == 150);
    assert_eq!(g.routers[1].addrs, [ip("2001:db8::100")]);
    assert_eq!(n.nodes[0].conf.config(), "vrrp autoconfigure\nvrrp default priority 150\n!\n");
    // Configuration by hand has precedence.
    n.conf(0, "vrrp autoconfigure\ninterface eth0\n vrrp 5 ip 10.0.0.100\n");
    let g = &n.nodes[0].e.groups[&("eth0".to_string(), 5)];
    assert!(!g.auto && g.routers[1].addrs.is_empty());
    n.conf(0, "vrrp autoconfigure version 2\n");
    n.run(1);
    assert_eq!((n.state(0, false), n.state(0, true)), (Backup, Initialize));
    n.conf(0, "");
    assert!(n.nodes[0].e.groups.is_empty());
}

#[test]
fn strangers() {
    let mut n = Net::new(&[&with("priority 100")]);
    n.run(4000);
    let a = Advert { version: 3, vrid: 5, priority: 250, interval: 100, addrs: vec![ip("10.0.0.100")] };
    let src = ip("10.0.0.9");
    let good = a.encode(src, true);
    let now = n.now;
    let e = &mut n.nodes[0].e;
    e.receive(false, src, BASE, Some(254), &good, now);
    e.receive(false, src, BASE, None, &good, now);
    e.receive(false, src, V4, Some(255), &good, now);
    e.receive(false, src, BASE, Some(255), &good[..9], now);
    e.receive(false, src, BASE, Some(255), &[], now);
    e.receive(false, ip("10.0.0.1"), BASE, Some(255), &a.encode(ip("10.0.0.1"), true), now);
    e.receive(false, src, BASE, Some(255), &Advert { vrid: 6, ..a.clone() }.encode(src, true), now);
    assert_eq!((n.state(0, false), n.stats(0, false).received), (Master, 0));
    // The master answers one that stops, so that no other one takes over.
    let sent = n.stats(0, false).sent;
    n.nodes[0].e.receive(false, src, BASE, Some(255), &Advert { priority: 0, ..a }.encode(src, true), now);
    assert_eq!((n.state(0, false), n.stats(0, false).sent), (Master, sent + 1));
    n.nodes[0].e.receive(false, src, BASE, Some(255), &good, now);
    assert_eq!(n.state(0, false), Backup);
}

#[test]
fn displays() {
    let mut n = Net::new(&[&with("priority 200")]);
    n.run(4000);
    let e = &n.nodes[0].e;
    let s = e.show(None, None);
    for l in ["Virtual MAC (v6)                        00:00:5e:00:02:05", "Primary IP (v4)                         10.0.0.1", "Master Down Interval (v4)               3210 ms"] {
        assert!(s.contains(l), "{s}");
    }
    assert_eq!(e.show(Some("eth1"), None) + &e.show(None, Some(6)), "");
    let j = e.show_json(Some("eth0"), Some(5));
    assert_eq!((&j[0]["v4"]["status"], &j[0]["v6"]["stats"]["neighborAdverTx"]), (&"Master".into(), &1.into()));
    assert!(e.show_summary(None, None).contains("eth0"));
}

/// Priority 255: the addresses belong to this router.
#[test]
fn owner() {
    let mut n = Net::new(&[&with("priority 255"), &with("priority 254")]);
    // It does not wait, and nobody ever takes over from it.
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    assert_eq!((n.stats(0, false).sent, n.stats(0, false).announced), (1, 1));
    n.run(20_000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    n.conf(0, &with("shutdown"));
    n.run(1000);
    assert_eq!(n.masters(), [vec![1], vec![1]]);
    // It returns, and does not care for `preempt` of the others.
    n.conf(1, &format!("{} no vrrp 5 preempt\n", with("priority 254")));
    n.conf(0, &with("priority 255"));
    n.run(10);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    // It sends from an address that the others have in reserve.
    n.change(0, BASE, |i| i.addrs[0].addr = ip("10.0.0.100"));
    let had = n.stats(1, false).received;
    n.run(20_000);
    assert_eq!((n.masters(), n.stats(1, false).received), ([vec![0], vec![0]], had + 20));
    // Also while it is only a backup so far.
    n.conf(1, &with("priority 254"));
    n.conf(0, &with("priority 50"));
    n.run(20_000);
    assert_eq!(n.masters()[1], [1]);
    n.conf(0, &with("priority 255"));
    n.run(10);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    assert!(n.nodes[0].conf.config().contains(" vrrp 5 priority 255\n"));
}

/// Everything above, with a new process before every step.
#[test]
fn processes_come_and_go() {
    HANDOVERS.set(true);
    election_and_failure();
    preemption();
    intervals();
    checksums();
    interfaces();
    unusable_for_a_while();
    autoconfiguration();
    strangers();
    displays();
    owner();
}

/// Nobody notices that there is no process that works for longer than others wait.
#[test]
fn between_two_processes() {
    let c = "advertisement-interval 10";
    let mut n = Net::new(&[&with(&format!("priority 200; {c}")), &with(c)]);
    n.run(5000);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    for i in [0, 1] {
        for new in [false, true] {
            let before = [0, 1].map(|i| (n.stats(i, false), n.stats(i, true)));
            n.hold(i);
            n.run(1000);
            n.release(i, new);
            n.run(1000);
            assert_eq!(n.masters(), [vec![0], vec![0]]);
            for (i, (v4, v6)) in before.into_iter().enumerate() {
                for (old, v6) in [(v4, false), (v6, true)] {
                    let s = n.stats(i, v6);
                    assert_eq!((s.transitions, s.announced), (old.transitions, old.announced));
                    assert_eq!((s.sent - old.sent, s.received - old.received), if i == 0 { (200, 0) } else { (0, 200) });
                }
            }
        }
    }
    // The master dies meanwhile.
    n.hold(1);
    n.cut.insert(0);
    n.run(500);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
    n.release(1, true);
    n.run(1);
    assert_eq!(n.masters(), [vec![0, 1], vec![0, 1]]);
    // One that is better appears, and is heard afterwards.
    n.hold(1);
    n.cut.clear();
    n.run(500);
    assert_eq!(n.masters(), [vec![0, 1], vec![0, 1]]);
    n.release(1, true);
    assert_eq!(n.masters(), [vec![0], vec![0]]);
}

#[test]
fn records_of_the_first_version() {
    let mut n = Net::new(&[&with("priority 200; ip 10.0.0.101")]);
    n.run(5000);
    let s = Sock::udp(false).unwrap();
    let copy = || Some(Sock::from_fd(s.as_fd().try_clone_to_owned().unwrap(), true, 0));
    let now = records(|to| write(to, &n.nodes[0].e, &[None, copy()]));
    golden("src/handover.json", &now, s.as_fd(), |i| {
        let (mut e, mut socks) = (Engine::default(), NONE);
        read(i, &mut e, &mut socks).unwrap();
        records(|to| write(to, &e, &socks))
    });
}
