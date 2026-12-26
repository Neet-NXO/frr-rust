//! Several routers in simulated time.

use crate::config::Config;
use crate::engine::*;
use crate::packet::{self, LabelOp};
use filter::Filters;
use ldp_api::{RemoteLabels, Tunnel};
use module_api::config::parse;
use module_api::handover;
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

struct Node {
    ldp: Ldp,
    /// ifindex to link number.
    links: BTreeMap<u32, usize>,
    peers: BTreeMap<Conn, Option<(usize, Conn)>>,
    label: u32,
    fecs: BTreeMap<Prefix, Vec<FecLabel>>,
    cross: BTreeMap<u32, LabelAction>,
    syncs: BTreeMap<u32, bool>,
    remote: BTreeMap<Tunnel, RemoteLabels>,
    keys: BTreeMap<IpAddr, String>,
}

struct Net {
    now: Instant,
    nodes: Vec<Node>,
    cut: Vec<usize>,
    sent: usize,
}

thread_local! {
    /// Whether another process goes on for each router after each step, and in the middle of
    /// what it receives.
    static REPLACE: Cell<bool> = const { Cell::new(false) };
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}
fn id(n: u8) -> Ipv4Addr {
    [n, n, n, n].into()
}

fn iface(ifindex: u32, addrs: &[String], up: bool) -> InterfaceInfo {
    let addrs = addrs.iter().map(|a| {
        let (a, l) = a.split_once('/').unwrap();
        InterfaceAddr {
            addr: ip(a),
            len: l.parse().unwrap(),
            peer: None,
        }
    });
    InterfaceInfo {
        ifindex,
        name: format!("eth{ifindex}"),
        vrf: VrfId::DEFAULT,
        mtu: 1500,
        mac: vec![],
        admin_up: up,
        oper_up: up,
        kind: String::new(),
        parent: 0,
        speed: None,
        loopback: false,
        broadcast: true,
        pointopoint: false,
        multicast: true,
        addrs: addrs.collect(),
    }
}

fn hops(gws: &[(&str, u32)]) -> RouteAttrs {
    let h = gws.iter().map(|g| NextHop {
        ifindex: g.1,
        ..NextHop::gateway(ip(g.0))
    });
    RouteAttrs::new(NextHopGroup::new(h.collect(), false), 110)
}
fn connected(ifindex: u32) -> RouteAttrs {
    RouteAttrs::new(
        NextHopGroup::new(vec![NextHop::interface(ifindex)], false),
        0,
    )
}

impl Net {
    /// Routers 1 to n in a row: link i connects routers i and i+1, as eth2 of
    /// the first and eth1 of the second, with addresses 10.0.i.(router).
    fn row(n: u8, conf: impl Fn(u8) -> String) -> Net {
        let mut net = Net {
            now: Instant::now(),
            nodes: vec![],
            cut: vec![],
            sent: 0,
        };
        for r in 1..=n {
            net.nodes.push(Node {
                ldp: Ldp::default(),
                links: BTreeMap::new(),
                peers: BTreeMap::new(),
                label: 1000 * r as u32,
                fecs: BTreeMap::new(),
                cross: BTreeMap::new(),
                syncs: BTreeMap::new(),
                remote: BTreeMap::new(),
                keys: BTreeMap::new(),
            });
            for (ifindex, link, there) in [(1, r - 1, r > 1), (2, r, r < n)] {
                if there {
                    net.nodes[r as usize - 1]
                        .links
                        .insert(ifindex, link as usize);
                    net.iface(r, ifindex, true);
                }
            }
            net.configure(r, &conf(r));
            // The routes an IGP would have: all loopbacks and links.
            for t in 1..=n {
                let p = pfx(&format!("{t}.{t}.{t}.{t}/32"));
                let r_ = if t == r {
                    connected(1)
                } else {
                    let (gw, i) = if t > r { (r + 1, 2) } else { (r - 1, 1) };
                    hops(&[(&format!("10.0.{}.{gw}", if t > r { r } else { r - 1 }), i)])
                };
                let now = net.now;
                net.nodes[r as usize - 1]
                    .ldp
                    .route(p, Proto::Ospf, Some(&r_), now);
            }
            net.collect(r as usize - 1);
        }
        net
    }
    fn iface(&mut self, r: u8, ifindex: u32, up: bool) {
        let link = self.nodes[r as usize - 1].links[&ifindex];
        let a = [
            format!("10.0.{link}.{r}/24"),
            format!("fe80::{r}/64"),
            format!("2001:db8:{link}::{r}/64"),
        ];
        let now = self.now;
        let l = &mut self.nodes[r as usize - 1].ldp;
        l.ifaces
            .update(&RibEvent::Interface(iface(ifindex, &a, up)));
        l.interfaces_changed(now);
        self.collect(r as usize - 1);
    }
    /// Lines on top of what is there.
    fn configure(&mut self, r: u8, text: &str) {
        let now = self.now;
        let l = &mut self.nodes[r as usize - 1].ldp;
        let (mut c, mut f): (Config, Filters) = (l.conf.clone(), l.filters.clone());
        for line in parse(text) {
            if f.configure(&line).is_err() {
                assert_eq!(c.configure(&line), Ok(()), "{}", line.line);
            }
        }
        l.set_config(c, f, now);
        self.collect(r as usize - 1);
    }

    /// Do what a router wants done. Everything arrives at once and in order.
    fn collect(&mut self, first: usize) {
        let mut todo = VecDeque::from([first]);
        let mut changed = BTreeSet::new();
        while let Some(i) = todo.pop_front() {
            changed.insert(i);
            for o in std::mem::take(&mut self.nodes[i].ldp.out) {
                self.act(i, o, &mut todo);
            }
            if !self.nodes[i].ldp.out.is_empty() {
                todo.push_back(i);
            }
        }
        if REPLACE.get() {
            changed.into_iter().for_each(|i| self.replace(i));
        }
    }

    /// Another process that has heard the same from the RIB, but nothing else, goes on in
    /// the place of a router. It does so without a word to anybody.
    fn replace(&mut self, i: usize) {
        let now = self.now;
        let old = &mut self.nodes[i].ldp;
        let out = std::mem::take(&mut old.out);
        old.flush(now);
        assert_eq!(old.out, []);
        let (mut new, own) = successor(old);
        same(old, &mut new, "after it was read");
        new.go(own, now);
        assert_eq!(new.out, []);
        same(old, &mut new, "after it has begun to work");
        new.out = out;
        *old = new;
    }

    fn act(&mut self, i: usize, o: Out, todo: &mut VecDeque<usize>) {
        let now = self.now;
        let r = i as u8 + 1;
        let owner = |net: &Net, a: IpAddr| {
            let n = match a {
                IpAddr::V4(a) if a.octets()[0] != 10 => a.octets()[0],
                IpAddr::V4(a) => a.octets()[3],
                IpAddr::V6(a) => a.segments()[7] as u8,
            } as usize;
            (n >= 1 && n <= net.nodes.len()).then(|| n - 1)
        };
        match o {
            Out::LinkHello { ifindex, v6, data } => {
                let Some(link) = self.nodes[i].links.get(&ifindex).copied() else {
                    return;
                };
                if self.cut.contains(&link) {
                    return;
                }
                let src = if v6 {
                    ip(&format!("fe80::{r}"))
                } else {
                    ip(&format!("10.0.{link}.{r}"))
                };
                for j in (0..self.nodes.len()).filter(|j| *j != i) {
                    let to = self.nodes[j]
                        .links
                        .iter()
                        .find(|l| *l.1 == link)
                        .map(|l| *l.0);
                    if let Some(k) = to {
                        self.nodes[j]
                            .ldp
                            .recv_hello(src, true, k, Some(255), &data, now);
                        todo.push_back(j);
                    }
                }
            }
            Out::TargetedHello { src, dst, data } => {
                if let Some(j) = owner(self, dst) {
                    self.nodes[j]
                        .ldp
                        .recv_hello(src, false, 1, Some(250), &data, now);
                    todo.push_back(j);
                }
            }
            Out::Key { peer, key } => {
                self.nodes[i].keys.remove(&peer);
                if let Some(k) = key {
                    self.nodes[i].keys.insert(peer, k);
                }
            }
            Out::Connect {
                conn,
                local,
                remote,
                key,
                ..
            } => {
                // Keys are set at once.
                let has = |n: &Node| {
                    let mut new = n.ldp.out.iter().filter_map(|o| if let Out::Key { peer, key } = o { Some((peer, key)) } else { None });
                    let old = n.keys.get(&local);
                    new.rfind(|k| *k.0 == local).map_or(old, |k| k.1.as_ref()) == key.as_ref()
                };
                let there = owner(self, remote).filter(|j| has(&self.nodes[*j]));
                let Some(j) = there else {
                    self.nodes[i].ldp.closed(conn, now);
                    return;
                };
                let c = self.nodes[j].ldp.accepted(
                    SocketAddr::new(remote, 646),
                    SocketAddr::new(local, 40000),
                    now,
                );
                self.nodes[i].peers.insert(conn, Some((j, c)));
                self.nodes[j].peers.insert(c, Some((i, conn)));
                self.nodes[i].ldp.connected(conn, (40000, 646), now);
                todo.extend([i, j]);
            }
            Out::Send { conn, data } => {
                self.sent += 1;
                if let Some(Some((j, c))) = self.nodes[i].peers.get(&conn).copied() {
                    // In pieces, as TCP may deliver it.
                    for d in data.chunks(if REPLACE.get() { 33 } else { 700 }) {
                        self.nodes[j].ldp.received(c, d, now);
                        if REPLACE.get() {
                            self.replace(j);
                        }
                    }
                    todo.push_back(j);
                }
            }
            Out::Close(conn) => {
                if let Some(Some((j, c))) = self.nodes[i].peers.remove(&conn) {
                    if self.nodes[j].peers.remove(&c).is_some() {
                        self.nodes[j].ldp.closed(c, now);
                        todo.push_back(j);
                    }
                }
            }
            Out::MinTtl { .. } => {}
            Out::AllocateLabels(n) => {
                let start = self.nodes[i].label;
                self.nodes[i].label += n;
                self.nodes[i].ldp.labels(start, n, now);
            }
            Out::Label(l, Some(a)) => drop(self.nodes[i].cross.insert(l, a)),
            Out::Label(l, None) => drop(self.nodes[i].cross.remove(&l)),
            Out::Fec(p, l) if l.is_empty() => drop(self.nodes[i].fecs.remove(&p)),
            Out::Fec(p, l) => drop(self.nodes[i].fecs.insert(p, l)),
            Out::Sync { ifindex, up } => drop(self.nodes[i].syncs.insert(ifindex, up)),
            Out::Remote(t, Some(l)) => drop(self.nodes[i].remote.insert(t, l)),
            Out::Remote(t, None) => assert!(self.nodes[i].remote.remove(&t).is_some()),
        }
    }

    fn run(&mut self, secs: u64) {
        let end = self.now + Duration::from_secs(secs);
        while let Some((t, i)) = self
            .nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| Some((n.ldp.deadline()?, i)))
            .min()
        {
            if t > end {
                break;
            }
            self.now = self.now.max(t);
            self.nodes[i].ldp.tick(self.now);
            self.collect(i);
        }
        self.now = end;
    }

    fn ldp(&self, r: u8) -> &Ldp {
        &self.nodes[r as usize - 1].ldp
    }
    fn up(&self, r: u8, n: u8) -> bool {
        self.ldp(r)
            .nbrs
            .get(&id(n))
            .is_some_and(|n| n.operational())
    }
    /// Follow a packet to a loopback, and return the routers it passes with the
    /// label it leaves them with.
    fn trace(&self, from: u8, to: u8) -> Vec<(u8, Option<u32>)> {
        let p = pfx(&format!("{to}.{to}.{to}.{to}/32"));
        let (mut at, mut label, mut path) = (from, None, vec![]);
        for _ in 0..10 {
            let n = &self.nodes[at as usize - 1];
            if at == to && label.is_none() {
                path.push((at, None));
                break;
            }
            let (gw, l) = match label {
                None => match n.fecs.get(&p) {
                    Some(f) => (f[0].gateway, Some(f[0].label).filter(|l| *l != 3)),
                    None => break,
                },
                Some(l) => match n.cross.get(&l) {
                    Some(LabelAction::Forward(g)) => {
                        let h = g.nexthops()[0];
                        let l = match h.encap {
                            Encap::Mpls(l) => Some(l.as_slice()[0]),
                            _ => None,
                        };
                        (h.gateway.unwrap(), l)
                    }
                    _ => break,
                },
            };
            path.push((at, l));
            let IpAddr::V4(g) = gw else { unreachable!() };
            at = g.octets()[3];
            label = l;
        }
        path
    }
}

/// The engine of the process that takes the place of another one, before it goes on, and what
/// it has heard from the RIB itself.
fn successor(old: &Ldp) -> (Ldp, Ldp) {
    let (mut out, input) = handover::pair(1).unwrap();
    let (mut new, labels) = std::thread::scope(|s| {
        s.spawn(|| {
            out.put("ldp", old).unwrap();
            old.bindings().iter().for_each(|b| out.put("label", &b).unwrap());
            out.finish().unwrap();
        });
        let mut i = input().unwrap();
        let new: Ldp = i.next().unwrap().unwrap().get().unwrap();
        let labels = std::iter::from_fn(|| Some(i.next().unwrap()?.get().unwrap()));
        (new, labels.collect::<BTreeMap<Prefix, _>>())
    });
    new.lib.map = labels;
    let mut own = Ldp::default();
    (own.ifaces, own.auto_id) = (old.ifaces.clone(), old.auto_id);
    for (p, r) in old.bindings().iter().filter_map(|(p, b)| Some((p, b.route.as_ref()?))) {
        let hops = r.hops.iter().map(|h| NextHop { ifindex: h.1, ..NextHop::gateway(h.0) });
        let a = RouteAttrs::new(NextHopGroup::new(hops.collect(), false), 110);
        own.route(*p, r.proto, Some(&a), Instant::now());
    }
    assert_eq!(own.out, []);
    (new.conf, new.filters) = (old.conf.clone(), old.filters.clone());
    (new.ifaces, new.auto_id) = (own.ifaces.clone(), own.auto_id);
    new.debug.clone_from(&old.debug);
    (new, own)
}

/// Two engines do not differ in anything.
#[track_caller]
fn same(a: &mut Ldp, b: &mut Ldp, when: &str) {
    assert!(a.timers.iter().eq(b.timers.iter()), "{when}: {:?}\n{:?}", a.timers, b.timers);
    let text = |l: &mut Ldp| {
        // These are not always in the same order in there.
        let timers = std::mem::take(&mut l.timers);
        let all = format!("{l:?}");
        l.timers = timers;
        all
    };
    let (a, b) = (text(a), text(b));
    if a != b {
        let at = a.bytes().zip(b.bytes()).position(|(a, b)| a != b).unwrap_or_default();
        let part = |s: &str| s.chars().skip(at.saturating_sub(200)).take(300).collect::<String>();
        panic!("{when}:\n{}\n{}", part(&a), part(&b));
    }
}

fn basic(r: u8) -> String {
    format!("mpls ldp\n router-id {r}.{r}.{r}.{r}\n address-family ipv4\n  discovery transport-address {r}.{r}.{r}.{r}\n  interface eth1\n  interface eth2")
}
fn dual(r: u8) -> String {
    format!("{}\n exit-address-family\n address-family ipv6\n  discovery transport-address 2001:db8::{r}\n  interface eth1\n  interface eth2", basic(r))
}

#[test]
fn label_switched_paths() {
    let mut n = Net::row(4, basic);
    n.run(12);
    assert!(n.up(1, 2) && n.up(2, 1) && n.up(3, 4) && !n.up(1, 3));
    // Labeled up to the router before the last (penultimate hop popping).
    let path = n.trace(1, 4);
    assert_eq!(
        path.iter()
            .map(|p| (p.0, p.1.is_some()))
            .collect::<Vec<_>>(),
        [(1, true), (2, true), (3, false), (4, false)]
    );
    let stats = n.ldp(1).nbrs[&id(2)].stats;
    assert!(stats.sent[5] == 4 && stats.received[5] == 4, "{stats:?}");

    // A route goes away and comes back.
    let now = n.now;
    n.nodes[1]
        .ldp
        .route(pfx("4.4.4.4/32"), Proto::Ospf, None, now);
    n.nodes[1].ldp.interfaces_changed(now);
    n.collect(1);
    assert!(n.trace(1, 4).is_empty());
    assert!(!n.ldp(1).bindings()[&pfx("4.4.4.4/32")]
        .received
        .contains_key(&id(2)));
    assert!(n.ldp(2).bindings()[&pfx("4.4.4.4/32")].local.is_none());
    n.nodes[1].ldp.route(
        pfx("4.4.4.4/32"),
        Proto::Ospf,
        Some(&hops(&[("10.0.2.3", 2)])),
        now,
    );
    n.nodes[1].ldp.interfaces_changed(now);
    n.collect(1);
    assert_eq!(n.trace(1, 4).len(), 4);

    // Nothing but keepalives and hellos in the steady state.
    let before = n.sent;
    n.run(600);
    assert!(
        n.up(1, 2) && n.sent - before <= 6 * 11,
        "{}",
        n.sent - before
    );
}

#[test]
fn loss_of_a_neighbor() {
    let mut n = Net::row(3, basic);
    n.run(30);
    assert_eq!(
        (n.nodes[0].syncs.get(&2), n.nodes[1].syncs.get(&1)),
        (Some(&true), Some(&true))
    );
    // Hellos do not get through any more.
    n.cut = vec![1];
    n.run(14);
    assert!(n.up(1, 2));
    n.run(6);
    assert!(n.ldp(1).nbrs.is_empty() && n.trace(1, 3).is_empty() && n.nodes[0].fecs.is_empty());
    assert_eq!(n.nodes[0].syncs[&2], false);
    n.cut.clear();
    n.run(6);
    assert!(n.up(1, 2) && n.trace(1, 3).len() == 3);
    assert_eq!(n.nodes[0].syncs[&2], false);
    n.run(10);
    assert_eq!(n.nodes[0].syncs[&2], true);
    // Interface down: at once.
    n.iface(1, 2, false);
    assert!(n.ldp(1).nbrs.is_empty() && n.nodes[0].cross.is_empty() && !n.up(2, 1));
    n.iface(1, 2, true);
    n.run(6);
    assert!(n.up(1, 2));
    // Withdrawal of the protocol.
    n.configure(1, "no mpls ldp");
    assert!(!n.up(2, 1) && n.ldp(1).nbrs.is_empty() && n.nodes[0].fecs.is_empty());
}

#[test]
fn silent_neighbor() {
    let mut n = Net::row(2, |r| {
        basic(r) + "\n address-family ipv4\n  session holdtime 30\n  discovery hello holdtime 65535"
    });
    n.run(6);
    assert!(n.up(1, 2) && n.ldp(1).nbrs[&id(2)].keepalive == 30);
    // The other side does not notice anything, but is not heard any more.
    n.nodes[1].peers.values_mut().for_each(|p| *p = None);
    n.cut = vec![1];
    n.run(29 + 10);
    assert!(!n.up(1, 2));
}

/// The end of a session does not reach the one that waits for connections.
#[test]
fn a_lost_goodbye() {
    let mut n = Net::row(2, basic);
    n.run(6);
    let now = n.now;
    n.nodes[1].ldp.clear(None, now);
    n.nodes[1].ldp.out.retain(|o| !matches!(o, Out::Send { .. } | Out::Close(_)));
    n.nodes.iter_mut().for_each(|x| x.peers.clear());
    assert!(n.up(1, 2) && !n.up(2, 1));
    n.run(6);
    assert!(n.up(1, 2) && n.up(2, 1));
}

#[test]
fn policies() {
    let mut n = Net::row(3, |r| {
        basic(r)
            + if r == 2 {
                "\n address-family ipv4\n  label local allocate host-routes"
            } else {
                ""
            }
    });
    let now = n.now;
    n.nodes[1].ldp.route(
        pfx("10.9.0.0/16"),
        Proto::Static,
        Some(&hops(&[("10.0.2.3", 2)])),
        now,
    );
    n.run(12);
    let has = |n: &Net, r: u8, p: &str, from: u8| {
        n.ldp(r)
            .bindings()
            .get(&pfx(p))
            .and_then(|b| b.received.get(&id(from)).copied())
    };
    assert!(has(&n, 1, "10.9.0.0/16", 2).is_none() && has(&n, 1, "3.3.3.3/32", 2).is_some());
    n.configure(
        2,
        "mpls ldp\n address-family ipv4\n  no label local allocate host-routes",
    );
    assert!(has(&n, 1, "10.9.0.0/16", 2).is_some());

    // Outgoing: only some prefixes, only to some neighbors.
    n.configure(2, "access-list P permit 3.3.3.3/32\naccess-list N permit 1.1.1.1/32\nmpls ldp\n address-family ipv4\n  label local advertise to N for P");
    assert!(
        has(&n, 1, "10.9.0.0/16", 2).is_none()
            && has(&n, 1, "3.3.3.3/32", 2).is_some()
            && has(&n, 3, "3.3.3.3/32", 2).is_none()
    );
    n.configure(2, "mpls ldp\n address-family ipv4\n  no label local advertise to N for P\n  label local advertise explicit-null");
    assert_eq!(has(&n, 1, "2.2.2.2/32", 2), Some(0));

    // Incoming; what has been refused is asked for again.
    n.configure(1, "access-list P permit 3.3.3.3/32\nmpls ldp\n address-family ipv4\n  label remote accept for P");
    assert!(has(&n, 1, "2.2.2.2/32", 2).is_none() && has(&n, 1, "3.3.3.3/32", 2).is_some());
    n.configure(
        1,
        "mpls ldp\n address-family ipv4\n  no label remote accept for P",
    );
    assert!(has(&n, 1, "2.2.2.2/32", 2).is_some());
}

#[test]
fn ordered_control() {
    let mut n = Net::row(3, |r| basic(r) + "\n exit-address-family\n ordered-control");
    n.nodes[2].links.clear();
    n.run(12);
    // Router 3 is not there, so router 2 has no label for it.
    assert!(n.up(1, 2) && !n.up(2, 3));
    assert!(!n.ldp(1).bindings()[&pfx("3.3.3.3/32")]
        .received
        .contains_key(&id(2)));
    n.nodes[2].links.insert(1, 2);
    n.run(12);
    assert_eq!(n.trace(1, 3).len(), 3);
}

#[test]
fn passwords_and_backoff() {
    let mut n = Net::row(2, |r| {
        basic(r)
            + if r == 2 {
                "\n exit-address-family\n neighbor 1.1.1.1 password x"
            } else {
                ""
            }
    });
    n.run(30);
    assert!(!n.up(1, 2));
    n.configure(1, "mpls ldp\n neighbor 2.2.2.2 password x");
    n.run(6);
    assert!(n.up(1, 2));
    // Change on one side only.
    n.configure(1, "mpls ldp\n neighbor 2.2.2.2 password y");
    n.run(20);
    assert!(!n.up(1, 2) && !n.up(2, 1));
    // Nor does it help to connect before the first hello.
    let mut n = Net::row(2, |r| basic(r) + if r == 1 { "\n exit-address-family\n neighbor 2.2.2.2 password x" } else { "" });
    let at = |a: &str, port| SocketAddr::new(ip(a), port);
    n.nodes[0].ldp.accepted(at("1.1.1.1", 646), at("2.2.2.2", 40000), n.now);
    assert_eq!(n.ldp(1).conns().count(), 1);
    n.run(2);
    assert!(n.ldp(1).nbrs.contains_key(&id(2)) && n.ldp(1).conns().count() == 0);
}

#[test]
fn both_families() {
    let mut n = Net::row(2, dual);
    let now = n.now;
    let p6 = pfx("2001:db8:ffff::/48");
    n.nodes[1]
        .ldp
        .route(p6, Proto::Static, Some(&connected(2)), now);
    n.nodes[0]
        .ldp
        .route(p6, Proto::Ospf6, Some(&hops(&[("fe80::2", 2)])), now);
    n.run(12);
    let s = &n.ldp(1).nbrs[&id(2)];
    assert!(s.operational() && s.is_ipv6() && s.dual);
    // One session carries both, and the next hop is a link-local address.
    assert_eq!(n.nodes[0].fecs[&p6][0].label, 3);
    assert!(n.nodes[0].fecs.contains_key(&pfx("2.2.2.2/32")));
    // They must agree on the transport.
    n.configure(1, "mpls ldp\n dual-stack transport-connection prefer ipv4");
    n.run(20);
    assert!(!n.up(1, 2) && !n.up(2, 1));
    n.configure(2, "mpls ldp\n dual-stack transport-connection prefer ipv4");
    n.run(20);
    assert!(n.up(1, 2) && !n.ldp(1).nbrs[&id(2)].is_ipv6());
}

#[test]
fn targeted_sessions() {
    let mut n = Net::row(3, |r| {
        basic(r)
            + if r == 1 {
                "\n address-family ipv4\n  neighbor 3.3.3.3 targeted"
            } else {
                ""
            }
    });
    n.run(12);
    assert!(!n.up(1, 3));
    n.configure(3, "access-list T permit 1.1.1.1/32\nmpls ldp\n address-family ipv4\n  discovery targeted-hello accept from T");
    n.run(12);
    assert!(n.up(1, 3) && n.up(3, 1));
    n.configure(
        3,
        "mpls ldp\n address-family ipv4\n  no discovery targeted-hello accept",
    );
    assert!(!n.up(1, 3) && n.ldp(3).nbrs.len() == 1);
}

/// What an IGP needs for a remote loop-free alternate.
#[test]
fn labels_of_distant_routers() {
    let accept = "\n address-family ipv4\n  discovery targeted-hello accept";
    let mut n = Net::row(5, |r| basic(r) + if r == 4 { accept } else { "" });
    n.run(12);
    let (t, own): (Tunnel, Tunnel) = ((id(4), pfx("5.5.5.5/32")), (id(4), pfx("4.4.4.4/32")));
    // Router 3 does not want to talk to us.
    n.nodes[0]
        .ldp
        .set_remote([t, own, (id(3), t.1)].into(), n.now);
    n.collect(0);
    n.run(20);
    assert!(n.up(1, 4) && !n.up(1, 3));
    let label = |n: &Net, r: u8, p: &str| n.ldp(r).bindings()[&pfx(p)].local.unwrap();
    // Router 2 with all its addresses.
    let first = label(&n, 2, "4.4.4.4/32");
    let want = RemoteLabels {
        label: label(&n, 4, "5.5.5.5/32"),
        hops: vec![(ip("10.0.1.2"), first), (ip("10.0.2.2"), first)],
    };
    assert_eq!(n.nodes[0].remote.get(&t), Some(&want));
    assert_eq!(n.nodes[0].remote[&own].label, Labels::IMPLICIT_NULL);
    assert_eq!(n.nodes[0].remote.len(), 2);
    // The way to it is gone, and with it the first label.
    n.cut.push(1);
    n.run(60);
    assert!(n.nodes[0].remote.is_empty());
    n.cut.clear();
    n.run(60);
    assert_eq!(n.nodes[0].remote.len(), 2);
    // Nobody needs the session any more.
    n.nodes[0].ldp.set_remote([].into(), n.now);
    n.collect(0);
    assert!(!n.up(1, 4) && n.ldp(1).targets.is_empty());
    n.run(100);
    assert!(n.ldp(4).targets.is_empty() && n.ldp(4).nbrs.len() == 2);
}

#[test]
fn pseudowires() {
    let pw = |peer: u8, extra: &str| {
        format!("l2vpn V type vpls\n member pseudowire mpw0\n  neighbor lsr-id {peer}.{peer}.{peer}.{peer}\n  pw-id 100{extra}")
    };
    let mut n = Net::row(3, |r| {
        basic(r) + "\n" + &if r == 2 { String::new() } else { pw(4 - r, "") }
    });
    n.run(15);
    let ok = |n: &Net, r: u8| {
        let l = n.ldp(r);
        (l.pw_state(&l.pws()[0]), l.pws()[0].control_word)
    };
    assert!(n.up(1, 3));
    assert_eq!((ok(&n, 1), ok(&n, 3)), ((Ok(()), true), (Ok(()), true)));
    // One side does not want control words.
    n.configure(3, &pw(1, "\n  control-word exclude"));
    n.run(1);
    assert_eq!((ok(&n, 1), ok(&n, 3)), ((Ok(()), false), (Ok(()), false)));
    n.configure(3, &pw(1, "\n  control-word include"));
    n.run(1);
    assert_eq!((ok(&n, 1), ok(&n, 3)), ((Ok(()), false), (Ok(()), false)));
    // The path to the other end breaks at one side: the other one is told.
    let now = n.now;
    n.nodes[0]
        .ldp
        .route(pfx("3.3.3.3/32"), Proto::Ospf, None, now);
    n.nodes[0].ldp.clear(Some(ip("2.2.2.2")), now);
    n.collect(0);
    assert_eq!(ok(&n, 3).0, Err("remote not forwarding"));
    n.configure(3, "l2vpn V type vpls\n mtu 1600");
    assert_eq!(ok(&n, 3).0, Err("mtu mismatch between peers"));
    n.configure(3, "no l2vpn V type vpls");
    assert_eq!(ok(&n, 1).0, Err("no remote label"));
}

/// Whatever a neighbor sends, we neither panic nor get stuck.
#[test]
fn garbage() {
    let mut n = Net::row(2, basic);
    n.run(12);
    let mut rng = proto_rt::Rng::new(1);
    for round in 0..if REPLACE.get() { 30 } else { 300 } {
        let (Some(conn), true) = (n.ldp(1).nbrs.get(&id(2)).and_then(|x| x.conn), n.up(1, 2))
        else {
            n.run(130);
            continue;
        };
        let mut b = vec![];
        packet::start_pdu(&mut b, id(2));
        let f = packet::Fec::Prefix(pfx("2.2.2.2/32"));
        let op = [
            LabelOp::Mapping,
            LabelOp::Withdraw,
            LabelOp::Release,
            LabelOp::Request,
        ][round % 4];
        packet::Message {
            id: 1,
            body: packet::Body::Label(packet::LabelMsg::new(op, f, Some(77))),
        }
        .write(&mut b);
        packet::finish_pdu(&mut b);
        for _ in 0..3 {
            let i = rng.range(10, b.len() as u64 - 1) as usize;
            b[i] = rng.u64() as u8;
        }
        let now = n.now;
        n.nodes[0].ldp.received(conn, &b, now);
        n.collect(0);
    }
    n.run(300);
    assert!(n.up(1, 2));
}

#[test]
fn mib() {
    use module_api::snmp::Value::{self, *};
    let mut n = Net::row(3, basic);
    // We are a second old.
    let start = n.now - Duration::from_secs(1);
    n.run(12);
    let walk = |n: &Net, r: u8| {
        let mut o = proto_rt::mib::Objects::default();
        n.ldp(r).mib(start, n.now, &mut o);
        o.0
    };
    /// The columns of a row.
    fn row(o: &BTreeMap<Vec<u32>, Value>, entry: &[u32], index: &[u32]) -> Vec<Value> {
        let at = entry.len();
        let here = |k: &Vec<u32>| k.starts_with(entry) && k[at + 1..] == *index;
        o.iter().filter(|(k, _)| here(k)).map(|v| v.1.clone()).collect()
    }
    let o = walk(&n, 2);
    assert_eq!(o[&vec![1, 1, 1, 0]], OctetString(vec![2, 2, 2, 2]));
    assert_eq!(o[&vec![1, 2, 1, 0]], TimeTicks(100));
    let us = [2, 2, 2, 2, 0, 0, 1];
    let entity = row(&o, &[1, 2, 3, 1], &us);
    assert_eq!(entity.len(), 23);
    assert_eq!(entity[0], OctetString(vec![2, 2, 2, 2, 0, 0]));
    assert_eq!((&entity[5], &entity[8], &entity[9]), (&Gauge32(646), &Gauge32(180), &Gauge32(15)));
    assert_eq!(row(&o, &[1, 2, 4, 1], &us), vec![Counter32(0); 13]);
    let to = |r: u32| [&us[..], &[r, r, r, r, 0, 0]].concat();
    let peer = |r: u8| vec![OctetString(vec![r, r, r, r, 0, 0]), Integer(2), Integer(0), Integer(1), OctetString(vec![r; 4])];
    assert_eq!([row(&o, &[1, 3, 2, 1], &to(1)), row(&o, &[1, 3, 2, 1], &to(3))], [peer(1), peer(3)]);
    let s = [1, 3].map(|r| row(&o, &[1, 3, 3, 1], &to(r)));
    // Operational; the one with the higher address is active.
    assert_eq!([&s[0][1], &s[0][2], &s[1][1], &s[1][2]], [&Integer(5), &Integer(2), &Integer(5), &Integer(3)]);
    assert!(matches!((&s[0][0], &s[0][4]), (TimeTicks(100..=1300), Integer(16000..=18000))), "{s:?}");
    assert_eq!((&s[0][5], &s[0][6]), (&Gauge32(180), &Gauge32(4096)));
    let adj = row(&o, &[1, 3, 5, 1, 1], &[&to(3)[..], &[1]].concat());
    assert!(adj[0] == Gauge32(1) && matches!(adj[1], Integer(900..=1500)) && adj[2..] == [Gauge32(15), Integer(1)], "{adj:?}");
    // A neighbor is lost.
    n.cut = vec![2];
    n.run(200);
    n.configure(2, &format!("{}\n interface eth3", basic(2)));
    let o = walk(&n, 2);
    assert!(row(&o, &[1, 3, 3, 1], &to(3)).is_empty() && row(&o, &[1, 3, 5, 1, 1], &[&to(3)[..], &[1]].concat()).is_empty());
    assert_eq!(o[&vec![1, 2, 1, 0]], TimeTicks(21300));
    // Another one says goodbye.
    n.configure(1, "no mpls ldp");
    let o = walk(&n, 2);
    let mut stats = vec![Counter32(0); 13];
    stats[11] = Counter32(1);
    assert_eq!(row(&o, &[1, 2, 4, 1], &us), stats);
    assert_eq!(row(&o, &[1, 3, 3, 1], &to(1))[1], Integer(1), "its hello is still valid");
}

/// Everything again, with other processes that go on in the place of the routers all the time.
#[test]
fn successors() {
    REPLACE.set(true);
    label_switched_paths();
    loss_of_a_neighbor();
    silent_neighbor();
    policies();
    ordered_control();
    passwords_and_backoff();
    both_families();
    targeted_sessions();
    labels_of_distant_routers();
    pseudowires();
    garbage();
    mib();
    REPLACE.set(false);
}

/// A router with something of everything: what a hand-over has to be able to say.
pub(crate) fn everything() -> Ldp {
    let pws = |v: &[(u8, u32)]| -> String {
        let one = |(i, (peer, id)): (usize, &(u8, u32))| format!("\n member pseudowire mpw{i}\n  neighbor lsr-id {peer}.{peer}.{peer}.{peer}\n  pw-id {id}");
        "\nl2vpn V type vpls".to_string() + &v.iter().enumerate().map(one).collect::<String>()
    };
    let more = |r: u8| match r {
        2 => "\n address-family ipv4\n  discovery targeted-hello accept\n exit-address-family\n neighbor 1.1.1.1 password x\n neighbor 3.3.3.3 password y".to_string() + &pws(&[(4, 1), (4, 2)]),
        1 => "\n exit-address-family\n neighbor 2.2.2.2 password x".into(),
        4 => "\n address-family ipv4\n  neighbor 2.2.2.2 targeted\n  discovery targeted-hello accept".to_string() + &pws(&[(2, 1), (2, 3)]),
        _ => String::new(),
    };
    let mut n = Net::row(4, |r| if r < 3 { dual(r) } else { basic(r) } + &more(r));
    n.nodes[1].ldp.set_remote([(id(4), pfx("4.4.4.4/32"))].into(), n.now);
    n.collect(1);
    n.run(40);
    assert!(n.up(2, 1) && !n.up(2, 3) && n.up(2, 4));

    // It has said that there is no such route any more, and waits for labels.
    let (l, now) = (&mut n.nodes[1].ldp, n.now);
    l.route(pfx("4.4.4.4/32"), Proto::Ospf, None, now);
    l.lib.pool.free.truncate(3);
    (0..5).for_each(|i| l.route(pfx(&format!("20.0.0.{i}/32")), Proto::Ospf, Some(&hops(&[("10.0.1.1", 1)])), now));
    l.flush(now);
    l.out.clear();
    // The beginning of a PDU, and somebody who is not known yet.
    let c = l.nbrs[&id(1)].conn.unwrap();
    l.received(c, &[0, 1, 0, 20, 1], now);
    let c = l.accepted(SocketAddr::new(ip("2.2.2.2"), 646), SocketAddr::new(ip("9.9.9.9"), 40000), now);
    l.received(c, &[0, 1], now);
    assert_eq!(l.out, []);
    std::mem::take(l)
}

/// What has changed while one process followed another is dealt with as if the first had
/// heard of it.
#[test]
fn news_for_a_successor() {
    let p = |i: u8| pfx(&format!("{i}.{i}.{i}.{i}/32"));
    let conf = |r: u8| match r {
        // This one has its id from the RIB.
        3 => basic(3).replace(" router-id 3.3.3.3\n", ""),
        r => basic(r),
    };
    let mut n = Net::row(4, conf);
    n.nodes[2].ldp.auto_id = Some(id(3));
    let now = n.now;
    n.nodes[2].ldp.interfaces_changed(now);
    n.run(40);
    assert!(n.up(1, 2) && n.up(2, 3) && n.up(3, 4));
    assert_eq!(n.trace(1, 4).len(), 4);

    // Routes: one has gone, one is new, and one goes elsewhere.
    let (now, before) = (n.now, n.sent);
    let (mut new, mut own) = successor(&n.nodes[1].ldp);
    own.route(p(1), Proto::Ospf, None, now);
    own.route(p(3), Proto::Ospf, Some(&hops(&[("10.0.1.1", 1)])), now);
    own.route(p(9), Proto::Ospf, Some(&hops(&[("10.0.2.3", 2)])), now);
    new.go(own, now);
    n.nodes[1].ldp = new;
    n.collect(1);
    assert_eq!(n.sent - before, 4, "a PDU to each neighbor, and one from each");
    let at = |n: &Net, r: u8, i: u8| n.ldp(r).bindings().get(&p(i)).and_then(|b| b.received.get(&id(2)).copied());
    assert!(at(&n, 1, 1).is_none() && at(&n, 1, 9).is_some() && at(&n, 3, 9).is_some());
    assert_eq!(n.nodes[1].fecs[&p(3)][0].gateway, ip("10.0.1.1"));
    assert!(!n.nodes[1].fecs.contains_key(&p(1)) && n.nodes[1].fecs.contains_key(&p(4)));
    assert!(n.up(1, 2) && n.up(2, 3));

    // An interface is down.
    let (mut new, mut own) = successor(&n.nodes[1].ldp);
    own.ifaces.update(&RibEvent::Interface(iface(2, &["10.0.2.2/24".into()], false)));
    new.go(own, n.now);
    n.nodes[1].ldp = new;
    n.collect(1);
    assert!(n.up(1, 2) && !n.up(2, 3) && !n.up(3, 2));
    assert!(!n.nodes[1].fecs.contains_key(&p(4)));
    n.iface(2, 2, true);
    n.run(20);
    assert!(n.up(2, 3) && n.nodes[1].fecs.contains_key(&p(4)));

    // Another id: that is a new beginning.
    let (mut new, mut own) = successor(&n.nodes[2].ldp);
    own.auto_id = Some(id(33));
    new.go(own, n.now);
    n.nodes[2].ldp = new;
    n.collect(2);
    assert!(!n.up(2, 3));
    n.run(20);
    assert!(n.up(2, 33) && n.up(4, 33) && !n.up(2, 3));

    // Labels that the old one has asked for, and did not get.
    let (l, now) = (&mut n.nodes[0].ldp, n.now);
    let gw = hops(&[("10.0.1.2", 2)]);
    let many = (0..300u32).map(|i| pfx(&format!("20.0.{}.{}/32", i / 256, i % 256)));
    many.clone().for_each(|p| l.route(p, Proto::Ospf, Some(&gw), now));
    l.flush(now);
    let asked = |o: &Vec<Out>| o.iter().filter(|o| matches!(o, Out::AllocateLabels(_))).count();
    assert_eq!(asked(&l.out), 1);
    l.out.retain(|o| !matches!(o, Out::AllocateLabels(_)));
    n.collect(0);
    let have = |n: &Net| many.clone().filter(|p| n.ldp(2).bindings().get(p).is_some_and(|b| b.received.contains_key(&id(1)))).count();
    assert!((1..300).contains(&have(&n)));
    let (mut new, own) = successor(&n.nodes[0].ldp);
    new.go(own, now);
    assert_eq!((asked(&new.out), new.out.len()), (1, 1));
    n.nodes[0].ldp = new;
    n.collect(0);
    assert_eq!(have(&n), 300);
}

/// A route comes and goes several times before the neighbor answers, as while it is replaced.
/// One release for each withdrawal is still to come then, and none is for the label of today.
#[test]
fn faster_than_the_answers() {
    let mut n = Net::row(2, basic);
    n.run(20);
    let p = pfx("9.9.9.0/24");
    let have = |n: &Net, r: u8, of: u8| n.ldp(r).bindings().get(&p).and_then(|b| if r == of { b.sent.values().next().copied() } else { b.received.get(&id(of)).copied() });
    for times in 1..5 {
        let l = &mut n.nodes[0].ldp;
        for there in [true, false].into_iter().cycle().take(2 * times - 1) {
            l.route(p, Proto::Ospf, Some(&connected(2)).filter(|_| there), n.now);
        }
        l.flush(n.now);
        n.collect(0);
        assert!(have(&n, 1, 1).is_some() && have(&n, 1, 1) == have(&n, 2, 1), "{times}");
        n.nodes[0].ldp.route(p, Proto::Ospf, None, n.now);
        n.nodes[0].ldp.flush(n.now);
        n.collect(0);
        assert_eq!((have(&n, 1, 1), have(&n, 2, 1)), (None, None), "{times}");
        assert!(!n.ldp(1).bindings().contains_key(&p), "{times}");
    }
}

/// Keepalives are sent before nothing can be sent for a while, hellos all the time.
#[test]
fn while_nobody_works() {
    let mut n = Net::row(2, |r| basic(r) + "\n address-family ipv4\n  session holdtime 15\n  discovery hello interval 1\n  discovery hello holdtime 3");
    n.run(30);
    assert!(n.up(1, 2) && n.up(2, 1));
    let up = n.ldp(2).nbrs[&id(1)].up_since;
    let mut keepalives = 0;
    for _ in 0..40 {
        let l = &mut n.nodes[0].ldp;
        l.keepalives_until(n.now + Duration::from_secs(5), n.now);
        keepalives += l.out.len();
        n.collect(0);
        // It works only for a moment every five seconds. The other one does all the time.
        let end = n.now + Duration::from_secs(5);
        while let Some((t, i)) = [(n.nodes[0].ldp.hello_deadline(), 0), (n.nodes[1].ldp.deadline(), 1)]
            .into_iter()
            .filter_map(|(t, i)| Some((t.filter(|t| *t <= end)?, i)))
            .min()
        {
            n.now = n.now.max(t);
            match i {
                0 => n.nodes[0].ldp.send_hellos(t),
                _ => n.nodes[1].ldp.tick(t),
            }
            let l = &n.nodes[0].ldp;
            assert!(i == 1 || matches!(l.out[..], [Out::LinkHello { .. }]), "{:?}", l.out);
            n.collect(i);
        }
        n.now = end;
    }
    assert!((40..80).contains(&keepalives), "{keepalives}");
    assert_eq!(n.ldp(2).nbrs[&id(1)].up_since, up);
    // What it did not do in between is done now.
    n.run(1);
    assert!(n.up(1, 2) && n.up(2, 1));
}
