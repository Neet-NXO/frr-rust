//! Several routers in simulated time.

use crate::config::{Config, IfConf, Instance};
use crate::engine::*;
use crate::packet::{self, AuthMode, Rte, INFINITY, RESPONSE};
use filter::Filters;
use module_api::config::parse;
use module_api::CmdError;
use proto_rt::{Ifaces, Rng};
use rib_api::*;
use std::cell::Cell;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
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
    /// ifindex to link.
    links: BTreeMap<u32, usize>,
    fib: BTreeMap<Prefix, RouteAttrs>,
    joined: BTreeSet<u32>,
    watched: BTreeMap<IpAddr, Option<String>>,
    /// Packets to addresses of nobody here.
    strays: Vec<(Option<SocketAddr>, Vec<u8>)>,
    stopped: bool,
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
}

struct Net {
    v6: bool,
    now: Instant,
    nodes: Vec<Node>,
    cut: BTreeSet<usize>,
    /// Sender, link, target, data.
    log: Vec<(usize, usize, Option<SocketAddr>, Vec<u8>)>,
    /// The one that is being replaced, and what it gets only afterwards.
    busy: Option<usize>,
    kept: Vec<(SocketAddr, u32, bool, Vec<u8>)>,
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}
fn pfx(s: &str) -> Prefix {
    s.parse().unwrap()
}

fn iface(ifindex: u32, addrs: &[&str]) -> InterfaceInfo {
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
        admin_up: true,
        oper_up: true,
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

fn attrs(gw: &str, metric: u32, tag: u32) -> RouteAttrs {
    let mut a = RouteAttrs::new(
        NextHopGroup::new(
            vec![NextHop {
                ifindex: if gw.starts_with("10.0.1.") { 1 } else { 2 },
                ..NextHop::gateway(ip(gw))
            }],
            false,
        ),
        1,
    )
    .metric(metric);
    a.tag = tag;
    a
}

impl Net {
    fn new(v6: bool) -> Net {
        Net {
            v6,
            now: Instant::now(),
            nodes: vec![],
            cut: BTreeSet::new(),
            log: vec![],
            busy: None,
            kept: vec![],
        }
    }

    /// Add a router: per interface, eth1 and up, the link and the addresses.
    fn add(&mut self, ifs: &[(usize, &[&str])], conf: &str) -> usize {
        let n = self.nodes.len();
        let mut ifaces = Ifaces::default();
        let mut links = BTreeMap::new();
        for (i, (link, addrs)) in ifs.iter().enumerate() {
            let i = i as u32 + 1;
            let ll = format!("fe80::{}:{i}/64", n + 1);
            let mut addrs = addrs.to_vec();
            if self.v6 {
                addrs.push(&ll);
            }
            ifaces.update(&RibEvent::Interface(iface(i, &addrs)));
            links.insert(i, *link);
        }
        let e = Engine::new(self.v6, VrfId::DEFAULT, Rng::new(n as u64), self.now);
        self.nodes.push(Node {
            e,
            ifaces,
            conf: Instance::default(),
            filters: Arc::default(),
            ifs: BTreeMap::new(),
            links,
            fib: BTreeMap::new(),
            joined: BTreeSet::new(),
            watched: BTreeMap::new(),
            strays: vec![],
            stopped: false,
        });
        self.conf(n, conf);
        n
    }

    /// Replace the configuration.
    fn conf(&mut self, n: usize, text: &str) {
        let (mut c, mut f) = (Config::new(self.v6), Filters::default());
        for l in parse(text)
            .iter()
            .filter(|l| !(l.path.is_empty() && l.line.starts_with("interface")))
        {
            match f.configure(l) {
                Err(CmdError::Unknown) => c.configure(l).unwrap_or_else(|e| panic!("{l:?}: {e}")),
                r => r.unwrap(),
            }
        }
        let x = &mut self.nodes[n];
        (x.conf, x.filters, x.ifs) = (c.instances.remove("default").unwrap(), Arc::new(f), c.ifs);
        x.e.set_config(&x.conf, &x.filters, self.now);
        x.e.set_links(&x.ifaces, &x.ifs, self.now);
        self.settle();
    }

    /// Change an interface. Its configuration is lost.
    fn change(&mut self, n: usize, ifindex: u32, f: impl FnOnce(&mut InterfaceInfo)) {
        let x = &mut self.nodes[n];
        f(x.ifaces.ifs.get_mut(&ifindex).unwrap());
        x.ifs.clear();
        x.e.set_links(&x.ifaces, &x.ifs, self.now);
        self.settle();
    }

    fn addr(&self, n: usize, ifindex: u32) -> IpAddr {
        let a = &self.nodes[n].ifaces.ifs[&ifindex].addrs;
        a.iter()
            .map(|a| a.addr)
            .find(|a| !self.v6 || matches!(a, IpAddr::V6(a) if a.segments()[0] == 0xfe80))
            .unwrap()
    }

    /// Let new engines take over. Nobody notices.
    fn replace(&mut self) {
        for x in self.nodes.iter_mut().filter(|x| !x.stopped) {
            let before = state(&x.e);
            let mut e = x.successor(&before);
            assert!(e.links == x.e.links && e.deadline() == x.e.deadline());
            // What it finds out later is the same.
            e.set_config(&x.conf, &x.filters, self.now);
            e.set_links(&x.ifaces, &x.ifs, self.now);
            assert!(state(&e) == before && e.out.is_empty(), "{:?}", e.out);
            x.e = e;
        }
    }

    /// Have all output handled, until there is none.
    fn settle(&mut self) {
        let mut q = VecDeque::new();
        loop {
            for (n, x) in self.nodes.iter_mut().enumerate() {
                x.e.flush();
                q.extend(x.e.out.drain(..).map(|o| (n, o)));
            }
            let Some((n, o)) = q.pop_front() else {
                if SWITCH.get() {
                    self.replace();
                }
                break;
            };
            match o {
                Out::Join { ifindex, on: true } => assert!(self.nodes[n].joined.insert(ifindex)),
                Out::Join { ifindex, on: false } => assert!(self.nodes[n].joined.remove(&ifindex)),
                Out::Watch { peer, profile, .. } => {
                    drop(self.nodes[n].watched.insert(peer, profile))
                }
                Out::Unwatch { peer, .. } => assert!(self.nodes[n].watched.remove(&peer).is_some()),
                Out::Routes(b) => {
                    for o in b.ops() {
                        match o.attrs {
                            Some(a) => drop(
                                self.nodes[n]
                                    .fib
                                    .insert(o.prefix, b.all_attrs()[a.index()].clone()),
                            ),
                            None => assert!(
                                self.nodes[n].fib.remove(&o.prefix).is_some(),
                                "{} was not installed",
                                o.prefix
                            ),
                        }
                    }
                }
                Out::Send {
                    ifindex,
                    src,
                    to,
                    data,
                } => {
                    let link = self.nodes[n].links[&ifindex];
                    self.log.push((n, link, to, data.clone()));
                    if self.cut.contains(&link) {
                        continue;
                    }
                    let from = SocketAddr::new(src.unwrap_or(self.addr(n, ifindex)), port(self.v6));
                    let mut found = false;
                    for x in 0..self.nodes.len() {
                        for (i, l) in self.nodes[x].links.clone() {
                            let info = self.nodes[x].ifaces.ifs[&i].clone();
                            let for_it = match to.map(|t| t.ip()) {
                                None => self.nodes[x].joined.contains(&i),
                                Some(t) => info
                                    .addrs
                                    .iter()
                                    .any(|a| a.addr == t || broadcast(a) == Some(t)),
                            };
                            if l == link && (x, i) != (n, ifindex) && for_it && info.oper_up {
                                found = true;
                                if self.busy == Some(x) {
                                    self.kept.push((from, i, to.is_none(), data.clone()));
                                    continue;
                                }
                                self.nodes[x].e.receive(
                                    from,
                                    i,
                                    Some(255),
                                    to.is_none(),
                                    &data,
                                    self.now,
                                );
                            }
                        }
                    }
                    if !found {
                        self.nodes[n].strays.push((to, data));
                    }
                }
            }
        }
    }

    fn run(&mut self, secs: u64) {
        let end = self.now + Duration::from_secs(secs);
        let mut steps = 0;
        while let Some(t) = self
            .nodes
            .iter()
            .enumerate()
            .filter(|(n, _)| self.busy != Some(*n))
            .filter_map(|(_, n)| n.e.deadline())
            .min()
            .filter(|t| *t <= end)
        {
            steps += 1;
            assert!(steps < 100_000, "it never rests");
            self.now = self.now.max(t);
            for (n, x) in self.nodes.iter_mut().enumerate() {
                if self.busy != Some(n) {
                    x.e.tick(self.now);
                }
            }
            self.settle();
        }
        self.now = end;
    }

    /// Metric of the active route.
    fn metric(&self, n: usize, p: &str) -> Option<u8> {
        self.nodes[n]
            .e
            .table
            .get(&pfx(p))
            .and_then(|e| e.active().first())
            .map(|a| a.metric)
    }
    /// Metric and gateways of the installed route.
    fn fib(&self, n: usize, p: &str) -> Option<(u32, Vec<String>)> {
        let a = self.nodes[n].fib.get(&pfx(p))?;
        Some((
            a.metric,
            a.group
                .nexthops()
                .iter()
                .map(|h| h.gateway.unwrap().to_string())
                .collect(),
        ))
    }

    /// A packet of nobody's.
    fn inject(&mut self, n: usize, from: &str, data: &[u8]) {
        let from: SocketAddr = from.parse().unwrap();
        self.nodes[n]
            .e
            .receive(from, 1, Some(1), true, data, self.now);
        self.settle();
    }

    /// Routes sent by a router on a link since the last call.
    fn sent(&mut self, n: usize, link: usize) -> Vec<Rte> {
        let mut v = vec![];
        for (_, _, _, d) in self
            .log
            .iter()
            .filter(|l| l.0 == n && l.1 == link && l.3[0] == RESPONSE)
        {
            let r = if self.v6 {
                packet::parse_v6(&d[4..])
            } else {
                packet::parse_v4(
                    d[1],
                    packet::split_auth(d).unwrap().0,
                    (Ipv4Addr::new(10, 0, 0, 1), 24),
                )
            };
            assert_eq!(r.1, 0);
            v.extend(r.0);
        }
        self.log.clear();
        v
    }

    fn rte(&mut self, n: usize, link: usize, p: &str) -> Option<Rte> {
        self.sent(n, link)
            .into_iter()
            .rev()
            .find(|r| r.prefix == pfx(p))
    }
}

fn broadcast(a: &InterfaceAddr) -> Option<IpAddr> {
    match a.addr {
        IpAddr::V4(v) => Some(
            Ipv4Addr::from(u32::from(v) | u32::MAX.checked_shr(a.len as u32).unwrap_or(0)).into(),
        ),
        _ => None,
    }
}

fn response(routes: &[(&str, u8)]) -> Vec<u8> {
    let r: Vec<Rte> = routes
        .iter()
        .map(|r| Rte {
            prefix: pfx(r.0),
            tag: 0,
            metric: r.1,
            nexthop: None,
        })
        .collect();
    packet::responses_v4(2, &r, AuthMode::None, Default::default(), 0).remove(0)
}

const ALL: &str = "router rip\n network 10.0.0.0/8\n";
const FAST: &str = "router rip\n network 10.0.0.0/8\n timers basic 5 15 10\n";

/// a - b - c, with a network of its own behind each end.
fn row(conf: &str) -> Net {
    let mut n = Net::new(false);
    n.add(&[(1, &["10.0.1.1/24"]), (9, &["10.9.1.1/24"])], conf);
    n.add(&[(1, &["10.0.1.2/24"]), (2, &["10.0.2.2/24"])], conf);
    n.add(&[(2, &["10.0.2.3/24"]), (8, &["10.9.3.1/24"])], conf);
    n
}

#[test]
fn converges_and_forgets() {
    let mut n = row(FAST);
    n.run(12);
    assert_eq!(n.fib(0, "10.9.3.0/24"), Some((3, vec!["10.0.1.2".into()])));
    assert_eq!(n.fib(2, "10.9.1.0/24"), Some((3, vec!["10.0.2.2".into()])));
    assert_eq!(n.fib(0, "10.0.2.0/24"), Some((2, vec!["10.0.1.2".into()])));
    // The networks of the interfaces are not ours to install.
    assert_eq!(n.fib(0, "10.0.1.0/24"), None);
    assert_eq!(n.nodes[0].fib.len(), 2);
    assert_eq!(n.nodes[0].e.peers.len(), 1);

    // The route is unusable after the timeout, and gone after garbage collection.
    n.cut.insert(2);
    n.run(16);
    assert_eq!(
        (n.fib(0, "10.9.3.0/24"), n.metric(0, "10.9.3.0/24")),
        (None, Some(16))
    );
    assert_eq!(n.fib(0, "10.0.2.0/24").unwrap().0, 2);
    n.run(20);
    assert_eq!(n.metric(0, "10.9.3.0/24"), None);
    // It comes back.
    n.cut.clear();
    n.run(12);
    assert_eq!(n.fib(0, "10.9.3.0/24").unwrap().0, 3);
}

#[test]
fn changes_are_sent_at_once() {
    let mut n = row(ALL);
    n.run(60);
    assert!(n.fib(0, "10.9.3.0/24").is_some());
    // Bad news is quick, although regular updates are 30 seconds apart.
    n.change(2, 2, |i| i.oper_up = false);
    n.run(6);
    assert_eq!(
        (n.fib(0, "10.9.3.0/24"), n.metric(0, "10.9.3.0/24")),
        (None, Some(16))
    );
    n.change(2, 2, |i| i.oper_up = true);
    n.run(6);
    assert_eq!(n.fib(0, "10.9.3.0/24").unwrap().0, 3);
    // Only what changed is sent.
    n.log.clear();
    n.change(2, 2, |i| i.oper_up = false);
    let s: Vec<_> = n.sent(2, 2).iter().map(|r| (r.prefix, r.metric)).collect();
    assert!(
        s.is_empty() || s == [(pfx("10.9.3.0/24"), INFINITY)],
        "{s:?}"
    );
    // Without an interface there are no routes from there.
    n.change(0, 1, |i| i.oper_up = false);
    assert!(n.nodes[0].fib.is_empty() && !n.nodes[0].joined.contains(&1));
    n.change(0, 1, |i| i.addrs.clear());
    n.run(130);
    assert_eq!(n.metric(0, "10.0.1.0/24"), None);
}

#[test]
fn split_horizon() {
    let mut n = row(ALL);
    n.run(60);
    n.log.clear();
    n.run(46);
    let to_a: Vec<Prefix> = n.sent(1, 1).iter().map(|r| r.prefix).collect();
    assert!(
        !to_a.contains(&pfx("10.9.1.0/24"))
            && !to_a.contains(&pfx("10.0.1.0/24"))
            && to_a.contains(&pfx("10.9.3.0/24"))
    );
    n.conf(
        1,
        &format!("{ALL}interface eth1\n ip rip split-horizon poisoned-reverse\n"),
    );
    n.log.clear();
    n.run(46);
    assert_eq!(n.rte(1, 1, "10.9.1.0/24").unwrap().metric, INFINITY);
    n.conf(
        1,
        &format!("{ALL}interface eth1\n no ip rip split-horizon\n"),
    );
    n.log.clear();
    n.run(46);
    assert_eq!(n.rte(1, 1, "10.9.1.0/24").unwrap().metric, 2);
}

#[test]
fn stop_and_clear() {
    let mut n = row(ALL);
    n.run(60);
    n.nodes[0].e.clear(n.now);
    // The answer to the request is already there.
    n.settle();
    assert_eq!(n.fib(0, "10.9.3.0/24").unwrap().0, 3);
    let now = n.now;
    n.nodes[2].e.stop(now);
    n.nodes[2].stopped = true;
    n.settle();
    assert_eq!(n.fib(1, "10.9.3.0/24"), None);
    n.nodes.pop();
    n.run(6);
    assert_eq!(n.fib(0, "10.9.3.0/24"), None);
    // The neighbor is forgotten.
    n.run(200);
    assert_eq!(n.nodes[1].e.peers.len(), 1);
}

/// Two ways from a to d.
fn diamond(a: &str) -> Net {
    let mut n = Net::new(false);
    n.add(&[(1, &["10.0.1.1/24"]), (2, &["10.0.2.1/24"])], a);
    n.add(&[(1, &["10.0.1.2/24"]), (3, &["10.0.3.2/24"])], ALL);
    n.add(&[(2, &["10.0.2.3/24"]), (4, &["10.0.4.3/24"])], ALL);
    n.add(
        &[
            (3, &["10.0.3.4/24"]),
            (4, &["10.0.4.4/24"]),
            (9, &["10.9.9.1/24"]),
        ],
        ALL,
    );
    n
}

#[test]
fn several_paths() {
    let mut n = diamond(&format!("{ALL} allow-ecmp\n"));
    n.run(60);
    let (m, mut h) = n.fib(0, "10.9.9.0/24").unwrap();
    h.sort();
    assert_eq!((m, h), (3, vec!["10.0.1.2".to_string(), "10.0.2.3".into()]));
    // One path less.
    n.conf(0, ALL);
    assert_eq!(n.fib(0, "10.9.9.0/24").unwrap().1.len(), 1);
    n.run(60);
    assert_eq!(n.fib(0, "10.9.9.0/24").unwrap().1.len(), 1);
    // The other one takes over.
    let used = if n.fib(0, "10.9.9.0/24").unwrap().1[0] == "10.0.1.2" {
        1
    } else {
        2
    };
    n.cut.insert(used);
    n.run(240);
    assert_eq!(
        n.fib(0, "10.9.9.0/24").unwrap().1,
        [if used == 1 { "10.0.2.3" } else { "10.0.1.2" }]
    );
    n.cut.clear();
    // A better path replaces both.
    n.conf(
        0,
        &format!(
            "{ALL} allow-ecmp 2\n offset-list ANY in 5 eth1\nexit\naccess-list ANY permit any\n"
        ),
    );
    n.run(60);
    assert_eq!(n.fib(0, "10.9.9.0/24").unwrap().1, ["10.0.2.3"]);
}

#[test]
fn authentication() {
    let auth = |s: &str| format!("{ALL}interface eth1\n {s}\n");
    let text = |p: &str| {
        auth(&format!(
            "ip rip authentication mode text\n ip rip authentication string {p}"
        ))
    };
    let md5 = |p: &str, l: &str| {
        auth(&format!(
            "ip rip authentication mode md5{l}\n ip rip authentication string {p}"
        ))
    };
    let chain = |ids: &[u8]| {
        let k: String = ids
            .iter()
            .map(|i| format!(" key {i}\n  key-string s{i}\n exit\n"))
            .collect();
        format!(
            "key chain K\n{k}exit\n{}",
            auth("ip rip authentication mode md5\n ip rip authentication key-chain K")
        )
    };
    let cases = [
        (ALL.to_string(), ALL.to_string(), true),
        (text("x"), text("x"), true),
        (text("x"), text("y"), false),
        (text("x"), ALL.into(), false),
        (md5("x", ""), md5("x", " auth-length rfc"), true),
        (md5("x", ""), md5("y", ""), false),
        (md5("x", ""), text("x"), false),
        (md5("x", ""), ALL.into(), false),
        // The first key is used to send; any is good to receive.
        (chain(&[1, 2]), chain(&[2, 1]), true),
        (chain(&[1]), chain(&[2]), false),
        // Without a key, silence.
        (
            auth("ip rip authentication mode md5"),
            auth("ip rip authentication mode md5"),
            false,
        ),
    ];
    for (a, b, ok) in cases {
        let mut n = Net::new(false);
        n.add(&[(1, &["10.0.1.1/24"]), (9, &["10.9.1.1/24"])], &a);
        n.add(&[(1, &["10.0.1.2/24"]), (8, &["10.9.2.1/24"])], &b);
        n.run(60);
        assert_eq!(n.fib(0, "10.9.2.0/24").is_some(), ok, "{a}{b}");
        assert_eq!(n.fib(1, "10.9.1.0/24").is_some(), ok, "{a}{b}");
        assert_eq!(
            n.nodes[0].e.peers.values().any(|p| p.bad_packets > 0),
            !ok && !a.ends_with("mode md5\n"),
            "{a}{b}"
        );
    }
}

#[test]
fn versions() {
    let v = |s: &str| format!("{ALL}interface eth1\n {s}\n");
    let run = |a: &str, b: &str| {
        let mut n = Net::new(false);
        n.add(
            &[
                (1, &["10.0.1.1/24"]),
                (9, &["10.9.1.0/24", "172.16.5.1/16"]),
            ],
            &format!("{a}router rip\n network 172.16.0.0/12\n"),
        );
        n.add(&[(1, &["10.0.1.2/24"])], b);
        n.run(60);
        n
    };
    // Version 1 has no masks: only those of the class or of the interface pass.
    let n = run(&v("ip rip send version 1"), ALL);
    assert!(n.fib(1, "10.9.1.0/24").is_some() && n.fib(1, "172.16.0.0/16").is_some());
    assert!(n
        .log
        .iter()
        .filter(|l| (l.0, l.1) == (0, 1))
        .all(|l| l.3[1] == 1 && l.2.unwrap().ip() == ip("10.0.1.255") || l.3[0] == RESPONSE));
    // Not wanted there. The reply to the first request has the version of that.
    let mut n = run(&v("ip rip send version 1"), &v("ip rip receive version 2"));
    assert!(!n.nodes[1].fib.is_empty());
    n.run(200);
    assert!(n.nodes[1].fib.is_empty() && n.nodes[1].e.peers[&(ip("10.0.1.1"), 1)].bad_packets > 0);
    let mut n = run(&v("ip rip send version none"), ALL);
    n.run(200);
    assert!(n.nodes[1].fib.is_empty());
    // Both at once, and version 2 as a broadcast.
    let n = run(&v("ip rip send version 1 2\n ip rip v2-broadcast"), ALL);
    let sent: BTreeSet<_> = n
        .log
        .iter()
        .filter(|l| (l.0, l.1) == (0, 1) && l.2.is_none_or(|t| t.ip() != ip("10.0.1.2")))
        .map(|l| (l.3[1], l.2.unwrap().ip().to_string()))
        .collect();
    assert_eq!(
        sent,
        [(1, "10.0.1.255".into()), (2, "10.0.1.255".into())].into()
    );
    // For the whole router.
    let n = run(&format!("{ALL} version 1\n"), &format!("{ALL} version 1\n"));
    assert_eq!(n.nodes[1].fib.len(), 2);
}

#[test]
fn redistribution() {
    let mut n = row(ALL);
    let conf = "router rip
 network 10.0.0.0/8
 redistribute static metric 4
 redistribute bgp
 redistribute ospf route-map M
 default-metric 7
 default-information originate
 route 192.168.0.0/16
route-map M deny 1
 match tag 9
route-map M permit 2
 set metric 6
 set tag 77
";
    n.conf(0, conf);
    let now = n.now;
    let e = &mut n.nodes[0].e;
    e.redistributed(
        pfx("1.0.0.0/8"),
        Proto::Static,
        Some(&attrs("10.9.1.7", 0, 5)),
        now,
    );
    e.redistributed(
        pfx("2.0.0.0/8"),
        Proto::Bgp,
        Some(&attrs("10.0.1.9", 100, 70000)),
        now,
    );
    e.redistributed(
        pfx("3.0.0.0/8"),
        Proto::Ospf,
        Some(&attrs("10.9.1.7", 0, 0)),
        now,
    );
    e.redistributed(
        pfx("4.0.0.0/8"),
        Proto::Ospf,
        Some(&attrs("10.9.1.7", 0, 9)),
        now,
    );
    // Not asked for, not ours, or of no use to others.
    e.redistributed(
        pfx("5.0.0.0/8"),
        Proto::Isis,
        Some(&attrs("10.9.1.7", 0, 0)),
        now,
    );
    e.redistributed(
        pfx("6.0.0.0/8"),
        Proto::Rip,
        Some(&attrs("10.9.1.7", 0, 0)),
        now,
    );
    e.redistributed(
        pfx("127.0.0.0/8"),
        Proto::Static,
        Some(&attrs("10.9.1.7", 0, 0)),
        now,
    );
    e.redistributed(
        pfx("7::/16"),
        Proto::Static,
        Some(&attrs("fe80::1", 0, 0)),
        now,
    );
    n.run(60);
    let f = |n: &Net, p: &str| {
        n.nodes[1].fib.get(&pfx(p)).map(|a| {
            (
                a.metric,
                a.tag,
                a.group.nexthops()[0].gateway.unwrap().to_string(),
            )
        })
    };
    let via = |m, t, g: &str| Some((m, t, g.to_string()));
    assert_eq!(f(&n, "1.0.0.0/8"), via(5, 5, "10.0.1.1"));
    // The next hop is on the same link, so it is told.
    assert_eq!(f(&n, "2.0.0.0/8"), via(8, 0, "10.0.1.9"));
    assert_eq!(f(&n, "3.0.0.0/8"), via(7, 77, "10.0.1.1"));
    assert_eq!(f(&n, "0.0.0.0/0"), via(2, 0, "10.0.1.1"));
    assert_eq!(f(&n, "192.168.0.0/16"), via(2, 0, "10.0.1.1"));
    for p in ["4.0.0.0/8", "5.0.0.0/8", "6.0.0.0/8", "127.0.0.0/8"] {
        assert_eq!(f(&n, p), None, "{p}");
    }

    let now = n.now;
    let e = &mut n.nodes[0].e;
    // Another protocol takes over before the old one lets go.
    e.redistributed(
        pfx("1.0.0.0/8"),
        Proto::Bgp,
        Some(&attrs("10.9.1.7", 0, 0)),
        now,
    );
    e.redistributed(pfx("1.0.0.0/8"), Proto::Static, None, now);
    e.redistributed(pfx("2.0.0.0/8"), Proto::Bgp, None, now);
    n.run(10);
    assert_eq!(f(&n, "1.0.0.0/8"), via(8, 0, "10.0.1.1"));
    assert_eq!(f(&n, "2.0.0.0/8"), None);
    n.conf(0, ALL);
    n.run(10);
    for p in ["1.0.0.0/8", "3.0.0.0/8", "0.0.0.0/0", "192.168.0.0/16"] {
        assert_eq!(f(&n, p), None, "{p}");
    }
}

#[test]
fn filters() {
    let mut n = row(ALL);
    let with = |s: &str| {
        format!("{ALL} {s}\nexit\naccess-list A seq 5 permit 10.0.0.0/16\nip prefix-list P seq 5 permit 10.9.0.0/16 le 32\nroute-map M permit 1\n match ip address prefix-list P\n set metric 9\n")
    };
    let nets = |n: &Net| {
        n.nodes[0]
            .fib
            .keys()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
    };
    let both = ["10.0.2.0/24", "10.9.3.0/24"];
    n.run(60);
    assert_eq!(nets(&n), both);
    for (who, dir, list) in [
        (0, "in", "distribute-list A in"),
        (0, "in", "distribute-list A in eth1"),
        (1, "out", "distribute-list A out"),
        (1, "out", "distribute-list A out eth1"),
    ] {
        n.conf(who, &with(list));
        n.run(250);
        assert_eq!(nets(&n), both[..1], "{dir} {list}");
        n.conf(
            who,
            &with(
                &list
                    .replace(" A ", " prefix P ")
                    .replace("list A", "list prefix P"),
            ),
        );
        n.run(250);
        assert_eq!(nets(&n), both[1..], "{dir} {list}");
        n.conf(who, ALL);
        n.run(60);
    }
    // Lists that do not exist let nothing pass.
    for none in [
        "distribute-list NONE in",
        "distribute-list prefix NONE in eth1",
        "route-map NONE in eth1",
    ] {
        n.conf(0, &with(none));
        assert_eq!(nets(&n), [""; 0], "{none}");
        n.conf(0, ALL);
        n.run(60);
        assert_eq!(nets(&n), both);
    }
    for (who, map) in [(0, "route-map M in eth1"), (1, "route-map M out eth1")] {
        n.conf(who, &with(map));
        n.run(250);
        assert_eq!(nets(&n), both[1..], "{map}");
        assert_eq!(n.fib(0, both[1]).unwrap().0, 10, "{map}");
        n.conf(who, ALL);
        n.run(60);
    }
    // An offset in replaces the usual one; one out is added.
    n.conf(0, &with("offset-list A in 4"));
    n.run(60);
    assert_eq!(
        (n.fib(0, both[0]).unwrap().0, n.fib(0, both[1]).unwrap().0),
        (5, 3)
    );
    n.conf(0, ALL);
    n.conf(1, &with("offset-list A out 4 eth1"));
    n.run(60);
    assert_eq!(
        (n.fib(0, both[0]).unwrap().0, n.fib(0, both[1]).unwrap().0),
        (6, 3)
    );
}

/// Changed rules count at once for what is there, and the timers go on.
#[test]
fn rules_change() {
    let lists = |l: &str, m: &str| {
        format!("exit\nip prefix-list P seq 5 {l} 10.9.0.0/16 le 32\nip prefix-list P seq 10 permit any\nroute-map M permit 1\n match ip address prefix-list P\n{m}")
    };
    let (net, other) = ("10.9.3.0/24", "10.0.2.0/24");
    for (who, conf) in [
        (0, "distribute-list prefix P in\n"),
        (0, "route-map M in eth1\n"),
        (1, "distribute-list prefix P out eth1\n"),
        (1, "route-map M out eth1\n"),
    ] {
        let mut n = row(ALL);
        let c = |l: &str, m: &str| format!("{ALL} {conf}{}", lists(l, m));
        n.conf(who, &c("permit", ""));
        n.run(60);
        assert!(n.fib(0, net).is_some() && n.fib(0, other).is_some(), "{conf}");
        // Only what is in the list has changed, not its name.
        n.conf(who, &c("deny", ""));
        n.run(0);
        assert_eq!(n.fib(0, net), None, "{conf}");
        assert!(n.fib(0, other).is_some(), "{conf}");
        n.run(300);
        assert_eq!(n.fib(0, net), None, "{conf}");
        n.conf(who, &c("permit", ""));
        n.run(60);
        assert!(n.fib(0, net).is_some(), "{conf}");
        if !conf.contains("route-map") {
            continue;
        }
        // Always from what was received.
        for (set, metric) in [(" set metric +2\n", 5), (" set metric +3\n", 6), ("", 3)] {
            n.conf(who, &c("permit", set));
            n.run(0);
            assert_eq!(n.fib(0, net).unwrap().0, metric, "{conf}{set}");
        }
        // Nothing is heard any more, but the rules are applied again and again.
        n.cut.insert(1);
        for i in 0..20 {
            n.conf(who, &c("permit", [" set metric +2\n", ""][i % 2]));
            n.run(10);
        }
        assert_eq!(n.fib(0, net), None, "{conf}");
    }
}

/// Redistributed routes that are denied from now on are withdrawn.
#[test]
fn redistribution_rules_change() {
    let mut n = row(ALL);
    let c = |l: &str| format!("{ALL} redistribute static route-map M\nexit\nip prefix-list P seq 5 {l} 9.0.0.0/8 le 32\nroute-map M permit 1\n match ip address prefix-list P\n");
    n.conf(2, &c("permit"));
    let now = n.now;
    n.nodes[2].e.redistributed(pfx("9.1.0.0/16"), Proto::Static, Some(&attrs("10.9.3.7", 1, 0)), now);
    n.run(60);
    assert!(n.fib(0, "9.1.0.0/16").is_some());
    n.conf(2, &c("deny"));
    n.run(5);
    assert_eq!((n.fib(1, "9.1.0.0/16"), n.fib(0, "9.1.0.0/16")), (None, None));
    n.run(300);
    assert!(!n.nodes[1].e.table.contains_key(&pfx("9.1.0.0/16")), "forgotten");
    assert!(n.fib(0, "10.9.3.0/24").is_some());
}

#[test]
fn distances() {
    let mut n = row(&format!("{ALL} distance 90\n distance 77 10.0.1.0/24 A\n distance 50 10.0.0.0/8\nexit\naccess-list A seq 5 permit 10.9.0.0/16\n"));
    n.run(60);
    let d = |n: &Net, x: usize, p: &str| n.nodes[x].fib[&pfx(p)].distance;
    assert_eq!(d(&n, 0, "10.9.3.0/24"), 77);
    assert_eq!(d(&n, 0, "10.0.2.0/24"), 120);
    assert_eq!(d(&n, 2, "10.9.1.0/24"), 50);
    n.conf(0, &format!("{ALL} distance 90\n"));
    n.run(60);
    assert_eq!(d(&n, 0, "10.9.3.0/24"), 90);
}

#[test]
fn passive_and_neighbors() {
    let mut n = row(ALL);
    n.conf(1, &format!("{ALL} passive-interface eth1\n"));
    n.log.clear();
    n.run(60);
    // It listens but does not speak.
    assert!(n.fib(1, "10.9.1.0/24").is_some() && n.nodes[0].fib.is_empty());
    assert!(n.sent(1, 1).is_empty());
    // Except to those named.
    n.conf(
        1,
        &format!("{ALL} passive-interface default\n neighbor 10.0.1.1\n"),
    );
    n.run(60);
    assert_eq!(n.fib(0, "10.9.3.0/24").unwrap().0, 3);
    n.conf(
        1,
        &format!("{ALL} passive-interface default\n no passive-interface eth1\n"),
    );
    n.run(250);
    assert_eq!(n.fib(0, "10.0.2.0/24").unwrap().0, 2);
    assert_eq!(n.fib(2, "10.0.1.0/24"), None);
}

#[test]
fn bfd() {
    let bfd = format!("{ALL} bfd default-profile D\ninterface eth1\n ip rip bfd\n");
    let mut n = row(ALL);
    n.conf(0, &bfd);
    n.run(60);
    assert_eq!(
        n.nodes[0].watched,
        [(ip("10.0.1.2"), Some("D".into()))].into()
    );
    n.conf(0, &format!("{bfd} ip rip bfd profile P\n"));
    assert_eq!(n.nodes[0].watched[&ip("10.0.1.2")], Some("P".into()));
    n.cut.insert(1);
    let now = n.now;
    n.nodes[0].e.peer_failed((ip("10.0.1.2"), 1), now);
    n.settle();
    assert!(n.nodes[0].fib.is_empty());
    n.run(1);
    n.cut.clear();
    n.run(60);
    assert_eq!(n.nodes[0].fib.len(), 2);
    n.conf(0, ALL);
    assert!(n.nodes[0].watched.is_empty());
}

#[test]
fn strangers() {
    let mut n = row(ALL);
    let r = response(&[("99.0.0.0/8", 1)]);
    // From another network, another port, or ourselves.
    for from in ["10.7.7.7:520", "10.0.1.9:1234", "10.0.1.1:520"] {
        n.inject(0, from, &r);
        assert_eq!(n.fib(0, "99.0.0.0/8"), None, "{from}");
    }
    n.inject(0, "10.0.1.9:520", &r[..20]);
    n.inject(0, "10.0.1.9:520", &[2, 0, 0, 0]);
    assert!(!n.nodes[0].e.peers.contains_key(&(ip("10.7.7.7"), 1)));
    assert_eq!(n.nodes[0].e.peers[&(ip("10.0.1.9"), 1)].bad_packets, 3);
    n.inject(0, "10.0.1.9:520", &r);
    assert_eq!(n.fib(0, "99.0.0.0/8"), Some((2, vec!["10.0.1.9".into()])));
    // Bad routes are counted, good ones in the same packet used.
    n.inject(
        0,
        "10.0.1.9:520",
        &response(&[("127.0.0.0/8", 1), ("98.0.0.0/8", 15), ("97.0.0.0/8", 14)]),
    );
    assert_eq!(n.nodes[0].e.peers[&(ip("10.0.1.9"), 1)].bad_routes, 1);
    assert_eq!(
        (n.fib(0, "98.0.0.0/8"), n.fib(0, "97.0.0.0/8").unwrap().0),
        (None, 15)
    );
    // The same neighbor says it is worse now, then that it is gone.
    n.inject(0, "10.0.1.9:520", &response(&[("99.0.0.0/8", 5)]));
    assert_eq!(n.fib(0, "99.0.0.0/8").unwrap().0, 6);
    n.inject(0, "10.0.1.9:520", &response(&[("99.0.0.0/8", 16)]));
    assert_eq!(
        (n.fib(0, "99.0.0.0/8"), n.metric(0, "99.0.0.0/8")),
        (None, Some(16))
    );
}

#[test]
fn queries() {
    let mut n = row(ALL);
    n.run(60);
    // From a tool on its own port: for everything, then for some.
    n.nodes[0].strays.clear();
    n.inject(0, "10.0.1.9:4000", &packet::whole_table(false, 2));
    let (to, d) = n.nodes[0].strays.pop().unwrap();
    assert_eq!(to, Some("10.0.1.9:4000".parse().unwrap()));
    assert!(
        packet::parse_v4(2, &d[4..], (Ipv4Addr::new(10, 0, 1, 1), 24))
            .0
            .iter()
            .any(|r| r.prefix == pfx("10.9.1.0/24"))
    );
    let mut q = response(&[("10.0.1.0/24", 0), ("44.0.0.0/8", 0)]);
    q[0] = 1;
    n.inject(0, "10.0.1.9:4000", &q);
    let (_, d) = n.nodes[0].strays.pop().unwrap();
    assert_eq!((d[0], d[23], d[43]), (2, 1, 16));
}

#[test]
fn next_generation() {
    let all = "router ripng\n network 2001:db8::/32\n";
    let mut n = Net::new(true);
    n.add(
        &[
            (1, &["2001:db8:1::1/64"]),
            (9, &["2001:db8:91::1/64", "2001:db8:92::1/64"]),
        ],
        all,
    );
    n.add(
        &[(1, &["2001:db8:1::2/64"]), (2, &["2001:db8:2::2/64"])],
        all,
    );
    // Only a link-local address, named by interface.
    n.add(&[(2, &[])], "router ripng\n network eth1\n");
    n.run(60);
    assert_eq!(
        n.fib(2, "2001:db8:91::/64"),
        Some((3, vec!["fe80::2:2".into()]))
    );
    assert_eq!(
        n.nodes[2].fib[&pfx("2001:db8:91::/64")].group.nexthops()[0].ifindex,
        1
    );
    assert_eq!(n.nodes[2].fib.len(), 4);

    // A summary hides what it covers, also from the past.
    n.conf(1, &format!("{all} aggregate-address 2001:db8:90::/44\n"));
    n.log.clear();
    n.run(250);
    let nets: Vec<String> = n.nodes[2].fib.keys().map(|p| p.to_string()).collect();
    assert_eq!(
        nets,
        ["2001:db8:1::/64", "2001:db8:2::/64", "2001:db8:90::/44"]
    );
    assert_eq!(n.fib(2, "2001:db8:90::/44").unwrap().0, 2);
    let s = n.nodes[1].e.show_routes(n.now);
    assert!(
        s.contains("R(a) 2001:db8:90::/44 \n")
            && s.contains("R(Sn) 2001:db8:91::/64 \n")
            && s.contains("R(n)") == s.contains("(n) - normal)"),
        "{s}"
    );
    // Without anything below it, it is withdrawn.
    n.change(0, 2, |i| i.oper_up = false);
    n.run(12);
    assert_eq!(n.fib(2, "2001:db8:90::/44"), None);
    n.change(0, 2, |i| i.oper_up = true);
    n.run(12);
    assert!(n.fib(2, "2001:db8:90::/44").is_some());
    n.conf(1, all);
    n.run(250);
    assert_eq!(n.nodes[2].fib.len(), 4);
    let s = n.nodes[2].e.show_status(n.now);
    assert!(
        s.contains("Routing Protocol is \"RIPng\"") && s.contains("    fe80::2:2 \n"),
        "{s}"
    );
}

#[test]
fn displays() {
    let mut n = row(ALL);
    n.conf(0, &format!("{ALL} redistribute static\n distribute-list A out eth1\n distribute-list prefix P in\n distance 5 10.1.0.0/16 L\n passive-interface eth2\nexit\naccess-list A seq 5 permit any\nip prefix-list P seq 5 permit any\n"));
    let now = n.now;
    n.nodes[0].e.redistributed(
        pfx("1.0.0.0/8"),
        Proto::Static,
        Some(&attrs("10.9.1.7", 3, 0)),
        now,
    );
    n.run(60);
    let s = n.nodes[0].e.show_routes(n.now);
    let body: Vec<&str> = s.lines().skip(8).collect();
    let time = body[3].split(' ').next_back().unwrap();
    assert_eq!(
        body[0],
        "     Network            Next Hop         Metric From            Tag Time"
    );
    assert_eq!(
        body[1],
        "S(r) 1.0.0.0/8          10.9.1.7              1 self (static:3)   0"
    );
    assert_eq!(
        body[2],
        "C(i) 10.0.1.0/24        0.0.0.0               1 self              0"
    );
    assert_eq!(
        body[3],
        format!("R(n) 10.0.2.0/24        10.0.1.2              2 10.0.1.2          0 {time}")
    );
    assert!(time.starts_with("02:"));
    let s = n.nodes[0].e.show_status(n.now);
    for l in [
        "Routing Protocol is \"rip\"",
        "  Timeout after 180 seconds, garbage collect after 120 seconds",
        "  Outgoing update filter list for all interface is not set",
        "    eth1 filtered by A",
        "  Incoming update filter list for all interface is (prefix-list) P",
        "  Redistributing: static",
        "    eth1             2     1 2    ",
        "  Passive Interface(s):\n    eth2",
        "    10.0.1.2                  0         0       120",
        "    10.1.0.0/16              5  L",
    ] {
        assert!(s.contains(l), "{l:?} in\n{s}");
    }
}

#[test]
fn mib() {
    use module_api::snmp::Value::{self, *};
    let mut n = row(FAST);
    n.run(12);
    let walk = |n: &Net, r: usize| {
        let mut o = proto_rt::mib::Objects::default();
        n.nodes[r].e.mib(&mut o);
        o.0
    };
    let o = walk(&n, 1);
    // Two routes from the ends. Only the last neighbor asked when we were there.
    assert_eq!((&o[&vec![1, 1, 0]], &o[&vec![1, 2, 0]]), (&Counter32(2), &Counter32(1)));
    let of = |o: &BTreeMap<Vec<u32>, Value>, at: &[u32]| -> Vec<Value> {
        let here = o.iter().filter(|(k, _)| k[0] == at[0] && k[3..] == at[1..]);
        here.map(|v| v.1.clone()).collect()
    };
    let a = |s: &str| Value::from(s.parse::<Ipv4Addr>().unwrap());
    let none = OctetString(vec![0, 0]);
    let stat = of(&o, &[2, 10, 0, 1, 2]);
    assert_eq!(stat[..3], [a("10.0.1.2"), Counter32(0), Counter32(0)]);
    assert!(matches!(stat[3], Counter32(1..)) && stat[4] == Integer(1), "{stat:?}");
    assert_eq!(
        of(&o, &[3, 10, 0, 2, 2]),
        [a("10.0.2.2"), none.clone(), Integer(1), "".into(), Integer(4), Integer(3), Integer(0), Integer(1), a("10.0.2.2")]
    );
    assert_eq!(
        of(&o, &[4, 10, 0, 2, 3, 0, 0]),
        [a("10.0.2.3"), none, Integer(2), Counter32(0), Counter32(0)]
    );
    // Garbage, and a route that cannot be.
    n.inject(1, "10.0.1.1:520", &[2, 2, 0, 0, 1]);
    n.inject(1, "10.0.1.1:520", &response(&[("127.0.0.0/8", 1)]));
    let o = walk(&n, 1);
    assert_eq!(of(&o, &[2, 10, 0, 1, 2])[1..3], [Counter32(1), Counter32(1)]);
    assert_eq!(of(&o, &[4, 10, 0, 1, 1, 0, 0])[3..], [Counter32(1), Counter32(1)]);
    // What is configured.
    let more = " passive-interface eth2\n default-information originate\n";
    let auth = "interface eth1\n ip rip authentication mode md5\n ip rip send version 1\n ip rip receive version 2\n";
    n.conf(1, &format!("{auth}{FAST}{more}"));
    let o = walk(&n, 1);
    let [one, two] = [1, 2].map(|i| of(&o, &[3, 10, 0, i, 2]));
    assert_eq!([&one[2], &one[4], &one[5], &one[6]], [&Integer(3), &Integer(2), &Integer(2), &Integer(1)]);
    assert_eq!([&two[2], &two[4], &two[5]], [&Integer(1), &Integer(1), &Integer(3)]);
}

#[test]
fn everything_again_with_new_engines() {
    SWITCH.set(true);
    let all: [fn(); 19] = [converges_and_forgets, changes_are_sent_at_once, split_horizon, stop_and_clear, several_paths, authentication, versions, redistribution, filters, rules_change, redistribution_rules_change, distances, passive_and_neighbors, bfd, strangers, queries, next_generation, displays, mib];
    all.iter().for_each(|f| f());
}

/// Nothing happens until the new one goes on, or the old one, if the new one does not get
/// there. What has come meanwhile is read then.
#[test]
fn it_takes_long() {
    for secs in [0, 1, 10, 60] {
        for fails in [false, true] {
            let mut n = row(ALL);
            n.run(60);
            let fibs = |n: &Net| n.nodes.iter().map(|x| x.fib.clone()).collect::<Vec<_>>();
            let before = fibs(&n);
            n.log.clear();
            let old = state(&n.nodes[1].e);
            n.busy = Some(1);
            n.run(secs);
            n.busy = None;
            if !fails {
                n.nodes[1].e = n.nodes[1].successor(&old);
            }
            for (from, i, multicast, data) in std::mem::take(&mut n.kept) {
                n.nodes[1].e.receive(from, i, Some(255), multicast, &data, n.now);
            }
            n.settle();
            for _ in 0..200 {
                n.run(1);
                assert_eq!(fibs(&n), before, "{secs} {fails}");
            }
            // Only regular updates, and nobody is asked for anything.
            assert!(n.log.iter().all(|l| l.3[0] == RESPONSE));
            let sent = n.sent(1, 1);
            assert!(!sent.is_empty() && sent.iter().all(|r| r.metric < INFINITY), "{sent:?}");
        }
    }
}
