//! OSPF over real sockets, between ourselves: what neighbors, the RIB and other processes
//! notice when another process takes over, which is another instance here.

use ldp_api::LdpSync;
use module_api::kernel::Feature;
use module_api::Module;
use ospf::api::net::{Client, News};
use ospf::{Ospf, Ospf6};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::net::{Ipv4Addr, SocketAddrV4};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use testnet::*;

const V2: Ospf = Ospf { api: None };

/// Three routers in a row, a - r - b, with loopbacks 10.0.0.1 to 3 or fd00::1 to 3.
struct Row {
    v3: bool,
    ns: [Ns; 3],
    hosts: Vec<Host>,
    /// Where packets from a go while something happens.
    to: &'static str,
}

/// Hellos are frequent, so that there are some during everything that happens here.
fn iface(v3: bool, name: &str, area: u32, more: &str) -> String {
    let p = if v3 { "ipv6 ospf6" } else { "ip ospf" };
    let more: String = more.split(';').filter(|x| !x.is_empty()).map(|x| format!(" {p} {x}\n")).collect();
    let fast = if more.contains("interval") { String::new() } else { format!(" {p} hello-interval 1\n {p} dead-interval 4\n") };
    format!("interface {name}\n {p} area {area}\n{fast}{more}exit\n")
}

fn router(v3: bool, i: usize, more: &str) -> String {
    let (o, id) = if v3 { ("router ospf6", "ospf6 router-id") } else { ("router ospf", "ospf router-id") };
    format!("{o}\n {id} {i}.{i}.{i}.{i}\n{more}\nexit\n")
}

/// `modules`: for the one in the middle, others have only OSPF. `conf`: for each.
fn row(v3: bool, modules: &[&dyn Module], conf: [String; 3]) -> Row {
    let r = start(v3, modules, conf, "true");
    eventually("routes on both sides", 60, || r.full() && r.reach(0, 3) && r.reach(2, 1));
    r
}

/// Without waiting. `cmd` is done in the middle before.
fn start(v3: bool, modules: &[&dyn Module], conf: [String; 3], cmd: &str) -> Row {
    let ns = ["a", "r", "b"].map(Ns::new);
    let net = |n: usize, i: usize| if v3 { format!("fd00:{n}::{i}/64") } else { format!("10.0.{n}.{i}/24") };
    link((&ns[0], "eth0", &net(1, 1)), (&ns[1], "eth0", &net(1, 2)));
    link((&ns[1], "eth1", &net(2, 2)), (&ns[2], "eth1", &net(2, 3)));
    for (i, n) in ns.iter().enumerate() {
        n.ip(&format!("addr add {} dev lo", if v3 { format!("fd00::{}/128 nodad", i + 1) } else { format!("10.0.0.{}/32", i + 1) }));
    }
    ns[1].sh(cmd);
    let end: &dyn Module = if v3 { &Ospf6 } else { &V2 };
    let hosts = [&[end][..], modules, &[end]].iter().zip(&ns).zip(&conf).map(|((m, n), c)| Host::start(n, m, c)).collect();
    Row { v3, ns, hosts, to: if v3 { "fd00::3" } else { "10.0.0.3" } }
}

fn plain(v3: bool, i: usize) -> String {
    let links = [&["eth0"][..], &["eth0", "eth1"], &["eth1"]][i - 1];
    iface(v3, "lo", 0, "") + &links.iter().map(|e| iface(v3, e, 0, "")).collect::<String>() + &router(v3, i, "")
}

/// Of a neighbor: router id, whether it is full, since how many seconds it is what it is, and
/// how often that has changed.
type Nbr = (String, bool, f64, u64);

impl Row {
    fn json(&self, i: usize, what: &str) -> Value {
        let s = self.hosts[i].show(&format!("show {} {what} json", if self.v3 { "ipv6 ospf6" } else { "ip ospf" }));
        serde_json::from_str(&s).unwrap_or_else(|e| panic!("{e}: {s}"))
    }

    fn neighbors(&self, i: usize) -> Vec<Nbr> {
        if self.v3 {
            let clock = |s: &str| s.split(':').fold(0., |n, x| n * 60. + x.parse::<f64>().unwrap());
            let one = |n: &Value| (n["neighborId"].as_str().unwrap().into(), n["state"] == "Full", clock(n["duration"].as_str().unwrap()), 0);
            return self.json(i, "neighbor")["neighbors"].as_array().unwrap().iter().map(one).collect();
        }
        let all = self.json(i, "neighbor detail");
        let one = |(id, n): (&String, &Value)| {
            let n = &n[0];
            let since = [&n["lastPrgrsvChangeMsec"], &n["lastRegressiveChangeMsec"]].iter().filter_map(|v| v.as_f64()).fold(f64::MAX, f64::min);
            (id.clone(), n["nbrState"].as_str().unwrap().starts_with("Full"), since / 1000., n["stateChangeCounter"].as_u64().unwrap())
        };
        all["neighbors"].as_object().unwrap().iter().map(one).collect()
    }

    fn replace(&self, i: usize, m: &dyn Module) {
        self.hosts[i].replace(m);
    }

    fn full(&self) -> bool {
        [1, 2, 1].iter().enumerate().all(|(i, n)| self.neighbors(i).iter().filter(|x| x.1).count() == *n)
    }

    /// Whether router `i` has a route in the kernel to the loopback of the `to`th.
    fn reach(&self, i: usize, to: usize) -> bool {
        let (v, a) = if self.v3 { ("-6", format!("fd00::{to}")) } else { ("-4", format!("10.0.0.{to}")) };
        self.ns[i].ip(&format!("{v} route show {a}")).contains("proto ospf")
    }

    /// All LSAs with their sequence numbers, without the age.
    fn database(&self, i: usize) -> BTreeSet<String> {
        let s = self.hosts[i].show(if self.v3 { "show ipv6 ospf6 database" } else { "show ip ospf database" });
        let one = |l: &str| {
            let w: Vec<&str> = l.split_whitespace().collect();
            let seq = w.iter().position(|w| w.starts_with("0x8") || w.len() == 8 && w.starts_with("8000"))?;
            Some([&w[..seq - 1], &w[seq..]].concat().join(" "))
        };
        s.lines().filter_map(one).collect()
    }

    /// Everything that must not change while `f` runs: neighbors, databases, routes. Meanwhile
    /// packets go from a to b.
    fn unnoticed(&self, what: &str, f: impl FnOnce()) {
        let before = |r: &Row| ([0, 1, 2].map(|i| r.neighbors(i)), [0, 1, 2].map(|i| r.database(i)));
        let (nbrs, dbs) = before(self);
        assert!(dbs.iter().all(|d| d.len() >= 3), "{dbs:?}");
        let start = Instant::now();
        let routes: Vec<_> = self.ns.iter().map(|n| Run::start(n, "ip monitor route")).collect();
        let ping = Run::start(&self.ns[0], &format!("ping -q -i 0.005 {}", self.to));
        std::thread::sleep(Duration::from_millis(200));
        f();
        // For what has been set off to have its effects.
        std::thread::sleep(Duration::from_millis(1500));
        let ping = ping.end();
        assert!(ping.contains(" 0% packet loss"), "{what}: {ping}");
        eprintln!("{what}: {}", ping.lines().find(|l| l.contains("loss")).unwrap_or_default());
        for r in routes {
            assert_eq!(r.end(), "", "{what}: routes");
        }
        let took = start.elapsed().as_secs_f64();
        let (nbrs2, dbs2) = before(self);
        assert_eq!(dbs, dbs2, "{what}");
        for (x, y) in nbrs.iter().flatten().zip(nbrs2.iter().flatten()) {
            assert!((&x.0, x.1, x.3) == (&y.0, y.1, y.3) && y.2 >= x.2 + took - 1.5, "{what}: {took:.1} s from {x:?} to {y:?}");
        }
    }
}

/// One more interface.
fn another(ns: &Ns, name: &str, addr: &str) {
    ns.sh(&format!("ip link add {name} type veth peer name {name}-p; ip addr add {addr} dev {name}; ip link set {name}-p up; ip link set {name} up"));
}

/// A program that runs until it is asked to end.
struct Run(Child);

impl Run {
    fn start(ns: &Ns, cmd: &str) -> Run {
        let c = Command::new("ip").args(["netns", "exec", &ns.name]).args(cmd.split(' ')).stdin(Stdio::null()).stdout(Stdio::piped()).spawn();
        Run(c.unwrap())
    }
    fn end(mut self) -> String {
        sh(&format!("kill -INT {}", self.0.id())).unwrap();
        let mut s = String::new();
        self.0.stdout.take().unwrap().read_to_string(&mut s).unwrap();
        self.0.wait().unwrap();
        s
    }
}

impl Drop for Run {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// The one in the middle: between two areas, with one more route, a designated router on one
/// side, and passwords on the other.
fn middle(v3: bool) -> [String; 3] {
    let auth = if v3 { "network point-to-point;authentication key-id 5 hash-algo hmac-sha-256 key secret" } else { "network point-to-point;authentication message-digest;message-digest-key 5 md5 secret" };
    let r = iface(v3, "lo", 0, "") + &iface(v3, "eth0", 0, auth) + &iface(v3, "eth1", 1, "priority 9");
    let fixed = if v3 { "ipv6 route fd00:99::/64 Null0\n" } else { "ip route 10.99.0.0/16 Null0\n" };
    [
        iface(v3, "lo", 0, "") + &iface(v3, "eth0", 0, auth) + &router(v3, 1, ""),
        r + fixed + &router(v3, 2, " redistribute static"),
        iface(v3, "lo", 1, "") + &iface(v3, "eth1", 1, "") + &router(v3, 3, ""),
    ]
}

fn replaced(v3: bool) {
    let m: &dyn Module = if v3 { &Ospf6 } else { &V2 };
    let r = row(v3, &[m], middle(v3));
    let ext = if v3 { "-6 route show fd00:99::/64" } else { "-4 route show 10.99.0.0/16" };
    eventually("the external route", 10, || r.ns[0].ip(ext).contains("proto ospf") && r.ns[2].ip(ext).contains("proto ospf"));
    // The last LSAs may have to wait for their turn.
    std::thread::sleep(Duration::from_secs(6));
    r.unnoticed("once", || r.replace(1, m));
    r.unnoticed("several times", || (0..5).for_each(|_| r.replace(1, m)));
    r.unnoticed("all", || (0..3).for_each(|i| r.replace(i, m)));
    // The old one goes on, after more than a dead interval.
    r.unnoticed("a failure", || {
        let e = r.hosts[1].try_replace(m, || {
            std::thread::sleep(Duration::from_secs(6));
            Err("no".into())
        });
        assert_eq!(e, Err("no".into()));
    });
    r.unnoticed("a long pause", || {
        r.hosts[1].try_replace(m, || {
            std::thread::sleep(Duration::from_secs(6));
            Ok(())
        }).unwrap();
    });

    // What happens in the meantime is not lost, whether it comes from neighbors or the RIB.
    let new = if v3 { ["fd00:98::/64", "fd00:97::/64"] } else { ["10.98.0.0/16", "10.97.0.0/16"] };
    let gw = if v3 { "ipv6 route" } else { "ip route" };
    for (n, ok) in [true, false].into_iter().enumerate() {
        let done = r.hosts[1].try_replace(m, || {
            r.hosts[0].conf(&(format!("{gw} {} Null0\n", new[n]) + &router(v3, 1, " redistribute static")));
            let addr = if v3 { format!("fd00:7{n}::1/64 nodad") } else { format!("10.7{n}.0.1/24") };
            another(&r.ns[1], &format!("more{n}"), &addr);
            std::thread::sleep(Duration::from_millis(300));
            if ok { Ok(()) } else { Err("no".into()) }
        });
        assert_eq!(done.is_ok(), ok);
        r.hosts[1].conf(&iface(v3, &format!("more{n}"), 0, "passive"));
        eventually("a new route", 10, || r.ns[2].ip(&format!("{} route show {}", if v3 { "-6" } else { "-4" }, new[n])).contains("proto ospf"));
        eventually("a new interface", 5, || r.json(1, "interface").to_string().contains(&format!("more{n}")));
    }
    assert!(r.full());
    // And one that is really gone is found to be.
    r.hosts[1].try_replace(m, || {
        r.ns[2].ip("link set eth1 down");
        Ok(())
    }).unwrap();
    eventually("no neighbor", 3, || r.neighbors(1).len() == 1 && !r.reach(1, 3) && !r.reach(0, 3));
}

#[test]
fn version_2() {
    if available() {
        replaced(false);
    }
}

#[test]
fn version_3() {
    if available() && has_ipv6() {
        replaced(true);
    }
}

/// With hellos five times in a second, and a neighbor that gives up after one.
#[test]
fn fast_hellos() {
    if !available() || slow() {
        return;
    }
    let fast = "dead-interval minimal hello-multiplier 5";
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    c[0] = iface(false, "lo", 0, "") + &iface(false, "eth0", 0, fast) + &router(false, 1, "");
    c[1] = iface(false, "lo", 0, "") + &iface(false, "eth0", 0, fast) + &iface(false, "eth1", 0, "") + &router(false, 2, "");
    let r = row(false, &[&V2], c);
    std::thread::sleep(Duration::from_secs(6));
    r.unnoticed("fast hellos", || {
        for ok in [true, false, true] {
            let done = r.hosts[1].try_replace(&V2, || {
                std::thread::sleep(Duration::from_secs(2));
                if ok { Ok(()) } else { Err("no".into()) }
            });
            assert_eq!(done.is_ok(), ok);
        }
    });
}

#[test]
fn bfd_sessions() {
    if !available() {
        return;
    }
    let slow = "hello-interval 10;dead-interval 40;bfd";
    // The neighbor on the other side has it as well, but the module is only in the middle.
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    c[1] = iface(false, "lo", 0, "") + &iface(false, "eth0", 0, slow) + &iface(false, "eth1", 0, "") + &router(false, 2, "");
    c[0] = iface(false, "lo", 0, "") + &iface(false, "eth0", 0, "hello-interval 10;dead-interval 40") + &router(false, 1, "");
    let r = row(false, &[&bfd::MODULE, &V2], c);
    let _a = Host::start(&r.ns[0], &[&bfd::MODULE], "bfd\n peer 10.0.1.2 interface eth0\n  receive-interval 100\n  transmit-interval 100\nexit\n");
    let up = || r.hosts[1].show("show bfd peers").contains("Status: up");
    eventually("BFD", 10, up);
    std::thread::sleep(Duration::from_secs(6));
    r.unnoticed("BFD", || r.replace(1, &V2));
    // First another process of BFD, then one of OSPF.
    if bfd::MODULE.handover_format() != 0 {
        r.unnoticed("both", || {
            r.replace(1, &bfd::MODULE);
            r.replace(1, &V2);
        });
    }
    assert!(up() && r.hosts[1].show("show bfd peers counters").contains("Session down events: 0"));

    // It fails while nobody listens.
    let t = Instant::now();
    r.hosts[1].try_replace(&V2, || {
        r.ns[0].sh("ip addr del 10.0.1.1/24 dev eth0");
        eventually("BFD down", 10, || !up());
        Ok(())
    }).unwrap();
    eventually("no neighbor", 5, || r.neighbors(1).iter().all(|n| n.0 != "1.1.1.1"));
    assert!(t.elapsed() < Duration::from_secs(20));
}

type Sink = Box<dyn Fn(u32, bool) + Send + Sync>;

/// LDP as OSPF knows it.
#[derive(Default)]
struct Labels {
    ready: Mutex<BTreeSet<u32>>,
    sink: Mutex<Option<Sink>>,
}

impl Labels {
    fn new(ready: &[u32]) -> Arc<Labels> {
        Arc::new(Labels { ready: Mutex::new(ready.iter().copied().collect()), ..Default::default() })
    }
    fn up(&self, i: u32) {
        self.ready.lock().unwrap().insert(i);
        self.sink.lock().unwrap().as_ref().unwrap()(i, true);
    }
}

impl LdpSync for Labels {
    fn watch(&self, sink: Sink) -> Box<dyn Send + Sync> {
        self.ready.lock().unwrap().iter().for_each(|i| sink(*i, true));
        *self.sink.lock().unwrap() = Some(sink);
        Box::new(())
    }
    fn remote_labels(&self, _: ldp_api::TunnelSink) -> Box<dyn ldp_api::Asking> {
        unimplemented!()
    }
}

#[test]
fn ldp_synchronization() {
    if !available() {
        return;
    }
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    let p2p = |e| iface(false, e, 0, "network point-to-point");
    c[0] = iface(false, "lo", 0, "") + &p2p("eth0") + &router(false, 1, "");
    c[1] = iface(false, "lo", 0, "") + &p2p("eth0") + &p2p("eth1") + &router(false, 2, " mpls ldp-sync");
    c[2] = iface(false, "lo", 0, "") + &p2p("eth1") + &router(false, 3, "");
    let r = row(false, &[&V2], c);
    let h = &r.hosts[1];
    let links = ["eth0", "eth1"].map(|e| r.ns[1].ifindex(e));
    let metric = |l: usize| {
        let s = h.show("show ip ospf route");
        s.lines().find(|x| x.contains(&format!("10.0.0.{l}/32"))).and_then(|x| x.split(['[', ']']).nth(1)?.parse::<u32>().ok()).unwrap_or_else(|| panic!("{s}"))
    };
    let highest = |n: usize| {
        let s = h.show("show ip ospf database router self-originate");
        s.matches("TOS 0 Metric: 65535").count() == n
    };
    eventually("no labels", 10, || highest(2));
    let first = h.services.provide::<dyn LdpSync>(Labels::new(&links));
    eventually("labels", 10, || highest(0));
    std::thread::sleep(Duration::from_secs(6));
    let mut next = None;
    r.unnoticed("another process of LDP", || {
        // It takes a while until it knows.
        let l = Labels::new(&[]);
        next = Some(h.services.provide::<dyn LdpSync>(l.clone()));
        drop(first);
        std::thread::sleep(Duration::from_secs(1));
        links.iter().for_each(|i| l.up(*i));
        std::thread::sleep(Duration::from_secs(5));
    });
    r.unnoticed("another one of OSPF", || {
        h.replace(&V2);
        std::thread::sleep(Duration::from_secs(5));
    });
    // The next one is not as good on one link, which is found out in the end.
    let (old, start) = (metric(1), Instant::now());
    let last = h.services.provide::<dyn LdpSync>(Labels::new(&links[..1]));
    drop(next);
    eventually("no labels on one link", 10, || highest(1));
    assert!(start.elapsed() > Duration::from_secs(4));
    assert_eq!(old, metric(1));
    eventually("another metric", 10, || metric(3) >= 65535);
    // It ends for good.
    drop(last);
    eventually("no labels", 10, || highest(2));
}

/// The traffic engineering database, as others see it.
#[test]
fn topology() {
    if !available() {
        return;
    }
    let te = " capability opaque\n mpls-te on\n mpls-te export";
    let r = row(false, &[&V2], [1, 2, 3].map(|i| plain(false, i) + &router(false, i, te)));
    let h = &r.hosts[1];
    std::thread::sleep(Duration::from_secs(6));
    // What each process says first, and what a user hears.
    let said: Arc<Mutex<Vec<ted_api::Event>>> = Arc::default();
    let (seen, now) = (said.clone(), Mutex::new(None));
    let _firsts = h.services.watch::<ted_api::Provider<{ ted_api::OSPF }>>(move |p| {
        let (seen, first) = (seen.clone(), std::sync::Once::new());
        *now.lock().unwrap() = p.map(|p| p.0.watch(Box::new(move |e| first.call_once(|| seen.lock().unwrap().push(e)))));
    });
    let heard: Arc<Mutex<ted_api::View>> = Arc::default();
    let count = Arc::new(AtomicU32::new(0));
    let (view, n) = (heard.clone(), count.clone());
    let _watching = ted_api::watch(&h.services, &[ted_api::Protocol::Ospf], move |p, e| {
        view.lock().unwrap().handle(p, e);
        n.fetch_add(1, Ordering::SeqCst);
    });
    let nodes = || heard.lock().unwrap().0.values().map(|t| t.nodes.len()).collect::<Vec<_>>();
    eventually("the database", 5, || said.lock().unwrap().len() == 1 && nodes() == [5]);
    let events = count.load(Ordering::SeqCst);
    for i in 2..5 {
        r.unnoticed("TED", || {
            r.replace(1, &V2);
            eventually("the database again", 5, || said.lock().unwrap().len() == i);
        });
    }
    let said = said.lock().unwrap();
    assert!(said.iter().all(|e| *e == said[0]), "{said:?}");
    assert_eq!(count.load(Ordering::SeqCst), events);
}

#[test]
fn api_clients() {
    if !available() {
        return;
    }
    let api = Ospf { api: Some("0.0.0.0:2607".parse().unwrap()) };
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    c.iter_mut().for_each(|c| *c = c.replace("router ospf\n", "router ospf\n capability opaque\n"));
    let r = row(false, &[&api], c);
    let to = SocketAddrV4::new("10.0.1.2".parse().unwrap(), 2607);
    let mut client = r.hosts[0].inside(|| Client::connect(to, None).unwrap());
    let none = Ipv4Addr::UNSPECIFIED;
    let wait = Duration::from_millis(200);
    client.register(10, 140).unwrap();
    client.watch(1 << 9).unwrap();
    client.originate(none, none, 10, 140, 1, b"some").unwrap();
    let has = |i: usize, id: &str| r.database(i).iter().any(|l| l.contains(id));
    eventually("the LSA of the client", 10, || has(2, "140.0.0.1"));
    std::thread::sleep(Duration::from_secs(6));
    while client.news(wait).unwrap().is_some() {}
    r.unnoticed("a client", || (0..3).for_each(|_| r.replace(1, &api)));
    // It is only told what is new.
    assert_eq!(client.news(wait).unwrap(), None);
    // In the middle of something, which another client is told as well.
    let mut other = r.hosts[1].inside(|| Client::connect(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 2607), None).unwrap());
    other.watch(1 << 9).unwrap();
    std::thread::scope(|s| {
        let t = s.spawn(|| (0..100).for_each(|n: u32| client.originate(none, none, 10, 140, 2 + n % 5, &n.to_be_bytes()).unwrap()));
        while !t.is_finished() {
            r.hosts[1].replace(&api);
        }
        t.join().unwrap();
    });
    // They change once in five seconds.
    let mut last = BTreeMap::new();
    while last.values().copied().collect::<Vec<u8>>() != [95, 96, 97, 98, 99] {
        let n = other.news(Duration::from_secs(10)).unwrap().unwrap_or_else(|| panic!("{last:?}"));
        if let News::Lsa { gone: false, data, .. } = n {
            last.insert(data[7], data[23]);
        }
    }
    // Its LSAs go with it.
    drop(client);
    eventually("nothing of the client", 10, || !has(2, "140.0.0."));
}

/// One of them begins later, when the RIB has said everything already.
#[test]
fn two_instances() {
    if !available() {
        return;
    }
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    c[1] += "ip route 10.99.0.0/16 Null0\nrouter ospf\n redistribute static\nexit\n";
    let r = row(false, &[&V2], c);
    another(&r.ns[1], "more", "10.0.9.1/24");
    r.hosts[1].conf("interface more\n ip ospf 7 area 0\nexit\nrouter ospf 7\n ospf router-id 7.7.7.7\n redistribute static\nexit\n");
    let ext = || r.hosts[1].show("show ip ospf 7 database external").contains("10.99.0.0");
    eventually("an external route of the new one", 10, ext);
    std::thread::sleep(Duration::from_secs(6));
    r.unnoticed("two", || r.replace(1, &V2));
    assert!(ext());
    // The successor can also begin anew.
    r.hosts[1].conf("no router ospf 7\nno router ospf\n");
    eventually("nothing any more", 10, || !r.neighbors(0).iter().any(|n| n.1));
    r.hosts[1].conf(&router(false, 2, " redistribute static\n"));
    eventually("all again", 30, || r.full() && r.reach(0, 2) && r.reach(0, 3) && r.reach(2, 1));
    std::thread::sleep(Duration::from_secs(6));
    r.unnoticed("again", || r.replace(1, &V2));
}

#[test]
fn vrfs() {
    if !available() || !can(Feature::Vrf) {
        return;
    }
    for v3 in [false, true] {
        let m: &dyn Module = if v3 { &Ospf6 } else { &V2 };
        let (ip, nets) = if v3 { ("ipv6 route", ["fd00:98::/64", "fd00:97::/64"]) } else { ("ip route", ["10.98.0.0/16", "10.97.0.0/16"]) };
        let mut c = [1, 2, 3].map(|i| plain(v3, i));
        let red = router(v3, 2, " redistribute static").replace("router ospf6\n", "router ospf6 vrf red\n").replace("router ospf\n", "router ospf vrf red\n");
        c[1] += &format!("{ip} {} Null0\n{ip} {} Null0 vrf red\n{}{red}", nets[0], nets[1], router(v3, 2, " redistribute static"));
        let mut r = start(v3, &[m], c, "ip link add red type vrf table 10; ip link set red up; ip link set eth1 master red");
        if v3 {
            // It loses its addresses there.
            r.ns[1].ip("addr add fd00:2::2/64 dev eth1 nodad");
        }
        r.to = if v3 { "fd00:1::2" } else { "10.0.1.2" };
        let known = |i: usize, n: usize| r.ns[i].ip(&format!("{} route show {}", if v3 { "-6" } else { "-4" }, nets[n])).contains("proto ospf");
        eventually("routes of both", 30, || known(0, 0) && known(2, 1));
        assert!(!known(0, 1) && !known(2, 0));
        std::thread::sleep(Duration::from_secs(6));
        r.unnoticed("VRFs", || (0..3).for_each(|_| r.replace(1, m)));
        assert!(known(0, 0) && known(2, 1));
    }
}

#[test]
fn segment_routing() {
    if !available() || !has_mpls() {
        return;
    }
    let c = [1, 2, 3].map(|i| {
        let sr = format!(" capability opaque\n segment-routing on\n segment-routing global-block 16000 17000\n segment-routing prefix 10.0.0.{i}/32 index {i}\n fast-reroute ti-lfa");
        let mpls: String = [&["eth0"][..], &["eth0", "eth1"], &["eth1"]][i - 1].iter().map(|e| format!("interface {e}\n mpls enable\nexit\n")).collect();
        plain(false, i) + &mpls + &router(false, i, &sr)
    });
    let r = row(false, &[&V2], c);
    let labels = || r.ns[1].ip("-f mpls route show");
    eventually("labels", 20, || labels().contains("16001 ") && labels().contains("16003 ") && r.ns[0].ip("route show 10.0.0.3").contains("16003"));
    std::thread::sleep(Duration::from_secs(6));
    let before = labels();
    assert!(before.lines().count() > 3, "{before}");
    r.unnoticed("labels", || (0..3).for_each(|i| r.replace(i, &V2)));
    assert_eq!(before, labels());
}

/// How long it takes with 100,000 external routes, on both sides of them.
#[test]
#[ignore = "takes a while"]
fn many_routes() {
    if !available() {
        return;
    }
    let mut c = [1, 2, 3].map(|i| plain(false, i));
    c[0] += "router ospf\n redistribute kernel\nexit\n";
    let r = row(false, &[&V2], c);
    let all: String = (0..100_000).map(|i| format!("route add blackhole 20.{}.{}.{}/32\n", i >> 16, i >> 8 & 255, i & 255)).collect();
    let file = std::env::temp_dir().join(format!("{}.routes", r.ns[0].name));
    std::fs::write(&file, all).unwrap();
    r.ns[0].ip(&format!("-batch {}", file.display()));
    let _ = std::fs::remove_file(&file);
    eventually("all routes", 100, || r.ns[2].sh("ip -4 route show proto ospf | wc -l").trim().parse::<u32>().unwrap() > 100_000);
    std::thread::sleep(Duration::from_secs(10));
    for (i, what) in [(1, "between them"), (0, "their origin"), (2, "behind")] {
        r.unnoticed(what, || (0..3).for_each(|_| r.replace(i, &V2)));
    }
}
