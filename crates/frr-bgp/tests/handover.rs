//! Another BGP goes on with the sessions of the first: real TCP on loopback addresses, with a
//! hold time of 3 s.

mod common;

use common::{port, side, Manual};
use frr_bgp::daemon::{Bgp, Options};
use frr_bgp::session;
use frr_bgp::wire::{self, aspath, attr::*, nlri::{self, Family, Key}, open::Open, update};
use module_api::handover;
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

struct Node {
    bgp: Bgp,
    addr: String,
    port: u16,
}

impl Node {
    fn start(addr: &str, port: u16, config: &str) -> Node {
        let (bgp, w) = Bgp::start(Self::options(addr, port, config, false)).unwrap();
        assert!(w.is_empty(), "{w:?}");
        Node { bgp, addr: addr.into(), port }
    }

    fn options(addr: &str, port: u16, config: &str, takes_over: bool) -> Options {
        Options { config: config.into(), sessions: session::Options { port, listen: vec![addr.parse().unwrap()] }, workers: 2, takes_over, ..Default::default() }
    }

    fn cmd(&self, c: &str) -> String {
        self.bgp.command(c).unwrap_or_else(|e| e)
    }

    #[track_caller]
    fn wait(&self, c: &str, want: &str) -> String {
        let t = Instant::now();
        loop {
            let o = self.cmd(c);
            if o.contains(want) {
                return o;
            }
            assert!(t.elapsed() < Duration::from_secs(20), "no '{want}' in '{c}':\n{o}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// Something about a neighbour.
    fn about(&self, n: u8) -> serde_json::Value {
        let o = self.cmd(&format!("show bgp neighbors 127.0.0.{n} json"));
        serde_json::from_str::<serde_json::Value>(&o).unwrap()[format!("127.0.0.{n}")].take()
    }

    /// The same, when the session has settled: if both sides have connected, the OPEN of the other
    /// connection still counts when that is given up.
    fn settled(&self, n: u8) -> serde_json::Value {
        let opens = |v: &serde_json::Value| v["messageStats"]["opensRecv"].clone();
        let (mut last, mut t) = (self.about(n), Instant::now());
        while t.elapsed() < Duration::from_secs(1) {
            std::thread::sleep(Duration::from_millis(50));
            let now = self.about(n);
            if opens(&now) != opens(&last) {
                t = Instant::now();
            }
            last = now;
        }
        last
    }

    /// It has got this many UPDATEs from a neighbour.
    #[track_caller]
    fn updates(&self, n: u8, want: u32) {
        let t = Instant::now();
        while self.about(n)["messageStats"]["updatesRecv"] != want {
            assert!(t.elapsed() < Duration::from_secs(40), "{}", self.about(n));
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    /// `between`: after everything has been written, and before it is read.
    fn try_replace(&mut self, between: impl FnOnce() -> Result<(), String> + Send) -> Result<(), String> {
        let next = Bgp::start(Self::options(&self.addr, self.port, &self.cmd("show running-config"), true)).unwrap().0;
        let (mut out, input) = handover::pair(1).unwrap();
        let old = &self.bgp;
        let r = std::thread::scope(|s| {
            let next = &next;
            let t = s.spawn(move || {
                let mut i = input().map_err(|e| e.to_string())?;
                between()?;
                next.adopt(None, &mut i)?;
                i.finish().map(|_| ()).map_err(|e| e.to_string())
            });
            match old.export(&mut out) {
                Ok(()) => out.finish().map(|_| ()).map_err(|e| e.to_string())?,
                Err(e) => {
                    out.give_up(&e);
                    return Err(e);
                }
            }
            t.join().unwrap()
        });
        if r.is_ok() {
            self.bgp.release();
            next.go();
            self.bgp = next;
        } else {
            self.bgp.resume();
        }
        r
    }

    #[track_caller]
    fn replace(&mut self) {
        self.try_replace(|| Ok(())).unwrap();
    }
}

fn pair(a: u8, b: u8, ma: &str, mb: &str) -> (Node, Node) {
    let p = port();
    (Node::start(&format!("127.0.0.{a}"), p, &side(a, b, p, 65001, ma)), Node::start(&format!("127.0.0.{b}"), p, &side(b, a, p, 65002, mb)))
}

/// A daemon that waits for a neighbour, 127.0.0.<other>.
fn passive(me: u8, other: u8, more: &str) -> Node {
    let p = port();
    Node::start(&format!("127.0.0.{me}"), p, &side(me, other, p, 65002, &format!(" neighbor 127.0.0.{other} passive\n{more}")))
}

fn announce(first: u32, n: u32, nexthop: &str) -> Vec<u8> {
    let mut pk = update::Packed::default();
    for g in (first..first + n).step_by(5) {
        let mut at = Attrs { origin: 0, nexthop: nexthop.parse::<IpAddr>().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65001, 1 + g]), ..Default::default() };
        at.set_communities(vec![g]);
        let k: Vec<Key> = (g..(g + 5).min(first + n)).map(|i| Key::V4(((i << 8) | 0x1000_0000).to_be_bytes(), 24)).collect();
        update::build_announce(&at, Family::V4Unicast, EncodeCtx { as4: true, ibgp: false }, 4096, false, &k, |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut pk);
    }
    pk.data
}

fn key(i: u32) -> Vec<u8> {
    let a = ((i << 8) | 0x1000_0000).to_be_bytes();
    vec![24, a[0], a[1], a[2]]
}

/// An UPDATE about one route; without attributes it goes.
fn one(i: u32, at: Option<&Attrs>) -> Vec<u8> {
    let mut pk = update::Packed::default();
    let k = Key::V4(((i << 8) | 0x1000_0000).to_be_bytes(), 24);
    match at {
        Some(at) => {
            let write = |k: &Key, o: &mut Vec<u8>| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o);
            assert!(update::build_announce(at, Family::V4Unicast, EncodeCtx { as4: true, ibgp: false }, 4096, false, &[k], write, &mut pk).is_empty());
        }
        None => {
            let k = key(i);
            let mut m = vec![255; 16];
            m.extend([0, 27, wire::MSG_UPDATE, 0, 4]);
            m.extend(k);
            m.extend([0, 0]);
            return m;
        }
    }
    pk.data
}

/// Prefixes in an UPDATE for IPv4: (withdrawn, announced).
fn prefixes(m: &[u8]) -> (Vec<Vec<u8>>, Vec<Vec<u8>>) {
    let list = |mut b: &[u8]| {
        let mut v = vec![];
        while let Some(l) = b.first() {
            let n = 1 + (*l as usize).div_ceil(8);
            v.push(b[..n].to_vec());
            b = &b[n..];
        }
        v
    };
    let gone = u16::from_be_bytes([m[19], m[20]]) as usize;
    let attrs = u16::from_be_bytes([m[21 + gone], m[22 + gone]]) as usize;
    (list(&m[21..21 + gone]), list(&m[23 + gone + attrs..]))
}

/// The neighbour's session and what it has got are the same as before.
#[track_caller]
fn unnoticed(d: &Node, n: u8, before: &serde_json::Value) {
    let now = d.about(n);
    let s = |v: &serde_json::Value, k: &str| v["messageStats"][k].clone();
    for k in ["updatesRecv", "notificationsRecv", "notificationsSent", "opensRecv", "routeRefreshRecv"] {
        assert_eq!(s(before, k), s(&now, k), "{k}");
    }
    assert_eq!((&now["bgpState"], &now["connectionsDropped"]), (&"Established".into(), &before["connectionsDropped"]));
    assert!(now["bgpTimerUpMsec"].as_u64() >= before["bgpTimerUpMsec"].as_u64());
}

#[test]
fn neighbours_do_not_notice() {
    let (mut a, mut b) = pair(41, 42, " address-family ipv4 unicast\n network 10.1.0.0/16\n", " address-family ipv4 unicast\n network 10.2.0.0/16\n");
    a.wait("show bgp", "10.2.0.0/16");
    b.wait("show bgp", "10.1.0.0/16");
    // With End-of-RIB.
    a.updates(42, 2);
    b.updates(41, 2);
    let (at, bt) = (a.settled(42), b.settled(41));
    for _ in 0..3 {
        a.replace();
        unnoticed(&b, 41, &bt);
        b.replace();
        unnoticed(&a, 42, &at);
    }
    // Longer than the hold time.
    std::thread::sleep(Duration::from_millis(4500));
    unnoticed(&b, 41, &bt);
    unnoticed(&a, 42, &at);
    // Everything works as before.
    a.cmd("configure\nrouter bgp 65001\n address-family ipv4 unicast\n network 10.3.0.0/16\n no network 10.1.0.0/16");
    b.wait("show bgp", "10.3.0.0/16");
    let o = b.wait("show bgp", "Displayed 2 routes");
    assert!(!o.contains("10.1.0.0/16"), "{o}");
    a.replace();
    b.cmd("clear bgp *");
    a.wait("show bgp neighbors", "Cease/Administrative Reset");
    a.wait("show bgp neighbors", "= Established");
    b.wait("show bgp", "10.3.0.0/16");
    drop(a);
    b.wait("show bgp", "Displayed 1 routes");
}

/// The neighbour's messages are cut at each octet once, and the hand-over is in between.
#[test]
fn messages_cut_anywhere() {
    let mut d = passive(44, 43, "");
    let mut m = Manual::connect(43, 44, d.port);
    m.establish(&Manual::open(43));
    let one = announce(0, 1, "127.0.0.43");
    for cut in 0..=one.len() {
        let all = [announce(cut as u32, 1, "127.0.0.43"), wire::keepalive()].concat();
        assert_eq!(all.len(), one.len() + 19);
        m.s.write_all(&all[..cut]).unwrap();
        if cut % 2 == 1 {
            // Read or still in the kernel.
            std::thread::sleep(Duration::from_millis(5));
        }
        d.replace();
        m.s.write_all(&all[cut..]).unwrap();
        d.wait("show memory", &format!("{} prefixes, {} paths", cut + 1, cut + 1));
    }
    let v = d.about(43);
    assert_eq!((&v["messageStats"]["updatesRecv"], &v["messageStats"]["notificationsSent"]), (&(one.len() + 1).into(), &0.into()));
}

/// The same with messages that are longer than what a session reads at once in the beginning.
#[test]
fn long_messages_cut() {
    let mut d = passive(65, 64, "");
    let mut m = Manual::connect(64, 65, d.port);
    m.establish(&Open { ext_msg: true, ..Manual::open(64) });
    let mut routes = 0;
    for cut in [8191, 8192, 8193, 30_000, 60_000] {
        let at = Attrs { nexthop: "127.0.0.64".parse().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65001]), ..Default::default() };
        let k: Vec<Key> = (routes..routes + 15_500).map(|i: u32| Key::V4(((i << 8) | 0x1000_0000).to_be_bytes(), 24)).collect();
        let mut pk = update::Packed::default();
        update::build_announce(&at, Family::V4Unicast, EncodeCtx { as4: true, ibgp: false }, wire::MAX_EXT_MSG, false, &k, |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut pk);
        assert_eq!(pk.messages, 1);
        m.s.write_all(&pk.data[..cut]).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        d.replace();
        m.s.write_all(&pk.data[cut..]).unwrap();
        routes += 15_500;
        d.wait("show memory", &format!("{routes} prefixes, {routes} paths"));
    }
    assert_eq!(d.about(64)["connectionsEstablished"], 1);
}

/// Until all routes from the beginning have come, which may take longer than one would think.
fn synced(m: &mut Manual) {
    let start = Instant::now();
    m.s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    while m.msg().expect("the session goes on") != wire::update::end_of_rib(Family::V4Unicast) {
        assert!(start.elapsed() < Duration::from_secs(40));
        m.s.write_all(&wire::keepalive()).unwrap();
    }
}

/// Read messages for this time, sending KEEPALIVEs. Returns how many UPDATEs there were, and
/// the longest pause.
fn listen(m: &mut Manual, time: Duration) -> (usize, Duration) {
    m.s.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
    let (start, mut last, mut spoken) = (Instant::now(), Instant::now(), Instant::now());
    let (mut n, mut pause) = (0, Duration::ZERO);
    while start.elapsed() < time {
        let x = m.msg().expect("the session goes on");
        assert!(x[18] != wire::MSG_NOTIFICATION, "{x:?}");
        n += (x[18] == wire::MSG_UPDATE) as usize;
        pause = pause.max(last.elapsed());
        last = Instant::now();
        if spoken.elapsed() > Duration::from_millis(900) {
            m.s.write_all(&wire::keepalive()).unwrap();
            spoken = Instant::now();
        }
    }
    (n, pause)
}

/// The hold time does not limit how long it may take, whether it works in the end or not.
#[test]
fn it_takes_longer_than_the_hold_time() {
    for works in [true, false] {
        let mut d = passive(46, 45, " address-family ipv4 unicast\n network 10.1.0.0/16\n");
        let mut m = Manual::connect(45, 46, d.port);
        m.establish(&Manual::open(45));
        m.s.write_all(&announce(0, 10, "127.0.0.45")).unwrap();
        d.wait("show memory", "11 prefixes");
        synced(&mut m);
        let t = std::thread::spawn(move || {
            let r = listen(&mut m, Duration::from_secs(10));
            (m, r)
        });
        let r = d.try_replace(|| {
            std::thread::sleep(Duration::from_secs(5));
            if works { Ok(()) } else { Err("no".into()) }
        });
        assert_eq!(r.is_ok(), works);
        let (mut m, (updates, pause)) = t.join().unwrap();
        assert_eq!(updates, 0);
        assert!(pause < Duration::from_millis(1900), "{pause:?} without a message");
        assert_eq!(d.about(45)["messageStats"]["updatesRecv"], 2);
        m.s.write_all(&announce(10, 5, "127.0.0.45")).unwrap();
        d.wait("show memory", "16 prefixes");
        // Next time it does work.
        d.replace();
        assert_eq!(listen(&mut m, Duration::from_secs(2)).0, 0);
        d.wait("show memory", "16 prefixes");
    }
}

/// The successor dies at once, or after a while.
#[test]
fn the_successor_dies() {
    let d = passive(48, 47, "");
    let mut m = Manual::connect(47, 48, d.port);
    m.establish(&Manual::open(47));
    for n in 0..20 {
        m.s.write_all(&announce(n * 5000, 5000, "127.0.0.47")).unwrap();
        m.s.write_all(&wire::keepalive()).unwrap();
    }
    d.updates(47, 20_000);
    synced(&mut m);
    for wait in [0, 50] {
        let (mut out, input) = handover::pair(1).unwrap();
        let t = std::thread::spawn(move || {
            let i = input();
            std::thread::sleep(Duration::from_millis(wait));
            drop(i);
        });
        assert!(d.bgp.export(&mut out).is_err());
        d.bgp.resume();
        t.join().unwrap();
        assert_eq!(listen(&mut m, Duration::from_millis(1500)).0, 0);
    }
    assert_eq!(d.about(47)["bgpState"], "Established");
}

/// A neighbour reads nothing while a lot is on the way to it.
#[test]
fn a_closed_window() {
    const N: u32 = 200_000;
    let p = port();
    let mut conf = side(50, 49, p, 65002, " neighbor 127.0.0.49 passive\n neighbor 127.0.0.51 remote-as 65001\n neighbor 127.0.0.51 passive\n");
    conf += " neighbor 127.0.0.49 timers 0 0\n neighbor 127.0.0.51 timers 0 0\n";
    let mut d = Node::start("127.0.0.50", p, &conf);
    let mut m = Manual::connect(49, 50, p);
    m.establish(&Open { hold: 0, ..Manual::open(49) });
    let mut from = Manual::connect(51, 50, p);
    from.establish(&Open { hold: 0, ..Manual::open(51) });
    from.s.write_all(&announce(0, N, "127.0.0.51")).unwrap();
    d.updates(51, N / 5);
    for _ in 0..3 {
        d.replace();
    }
    // Cut where the kernel had no more room.
    let mut seen: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    let mut n = 0;
    while seen.len() < N as usize {
        let x = m.msg().expect("the session goes on");
        assert!(matches!(x[18], wire::MSG_UPDATE | wire::MSG_KEEPALIVE), "{x:?}");
        if x[18] == wire::MSG_UPDATE {
            let (gone, new) = prefixes(&x);
            assert!(gone.is_empty());
            new.into_iter().for_each(|p| *seen.entry(p).or_default() += 1);
            n += 1;
            if n % 5000 == 0 {
                d.replace();
            }
        }
    }
    assert!(seen.values().all(|n| *n == 1), "routes come twice");
    drop(from);
}

/// A neighbour that begins to read again while nobody writes gets KEEPALIVEs in time.
#[test]
fn a_window_opens_again() {
    let p = port();
    let mut conf = side(66, 67, p, 65002, " neighbor 127.0.0.67 passive\n neighbor 127.0.0.68 remote-as 65001\n neighbor 127.0.0.68 passive\n");
    conf += " neighbor 127.0.0.68 timers 0 0\n";
    let mut d = Node::start("127.0.0.66", p, &conf);
    let mut m = Manual::connect(67, 66, p);
    m.establish(&Manual::open(67));
    let mut from = Manual::connect(68, 66, p);
    from.establish(&Open { hold: 0, ..Manual::open(68) });
    // More than the kernel has room for, whatever that is.
    for i in 0..20 {
        for n in i * 1000..(i + 1) * 1000 {
            let mut at = Attrs { nexthop: "127.0.0.68".parse().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65001]), ..Default::default() };
            at.set_communities((n..n + 900).collect());
            from.s.write_all(&one(n, Some(&at))).unwrap();
            // On a busy machine all of them can take longer than the hold time.
            if n % 100 == 99 {
                m.s.write_all(&wire::keepalive()).unwrap();
            }
        }
        d.updates(68, (i + 1) * 1000);
    }
    let mut t = None;
    d.try_replace(|| {
        std::thread::sleep(Duration::from_millis(500));
        t = Some(std::thread::spawn(move || listen(&mut m, Duration::from_secs(6)).1));
        std::thread::sleep(Duration::from_secs(4));
        Ok(())
    }).unwrap();
    let pause = t.unwrap().join().unwrap();
    assert!(pause < Duration::from_millis(1900), "{pause:?} without a message");
    drop(from);
}

/// Routes come and go all the time: in the end both sides know the same.
#[test]
fn routes_change_meanwhile() {
    let p = port();
    let more = " neighbor 127.0.0.62 passive\n neighbor 127.0.0.63 remote-as 65001\n neighbor 127.0.0.63 passive\n neighbor 127.0.0.62 timers 0 0\n neighbor 127.0.0.63 timers 0 0\n";
    let mut d = Node::start("127.0.0.61", p, &side(61, 62, p, 65002, more));
    let mut m = Manual::connect(62, 61, p);
    m.establish(&Open { hold: 0, ..Manual::open(62) });
    let mut other = Manual::connect(63, 61, p);
    other.establish(&Open { hold: 0, ..Manual::open(63) });
    let stop = Arc::new(AtomicBool::new(false));
    let ends = stop.clone();
    let sender = std::thread::spawn(move || {
        let (mut n, mut has) = (0u32, vec![false; 700]);
        while !ends.load(Relaxed) {
            // Always other attributes, so that their numbers are used again.
            let mut all = vec![];
            for _ in 0..40 {
                n += 1;
                let i = n.wrapping_mul(2_654_435_761) >> 8 & 511;
                has[i as usize] = n % 3 != 0;
                if has[i as usize] {
                    let at = Attrs { nexthop: "127.0.0.62".parse().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65001, n]), ..Default::default() };
                    all.extend(one(i, Some(&at)));
                } else {
                    all.extend(one(i, None));
                }
            }
            m.s.write_all(&all).unwrap();
            std::thread::sleep(Duration::from_millis(3));
        }
        m.s.write_all(&one(600, Some(&Attrs { nexthop: "127.0.0.62".parse().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65001]), ..Default::default() }))).unwrap();
        (m, n, has)
    });
    let seen = std::thread::spawn(move || {
        let (mut all, mut last) = (BTreeMap::new(), false);
        while let Some(x) = other.msg() {
            if x[18] == wire::MSG_UPDATE {
                let (gone, new) = prefixes(&x);
                all.retain(|p, _| !gone.contains(p));
                // The last number of the AS path, behind a header and ours.
                let path = x.windows(4).position(|w| w == [0x40, 2, 14, 2]).map(|i| u32::from_be_bytes(x[i + 13..i + 17].try_into().unwrap()));
                if new.iter().any(|p| p[..] == key(600)) {
                    // Others of the same moment can come after it.
                    last = true;
                    other.s.set_read_timeout(Some(Duration::from_secs(1))).unwrap();
                }
                all.extend(new.into_iter().map(|p| (p, path)));
            }
        }
        assert!(last, "the session goes on");
        (other, all)
    });
    for i in 0..12 {
        std::thread::sleep(Duration::from_millis(100));
        let r = d.try_replace(|| if i % 4 == 3 { Err("no".into()) } else { Ok(()) });
        assert_eq!(r.is_ok(), i % 4 != 3);
    }
    stop.store(true, Relaxed);
    let (_m, n, has) = sender.join().unwrap();
    let (_other, all) = seen.join().unwrap();
    assert!(n > 5000, "only {n} changes");
    let ours: Vec<_> = (0..512).filter(|i| has[*i as usize]).map(key).collect();
    assert_eq!(all.keys().filter(|k| k[..] != key(600)).cloned().collect::<Vec<_>>(), ours);
    let o = d.cmd("show bgp ipv4 unicast json");
    let o: serde_json::Value = serde_json::from_str(&o).unwrap();
    for (k, path) in all {
        let p = format!("{}.{}.{}.0/24", k[1], k[2], k[3]);
        let want = path.map_or("65001".into(), |a| format!("65001 {a}"));
        assert_eq!(o["routes"][&p][0]["path"], want, "{p}");
    }
}

/// Listeners keep the keys, and what waits there gets an answer in the end.
#[test]
fn listeners_and_new_sessions() {
    let extra = |o: u8| format!(" neighbor 127.0.0.{o} password secret\n neighbor 127.0.0.{o} ttl-security hops 1\n");
    let (mut a, mut b) = pair(52, 53, &extra(53), &extra(52));
    a.wait("show bgp neighbors", "= Established");
    b.wait("show bgp neighbors", "= Established");
    let (at, bt) = (a.settled(53), b.settled(52));
    a.replace();
    b.replace();
    std::thread::sleep(Duration::from_secs(4));
    unnoticed(&b, 52, &bt);
    unnoticed(&a, 53, &at);
    for _ in 0..2 {
        a.cmd("clear bgp *");
        b.wait("show bgp neighbors", "Cease/Administrative Reset");
        b.wait("show bgp neighbors", "= Established");
        a.replace();
        b.replace();
        a.wait("show bgp neighbors", "= Established");
    }
}

#[test]
fn dynamic_neighbours() {
    let p = port();
    let mut d = Node::start("127.0.0.60", p, "router bgp 65002\n bgp router-id 127.0.0.60\n no bgp ebgp-requires-policy\n timers bgp 1 3\n neighbor D peer-group\n neighbor D remote-as external\n bgp listen range 127.0.0.56/29 peer-group D\n");
    let mut m = Manual::connect(57, 60, p);
    m.establish(&Manual::open(57));
    d.wait("show bgp summary", "127.0.0.57");
    let late = std::thread::spawn(move || {
        // The kernel accepts it while nobody else does.
        std::thread::sleep(Duration::from_millis(300));
        let mut m = Manual::connect(58, 60, p);
        m.s.write_all(&Manual::open(58).encode()).unwrap();
        std::thread::sleep(Duration::from_millis(500));
        m
    });
    let mut late2 = None;
    d.try_replace(|| {
        late2 = Some(late.join().unwrap());
        Ok(())
    }).unwrap();
    let mut late = late2.unwrap();
    assert_eq!(late.msg().unwrap()[18], wire::MSG_OPEN);
    late.s.write_all(&wire::keepalive()).unwrap();
    assert_eq!(late.msg().unwrap()[18], wire::MSG_KEEPALIVE);
    assert_eq!(d.about(57)["connectionsEstablished"], 1);
    m.s.write_all(&wire::keepalive()).unwrap();
    d.replace();
    assert_eq!(d.about(57)["bgpState"], "Established");
    drop(m);
    let t = Instant::now();
    while d.cmd("show bgp summary").contains("127.0.0.57") {
        assert!(t.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
    d.wait("show bgp summary", "127.0.0.58");
}

/// Neighbours lose their connection in the middle and come back at once.
#[test]
fn neighbours_come_back_meanwhile() {
    let p = port();
    let more = " neighbor 127.0.0.71 passive\n timers bgp 1 3\n neighbor D peer-group\n neighbor D remote-as external\n bgp listen range 127.0.0.72/30 peer-group D\n";
    let mut d = Node::start("127.0.0.70", p, &side(70, 71, p, 65002, more));
    let all = [71, 72, 73, 74];
    let connect = |n: u8| {
        let mut m = Manual::connect(n, 70, p);
        m.s.write_all(&Manual::open(n).encode()).unwrap();
        m
    };
    let up = |m: &mut Manual, n: u8| {
        for want in [wire::MSG_OPEN, wire::MSG_KEEPALIVE] {
            let x = m.msg().unwrap_or_else(|| panic!("{n}: the connection ends"));
            assert_eq!(x[18], want, "{n}: {x:?}");
            m.s.write_all(&wire::keepalive()).unwrap();
        }
        m.s.write_all(&announce(n as u32 * 10, 10, &format!("127.0.0.{n}"))).unwrap();
    };
    let mut now: Vec<Manual> = all.map(connect).into();
    now.iter_mut().zip(all).for_each(|(m, n)| up(m, n));
    d.wait("show memory", "40 prefixes, 40 paths");
    for round in 0..6 {
        let (old, new) = (now, &mut Vec::new());
        d.try_replace(|| {
            // Nobody reads or accepts any more.
            std::thread::sleep(Duration::from_millis(300));
            drop(old);
            new.extend(all.map(connect));
            if round % 3 == 2 { Err("no".into()) } else { Ok(()) }
        }).ok();
        new.iter_mut().zip(all).for_each(|(m, n)| up(m, n));
        d.wait("show memory", "40 prefixes, 40 paths");
        std::thread::sleep(Duration::from_millis(200));
        now = std::mem::take(new);
        now.iter_mut().zip(all).for_each(|(m, n)| {
            m.s.write_all(&wire::keepalive()).unwrap();
            let v = d.about(n);
            assert_eq!((&v["bgpState"], &v["remoteRouterId"]), (&"Established".into(), &format!("127.0.0.{n}").into()), "round {round}: {v}");
        });
    }
}
