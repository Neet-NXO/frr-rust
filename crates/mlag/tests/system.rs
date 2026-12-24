//! Two routers with a common host, over real bridges and bonds. Runs where the kernel has
//! them, for example in a virtual machine:
//!
//!   tools/vmtest-crates.sh mlag

use proto_rt::Sock;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&mlag::MODULE, &frr_pim::PIM, &frr_pim::PIM6];
const SYSTEM: &str = "44:38:39:ff:00:01";
const BROADCAST: [u8; 6] = [0xff; 6];
/// Local experimental.
const TYPE: u16 = 0x88b5;

fn supported() -> bool {
    let probe = "ip link add br9 type bridge && ip link add bond9 type bond mode 802.3ad && ip link add ve8 type veth peer name ve9 && nft add table bridge x";
    available() && have("bridge, bonding and nftables", Ns::new("probe").try_sh(probe).is_ok())
}

/// ```text
///         host (bond0: la, lb)
///         /                 \
///  e1 (bond1)           e1 (bond1)
///     a peer0 ------- peer0 b       peer0.4094: the two talk there
///   one0 bk0 --------- bk0 one0     bk0: the backup
///     |                     |
///    oa                    ob       hosts with one port
/// ```
struct Net {
    host: Ns,
    r: [Ns; 2],
    o: [Ns; 2],
}

fn net(vlan: bool) -> Net {
    let host = Ns::new("host");
    let r = [Ns::new("a"), Ns::new("b")];
    let o = [Ns::new("oa"), Ns::new("ob")];
    link((&r[0], "peer0", ""), (&r[1], "peer0", ""));
    link((&r[0], "bk0", "192.0.2.1/24"), (&r[1], "bk0", "192.0.2.2/24"));
    host.sh("ip link add bond0 type bond mode 802.3ad miimon 50 lacp_rate fast xmit_hash_policy layer3+4");
    for (i, n) in r.iter().enumerate() {
        let port = ["la", "lb"][i];
        link((n, "e1", ""), (&host, port, ""));
        link((n, "one0", ""), (&o[i], "eth0", &format!("10.0.0.1{i}/24")));
        host.sh(&format!("ip link set {port} down; ip link set {port} master bond0; ip link set {port} up"));
        n.sh(&format!("ip link add br0 type bridge vlan_filtering {} vlan_default_pvid {}; ip link set br0 up", vlan as u8, if vlan { 10 } else { 1 }));
        n.sh("ip link add bond1 type bond mode 802.3ad miimon 50 lacp_rate fast; ip link set e1 down; ip link set e1 master bond1; ip link set bond1 master br0; ip link set bond1 up; ip link set e1 up");
        n.sh("ip link set peer0 master br0; ip link set one0 master br0; ip link add link peer0 name peer0.4094 type vlan id 4094; ip link set peer0.4094 up");
        if vlan {
            n.sh("bridge vlan add dev br0 vid 20 self; bridge vlan add dev peer0 vid 20; bridge vlan add dev bond1 vid 20; ip link add link br0 name br0.10 type vlan id 10; ip link set br0.10 up");
        }
        let svi = if vlan { "br0.10" } else { "br0" };
        n.sh(&format!("ip addr add 10.0.0.{}/24 dev {svi}; ip addr add 169.254.9.{}/30 dev peer0.4094", i + 1, i + 1));
        if has_ipv6() {
            n.sh(&format!("ip addr add 2001:db8::{}/64 dev {svi} nodad", i + 1));
        }
    }
    host.sh("ip link set bond0 up; ip addr add 10.0.0.9/24 dev bond0");
    if has_ipv6() {
        host.sh("ip addr add 2001:db8::9/64 dev bond0 nodad");
    }
    Net { host, r, o }
}

fn conf(i: usize, extra: &str) -> String {
    let extra: String = extra.lines().map(|l| format!(" {}\n", l.trim())).collect();
    format!("mlag\n peer-link peer0\n backup-address 192.0.2.{}\n system-mac {SYSTEM}\n startup-delay 0\n timers 300 1500\n{extra}exit\ninterface bond1\n mlag id 1\nexit\n", 2 - i)
}

fn start(n: &Net, extra: &str) -> [Host; 2] {
    [0, 1].map(|i| Host::start(&n.r[i], MODULES, &conf(i, extra)))
}

fn show(h: &Host) -> String {
    h.show("show mlag")
}

impl Net {
    /// Ports of the host's bond that are in use.
    fn ports(&self) -> usize {
        // Those whose other end belongs to the active aggregator, and is ready.
        let t = self.host.sh("cat /proc/net/bonding/bond0");
        let n = t.lines().find_map(|l| l.trim().strip_prefix("Number of ports: ")).map_or(0, |n| n.parse().unwrap());
        let up = t.lines().skip_while(|l| !l.starts_with("Slave Interface")).filter(|l| *l == "MII Status: up").count();
        if t.contains(&format!("Partner Mac Address: {SYSTEM}")) { up.min(n) } else { 0 }
    }
    /// The bond of a router can be used.
    fn up(&self, i: usize) -> bool {
        self.r[i].ip("link show bond1").contains("LOWER_UP")
    }
    fn together(&self, h: &[Host; 2]) {
        eventually("together", 30, || h.iter().all(|h| show(h).contains("MLAG: together")));
        eventually("in service", 30, || h.iter().all(|h| show(h).contains("Bonds: in service")) && self.ports() == 2);
        eventually("filters", 10, || (0..2).all(|i| self.closed(i) && !self.quiet(i)));
    }
    fn nft(&self, i: usize) -> String {
        self.r[i].sh("nft list ruleset")
    }
    /// Frames from the other router do not go out through the bond.
    fn closed(&self, i: usize) -> bool {
        self.nft(i).lines().any(|l| l.contains("iifname \"peer0\"") && l.contains("bond1") && l.contains("drop"))
    }
    /// Nor flooded ones of this one, for a moment.
    fn quiet(&self, i: usize) -> bool {
        self.nft(i).contains("ether daddr")
    }
    fn fdb(&self, i: usize, mac: &str) -> String {
        self.r[i].sh("bridge fdb show br br0").lines().filter(|l| l.starts_with(mac)).map(|l| format!("{l}\n")).collect()
    }
}

/// Sends numbered frames until dropped.
struct Sender {
    n: Arc<AtomicU32>,
    stop: Arc<AtomicBool>,
    t: Option<JoinHandle<()>>,
}
/// Counts them by number.
struct Receiver {
    got: Arc<Mutex<BTreeMap<u32, u32>>>,
    stop: Arc<AtomicBool>,
    t: Option<JoinHandle<()>>,
}

fn sock(ns: &Ns, ifname: &str) -> Sock {
    let i = ns.ifindex(ifname);
    ns.run(move || Sock::packet(TYPE, i).unwrap())
}

/// `every`: milliseconds. `kind` tells streams apart.
fn send(ns: &Ns, ifname: &str, kind: u8, src: [u8; 6], dst: [u8; 6], every: u64) -> Sender {
    let s = sock(ns, ifname);
    let (n, stop) = (Arc::new(AtomicU32::new(0)), Arc::new(AtomicBool::new(false)));
    let (count, end) = (n.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        while !end.load(Ordering::Relaxed) {
            let x = count.fetch_add(1, Ordering::Relaxed);
            let f = [&dst[..], &src, &TYPE.to_be_bytes(), &[kind], &x.to_be_bytes(), &[0; 45]].concat();
            let _ = s.write(&f);
            std::thread::sleep(Duration::from_millis(every));
        }
    });
    Sender { n, stop, t: Some(t) }
}

fn receive(ns: &Ns, ifname: &str, kind: u8) -> Receiver {
    let s = sock(ns, ifname);
    let (got, stop) = (Arc::new(Mutex::new(BTreeMap::new())), Arc::new(AtomicBool::new(false)));
    let (all, end) = (got.clone(), stop.clone());
    let t = std::thread::spawn(move || {
        let mut b = [0; 2000];
        while !end.load(Ordering::Relaxed) {
            match s.read(&mut b) {
                Ok(Some(n)) if n >= 19 && b[14] == kind => *all.lock().unwrap().entry(u32::from_be_bytes(b[15..19].try_into().unwrap())).or_insert(0) += 1,
                Ok(Some(_)) => {}
                _ => std::thread::sleep(Duration::from_millis(1)),
            }
        }
    });
    Receiver { got, stop, t: Some(t) }
}

impl Drop for Sender {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.t.take().unwrap().join();
    }
}
impl Drop for Receiver {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.t.take().unwrap().join();
    }
}

impl Receiver {
    /// Numbers that came more than once.
    fn twice(&self) -> usize {
        self.got.lock().unwrap().values().filter(|n| **n > 1).count()
    }
    fn count(&self) -> usize {
        self.got.lock().unwrap().len()
    }
}

/// While `f` runs, all frames of the sender arrive exactly once; `lost`: except for so many.
#[track_caller]
fn once(what: &str, s: &Sender, r: &Receiver, lost: usize, f: impl FnOnce()) {
    let (n, got, twice) = (s.n.load(Ordering::Relaxed) as usize, r.count(), r.twice());
    f();
    let sent = s.n.load(Ordering::Relaxed) as usize - n;
    std::thread::sleep(Duration::from_millis(300));
    let got = r.count() - got;
    assert_eq!(r.twice(), twice, "{what}: some came twice");
    assert!(got + lost + 2 >= sent, "{what}: {} of {sent} got lost", sent - got);
    eprintln!("{what}: {} of {sent} lost", sent.saturating_sub(got));
}

fn wait(ms: u64) {
    std::thread::sleep(Duration::from_millis(ms));
}

/// Frames, one every 5 ms, that may get lost while something changes. On an emulated machine
/// `nft` alone takes a fraction of a second.
const SLOW: usize = 400;
const HOST: [u8; 6] = [2, 9, 9, 9, 9, 9];
const HOST_MAC: &str = "02:09:09:09:09:09";

/// Both serve the host, and nobody gets anything twice, whatever happens to the bonds.
#[test]
fn both_serve() {
    if !supported() {
        return;
    }
    for vlan in [false, true] {
        let n = net(vlan);
        n.host.ip("link set bond0 address 02:09:09:09:09:09");
        let h = start(&n, "");
        n.together(&h);
        eprintln!("{}{}{}", show(&h[0]), h[0].show("show mlag interfaces"), n.nft(0));
        assert!(h.iter().all(|h| show(h).contains("Conflicts: none")), "{}", show(&h[0]));
        // From a host behind either router to all, and back.
        for i in [0, 1] {
            let s = send(&n.o[i], "eth0", 1, [2, 0, 0, 0, 0, i as u8], BROADCAST, 5);
            let (r, other, back) = (receive(&n.host, "bond0", 1), receive(&n.o[1 - i], "eth0", 1), receive(&n.o[i], "eth0", 1));
            wait(100);
            once("to the host", &s, &r, 0, || once("to the other one", &s, &other, 0, || wait(1000)));
            assert_eq!(back.count(), 0);
        }
        // The host sends through one of the two, depending on the addresses.
        for x in 0..4 {
            let s = send(&n.host, "bond0", 2, [2, 9, 9, 9, 9, x], BROADCAST, 5);
            let (a, b, back) = (receive(&n.o[0], "eth0", 2), receive(&n.o[1], "eth0", 2), receive(&n.host, "bond0", 2));
            wait(100);
            once("from the host", &s, &a, 0, || once("from the host", &s, &b, 0, || wait(500)));
            assert_eq!(back.count(), 0, "its own frames came back");
        }
        // Both know where the host is, whichever has heard it.
        n.o[0].sh("ping -c2 -W2 10.0.0.9");
        n.o[1].sh("ping -c2 -W2 10.0.0.9");
        eventually("both have the host on their bond", 10, || (0..2).all(|i| n.fdb(i, HOST_MAC).contains("dev bond1")));
        let hosts = h[0].show("show mlag hosts");
        assert!(hosts.contains(HOST_MAC) && hosts.contains("bond1 (1)"), "{hosts}");
        eventually("no learning", 5, || n.r[0].sh("bridge -d link show dev peer0").contains("learning off"));

        // One bond fails, and works again.
        for i in [0, 1] {
            let port = ["la", "lb"][i];
            let s = send(&n.o[i], "eth0", 3, [2, 0, 0, 0, 0, i as u8], HOST, 5);
            let all = send(&n.o[i], "eth0", 4, [2, 0, 0, 0, 0, i as u8], BROADCAST, 5);
            let (r, ra) = (receive(&n.host, "bond0", 3), receive(&n.host, "bond0", 4));
            wait(300);
            once("bond fails", &s, &r, SLOW, || once("bond fails, to all", &all, &ra, SLOW, || {
                n.host.ip(&format!("link set dev {port} down"));
                wait(1500);
            }));
            assert!(!n.up(i) && !n.closed(1 - i), "{}", n.nft(1 - i));
            assert!(n.fdb(i, HOST_MAC).contains("dev peer0 "), "{}", n.fdb(i, HOST_MAC));
            once("only one bond", &s, &r, 0, || once("only one bond, to all", &all, &ra, 0, || wait(500)));
            once("bond is back", &s, &r, SLOW, || once("bond is back, to all", &all, &ra, SLOW, || {
                n.host.ip(&format!("link set dev {port} up"));
                eventually("two ports", 10, || n.ports() == 2 && n.closed(1 - i) && !n.quiet(i));
            }));
            assert!(n.fdb(i, HOST_MAC).contains("dev bond1"));
            once("both bonds", &s, &r, 0, || once("both bonds, to all", &all, &ra, 0, || wait(500)));
        }
    }
}

/// The peer link fails, with and without a way to tell.
#[test]
fn peer_link_fails() {
    if !supported() {
        return;
    }
    let n = net(false);
    let h = start(&n, "");
    n.together(&h);
    let first = if show(&h[0]).contains("This router: primary") { 0 } else { 1 };
    n.r[0].ip("link set peer0 down");
    eventually("only one serves", 20, || n.ports() == 1 && n.up(first) && !n.up(1 - first));
    let s = show(&h[1 - first]);
    assert!(s.contains("MLAG: apart") && s.contains("held down (no peer link)") && s.contains("192.0.2.") && s.contains("answers"), "{s}");
    assert!(show(&h[first]).contains("Bonds: in service"));
    // Members are down, as the host would not notice otherwise; the bond itself is not shut down.
    assert!(n.r[1 - first].ip("link show e1").contains("state DOWN") && n.r[1 - first].ip("link show bond1").contains(",UP"));
    n.o[first].sh("ping -c2 -W2 10.0.0.9");
    n.r[0].ip("link set peer0 up");
    n.together(&h);
    [0, 1].iter().for_each(|i| drop(n.o[*i].sh("ping -c2 -W2 10.0.0.9")));

    // The one that goes on dies while the link is down: the other one takes over.
    n.r[0].ip("link set peer0 down");
    eventually("only one serves", 20, || n.ports() == 1 && !n.up(1 - first));
    n.r[first].sh("ip link set bk0 down; ip link set e1 down");
    eventually("the other one does", 20, || n.up(1 - first) && show(&h[1 - first]).contains("MLAG: alone"));
    n.o[1 - first].sh("ping -c2 -W2 10.0.0.9");
    drop(h);

    // Without a backup both go on.
    let n = net(false);
    let h = start(&n, "");
    h.iter().for_each(|h| h.conf("mlag\n no backup-address\nexit"));
    n.together(&h);
    assert!(show(&h[0]).contains("no backup-address"));
    n.r[0].ip("link set peer0 down");
    eventually("both alone", 20, || h.iter().all(|h| show(h).contains("MLAG: alone")));
    wait(2000);
    assert!(n.up(0) && n.up(1) && n.ports() == 2);
    n.r[0].ip("link set peer0 up");
    n.together(&h);
    let roles = h.iter().filter(|h| show(h).contains("This router: primary")).count();
    assert_eq!(roles, 1);
}

/// One of the routers ends in good order, or without a word, and comes back.
#[test]
fn a_router_goes_and_comes_back() {
    if !supported() {
        return;
    }
    let n = net(false);
    n.host.ip("link set bond0 address 02:09:09:09:09:09");
    let mut h = start(&n, "").map(Some);
    let both = |h: &[Option<Host>; 2]| {
        let all = |t: &str| h.iter().all(|h| h.as_ref().is_some_and(|h| show(h).contains(t)));
        eventually("together", 30, || all("MLAG: together") && all("Bonds: in service") && n.ports() == 2);
        eventually("filters", 10, || (0..2).all(|i| n.closed(i) && !n.quiet(i)));
    };
    both(&h);
    for i in [1, 0] {
        let other = 1 - i;
        let s = send(&n.o[other], "eth0", 5, [2, 0, 0, 0, 0, 5], BROADCAST, 5);
        let r = receive(&n.host, "bond0", 5);
        wait(200);
        // It says goodbye, and takes its bond down.
        once("a router ends", &s, &r, SLOW, || {
            h[i] = None;
            eventually("the host has only one", 20, || n.ports() == 1 && !n.up(i));
            eventually("alone", 20, || show(h[other].as_ref().unwrap()).contains("MLAG: alone"));
        });
        n.o[other].sh("ping -c2 -W2 10.0.0.9");
        assert!(show(h[other].as_ref().unwrap()).contains("This router: primary"));
        once("it comes back", &s, &r, SLOW, || {
            h[i] = Some(Host::start(&n.r[i], MODULES, &conf(i, "")));
            both(&h);
        });
        assert!(show(h[other].as_ref().unwrap()).contains("This router: primary"), "the one that was there stays the primary");
        once("both again", &s, &r, 0, || wait(500));
        // Without a word: all its cables go dead at once.
        let cables = |state: &str| {
            n.r[other].sh(&format!("ip link set bk0 {state}; ip link set peer0 {state}"));
            n.host.ip(&format!("link set dev {} {state}", ["la", "lb"][i]));
            n.o[i].ip(&format!("link set eth0 {state}"));
        };
        once("a router dies", &s, &r, SLOW, || {
            cables("down");
            eventually("alone", 20, || show(h[other].as_ref().unwrap()).contains("MLAG: alone"));
        });
        eventually("only the other one serves", 10, || n.up(other) && n.ports() == 1);
        once("it is there again", &s, &r, SLOW, || {
            cables("up");
            both(&h);
        });
        once("both again", &s, &r, 0, || wait(500));
    }
}

/// Hosts that change their place.
#[test]
fn hosts_move() {
    if !supported() {
        return;
    }
    let n = net(false);
    let h = start(&n, "");
    n.together(&h);
    let mac = [2, 5, 0, 0, 0, 1];
    let text = "02:05:00:00:00:01";
    let speak = |ns: &Ns, i: &str| {
        let s = sock(ns, i);
        let f = [&BROADCAST[..], &mac, &TYPE.to_be_bytes(), &[9; 50]].concat();
        s.write(&f).unwrap();
    };
    let at = |i: usize, dev: &str| n.fdb(i, text).lines().any(|l| l.contains(&format!("dev {dev} ")));
    // From one router to the other, to the common host, and back again.
    for _ in 0..2 {
        speak(&n.o[0], "eth0");
        eventually("at the first", 10, || at(0, "one0") && at(1, "peer0"));
        speak(&n.o[1], "eth0");
        eventually("at the second", 10, || at(0, "peer0") && at(1, "one0"));
        speak(&n.host, "bond0");
        eventually("at both", 10, || at(0, "bond1") && at(1, "bond1"));
        let t = h[0].show("show mlag hosts json");
        assert!(t.contains(text), "{t}");
    }
    // It can be reached all the time.
    let r = receive(&n.host, "bond0", 9);
    let s = send(&n.o[1], "eth0", 9, [2, 0, 0, 0, 0, 7], mac, 5);
    wait(500);
    once("to the host that has moved", &s, &r, 0, || wait(500));
    drop((s, r));
    // Silent for long: forgotten by both.
    for x in &n.r {
        x.sh("ip link set br0 type bridge ageing_time 300");
    }
    wait(20_000);
    let left = n.fdb(0, text) + &n.fdb(1, text);
    assert!(left.is_empty(), "{left}");
    assert!(!h[0].show("show mlag hosts").contains(text) && !h[1].show("show mlag hosts").contains(text));
}

/// What one of them has asked for is answered to the other: both have the same address.
#[test]
fn common_gateway() {
    if !supported() {
        return;
    }
    let n = net(false);
    for r in &n.r {
        r.sh("ip link set br0 down; ip link set br0 address 02:00:5e:00:00:fe; ip link set br0 up; ip addr flush dev br0; ip addr add 10.0.0.254/24 dev br0");
        if has_ipv6() {
            r.sh("ip addr add 2001:db8::fe/64 dev br0 nodad");
        }
    }
    let h = start(&n, "");
    n.together(&h);
    for a in ["10.0.0.9", "2001:db8::9", "10.0.0.10", "10.0.0.11"] {
        if a.contains(':') && !has_ipv6() {
            continue;
        }
        for i in [0, 1] {
            n.r[i].sh("ip neigh flush all");
            wait(200);
            // The answer to the ping itself may go to the other one, which is no use to anybody.
            let _ = n.r[i].try_sh(&format!("ping -c5 -W1 {a}"));
            let known = |x: &Ns| x.ip("neigh").lines().any(|l| l.starts_with(&format!("{a} ")) && l.contains("lladdr"));
            assert!(known(&n.r[i]), "{a}\n{}{}", n.r[0].ip("neigh"), n.r[1].ip("neigh"));
            eventually("the other one has heard of it", 5, || known(&n.r[1 - i]));
        }
    }
    // Each host reaches the gateway, through whichever router.
    for x in [&n.host, &n.o[0], &n.o[1]] {
        x.sh("ping -c3 -W2 10.0.0.254");
    }
    // It stays known, although both ask, and answers go to one of them only.
    for _ in 0..8 {
        wait(2000);
        assert!(n.r.iter().all(|r| !r.ip("neigh show dev br0").contains("FAILED")), "{}{}", n.r[0].ip("neigh"), n.r[1].ip("neigh"));
    }
}

/// Configurations that do not fit together.
#[test]
fn conflicts() {
    if !supported() {
        return;
    }
    let n = net(true);
    let h = start(&n, "");
    n.together(&h);
    let second = if show(&h[0]).contains("This router: secondary") { 0 } else { 1 };
    let text = |t: &str| h.iter().all(|h| show(h).contains(t));
    h[0].conf("mlag\n system-mac 44:38:39:ff:00:02\nexit");
    eventually("another system MAC", 20, || text("[serious] system-mac differs") && show(&h[second]).contains("held down (conflict)") && !n.up(second));
    h[0].conf(&format!("mlag\n system-mac {SYSTEM}\nexit"));
    n.together(&h);
    // VLANs.
    n.r[0].sh("bridge vlan add dev bond1 vid 30; bridge vlan add dev peer0 vid 30");
    eventually("other VLANs", 20, || text("bond 1 has other VLANs") && text("the peer link has other VLANs"));
    assert!(h[0].show("show mlag interfaces").contains("bond 1 has other VLANs: 10,20,30 here, 10,20 there"), "{}", h[0].show("show mlag interfaces"));
    n.r[1].sh("bridge vlan add dev bond1 vid 30; bridge vlan add dev peer0 vid 30");
    eventually("the same", 20, || text("Conflicts: none"));
    // A number that only one has.
    h[1].conf("interface bond1\n no mlag id\n mlag id 2\nexit");
    eventually("other numbers", 20, || text("the other router has no bond with number") && text("only the other router has a bond"));
    h[1].conf("interface bond1\n mlag id 1\nexit");
    n.together(&h);
    // Passwords.
    h[0].conf("mlag\n password one\nexit");
    eventually("only one has a password", 20, || text("another password") && n.ports() == 1);
    h[1].conf("mlag\n password one\nexit");
    n.together(&h);
    // Everything is undone.
    h[0].conf("no mlag");
    eventually("no filter", 20, || !n.nft(0).contains("frr_mlag") && !n.closed(1));
    let link = n.r[0].ip("-d link show bond1");
    assert!(link.contains("ad_actor_system 00:00:00:00:00:00") && link.contains("ad_user_port_key 0 "), "{link}");
    assert!(n.r[0].sh("bridge -d link show dev peer0").contains("learning on") && n.r[0].ip("-d link show br0").contains("mcast_snooping 1"));
    eventually("alone", 20, || show(&h[1]).contains("MLAG: alone"));
    assert_eq!(h[0].config(), "interface bond1\n mlag id 1\nexit\n!\n");
}

/// Multicast from the network to the common host: exactly one of the two forwards it.
#[test]
fn multicast() {
    if !supported() || !have("multicast routing", std::path::Path::new("/proc/net/ip_mr_vif").exists()) {
        return;
    }
    let n = net(false);
    // The source is behind a network that both routers are attached to.
    let src = Ns::new("src");
    src.sh("ip link add sw0 type bridge mcast_snooping 0; ip link set sw0 up; ip addr add 10.1.0.9/24 dev sw0");
    for (i, r) in n.r.iter().enumerate() {
        link((&src, &format!("up{i}"), ""), (r, "net0", &format!("10.1.0.{}/24", i + 1)));
        src.ip(&format!("link set up{i} master sw0"));
        if has_ipv6() {
            r.ip(&format!("addr add 2001:db8:1::{}/64 dev net0 nodad", i + 1));
        }
    }
    let mut families = vec![("ip", "igmp", "232.1.1.1", "10.1.0.9")];
    if has_ipv6() {
        src.ip("addr add 2001:db8:1::9/64 dev sw0 nodad");
        families.push(("ipv6", "mld", "ff3e::1", "2001:db8:1::9"));
    }
    let h = start(&n, "");
    n.together(&h);
    for h in &h {
        for (ip, gm, ..) in &families {
            h.conf(&format!("interface net0\n {ip} pim\nexit\ninterface br0\n {ip} pim\n {ip} pim active-active\n {ip} {gm}\nexit\n"));
        }
    }
    for (ip, _, g, s) in &families {
        let summary = |h: &Host| h.show(&format!("show {ip} pim mlag summary"));
        eventually("PIM knows", 30, || h.iter().all(|h| summary(h).contains("MLAG peer state: up") && summary(h).contains("Zebra peer state: up")));
        let count = Datagrams::join(&n.host, "bond0", g, s);
        let sent = Datagrams::send(&src, "sw0", g, s);
        eventually("it arrives", 40, || count.got() > 0);
        let upstream = |h: &Host| h.show(&format!("show {ip} pim mlag upstream json"));
        let decided = || h.iter().filter(|h| upstream(h).contains("\"df\":true")).count() == 1 && h.iter().filter(|h| upstream(h).contains("\"df\":false")).count() == 1;
        eventually("one forwards", 20, &decided);
        let steady = |what: &str| {
            wait(1500);
            let (a, x) = (sent.got(), count.got());
            wait(3000);
            let (a, x) = (sent.got() - a, count.got() - x);
            assert!(a.abs_diff(x) <= 3 && x > 10, "{what} {ip}: sent {a}, received {x}\n{}{}", upstream(&h[0]), upstream(&h[1]));
            eprintln!("{what} {ip}: sent {a}, received {x}");
        };
        steady("both");
        // The host hangs on one of them only, then on the other.
        for port in ["la", "lb"] {
            n.host.ip(&format!("link set dev {port} down"));
            eventually("one port", 10, || n.ports() == 1);
            steady("one bond");
            n.host.ip(&format!("link set dev {port} up"));
            eventually("two ports", 10, || n.ports() == 2);
        }
        steady("both again");
        // Without the peer link the primary goes on.
        n.r[0].ip("link set peer0 down");
        eventually("one serves", 20, || n.ports() == 1);
        steady("no peer link");
        n.r[0].ip("link set peer0 up");
        n.together(&h);
        eventually("one forwards", 60, &decided);
        steady("the peer link is back");
    }
}

/// Counts datagrams that it sends or receives.
struct Datagrams(Receiver);
impl Datagrams {
    fn got(&self) -> usize {
        self.0.count()
    }
    fn start(ns: &Ns, ifname: &str, setup: impl FnOnce(u32) -> std::net::UdpSocket + Send + 'static, mut each: impl FnMut(&std::net::UdpSocket, u32) -> bool + Send + 'static) -> Datagrams {
        let i = ns.ifindex(ifname);
        let s = ns.run(move || setup(i));
        let (got, stop) = (Arc::new(Mutex::new(BTreeMap::new())), Arc::new(AtomicBool::new(false)));
        let (all, end) = (got.clone(), stop.clone());
        let t = std::thread::spawn(move || {
            let mut x = 0;
            while !end.load(Ordering::Relaxed) {
                if each(&s, x) {
                    all.lock().unwrap().insert(x, 1);
                    x += 1;
                }
            }
        });
        Datagrams(Receiver { got, stop, t: Some(t) })
    }
    fn join(ns: &Ns, ifname: &str, g: &str, src: &str) -> Datagrams {
        use socket2::{Domain, Socket, Type};
        let (g, src): (std::net::IpAddr, std::net::IpAddr) = (g.parse().unwrap(), src.parse().unwrap());
        let setup = move |i| {
            let s = Socket::new(if g.is_ipv6() { Domain::IPV6 } else { Domain::IPV4 }, Type::DGRAM, None).unwrap();
            s.bind(&std::net::SocketAddr::new(g, 5000).into()).unwrap();
            // struct group_source_req: interface, and two times struct sockaddr_storage.
            join_source(&s, i, g, src);
            s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
            s.into()
        };
        Datagrams::start(ns, ifname, setup, |s, _| s.recv(&mut [0; 100]).is_ok())
    }
    fn send(ns: &Ns, ifname: &str, g: &str, src: &str) -> Datagrams {
        let (g, src): (std::net::IpAddr, std::net::IpAddr) = (g.parse().unwrap(), src.parse().unwrap());
        let setup = move |i| {
            let s = std::net::UdpSocket::bind((src, 0)).unwrap();
            let r = socket2::SockRef::from(&s);
            if g.is_ipv6() {
                r.set_multicast_if_v6(i).unwrap();
                r.set_multicast_hops_v6(16).unwrap();
            } else if let std::net::IpAddr::V4(a) = src {
                r.set_multicast_if_v4(&a).unwrap();
                r.set_multicast_ttl_v4(16).unwrap();
            }
            s
        };
        Datagrams::start(ns, ifname, setup, move |s, x| {
            wait(50);
            s.send_to(&x.to_be_bytes(), (g, 5000)).is_ok()
        })
    }
}

fn join_source(s: &socket2::Socket, ifindex: u32, g: std::net::IpAddr, src: std::net::IpAddr) {
    let sockaddr = |a: std::net::IpAddr| {
        let mut b = [0u8; 128];
        match a {
            std::net::IpAddr::V4(a) => {
                b[..2].copy_from_slice(&2u16.to_ne_bytes());
                b[4..8].copy_from_slice(&a.octets());
            }
            std::net::IpAddr::V6(a) => {
                b[..2].copy_from_slice(&10u16.to_ne_bytes());
                b[8..24].copy_from_slice(&a.octets());
            }
        }
        b
    };
    let r = [&ifindex.to_ne_bytes()[..], &[0; 4], &sockaddr(g), &sockaddr(src)].concat();
    // MCAST_JOIN_SOURCE_GROUP
    sys::setopt(s, if g.is_ipv6() { 41 } else { 0 }, 46, &r[..]).unwrap();
}

const ANY: &str = "10.255.0.9";

/// Both have VXLAN tunnels that start at the same address.
#[test]
fn vxlan() {
    use rib_api::*;
    if !supported() {
        return;
    }
    let n = net(false);
    let far = Ns::new("far");
    let guest = Ns::new("guest");
    far.sh("ip addr add 10.255.0.3/32 dev lo; ip link add br0 type bridge; ip link set br0 up");
    link((&far, "h0", ""), (&guest, "eth0", "10.0.0.33/24"));
    far.sh("ip link set h0 master br0; ip link add vx100 type vxlan id 100 dstport 4789 local 10.255.0.3 remote 10.255.0.9 learning; ip link set vx100 master br0; ip link set vx100 up");
    for (i, r) in n.r.iter().enumerate() {
        let (net, own) = (i + 1, format!("10.255.0.{}", i + 1));
        link((&far, &format!("up{i}"), &format!("10.2.{net}.3/24")), (r, "net0", &format!("10.2.{net}.1/24")));
        r.sh(&format!("ip addr add {own}/32 dev lo; ip route add 10.255.0.3/32 via 10.2.{net}.3; ip link add vx100 type vxlan id 100 dstport 4789 local {own} remote 10.255.0.3; ip link set vx100 master br0; ip link set vx100 up"));
    }
    let towards = |i: usize| drop(far.sh(&format!("ip route replace {ANY}/32 via 10.2.{}.1", i + 1)));
    let local = |i: usize| {
        let t = n.r[i].ip("-d link show vx100");
        t.split(" local ").nth(1).unwrap().split(' ').next().unwrap().to_string()
    };
    let has = |i: usize| n.r[i].ip("addr show dev lo").contains(&format!("{ANY}/32"));
    towards(0);
    let h = start(&n, &format!("vxlan anycast-address {ANY}"));
    n.together(&h);
    eventually("the common address", 10, || (0..2).all(|i| local(i) == ANY && has(i)));
    assert!(show(&h[0]).contains("shared address 10.255.0.9; own: vx100 10.255.0.1"), "{}", show(&h[0]));

    let closed = |i: usize| n.nft(i).lines().any(|l| l.contains("iifname \"peer0\"") && l.contains("vx100") && l.contains("bond1"));
    eventually("tunnels are closed for the other router", 10, || closed(0) && closed(1));
    // Everybody gets everything once, whichever router the tunnel ends at.
    for i in [0, 1] {
        towards(i);
        let s = send(&guest, "eth0", 1, [2, 7, 0, 0, 0, 1], BROADCAST, 5);
        let r = [receive(&n.host, "bond0", 1), receive(&n.o[0], "eth0", 1), receive(&n.o[1], "eth0", 1)];
        let back = receive(&guest, "eth0", 1);
        wait(200);
        r.iter().for_each(|r| once("from the tunnel", &s, r, 0, || wait(500)));
        assert_eq!(back.count(), 0, "it came back through the tunnel");
        drop((s, back));
        for (what, ns, dev) in [("the common host", &n.host, "bond0"), ("a host with one port", &n.o[i], "eth0")] {
            let s = send(ns, dev, 2, [2, 7, 0, 0, 0, 2 + i as u8], BROADCAST, 5);
            let r = receive(&guest, "eth0", 2);
            wait(200);
            once(what, &s, &r, 0, || wait(500));
        }
    }

    // What EVPN gets to know, and what it says.
    let clients: Vec<_> = h.iter().map(|h| {
        let (tx, rx) = std::sync::mpsc::channel();
        let c = h.services.get::<dyn RibService>().unwrap().connect(Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).unwrap();
        c.subscribe(Subscription { evpn: true, ..Default::default() }).unwrap();
        (c, rx)
    }).collect();
    let hosts: [std::cell::RefCell<BTreeMap<Mac, u32>>; 2] = Default::default();
    let vtep: [std::cell::Cell<Option<std::net::IpAddr>>; 2] = Default::default();
    let hear = || for i in 0..2 {
        for e in clients[i].1.try_iter() {
            match e {
                RibEvent::LocalMac(m) if m.ip.is_none() => drop(hosts[i].borrow_mut().insert(m.mac, m.seq)),
                RibEvent::LocalMacGone { mac, ip: None, .. } => drop(hosts[i].borrow_mut().remove(&mac)),
                RibEvent::Vni(v) => vtep[i].set(v.local_vtep),
                _ => {}
            }
        }
    };
    let (common, single) = ([2, 8, 0, 0, 0, 1], [2, 8, 0, 0, 0, 2]);
    let speak = |ns: &Ns, i: &str, mac: [u8; 6]| {
        sock(ns, i).write(&[&BROADCAST[..], &mac, &TYPE.to_be_bytes(), &[9; 50]].concat()).unwrap();
    };
    speak(&n.host, "bond0", common);
    speak(&n.o[0], "eth0", single);
    eventually("both announce all hosts", 10, || {
        hear();
        hosts.iter().all(|h| h.borrow().contains_key(&common) && h.borrow().contains_key(&single)) && vtep.iter().all(|v| v.get() == ANY.parse().ok())
    });
    // But not each other's own address.
    for i in [0, 1] {
        let own: Vec<u8> = n.r[1 - i].ip("-o link show br0").split("link/ether ").nth(1).unwrap()[..17].split(':').map(|b| u8::from_str_radix(b, 16).unwrap()).collect();
        assert!(!hosts[i].borrow().contains_key(&own[..]), "{own:?} {:?}", hosts[i]);
    }
    // It moves away.
    let to = RemoteMac { dest: MacDest::Vtep("10.255.0.3".parse().unwrap()), flags: MacFlags::default(), seq: 5 };
    clients.iter().for_each(|c| c.0.set_remote_mac(100, common, None, Some(to)).unwrap());
    let on = |i: usize, dev: &str| n.fdb(i, "02:08:00:00:00:01").lines().any(|l| l.contains(&format!("dev {dev} ")) && !l.contains("vlan 1 "));
    eventually("behind the tunnel", 10, || (0..2).all(|i| on(i, "vx100")));
    wait(2000);
    hear();
    assert!((0..2).all(|i| on(i, "vx100") && !hosts[i].borrow().contains_key(&common)), "{}{}", n.fdb(0, "02:08:00:00:00:01"), n.fdb(1, "02:08:00:00:00:01"));
    // And comes back, to one of the two.
    speak(&n.o[1], "eth0", common);
    eventually("it is ours again", 10, || {
        hear();
        on(1, "one0") && on(0, "peer0") && hosts.iter().all(|h| h.borrow().get(&common).is_some_and(|s| *s >= 6))
    });
    drop(clients);

    // Without the peer link only the primary has the common address.
    let first = if show(&h[0]).contains("This router: primary") { 0 } else { 1 };
    n.r[0].ip("link set peer0 down");
    let own = |i: usize| format!("10.255.0.{}", i + 1);
    eventually("the secondary has its own", 20, || local(1 - first) == own(1 - first) && !has(1 - first));
    assert!(local(first) == ANY && has(first));
    n.r[0].ip("link set peer0 up");
    n.together(&h);
    eventually("the common address again", 10, || (0..2).all(|i| local(i) == ANY && has(i)));
    h[0].conf("mlag\n no vxlan anycast-address\nexit");
    eventually("its own", 20, || local(0) == own(0) && !has(0) && show(&h[1]).contains("anycast-address differs"));
    drop(h);
    assert!((0..2).all(|i| local(i) == own(i) && !has(i)));
}
