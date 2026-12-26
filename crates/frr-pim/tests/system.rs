//! Whole networks in namespaces, with real packets. Runs where the kernel has
//! multicast routing, for example in a virtual machine:
//!
//!   tools/vmtest-crates.sh frr-pim

use bfd_api::{mock::MockBfd, Bfd, SessionState};
use std::net::{IpAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;
use module_api::Subscription;
use testnet::{available, eventually, has_ipv6, have, link, Frr, Host, Ns};

mod handover;

fn ready() -> bool {
    available() && have("multicast routing", Path::new("/proc/net/ip_mr_vif").exists()) && has_ipv6()
}

/// A router: ours, or the original.
enum Router {
    Ours(Host),
    Frr(Frr),
}

#[derive(Clone, Copy, PartialEq, Debug)]
enum Kind {
    Ours,
    Frr,
}
use Kind::{Frr as F, Ours as O};

impl Router {
    fn start(kind: Kind, ns: &Ns, conf: &str) -> Router {
        match kind {
            O => Router::Ours(Host::start(ns, &[&frr_pim::PIM, &frr_pim::PIM6], conf)),
            F => {
                let v6 = conf.contains("pim6") || conf.contains("ipv6 pim");
                let conf = format!("{conf}debug pim{0} packets\n{1}", if v6 { "v6" } else { "" }, if conf.contains("autorp") { "debug pim autorp\n" } else { "" });
                Router::Frr(Frr::start(ns, &[if v6 { "pim6d" } else { "pimd" }], &conf))
            }
        }
    }
    fn show(&self, line: &str) -> String {
        match self {
            Router::Ours(h) => h.try_show(line).unwrap_or_else(|e| format!("{line}: {e}")),
            Router::Frr(f) => f.vtysh(&[line]),
        }
    }
    /// Started without the lines in the section of the router, which come later:
    /// pimd does not open its Auto-RP socket when it reads them at the start.
    fn start_late(kind: Kind, ns: &Ns, conf: &str) -> Router {
        let (first, late) = conf.split_at(conf.find("router pim").unwrap());
        let r = Router::start(kind, ns, first);
        std::thread::sleep(Duration::from_secs(2));
        r.conf(late);
        r
    }
    fn conf(&self, lines: &str) {
        match self {
            Router::Ours(h) => h.conf(lines),
            Router::Frr(f) => {
                let mut l = vec!["configure terminal"];
                l.extend(lines.lines());
                f.vtysh(&l);
            }
        }
    }
}

/// Runs in the background until dropped.
struct Task {
    stop: Arc<AtomicBool>,
    count: Arc<AtomicU64>,
    t: Option<JoinHandle<()>>,
}
impl Task {
    fn count(&self) -> u64 {
        self.count.load(Ordering::Relaxed)
    }
}
impl Drop for Task {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        let _ = self.t.take().unwrap().join();
    }
}

fn task(ns: &Ns, mut f: impl FnMut(&AtomicU64) + Send + 'static, setup: impl FnOnce() -> UdpSocket + Send + 'static, cell: Arc<Mutex<Option<UdpSocket>>>) -> Task {
    // Sockets belong to the namespace in which they are opened.
    *cell.lock().unwrap() = Some(ns.run(setup));
    let (stop, count) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicU64::new(0)));
    let (s, c) = (stop.clone(), count.clone());
    let t = std::thread::spawn(move || {
        while !s.load(Ordering::Relaxed) {
            f(&c);
        }
    });
    Task { stop, count, t: Some(t) }
}

const PORT: u16 = 5000;

/// Send to a group, ten packets a second.
fn sender(ns: &Ns, ifname: &str, src: &str, group: &str) -> Task {
    stream(ns, ifname, src, group, Duration::from_millis(100))
}
/// The packets have numbers.
fn stream(ns: &Ns, ifname: &str, src: &str, group: &str, every: Duration) -> Task {
    let i = ns.ifindex(ifname);
    let (src, group): (IpAddr, IpAddr) = (src.parse().unwrap(), group.parse().unwrap());
    let cell = Arc::new(Mutex::new(None::<UdpSocket>));
    let c2 = cell.clone();
    let setup = move || {
        let s = UdpSocket::bind((src, 0)).unwrap();
        let set = |l, n, v: i32| sys::setopt(&s, l, n, &v).unwrap();
        if src.is_ipv6() {
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, i as i32);
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 16);
        } else {
            // struct ip_mreqn: the interface comes last.
            sys::setopt(&s, libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &[0, 0, i]).unwrap();
            set(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 16);
        }
        s
    };
    let mut next = std::time::Instant::now();
    let f = move |n: &AtomicU64| {
        // On average as many as asked for, however long a sleep takes.
        while next <= std::time::Instant::now() {
            if c2.lock().unwrap().as_ref().unwrap().send_to(&n.load(Ordering::Relaxed).to_be_bytes(), (group, PORT)).is_ok() {
                n.fetch_add(1, Ordering::Relaxed);
            }
            next += every;
        }
        std::thread::sleep(every);
    };
    task(ns, f, setup, cell)
}

/// Join a group, from one source if given, and count what comes.
fn receiver(ns: &Ns, ifname: &str, group: &str, source: Option<&str>) -> Task {
    listener(ns, ifname, group, source, |_| ())
}
/// The same, and tell the number of each packet.
fn listener(ns: &Ns, ifname: &str, group: &str, source: Option<&str>, mut got: impl FnMut(u64) + Send + 'static) -> Task {
    let i = ns.ifindex(ifname);
    let group: IpAddr = group.parse().unwrap();
    let source: Option<IpAddr> = source.map(|s| s.parse().unwrap());
    let cell = Arc::new(Mutex::new(None::<UdpSocket>));
    let c2 = cell.clone();
    let setup = move || {
        let s = UdpSocket::bind((group, PORT)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        sys::setopt(&s, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(4i32 << 20)).unwrap();
        frr_pim::kernel::join(s.as_raw_fd(), i, group, source).unwrap();
        s
    };
    let f = move |n: &AtomicU64| {
        let mut b = [0; 100];
        if c2.lock().unwrap().as_ref().unwrap().recv_from(&mut b).is_ok() {
            n.fetch_add(1, Ordering::Relaxed);
            got(u64::from_be_bytes(b[..8].try_into().unwrap()));
        }
    };
    task(ns, f, setup, cell)
}

fn flows(what: &str, r: &Task, routers: &[&Router], v6: bool) {
    let n = r.count();
    let end = std::time::Instant::now() + Duration::from_secs(60);
    while r.count() < n + 10 {
        if std::time::Instant::now() > end {
            let ip = if v6 { "ipv6" } else { "ip" };
            for (i, x) in routers.iter().enumerate() {
                eprintln!("---- router {}", i + 1);
                for c in ["pim neighbor", "pim rp-info", "pim upstream", "mroute", "pim join", "pim autorp"] {
                    eprintln!("{}", x.show(&format!("show {ip} {c}")));
                    if let Router::Ours(h) = x {
                        let _ = h.try_show(&format!("show {ip} {c} vrf red")).map(|s| eprintln!("VRF {s}"));
                    }
                }
                if let Router::Frr(f) = x {
                    eprintln!("{}", f.log(if v6 { "pim6d" } else { "pimd" }));
                }
            }
            panic!("{what}: only {} packets", r.count() - n);
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// s - r1 - r2 - r3 - h, with r2 as RP.
struct Line {
    s: Ns,
    h: Ns,
    ns: [Ns; 3],
}

fn line() -> Line {
    let (s, h) = (Ns::new("s"), Ns::new("h"));
    let ns = [Ns::new("r1"), Ns::new("r2"), Ns::new("r3")];
    link((&s, "eth0", "10.0.1.2/24 2001:db8:1::2/64"), (&ns[0], "e0", "10.0.1.1/24 2001:db8:1::1/64"));
    link((&ns[0], "e1", "10.0.12.1/24 2001:db8:12::1/64"), (&ns[1], "e0", "10.0.12.2/24 2001:db8:12::2/64"));
    link((&ns[1], "e1", "10.0.23.2/24 2001:db8:23::2/64"), (&ns[2], "e0", "10.0.23.3/24 2001:db8:23::3/64"));
    link((&ns[2], "e1", "10.0.3.1/24 2001:db8:3::1/64"), (&h, "eth0", "10.0.3.2/24 2001:db8:3::2/64"));
    for (i, n) in ns.iter().enumerate() {
        n.sh(&format!("ip addr add 10.255.0.{0}/32 dev lo; ip addr add 2001:db8:ff::{0}/128 dev lo nodad", i + 1));
    }
    let route = |n: &Ns, dsts: &str, v4: &str, v6: &str| {
        for d in dsts.split(' ') {
            n.sh(&format!("ip route add {d} via {}", if d.contains(':') { v6 } else { v4 }));
        }
    };
    route(&s, "default", "10.0.1.1", "");
    route(&h, "default", "10.0.3.1", "");
    route(&ns[0], "10.255.0.2/32 10.255.0.3/32 10.0.3.0/24 10.0.23.0/24 2001:db8:ff::2/128 2001:db8:ff::3/128 2001:db8:3::/64 2001:db8:23::/64", "10.0.12.2", "2001:db8:12::2");
    route(&ns[1], "10.255.0.1/32 10.0.1.0/24 2001:db8:ff::1/128 2001:db8:1::/64", "10.0.12.1", "2001:db8:12::1");
    route(&ns[1], "10.255.0.3/32 10.0.3.0/24 2001:db8:ff::3/128 2001:db8:3::/64", "10.0.23.3", "2001:db8:23::3");
    route(&ns[2], "10.255.0.2/32 10.255.0.1/32 10.0.1.0/24 10.0.12.0/24 2001:db8:ff::2/128 2001:db8:ff::1/128 2001:db8:1::/64 2001:db8:12::/64", "10.0.23.2", "2001:db8:23::2");
    Line { s, h, ns }
}

/// PIM and IGMP or MLD on all interfaces, with fast timers.
fn if_conf(v6: bool, mode: &str) -> String {
    let (ip, gm) = if v6 { ("ipv6", "mld") } else { ("ip", "igmp") };
    ["e0", "e1", "lo"].map(|i| format!("interface {i}\n {ip} pim {mode}\n {ip} pim hello 1\n {ip} {gm}\nexit\n")).concat()
}
fn sm_conf(v6: bool) -> String {
    let (r, rp) = if v6 { ("pim6", "2001:db8:ff::2") } else { ("pim", "10.255.0.2") };
    format!("{}router {r}\n rp {rp}\n join-prune-interval 5\nexit\n", if_conf(v6, ""))
}

/// Any-source multicast from one end to the other, with a configuration for each router.
fn end_to_end(what: &str, v6: bool, kinds: [Kind; 3], conf: impl Fn(usize) -> String, check: impl Fn(&Line, &[&Router])) {
    if !ready() || kinds.contains(&F) && !testnet::has_frr() {
        return;
    }
    let l = line();
    let r: Vec<Router> = (0..3).map(|i| if conf(i).contains("autorp") { Router::start_late(kinds[i], &l.ns[i], &conf(i)) } else { Router::start(kinds[i], &l.ns[i], &conf(i)) }).collect();
    let all: Vec<&Router> = r.iter().collect();
    if what == "dense mode" && kinds.contains(&F) {
        // If FRR has nobody to send to when the first packet comes, it prunes itself from the
        // tree, and does not graft when a neighbor appears.
        let known = |r: &Router| r.show("show ip pim neighbor").lines().filter(|l| l.contains("10.0.")).count();
        eventually("all are neighbors", 60, || known(all[0]) == 1 && known(all[1]) == 2 && known(all[2]) == 1);
    }
    let (src, g) = if v6 { ("2001:db8:1::2", "ff0e::1234") } else { ("10.0.1.2", "239.1.1.1") };
    let _snd = sender(&l.s, "eth0", src, g);
    let rcv = receiver(&l.h, "eth0", g, None);
    flows(&format!("{what} {kinds:?}"), &rcv, &all, v6);
    check(&l, &all);
}
const MIXED: [[Kind; 3]; 2] = [[O, F, O], [F, O, F]];

/// Any-source and source-specific multicast through three routers.
fn sparse(v6: bool, kinds: [Kind; 3]) {
    if !ready() || kinds.contains(&F) && !testnet::has_frr() {
        return;
    }
    let l = line();
    let conf = sm_conf(v6);
    let r: Vec<Router> = kinds.iter().zip(&l.ns).map(|(k, n)| Router::start(*k, n, &conf)).collect();
    let all: Vec<&Router> = r.iter().collect();
    let (src, g, sg) = if v6 { ("2001:db8:1::2", "ff0e::1234", "ff3e::8000:1") } else { ("10.0.1.2", "239.1.1.1", "232.1.1.1") };
    // Receiver first.
    let rcv = receiver(&l.h, "eth0", g, None);
    std::thread::sleep(Duration::from_secs(3));
    let snd = sender(&l.s, "eth0", src, g);
    flows("receiver first", &rcv, &all, v6);
    // On the shortest path there is no loss and no duplicate.
    std::thread::sleep(Duration::from_secs(3));
    let (a, b) = (snd.count(), rcv.count());
    std::thread::sleep(Duration::from_secs(5));
    let (sent, got) = (snd.count() - a, rcv.count() - b);
    assert!(sent.abs_diff(got) <= 2, "sent {sent}, received {got}");
    drop(rcv);
    // The source is known already.
    std::thread::sleep(Duration::from_secs(4));
    let rcv = receiver(&l.h, "eth0", g, None);
    flows("source first", &rcv, &all, v6);
    let ssm = receiver(&l.h, "eth0", sg, Some(src));
    let _s2 = sender(&l.s, "eth0", src, sg);
    flows("source specific", &ssm, &all, v6);
}

#[test]
fn sparse_mode() {
    sparse(false, [O, O, O]);
}
#[test]
fn sparse_mode_ipv6() {
    sparse(true, [O, O, O]);
}
#[test]
fn sparse_mode_with_frr() {
    sparse(false, [O, F, O]);
    sparse(false, [F, O, F]);
}
#[test]
fn sparse_mode_with_frr_ipv6() {
    sparse(true, [O, F, O]);
    sparse(true, [F, O, F]);
}

#[test]
fn dense_mode() {
    for v6 in [false, true] {
        end_to_end("dense mode", v6, [O; 3], |_| if_conf(v6, "dm"), |_, _| ());
    }
}
#[test]
fn dense_mode_with_frr() {
    MIXED.into_iter().for_each(|k| end_to_end("dense mode", false, k, |_| if_conf(false, "dm"), |_, _| ()));
}

fn bsr_conf(v6: bool, i: usize) -> String {
    let (r, a, g) = if v6 { ("pim6", "2001:db8:ff::2", "ff00::/8") } else { ("pim", "10.255.0.2", "239.0.0.0/8") };
    let c = format!(" bsr candidate-bsr priority 9 source address {a}\n bsr candidate-rp source address {a}\n bsr candidate-rp group {g}\n");
    format!("{}router {r}\n join-prune-interval 5\n{}exit\n", if_conf(v6, ""), if i == 1 { &c } else { "" })
}
#[test]
fn bootstrap() {
    for v6 in [false, true] {
        end_to_end("bootstrap", v6, [O; 3], |i| bsr_conf(v6, i), |_, r| {
            assert!(r[0].show(&format!("show {} pim rp-info", if v6 { "ipv6" } else { "ip" })).contains("BSR"));
        });
    }
}
#[test]
fn bootstrap_with_frr() {
    MIXED.into_iter().for_each(|k| end_to_end("bootstrap", false, k, |i| bsr_conf(false, i), |_, _| ()));
}
#[test]
fn bootstrap_with_frr_ipv6() {
    MIXED.into_iter().for_each(|k| end_to_end("bootstrap", true, k, |i| bsr_conf(true, i), |_, _| ()));
}

#[test]
fn auto_rp_with_frr() {
    let conf = |i| {
        let c = " autorp announce 10.255.0.2 239.0.0.0/8\n autorp announce scope 31 interval 5 holdtime 30\n autorp send-rp-discovery source address 10.255.0.2\n autorp send-rp-discovery scope 31 interval 5 holdtime 30\n";
        format!("{}router pim\n rp 10.255.0.2 224.0.1.0/24\n autorp discovery\n join-prune-interval 5\n{}exit\n", if_conf(false, ""), if i == 1 { c } else { "" })
    };
    MIXED.into_iter().chain([[O; 3]]).for_each(|k| end_to_end("Auto-RP", false, k, conf, |_, _| ()));
}

#[test]
fn msdp_with_frr() {
    // Two domains: routers 1 and 2, and router 3 alone.
    let conf = |i| {
        let peer = match i {
            0 => " msdp peer 10.255.0.3 source 10.255.0.1\n",
            2 => " msdp peer 10.255.0.1 source 10.255.0.3\n",
            _ => "",
        };
        format!("{}router pim\n rp 10.255.0.{}\n join-prune-interval 5\n msdp timers 10 30 3\n{peer}exit\n", if_conf(false, ""), if i == 2 { 3 } else { 1 })
    };
    for k in [[O, O, F], [F, O, O], [O, F, O]] {
        end_to_end("MSDP", false, k, conf, |_, r| {
            let s = r[2].show("show ip msdp sa");
            assert!(s.contains("10.0.1.2") && s.contains("10.255.0.1"), "{s}");
        });
    }
}

fn vrf_ready(v6: bool) -> bool {
    use module_api::kernel::Feature::{VrfMulticast, VrfMulticast6};
    ready() && testnet::have("VRFs", testnet::sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_ok())
        && testnet::can(if v6 { VrfMulticast6 } else { VrfMulticast })
}
/// The router in the middle has its interfaces in a VRF.
fn line_with_vrf() -> Line {
    let l = line();
    l.ns[1].sh("ip link add red type vrf table 10; ip link set red up; sysctl -qw net.ipv6.conf.all.keep_addr_on_down=1; ip addr add 10.255.0.2/32 dev red; ip addr add 2001:db8:ff::2/128 dev red nodad; ip addr del 10.255.0.2/32 dev lo; ip addr del 2001:db8:ff::2/128 dev lo; ip link set e0 master red; ip link set e1 master red");
    for (d, v) in [("10.0.1.0/24", "10.0.12.1"), ("10.0.3.0/24", "10.0.23.3"), ("2001:db8:1::/64", "2001:db8:12::1"), ("2001:db8:3::/64", "2001:db8:23::3")] {
        l.ns[1].sh(&format!("ip route replace {d} via {v} table 10"));
    }
    l
}
fn vrf_conf(v6: bool, i: usize) -> String {
    let (p, conf) = (if v6 { "pim6" } else { "pim" }, sm_conf(v6));
    if i == 1 { conf.replace("interface lo", "interface red").replace(&format!("router {p}"), &format!("router {p} vrf red")) } else { conf }
}

#[test]
fn vrf() {
    for v6 in [false, true] {
        if !vrf_ready(v6) {
            continue;
        }
        let l = line_with_vrf();
        let r: Vec<Router> = (0..3).map(|i| Router::start(O, &l.ns[i], &vrf_conf(v6, i))).collect();
        let (src, g) = if v6 { ("2001:db8:1::2", "ff0e::1234") } else { ("10.0.1.2", "239.1.1.1") };
        let _snd = sender(&l.s, "eth0", src, g);
        let rcv = receiver(&l.h, "eth0", g, None);
        flows("VRF", &rcv, &r.iter().collect::<Vec<_>>(), v6);
        let c = format!("show {} mroute vrf red json", if v6 { "ipv6" } else { "ip" });
        assert!(r[1].show(&c).contains(src), "{}", r[1].show(&c));
    }
}

/// One router alone: static entries, ssmping, tunnels.
#[test]
fn small_things() {
    if !ready() {
        return;
    }
    let l = line();
    let r = Router::start(O, &l.ns[0], &format!("{}interface e0\n ip mroute e1 239.5.5.5 10.0.1.2\nexit\nip ssmpingd 10.0.1.1\n", if_conf(false, "")));
    let rcv = receiver(&l.ns[1], "e0", "239.5.5.5", None);
    let _snd = sender(&l.s, "eth0", "10.0.1.2", "239.5.5.5");
    flows("static", &rcv, &[&r], false);
    let s = r.show("show ip mroute");
    assert!(s.contains("STATIC"), "{s}");
    let n = r.show("show ip multicast count json");
    assert!(n.contains("\"pktsIn\":"), "{n}");

    let a = l.s.run(|| {
        let s = UdpSocket::bind("10.0.1.2:0").unwrap();
        s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        s.send_to(b"Q123", "10.0.1.1:4321").unwrap();
        let mut b = [0; 10];
        let (n, from) = s.recv_from(&mut b).unwrap();
        (b[..n].to_vec(), from.to_string())
    });
    assert_eq!(a, (b"A123".to_vec(), "10.0.1.1:4321".into()));
    let s = r.show("show ip ssmpingd");
    assert!(s.contains("10.0.1.1") && s.trim_end().ends_with('1'), "{s}");

    l.ns[0].sh("ip link add ipmr-lo type dummy; ip addr add 192.0.2.1/32 dev ipmr-lo; ip link set ipmr-lo up; ip link add vx type vxlan id 5 local 10.255.0.1 group 239.9.9.9 dstport 4789 dev e1; ip link set vx up");
    let mut s = String::new();
    eventually("the tunnel is there", 10, || {
        s = r.show("show ip pim vxlan-groups");
        s.contains("ipmr-lo") && s.contains("10.255.0.1")
    });
    r.conf("interface e0\n no ip mroute e1 239.5.5.5 10.0.1.2\n");
    let s = r.show("show ip mroute");
    assert!(!s.contains("STATIC"), "{s}");
}

/// A router that asks for members is one itself, and nobody else is there.
#[test]
fn own_membership() {
    if !ready() {
        return;
    }
    let l = line();
    let fast = |ip: &str, gm: &str, g: &str| format!(" {ip} {gm} query-interval 3\n {ip} {gm} query-max-response-time 10\n {ip} {gm} join-group {g}\n");
    let r = Router::start(O, &l.ns[0], &format!("{}{}interface e0\n{}{}exit\n", if_conf(false, ""), if_conf(true, ""), fast("ip", "igmp", "239.7.7.7"), fast("ipv6", "mld", "ff15::7")));
    let there = || r.show("show ip igmp groups").contains("239.7.7.7") && r.show("show ipv6 mld joins").contains("ff15::7");
    eventually("the router is a member", 10, there);
    // Longer than a member that does not answer is remembered.
    std::thread::sleep(Duration::from_secs(20));
    assert!(there(), "{}{}", r.show("show ip igmp groups"), r.show("show ipv6 mld joins"));
}

/// `ip import-table N mrib`: the way to an RP is another one for multicast.
#[test]
fn multicast_routes_from_a_table() {
    if !ready() {
        return;
    }
    let l = line();
    let r = Router::start(O, &l.ns[1], &format!("{}router pim\n rp 10.255.0.1\nexit\n", if_conf(false, "")));
    let way = |table: &str| r.show("show ip pim nexthop").lines().find(|l| l.contains(table)).map_or(String::new(), String::from);
    eventually("followed", 20, || way("URIB").contains("10.0.12.1"));
    l.ns[1].sh("ip route add 10.255.0.0/24 via 10.0.23.3 table 100");
    r.conf("ip import-table 100 mrib\n");
    eventually("for multicast", 20, || way("MRIB").contains("10.0.23.3"));
    assert!(way("URIB").contains("10.0.12.1"));
    // A new process asks for these as well.
    let Router::Ours(h) = &r else { unreachable!() };
    h.replace(&frr_pim::PIM);
    assert!(way("MRIB").contains("10.0.23.3") && way("URIB").contains("10.0.12.1"));
    l.ns[1].sh("ip route del 10.255.0.0/24 table 100");
    eventually("no longer", 20, || way("MRIB").is_empty());
}

/// A neighbor is gone when BFD says so, and only what the filters permit can be joined.
#[test]
fn bfd_and_filters() {
    if !ready() {
        return;
    }
    let l = line();
    let filters = "route-map M permit 1\n match ip multicast-group 239.1.1.2\nexit\naccess-list A seq 5 permit 239.1.1.3/32\n";
    let conf = |bfd: &str, gm: &str| format!("{filters}interface e0\n ip pim\n {bfd}\nexit\ninterface e1\n ip pim\n ip igmp\n {gm}\nexit\n");
    let r2 = Router::start(O, &l.ns[1], &if_conf(false, ""));
    let r3 = Router::start(O, &l.ns[2], &conf("ip pim bfd profile fast", "ip igmp route-map M"));
    let Router::Ours(h) = &r3 else { unreachable!() };
    let bfd = MockBfd::new();
    let _provided = h.services.provide::<dyn Bfd>(Arc::new(bfd.clone()));
    let nbr: IpAddr = "10.0.23.2".parse().unwrap();
    eventually("there is a session", 20, || bfd.sessions().iter().any(|(k, p)| k.peer == nbr && p.profile.as_deref() == Some("fast")));
    bfd.set(nbr, SessionState::Up);
    assert!(r3.show("show ip pim neighbor").contains("10.0.23.2"));
    // Its Hellos would keep it.
    drop(r2);
    let _r2 = Router::start(O, &l.ns[1], "interface e1\n ip pim\n ip pim hello 60 200\nexit\n");
    eventually("the neighbor is back", 20, || r3.show("show ip pim neighbor").contains("00:03:"));
    eventually("there is a session again", 20, || bfd.sessions().iter().any(|(k, _)| k.peer == nbr));
    bfd.set(nbr, SessionState::Up);
    bfd.set(nbr, SessionState::Down);
    eventually("the neighbor is gone", 5, || !r3.show("show ip pim neighbor").contains("10.0.23.2"));

    let _hosts: Vec<Task> = (1..=3).map(|i| receiver(&l.h, "eth0", &format!("239.1.1.{i}"), None)).collect();
    let groups = || {
        let s = r3.show("show ip igmp groups");
        (1..=3).filter(|i| s.contains(&format!("239.1.1.{i} "))).collect::<Vec<_>>()
    };
    eventually("the route-map permits one", 20, || groups() == [2]);
    r3.conf("interface e1\n no ip igmp route-map M\n ip igmp access-list A\n");
    r3.show("clear ip igmp interfaces");
    eventually("the access-list permits another", 40, || groups() == [3]);
}

/// `ip mroute PREFIX GATEWAY bfd`: only while the gateway answers.
#[test]
fn static_route_with_bfd() {
    if !ready() {
        return;
    }
    let l = line();
    // Unicast leads to R1.
    let r = Router::start(O, &l.ns[1], &format!("{}interface e0\n ip igmp static-group 232.1.1.1 10.0.1.2\nexit\nip mroute 10.0.1.0/24 10.0.23.3 bfd profile fast\n", if_conf(false, "")));
    let Router::Ours(h) = &r else { unreachable!() };
    let bfd = MockBfd::new();
    let _provided = h.services.provide::<dyn Bfd>(Arc::new(bfd.clone()));
    let gw: IpAddr = "10.0.23.3".parse().unwrap();
    eventually("there is a session", 20, || bfd.sessions().iter().any(|(k, p)| k.peer == gw && k.ifindex != 0 && k.local == Some("10.0.23.2".parse().unwrap()) && p.profile.as_deref() == Some("fast")));
    let used = || r.show("show ip pim nexthop-lookup 10.0.1.2 232.1.1.1");
    eventually("the unicast route is in use", 10, || used().contains("10.0.12.1"));
    bfd.set(gw, SessionState::Up);
    eventually("the static route is in use", 5, || used().contains("10.0.23.3"));
    bfd.set(gw, SessionState::Down);
    eventually("it no longer is", 5, || used().contains("10.0.12.1"));
    bfd.set(gw, SessionState::Up);
    eventually("it is again", 5, || used().contains("10.0.23.3"));
    r.conf("no ip mroute 10.0.1.0/24 10.0.23.3 bfd profile fast\n");
    eventually("the session is gone", 5, || bfd.sessions().is_empty());
    assert!(!r.show("show running-config").contains("mroute") && used().contains("10.0.12.1"));
}

/// What two routers of an MLAG pair know about each other, without the module that finds
/// out: whatever one says the other hears.
#[derive(Default)]
struct Between {
    clients: [Option<mlag_api::EventSink>; 2],
    said: [BTreeMap<mlag_api::EntryKey, mlag_api::Entry>; 2],
}
#[derive(Clone)]
struct Side(Arc<Mutex<Between>>, usize);

impl mlag_api::Mlag for Side {
    fn connect(&self, _: bool, mut sink: mlag_api::EventSink) -> Result<Box<dyn mlag_api::Client>, mlag_api::Closed> {
        let mut b = self.0.lock().unwrap();
        b.said[1 - self.1].iter().for_each(|(k, e)| sink(mlag_api::Event::Entry(k.clone(), Some(*e))));
        b.clients[self.1] = Some(sink);
        Ok(Box::new(self.clone()))
    }
}
impl mlag_api::Client for Side {
    fn set_entry(&self, k: mlag_api::EntryKey, e: Option<mlag_api::Entry>) -> Result<(), mlag_api::Closed> {
        let mut b = self.0.lock().unwrap();
        match e {
            Some(e) => b.said[self.1].insert(k.clone(), e),
            None => b.said[self.1].remove(&k),
        };
        if let Some(c) = &mut b.clients[1 - self.1] {
            c(mlag_api::Event::Entry(k, e));
        }
        Ok(())
    }
    fn complete(&self) -> Result<(), mlag_api::Closed> {
        let mut b = self.0.lock().unwrap();
        let ready = b.clients.iter().all(Option::is_some);
        for (i, c) in b.clients.iter_mut().enumerate() {
            let role = [mlag_api::Role::Primary, mlag_api::Role::Secondary][i];
            if let Some(c) = c {
                c(mlag_api::Event::Pair(Some(mlag_api::Pair { role, peer: true, ready, peerlink: "peerlink".into(), ..Default::default() })));
            }
        }
        Ok(())
    }
}

#[test]
fn mlag_pair() {
    pair_of_routers(false);
}
#[test]
fn mlag_pair_ipv6() {
    pair_of_routers(true);
}

/// Two routers with the same links to hosts and to the source.
struct Pairs {
    s: Ns,
    h: Ns,
    src: String,
    ip: &'static str,
    r: [Host; 2],
    /// The service of each.
    keep: Vec<Subscription>,
    between: Arc<Mutex<Between>>,
    _ns: [Ns; 4],
}
impl Pairs {
    fn new(v6: bool) -> Pairs {
        let net = |l: u8, h: u8| if v6 { format!("2001:db8:{l}::{h}") } else { format!("10.0.{l}.{h}") };
        let len = if v6 { 64 } else { 24 };
        let on = |l, h| format!("{}/{len}", net(l, h));
        let (s, h, a, b) = (Ns::new("s"), Ns::new("h"), Ns::new("a"), Ns::new("b"));
        let up = switch("w1", &[(&s, "eth0", &on(1, 9)), (&a, "e0", &on(1, 1)), (&b, "e0", &on(1, 2))]);
        let down = switch("w2", &[(&h, "eth0", &on(3, 9)), (&a, "e1", &on(3, 1)), (&b, "e1", &on(3, 2))]);
        let ip = if v6 { "ipv6" } else { "ip" };
        let conf = format!("{}interface e1\n {ip} pim active-active\nexit\n", if_conf(v6, "").replace(&format!(" {ip} pim \n"), &format!(" {ip} pim\n")));
        let r = [&a, &b].map(|n| Host::start(n, &[&frr_pim::PIM, &frr_pim::PIM6], ""));
        let mut p = Pairs { s, h, src: net(1, 9), ip, r, keep: vec![], between: Arc::default(), _ns: [a, b, up, down] };
        p.keep = vec![p.serve(0), p.serve(1)];
        p.r.iter().for_each(|r| r.conf(&conf));
        eventually("the first knows", 20, || p.summary(0).contains("MLAG role: PRIMARY"));
        eventually("the second knows", 20, || p.summary(1).contains("MLAG role: SECONDARY"));
        p
    }
    fn serve(&self, i: usize) -> Subscription {
        self.r[i].services.provide::<dyn mlag_api::Mlag>(Arc::new(Side(self.between.clone(), i)))
    }
    fn summary(&self, i: usize) -> String {
        self.r[i].show(&format!("show {} pim mlag summary", self.ip))
    }
}

fn pair_of_routers(v6: bool) {
    if !ready() {
        return;
    }
    let Pairs { s, h, src, ip, r, keep, _ns, .. } = Pairs::new(v6);
    let g = if v6 { "ff3e::1" } else { "232.1.1.1" };
    let [ra, rb] = r.map(Router::Ours);
    let summary = |r: &Router| r.show(&format!("show {ip} pim mlag summary"));
    let snd = sender(&s, "eth0", &src, g);
    let rcv = receiver(&h, "eth0", g, Some(&src));
    let all = [&ra, &rb];
    flows("MLAG", &rcv, &all, v6);
    let upstream = |r: &Router| r.show(&format!("show {ip} pim mlag upstream json"));
    let once = |what: &str| {
        std::thread::sleep(Duration::from_secs(2));
        let (x, y) = (snd.count(), rcv.count());
        std::thread::sleep(Duration::from_secs(4));
        let (sent, got) = (snd.count() - x, rcv.count() - y);
        assert!(sent.abs_diff(got) <= 2, "{what}: sent {sent}, received {got}\n{}{}", upstream(&ra), upstream(&rb));
    };
    once("as a pair");
    // Both have it, only the first one forwards: the kernel of the other drops the packets.
    let decided = || upstream(&ra).contains("\"df\":true") && upstream(&ra).contains("\"peer\"") && upstream(&rb).contains("\"df\":false");
    assert!(decided(), "{}{}", upstream(&ra), upstream(&rb));
    // The service ends. For a while nothing changes, then the designated router forwards.
    drop(keep);
    eventually("no connection", 10, || [&ra, &rb].iter().all(|r| summary(r).contains("daemon connection: down")));
    assert!(decided());
    once("for some time after");
    assert!(decided());
    eventually("the pair is forgotten", 60, || [&ra, &rb].iter().all(|r| summary(r).contains("MLAG role: NONE")));
    once("without a pair");
    assert!(!upstream(&ra).contains(g) && summary(&ra).contains("mlagd: 1"));
}

/// A switch: `ports` are (namespace, interface, addresses), connected to p0, p1 and so on.
fn switch(name: &str, ports: &[(&Ns, &str, &str)]) -> Ns {
    let sw = Ns::new(name);
    // Kernels before 4.4 know the setting only by its file.
    sw.sh("ip link add br0 type bridge; echo 0 > /sys/class/net/br0/bridge/multicast_snooping; ip link set br0 up");
    for (i, p) in ports.iter().enumerate() {
        link((&sw, &format!("p{i}"), ""), *p);
        sw.sh(&format!("ip link set p{i} master br0"));
    }
    sw
}

/// Real sessions of BFD: without them the neighbors would stay for more than a minute.
/// pim6d has no command for it, so that for IPv6 both are ours.
#[test]
fn bfd_with_frr() {
    if !ready() || !testnet::has_frr() {
        return;
    }
    for v6 in [false, true] {
        let (a, f) = (Ns::new("a"), Ns::new("f"));
        let sw = switch("sw", &[(&a, "e0", "10.0.0.1/24 2001:db8::1/64"), (&f, "e0", "10.0.0.2/24 2001:db8::2/64")]);
        let ip = if v6 { "ipv6" } else { "ip" };
        let conf = format!("interface e0\n {ip} pim\n {ip} pim hello 20 100\n {ip} pim bfd\nexit\n");
        let start = |n: &Ns| Host::start(n, &[&bfd::MODULE, &frr_pim::PIM, &frr_pim::PIM6], &conf);
        let ours = Router::Ours(start(&a));
        let other = if v6 { Router::Ours(start(&f)) } else { Router::Frr(Frr::start(&f, &["bfdd", "pimd"], &conf)) };
        let up = |s: String| s.contains("Status: up");
        eventually("the session is up on both sides", 60, || {
            let (a, b) = (ours.show("show bfd peers"), other.show("show bfd peers"));
            up(a) && up(b)
        });
        let c = format!("show {ip} pim neighbor");
        let (us, them) = if v6 { ("fe80::", "fe80::") } else { ("10.0.0.1", "10.0.0.2") };
        assert!(ours.show(&c).contains(them) && other.show(&c).contains(us));
        // Both keep their links, only nothing arrives.
        sw.sh("ip link set p0 nomaster; ip link set p1 nomaster");
        eventually("neither has the neighbor", 8, || !ours.show(&c).contains(them) && !other.show(&c).contains(us));
        sw.sh("ip link set p0 master br0; ip link set p1 master br0");
        eventually("they find each other again", 60, || ours.show(&c).contains(them) && other.show(&c).contains(us) && up(ours.show("show bfd peers")));
    }
}

/// The last router joins as a host what its members want.
#[test]
fn proxy_with_frr() {
    if !ready() || !testnet::has_frr() {
        return;
    }
    let mut shown = vec![];
    for (querier, proxy) in [(F, O), (O, F)] {
        let l = line();
        let q = Router::start(querier, &l.ns[1], "interface e1\n ip pim\n ip igmp\nexit\n");
        let p = Router::start(proxy, &l.ns[2], "interface e0\n ip pim\n ip igmp\n ip igmp proxy\nexit\ninterface e1\n ip pim\n ip igmp\nexit\n");
        let any = receiver(&l.h, "eth0", "239.1.1.1", None);
        let one = receiver(&l.h, "eth0", "232.1.1.1", Some("10.0.1.2"));
        let groups = || q.show("show ip igmp sources");
        eventually("both are joined", 40, || {
            let s = groups();
            s.contains("239.1.1.1") && s.lines().any(|l| l.contains("232.1.1.1") && l.contains("10.0.1.2"))
        });
        let mut s: Vec<String> = p.show("show ip igmp proxy").lines().filter(|l| !l.contains("224.0.1.40")).map(|l| l.split_whitespace().take(4).collect::<Vec<_>>().join(" ")).collect();
        s.sort();
        shown.push(s);
        drop((any, one));
        eventually("both are left", 40, || !groups().contains("239.1.1.1") && !groups().contains("232.1.1.1"));
    }
    assert_eq!(shown[0], shown[1]);
}

/// Only router 2 knows from its configuration that it is the RP; the others see it in the group address.
#[test]
fn embedded_rp_with_frr() {
    if !ready() || !testnet::has_frr() {
        return;
    }
    for kinds in MIXED {
        let l = line();
        let r: Vec<Router> = (0..3).map(|i| {
            let rp = if i == 1 { " rp 2001:db8:ff::2 ff7e:240:2001:db8:ff::/96\n" } else { "" };
            Router::start(kinds[i], &l.ns[i], &format!("{}router pim6\n{rp} embedded-rp\n join-prune-interval 5\nexit\n", if_conf(true, "")))
        }).collect();
        let all: Vec<&Router> = r.iter().collect();
        let g = "ff7e:240:2001:db8:ff::1234";
        let rcv = receiver(&l.h, "eth0", g, None);
        std::thread::sleep(Duration::from_secs(3));
        let _snd = sender(&l.s, "eth0", "2001:db8:1::2", g);
        flows(&format!("embedded RP {kinds:?}"), &rcv, &all, true);
    }
}

/// The answer to a traceroute passes the routers on the way back. All are ours:
/// those of FRR 10.7.1 answer only to addresses on their own links, even among themselves.
#[test]
fn traceroute() {
    end_to_end("traceroute", false, [O; 3], |_| sm_conf(false), |l, _| {
        let (s, h): (IpAddr, IpAddr) = ("10.0.1.2".parse().unwrap(), "10.0.3.2".parse().unwrap());
        let hops = l.h.run(move || {
            let sock = proto_rt::Sock::raw(false, 2).unwrap();
            let end = std::time::Instant::now() + Duration::from_secs(20);
            let mut id = 0;
            while std::time::Instant::now() < end {
                id += 1;
                let mut q = vec![0x1f, 32, 0, 0];
                for a in ["239.1.1.1".parse().unwrap(), s, h, h] {
                    frr_pim::wire::put_ip(&mut q, a);
                }
                q.extend([64, 0, 0, id]);
                let c = frr_pim::wire::checksum(&q);
                q[2..4].copy_from_slice(&c.to_be_bytes());
                sock.send(&q, "10.0.3.1:0".parse().unwrap(), Default::default()).unwrap();
                std::thread::sleep(Duration::from_secs(1));
                let mut b = [0; 2000];
                while let Ok(Some(m)) = sock.recv(&mut b) {
                    let Some((_, p)) = proto_rt::sock::strip_ipv4(&b[..m.len]) else { continue };
                    if p[0] == 0x1e {
                        // The outgoing address of each router.
                        return p[24..].chunks(32).map(|c| IpAddr::from([c[8], c[9], c[10], c[11]]).to_string()).collect();
                    }
                }
            }
            vec![]
        });
        assert_eq!(hops, ["10.0.3.1", "10.0.23.2", "10.0.12.1"]);
    });
}

/// Two routers side by side between two networks: every packet arrives once.
fn side_by_side(what: &str, v6: bool, conf: &str) {
    if !ready() || !testnet::has_frr() {
        return;
    }
    for kinds in [[O, F], [F, O]] {
        let (s, h, ns) = (Ns::new("s"), Ns::new("h"), [Ns::new("r1"), Ns::new("r2")]);
        let _a = switch("a", &[(&s, "eth0", "10.0.1.9/24 2001:db8:1::9/64"), (&ns[0], "e0", "10.0.1.1/24 2001:db8:1::1/64"), (&ns[1], "e0", "10.0.1.2/24 2001:db8:1::2/64")]);
        let _b = switch("b", &[(&h, "eth0", "10.0.2.9/24 2001:db8:2::9/64"), (&ns[0], "e1", "10.0.2.1/24 2001:db8:2::1/64"), (&ns[1], "e1", "10.0.2.2/24 2001:db8:2::2/64")]);
        h.sh("ip route add 10.0.1.0/24 via 10.0.2.1; ip route add 2001:db8:1::/64 via 2001:db8:2::1");
        ns[0].sh("ip addr add 10.255.0.1/32 dev lo; ip addr add 2001:db8:ff::1/128 dev lo nodad");
        ns[1].sh("ip route add 10.255.0.1/32 via 10.0.1.1; ip route add 2001:db8:ff::1/128 via 2001:db8:1::1");
        let r: Vec<Router> = (0..2).map(|i| Router::start(kinds[i], &ns[i], conf)).collect();
        let all: Vec<&Router> = r.iter().collect();
        let (src, g) = if v6 { ("2001:db8:1::9", "ff0e::1234") } else { ("10.0.1.9", "239.1.1.1") };
        let rcv = receiver(&h, "eth0", g, None);
        std::thread::sleep(Duration::from_secs(5));
        let snd = sender(&s, "eth0", src, g);
        flows(&format!("{what} {kinds:?}"), &rcv, &all, v6);
        std::thread::sleep(Duration::from_secs(5));
        let (a, b) = (snd.count(), rcv.count());
        std::thread::sleep(Duration::from_secs(10));
        let (sent, got) = (snd.count() - a, rcv.count() - b);
        let ip = if v6 { "ipv6" } else { "ip" };
        let state = || r.iter().flat_map(|r| ["pim assert", "mroute", "pim interface"].map(|c| r.show(&format!("show {ip} {c}")))).collect::<String>();
        assert!(sent.abs_diff(got) <= 2, "{what} {kinds:?}: sent {sent}, received {got}\n{}", state());
        // One goes away, the other takes over.
        let mut r = r;
        drop(r.pop());
        flows(&format!("{what} {kinds:?}, one left"), &rcv, &[&r[0]], v6);
    }
}
#[test]
fn dense_assert_with_frr() {
    side_by_side("dense mode", false, &if_conf(false, "dm"));
}
#[test]
fn shared_lan_with_frr() {
    for v6 in [false, true] {
        let (r, rp) = if v6 { ("pim6", "2001:db8:ff::1") } else { ("pim", "10.255.0.1") };
        side_by_side("shared LAN", v6, &format!("{}router {r}\n rp {rp}\n join-prune-interval 5\nexit\n", if_conf(v6, "")));
    }
}

/// Commands print what they print in the original, apart from times and numbers.
/// To see all differences: VERBOSE=1.
#[test]
fn output_as_frr() {
    if !ready() || !testnet::has_frr() {
        return;
    }
    // In the others there are counters, numbers of interfaces, or what only one of the two knows.
    let equal = [
        "pim join", "pim upstream", "pim upstream-join-desired", "pim upstream-rpf", "pim state", "pim channel", "pim rp-info", "pim rp-info json",
        "pim group-type", "pim group-type json", "pim bsm-database", "pim neighbor", "pim statistics", "pim nexthop-lookup 10.0.1.2 239.1.1.1",
        "pim autorp", "pim assert", "pim mlag summary", "pim vxlan-groups", "mroute summary", "mroute summary json", "msdp peer", "msdp sa", "ssmpingd",
        "rib 10.0.1.2", "igmp groups", "igmp groups detail", "igmp sources", "igmp join-group",
    ];
    let mut wrong = vec![];
    for v6 in [false, true] {
        let ours = output_of(O, v6);
        let theirs = output_of(F, v6);
        for ((c, a), (_, b)) in ours.iter().zip(&theirs) {
            if a != b {
                if std::env::var("VERBOSE").is_ok_and(|v| !v.is_empty()) {
                    eprintln!("==== {c}\n---- ours\n{a}\n---- FRR\n{b}");
                }
                let name = c.split_once(if v6 { "show ipv6 " } else { "show ip " }).unwrap().1;
                if equal.contains(&name) {
                    wrong.push(format!("==== {c}\n---- ours\n{a}\n---- FRR\n{b}"));
                }
            }
        }
    }
    assert!(wrong.is_empty(), "{}", wrong.join("\n"));
}

fn output_of(k: Kind, v6: bool) -> Vec<(String, String)> {
    let l = line();
    // The original listens to Auto-RP or not, depending on what it hears of first at its start.
    let conf = if v6 { sm_conf(v6) } else { sm_conf(v6).replace("router pim\n", "router pim\n no autorp discovery\n") };
    let r: Vec<Router> = l.ns.iter().map(|n| Router::start(k, n, &conf)).collect();
    let all: Vec<&Router> = r.iter().collect();
    let (src, g) = if v6 { ("2001:db8:1::2", "ff0e::1234") } else { ("10.0.1.2", "239.1.1.1") };
    let rcv = receiver(&l.h, "eth0", g, None);
    std::thread::sleep(Duration::from_secs(3));
    let _snd = sender(&l.s, "eth0", src, g);
    flows("output", &rcv, &all, v6);
    std::thread::sleep(Duration::from_secs(8));
    let mut out = vec![];
    let (ip, gm) = if v6 { ("ipv6", "mld") } else { ("ip", "igmp") };
    let mut cmds: Vec<String> = [
        "pim interface", "pim neighbor", "pim neighbor detail", "pim join", "pim upstream",
        "pim upstream-join-desired", "pim upstream-rpf", "pim state", "pim channel", "pim local-membership", "pim nexthop", "pim rpf", "pim jp-agg",
        "pim secondary", "pim group-type", "pim rp-info", "pim statistics", "pim bsr", "pim bsr rp-info", "pim bsm-database", "mroute", "mroute count",
        "mroute summary", "multicast", "multicast count",
    ].map(String::from).to_vec();
    cmds.extend(["groups", "interface", "interface detail", "statistics"].map(|c| format!("{gm} {c}")));
    if v6 {
        cmds.push("mld joins".into());
    } else {
        cmds.extend(["igmp sources", "igmp groups detail", "igmp join-group", "msdp peer", "msdp sa", "pim assert", "pim assert-internal", "pim assert-metric", "pim assert-winner-metric", "pim autorp", "pim mlag summary", "pim vxlan-groups", "ssmpingd", "rib 10.0.1.2", "pim nexthop-lookup 10.0.1.2 239.1.1.1"].map(String::from));
    }
    // The last one makes FRR's daemon crash.
    cmds.push("pim interface traffic".into());
    cmds.push("pim interface detail".into());
    for (i, r) in all.iter().enumerate() {
        for c in &cmds {
            for json in ["", " json"] {
                // Some make the original crash.
                if !json.is_empty() && ["pim nexthop", "pim jp-agg", "pim secondary", "multicast"].contains(&c.as_str()) {
                    continue;
                }
                let c = format!("show {ip} {c}{json}");
                out.push((format!("router {}: {c}", i + 1), same(&r.show(&c))));
            }
        }
    }
    out
}

/// Without what differs between two runs: times, numbers, link-local addresses.
fn same(s: &str) -> String {
    let word = |w: &str| {
        let core = w.trim_matches(|c| "\",{}[]()".contains(c));
        let time = core.contains(':') && core.len() > 4 && core.chars().all(|c| c.is_ascii_digit() || ":.-".contains(c));
        let number = core.len() > 1 && core.chars().all(|c| c.is_ascii_digit());
        if time { w.replace(core, "TIME") } else if number { w.replace(core, "N") } else if let Some(i) = w.find("fe80::") {
            let end = w[i..].find(|c: char| !c.is_ascii_hexdigit() && c != ':').map_or(w.len(), |e| i + e);
            format!("{}LL{}", &w[..i], &w[end..])
        } else { w.into() }
    };
    let line = |l: &str| {
        let indent = l.len() - l.trim_start().len();
        // A JSON value counts as a word.
        let l = l.replace("\":", "\": ");
        " ".repeat(indent) + &l.split_whitespace().map(word).collect::<Vec<_>>().join(" ")
    };
    s.trim_end().lines().map(line).collect::<Vec<_>>().join("\n")
}

#[test]
#[ignore = "FRR alone, to compare with"]
fn only_frr_ipv6() {
    sparse(true, [F, F, F]);
}

#[test]
fn reports_mistakes() {
    if !ready() {
        return;
    }
    let n = Ns::new("x");
    let r = Router::start(O, &n, "interface lo\n ip pim\nrouter pim\n rp 10.0.0.1\n");
    r.conf("router pim\n no rp 10.0.0.1\n");
    eventually("the socket is open", 5, || n.sh("cat /proc/net/ip_mr_vif").contains("lo"));
    r.conf("interface lo\n no ip pim\n");
    assert!(!n.sh("cat /proc/net/ip_mr_vif").contains("lo"));
}
