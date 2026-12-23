//! Whole networks in namespaces, with real packets. Runs where the kernel has
//! multicast routing, for example in a virtual machine:
//!
//!   VMTEST_FRR=/opt/frr tools/vmtest.sh KERNEL MODULE_ROOT target/debug/deps/system-...

use std::net::{IpAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::thread::JoinHandle;
use std::time::Duration;
use testnet::{available, eventually, has_ipv6, link, Frr, Host, Ns};

fn ready() -> bool {
    let ok = available() && Path::new("/proc/net/ip_mr_vif").exists() && has_ipv6();
    assert!(ok || std::env::var_os("FRR_TEST_ALL").is_none(), "no multicast routing");
    ok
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
                let v6 = conf.contains("pim6") || conf.contains("ipv6");
                let conf = format!("{conf}debug pim{0} packets\ndebug pim{0} packets hello\n", if v6 { "v6" } else { "" });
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

fn task(ns: &Ns, mut f: impl FnMut(&AtomicU64) + Send + 'static, setup: impl FnOnce() -> UdpSocket + Send + 'static, cell: Arc<std::sync::Mutex<Option<UdpSocket>>>) -> Task {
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
    let i = ns.ifindex(ifname);
    let (src, group): (IpAddr, IpAddr) = (src.parse().unwrap(), group.parse().unwrap());
    let cell = Arc::new(std::sync::Mutex::new(None::<UdpSocket>));
    let c2 = cell.clone();
    let setup = move || {
        let s = UdpSocket::bind((src, 0)).unwrap();
        let set = |l, n, v: i32| assert_eq!(unsafe { libc::setsockopt(s.as_raw_fd(), l, n, &v as *const _ as *const _, 4) }, 0);
        if src.is_ipv6() {
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, i as i32);
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, 16);
        } else {
            let m = libc::ip_mreqn { imr_multiaddr: libc::in_addr { s_addr: 0 }, imr_address: libc::in_addr { s_addr: 0 }, imr_ifindex: i as i32 };
            assert_eq!(unsafe { libc::setsockopt(s.as_raw_fd(), libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &m as *const _ as *const _, 12) }, 0);
            set(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, 16);
        }
        s
    };
    let f = move |n: &AtomicU64| {
        if c2.lock().unwrap().as_ref().unwrap().send_to(&n.load(Ordering::Relaxed).to_be_bytes(), (group, PORT)).is_ok() {
            n.fetch_add(1, Ordering::Relaxed);
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    task(ns, f, setup, cell)
}

/// Join a group, from one source if given, and count what comes.
fn receiver(ns: &Ns, ifname: &str, group: &str, source: Option<&str>) -> Task {
    let i = ns.ifindex(ifname);
    let group: IpAddr = group.parse().unwrap();
    let source: Option<IpAddr> = source.map(|s| s.parse().unwrap());
    let cell = Arc::new(std::sync::Mutex::new(None::<UdpSocket>));
    let c2 = cell.clone();
    let setup = move || {
        let s = UdpSocket::bind((group, PORT)).unwrap();
        s.set_read_timeout(Some(Duration::from_millis(100))).unwrap();
        frr_pim::kernel::join(s.as_raw_fd(), i, group, source).unwrap();
        s
    };
    let f = move |n: &AtomicU64| {
        let mut b = [0; 100];
        if c2.lock().unwrap().as_ref().unwrap().recv_from(&mut b).is_ok() {
            n.fetch_add(1, Ordering::Relaxed);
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
                for c in ["pim neighbor", "pim rp-info", "pim upstream", "mroute", "pim join"] {
                    eprintln!("{}", x.show(&format!("show {ip} {c}")));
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
    ns[1].sh("ip addr add 10.255.0.2/32 dev lo; ip addr add 2001:db8:ff::2/128 dev lo nodad");
    let route = |n: &Ns, dsts: &str, v4: &str, v6: &str| {
        for d in dsts.split(' ') {
            n.sh(&format!("ip route add {d} via {}", if d.contains(':') { v6 } else { v4 }));
        }
    };
    route(&s, "default", "10.0.1.1", "");
    route(&h, "default", "10.0.3.1", "");
    route(&ns[0], "10.255.0.2/32 10.0.3.0/24 10.0.23.0/24 2001:db8:ff::2/128 2001:db8:3::/64 2001:db8:23::/64", "10.0.12.2", "2001:db8:12::2");
    route(&ns[1], "10.0.1.0/24 2001:db8:1::/64", "10.0.12.1", "2001:db8:12::1");
    route(&ns[1], "10.0.3.0/24 2001:db8:3::/64", "10.0.23.3", "2001:db8:23::3");
    route(&ns[2], "10.255.0.2/32 10.0.1.0/24 10.0.12.0/24 2001:db8:ff::2/128 2001:db8:1::/64 2001:db8:12::/64", "10.0.23.2", "2001:db8:23::2");
    Line { s, h, ns }
}

fn sm_conf(v6: bool) -> String {
    let (ip, gm, r, rp) = if v6 { ("ipv6", "mld", "pim6", "2001:db8:ff::2") } else { ("ip", "igmp", "pim", "10.255.0.2") };
    let mut t = String::new();
    for i in ["e0", "e1", "lo"] {
        t += &format!("interface {i}\n {ip} pim\n {ip} pim hello 1\n {ip} {gm}\nexit\n");
    }
    t + &format!("router {r}\n rp {rp}\n join-prune-interval 5\nexit\n")
}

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
