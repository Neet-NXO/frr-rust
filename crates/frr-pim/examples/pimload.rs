//! Load for a PIM router, ours or another, and what it costs that router:
//!
//!   pimload PID ENTRIES [4|6] [CYCLES]
//!
//! Runs next to the router: `p0` leads to its interface towards the sources
//! (10.9.0.0/16 by way of 10.0.1.2, or 2001:db8:9::/64 by way of fe80::2), `p1`
//! to the one with the receivers. With CYCLES everything is added and removed
//! again that often, to see whether the memory comes back.
//! See tools/pim-bench.sh.

use frr_pim::wire::pim::{self, Hello, JoinPrune, JpGroup, JpSource};
use frr_pim::wire::{checksum, put_ip};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant};

/// The addresses of one family.
#[derive(Clone, Copy)]
struct Net {
    v6: bool,
    /// All PIM routers, and all that listen to reports.
    routers: IpAddr,
    reports: IpAddr,
    /// Ours on `p0` and `p1`, and the router's opposite `p1`.
    up: IpAddr,
    down: IpAddr,
    router: IpAddr,
}
impl Net {
    fn new(v6: bool) -> Net {
        let a = |v4: &str, six: &str| if v6 { six } else { v4 }.parse().unwrap();
        Net {
            v6,
            routers: a("224.0.0.13", "ff02::d"),
            reports: a("224.0.0.22", "ff02::16"),
            up: a("10.0.1.2", "fe80::2"),
            down: a("10.0.2.2", "fe80::2"),
            router: a("10.0.2.1", "fe80::1"),
        }
    }
    fn source(&self, i: usize) -> IpAddr {
        let n = 1 + (i % 250) as u32;
        if self.v6 { Ipv6Addr::from((0x2001_0db8_0009u128 << 80) + n as u128).into() } else { Ipv4Addr::from(0x0a09_0000 + n).into() }
    }
    /// Source-specific groups, in two sets.
    fn group(&self, set: u32, i: usize) -> IpAddr {
        let n = (set << 16) + i as u32;
        if self.v6 { Ipv6Addr::from((0xff3eu128 << 112) + 0x8000_0000 + n as u128).into() } else { Ipv4Addr::from(0xe800_0000 + n).into() }
    }
}

struct Raw {
    fd: i32,
    index: u32,
}
impl Raw {
    fn open(v6: bool, proto: i32, device: &str, options: &[u8]) -> Raw {
        let fd = unsafe { libc::socket(if v6 { libc::AF_INET6 } else { libc::AF_INET }, libc::SOCK_RAW, proto) };
        assert!(fd >= 0, "raw socket: {}", std::io::Error::last_os_error());
        let set = |level, name, v: &[u8]| {
            let r = unsafe { libc::setsockopt(fd, level, name, v.as_ptr().cast(), v.len() as u32) };
            assert_eq!(r, 0, "option {name}: {}", std::io::Error::last_os_error());
        };
        set(libc::SOL_SOCKET, libc::SO_BINDTODEVICE, device.as_bytes());
        let index = unsafe { libc::if_nametoindex(std::ffi::CString::new(device).unwrap().as_ptr()) };
        if v6 {
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_HOPS, &1i32.to_ne_bytes());
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_LOOP, &0i32.to_ne_bytes());
            set(libc::IPPROTO_IPV6, libc::IPV6_MULTICAST_IF, &index.to_ne_bytes());
            if !options.is_empty() {
                set(libc::IPPROTO_IPV6, libc::IPV6_HOPOPTS, options);
            }
        } else {
            set(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32.to_ne_bytes());
            set(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0i32.to_ne_bytes());
            set(libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &[[0; 4], [0; 4], index.to_ne_bytes()].concat());
            if !options.is_empty() {
                set(libc::IPPROTO_IP, libc::IP_OPTIONS, options);
            }
        }
        Raw { fd, index }
    }
    fn send(&self, to: IpAddr, b: &[u8]) {
        let n = match to {
            IpAddr::V4(to) => {
                let a = libc::sockaddr_in { sin_family: libc::AF_INET as u16, sin_port: 0, sin_addr: libc::in_addr { s_addr: u32::from(to).to_be() }, sin_zero: [0; 8] };
                unsafe { libc::sendto(self.fd, b.as_ptr().cast(), b.len(), 0, (&raw const a).cast(), size_of_val(&a) as u32) }
            }
            IpAddr::V6(to) => {
                let a = libc::sockaddr_in6 { sin6_family: libc::AF_INET6 as u16, sin6_port: 0, sin6_flowinfo: 0, sin6_addr: libc::in6_addr { s6_addr: to.octets() }, sin6_scope_id: self.index };
                unsafe { libc::sendto(self.fd, b.as_ptr().cast(), b.len(), 0, (&raw const a).cast(), size_of_val(&a) as u32) }
            }
        };
        assert_eq!(n, b.len() as isize, "send: {}", std::io::Error::last_os_error());
    }
}

/// The process under test.
struct Router(u32);
impl Router {
    fn file(&self, name: &str) -> String {
        std::fs::read_to_string(format!("/proc/{}/{name}", self.0)).expect("the router runs")
    }
    /// Seconds of processor time so far.
    fn cpu(&self) -> f64 {
        let s = self.file("stat");
        let f: Vec<&str> = s.rsplit(") ").next().unwrap().split(' ').collect();
        (f[11].parse::<f64>().unwrap() + f[12].parse::<f64>().unwrap()) / 100.0
    }
    fn rss(&self) -> f64 {
        let s = self.file("status");
        let l = s.lines().find(|l| l.starts_with("VmRSS:")).unwrap();
        l.split_whitespace().nth(1).unwrap().parse::<f64>().unwrap() / 1024.0
    }
    /// Entries with outgoing interfaces in the kernel's table of its namespace.
    fn entries(&self, v6: bool) -> usize {
        // After group, source and input come counters and then the outputs.
        let has_output = |l: &&str| l.split_whitespace().skip(3).any(|x| x.contains(':'));
        self.file(if v6 { "net/ip6_mr_cache" } else { "net/ip_mr_cache" }).lines().skip(1).filter(has_output).count()
    }
}

/// The router under test stays the designated one.
fn hello(src: IpAddr, routers: IpAddr) -> Vec<u8> {
    let h = Hello { holdtime: Some(3600), dr_priority: Some(0), gen_id: Some(7), ..Hello::default() };
    pim::message(pim::HELLO, 0, src, routers, |b| h.encode(b))
}

fn joins(net: &Net, n: usize, set: u32, join: bool) -> Vec<Vec<u8>> {
    let all: Vec<usize> = (0..n).collect();
    let message = |c: &[usize]| {
        let groups = c.iter().map(|i| {
            let s = vec![JpSource { addr: net.source(*i), flags: 4 }];
            let (joins, prunes) = if join { (s, vec![]) } else { (vec![], s) };
            JpGroup { group: net.group(set, *i), joins, prunes }
        });
        let m = JoinPrune { upstream: net.router, holdtime: 3600, groups: groups.collect() };
        pim::message(pim::JOIN_PRUNE, 0, net.down, net.routers, |b| m.encode(b))
    };
    all.chunks(if net.v6 { 30 } else { 70 }).map(message).collect()
}

/// IGMPv3 or MLDv2 reports: sources to allow or to block.
fn reports(net: &Net, n: usize, set: u32, allow: bool) -> Vec<Vec<u8>> {
    let all: Vec<usize> = (0..n).collect();
    let message = |c: &[usize]| {
        let mut b = vec![if net.v6 { 143 } else { 0x22 }, 0, 0, 0, 0, 0, 0, c.len() as u8];
        for i in c {
            b.extend_from_slice(&[if allow { 5 } else { 6 }, 0, 0, 1]);
            put_ip(&mut b, net.group(set, *i));
            put_ip(&mut b, net.source(*i));
        }
        // For ICMPv6 the kernel does it.
        if !net.v6 {
            let sum = checksum(&b);
            b[2..4].copy_from_slice(&sum.to_be_bytes());
        }
        b
    };
    all.chunks(if net.v6 { 38 } else { 100 }).map(message).collect()
}

struct Load {
    r: Router,
    net: Net,
    pim: Raw,
    members: Raw,
}
impl Load {
    fn send(&self, m: &[Vec<u8>]) {
        for b in m {
            if b[0] >> 4 == 2 && b[0] != 0x22 {
                self.pim.send(self.net.routers, b);
            } else {
                self.members.send(self.net.reports, b);
            }
            std::thread::sleep(Duration::from_micros(500));
        }
    }
    /// Send until the kernel has `want` entries, and report.
    fn until(&self, what: &str, m: &[Vec<u8>], want: usize) {
        let (cpu, rss, t) = (self.r.cpu(), self.r.rss(), Instant::now());
        self.send(m);
        let (mut last, mut since) = (usize::MAX, Instant::now());
        loop {
            let n = self.r.entries(self.net.v6);
            if n == want {
                break;
            }
            if n != last {
                (last, since) = (n, Instant::now());
            } else if since.elapsed() > Duration::from_secs(3) {
                assert!(t.elapsed() < Duration::from_secs(120), "{what}: {n} entries, not {want}");
                println!("  ({n} entries, sending again)");
                self.send(m);
                since = Instant::now();
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        let secs = t.elapsed().as_secs_f64();
        // Let it finish what it does besides.
        std::thread::sleep(Duration::from_secs(2));
        println!("{what:<34} {secs:6.2} s  processor {:6.2} s  memory {rss:6.1} -> {:6.1} MiB", self.r.cpu() - cpu, self.r.rss());
    }
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let (pid, n) = (args[1].parse().expect("PID"), args[2].parse::<usize>().expect("number"));
    let net = Net::new(args.get(3).is_some_and(|a| a == "6"));
    let cycles: usize = args.get(4).map_or(0, |a| a.parse().expect("number"));
    let up = Raw::open(net.v6, pim::PROTO as i32, "p0", &[]);
    // With Router Alert.
    let members = if net.v6 {
        Raw::open(true, libc::IPPROTO_ICMPV6, "p1", &[0, 0, 5, 2, 0, 0, 1, 0])
    } else {
        Raw::open(false, libc::IPPROTO_IGMP, "p1", &[0x94, 4, 0, 0])
    };
    let l = Load { r: Router(pid), net, pim: Raw::open(net.v6, pim::PROTO as i32, "p1", &[]), members };
    for _ in 0..3 {
        up.send(net.routers, &hello(net.up, net.routers));
        l.pim.send(net.routers, &hello(net.down, net.routers));
        std::thread::sleep(Duration::from_secs(1));
    }
    let gm = if net.v6 { "MLDv2" } else { "IGMPv3" };
    println!("idle: memory {:.1} MiB", l.r.rss());
    let (join, prune) = (joins(&net, n, 1, true), joins(&net, n, 1, false));
    let (allow, block) = (reports(&net, n, 2, true), reports(&net, n, 2, false));
    l.until(&format!("{n} (S,G) by PIM Join"), &join, n);
    let cpu = l.r.cpu();
    for _ in 0..5 {
        l.send(&join);
    }
    std::thread::sleep(Duration::from_secs(2));
    println!("{:<34}           processor {:6.2} s", "5 refreshes of all", l.r.cpu() - cpu);
    l.until(&format!("{n} (S,G) more by {gm}"), &allow, 2 * n);
    let cpu = l.r.cpu();
    std::thread::sleep(Duration::from_secs(10));
    println!("{:<34}           processor {:6.2} s", "10 s without news", l.r.cpu() - cpu);
    l.until("all Joins pruned", &prune, n);
    l.until("all members gone", &block, 0);
    for i in 1..=cycles {
        l.until(&format!("cycle {i}: Joins"), &join, n);
        l.until(&format!("cycle {i}: members"), &allow, 2 * n);
        l.until(&format!("cycle {i}: Prunes"), &prune, n);
        l.until(&format!("cycle {i}: members gone"), &block, 0);
    }
}
