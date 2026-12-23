//! Load for a PIM router, ours or another, and what it costs that router:
//!
//!   pimload PID ENTRIES
//!
//! Runs next to the router: `p0` leads to its interface towards the sources
//! (10.9.0.0/16, by way of 10.0.1.2), `p1` to the one with the receivers.
//! See tools/pim-bench.sh.

use frr_pim::wire::pim::{self, Hello, JoinPrune, JpGroup, JpSource};
use frr_pim::wire::checksum;
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

const ROUTERS: IpAddr = IpAddr::V4(Ipv4Addr::new(224, 0, 0, 13));

struct Raw(i32);
impl Raw {
    fn open(proto: i32, device: &str, options: &[u8]) -> Raw {
        let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_RAW, proto) };
        assert!(fd >= 0, "raw socket: {}", std::io::Error::last_os_error());
        let set = |level, name, v: &[u8]| {
            let r = unsafe { libc::setsockopt(fd, level, name, v.as_ptr().cast(), v.len() as u32) };
            assert_eq!(r, 0, "option {name}: {}", std::io::Error::last_os_error());
        };
        set(libc::SOL_SOCKET, libc::SO_BINDTODEVICE, device.as_bytes());
        set(libc::IPPROTO_IP, libc::IP_MULTICAST_TTL, &1i32.to_ne_bytes());
        set(libc::IPPROTO_IP, libc::IP_MULTICAST_LOOP, &0i32.to_ne_bytes());
        let index = unsafe { libc::if_nametoindex(std::ffi::CString::new(device).unwrap().as_ptr()) };
        let m = [[0; 4], [0; 4], index.to_ne_bytes()].concat();
        set(libc::IPPROTO_IP, libc::IP_MULTICAST_IF, &m);
        if !options.is_empty() {
            set(libc::IPPROTO_IP, libc::IP_OPTIONS, options);
        }
        Raw(fd)
    }
    fn send(&self, to: Ipv4Addr, b: &[u8]) {
        let a = libc::sockaddr_in { sin_family: libc::AF_INET as u16, sin_port: 0, sin_addr: libc::in_addr { s_addr: u32::from(to).to_be() }, sin_zero: [0; 8] };
        let n = unsafe { libc::sendto(self.0, b.as_ptr().cast(), b.len(), 0, (&raw const a).cast(), 16) };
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
    fn entries(&self) -> usize {
        self.file("net/ip_mr_cache").lines().skip(1).filter(|l| l.contains(':')).count()
    }
}

/// The router under test stays the designated one.
fn hello(src: IpAddr) -> Vec<u8> {
    let h = Hello { holdtime: Some(3600), dr_priority: Some(0), gen_id: Some(7), ..Hello::default() };
    pim::message(pim::HELLO, 0, src, ROUTERS, |b| h.encode(b))
}

fn source(i: usize) -> IpAddr {
    Ipv4Addr::from(0x0a09_0000 + 1 + (i % 250) as u32).into()
}
fn group(base: u32, i: usize) -> IpAddr {
    Ipv4Addr::from(base + i as u32).into()
}

fn joins(n: usize, base: u32, join: bool) -> Vec<Vec<u8>> {
    let me: IpAddr = "10.0.2.2".parse().unwrap();
    let all: Vec<usize> = (0..n).collect();
    let message = |c: &[usize]| {
        let groups = c.iter().map(|i| {
            let s = vec![JpSource { addr: source(*i), flags: 4 }];
            let (joins, prunes) = if join { (s, vec![]) } else { (vec![], s) };
            JpGroup { group: group(base, *i), joins, prunes }
        });
        let m = JoinPrune { upstream: "10.0.2.1".parse().unwrap(), holdtime: 3600, groups: groups.collect() };
        pim::message(pim::JOIN_PRUNE, 0, me, ROUTERS, |b| m.encode(b))
    };
    all.chunks(70).map(message).collect()
}

/// IGMPv3 reports: sources to allow or to block.
fn reports(n: usize, base: u32, allow: bool) -> Vec<Vec<u8>> {
    let all: Vec<usize> = (0..n).collect();
    let message = |c: &[usize]| {
        let mut b = vec![0x22, 0, 0, 0, 0, 0, 0, c.len() as u8];
        for i in c {
            let (IpAddr::V4(g), IpAddr::V4(s)) = (group(base, *i), source(*i)) else { unreachable!() };
            b.extend_from_slice(&[if allow { 5 } else { 6 }, 0, 0, 1]);
            b.extend_from_slice(&g.octets());
            b.extend_from_slice(&s.octets());
        }
        let sum = checksum(&b);
        b[2..4].copy_from_slice(&sum.to_be_bytes());
        b
    };
    all.chunks(100).map(message).collect()
}

struct Load {
    r: Router,
    pim: Raw,
    igmp: Raw,
}
impl Load {
    fn send(&self, m: &[Vec<u8>]) {
        for b in m {
            if b[0] == 0x22 {
                self.igmp.send(Ipv4Addr::new(224, 0, 0, 22), b);
            } else {
                self.pim.send(Ipv4Addr::new(224, 0, 0, 13), b);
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
            let n = self.r.entries();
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
    let up = Raw::open(pim::PROTO as i32, "p0", &[]);
    let l = Load { r: Router(pid), pim: Raw::open(pim::PROTO as i32, "p1", &[]), igmp: Raw::open(libc::IPPROTO_IGMP, "p1", &[0x94, 4, 0, 0]) };
    for _ in 0..3 {
        up.send(Ipv4Addr::new(224, 0, 0, 13), &hello("10.0.1.2".parse().unwrap()));
        l.pim.send(Ipv4Addr::new(224, 0, 0, 13), &hello("10.0.2.2".parse().unwrap()));
        std::thread::sleep(Duration::from_secs(1));
    }
    println!("idle: memory {:.1} MiB", l.r.rss());
    let (a, b) = (0xe801_0000, 0xe802_0000);
    let join = joins(n, a, true);
    l.until(&format!("{n} (S,G) by PIM Join"), &join, n);
    let cpu = l.r.cpu();
    for _ in 0..5 {
        l.send(&join);
    }
    std::thread::sleep(Duration::from_secs(2));
    println!("{:<34}           processor {:6.2} s", "5 refreshes of all", l.r.cpu() - cpu);
    l.until(&format!("{n} (S,G) more by IGMPv3"), &reports(n, b, true), 2 * n);
    let cpu = l.r.cpu();
    std::thread::sleep(Duration::from_secs(10));
    println!("{:<34}           processor {:6.2} s", "10 s without news", l.r.cpu() - cpu);
    l.until("all Joins pruned", &joins(n, a, false), n);
    l.until("all members gone", &reports(n, b, false), 0);
}
