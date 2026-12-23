//! Measures the way of a full table from a protocol into the kernel.
//!
//! Creates a network namespace, so it needs root but does not touch the host's
//! network. Routes have five next hops (neighbors), spread evenly.
//!
//!   ribbench [IPV4-ROUTES] [IPV6-ROUTES] [distinct attribute sets]
//!   ribbench host [ROUTES]
//!
//! `host` uses the routes of FRR's `sharp install routes`, consecutive /32s, and
//! reports the kernel's verdict on each route as zebra does to sharpd, to
//! compare the two; see tools/frr-zebra-bench.sh.

use rib_api::*;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use zebra::{Handle, Options, Zebra};

const NEIGHBORS: usize = 5;

fn rss_mib(what: &str) -> f64 {
    let s = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    let kb = s.lines().find(|l| l.starts_with(what)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<f64>().ok());
    kb.unwrap_or(0.0) / 1024.0
}

/// Kernel memory for routes and next hops, all namespaces.
fn slab_mib() -> f64 {
    let s = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
    let kb = s.lines().find(|l| l.starts_with("Slab:")).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<f64>().ok());
    kb.unwrap_or(0.0) / 1024.0
}

fn conf(h: &Handle, c: &str) {
    match h.run(c) {
        Ok(s) if s.is_empty() => {}
        r => panic!("{c}: {r:?}"),
    }
}

/// Nothing waiting for the kernel, and everything submitted has been handled.
fn wait_idle(h: &Handle) {
    while !h.run("show memory").unwrap().lines().any(|l| l.starts_with("Waiting") && l.ends_with(" 0")) {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// Distinct prefixes in the proportions of the Internet table: mostly /24.
fn prefixes(v4: usize, v6: usize) -> Vec<Prefix> {
    let mut v = Vec::with_capacity(v4 + v6);
    let base = 20u32 << 24;
    for i in 0..v4 as u32 {
        // Every tenth has a shorter neighbor covering it.
        v.push(if i % 10 == 9 { Prefix::v4(base + ((i - i % 16) << 8), 20 + (i / 160 % 4) as u8) } else { Prefix::v4(base + (i << 8), 24) });
    }
    for i in 0..v6 as u128 {
        v.push(Prefix::v6((0x2600 << 112) | i << 80, 48));
    }
    v.sort_unstable();
    v.dedup();
    // Fill up what the deduplication took.
    let mut i = 0u32;
    while v.len() < v4 + v6 {
        v.push(Prefix::v4((200 << 24) + (i << 8), 24));
        i += 1;
    }
    v
}

fn main() {
    let host = std::env::args().nth(1).as_deref() == Some("host");
    let a: Vec<usize> = std::env::args().skip(1 + host as usize).map(|a| a.parse().expect("a number")).collect();
    let (v4, v6) = (a.first().copied().unwrap_or(1_500_000), a.get(1).copied().unwrap_or(0));
    let sets = a.get(2).copied().unwrap_or(NEIGHBORS);
    assert_eq!(unsafe { libc::unshare(libc::CLONE_NEWNET) }, 0, "needs root");
    Command::new("ip").args(["link", "set", "lo", "up"]).status().expect("ip");

    let all = if host { (0..v4 as u32).map(|i| Prefix::v4((20 << 24) + i, 32)).collect() } else { prefixes(v4, v6) };
    let z = Zebra::start(Options::default()).expect("start");
    let h = z.handle();
    conf(&h, "interface up0 type veth peer up1");
    conf(&h, "interface up0 ip address 10.0.0.1/24");
    conf(&h, "interface alt0 type veth peer alt1");
    conf(&h, "interface alt0 ip address 10.0.1.1/24");
    if v6 > 0 {
        conf(&h, "interface up0 ipv6 address 2001:db8::1/64");
    }
    // The neighbors' addresses are reached through a route, as with iBGP.
    conf(&h, "ip route 192.0.2.0/24 10.0.0.2");
    conf(&h, "ip route 192.0.2.0/24 10.0.1.2 250");
    let reported = Arc::new(AtomicUsize::new(0));
    let r = reported.clone();
    let count = move |e| {
        if let RibEvent::FibResult { installed, .. } = e {
            r.fetch_add(installed.len(), Ordering::Relaxed);
        }
    };
    let c = h.connect(Proto::Bgp, Box::new(count)).unwrap();
    c.subscribe(Subscription { fib_results: host, ..Default::default() }).unwrap();
    let (rss0, slab0) = (rss_mib("VmRSS"), slab_mib());
    println!("{} routes, {NEIGHBORS} next hops, {sets} attribute sets", all.len());

    let submit = |shift: usize| {
        for (n, chunk) in all.chunks(5000).enumerate() {
            let mut b = RouteBatch::with_capacity(VrfId::DEFAULT, chunk.len());
            // As with sharpd, one neighbor after the other.
            let k = (if host { n * NEIGHBORS / all.len().div_ceil(5000) } else { n } + shift) % sets;
            let mut attrs = |v6: bool| {
                let gw = if v6 { format!("2001:db8::{}", k % NEIGHBORS + 2) } else { format!("192.0.2.{}", k % NEIGHBORS + 1) };
                b.attrs(RouteAttrs::new(NextHopGroup::gateway(gw.parse().unwrap()), 20).metric((k / NEIGHBORS) as u32))
            };
            let at = [attrs(false), if v6 > 0 { attrs(true) } else { attrs(false) }];
            chunk.iter().for_each(|p| b.add(*p, at[p.is_ipv6() as usize]));
            c.submit(b).unwrap();
        }
    };
    let phase = |what: &str, t: Instant| {
        let accepted = t.elapsed();
        wait_idle(&h);
        let done = t.elapsed();
        println!("{what:<34} accepted {:>6.2} s, in the kernel {:>6.2} s ({:>9.0} routes/s)", accepted.as_secs_f64(), done.as_secs_f64(), all.len() as f64 / done.as_secs_f64());
    };

    let t = Instant::now();
    submit(0);
    phase("install", t);
    std::thread::sleep(Duration::from_millis(200));
    println!("{:<34} {:.1} MiB (peak {:.1} MiB)", "process memory for the routes", rss_mib("VmRSS") - rss0, rss_mib("VmHWM") - rss0);
    println!("{:<34} {:.1} MiB", "kernel memory for the routes", slab_mib() - slab0);

    if host {
        assert_eq!(reported.load(Ordering::Relaxed), all.len());
    }

    let t = Instant::now();
    submit(0);
    phase("same routes again", t);
    let t = Instant::now();
    submit(1);
    phase("other next hop for every route", t);

    // The IGP moves all next hops to the other interface.
    let t = Instant::now();
    conf(&h, "no ip route 192.0.2.0/24 10.0.0.2");
    let cmd = t.elapsed();
    wait_idle(&h);
    println!("{:<34} {:.2} ms (seen by the caller after {:.2} ms)", "IGP reroute of all IPv4 routes", t.elapsed().as_secs_f64() * 1e3, cmd.as_secs_f64() * 1e3);
    print!("{}", h.run("show ip route summary").unwrap());

    let t = Instant::now();
    c.flush(None).unwrap();
    phase("withdraw everything", t);
    std::thread::sleep(Duration::from_millis(200));
    println!("{:<34} {:.1} MiB", "process memory left", rss_mib("VmRSS") - rss0);
    let s = h.run("show memory").unwrap();
    assert!(s.contains("Failed installations   0"), "{s}");
}
