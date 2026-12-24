//! Measures the way of a full table from a protocol into the kernel.
//!
//! Creates a network namespace, so it needs root but does not touch the host's
//! network. Routes have five next hops (neighbors), spread evenly.
//!
//!   ribbench [IPV4-ROUTES] [IPV6-ROUTES] [distinct attribute sets]
//!   ribbench host [ROUTES]
//!   ribbench report [IPV4-ROUTES] [IPV6-ROUTES]
//!   ribbench ipc ...
//!   ribbench prefixes [IPV4-ROUTES] [IPV6-ROUTES]
//!
//! With `ipc`, the protocol is a process of its own and uses a socket.
//!
//! `host` uses the routes of FRR's `sharp install routes`, consecutive /32s, and
//! reports the kernel's verdict on each route as zebra does to sharpd, to
//! compare the two; see tools/frr-zebra-bench.sh. `report` does so with the usual
//! prefixes, those that `prefixes` prints for that script.

use rib_api::*;
use std::io::{BufRead, BufReader, Lines, Write};
use std::os::unix::net::UnixListener;
use std::process::{ChildStdin, ChildStdout, Command, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{channel, Receiver};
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

/// Nothing waiting for the kernel.
fn wait_idle(h: &Handle) {
    while !h.run("show memory").unwrap().lines().any(|l| l.starts_with("Waiting") && l.ends_with(" 0")) {
        std::thread::sleep(Duration::from_millis(2));
    }
}

/// What a protocol does here.
struct Protocol {
    c: Box<dyn RibClient>,
    all: Vec<Prefix>,
    host: bool,
    sets: usize,
    reported: Arc<AtomicUsize>,
    fence: Receiver<()>,
}

impl Protocol {
    fn new(all: Vec<Prefix>, host: bool, sets: usize, connect: impl FnOnce(EventSink) -> Box<dyn RibClient>) -> Protocol {
        let reported = Arc::new(AtomicUsize::new(0));
        let (tx, fence) = channel();
        let r = reported.clone();
        let c = connect(Box::new(move |e| match e {
            RibEvent::FibResult { installed, .. } => drop(r.fetch_add(installed.len(), Ordering::Relaxed)),
            RibEvent::Labels { .. } => tx.send(()).unwrap(),
            _ => {}
        }));
        c.subscribe(Subscription { fib_results: host, ..Default::default() }).unwrap();
        Protocol { c, all, host, sets, reported, fence }
    }

    /// Returns when the RIB has handled everything, with the time that the calls took.
    fn submit(&self, shift: usize) -> Duration {
        let t = Instant::now();
        for (n, chunk) in self.all.chunks(5000).enumerate() {
            let mut b = RouteBatch::with_capacity(VrfId::DEFAULT, chunk.len());
            // As with sharpd, one neighbor after the other.
            let k = (if self.host { n * NEIGHBORS / self.all.len().div_ceil(5000) } else { n } + shift) % self.sets;
            let mut attrs = |v6: bool| {
                let gw = if v6 { format!("2001:db8::{}", k % NEIGHBORS + 2) } else { format!("192.0.2.{}", k % NEIGHBORS + 1) };
                b.attrs(RouteAttrs::new(NextHopGroup::gateway(gw.parse().unwrap()), 20).metric((k / NEIGHBORS) as u32))
            };
            let at = [attrs(false), attrs(true)];
            chunk.iter().for_each(|p| b.add(*p, at[p.is_ipv6() as usize]));
            self.c.submit(b).unwrap();
        }
        let accepted = t.elapsed();
        self.fence();
        accepted
    }

    fn withdraw(&self) -> Duration {
        let t = Instant::now();
        self.c.flush(None).unwrap();
        let accepted = t.elapsed();
        self.fence();
        accepted
    }

    fn fence(&self) {
        self.c.allocate_labels(1).unwrap();
        self.fence.recv().unwrap();
    }

    fn run(&self, order: &str) -> Duration {
        match order {
            "0" => self.submit(0),
            "1" => self.submit(1),
            _ => self.withdraw(),
        }
    }
}

/// The protocol's process: orders come on standard input.
fn child(p: Protocol) {
    let rss0 = rss_mib("VmRSS");
    for l in std::io::stdin().lines() {
        let l = l.unwrap();
        if l == "reported" {
            println!("{}", p.reported.load(Ordering::Relaxed));
        } else if l == "memory" {
            println!("{:.1}", rss_mib("VmHWM") - rss0);
        } else {
            println!("{}", p.run(&l).as_micros());
        }
    }
}

enum Client {
    Here(Protocol),
    There(std::process::Child, ChildStdin, Lines<BufReader<ChildStdout>>),
}

impl Client {
    fn run(&mut self, order: &str) -> Duration {
        match self {
            Client::Here(p) => p.run(order),
            Client::There(..) => Duration::from_micros(self.ask(order).parse().unwrap()),
        }
    }
    fn ask(&mut self, order: &str) -> String {
        let Client::There(_, i, o) = self else { return String::new() };
        writeln!(i, "{order}").unwrap();
        o.next().unwrap().unwrap()
    }
    fn reported(&mut self) -> usize {
        match self {
            Client::Here(p) => p.reported.load(Ordering::Relaxed),
            Client::There(..) => self.ask("reported").parse().unwrap(),
        }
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
    zebra::use_one_heap();
    let mut args = std::env::args().skip(1).peekable();
    let ipc = args.next_if(|a| a == "ipc").is_some();
    let print = args.next_if(|a| a == "prefixes").is_some();
    let report = args.next_if(|a| a == "report").is_some();
    let consecutive = args.next_if(|a| a == "host").is_some();
    let host = consecutive || report;
    let a: Vec<usize> = args.map(|a| a.parse().expect("a number")).collect();
    let (v4, v6) = (a.first().copied().unwrap_or(1_500_000), a.get(1).copied().unwrap_or(0));
    let sets = a.get(2).copied().unwrap_or(NEIGHBORS);
    let all: Vec<Prefix> = if consecutive { (0..v4 as u32).map(|i| Prefix::v4((20 << 24) + i, 32)).collect() } else { prefixes(v4, v6) };
    if print {
        let mut o = std::io::BufWriter::new(std::io::stdout());
        return all.iter().for_each(|p| writeln!(o, "{p}").unwrap());
    }
    if let Some(path) = std::env::var_os("RIBBENCH_SOCKET") {
        return child(Protocol::new(all, host, sets, |sink| ipc::connect(path.as_ref(), Proto::Bgp, sink).unwrap()));
    }
    let count = all.len();
    nix::sched::unshare(nix::sched::CloneFlags::CLONE_NEWNET).expect("needs root");
    Command::new("ip").args(["link", "set", "lo", "up"]).status().expect("ip");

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
    let mut server = None;
    let mut c = if ipc {
        drop(all);
        let path = std::env::temp_dir().join(format!("ribbench-{}.sock", std::process::id()));
        let l = UnixListener::bind(&path).expect("socket");
        server = Some((ipc::serve(l, Arc::new(h.clone()), Arc::new(|| {})).expect("serve"), path.clone()));
        let mut p = Command::new(std::env::current_exe().unwrap()).args(std::env::args().skip(1)).env("RIBBENCH_SOCKET", path)
            .stdin(Stdio::piped()).stdout(Stdio::piped()).spawn().expect("start");
        let mut c = {
            let (i, o) = (p.stdin.take().unwrap(), p.stdout.take().unwrap());
            Client::There(p, i, BufReader::new(o).lines())
        };
        // Once it answers, it is connected.
        c.ask("memory");
        c
    } else {
        Client::Here(Protocol::new(all, host, sets, |sink| h.connect(Proto::Bgp, sink).unwrap()))
    };
    let (rss0, slab0) = (rss_mib("VmRSS"), slab_mib());
    println!("{} routes, {NEIGHBORS} next hops, {sets} attribute sets{}", count, if ipc { ", protocol in another process" } else { "" });

    let phase = |what: &str, order: &str, c: &mut Client| {
        let t = Instant::now();
        let accepted = c.run(order);
        wait_idle(&h);
        let done = t.elapsed();
        println!("{what:<34} accepted {:>6.2} s, in the kernel {:>6.2} s ({:>9.0} routes/s)", accepted.as_secs_f64(), done.as_secs_f64(), count as f64 / done.as_secs_f64());
    };

    phase("install", "0", &mut c);
    std::thread::sleep(Duration::from_millis(200));
    println!("{:<34} {:.1} MiB (peak {:.1} MiB)", "process memory for the routes", rss_mib("VmRSS") - rss0, rss_mib("VmHWM") - rss0);
    println!("{:<34} {:.1} MiB", "kernel memory for the routes", slab_mib() - slab0);

    if host {
        assert_eq!(c.reported(), count);
    }

    phase("same routes again", "0", &mut c);
    phase("other next hop for every route", "1", &mut c);

    // The IGP moves all next hops to the other interface.
    let t = Instant::now();
    conf(&h, "no ip route 192.0.2.0/24 10.0.0.2");
    let cmd = t.elapsed();
    wait_idle(&h);
    println!("{:<34} {:.2} ms (seen by the caller after {:.2} ms)", "IGP reroute of all IPv4 routes", t.elapsed().as_secs_f64() * 1e3, cmd.as_secs_f64() * 1e3);
    print!("{}", h.run("show ip route summary").unwrap());

    phase("withdraw everything", "-", &mut c);
    std::thread::sleep(Duration::from_millis(200));
    println!("{:<34} {:.1} MiB", "process memory left", rss_mib("VmRSS") - rss0);
    let s = h.run("show memory").unwrap();
    assert!(s.contains("Failed installations   0"), "{s}");
    if let Some((server, path)) = server {
        println!("{:<34} {:.1} MiB more at most, for sending and receiving", "protocol's process", c.ask("memory").parse::<f64>().unwrap());
        if let Client::There(mut p, i, _) = c {
            drop(i);
            let _ = p.wait();
        }
        drop(server);
        let _ = std::fs::remove_file(path);
    }
}
