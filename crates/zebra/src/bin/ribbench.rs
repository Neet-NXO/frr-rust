//! Measures the way of a full table from a protocol into the kernel.
//!
//! Creates a network namespace, so it needs root but does not touch the host's
//! network. Routes have five next hops (neighbors), spread evenly.
//!
//!   ribbench [IPV4-ROUTES] [IPV6-ROUTES] [distinct attribute sets]
//!   ribbench host [ROUTES]
//!   ribbench report [IPV4-ROUTES] [IPV6-ROUTES]
//!   ribbench ipc ...
//!   ribbench handover [IPV4-ROUTES] [IPV6-ROUTES] [distinct attribute sets]
//!   ribbench prefixes [IPV4-ROUTES] [IPV6-ROUTES]
//!
//! With `ipc`, the protocol is a process of its own and uses a socket. With `handover` too, and
//! another process of the RIB takes over when all routes are there.
//!
//! `host` uses the routes of FRR's `sharp install routes`, consecutive /32s, and
//! reports the kernel's verdict on each route as zebra does to sharpd, to
//! compare the two; see tools/frr-zebra-bench.sh. `report` does so with the usual
//! prefixes, those that `prefixes` prints for that script.

use module_api::handover::{In, Out};
use rib_api::*;
use std::io::{BufRead, BufReader, Lines, Read, Write};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::net::{UnixListener, UnixStream};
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

const CONFIG: [&str; 4] = ["interface up0 type veth peer up1", "interface up0 ip address 10.0.0.1/24", "interface alt0 type veth peer alt1", "interface alt0 ip address 10.0.1.1/24"];
/// The neighbors' addresses are reached through a route, as with iBGP.
const ROUTES: [&str; 2] = ["ip route 192.0.2.0/24 10.0.0.2", "ip route 192.0.2.0/24 10.0.1.2 250"];
const CONFIG6: &str = "interface up0 ipv6 address 2001:db8::1/64";

fn configure(h: &Handle, v6: bool) {
    CONFIG.iter().chain(v6.then_some(&CONFIG6)).chain(&ROUTES).for_each(|c| conf(h, c));
}

/// Another process of the RIB: the old one is at the other end of standard input.
fn successor(v6: bool) {
    let z = Zebra::start(Options { wait: true, successor: true, ..Default::default() }).expect("start");
    let h = z.handle();
    configure(&h, v6);
    h.loaded(true);
    let mut s = UnixStream::from(std::io::stdin().as_fd().try_clone_to_owned().unwrap());
    s.write_all(b"s").unwrap();
    let mut i = In::new(s).unwrap();
    h.adopt(&mut i).expect("adopt");
    let mut s = i.finish().unwrap();
    s.write_all(b"r").unwrap();
    s.read_exact(&mut [0]).unwrap();
    h.go();
    let path = std::env::temp_dir().join(format!("ribbench-{}.sock", std::process::id()));
    let _server = ipc::serve(UnixListener::bind(&path).unwrap(), Arc::new(h.clone()), Arc::new(|| {})).unwrap();
    std::fs::remove_file(path).unwrap();
    s.write_all(b"g").unwrap();
    while s.read_exact(&mut [0]).is_ok() {
        wait_idle(&h);
        s.write_all(format!("{:.1} MiB (peak {:.1} MiB)\n", rss_mib("VmRSS"), rss_mib("VmHWM")).as_bytes()).unwrap();
    }
}

/// Let another process take over, and measure for how long none works.
fn hand_over(h: &Handle, server: ipc::Server, c: &mut Client) {
    let (mut s, other) = UnixStream::pair().unwrap();
    let mut p = Command::new(std::env::current_exe().unwrap()).args(std::env::args().skip(1)).env("RIBBENCH_SUCCESSOR", "1").stdin(OwnedFd::from(other)).spawn().unwrap();
    s.read_exact(&mut [0]).unwrap();
    println!("{:<34} {:.1} MiB", "the old process before", rss_mib("VmRSS"));
    let start = Instant::now();
    let mut out = Out::new(s, 1).unwrap();
    h.export(&mut out).expect("export");
    let exported = start.elapsed();
    let mut s = out.finish().unwrap();
    s.read_exact(&mut [0]).unwrap();
    let ready = start.elapsed();
    drop(server);
    h.release();
    s.write_all(b"g").unwrap();
    s.read_exact(&mut [0]).unwrap();
    println!("{:<34} {:.0} ms (written after {:.0} ms, read after {:.0} ms)", "nobody at work", start.elapsed().as_secs_f64() * 1e3, exported.as_secs_f64() * 1e3, ready.as_secs_f64() * 1e3);
    println!("{:<34} {:.1} MiB (peak {:.1} MiB)", "the old process", rss_mib("VmRSS"), rss_mib("VmHWM"));
    let mut i = BufReader::new(s.try_clone().unwrap());
    // It answers when the kernel has everything.
    let mut answer = || {
        s.write_all(b"?").unwrap();
        let mut l = String::new();
        i.read_line(&mut l).unwrap();
        l
    };
    print!("{:<34} {}", "the new process", answer());
    for (what, order) in [("same routes again", "0"), ("other next hop for every route", "1")] {
        let t = Instant::now();
        let accepted = c.run(order);
        let l = answer();
        print!("{what:<34} accepted {:>6.2} s, in the kernel {:>6.2} s, {l}", accepted.as_secs_f64(), t.elapsed().as_secs_f64());
    }
    drop((s, i));
    p.wait().unwrap();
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
    let handover = args.next_if(|a| a == "handover").is_some();
    let ipc = handover || args.next_if(|a| a == "ipc").is_some();
    let print = args.next_if(|a| a == "prefixes").is_some();
    let report = args.next_if(|a| a == "report").is_some();
    let consecutive = args.next_if(|a| a == "host").is_some();
    let host = consecutive || report;
    let a: Vec<usize> = args.map(|a| a.parse().expect("a number")).collect();
    let (v4, v6) = (a.first().copied().unwrap_or(1_500_000), a.get(1).copied().unwrap_or(0));
    let sets = a.get(2).copied().unwrap_or(NEIGHBORS);
    if std::env::var_os("RIBBENCH_SUCCESSOR").is_some() {
        return successor(v6 > 0);
    }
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
    configure(&h, v6 > 0);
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
    if handover {
        let (server, path) = server.take().unwrap();
        std::fs::remove_file(path).unwrap();
        return hand_over(&h, server, &mut c);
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
