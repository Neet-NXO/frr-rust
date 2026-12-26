//! Load generator and collector for BGP daemons (FRR bgpd or frr-bgpd).
//!
//! Simulates N eBGP neighbours that each announce a full table, collects what
//! the device under test (DUT) advertises back, then attaches one extra
//! receive-only neighbour to time a full-table advertisement on its own.
//!
//! The table is synthetic and deterministic: prefix lengths follow the
//! public IPv4 table roughly, and routes share attribute sets the way real
//! feeds do (about 5 prefixes per set, 3-7 ASNs, 0-8 communities).
//!
//! With `--control 1` it does what it reads from standard input instead, one
//! word at a time, for `bench/compare.py`, which does the measuring; see `control`.

use frr_bgp::blob::Blob;
use frr_bgp::wire::{
    self, aspath,
    attr::{Attrs, EncodeCtx, F_MED, F_NEXTHOP},
    nlri::{self, Family, Key},
    open::Open,
    update::{self, Packed},
    Rd,
};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpStream};
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::*};
use std::sync::mpsc::{channel, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e3779b97f4a7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58476d1ce4e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d049bb133111eb);
        z ^ (z >> 31)
    }
    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

/// `n` unique IPv4 prefixes; returned in address order.
fn table4(n: usize) -> Vec<(u32, u8)> {
    let mut r = Rng(1);
    let mut set = std::collections::HashSet::with_capacity(n);
    while set.len() < n {
        let len = match r.below(100) {
            0..=59 => 24,
            60..=70 => 22,
            71..=77 => 23,
            78..=82 => 21,
            83..=87 => 20,
            88..=91 => 19,
            92..=94 => 18,
            95 => 17,
            96..=98 => 16,
            _ => 12 + r.below(4) as u8,
        };
        let a = (1 + r.below(222)) as u32;
        if a == 10 || a == 127 {
            continue;
        }
        let addr = (a << 24 | r.below(1 << 24) as u32) & (u32::MAX << (32 - len as u32));
        set.insert((addr, len));
    }
    let mut v: Vec<_> = set.into_iter().collect();
    v.sort_unstable();
    v
}

fn table6(n: usize) -> Vec<(u128, u8)> {
    let mut r = Rng(2);
    let mut set = std::collections::HashSet::with_capacity(n);
    while set.len() < n {
        let len = [48u8, 48, 48, 48, 44, 40, 36, 32, 32, 29][r.below(10) as usize];
        let addr = (0x2000u128 + r.below(0x1000) as u128) << 112 | (r.next() as u128) << 48;
        set.insert((addr & (u128::MAX << (128 - len as u32)), len));
    }
    let mut v: Vec<_> = set.into_iter().collect();
    v.sort_unstable();
    v
}

/// Co-prime stride: feeds are not sent in address order.
fn stride(i: usize, n: usize) -> usize {
    (i as u64 * 1_000_003 % n as u64) as usize
}

/// Encode one neighbour's whole feed. Routes are cut into groups sharing an
/// attribute set; group boundaries and origins are the same for all neighbours.
/// Each `variant` has other AS paths, MEDs and communities.
fn feed(peer: usize, asn: u32, nh: Ipv4Addr, t4: &[(u32, u8)], t6: &[(u128, u8)], r4: Range<usize>, variant: u64) -> (Vec<u8>, usize) {
    let mut out = Packed::default();
    let mut sets = 0;
    let mut go = |fam: Family, total: usize, want: Range<usize>, key: &dyn Fn(usize) -> Key, seed: u64| {
        let mut origin_rng = Rng(seed);
        let mut path_rng = Rng(seed ^ (peer as u64 + 1) << 32 ^ variant << 48);
        // Spread each group over the table so that a set is not one contiguous block.
        let mut start = 0;
        while start < total {
            let g = 1 + (origin_rng.below(9)) as usize;
            let end = (start + g).min(total);
            let mut origin = 1000 + origin_rng.below(75_000) as u32;
            // Not a private one, which may be that of the DUT: it would drop the route.
            if (64512..65536).contains(&origin) {
                origin -= 10_000;
            }
            let mut path = vec![asn];
            for _ in 0..1 + path_rng.below(4) {
                path.push(100 + path_rng.below(6000) as u32);
            }
            for _ in 0..1 + (path_rng.below(8) == 0) as u32 * 2 {
                path.push(origin);
            }
            let mut a = Attrs {
                origin: if path_rng.below(20) == 0 { 2 } else { 0 },
                nexthop: if fam == Family::V4Unicast { nh.into() } else { IpAddr::V6(nh.to_ipv6_mapped_ula()) },
                as_path: aspath::from_seq(&path),
                flags: F_NEXTHOP,
                ..Default::default()
            };
            if path_rng.below(3) == 0 {
                a.flags |= F_MED;
                a.med = path_rng.below(200) as u32;
            }
            let nc = path_rng.below(9);
            if nc > 0 {
                a.set_communities((0..nc).map(|_| (path[1] & 0xffff) << 16 | path_rng.below(300) as u32).collect());
            }
            let items: Vec<Key> = (start.max(want.start)..end.min(want.end)).map(key).collect();
            if items.is_empty() {
                start = end;
                continue;
            }
            update::build_announce(&a, fam, EncodeCtx { as4: true, ibgp: false }, 4096, false, &items,
                |k, o| nlri::encode(fam, k.as_ref(), None, 0, None, o), &mut out);
            sets += 1;
            start = end;
        }
    };
    let (n4, n6) = (t4.len(), t6.len());
    go(Family::V4Unicast, n4, r4, &|i| { let (a, l) = t4[stride(i, n4)]; Key::V4(a.to_be_bytes(), l) }, 11);
    if n6 > 0 {
        go(Family::V6Unicast, n6, 0..n6, &|i| { let (a, l) = t6[stride(i, n6)]; Key::V6(a.to_be_bytes(), l) }, 12);
    }
    let _ = Blob::EMPTY;
    out.data.extend(update::end_of_rib(Family::V4Unicast));
    if n6 > 0 {
        out.data.extend(update::end_of_rib(Family::V6Unicast));
    }
    (out.data, sets)
}

trait Ula {
    fn to_ipv6_mapped_ula(&self) -> std::net::Ipv6Addr;
}
impl Ula for Ipv4Addr {
    /// fd00::<last octet>, the IPv6 address of the same simulated router.
    fn to_ipv6_mapped_ula(&self) -> std::net::Ipv6Addr {
        std::net::Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, self.octets()[3] as u16)
    }
}

/// What a neighbour received from the DUT.
struct Rx {
    announced: AtomicU64,
    withdrawn: AtomicU64,
    updates: AtomicU64,
    bytes: AtomicU64,
    /// Microseconds since `t0` of the last UPDATE and of the first one.
    last: AtomicU64,
    first: AtomicU64,
    unique: AtomicU64,
    /// The longest time between two UPDATEs, in microseconds.
    gap: AtomicU64,
    /// The last message of any kind, and the longest time without one.
    heard: AtomicU64,
    silence: AtomicU64,
}

struct Peer {
    sock: TcpStream,
    rx: Arc<Rx>,
    stop: Arc<AtomicBool>,
    /// Per prefix: currently held (only filled for diagnosis).
    miss: Arc<Mutex<Vec<bool>>>,
}

fn connect(local: Ipv4Addr, dut: SocketAddr, asn: u32, v6: bool, hold: u16) -> std::io::Result<TcpStream> {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        match session(local, dut, asn, v6, hold, deadline) {
            // A neighbour that is not ready for us yet may accept and close.
            Err(e) if Instant::now() < deadline && matches!(e.kind(), std::io::ErrorKind::ConnectionReset | std::io::ErrorKind::UnexpectedEof) => std::thread::sleep(Duration::from_millis(200)),
            r => return r,
        }
    }
}

fn session(local: Ipv4Addr, dut: SocketAddr, asn: u32, v6: bool, hold: u16, deadline: Instant) -> std::io::Result<TcpStream> {
    use socket2::*;
    let s = loop {
        let s = Socket::new(Domain::IPV4, Type::STREAM, None)?;
        s.set_reuse_address(true)?;
        let _ = s.set_recv_buffer_size(4 << 20);
        s.bind(&SocketAddr::from((local, 0)).into())?;
        match s.connect(&dut.into()) {
            Ok(()) => break s,
            Err(e) if Instant::now() > deadline => return Err(e),
            Err(_) => std::thread::sleep(Duration::from_millis(200)),
        }
    };
    let mut s: TcpStream = s.into();
    s.set_nodelay(true)?;
    let mut fams = vec![Family::V4Unicast];
    if v6 {
        fams.push(Family::V6Unicast);
    }
    let o = Open { asn, hold, router_id: local.octets(), as4: true, families: fams, refresh: true, ..Default::default() };
    s.write_all(&o.encode())?;
    let read_msg = |s: &mut TcpStream| -> std::io::Result<Vec<u8>> {
        let mut h = vec![0; 19];
        s.read_exact(&mut h)?;
        let l = u16::from_be_bytes([h[16], h[17]]) as usize;
        h.resize(l, 0);
        s.read_exact(&mut h[19..])?;
        Ok(h)
    };
    let m = read_msg(&mut s)?;
    if m[18] != wire::MSG_OPEN {
        return Err(std::io::Error::other(format!("expected OPEN, got {:?}", &m[18..])));
    }
    s.write_all(&wire::keepalive())?;
    let m = read_msg(&mut s)?;
    if m[18] != wire::MSG_KEEPALIVE {
        return Err(std::io::Error::other(format!("expected KEEPALIVE, got {:?}", &m[18..])));
    }
    Ok(s)
}

type Index = HashMap<Key, u32>;

fn start_rx(sock: TcpStream, t0: Instant, index: Option<Arc<Index>>) -> Peer {
    let rx = Arc::new(Rx {
        announced: 0.into(), withdrawn: 0.into(), updates: 0.into(), bytes: 0.into(),
        last: 0.into(), first: u64::MAX.into(), unique: 0.into(), gap: 0.into(), heard: 0.into(), silence: 0.into(),
    });
    let stop = Arc::new(AtomicBool::new(false));
    let miss = Arc::new(Mutex::new(Vec::new()));
    let miss2 = miss.clone();
    let (r2, st2, mut s) = (rx.clone(), stop.clone(), sock.try_clone().unwrap());
    std::thread::spawn(move || {
        let mut buf = vec![0u8; 1 << 20];
        let mut n = 0;
        let mut seen = index.as_ref().map(|i| vec![false; i.len()]);
        loop {
            let k = match s.read(&mut buf[n..]) {
                Ok(0) | Err(_) => break,
                Ok(k) => k,
            };
            n += k;
            r2.bytes.fetch_add(k as u64, Relaxed);
            let mut o = 0;
            while n - o >= 19 {
                let l = u16::from_be_bytes([buf[o + 16], buf[o + 17]]) as usize;
                if n - o < l {
                    break;
                }
                let m = &buf[o..o + l];
                let now = t0.elapsed().as_micros() as u64;
                r2.silence.fetch_max(now - r2.heard.swap(now, Relaxed), Relaxed);
                if m[18] == wire::MSG_UPDATE {
                    let (mut a, mut w) = (0, 0);
                    count(m, |f, data, wd| {
                        nlri::parse(f, false, wd, data, |x| {
                            if wd { w += 1 } else { a += 1 }
                            if let (Some(seen), Some(ix)) = (&mut seen, &index) {
                                if let Some(i) = ix.get(&x.key) {
                                    let s = &mut seen[*i as usize];
                                    if *s == wd {
                                        *s = !wd;
                                        if wd { r2.unique.fetch_sub(1, Relaxed); } else { r2.unique.fetch_add(1, Relaxed); }
                                    }
                                }
                            }
                        });
                    });
                    r2.announced.fetch_add(a, Relaxed);
                    r2.withdrawn.fetch_add(w, Relaxed);
                    r2.updates.fetch_add(1, Relaxed);
                    if a + w > 0 {
                        r2.first.fetch_min(now, Relaxed);
                        r2.gap.fetch_max(now - r2.last.swap(now, Relaxed).min(now), Relaxed);
                    }
                } else if m[18] == wire::MSG_NOTIFICATION {
                    eprintln!("NOTIFICATION from DUT: {:?}", &m[19..]);
                }
                o += l;
            }
            if std::env::var_os("BENCH_MISSING").is_some() {
                *miss2.lock().unwrap() = seen.clone().unwrap_or_default();
            }
            buf.copy_within(o..n, 0);
            n -= o;
        }
        if !st2.load(Relaxed) {
            eprintln!("session closed by DUT");
        }
    });
    Peer { sock, rx, stop, miss }
}

/// Call `f(family, nlri bytes, withdraw)` for each NLRI field of an UPDATE.
fn count(m: &[u8], mut f: impl FnMut(Family, &[u8], bool)) -> Option<()> {
    let mut r = Rd(&m[19..]);
    let wl = r.u16()? as usize;
    f(Family::V4Unicast, r.take(wl)?, true);
    let al = r.u16()? as usize;
    let mut a = Rd(r.take(al)?);
    f(Family::V4Unicast, r.0, false);
    while !a.is_empty() {
        let fl = a.u8()?;
        let t = a.u8()?;
        let l = if fl & 0x10 != 0 { a.u16()? as usize } else { a.u8()? as usize };
        let mut v = Rd(a.take(l)?);
        if t == 14 || t == 15 {
            let fam = Family::from_afi_safi(v.u16()?, v.u8()?)?;
            if t == 14 {
                let n = v.u8()? as usize;
                v.take(n + 1)?;
            }
            f(fam, v.0, t == 15);
        }
    }
    Some(())
}

fn rss_kb(pid: u32) -> (u64, u64) {
    let s = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap_or_default();
    let g = |k: &str| s.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)?.parse().ok()).unwrap_or(0);
    (g("VmRSS:"), g("VmHWM:"))
}

fn cpu_s(pid: u32) -> f64 {
    let s = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap_or_default();
    let f: Vec<&str> = s.rsplit(')').next().unwrap_or("").split_whitespace().collect();
    let g = |i: usize| f.get(i).and_then(|x| x.parse::<f64>().ok()).unwrap_or(0.0);
    (g(11) + g(12)) / 100.0
}

/// Wait until no peer has received an UPDATE, and the DUT has been idle, for `quiet`.
fn settle(peers: &[&Peer], pid: u32, t0: Instant, quiet: f64, limit: f64) -> bool {
    let start = Instant::now();
    let mut idle_since = Instant::now();
    let mut prev = (0, cpu_s(pid));
    while start.elapsed().as_secs_f64() < limit {
        std::thread::sleep(Duration::from_millis(500));
        let l = peers.iter().map(|p| p.rx.last.load(Relaxed)).max().unwrap_or(0);
        let c = cpu_s(pid);
        if l != prev.0 || c - prev.1 > 0.05 {
            idle_since = Instant::now();
        }
        prev = (l, c);
        if idle_since.elapsed().as_secs_f64() >= quiet {
            return true;
        }
    }
    eprintln!("not settled after {limit}s at {:.1}", t0.elapsed().as_secs_f64());
    false
}

fn epoch() -> f64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_secs_f64()
}

/// Answers each line of standard input with one of JSON:
///
/// - `connect`: all neighbours, which announce nothing yet
/// - `announce`: all of them send their feeds
/// - `collector`: one more neighbour, which only receives
/// - `update N`: the first neighbour announces its first N routes with other attributes
/// - `close`: the first neighbour goes away
/// - `withdraw`: the others withdraw all their routes, one by one
/// - `quiet`: no KEEPALIVEs until the next order
/// - `stat`: when the last UPDATE with routes came (seconds since 1970, 0 for never),
///   and the number of routes that each neighbour holds
///
/// The answer to an order has the time when it began, that to `collector` the time when
/// the session was up.
fn control(dut: SocketAddr, ip: impl Fn(usize) -> Ipv4Addr, t4: &[(u32, u8)], index: Arc<Index>, feeds: Vec<Vec<u8>>, ranges: &[Range<usize>]) -> std::io::Result<()> {
    let (t0, e0) = (Instant::now(), epoch());
    // Each with its writer, which sends KEEPALIVEs after the first data: for FRR,
    // as in main.
    let trickle = Arc::new(AtomicBool::new(false));
    let up = std::cell::Cell::new(0.0);
    let start = |i: usize| -> std::io::Result<Option<(Peer, Sender<Vec<u8>>)>> {
        let sock = connect(ip(i), dut, 65001 + i as u32, false, 0)?;
        up.set(epoch());
        let p = start_rx(sock, t0, Some(index.clone()));
        let (tx, rx) = channel::<Vec<u8>>();
        let mut s = p.sock.try_clone()?;
        let trickle = trickle.clone();
        std::thread::spawn(move || {
            let mut fed = false;
            loop {
                let r = match rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(data) => { fed = true; s.write_all(&data) }
                    Err(RecvTimeoutError::Timeout) if fed && trickle.load(Relaxed) => s.write_all(&wire::keepalive()),
                    Err(RecvTimeoutError::Timeout) => Ok(()),
                    Err(_) => break,
                };
                if r.is_err() { break; }
            }
        });
        Ok(Some((p, tx)))
    };
    let mut peers: Vec<Option<(Peer, Sender<Vec<u8>>)>> = Vec::new();
    let mut feeds = Some(feeds);
    println!("{{\"ready\": {e0}}}");
    for l in std::io::stdin().lines() {
        let (l, mut now) = (l?, epoch());
        let (order, n) = l.split_once(' ').unwrap_or((&l, "0"));
        let mut data: Vec<Option<Vec<u8>>> = Vec::new();
        match order {
            "connect" => for i in 0..ranges.len() { peers.push(start(i)?) },
            "collector" => { let i = peers.len(); peers.push(start(i)?); now = up.get() }
            "announce" => data.extend(feeds.take().expect("once").into_iter().map(Some)),
            "update" => data.push(Some(feed(0, 65001, ip(0), t4, &[], 0..n.parse().expect("a number"), 1).0)),
            "close" => {
                let (p, _) = peers[0].take().expect("open");
                p.stop.store(true, Relaxed);
                p.sock.shutdown(std::net::Shutdown::Both)?;
            }
            "withdraw" => for (p, r) in peers.iter().zip(ranges) {
                let keys: Vec<Key> = r.clone().map(|i| { let (a, l) = t4[stride(i, t4.len())]; Key::V4(a.to_be_bytes(), l) }).collect();
                let mut out = Packed::default();
                update::build_withdraw(Family::V4Unicast, 4096, &keys, |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut out);
                data.push(p.is_some().then_some(out.data));
            },
            "stat" => {
                let last = peers.iter().flatten().map(|(p, _)| p.rx.last.load(Relaxed)).max().unwrap_or(0);
                let holds: Vec<u64> = peers.iter().flatten().map(|(p, _)| p.rx.unique.load(Relaxed)).collect();
                println!("{}", serde_json::json!({"last": if last == 0 { 0.0 } else { e0 + last as f64 / 1e6 }, "holds": holds}));
                continue;
            }
            "quiet" => {}
            _ => return Err(std::io::Error::other(format!("unknown order {l}"))),
        }
        trickle.store(order != "quiet", Relaxed);
        println!("{{\"at\": {}}}", if data.is_empty() { now } else { epoch() });
        for (p, d) in peers.iter().zip(data) {
            if let (Some((_, tx)), Some(d)) = (p, d) { let _ = tx.send(d); }
        }
    }
    Ok(())
}

fn main() -> std::io::Result<()> {
    let mut opt: HashMap<String, String> = HashMap::new();
    let mut it = std::env::args().skip(1);
    while let Some(k) = it.next() {
        opt.insert(k.trim_start_matches("--").to_string(), it.next().unwrap_or_default());
    }
    let get = |k: &str, d: &str| opt.get(k).cloned().unwrap_or_else(|| d.to_string());
    let num = |k: &str, d: usize| -> usize { get(k, &d.to_string()).parse().expect(k) };
    let n6 = num("routes6", 0);
    // IPv4 routes per neighbour. The largest feed is the whole table; smaller
    // feeds are different slices of the same table. With --disjoint, no two
    // neighbours have the same routes. "1000x20" are 20 neighbours.
    let sizes: Vec<usize> = get("feeds", "1000000,100000,100000,100000,100000")
        .split(',').flat_map(|x| { let (n, k) = x.split_once('x').unwrap_or((x, "1")); vec![n.parse().expect("feeds"); k.parse().expect("feeds")] }).collect();
    let disjoint = opt.contains_key("disjoint");
    let (n4, npeers) = (if disjoint { sizes.iter().sum() } else { *sizes.iter().max().unwrap() }, sizes.len());
    let mut at = 0;
    let ranges: Vec<Range<usize>> = sizes.iter().map(|&s| {
        if s == n4 { return 0..n4; }
        if at + s > n4 { at = 0; }
        at += s;
        at - s..at
    }).collect();
    let pid = num("pid", 0) as u32;
    let quiet = num("quiet", 5) as f64;
    let hold = num("hold", 0) as u16;
    let dut: SocketAddr = get("dut", "10.0.0.1:179").parse().expect("dut");
    let base: Ipv4Addr = get("local", "10.0.0.11").parse().expect("local");
    let ip = |i: usize| Ipv4Addr::from(u32::from(base) + i as u32);
    // The next hop, if it is not the neighbour itself.
    let via: Option<Ipv4Addr> = opt.get("nexthop").map(|x| x.parse().expect("nexthop"));

    let (t4, t6) = (table4(n4), table6(n6));
    let index: Arc<Index> = Arc::new(
        t4.iter().map(|(a, l)| Key::V4(a.to_be_bytes(), *l)).chain(t6.iter().map(|(a, l)| Key::V6(a.to_be_bytes(), *l)))
            .enumerate().map(|(i, k)| (k, i as u32)).collect(),
    );
    let feeds: Vec<(Vec<u8>, usize)> = std::thread::scope(|s| {
        let h: Vec<_> = ranges.iter().cloned().enumerate().map(|(i, r)| { let (t4, t6) = (&t4, &t6); s.spawn(move || feed(i, 65001 + i as u32, via.unwrap_or(ip(i)), t4, t6, r, 0)) }).collect();
        h.into_iter().map(|h| h.join().unwrap()).collect()
    });
    let total = n4 + n6;
    let npaths = sizes.iter().sum::<usize>() + n6 * npeers;
    eprintln!("table: {n4} IPv4 + {n6} IPv6 prefixes; feeds {sizes:?}, {npaths} paths; neighbour 1: {} attribute sets, {:.0} MB of UPDATEs",
        feeds[0].1, feeds[0].0.len() as f64 / 1e6);
    if opt.contains_key("control") {
        return control(dut, ip, &t4, index, feeds.into_iter().map(|f| f.0).collect(), &ranges);
    }
    let mut res = serde_json::Map::new();
    let mut put = |k: &str, v: f64| { println!("{k:<34} {v:.2}"); res.insert(k.into(), serde_json::json!(v)); };
    put("rss_idle_mb", rss_kb(pid).0 as f64 / 1024.0);

    // Phase 1: all neighbours announce the full table at the same time.
    let socks: Vec<TcpStream> = (0..npeers).map(|i| connect(ip(i), dut, 65001 + i as u32, n6 > 0, hold)).collect::<Result<_, _>>()?;
    std::thread::sleep(Duration::from_secs(1));
    let (t0, cpu0) = (Instant::now(), cpu_s(pid));
    let peers: Vec<Peer> = socks.into_iter().map(|s| start_rx(s, t0, Some(index.clone()))).collect();
    let sent = Arc::new(Mutex::new(0f64));
    let sequential = opt.contains_key("sequential");
    let all: Vec<&Peer> = peers.iter().collect();
    let wr: Vec<_> = peers.iter().zip(feeds).enumerate().map(|(i, (p, (f, _)))| {
        if sequential && i > 0 {
            // Next neighbour only once the previous feed has been digested.
            settle(&all, pid, t0, 1.0, 3600.0);
        }
        let (mut s, sent) = (p.sock.try_clone().unwrap(), sent.clone());
        std::thread::spawn(move || {
            if let Err(e) = s.write_all(&f) { eprintln!("send: {e}"); }
            let mut m = sent.lock().unwrap();
            *m = m.max(t0.elapsed().as_secs_f64());
            drop(m);
            // FRR 10.7.1 can leave the last ~1000 UPDATEs of a burst unread until
            // more data arrives, so keep a trickle of KEEPALIVEs going.
            std::thread::spawn(move || {
                while s.write_all(&wire::keepalive()).is_ok() {
                    std::thread::sleep(Duration::from_millis(200));
                }
            });
        })
    }).collect();
    for w in wr { let _ = w.join(); }
    settle(&all, pid, t0, quiet, 3600.0);
    let conv = all.iter().map(|p| p.rx.last.load(Relaxed)).max().unwrap() as f64 / 1e6;
    put("rx_all_accepted_s", *sent.lock().unwrap());
    put("converged_s", conv);
    put("rx_paths_per_s", npaths as f64 / conv);
    put("cpu_s", cpu_s(pid) - cpu0);
    let (r, h) = rss_kb(pid);
    put("rss_converged_mb", r as f64 / 1024.0);
    put("rss_peak_mb", h as f64 / 1024.0);
    put("rss_bytes_per_path", r as f64 * 1024.0 / npaths as f64);
    for (i, p) in peers.iter().enumerate() {
        eprintln!("  neighbour {}: got {} announcements, {} withdrawals in {} UPDATEs, holds {} of {total}", i + 1,
            p.rx.announced.load(Relaxed), p.rx.withdrawn.load(Relaxed), p.rx.updates.load(Relaxed), p.rx.unique.load(Relaxed));
    }

    if opt.contains_key("missing") {
        // Diagnose routes the DUT did not advertise: print the sender's attributes.
        let miss = all[1].miss.lock().unwrap().clone();
        let mut shown = 0;
        let f = feed(0, 65001, ip(0), &t4, &t6, 0..n4, 0).0;
        let mut o = 0;
        while o < f.len() && shown < 12 {
            let l = u16::from_be_bytes([f[o + 16], f[o + 17]]) as usize;
            let mut b = update::Batch::default();
            let ctx = wire::attr::ParseCtx { as4: true, ebgp: true, ..Default::default() };
            update::parse(&f[o..o + l], &ctx, &[Family::V4Unicast], &[], &mut b).unwrap();
            for r in &b.runs {
                if let update::Run::Announce(_, a, r) = r {
                    let k = &b.nlri[r.start as usize].key;
                    if !miss[index[k] as usize] {
                        shown += 1;
                        eprintln!("  missing {} path {} comm [{}] med {}", k.as_ref().display(Family::V4Unicast), aspath::to_string(&a.as_path), wire::attr::comm_string(a), a.med);
                    }
                }
            }
            o += l;
        }
    }
    if let Some(cmd) = opt.get("replace") {
        // Another daemon goes on in the place of this one. A neighbour changes a route all the
        // time, and another one sees when the changes arrive.
        let mut tx = connect(ip(npeers), dut, 65001 + npeers as u32, n6 > 0, hold)?;
        let rx = start_rx(connect(ip(npeers + 1), dut, 65002 + npeers as u32, n6 > 0, hold)?, t0, None);
        // One that does not read would make the DUT wait.
        let reads = start_rx(tx.try_clone()?, t0, None);
        settle(&[&rx, &reads], pid, t0, quiet, 1800.0);
        let heard = || all.iter().map(|p| p.rx.announced.load(Relaxed) + p.rx.withdrawn.load(Relaxed)).collect::<Vec<_>>();
        let (mut n, mut before) = (0u32, vec![]);
        for (what, time) in [("", 1), ("gap_before_ms", 5), ("gap_replaced_ms", 20), ("gap_after_ms", 5)] {
            if what == "gap_replaced_ms" {
                before = heard();
                std::process::Command::new("sh").args(["-c", cmd]).spawn()?;
            }
            let start = Instant::now();
            rx.rx.gap.store(0, Relaxed);
            while start.elapsed().as_secs() < time {
                n += 1;
                let a = Attrs { nexthop: ip(npeers).into(), as_path: aspath::from_seq(&[65001 + npeers as u32, 1 + n % 60_000]), flags: F_NEXTHOP, ..Default::default() };
                let mut o = Packed::default();
                update::build_announce(&a, Family::V4Unicast, EncodeCtx { as4: true, ibgp: false }, 4096, false, &[Key::V4([10, 0, 0, 0], 8)],
                    |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut o);
                tx.write_all(&o.data)?;
                std::thread::sleep(Duration::from_millis(2));
            }
            if !what.is_empty() {
                put(what, rx.rx.gap.load(Relaxed) as f64 / 1e3);
            }
        }
        let more = heard().iter().zip(before).map(|(a, b)| a - b).max().unwrap_or(0);
        eprintln!("  {n} changes; since the other one started at most {more} routes for a neighbour");
        [rx, reads].iter().for_each(|p| p.stop.store(true, Relaxed));
    }
    if let Some(h) = opt.get("hook") {
        // Something is done to the DUT that neighbours are not to notice.
        let updates = || all.iter().map(|p| p.rx.updates.load(Relaxed)).sum::<u64>();
        let before = updates();
        all.iter().for_each(|p| p.rx.silence.store(0, Relaxed));
        let _ = std::process::Command::new("sh").args(["-c", h]).status();
        std::thread::sleep(Duration::from_secs(1));
        put("hook_updates", (updates() - before) as f64);
        let now = t0.elapsed().as_micros() as u64;
        put("hook_silence_s", all.iter().map(|p| p.rx.silence.load(Relaxed).max(now - p.rx.heard.load(Relaxed))).max().unwrap_or(0) as f64 / 1e6);
    }
    if opt.contains_key("load-only") {
        for p in &peers { p.stop.store(true, Relaxed); }
        if let Some(f) = opt.get("json") {
            std::fs::write(f, serde_json::to_string_pretty(&serde_json::Value::Object(res)).unwrap())?;
        }
        return Ok(());
    }

    // Phase 2: a new receive-only neighbour gets the full table.
    let (t1, c1) = (Instant::now(), cpu_s(pid));
    let col = start_rx(connect(ip(npeers), dut, 65001 + npeers as u32, n6 > 0, hold)?, t1, Some(index.clone()));
    settle(&[&col], pid, t1, quiet, 1800.0);
    let (f, l) = (col.rx.first.load(Relaxed) as f64 / 1e6, col.rx.last.load(Relaxed) as f64 / 1e6);
    eprintln!("  collector holds {} of {total} in {} UPDATEs", col.rx.unique.load(Relaxed), col.rx.updates.load(Relaxed));
    put("tx_full_table_s", l - f);
    put("tx_since_connect_s", l);
    put("tx_prefixes_per_s", col.rx.unique.load(Relaxed) as f64 / l);
    put("tx_cpu_s", cpu_s(pid) - c1);
    put("rss_after_tx_mb", rss_kb(pid).0 as f64 / 1024.0);

    // Phase 3: one neighbour goes away; the collector sees the reconvergence.
    let t2_us = t1.elapsed().as_micros() as u64;
    peers[0].stop.store(true, Relaxed);
    let c2 = cpu_s(pid);
    let _ = peers[0].sock.shutdown(std::net::Shutdown::Both);
    settle(&[&col], pid, t1, quiet, 1800.0);
    put("neighbour_loss_s", col.rx.last.load(Relaxed).saturating_sub(t2_us) as f64 / 1e6);
    put("neighbour_loss_cpu_s", cpu_s(pid) - c2);
    eprintln!("  collector still holds {} of {total}", col.rx.unique.load(Relaxed));
    put("rss_after_loss_mb", rss_kb(pid).0 as f64 / 1024.0);
    for p in peers.iter().chain([&col]) { p.stop.store(true, Relaxed); }
    if let Some(f) = opt.get("json") {
        std::fs::write(f, serde_json::to_string_pretty(&serde_json::Value::Object(res)).unwrap())?;
    }
    Ok(())
}
