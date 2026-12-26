//! A new process takes over the sessions of the old one, over real sockets. The neighbor is
//! another router of ours, and somebody looks at what it gets.

use bfd::frames::{parse_echo, parse_frame, ECHO_PORT};
use bfd::packet::{Packet, FINAL, POLL};
use bfd_api::*;
use proto_rt::Sock;
use rib_api::VrfId;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver};
use std::sync::Arc;
use std::thread::{sleep, JoinHandle};
use std::time::{Duration, Instant};
use testnet::*;
use SessionState::{Down, Up};

const BFD: &dyn module_api::Module = &bfd::MODULE;

fn ms(n: u64) -> Duration {
    Duration::from_millis(n)
}

type Events = Receiver<BfdEvent>;

fn client(h: &Host, name: &str) -> (Box<dyn BfdClient>, Events) {
    let (tx, rx) = channel();
    let sink = Box::new(move |e| tx.send(e).unwrap_or(()));
    (h.inside(|| h.services.get::<dyn Bfd>().unwrap().connect(name, sink).unwrap()), rx)
}

fn next(rx: &Events) -> (SessionState, SessionState) {
    let e = rx.recv_timeout(Duration::from_secs(8)).expect("no BFD event");
    (e.previous, e.state)
}

/// Counters of all sessions: their downs, ups and packets that were refused.
fn counters(h: &Host) -> BTreeMap<u64, [u64; 4]> {
    let v: Value = serde_json::from_str(&h.show("show bfd peers counters json")).unwrap();
    let n = |v: &Value, k: &str| v[k].as_u64().unwrap();
    v.as_array().unwrap().iter().map(|v| (n(v, "id"), ["session-down", "session-up", "controlPacketBadInput", "tx-fail-packet"].map(|k| n(v, k)))).collect()
}

fn all_up(h: &Host, n: usize) -> bool {
    h.show("show bfd peers").matches("Status: up").count() == n
}

/// What arrives in a namespace: when, and the packet.
struct Sniffer {
    stop: Arc<AtomicBool>,
    t: JoinHandle<Vec<Seen>>,
}

struct Seen {
    at: Instant,
    /// Discriminator, and whether it is an echo packet. Those of the other side are left out.
    who: (u32, bool),
    /// The sequence number, if there is one.
    seq: Option<u32>,
    p: Option<Packet>,
}

impl Sniffer {
    fn new(ns: &Ns, ifs: &[&str], from: &[u8]) -> Sniffer {
        let ifs: Vec<u32> = ifs.iter().map(|i| ns.ifindex(i)).collect();
        let socks: Vec<Sock> = ns.run(move || ifs.iter().flat_map(|i| [0x0800, 0x86dd].map(|p| Sock::packet(p, *i).unwrap())).collect());
        let stop = Arc::new(AtomicBool::new(false));
        let (s, from) = (stop.clone(), from.to_vec());
        let t = std::thread::spawn(move || {
            let (mut all, mut buf) = (vec![], [0; 1600]);
            while !s.load(Ordering::Acquire) {
                for s in &socks {
                    while let Ok(Some(n)) = s.read(&mut buf) {
                        let at = Instant::now();
                        let Some(f) = parse_frame(&buf[..n]) else { continue };
                        // The last byte of an address says whose it is.
                        let last = match f.src {
                            std::net::IpAddr::V4(a) => a.octets()[3],
                            std::net::IpAddr::V6(a) => a.octets()[15],
                        };
                        if !from.contains(&last) {
                            continue;
                        }
                        if let Some((d, _)) = parse_echo(f.data).filter(|_| f.dst_port == ECHO_PORT) {
                            all.push(Seen { at, who: (d, true), seq: None, p: None });
                        } else if let Ok((p, _, b)) = Packet::parse(f.data) {
                            let seq = b.get(28..32).map(|b| u32::from_be_bytes(b.try_into().unwrap()));
                            all.push(Seen { at, who: (p.my_discr, false), seq, p: Some(p) });
                        }
                    }
                }
                sleep(Duration::from_micros(200));
            }
            all
        });
        Sniffer { stop, t }
    }

    /// Nothing in it may tell that somebody else sends now. Returns when each has sent.
    fn end(self) -> BTreeMap<(u32, bool), Vec<Instant>> {
        self.stop.store(true, Ordering::Release);
        let (mut last, mut times) = (BTreeMap::<_, Seen>::new(), BTreeMap::<_, Vec<_>>::new());
        for s in self.t.join().unwrap() {
            if let Some(p) = &s.p {
                assert_eq!((p.state, p.flags & (POLL | FINAL)), (Up, 0), "{p:?}");
            }
            if let Some(l) = last.get(&s.who) {
                if let (Some(a), Some(b)) = (l.seq, s.seq) {
                    // The limit for a multiplier of 3.
                    assert!((1..=9).contains(&b.wrapping_sub(a)), "{a} {b}");
                }
                if let (Some(a), Some(b)) = (&l.p, &s.p) {
                    assert_eq!(a, b);
                }
            }
            times.entry(s.who).or_default().push(s.at);
            last.insert(s.who, s);
        }
        times
    }
}

/// The longest silence of anybody.
fn silence(times: &BTreeMap<(u32, bool), Vec<Instant>>) -> Duration {
    times.values().flat_map(|t| t.windows(2).map(|w| w[1] - w[0])).max().unwrap()
}

const FAST: &str = "  receive-interval 50\n  transmit-interval 50\n";

/// Several kinds of sessions to the router whose addresses end with `x`.
fn sessions(me: u8, x: u8) -> String {
    format!(
        "key chain k
 key 1
  key-string s3cret
  cryptographic-algorithm hmac-sha-1
bfd
 peer 10.0.0.{x} interface eth0
{FAST} peer 10.0.9.{x} multihop local-address 10.0.9.{me}
{FAST} peer 10.0.1.{x} interface eth1
  authentication key-chain k
  authentication algorithm meticulous
{FAST} peer 10.0.2.{x} interface eth2
  echo-mode
  echo-interval 50
"
    )
}

/// Every kind of session, both routers replaced several times: no session goes down, no packet is
/// refused, clients find what they had.
#[test]
fn nobody_notices() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    for i in 0..4 {
        link((&a, &format!("eth{i}"), &format!("10.0.{i}.1/24")), (&b, &format!("eth{i}"), &format!("10.0.{i}.2/24")));
    }
    a.ip("addr add 10.0.9.1/32 dev lo");
    b.ip("addr add 10.0.9.2/32 dev lo");
    a.ip("route add 10.0.9.2/32 via 10.0.0.2");
    b.ip("route add 10.0.9.1/32 via 10.0.0.1");
    let ha = Host::start(&a, &[BFD], &sessions(1, 2));
    let hb = Host::start(&b, &[BFD], &(sessions(2, 1) + &format!(" peer 10.0.3.1 interface eth3\n{FAST}")));
    // One that only a client wants.
    let key = SessionKey::single_hop("10.0.3.2".parse().unwrap(), a.ifindex("eth3"), VrfId::DEFAULT);
    let params = SessionParams::default().intervals(3, 50, 50);
    let (mut c, mut rx) = client(&ha, "ospf");
    c.register(key, params.clone()).unwrap();
    eventually("up", 10, || all_up(&ha, 5) && all_up(&hb, 5));
    eventually("echo", 10, || [&ha, &hb].iter().all(|h| h.show("show bfd peers").contains("RTT")));
    // Until all have agreed on their intervals.
    sleep(Duration::from_secs(3));
    let before = (counters(&ha), counters(&hb));
    while rx.try_recv().is_ok() {}

    let seen = Sniffer::new(&b, &["eth0", "eth1", "eth2", "eth3"], &[1]);
    for i in 0..8 {
        // Not always at the same moment.
        sleep(ms(100 + 13 * i));
        // Some take longer than the detection time.
        let r = ha.try_replace(BFD, || {
            sleep(ms(100 * (i % 3)));
            Ok(())
        });
        r.unwrap();
        assert_eq!(c.register(key, params.clone()), Err(BfdClosed));
        (c, rx) = client(&ha, "ospf");
        c.register(key, params.clone()).unwrap();
        assert_eq!(next(&rx), (Up, Up));
        if i % 4 == 3 {
            hb.replace(BFD);
        }
    }
    sleep(ms(300));
    let mut times = seen.end();
    // All of them, and the echo packets of one, whose others are slow.
    assert_eq!(times.len(), 6);
    times.retain(|_, t| t.len() > 20);
    assert_eq!(times.len(), 5);
    eprintln!("longest silence: {:?}", silence(&times));
    // The same sessions, and nothing has happened to them.
    assert_eq!((counters(&ha), counters(&hb)), before);
    assert!(rx.try_recv().is_err());
    // It works as before.
    b.sh("ip addr del 10.0.3.2/24 dev eth3");
    assert_eq!(next(&rx), (Up, Down));
    drop(c);
    eventually("no session without the client", 5, || !ha.show("show bfd peers").contains("10.0.3.2"));
}

/// The shortest intervals there are, 10 ms. With them it can also fail without a hand-over, if the
/// machine has other things to do.
#[test]
fn quick_ones() {
    if !available() {
        return;
    }
    const N: usize = 20;
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", ""), (&b, "eth0", ""));
    for (n, x) in [(&a, 1), (&b, 2)] {
        n.sh(&(0..N).map(|i| format!("ip addr add 10.0.{i}.{x}/24 dev eth0\n")).collect::<String>());
    }
    let conf = |me: u8, x: u8| {
        let peer = |i| format!(" peer 10.0.{i}.{x} local-address 10.0.{i}.{me} interface eth0\n  receive-interval 10\n  transmit-interval 10\n");
        "bfd\n".to_string() + &(0..N).map(peer).collect::<String>()
    };
    let (ha, hb) = (Host::start(&a, &[BFD], &conf(1, 2)), Host::start(&b, &[BFD], &conf(2, 1)));
    eventually("up", 20, || all_up(&ha, N) && all_up(&hb, N));
    sleep(Duration::from_secs(3));
    let (mut noticed, mut busy) = (0, 0);
    for i in 0..10 {
        let before = (counters(&ha), counters(&hb));
        sleep(ms(200 + i));
        if (counters(&ha), counters(&hb)) != before {
            // Without any hand-over.
            busy += 1;
            eventually("up again", 20, || all_up(&ha, N) && all_up(&hb, N));
            sleep(Duration::from_secs(1));
        }
        let before = (counters(&ha), counters(&hb));
        let seen = Sniffer::new(&b, &["eth0"], &[1]);
        sleep(ms(20));
        let mut end = Instant::now();
        ha.try_replace(BFD, || {
            sleep(ms(20));
            end = Instant::now();
            Ok(())
        })
        .unwrap();
        sleep(ms(50));
        if (counters(&ha), counters(&hb)) != before {
            noticed += 1;
            seen.stop.store(true, Ordering::Release);
            eventually("up again", 20, || all_up(&ha, N) && all_up(&hb, N));
            sleep(Duration::from_secs(3));
            continue;
        }
        let times = seen.end();
        assert_eq!(times.len(), N);
        let mut first: Vec<_> = times.values().map(|t| *t.iter().find(|t| **t > end).unwrap() - end).collect();
        first.sort_unstable();
        eprintln!("the new one sends after {:?} to {:?}; longest silence {:?}", first[0], first[N - 1], silence(&times));
    }
    assert!(noticed <= 3 || busy > 0 || slow(), "{noticed} of 10");
}

/// The new process fails when both have everything, after longer than the detection time.
#[test]
fn the_new_one_fails() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let ha = Host::start(&a, &[BFD], &format!("bfd\n peer 10.0.0.2 interface eth0\n{FAST}"));
    let hb = Host::start(&b, &[BFD], &format!("bfd\n peer 10.0.0.1 interface eth0\n{FAST}"));
    let key = SessionKey::single_hop("10.0.0.2".parse().unwrap(), a.ifindex("eth0"), VrfId::DEFAULT);
    let (c, rx) = client(&ha, "ospf");
    c.register(key, SessionParams::default()).unwrap();
    eventually("up", 10, || all_up(&ha, 1) && all_up(&hb, 1));
    sleep(Duration::from_secs(3));
    while rx.try_recv().is_ok() {}
    let before = (counters(&ha), counters(&hb));
    let seen = Sniffer::new(&b, &["eth0"], &[1]);
    for _ in 0..3 {
        let e = ha.try_replace(BFD, || {
            sleep(ms(400));
            Err("no".into())
        });
        assert_eq!(e, Err("no".into()));
        sleep(ms(200));
    }
    eprintln!("longest silence: {:?}", silence(&seen.end()));
    assert_eq!((counters(&ha), counters(&hb)), before);
    // The client is where it was, and hears of what happens.
    assert!(rx.try_recv().is_err());
    c.register(key, SessionParams::default()).unwrap();
    b.sh("ip addr del 10.0.0.2/24 dev eth0");
    assert_eq!(next(&rx), (Up, Down));
}

/// The neighbor dies while one process takes over from the other. Clients hear of it, whether
/// they are back by then or not.
#[test]
fn failures_meanwhile() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let ha = Host::start(&a, &[BFD], "");
    let _hb = Host::start(&b, &[BFD], &format!("bfd\n peer 10.0.0.1 interface eth0\n{FAST}"));
    let key = SessionKey::single_hop("10.0.0.2".parse().unwrap(), a.ifindex("eth0"), VrfId::DEFAULT);
    let params = SessionParams::default().intervals(3, 50, 50);
    let old: Vec<_> = ["ospf", "bgp"].map(|n| client(&ha, n)).into();
    old.iter().for_each(|c| c.0.register(key, params.clone()).unwrap());
    eventually("up", 10, || all_up(&ha, 1));
    sleep(Duration::from_secs(3));
    let cut = || {
        b.sh("ip addr del 10.0.0.2/24 dev eth0");
        sleep(ms(200));
        Ok(())
    };
    ha.try_replace(BFD, cut).unwrap();
    let t = Instant::now();
    let (one, rx) = client(&ha, "ospf");
    one.register(key, params.clone()).unwrap();
    // It is not taken for dead only because nobody has listened.
    let first = next(&rx);
    if first == (Up, Up) {
        assert_eq!(next(&rx), (Up, Down));
    } else {
        assert_eq!(first, (Up, Down));
    }
    assert!(t.elapsed() < ms(if slow() { 2000 } else { 500 }), "{:?}", t.elapsed());
    let (two, rx) = client(&ha, "bgp");
    two.register(key, params).unwrap();
    assert_eq!(next(&rx), (Up, Down));
}

/// Clients in other processes: they are sent away before the old one ends, which must not wait
/// for any of them, and find the next one at the same place.
#[test]
fn clients_in_other_processes() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let ha = Host::start(&a, &[BFD], "");
    let hb = Host::start(&b, &[BFD], &format!("bfd\n peer 10.0.0.1 interface eth0\n{FAST}"));
    let key = SessionKey::single_hop("10.0.0.2".parse().unwrap(), a.ifindex("eth0"), VrfId::DEFAULT);
    let params = SessionParams::default().intervals(3, 50, 50);
    let path = std::env::temp_dir().join(format!("bfd-clients-{}", std::process::id()));
    let listener = std::os::unix::net::UnixListener::bind(&path).unwrap();
    let serve = || ipc::serve(listener.try_clone().unwrap(), ha.services.get::<dyn Bfd>().unwrap(), Arc::new(|| {})).unwrap();
    let connect = || {
        let (tx, rx) = channel();
        let c = ipc::connect(&path, "ospf", Box::new(move |e| tx.send(e).unwrap_or(()))).unwrap();
        c.register(key, params.clone()).unwrap();
        (c, rx)
    };
    let mut server = Some(ha.inside(serve));
    let (mut c, mut rx) = connect();
    eventually("up", 10, || all_up(&ha, 1) && all_up(&hb, 1));
    sleep(Duration::from_secs(3));
    let before = (counters(&ha), counters(&hb));
    rib_api::wire::successor_follows();
    for i in 0..5 {
        let mut took = Duration::ZERO;
        let ends = || {
            let t = Instant::now();
            drop(server.take());
            took = t.elapsed();
            Ok(())
        };
        ha.try_replace(BFD, ends).unwrap();
        eprintln!("clients sent away in {took:?}");
        assert!(took < ms(if slow() { 1000 } else { 300 }), "{took:?}");
        while c.register(key, params.clone()).is_ok() {
            sleep(ms(1));
        }
        drop(c);
        // Up, or for the first one what led to that.
        assert!(rx.try_iter().last().is_none_or(|e| e.state == Up), "{i}");
        server = Some(ha.inside(serve));
        (c, rx) = connect();
        assert_eq!(next(&rx), (Up, Up));
    }
    assert_eq!((counters(&ha), counters(&hb)), before);
    b.sh("ip addr del 10.0.0.2/24 dev eth0");
    assert_eq!(next(&rx), (Up, Down));
    std::fs::remove_file(&path).unwrap();
}

/// Sessions with IPv6, in a VRF, and Seamless BFD at both ends.
#[test]
fn ipv6_vrf_and_seamless() {
    if !available()
        || !has_ipv6()
        || !have("VRF", sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_ok())
    {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "2001:db8::1/64"), (&b, "eth0", "2001:db8::2/64"));
    link((&a, "eth1", ""), (&b, "eth1", ""));
    for (n, x) in [(&a, 1), (&b, 2)] {
        n.ip("link add RED type vrf table 10");
        n.ip("link set RED up");
        n.ip("link set eth1 master RED");
        n.ip(&format!("addr add 10.0.0.{x}/24 dev eth1"));
        n.ip(&format!("addr add fe80::{x}/64 dev eth1 nodad"));
    }
    let conf = |me: u8, x: u8| {
        format!(
            "bfd
 peer 2001:db8::{x} interface eth0
  echo-mode
  echo-interval 50
{FAST} peer 10.0.0.{x} vrf RED
{FAST} peer fe80::{x} local-address fe80::{me} vrf RED interface eth1
{FAST} peer 2001:db8::{x} bfd-mode sbfd-init bfd-name there multihop local-address 2001:db8::{me} remote-discr 45{x}
{FAST} exit
 sbfd reflector source-address 2001:db8::{me} discriminator 45{me}
"
        )
    };
    let (ha, hb) = (Host::start(&a, &[BFD], &conf(1, 2)), Host::start(&b, &[BFD], &conf(2, 1)));
    eventually("up", 20, || all_up(&ha, 4) && all_up(&hb, 4));
    eventually("echo", 10, || [&ha, &hb].iter().all(|h| h.show("show bfd peers").contains("RTT")));
    sleep(Duration::from_secs(3));
    let before = (counters(&ha), counters(&hb));
    let seen = Sniffer::new(&b, &["eth0", "eth1"], &[1]);
    for i in 0..5 {
        sleep(ms(100 + 13 * i));
        // The reflector works for the other one even then.
        ha.try_replace(BFD, || {
            sleep(ms(100 * (i % 3)));
            Ok(())
        })
        .unwrap();
    }
    hb.replace(BFD);
    sleep(ms(300));
    // The echo packets too, but not those of the kernel's.
    assert!(seen.end().len() >= 5);
    assert_eq!((counters(&ha), counters(&hb)), before);
}
