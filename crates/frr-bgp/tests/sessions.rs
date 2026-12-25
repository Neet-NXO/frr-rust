//! Sessions over real TCP on loopback addresses: daemon against daemon, and
//! daemon against a hand-driven neighbour.

use frr_bgp::engine::{Engine, Event};
use frr_bgp::session::{supervise, Options};
use frr_bgp::wire::{self, nlri::Family, open::Open, Notification};
use std::io::{Read, Write};
use std::net::{IpAddr, SocketAddr, TcpListener, TcpStream};
use std::time::{Duration, Instant};

struct Daemon {
    tx: crossbeam_channel::Sender<Event>,
    thread: Option<std::thread::JoinHandle<()>>,
    rt: Option<tokio::runtime::Runtime>,
    sessions: Option<tokio::task::JoinHandle<()>>,
}

impl Daemon {
    fn start(addr: &str, port: u16, conf: &str) -> Daemon {
        let (mut e, h) = Engine::new(None);
        let w = e.configure(conf).unwrap();
        assert!(w.is_empty(), "{w:?}");
        let rt = tokio::runtime::Builder::new_multi_thread().worker_threads(2).enable_all().build().unwrap();
        let sessions = rt.spawn(supervise(h.ctl, h.tx.clone(), Options { port, listen: vec![addr.parse().unwrap()] }));
        let thread = std::thread::spawn(move || e.run());
        Daemon { tx: h.tx, thread: Some(thread), rt: Some(rt), sessions: Some(sessions) }
    }
    fn cmd(&self, c: &str) -> String {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.tx.send(Event::Command { line: c.into(), from: None, reply }).unwrap();
        rx.recv_timeout(Duration::from_secs(20)).unwrap().text
    }
    fn conf(&self, c: &str) {
        assert_eq!(self.cmd(&format!("configure\n{c}")), "");
    }
    #[track_caller]
    fn wait(&self, c: &str, want: &str) -> String {
        let t = Instant::now();
        // In a machine without hardware support everything takes longer, see tools/vmroot.sh.
        let limit = Duration::from_secs(if std::env::var_os("FRR_TEST_SLOW").is_some_and(|v| !v.is_empty()) { 150 } else { 15 });
        loop {
            let o = self.cmd(c);
            if o.contains(want) {
                return o;
            }
            assert!(t.elapsed() < limit, "no '{want}' in '{c}':\n{o}");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

impl Drop for Daemon {
    fn drop(&mut self) {
        let _ = self.tx.send(Event::Stop { back: true });
        let _ = self.thread.take().unwrap().join();
        let rt = self.rt.take().unwrap();
        let _ = rt.block_on(self.sessions.take().unwrap());
        rt.shutdown_background();
    }
}

/// A free TCP port on all loopback addresses used here.
fn port() -> u16 {
    static NEXT: std::sync::atomic::AtomicU16 = std::sync::atomic::AtomicU16::new(20000);
    loop {
        let p = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        if TcpListener::bind(("0.0.0.0", p)).is_ok() {
            return p;
        }
    }
}

const BASE: &str = " no bgp ebgp-requires-policy\n bgp allow-martian-nexthop\n timers bgp 1 3\n";

fn side(me: u8, other: u8, port: u16, asn: u32, more: &str) -> String {
    format!("router bgp {asn}\n bgp router-id 127.0.0.{me}\n{BASE} neighbor 127.0.0.{other} remote-as {}\n neighbor 127.0.0.{other} port {port}\n neighbor 127.0.0.{other} update-source 127.0.0.{me}\n neighbor 127.0.0.{other} timers connect 1\n{more}",
        if asn == 65001 { 65002 } else { 65001 })
}

/// Two daemons, 127.0.0.<a> (AS 65001) and 127.0.0.<b> (AS 65002).
fn pair(a: u8, b: u8, ma: &str, mb: &str) -> (Daemon, Daemon) {
    let p = port();
    (Daemon::start(&format!("127.0.0.{a}"), p, &side(a, b, p, 65001, ma)), Daemon::start(&format!("127.0.0.{b}"), p, &side(b, a, p, 65002, mb)))
}

#[test]
fn two_daemons_exchange_routes() {
    let (a, b) = pair(11, 12, " address-family ipv4 unicast\n network 10.1.0.0/16\n", " address-family ipv4 unicast\n network 10.2.0.0/16\n");
    a.wait("show bgp", "10.2.0.0/16");
    b.wait("show bgp 10.1.0.0/16", "127.0.0.11 from 127.0.0.11");
    // Both connect at the same time; exactly one session must survive.
    std::thread::sleep(Duration::from_millis(4500));
    let o = a.cmd("show bgp neighbors");
    assert!(o.contains("Connections established 1; dropped 0"), "keepalives hold the session: {o}");
    assert!(o.contains("Extended Message: advertised and received"));
    a.conf("router bgp 65001\n address-family ipv4 unicast\n no network 10.1.0.0/16");
    b.wait("show bgp", "Displayed 1 routes");
    a.cmd("clear bgp *");
    b.wait("show bgp neighbors", "Cease/Administrative Reset");
    b.wait("show bgp neighbors", "Established");
    b.wait("show bgp", "Displayed 1 routes");
}

#[test]
fn graceful_restart_between_daemons() {
    let p = port();
    let gr = " bgp graceful-restart\n bgp graceful-restart preserve-fw-state\n bgp graceful-restart restart-time 20\n address-family ipv4 unicast\n network 10.1.0.0/16\n";
    let ca = side(13, 14, p, 65001, gr);
    let a = Daemon::start("127.0.0.13", p, &ca);
    let b = Daemon::start("127.0.0.14", p, &side(14, 13, p, 65002, ""));
    b.wait("show bgp", "10.1.0.0/16");
    // Process death without a NOTIFICATION.
    drop(a);
    b.wait("show bgp", "S>");
    let a = Daemon::start("127.0.0.13", p, &ca);
    b.wait("show bgp neighbors", "End-of-RIB received: Yes");
    let o = b.wait("show bgp", "*>  10.1.0.0/16");
    assert!(!o.contains("S>"));
    drop(a);
}

#[test]
fn md5_and_ttl_security() {
    let extra = |o: u8| format!(" neighbor 127.0.0.{o} password secret\n neighbor 127.0.0.{o} ttl-security hops 1\n");
    let (a, b) = pair(15, 16, &extra(16), &extra(15));
    // Not every kernel has TCP MD5; then no session must come up without it.
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
    let has_md5 = {
        let mut buf = [0u8; 216];
        buf[..2].copy_from_slice(&(libc::AF_INET as u16).to_ne_bytes());
        buf[4..8].copy_from_slice(&[127, 0, 0, 1]);
        buf[130..132].copy_from_slice(&1u16.to_ne_bytes());
        buf[136] = b'x';
        sys::setopt(&s, libc::IPPROTO_TCP, libc::TCP_MD5SIG, &buf).is_ok()
    };
    if !has_md5 {
        eprintln!("kernel without TCP MD5: only checking that the session stays down");
        std::thread::sleep(Duration::from_secs(2));
        assert!(!a.cmd("show bgp summary").contains("Established") && a.cmd("show bgp neighbors").contains("never"));
        return;
    }
    a.wait("show bgp neighbors", "= Established");
    b.conf(&format!("router bgp 65002\n neighbor 127.0.0.15 password other"));
    std::thread::sleep(Duration::from_secs(2));
    assert!(!b.cmd("show bgp neighbors").contains("= Established"));
}

/// A neighbour driven by the test; the daemon under test is passive.
struct Manual {
    s: TcpStream,
}

impl Manual {
    fn connect(from: u8, to: u8, port: u16) -> Manual {
        let t = Instant::now();
        loop {
            let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap();
            s.set_reuse_address(true).unwrap();
            s.bind(&SocketAddr::from(([127, 0, 0, from], 0)).into()).unwrap();
            if s.connect(&SocketAddr::from(([127, 0, 0, to], port)).into()).is_ok() {
                let s: TcpStream = s.into();
                s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
                return Manual { s };
            }
            assert!(t.elapsed() < Duration::from_secs(10), "cannot connect");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    fn msg(&mut self) -> Option<Vec<u8>> {
        let mut h = vec![0; 19];
        self.s.read_exact(&mut h).ok()?;
        h.resize(u16::from_be_bytes([h[16], h[17]]) as usize, 0);
        self.s.read_exact(&mut h[19..]).ok()?;
        Some(h)
    }
    /// Next NOTIFICATION as (code, subcode).
    fn notification(&mut self) -> Option<(u8, u8)> {
        while let Some(m) = self.msg() {
            if m[18] == wire::MSG_NOTIFICATION {
                return Some((m[19], m[20]));
            }
        }
        None
    }
    fn open(from: u8) -> Open {
        Open { asn: 65001, hold: 3, router_id: [127, 0, 0, from], as4: true, refresh: true, families: vec![Family::V4Unicast], ..Default::default() }
    }
    fn establish(&mut self, o: &Open) {
        self.s.write_all(&o.encode()).unwrap();
        assert_eq!(self.msg().unwrap()[18], wire::MSG_OPEN);
        self.s.write_all(&wire::keepalive()).unwrap();
        assert_eq!(self.msg().unwrap()[18], wire::MSG_KEEPALIVE);
    }
}

fn passive(me: u8, other: u8, more: &str) -> (Daemon, u16) {
    let p = port();
    (Daemon::start(&format!("127.0.0.{me}"), p, &side(me, other, p, 65002, &format!(" neighbor 127.0.0.{other} passive\n{more}"))), p)
}

#[test]
fn open_errors_are_reported() {
    let (d, p) = passive(22, 21, " neighbor 127.0.0.21 local-role provider strict-mode\n");
    use wire::open::Role;
    let good = Open { role: Some(Role::Customer), ..Manual::open(21) };
    for (o, want) in [
        (Open { asn: 65009, ..good.clone() }, (2, 2)),
        (Open { hold: 2, ..good.clone() }, (2, 6)),
        (Open { router_id: [0; 4], ..good.clone() }, (2, 3)),
        (Open { role: Some(Role::Peer), ..good.clone() }, (2, 11)),
        (Open { role: None, ..good.clone() }, (2, 11)),
        (Open { families: vec![Family::Evpn], ..good.clone() }, (2, 7)),
    ] {
        let mut m = Manual::connect(21, 22, p);
        m.s.write_all(&o.encode()).unwrap();
        assert_eq!(m.notification(), Some(want), "{o:?}");
    }
    let mut m = Manual::connect(21, 22, p);
    m.s.write_all(&[0; 19]).unwrap();
    assert_eq!(m.notification(), Some((1, 1)), "marker");
    let mut m = Manual::connect(21, 22, p);
    m.s.write_all(&wire::keepalive()).unwrap();
    assert_eq!(m.notification(), Some((5, 1)), "KEEPALIVE instead of OPEN");
    let mut m = Manual::connect(21, 22, p);
    m.establish(&good);
    d.wait("show bgp neighbors", "= Established");
    // Unknown neighbours are turned away.
    let mut m = Manual::connect(99, 22, p);
    assert_eq!(m.notification(), Some((6, 5)));
}

#[test]
fn hold_timer_and_message_errors() {
    let (d, p) = passive(24, 23, "");
    let mut m = Manual::connect(23, 24, p);
    let t = Instant::now();
    m.establish(&Manual::open(23));
    assert_eq!(m.notification(), Some((4, 0)));
    let s = t.elapsed().as_secs_f64();
    assert!((2.9..4.5).contains(&s), "hold timer fired after {s}");
    d.wait("show bgp neighbors", "Hold Timer Expired");
    // Type and length errors, and an UPDATE that cannot be parsed.
    for (bad, want) in [
        ({ let mut v = wire::keepalive(); v[18] = 9; v }, (1, 3)),
        ({ let mut v = wire::keepalive(); v[17] = 18; v }, (1, 2)),
        ({ let mut v = wire::begin(wire::MSG_UPDATE); v.extend([0, 200, 0, 0]); wire::finish(&mut v, 0); v }, (3, 1)),
    ] {
        let mut m = Manual::connect(23, 24, p);
        m.establish(&Manual::open(23));
        m.s.write_all(&bad).unwrap();
        assert_eq!(m.notification(), Some(want));
    }
    // The neighbour's own NOTIFICATION is recorded.
    let mut m = Manual::connect(23, 24, p);
    m.establish(&Manual::open(23));
    m.s.write_all(&Notification::cease(2, "maintenance").encode()).unwrap();
    d.wait("show bgp neighbors", "Notification received (Cease/Administrative Shutdown)");
}

#[test]
fn split_messages_and_orf() {
    let (d, p) = passive(26, 25, " address-family ipv4 unicast\n network 10.1.0.0/16\n network 20.0.0.0/8\n neighbor 127.0.0.25 capability orf prefix-list receive\n");
    let mut m = Manual::connect(25, 26, p);
    m.establish(&Open { hold: 0, orf: vec![(Family::V4Unicast, false, true)], ..Manual::open(25) });
    // ORF: permit 20.0.0.0/8 only (sequence 5).
    let mut v = wire::route_refresh(Family::V4Unicast, 0);
    v.extend([1, 64, 0, 9, 0x00, 0, 0, 0, 5, 0, 0, 8, 20]);
    wire::finish(&mut v, 0);
    // One byte at a time: message boundaries do not follow reads.
    for b in v {
        m.s.write_all(&[b]).unwrap();
        std::thread::sleep(Duration::from_millis(1));
    }
    let o = d.wait("show bgp neighbors 127.0.0.25 advertised-routes", "Total number of prefixes 1");
    assert!(o.contains("20.0.0.0/8"));
}

#[test]
fn dynamic_neighbour_over_tcp() {
    let p = port();
    let d = Daemon::start("127.0.0.28", p, "router bgp 65002\n bgp router-id 127.0.0.28\n no bgp ebgp-requires-policy\n neighbor D peer-group\n neighbor D remote-as external\n bgp listen range 127.0.0.24/29 peer-group D\n");
    let mut m = Manual::connect(27, 28, p);
    m.establish(&Manual::open(27));
    d.wait("show bgp summary", "127.0.0.27");
    drop(m);
    let t = Instant::now();
    while d.cmd("show bgp summary").contains("127.0.0.27") {
        assert!(t.elapsed() < Duration::from_secs(10));
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn full_table_through_two_daemons() {
    // Neighbour -> A -> B: 200,000 routes with real flow control.
    // Without optimization and hardware support, a machine may well be busy with them for the 3 s
    // after which the others give up.
    let (a, b) = pair(31, 32, " neighbor 127.0.0.32 timers 10 30\n neighbor 127.0.0.33 remote-as 65003\n neighbor 127.0.0.33 passive\n neighbor 127.0.0.33 timers 0 0\n", " neighbor 127.0.0.31 timers 10 30\n");
    a.wait("show bgp neighbors 127.0.0.32", "= Established");
    use frr_bgp::wire::{aspath, attr::*, nlri::{self, Key}, update};
    let mut pk = update::Packed::default();
    for g in 0..40_000u32 {
        let mut at = Attrs { origin: 0, nexthop: "127.0.0.33".parse::<IpAddr>().unwrap(), flags: F_NEXTHOP, as_path: aspath::from_seq(&[65003, 1 + g]), ..Default::default() };
        at.set_communities(vec![g]);
        let k: Vec<Key> = (0..5).map(|i| Key::V4(((g * 5 + i) << 8 | 0x1000_0000).to_be_bytes(), 24)).collect();
        update::build_announce(&at, Family::V4Unicast, EncodeCtx { as4: true, ibgp: false }, 4096, false, &k, |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut pk);
    }
    let port: u16 = a.cmd("show running-config").lines().find_map(|l| l.trim().strip_prefix("neighbor 127.0.0.32 port ")).unwrap().parse().unwrap();
    let mut m = Manual::connect(33, 31, port);
    m.establish(&Open { asn: 65003, hold: 0, ..Manual::open(33) });
    m.s.write_all(&pk.data).unwrap();
    m.s.write_all(&update::end_of_rib(Family::V4Unicast)).unwrap();
    b.wait("show memory", "200000 prefixes, 200000 paths");
    assert!(b.cmd("show bgp 16.0.5.0/24").contains("65001 65003 2"));
    drop(m);
    b.wait("show memory", "0 prefixes, 0 paths\nRouting");
}

#[test]
fn capabilities_change_during_a_session() {
    let dynamic = |o: u8| format!(" neighbor 127.0.0.{o} capability dynamic\n");
    let (a, b) = pair(
        31,
        32,
        &format!("{} address-family ipv4 unicast\n network 10.1.0.0/16\n exit-address-family\n address-family ipv6 unicast\n network 2001:db8:1::/48\n", dynamic(32)),
        &format!("{} address-family ipv4 unicast\n exit-address-family\n address-family ipv6 unicast\n network 2001:db8:2::/48\n neighbor 127.0.0.31 activate\n", dynamic(31)),
    );
    b.wait("show bgp", "10.1.0.0/16");
    assert!(!b.cmd("show bgp ipv6").contains("2001:db8:1::"));
    // Another family, on one side only so far.
    a.conf("router bgp 65001\n address-family ipv6 unicast\n neighbor 127.0.0.32 activate");
    b.wait("show bgp ipv6", "2001:db8:1::/48");
    a.wait("show bgp ipv6", "2001:db8:2::/48");
    // Things that decide about messages and about a restart.
    a.conf("router bgp 65001\n bgp graceful-restart restart-time 77\n bgp long-lived-graceful-restart stale-time 99\n neighbor 127.0.0.32 local-role provider\n address-family ipv4 unicast\n neighbor 127.0.0.32 capability orf prefix-list both");
    b.conf("router bgp 65002\n neighbor 127.0.0.31 local-role customer");
    let o = b.wait("show bgp neighbors", "timer is 77");
    assert!(o.contains("Role: advertised and received") && o.contains("Remote Role: provider"), "{o}");
    b.wait("show bgp neighbors", "Outbound Route Filter (ORF) type (64) Prefix-list:");
    // And without the family again.
    a.conf("router bgp 65001\n address-family ipv6 unicast\n no neighbor 127.0.0.32 activate");
    let t = Instant::now();
    while b.cmd("show bgp ipv6").contains("2001:db8:1::") || a.cmd("show bgp ipv6").contains("2001:db8:2::") {
        assert!(t.elapsed() < Duration::from_secs(10), "routes stay");
        std::thread::sleep(Duration::from_millis(20));
    }
    for d in [&a, &b] {
        let o = d.cmd("show bgp neighbors");
        assert!(o.contains("Connections established 1; dropped 0"), "{o}");
    }
    // It is there from the start next time.
    a.conf("router bgp 65001\n address-family ipv6 unicast\n neighbor 127.0.0.32 activate");
    b.wait("show bgp ipv6", "2001:db8:1::/48");
    b.cmd("clear bgp *");
    b.wait("show bgp neighbors", "dropped 1");
    b.wait("show bgp ipv6", "2001:db8:1::/48");
    b.wait("show bgp neighbors", "timer is 77");
}
