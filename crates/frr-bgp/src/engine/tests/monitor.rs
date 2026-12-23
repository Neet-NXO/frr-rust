//! BMP and MRT files.

use super::*;
use crate::bmp::{BmpEvent, Pipe, HIGH_WATER};
use crate::testing::Collector;

type Rx = tokio::sync::mpsc::UnboundedReceiver<Arc<[u8]>>;

const P: &str = "10.1.0.0/16";
const BMP: &str = " bmp mirror buffer-limit 5000
 bmp targets T
  ip access-list A
  bmp stats interval 1000
  bmp mirror
  bmp monitor ipv4 unicast pre-policy
  bmp monitor ipv4 unicast post-policy
  bmp monitor ipv4 unicast loc-rib
  bmp import-vrf-view red
  bmp listener 127.0.0.1 port 5000
  bmp connect collector.example port 5001 min-retry 100 max-retry 1000 source-interface lo
 exit
 address-family ipv4 unicast
  neighbor 10.0.0.11 soft-reconfiguration inbound
  neighbor 10.0.0.11 route-map R in
 exit-address-family
exit
access-list A seq 5 permit 10.0.0.0/24
route-map R permit 10
 match ip address prefix-list L
 set metric 7
ip prefix-list L permit 10.0.0.0/8 le 24
";

struct Client {
    c: Collector,
    rx: Rx,
    queued: Arc<AtomicUsize>,
}

fn connect(n: &mut Net, id: u32, from: &str) -> Client {
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let queued = Arc::new(AtomicUsize::new(0));
    let pipe = Pipe { tx, queued: queued.clone(), sent: Default::default() };
    n.e.handle(Event::Bmp(BmpEvent::Up { run: 1, id, remote: from.parse().unwrap(), outgoing: None, pipe }));
    n.run();
    Client { c: Collector::default(), rx, queued }
}

impl Client {
    fn read(&mut self) -> Vec<String> {
        while let Ok(d) = self.rx.try_recv() {
            self.queued.fetch_sub(d.len(), Relaxed);
            self.c.feed(&d);
        }
        std::mem::take(&mut self.c.events)
    }
    fn routes(&mut self) -> Vec<String> {
        self.read();
        self.c.routes.iter().map(|(k, a)| format!("{k} {a}")).collect()
    }
}

#[test]
fn collector_sees_tables_and_changes() {
    let mut n = net(&[11, 2], BMP);
    n.send(11, P, "");
    n.send(11, "172.16.0.0/16", "");
    let mut c = connect(&mut n, 1, "10.0.0.9:4000");
    let e = c.read();
    assert_eq!(e[0], "initiation");
    assert_eq!(e[1], "loc-rib up as=65000 id=10.0.0.1 open=65000/65000 3=global");
    assert!(e.contains(&"10.0.0.11 up as=65011 id=10.0.0.11 open=65000/65011".to_string()), "{e:?}");
    for x in ["10.0.0.11 pre", "10.0.0.2 pre", "10.0.0.11 post", "loc-rib rib"] {
        assert!(e.contains(&format!("{x} end of rib ipv4 unicast")), "{x}: {e:?}");
    }
    let r = c.routes();
    let first = r.join("\n");
    assert_eq!(r.len(), 4, "{first}");
    assert!(first.contains("10.0.0.11 pre ipv4 unicast 172.16.0.0/16#0 nh=10.0.0.11 path=65011"), "{first}");
    assert!(first.contains("10.0.0.11 pre ipv4 unicast 10.1.0.0/16#0 nh=10.0.0.11 path=65011\n"), "{first}");
    assert!(first.contains("10.0.0.11 post ipv4 unicast 10.1.0.0/16#0 nh=10.0.0.11 path=65011 med=7"), "{first}");
    assert!(first.contains("loc-rib rib ipv4 unicast 10.1.0.0/16#0 nh=10.0.0.11 path=65011 med=7 lp=100"), "{first}");

    // Changes, also those that only show before policy.
    n.send(11, "172.16.0.0/16", "med=1");
    n.send(2, P, "lp=300");
    n.run();
    let r = c.routes().join("\n");
    assert!(r.contains("pre ipv4 unicast 172.16.0.0/16#0 nh=10.0.0.11 path=65011 med=1"), "{r}");
    assert!(r.contains("loc-rib rib ipv4 unicast 10.1.0.0/16#0 nh=10.0.0.2 path= lp=300"), "{r}");
    n.withdraw(11, P);
    n.withdraw(2, P);
    n.run();
    assert_eq!(c.routes().len(), 1);
    n.lost(11);
    let e = c.read();
    assert!(e.contains(&"10.0.0.11 down 2".to_string()), "{e:?}");
    assert!(c.routes().is_empty());
    n.up(11);
    n.down(11, Down::Received(Notification::cease(2, "")));
    let e = c.read();
    assert!(e.iter().any(|x| x.starts_with("10.0.0.11 up")) && e.contains(&"10.0.0.11 down 3 6/2".to_string()), "{e:?}");
    n.finish();
}

#[test]
fn collectors_are_filtered_and_configured() {
    let mut n = net(&[11], BMP);
    let mut bad = connect(&mut n, 1, "192.0.2.1:4000");
    assert!(bad.rx.try_recv().is_err() && bad.rx.is_closed());
    let mut c = connect(&mut n, 2, "10.0.0.9:4000");
    n.send(11, P, "");
    assert_eq!(c.routes().len(), 3);
    let o = n.cmd("show bmp");
    for x in ["Targets \"T\"", "Route Mirroring enabled", "pre-policy post-policy loc-rib", "127.0.0.1:5000", "collector.example:5001", "1 connected clients", "10.0.0.9:4000", "5000 bytes buffer"] {
        assert!(o.contains(x), "{x}: {o}");
    }
    // An unwanted view ends, a new one is sent as a whole.
    n.conf("router bgp 65000\n bmp targets T\n no bmp monitor ipv4 unicast loc-rib");
    n.send(11, "10.2.0.0/16", "");
    assert_eq!(c.routes().iter().filter(|r| r.starts_with("loc-rib")).count(), 1);
    n.conf("router bgp 65000\n bmp targets T\n bmp monitor ipv4 unicast loc-rib");
    assert_eq!(c.routes().iter().filter(|r| r.starts_with("loc-rib")).count(), 2);
    // Statistics
    n.withdraw(11, "10.9.0.0/16");
    n.send(11, "172.16.0.0/16", "");
    n.send(11, "10.4.0.0/16", "path=65011,65000");
    c.read();
    std::thread::sleep(Duration::from_millis(1100));
    n.e.monitor_stats();
    let e = c.read();
    assert!(e.contains(&"10.0.0.11 statistics 0=1 4=1 5=0 3=0 2=1 11=0 65531=0 7=4 8=2".to_string()), "{e:?}");
    // A new instance ID changes what the collector knows.
    n.conf("router bgp 65000\n bgp router-id 10.0.0.99");
    n.e.monitor_tick();
    let e = c.read();
    assert!(e.contains(&"loc-rib down 6".to_string()) && e.iter().any(|x| x.starts_with("loc-rib up as=65000 id=10.0.0.99")), "{e:?}");
    // Moving the listener ends the connections.
    n.conf("router bgp 65000\n bmp targets T\n no bmp listener 127.0.0.1 port 5000");
    c.read();
    assert!(c.rx.is_closed());
    n.finish();
}

#[test]
fn other_instances_are_imported() {
    let mut n = net(&[11], &format!("{BMP}router bgp 65000 vrf red\n bgp router-id 10.0.0.3\n no bgp ebgp-requires-policy\n neighbor 10.0.0.21 remote-as 65021\n"));
    n.e.insts[1].vrf_ready = true;
    n.e.insts[1].vrf = VrfId(7);
    n.up_in(21, 1, |_| {});
    n.send(21, P, "");
    let mut c = connect(&mut n, 1, "10.0.0.9:4000");
    let e = c.read();
    assert!(e.contains(&"vrf loc-rib up as=65000 id=10.0.0.3 open=65000/65000 3=red".to_string()), "{e:?}");
    assert!(e.iter().any(|x| x.starts_with("vrf 10.0.0.21 up")), "{e:?}");
    assert_eq!(c.routes().iter().filter(|r| r.starts_with("vrf ")).count(), 2);
    n.e.insts[1].vrf_ready = false;
    n.e.monitor_tick();
    assert!(c.read().contains(&"vrf loc-rib down 6".to_string()));
    n.e.insts[1].vrf_ready = true;
    n.finish();
}

#[test]
fn slow_collector_skips_states() {
    let mut n = net(&[11], BMP);
    n.send(11, P, "");
    let mut c = connect(&mut n, 1, "10.0.0.9:4000");
    c.read();
    let before = c.queued.fetch_add(HIGH_WATER, Relaxed);
    for m in 1..50 {
        n.send(11, P, &format!("med={m}"));
        n.send(11, "10.2.0.0/16", &format!("med={m}"));
    }
    n.withdraw(11, P);
    n.run();
    assert!(c.rx.try_recv().is_err(), "nothing while the queue is long");
    c.queued.fetch_sub(HIGH_WATER, Relaxed);
    n.e.handle(Event::Drained);
    n.run();
    assert!(c.queued.load(Relaxed) - before < 2000);
    let r = c.routes();
    assert_eq!(r.len(), 3, "{r:?}");
    assert!(r.iter().all(|r| r.contains("10.2.0.0/16")), "{r:?}");
    n.finish();
}

#[test]
fn random_changes_reach_the_collector() {
    let mut n = net(&[11, 12, 2], BMP);
    let mut c = connect(&mut n, 1, "10.0.0.9:4000");
    let mut r = 1u32;
    let mut rnd = |n: u32| {
        r = r.wrapping_mul(1664525).wrapping_add(1013904223);
        (r >> 8) % n
    };
    for k in 0..3000 {
        let (p, x) = (format!("10.{}.{}.0/24", rnd(3), rnd(40)), [11, 12, 2][rnd(3) as usize]);
        match rnd(40) {
            0 => {
                n.lost(x);
                n.up(x);
            }
            1..=9 => n.withdraw(x, &p),
            _ => n.send(x, &p, &format!("med={}", rnd(9))),
        }
        if rnd(50) == 0 {
            c.queued.fetch_add(HIGH_WATER, Relaxed);
        } else if c.queued.load(Relaxed) >= HIGH_WATER {
            c.queued.fetch_sub(HIGH_WATER, Relaxed);
        }
        if k % 7 == 0 {
            n.run();
            c.read();
        }
    }
    c.queued.store(0, Relaxed);
    n.e.handle(Event::Drained);
    n.run();
    while let Ok(d) = c.rx.try_recv() {
        c.c.feed(&d);
    }
    // A fresh collector sees the same.
    let mut fresh = connect(&mut n, 2, "10.0.0.9:4001");
    assert!(fresh.routes().len() > 100);
    assert_eq!(c.c.routes, fresh.c.routes);
    n.finish();
}

#[test]
fn received_messages_are_mirrored() {
    let mut n = net(&[11], BMP);
    let id = n.sims[&11].id;
    let epoch = n.sims[&11].epoch;
    assert!(!n.e.peer(id).stats.tap.load(Relaxed));
    let mut c = connect(&mut n, 1, "10.0.0.9:4000");
    assert!(n.e.peer(id).stats.tap.load(Relaxed));
    c.read();
    let two = [wire::keepalive(), end_of_rib(V4Unicast)].concat();
    n.e.handle(Event::Tap { peer: id, epoch, data: two.clone() });
    assert_eq!(c.read(), ["10.0.0.11 mirror type=4 length=19", "10.0.0.11 mirror type=2 length=23"]);
    c.queued.fetch_add(6000, Relaxed);
    n.e.handle(Event::Tap { peer: id, epoch, data: two.clone() });
    c.queued.fetch_sub(6000, Relaxed);
    assert!(c.read().is_empty());
    n.e.handle(Event::Tap { peer: id, epoch, data: two });
    assert_eq!(c.read()[0], "10.0.0.11 mirror info [0, 1]");
    n.finish();
}

fn records(d: &[u8]) -> Vec<(u16, u16, Vec<u8>)> {
    let (mut d, mut v) = (d, vec![]);
    while !d.is_empty() {
        let l = u32::from_be_bytes(d[8..12].try_into().unwrap()) as usize;
        v.push((u16::from_be_bytes([d[4], d[5]]), u16::from_be_bytes([d[6], d[7]]), d[12..12 + l].to_vec()));
        d = &d[12 + l..];
    }
    v
}

#[test]
fn mrt_files() {
    let dir = std::env::temp_dir().join(format!("bgp-mrt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let at = |f: &str| dir.join(f).display().to_string();
    let mut n = net(&[11, 2], &format!("dump bgp all {}\ndump bgp updates-et {} 1h30m\n", at("all-%Y"), at("updates")));
    let (id, epoch) = (n.sims[&11].id, n.sims[&11].epoch);
    let data = [wire::keepalive(), end_of_rib(V4Unicast)].concat();
    n.e.handle(Event::Tap { peer: id, epoch, data });
    n.lost(11);
    let all = std::fs::read_dir(&dir).unwrap().map(|e| e.unwrap().file_name().into_string().unwrap()).find(|f| f.starts_with("all-2")).unwrap();
    let r = records(&std::fs::read(dir.join(all)).unwrap());
    let kinds: Vec<_> = r.iter().map(|x| (x.0, x.1)).collect();
    assert_eq!(kinds, [(16, 5), (16, 5), (16, 4), (16, 4), (16, 5)]);
    assert_eq!(r[2].2[..20], [0, 0, 0xfd, 0xf3, 0, 0, 0xfd, 0xe8, 0, 0, 0, 1, 10, 0, 0, 11, 10, 0, 0, 1]);
    assert_eq!(r[4].2[20..], [0, 6, 0, 1]);
    let r = records(&std::fs::read(at("updates")).unwrap());
    assert_eq!((r.len(), r[0].0, r[0].1, r[0].2.len()), (1, 17, 4, 4 + 20 + 23));

    // The table
    n.up(11);
    n.send(11, P, "med=5");
    n.send(2, P, "");
    n.conf(&format!("router bgp 65000\n address-family ipv6 unicast\n network 2001:db8::/32\nexit\ndump bgp routes-mrt {}", at("routes")));
    n.run();
    let r = records(&std::fs::read(at("routes")).unwrap());
    assert_eq!(r.iter().map(|x| (x.0, x.1)).collect::<Vec<_>>(), [(13, 1), (13, 2), (13, 4)]);
    assert_eq!(r[1].2[..9], [0, 0, 0, 0, 16, 10, 1, 0, 2], "sequence, prefix, two entries");
    let l = u16::from_be_bytes([r[1].2[15], r[1].2[16]]) as usize;
    let p = attr::parse_attrs(&r[1].2[17..17 + l], &ParseCtx { as4: true, ..Default::default() }).unwrap();
    assert_eq!(p.attrs.nexthop, ip(11));
    assert_eq!(r[2].2[4..9], [32, 0x20, 1, 0x0d, 0xb8]);
    n.finish();
    std::fs::remove_dir_all(dir).unwrap();
}
