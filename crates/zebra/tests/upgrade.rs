//! The RIB of a router is replaced while its protocols, which are in other processes, go on.

use module_api::{Instance, Stop};
use process::remote::{replace, Conn, End, Old, Remote};
use rib_api::*;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};
use testnet::*;
use zebra::module::ZebraModule;

const ZEBRA: ZebraModule = ZebraModule { graceful: Duration::ZERO, retain: false };

/// Ping all the time.
struct Pings(Vec<(String, Child)>);

impl Pings {
    fn start(from: &Ns, to: &[&str]) -> Pings {
        let one = |a: &&str| {
            let c = Command::new("ip").args(["netns", "exec", &from.name, "ping", "-i", "0.005", a]).stdout(Stdio::piped()).spawn().unwrap();
            (a.to_string(), c)
        };
        Pings(to.iter().map(one).collect())
    }
    /// None is lost.
    #[track_caller]
    fn end(self) {
        for (to, c) in self.0 {
            sh(&format!("kill -INT {}", c.id())).unwrap();
            let out = String::from_utf8(c.wait_with_output().unwrap().stdout).unwrap();
            // The last one can be on its way.
            let seen: Vec<u32> = out.lines().filter_map(|l| l.split("icmp_seq=").nth(1)?.split(' ').next()?.parse().ok()).collect();
            assert!(seen.len() > 200, "{to}: {out}");
            assert!(seen.iter().copied().eq(1..=seen.len() as u32), "{to}: {}", out.lines().last().unwrap());
            println!("{to}: {} pings", seen.len());
        }
    }
}

/// OSPF, BGP and BFD keep their sessions and routes, and no packet is lost.
#[test]
fn protocols_go_on() {
    if !available() || !have("ping", sh("command -v ping").is_ok()) {
        return;
    }
    let (h, r, n) = (Ns::new("h"), Ns::new("r"), Ns::new("n"));
    link((&h, "eth0", "10.1.0.2/24"), (&r, "eth1", "10.1.0.1/24"));
    link((&r, "eth0", "10.0.0.1/24"), (&n, "eth0", "10.0.0.2/24"));
    h.ip("route add default via 10.1.0.1");
    for a in ["9.9.9.9", "8.8.8.8", "7.7.7.7"] {
        n.ip(&format!("addr add {a}/32 dev lo"));
    }
    let modules: [&dyn module_api::Module; 3] = [&ospf::module::Ospf { api: None }, &bfd::MODULE, &frr_bgp::module::BgpModule];
    let ospf = "router ospf\n network 10.0.0.0/16 area 0\n network 10.1.0.0/16 area 0\n network 9.9.9.9/32 area 0\ninterface eth0\n ip ospf bfd\n ip ospf hello-interval 1\n ip ospf dead-interval 4\n";
    let rh = Host::start_apart(&r, &modules, &format!("{ospf}ip forwarding\nip route 7.7.7.0/24 10.0.0.2 bfd\n\
        router bgp 65001\n no bgp ebgp-requires-policy\n neighbor 10.0.0.2 remote-as 65002\n neighbor 10.0.0.2 timers 1 3\n neighbor 10.0.0.2 bfd\n address-family ipv4 unicast\n  redistribute connected"));
    let nh = Host::start(&n, &modules, &format!("ip route 8.8.8.0/24 blackhole\n{ospf}bfd\n peer 10.0.0.1 local-address 10.0.0.2 interface eth0\n\
        router bgp 65002\n no bgp ebgp-requires-policy\n neighbor 10.0.0.1 remote-as 65001\n neighbor 10.0.0.1 timers 1 3\n neighbor 10.0.0.1 bfd\n address-family ipv4 unicast\n  network 8.8.8.0/24"));
    let routes = || r.ip("route");
    eventually("all routes", 60, || ["9.9.9.9 ", "8.8.8.0/24 ", "7.7.7.0/24 "].iter().all(|p| routes().contains(p)));
    eventually("BFD", 20, || rh.show("show bfd peers").matches("Status: up").count() >= 1 && rh.show("show ip route").contains("7.7.7.0/24"));
    // What has just begun may still change something.
    std::thread::sleep(Duration::from_secs(2));
    let sessions = || [&rh, &nh].map(|x| (x.show("show bgp neighbors json"), x.show("show ip ospf neighbor"), x.show("show bfd peers counters")));
    let ups = |t: &str| { let j: serde_json::Value = serde_json::from_str(t).unwrap(); j.as_object().unwrap().values().map(|p| (p["connectionsEstablished"].clone(), p["connectionsDropped"].clone(), p["bgpState"].clone())).collect::<Vec<_>>() };
    let (before, there) = (sessions(), routes());
    let monitor = Command::new("ip").args(["netns", "exec", &r.name, "ip", "monitor", "route"]).stdout(Stdio::piped()).spawn().unwrap();
    let pings = Pings::start(&h, &["9.9.9.9", "8.8.8.8", "7.7.7.7"]);
    std::thread::sleep(Duration::from_millis(500));
    for i in 0..6 {
        if i % 3 == 1 {
            let e = rh.try_replace(&ZEBRA, || {
                std::thread::sleep(Duration::from_millis(300));
                Err("no".into())
            });
            assert_eq!(e, Err("no".into()));
        } else {
            rh.replace(&ZEBRA);
        }
        std::thread::sleep(Duration::from_millis(1000));
    }
    pings.end();
    sh(&format!("kill {}", monitor.id())).unwrap();
    let seen = String::from_utf8(monitor.wait_with_output().unwrap().stdout).unwrap();
    assert_eq!(seen, "", "routes have changed");
    assert_eq!(routes(), there);
    let after = sessions();
    for (b, a) in before.iter().zip(&after) {
        assert_eq!(ups(&b.0), ups(&a.0));
        assert!(b.1.contains(" Full/") && a.1.contains(" Full/"), "{}{}", b.1, a.1);
        assert!(a.2.contains("Session up events: 1\n\t\tSession down events: 0"), "{}", a.2);
    }

    // They get to know what happens, and can change something.
    nh.conf("router bgp 65002\n address-family ipv4 unicast\n  no network 8.8.8.0/24");
    eventually("withdrawn", 20, || !routes().contains("8.8.8.0/24"));
    n.ip("addr add 9.9.9.10/32 dev lo");
    nh.conf("router ospf\n network 9.9.9.10/32 area 0");
    eventually("a new one", 20, || routes().contains("9.9.9.10 "));
    n.ip("link set eth0 down");
    eventually("all gone", 20, || !["9.9.9.9 ", "7.7.7.0/24 "].iter().any(|p| routes().contains(p)));
}

/// What the main process does for the RIB.
struct Main<'a> {
    ns: &'a Ns,
    dir: PathBuf,
    mgmt: UnixListener,
    rib: UnixListener,
}

/// A process of the RIB.
struct Process {
    child: Child,
    r: Remote,
    end: Receiver<End>,
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = (self.child.kill(), self.child.wait());
    }
}

const CONFIG: &str = "ip protocol bgp route-map M\nip route 99.0.0.0/8 10.0.0.2\nip prefix-list L permit 20.0.0.0/8\nroute-map M permit 10\n match ip address prefix-list L";

impl Main<'_> {
    fn start(&self, name: &str) -> Process {
        let fd = self.rib.try_clone().unwrap();
        // It is to be inherited.
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::empty()).unwrap();
        let mut c = Command::new("ip");
        c.args(["netns", "exec", &self.ns.name]).arg(std::env::current_exe().unwrap()).args(["--exact", "a_process", "--include-ignored", "--nocapture"]);
        c.env("UPGRADE_DIR", &self.dir).env("FRR_FD_rib", std::os::fd::AsRawFd::as_raw_fd(&fd).to_string()).env(name, "1");
        let child = c.stdout(Stdio::null()).spawn().unwrap();
        let conn = Conn::accept(self.mgmt.accept().unwrap().0).unwrap();
        assert_eq!((&*conn.name, conn.takes_over), ("zebra", name == process::run::SUCCESSOR));
        let (tx, end) = channel();
        let r = Remote::new(conn, move |e| drop(tx.send(e))).unwrap();
        let c = module_api::config::parse(CONFIG);
        assert_eq!(r.configure(&c), vec![Ok(()); c.len()]);
        r.loaded(true);
        Process { child, r, end }
    }
}

/// Not a test: see [`real_processes`].
#[test]
#[ignore]
fn a_process() {
    let Some(dir) = std::env::var_os("UPGRADE_DIR").map(PathBuf::from) else { return };
    process::run::block_signals().unwrap();
    process::child::run(Box::new(ZEBRA), process::run::Env::new(dir.clone(), dir), process::services::SERVICES)
}

/// As the program does it, with a process of its own for each. Some end at the wrong moment.
#[test]
fn real_processes() {
    if !available() {
        return;
    }
    let (r, n) = (Ns::new("r"), Ns::new("n"));
    link((&r, "eth0", "10.0.0.1/24"), (&n, "eth0", "10.0.0.2/24"));
    let dir = std::env::temp_dir().join(format!("upgrade-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir(&dir).unwrap();
    let bind = |n: &str| UnixListener::bind(dir.join(n)).unwrap();
    let m = Main { ns: &r, mgmt: bind("mgmt.sock"), rib: bind("rib.sock"), dir: dir.clone() };
    let mut old = m.start("NOTHING");

    let connect = || {
        let (tx, rx) = channel();
        (ipc::connect(&dir.join("rib.sock"), Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).unwrap(), rx)
    };
    let add = |c: &dyn RibClient, p: &str| {
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway("10.0.0.2".parse().unwrap()), 20));
        b.add(p.parse().unwrap(), a);
        c.submit(b).unwrap();
    };
    let routes = || r.ip("route");
    let (c, events) = connect();
    c.subscribe(Subscription { interfaces: true, vrfs: true, redistribute: vec![Proto::Static, Proto::Bgp], ..Default::default() }).unwrap();
    c.track_nexthop(VrfId::DEFAULT, "99.1.1.1".parse().unwrap()).unwrap();
    add(&*c, "20.0.0.0/8");
    // Not for the kernel, by the route map.
    add(&*c, "21.0.0.0/8");
    eventually("routes", 20, || routes().contains("20.0.0.0/8") && routes().contains("99.0.0.0/8"));
    std::thread::sleep(Duration::from_secs(1));
    let told = || {
        c.sync(5).unwrap();
        std::iter::repeat_with(|| events.recv_timeout(Duration::from_secs(20)).unwrap()).take_while(|e| *e != RibEvent::Synced(5)).count()
    };
    assert!(told() > 3);
    let before = routes();
    for i in 0..9 {
        let new = m.start(process::run::SUCCESSOR);
        match i % 3 {
            1 => {
                // At once, or while the old one waits for its answer.
                let signal = |s: &str| sh(&format!("kill -{s} {}", new.r.pid)).unwrap();
                signal(if i == 1 { "KILL" } else { "STOP" });
                let e = std::thread::scope(|s| {
                    s.spawn(|| {
                        std::thread::sleep(Duration::from_millis(i * 50));
                        signal("KILL");
                    });
                    replace(&old.r, &new.r)
                });
                assert!(e.is_err_and(|e| matches!(e.old, Old::GoesOn | Old::Refuses)) && !old.r.has_ended());
            }
            _ => {
                let t = Instant::now();
                replace(&old.r, &new.r).unwrap_or_else(|e| panic!("{}", e.why));
                println!("replaced in {:?}", t.elapsed());
                assert_eq!(old.child.wait().unwrap().code(), Some(process::run::REPLACED));
                let _ = old.end.recv().unwrap();
                old = new;
            }
        }
        assert_eq!(told(), 0, "{i}");
        assert_eq!(routes(), before);
        assert_eq!(n.ip("neigh").lines().filter(|l| l.contains("FAILED")).count(), 0);
    }
    assert!(old.r.running_config().contains("ip protocol bgp route-map M"));
    add(&*c, "20.0.0.0/8");
    add(&*c, "30.0.0.0/8");
    assert_eq!(told(), 0);

    // Restarted on purpose: clients have to connect again, but nothing is removed. The next one
    // writes it with other ids of next hops.
    let plain = |t: &str| t.split(' ').filter(|w| w.parse::<u32>().is_ok_and(|n| n < 1000) || w.parse::<u32>().is_err()).collect::<Vec<_>>().join(" ");
    old.r.stop(Stop::Restart);
    old.child.wait().unwrap();
    assert_eq!(routes(), before);
    assert_eq!(events.recv_timeout(Duration::from_secs(5)), Ok(RibEvent::Closed));
    let next = m.start("FRR_RESTARTED");
    let (c, _events) = connect();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(plain(&routes()), plain(&before));
    add(&*c, "20.0.0.0/8");
    c.sweep().unwrap();
    std::thread::sleep(Duration::from_millis(500));
    assert_eq!(plain(&routes()), plain(&before));
    drop(next);
    let _ = std::fs::remove_dir_all(&dir);
}
