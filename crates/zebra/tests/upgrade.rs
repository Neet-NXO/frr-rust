//! The RIB of a router is replaced while its protocols, which are in other processes, go on.

use std::process::{Child, Command, Stdio};
use std::time::Duration;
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
