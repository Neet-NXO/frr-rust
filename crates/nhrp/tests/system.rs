//! A hub and two spokes over real tunnels, alone and with the original FRR.

use nhrp::vici::sample_event;
use std::io::{Read, Write};
use std::os::unix::net::UnixListener;
use testnet::*;

const MODULES: &[&dyn module_api::Module] = &[&nhrp::MODULE];

/// Router `r` has 192.0.2.r outside, 10.255.0.r in the tunnel and the LAN 192.168.r.0/24.
fn router(net: &Ns, name: &str, r: u8) -> Ns {
    let n = Ns::new(name);
    link((&n, "eth0", &format!("192.0.2.{r}/24")), (net, &format!("port{r}"), ""));
    net.ip(&format!("link set port{r} master br0"));
    n.sh("sysctl -qw net.ipv4.ip_forward=1 net.ipv4.conf.all.rp_filter=0 net.ipv4.conf.default.rp_filter=0");
    n.sh("ip tunnel add dm0 mode gre key 42 ttl 64 dev eth0");
    n.sh(&format!("ip link set dm0 mtu 1400 up; ip addr add 10.255.0.{r}/32 dev dm0"));
    n.sh(&format!("ip link add lan0 type dummy; ip addr add 192.168.{r}.1/24 dev lan0; ip link set lan0 up"));
    if r > 1 {
        n.sh("ip route add 10.255.0.0/24 via 10.255.0.1 dev dm0 onlink; ip route add 192.168.0.0/16 via 10.255.0.1 dev dm0 onlink");
    } else {
        n.sh("for r in 2 3; do ip route add 192.168.$r.0/24 via 10.255.0.$r dev dm0 onlink; done");
        let limit = "-m hashlimit --hashlimit-upto 30/minute --hashlimit-burst 1 --hashlimit-mode srcip,dstip --hashlimit-name nhrp";
        // Kernels before 4.8 cannot limit what they pass on.
        let rule = format!("iptables -A FORWARD -i dm0 -o dm0 {limit} -j NFLOG --nflog-group 1");
        n.sh(&format!("{rule} --nflog-size 128 || {rule}"));
        n.sh("iptables -A OUTPUT -o dm0 -d 224.0.0.0/24 -j NFLOG --nflog-group 2; iptables -A OUTPUT -o dm0 -d 224.0.0.0/24 -j DROP");
    }
    n
}

fn network() -> (Ns, [Ns; 3]) {
    let net = Ns::new("net");
    net.sh("ip link add br0 type bridge; echo 0 > /sys/class/net/br0/bridge/multicast_snooping; ip link set br0 up");
    let all = [("hub", 1), ("s2", 2), ("s3", 3)].map(|(n, r)| router(&net, n, r));
    (net, all)
}

const HUB: &str = "nhrp nflog-group 1\ninterface dm0\n ip nhrp network-id 42\n ip nhrp holdtime 10\n ip nhrp authentication secret\n ip nhrp redirect\n tunnel source eth0\nexit\n";
const SPOKE: &str = "interface dm0\n ip nhrp network-id 42\n ip nhrp holdtime 10\n ip nhrp authentication secret\n ip nhrp mtu 1300\n ip nhrp shortcut\n ip nhrp nhs dynamic nbma 192.0.2.1\n tunnel source eth0\nexit\n";

fn supported() -> bool {
    available() && Ns::new("probe").try_sh("ip tunnel add dm0 mode gre key 1 && iptables -A OUTPUT -j NFLOG --nflog-group 1 && iptables -A OUTPUT -m hashlimit --hashlimit-upto 1/sec --hashlimit-name x").is_ok()
}

fn ping(n: &Ns, from: u8, to: &str) -> bool {
    n.try_sh(&format!("ping -c1 -W1 -I 192.168.{from}.1 {to}")).is_ok()
}

/// Between the LANs, first by the hub, then without it. `frr`: which spokes are FRR,
/// which loses its shortcuts for a moment from time to time.
fn shortcut_works(net: &Ns, [_, a, b]: &[Ns; 3], frr: [bool; 2]) {
    eventually("ping by the hub", 20, || ping(a, 2, "192.168.3.1"));
    // FRR also has a route to the very address, without a gateway.
    let direct = |n: &Ns, r: u8| {
        n.ip(&format!("route show 192.168.{r}.0/24")).contains(&format!("via 10.255.0.{r} dev dm0")) && !n.ip(&format!("route get 192.168.{r}.1")).contains("10.255.0.1")
    };
    eventually("shortcuts", 15, || {
        ping(a, 2, "192.168.3.1");
        ping(b, 3, "192.168.2.1");
        direct(a, 3) && direct(b, 2)
    });
    assert!(a.ip("neigh show dev dm0").contains("10.255.0.3 lladdr 192.0.2.3"), "{}", a.ip("neigh show dev dm0"));
    // Traffic keeps it alive for longer than the hold time.
    for i in 0..25 {
        assert!((frr[0] || direct(a, 3)) && (frr[1] || direct(b, 2)), "after {i} s:\n{}{}", a.ip("route"), b.ip("route"));
        assert!(ping(a, 2, "192.168.3.1") && ping(b, 3, "192.168.2.1"), "after {i} s");
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
    assert!((frr[0] || direct(a, 3)) && (frr[1] || direct(b, 2)));
    let without_hub = || {
        net.ip("link set port1 down");
        let ok = ping(a, 2, "192.168.3.1") && ping(b, 3, "192.168.2.1");
        net.ip("link set port1 up");
        ok
    };
    if frr == [false; 2] {
        return assert!(without_hub());
    }
    eventually("ping without the hub", 30, || ping(a, 2, "192.168.3.1") && ping(b, 3, "192.168.2.1") && direct(a, 3) && direct(b, 2) && without_hub());
}

#[test]
fn between_ourselves() {
    if !have("GRE", supported()) {
        return;
    }
    let (net, all) = network();
    let conf = HUB.replace("interface dm0\n", "nhrp multicast-nflog-group 2\ninterface dm0\n ip nhrp map multicast dynamic\n");
    let h = Host::start(&all[0], MODULES, &conf);
    let a = Host::start(&all[1], MODULES, SPOKE);
    let b = Host::start(&all[2], MODULES, SPOKE);
    eventually("registration", 15, || {
        let t = h.show("show ip nhrp cache");
        t.contains("10.255.0.2") && t.contains("10.255.0.3") && a.show("show ip nhrp nhs").contains("10.255.0.1")
    });
    assert!(all[0].ip("route show 10.255.0.2").contains("proto 191") && all[0].ip("route show 10.255.0.2").contains("mtu 1300"), "{}", all[0].ip("route"));
    // Multicast packets reach both.
    [&all[1], &all[2]].iter().for_each(|n| drop(n.sh("iptables -t mangle -A PREROUTING -i dm0 -d 224.0.0.5")));
    all[0].sh("ping -c3 -i 0.2 -W1 -I dm0 224.0.0.5 || true");
    for n in &all[1..] {
        let t = n.sh("iptables -t mangle -nvxL PREROUTING");
        assert!(t.lines().any(|l| l.contains("224.0.0.5") && l.split_whitespace().next() == Some("3")), "{t}");
    }
    shortcut_works(&net, &all, [false; 2]);
    assert!(a.show("show ip nhrp shortcut").contains("192.168.3.0/24"));
    // The kernel goes back and forth on whether the neighbor is reachable.
    eventually("the shortcut is in use", 15, || {
        ping(&all[1], 2, "192.168.3.1");
        a.show("show ip nhrp cache").lines().any(|l| l.contains("10.255.0.3") && l.contains(" UT "))
    });
    assert!(a.show("clear ip nhrp shortcut").contains("1 entries cleared"));
    eventually("the shortcut is gone", 3, || all[1].ip("route get 192.168.3.1").contains("via 10.255.0.1"));

    // The tunnel is taken away, and comes back.
    all[2].ip("link set dm0 down");
    eventually("no cache", 5, || b.show("show ip nhrp cache").contains("No entries"));
    eventually("forgotten", 15, || !h.show("show ip nhrp cache").contains("10.255.0.3"));
    assert!(!all[0].ip("neigh show dev dm0").contains("lladdr 192.0.2.3"));
    all[2].sh("ip link set dm0 up; ip route add 10.255.0.0/24 via 10.255.0.1 dev dm0 onlink; ip route add 192.168.0.0/16 via 10.255.0.1 dev dm0 onlink");
    eventually("again", 15, || ping(&all[2], 3, "192.168.2.1"));
    assert!(a.config().contains(" ip nhrp nhs dynamic nbma 192.0.2.1\n"));
}

/// New processes take over at the hub and at the spokes, and nobody notices.
#[test]
fn processes_are_replaced() {
    if !have("GRE", supported()) {
        return;
    }
    let (net, all) = network();
    let conf = HUB.replace("interface dm0\n", "nhrp multicast-nflog-group 2\ninterface dm0\n ip nhrp map multicast dynamic\n");
    let h = Host::start(&all[0], MODULES, &conf);
    let a = Host::start(&all[1], MODULES, SPOKE);
    let b = Host::start(&all[2], MODULES, SPOKE);
    eventually("registration", 15, || {
        let t = h.show("show ip nhrp cache");
        t.contains("10.255.0.2") && t.contains("10.255.0.3") && ping(&all[1], 2, "192.168.3.1")
    });
    let shortcut = |n: &Ns, r: u8| n.ip(&format!("route show 192.168.{r}.0/24")).contains(&format!("via 10.255.0.{r} dev dm0"));
    eventually("shortcuts", 15, || {
        ping(&all[1], 2, "192.168.3.1");
        ping(&all[2], 3, "192.168.2.1");
        shortcut(&all[1], 3) && shortcut(&all[2], 2)
    });
    // All changes of routes and neighbors, but for the moods of the kernel.
    let watch = || all.each_ref().map(|n| {
        std::process::Command::new("ip").args(["-n", &n.name, "monitor", "route"]).stdout(std::process::Stdio::piped()).spawn().unwrap()
    });
    let monitors = watch();
    std::thread::scope(|s| {
        let direct = s.spawn(|| all[1].sh("ping -q -i 0.01 -c 1200 -W 2 -I 192.168.2.1 192.168.3.1 | grep received"));
        let hub = s.spawn(|| all[2].sh("ping -q -i 0.01 -c 1200 -W 2 192.168.1.1 | grep received"));
        // Longer than the hold time in the end, so that all has been renewed by the new ones.
        for _ in 0..5 {
            for (host, name) in [(&h, "hub"), (&a, "a"), (&b, "b")] {
                host.replace(&nhrp::MODULE);
                let r = host.try_replace(&nhrp::MODULE, || {
                    std::thread::sleep(std::time::Duration::from_millis(100));
                    Err(name.into())
                });
                assert_eq!(r, Err(name.into()));
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        }
        for p in [direct, hub] {
            let t = p.join().unwrap();
            assert!(t.contains(" 0% packet loss"), "{t}");
        }
    });
    for mut m in monitors {
        m.kill().unwrap();
        let mut t = String::new();
        m.stdout.take().unwrap().read_to_string(&mut t).unwrap();
        assert_eq!(t, "");
        m.wait().unwrap();
    }
    // The hub still gets what netfilter logs: its socket came along.
    let count = || {
        let t = all[1].sh("iptables -t mangle -nvxL PREROUTING");
        t.lines().find(|l| l.contains("224.0.0.5")).unwrap().split_whitespace().next().unwrap().to_string()
    };
    all[1].sh("iptables -t mangle -A PREROUTING -i dm0 -d 224.0.0.5");
    all[0].sh("ping -c3 -i 0.2 -W1 -I dm0 224.0.0.5 || true");
    assert_eq!(count(), "3");
    // And everybody still learns.
    assert!(a.show("clear ip nhrp shortcut").contains("1 entries cleared"));
    eventually("another shortcut", 15, || {
        ping(&all[1], 2, "192.168.3.1");
        shortcut(&all[1], 3)
    });
    net.ip("link set port1 down");
    assert!(ping(&all[1], 2, "192.168.3.1"));
}

#[test]
fn hub_of_frr() {
    if !have("GRE", supported()) || !have("FRR", has_frr()) {
        return;
    }
    let (net, all) = network();
    let f = Frr::start(&all[0], &["nhrpd"], HUB);
    let _a = Host::start(&all[1], MODULES, SPOKE);
    let _b = Host::start(&all[2], MODULES, SPOKE);
    eventually("registration", 20, || {
        let t = f.vtysh(&["show ip nhrp cache"]);
        t.contains("10.255.0.2") && t.contains("10.255.0.3")
    });
    shortcut_works(&net, &all, [false; 2]);
}

#[test]
fn spokes_of_frr() {
    if !have("GRE", supported()) || !have("FRR", has_frr()) {
        return;
    }
    let (net, all) = network();
    let h = Host::start(&all[0], MODULES, HUB);
    let _a = Frr::start(&all[1], &["nhrpd"], SPOKE);
    let b = Host::start(&all[2], MODULES, SPOKE);
    eventually("registration", 20, || {
        let t = h.show("show ip nhrp cache");
        t.contains("10.255.0.2") && t.contains("10.255.0.3")
    });
    // One spoke is FRR, the other one is ours.
    shortcut_works(&net, &all, [true, false]);
    drop(b);
    let c = Frr::start(&all[2], &["nhrpd"], SPOKE);
    eventually("both are FRR", 20, || ping(&all[1], 2, "192.168.3.1"));
    drop(c);
}

/// A listener that hands over what has been sent to it up to a mark, and can answer.
struct Server(UnixListener, Option<std::os::unix::net::UnixStream>);

impl Server {
    fn new(path: &str) -> Server {
        let _ = std::fs::remove_file(path);
        Server(UnixListener::bind(path).unwrap(), None)
    }
    fn until(&mut self, mark: &str) -> String {
        let s = self.1.get_or_insert_with(|| self.0.accept().unwrap().0);
        s.set_read_timeout(Some(std::time::Duration::from_secs(20))).unwrap();
        let mut all = vec![];
        let mut b = [0; 4096];
        while !String::from_utf8_lossy(&all).contains(mark) {
            let n = s.read(&mut b).unwrap();
            assert!(n > 0, "closed: {}", String::from_utf8_lossy(&all));
            all.extend_from_slice(&b[..n]);
        }
        String::from_utf8_lossy(&all).into_owned()
    }
    fn send(&mut self, b: &[u8]) {
        self.1.as_mut().unwrap().write_all(b).unwrap();
    }
}

/// With programs in the place of strongSwan and of an event manager.
#[test]
fn ipsec_and_events() {
    if !have("GRE", supported()) {
        return;
    }
    let (_net, all) = network();
    let dir = std::env::temp_dir().join(format!("nhrp-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (vici, events) = (dir.join("vici").display().to_string(), dir.join("events").display().to_string());
    // No other test needs it.
    nhrp::manager::VICI_SOCKET.set(vici.clone()).unwrap();
    let (mut v, mut e) = (Server::new(&vici), Server::new(&events));
    let _h = Host::start(&all[0], MODULES, HUB);
    let conf = SPOKE.replace(" tunnel source", " tunnel protection vici profile dmvpn\n tunnel source");
    let a = Host::start(&all[1], MODULES, &format!("nhrp event socket {events}\n{conf}"));
    let t = v.until("192.0.2.1");
    assert!(t.contains("list-sas") && t.contains("child-state-installed") && t.contains("initiate"), "{t:?}");
    assert!(a.show("show ip nhrp cache").lines().all(|l| !l.contains("nhs")));
    v.send(&sample_event("child-state-installed", "192.0.2.2", "192.0.2.1", (1, 2), "INSTALLED"));
    let t = e.until("\n\n");
    assert!(t.contains("event=authorize-binding\ntype=nhs") && t.contains("remote_cert=63657274"), "{t}");
    let id = t.lines().next().unwrap().to_string();
    e.send(format!("{id}\nresult=accept\n\n").as_bytes());
    eventually("the server is used", 5, || a.show("show ip nhrp cache").contains("nhs      10.255.0.1"));
    assert!(a.show("show dmvpn").contains("n      1    CN=192.0.2.1"), "{}", a.show("show dmvpn"));
    // Another process goes on with both connections, and neither side notices.
    a.replace(&nhrp::MODULE);
    let up = |a: &Host| a.show("show ip nhrp cache").contains("nhs      10.255.0.1") && a.show("show dmvpn").contains("n      1    CN=192.0.2.1");
    assert!(up(&a));
    for s in [&v, &e] {
        let mut b = [0; 64];
        let s = s.1.as_ref().unwrap();
        s.set_nonblocking(true).unwrap();
        assert_eq!((&*s).read(&mut b).unwrap_err().kind(), std::io::ErrorKind::WouldBlock, "it says something");
        s.set_nonblocking(false).unwrap();
    }
    // A message of which the first part went to the old one.
    let m = sample_event("child-state-installed", "192.0.2.2", "192.0.2.1", (1, 9), "INSTALLED");
    v.send(&m[..20]);
    std::thread::sleep(std::time::Duration::from_millis(200));
    a.replace(&nhrp::MODULE);
    v.send(&m[20..]);
    eventually("two SAs", 5, || a.show("show dmvpn json").contains("\"sas\":2") || a.show("show dmvpn json").contains("\"sas\": 2"));
    v.send(&sample_event("child-state-destroying", "192.0.2.2", "192.0.2.1", (1, 9), "DELETING"));
    eventually("one SA", 5, || !a.show("show dmvpn json").replace(' ', "").contains("\"sas\":2"));
    assert!(up(&a));
    // strongSwan ends, and starts again.
    v.1 = None;
    eventually("without IPsec", 5, || !a.show("show ip nhrp cache").contains("10.255.0.1"));
    v.until("list-sas");
    v.send(&sample_event("list-sa", "192.0.2.2", "192.0.2.1", (1, 3), "INSTALLED"));
    let t = e.until("\n\n");
    e.send(format!("{}\nresult=accept\n\n", t.lines().next().unwrap()).as_bytes());
    eventually("the server is used again", 5, || a.show("show ip nhrp cache").contains("nhs      10.255.0.1"));
    drop(a);
    let _ = std::fs::remove_dir_all(&dir);
}
