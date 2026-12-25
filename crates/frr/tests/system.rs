//! Two routers, each the whole program with its processes.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};
use testnet::*;

struct Router {
    ns: Ns,
    dir: PathBuf,
    main: Child,
}

impl Router {
    fn start(ns: Ns, conf: &str) -> Router {
        Router::start_with(ns, conf, &[])
    }
    fn start_with(ns: Ns, conf: &str, env: &[(&str, &str)]) -> Router {
        let dir = std::env::temp_dir().join(format!("whole-{}", ns.name));
        std::fs::create_dir_all(&dir).unwrap();
        let main = Router::run_with(&ns, &dir, conf, &[], env);
        Router { ns, dir, main }
    }

    /// Stop everything, except for what is in the kernel.
    fn stop(&mut self) {
        sh(&format!("kill -TERM {}", self.main.id())).unwrap();
        self.main.wait().unwrap();
    }

    fn run(ns: &Ns, dir: &std::path::Path, conf: &str, more: &[&str]) -> Child {
        Router::run_with(ns, dir, conf, more, &[])
    }

    fn run_with(ns: &Ns, dir: &std::path::Path, conf: &str, more: &[&str], env: &[(&str, &str)]) -> Child {
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        Command::new("ip")
            .args(["netns", "exec", &ns.name, env!("CARGO_BIN_EXE_frr"), "-f"])
            .arg(dir.join("frr.conf"))
            .arg("-R")
            .arg(&dir)
            .arg("-d")
            .arg(dir.join("state"))
            .envs(env.iter().copied())
            .args(more)
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap()
    }

    fn show(&self, line: &str) -> String {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vtysh"));
        let o = c
            .arg("-s")
            .arg(self.dir.join("vtysh.sock"))
            .args(["-c", line])
            .output()
            .unwrap();
        String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr)
    }

    /// The process of a module.
    fn child(&self, name: &str) -> Option<u32> {
        let list = sh(&format!("pgrep -P {}", self.main.id())).unwrap_or_default();
        list.lines().filter_map(|p| p.parse().ok()).find(|p| {
            std::fs::read_to_string(format!("/proc/{p}/comm"))
                .is_ok_and(|c| c.trim() == format!("frr-{name}"))
        })
    }
}

impl Drop for Router {
    fn drop(&mut self) {
        let _ = sh(&format!("kill -TERM {}", self.main.id()));
        let _ = self.main.wait();
        if std::thread::panicking() {
            eprintln!(
                "---- {}\n{}",
                self.ns.name,
                std::fs::read_to_string(self.dir.join("log")).unwrap_or_default()
            );
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// RIP finds the loopbacks and is watched by BFD, LDP has its session between them.
#[test]
fn rip_ldp_and_bfd() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let start = |ns: Ns, r: u8| {
        ns.sh(&format!("ip addr add {r}.{r}.{r}.{r}/32 dev lo"));
        let mpls = if has_mpls() { " mpls enable\n" } else { "" };
        // The new process has to be there before the neighbor misses the old one.
        let times = if slow() { 20 } else { 3 };
        let conf = format!(
            "bfd
 profile P
  detect-multiplier {times}
 exit
exit
interface eth0
{mpls} ip rip bfd
 ip rip bfd profile P
exit
router rip
 network 10.0.0.0/8
 redistribute connected
 timers basic 5 15 10
exit
mpls ldp
 router-id {r}.{r}.{r}.{r}
 address-family ipv4
  discovery transport-address {r}.{r}.{r}.{r}
  interface eth0
  exit
 exit-address-family
exit
"
        );
        Router::start(ns, &conf)
    };
    let (a, b) = (start(a, 1), start(b, 2));
    let bfd = || {
        a.show("show bfd peers brief")
            .lines()
            .any(|l| l.contains("10.0.0.2") && l.contains(" up"))
    };
    // Without labels in the kernel there is no LDP either.
    eventually("the command line", 20, || a.show("show version").contains("frr-rust"));
    let labels = !a.show("show version").contains("MPLS (");
    let ldp = || !labels || a.show("show mpls ldp neighbor").contains("OPERATIONAL");
    let route = || a.ns.sh("ip route show 2.2.2.2").contains("eth0");
    eventually("everything up", 40, || bfd() && ldp() && route());
    assert!(a.show("show ip route rip").contains("2.2.2.2/32"));
    assert!(!labels || a.show("show mpls ldp binding").contains("2.2.2.2/32"));
    for (syntax, part) in [
        ("show ip rip", "2.2.2.2/32"),
        ("show running-config", if labels { "discovery transport-address 1.1.1.1" } else { "router rip" }),
        ("show running-config", " timers basic 5 15 10"),
    ] {
        assert!(a.show(syntax).contains(part), "{}", a.show(syntax));
    }
    if has_mpls() {
        // An implicit null from the last router: no label.
        eventually("labels", 5, || {
            a.show("show mpls ldp binding 2.2.2.2/32")
                .contains("imp-null")
        });
    }

    // Each comes back after it was killed, without the route ever being gone.
    for name in ["ldp", "rip", "bfd"].into_iter().filter(|n| labels || *n != "ldp") {
        let events = || b.show("show bfd peers counters").lines().filter(|l| l.contains("Session ")).collect::<String>();
        let old = a.child(name).unwrap_or_else(|| panic!("no process {name}"));
        let seen = events();
        sh(&format!("kill -9 {old}")).unwrap();
        eventually("a new process", 10, || {
            a.child(name).is_some_and(|p| p != old)
        });
        assert!(route(), "{name}");
        eventually(name, 40, || bfd() && ldp() && route());
        if name == "bfd" {
            // Longer than the detection time.
            std::thread::sleep(Duration::from_secs(if slow() { 8 } else { 2 }));
            assert_eq!(events(), seen, "the neighbor has noticed");
        }
    }
}

/// What a previous run has left goes once BGP has heard from all neighbors, or after the
/// restart time that it tells them, whatever `-g` says.
#[test]
fn old_routes_go_when_bgp_is_complete() {
    if !available() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    let conf = |r: u8, bgp: &str, more: &str| {
        format!("{more}router bgp 6500{r}\n no bgp ebgp-requires-policy\n no bgp network import-check\n neighbor 10.0.0.{} remote-as external\n{bgp}exit\n", 3 - r)
    };
    let nets = |l: &[u8]| conf(2, &l.iter().map(|n| format!(" network 198.51.{n}.0/24\n")).collect::<String>(), "");
    let ours = |bgp: &str, n: u8| conf(1, bgp, &format!("ip route 192.0.{n}.0/24 10.0.0.2\n"));
    let keep = ["-r", "-g", "600"];
    let mut a = Router::start(a, "");
    a.stop();
    a.main = Router::run(&a.ns, &a.dir, &ours("", 1), &keep);
    let mut b = Router::start(b, &nets(&[1, 2]));
    let route = |a: &Router, p: &str| !a.ns.sh(&format!("ip route show {p}")).is_empty();
    eventually("everything there", 40, || ["198.51.1.0/24", "198.51.2.0/24", "192.0.1.0/24"].iter().all(|p| route(&a, p)));

    a.stop();
    b.stop();
    b.main = Router::run(&b.ns, &b.dir, &nets(&[1]), &[]);
    assert!(route(&a, "198.51.2.0/24"));
    a.main = Router::run(&a.ns, &a.dir, &ours("", 2), &keep);
    eventually("old routes gone", 60, || {
        assert!(route(&a, "198.51.1.0/24"), "it was there all the time");
        !route(&a, "198.51.2.0/24") && !route(&a, "192.0.1.0/24")
    });
    assert!(route(&a, "192.0.2.0/24"));

    // The neighbor does not come back.
    a.stop();
    b.stop();
    a.main = Router::run(&a.ns, &a.dir, &ours(" bgp graceful-restart restart-time 12\n", 2), &keep);
    let start = Instant::now();
    eventually("the restart time is over", 40, || !route(&a, "198.51.1.0/24"));
    assert!(start.elapsed() >= Duration::from_secs(12), "{:?}", start.elapsed());
    let log = std::fs::read_to_string(a.dir.join("log")).unwrap();
    assert!(log.contains("without waiting any longer for bgp"), "{log}");
}

/// The process of BFD is killed. Neither FRR on the other side nor our own
/// protocols see a session go down, with authentication or without.
#[test]
fn bfd_goes_on_after_a_crash() {
    if !available() || !has_frr() {
        return;
    }
    let (a, b) = (Ns::new("a"), Ns::new("b"));
    link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
    a.sh("ip addr add 10.0.1.1/24 dev eth0");
    b.sh("ip addr add 10.0.1.2/24 dev eth0");
    let keys = "key chain k\n key 1\n  key-string secret\n  cryptographic-algorithm hmac-sha-1\n exit\nexit\n";
    let auth = "  authentication key-chain k\n  authentication algorithm meticulous\n";
    // Detection takes 3 s, as the new process may start slowly while other tests run.
    let slow = "  receive-interval 1000\n  transmit-interval 1000\n";
    let ours = format!(
        "{keys}interface eth0\n ip rip bfd\nexit\nrouter rip\n network 10.0.0.0/8\nexit
bfd\n peer 10.0.1.2 local-address 10.0.1.1 interface eth0\n{slow}{auth} exit\nexit\n"
    );
    let theirs = format!(
        "{keys}router rip\n network 10.0.0.0/8\nexit
bfd\n peer 10.0.0.1 interface eth0\n{slow} exit\n peer 10.0.1.1 local-address 10.0.1.2 interface eth0\n{slow}{auth} exit\nexit\n"
    );
    let frr = Frr::start(&b, &["mgmtd", "bfdd", "ripd"], &theirs);
    let a = Router::start(a, &ours);
    let up = |t: &str| t.matches("Status: up").count();
    let ours = || a.show("show bfd peers");
    let theirs = || frr.vtysh(&["show bfd peers"]);
    eventually("both sessions", 40, || up(&ours()) == 2 && up(&theirs()) == 2);
    // Until the intervals have been agreed on.
    std::thread::sleep(Duration::from_secs(3));
    let part = |t: &str, what: &str| {
        let mut v: Vec<String> = t.lines().filter(|l| l.contains(what)).map(|l| l.trim().to_string()).collect();
        v.sort();
        v
    };
    let events = || part(&frr.vtysh(&["show bfd peers counters"]), "Session ");
    let before = (part(&ours(), "ID: "), part(&theirs(), "ID: "), events());

    let old = a.child("bfd").unwrap();
    sh(&format!("kill -9 {old}")).unwrap();
    eventually("a new process", 10, || a.child("bfd").is_some_and(|p| p != old));
    // Also after the time in which all sessions have to be back.
    let end = Instant::now() + Duration::from_secs(12);
    while Instant::now() < end {
        assert_eq!(up(&theirs()), 2, "{}", theirs());
        std::thread::sleep(Duration::from_millis(200));
    }
    assert_eq!((part(&ours(), "ID: "), part(&theirs(), "ID: "), events()), before);
    assert_eq!(up(&ours()), 2);
    let t = a.show("show bfd peers counters");
    assert_eq!(part(&t, "Session down events: 0").len(), 2, "{t}");
    let log = std::fs::read_to_string(a.dir.join("log")).unwrap();
    assert!(log.contains("going on with 2 sessions"), "{log}");
}

/// The same with IPv6, in a VRF, over several hops, with echo packets and without a
/// session on the other side (SBFD). The VRF has the same addresses as the rest.
#[test]
fn every_kind_of_bfd_session_goes_on() {
    if !available() || !has_ipv6() || !have("VRFs", sh("ip link add frrtprobe type vrf table 77 && ip link del frrtprobe").is_ok()) {
        return;
    }
    let ns = [Ns::new("a"), Ns::new("b")];
    link((&ns[0], "eth0", "10.0.0.1/24"), (&ns[1], "eth0", "10.0.0.2/24"));
    for n in &ns {
        n.sh("ip link add RED type vrf table 10; ip link set RED up");
    }
    link((&ns[0], "red0", "10.0.0.1/24"), (&ns[1], "red0", "10.0.0.2/24"));
    for (n, r) in ns.iter().zip([1, 2]) {
        // An interface loses its IPv6 addresses when it moves to a VRF.
        n.sh(&format!("ip link set red0 master RED; for i in eth0 red0; do ip addr add 2001:db8::{r}/64 dev $i nodad; done"));
        n.sh(&format!("ip addr add 2001:db8:ff::{r}/128 dev lo nodad; ip route add 2001:db8:ff::{}/128 via 2001:db8::{}", 3 - r, 3 - r));
    }
    let slow = "  receive-interval 1000\n  transmit-interval 1000\n exit\n";
    let conf = |r: u8| {
        let o = 3 - r;
        let sbfd = if r == 1 {
            format!(" peer 2001:db8:ff::2 bfd-mode sbfd-init bfd-name there multihop local-address 2001:db8:ff::1 remote-discr 456\n{slow}")
        } else {
            " sbfd reflector source-address 2001:db8:ff::2 discriminator 456\n".into()
        };
        format!(
            "bfd
 peer 10.0.0.{o} interface eth0\n  echo-mode\n  echo transmit-interval 1000\n  echo receive-interval 1000\n{slow} peer 10.0.0.{o} vrf RED interface red0\n{slow} peer 2001:db8::{o} local-address 2001:db8::{r} interface eth0
{slow} peer 2001:db8::{o} local-address 2001:db8::{r} vrf RED interface red0\n{slow} peer 2001:db8:ff::{o} multihop local-address 2001:db8:ff::{r}\n{slow}{sbfd}exit\n"
        )
    };
    let [a, b] = ns;
    let (a, b) = (Router::start(a, &conf(1)), Router::start(b, &conf(2)));
    // Those of all VRFs.
    let part = |r: &Router, line: &str, what: &str| {
        let mut v: Vec<String> = r.show(line).lines().filter(|l| l.contains(what)).map(|l| l.trim().to_string()).collect();
        v.sort();
        v
    };
    // What must not change.
    let state = |r: &Router| (part(r, "show bfd peers", "ID: "), part(r, "show bfd peers counters", "Session "));
    let up = |r: &Router| part(r, "show bfd peers", "Status: up").len();
    let end = Instant::now() + Duration::from_secs(40);
    while (up(&a), up(&b)) != (6, 5) {
        assert!(Instant::now() < end, "{}{}", a.show("show bfd peers"), b.show("show bfd peers"));
        std::thread::sleep(Duration::from_millis(200));
    }
    std::thread::sleep(Duration::from_secs(4));
    let theirs = state(&b);
    let ids = state(&a).0;
    // First the one that asks, then the one with the reflector.
    for (r, n) in [(&a, 6), (&b, 5)] {
        let old = r.child("bfd").unwrap();
        sh(&format!("kill -9 {old}")).unwrap();
        eventually("a new process", 10, || r.child("bfd").is_some_and(|p| p != old));
        let end = Instant::now() + Duration::from_secs(12);
        while Instant::now() < end {
            let (o, m) = if n == 6 { (&b, 5) } else { (&a, 6) };
            assert_eq!(up(o), m, "{}", o.show("show bfd peers"));
            std::thread::sleep(Duration::from_millis(500));
        }
        assert_eq!(up(r), n);
        let log = std::fs::read_to_string(r.dir.join("log")).unwrap();
        assert!(log.contains(&format!("going on with {n} sessions")), "{log}");
        assert_eq!(state(&a).0, ids);
        if n == 6 {
            assert_eq!(state(&b), theirs);
        }
    }
    let t = part(&a, "show bfd peers counters", "Session down events: ");
    assert!(t.len() == 6 && t.iter().all(|l| l.ends_with(": 0")), "{t:?}");
}

/// Whoever is only mentioned in statements that this kernel cannot carry out has no process.
#[test]
fn no_process_for_what_the_kernel_lacks() {
    if !available() {
        return;
    }
    let ns = Ns::new("a");
    ns.sh("ip link add eth0 type veth peer name eth1 && ip addr add 10.0.0.1/24 dev eth0 && ip link set eth0 up");
    let conf = "vrf RED
exit-vrf
interface eth0
 mpls enable
 ip pim active-active
 ipv6 pim active-active
exit
interface eth1 vrf RED
 vrrp 5
 ip igmp
 ip nhrp network-id 1
 ipv6 mld
exit
router bgp 65000 vrf RED
 neighbor 192.0.2.1 remote-as 65001
exit
router ospf vrf RED
exit
router ospf6 vrf RED
exit
router isis A vrf RED
exit
router ripng vrf RED
exit
router eigrp 5 vrf RED
exit
router pim vrf RED
exit
mpls ldp
 router-id 10.0.0.1
exit
l2vpn A type vpls
exit
mlag
 peer-link eth0
exit
segment-routing
 traffic-eng
  segment-list A
  exit
 exit
exit
router rip
 network 10.0.0.0/8
exit
";
    let r = Router::start_with(ns, conf, &[("FRR_TEST_LACKS", "vrf,mpls,mlag")]);
    eventually("the one that is left", 40, || r.child("rip").is_some());
    let running = || {
        let l = sh(&format!("ps -o comm= --ppid {}", r.main.id())).unwrap_or_default();
        let mut v: Vec<String> = l.lines().map(|l| l.trim().to_string()).collect();
        v.sort();
        v
    };
    let first = running();
    let protocols = ["bgp", "ospf", "ospf6", "isis", "ripng", "eigrp", "pim", "pim6", "ldp", "mlag", "vrrp", "nhrp", "bfd", "srte"];
    for p in protocols {
        assert!(r.child(p).is_none(), "{p} runs: {first:?}");
    }
    // Nor when somebody tries to enter it.
    for l in ["router bgp 65000 vrf RED", "mpls ldp", "mlag"] {
        let mut c = Command::new(env!("CARGO_BIN_EXE_vtysh"));
        let o = c.arg("-s").arg(r.dir.join("vtysh.sock")).args(["-c", "configure terminal", "-c", l]).output().unwrap();
        let t = String::from_utf8_lossy(&o.stdout).into_owned() + &String::from_utf8_lossy(&o.stderr);
        assert!(t.contains("this kernel does not support"), "{t}");
    }
    std::thread::sleep(std::time::Duration::from_secs(1));
    assert_eq!(running(), first);
    let m = r.show("show modules");
    for p in protocols {
        assert!(m.lines().any(|l| l.split_whitespace().any(|w| w == p) && l.contains("not in use")), "{p}\n{m}");
    }
    let c = r.show("show running-config");
    assert!(c.contains("router rip") && !c.contains("RED") && !c.contains("mlag"), "{c}");
}
