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
        let dir = std::env::temp_dir().join(format!("whole-{}", ns.name));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        let log = std::fs::File::create(dir.join("log")).unwrap();
        let main = Command::new("ip")
            .args(["netns", "exec", &ns.name, env!("CARGO_BIN_EXE_frr"), "-f"])
            .arg(dir.join("frr.conf"))
            .arg("-R")
            .arg(&dir)
            .arg("-d")
            .arg(dir.join("state"))
            .stdin(Stdio::null())
            .stdout(log.try_clone().unwrap())
            .stderr(log)
            .spawn()
            .unwrap();
        Router { ns, dir, main }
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
        let conf = format!(
            "interface eth0
{mpls} ip rip bfd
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
    for name in ["ldp", "rip", "bfd"] {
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
            std::thread::sleep(Duration::from_secs(2));
            assert_eq!(events(), seen, "the neighbor has noticed");
        }
    }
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
