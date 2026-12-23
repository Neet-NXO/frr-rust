//! Two routers, each the whole program with its processes.

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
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
    let (a, _b) = (start(a, 1), start(b, 2));
    let bfd = || {
        a.show("show bfd peers brief")
            .lines()
            .any(|l| l.contains("10.0.0.2") && l.contains(" up"))
    };
    let ldp = || a.show("show mpls ldp neighbor").contains("OPERATIONAL");
    let route = || a.ns.sh("ip route show 2.2.2.2").contains("eth0");
    eventually("everything up", 40, || bfd() && ldp() && route());
    assert!(a.show("show ip route rip").contains("2.2.2.2/32"));
    assert!(a.show("show mpls ldp binding").contains("2.2.2.2/32"));
    for (syntax, part) in [
        ("show ip rip", "2.2.2.2/32"),
        ("show running-config", "discovery transport-address 1.1.1.1"),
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
        let old = a.child(name).unwrap_or_else(|| panic!("no process {name}"));
        sh(&format!("kill -9 {old}")).unwrap();
        eventually("a new process", 10, || {
            a.child(name).is_some_and(|p| p != old)
        });
        assert!(name == "bfd" || route(), "{name}");
        eventually(name, 40, || bfd() && ldp() && route());
    }
}
