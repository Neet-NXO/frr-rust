//! The whole program on both routers of an MLAG pair, whose processes are killed. Runs where
//! the kernel has bridges and bonds:
//!
//!   tools/uml.sh PROGRAM, which `cargo test --no-run -p frr --test mlag` names

use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use testnet::pair::*;
use testnet::*;

struct Program {
    dir: PathBuf,
    ns: String,
    main: Option<Child>,
}

impl Program {
    fn new(ns: &Ns, conf: &str) -> Program {
        let dir = std::env::temp_dir().join(format!("mlag-{}", ns.name));
        std::fs::create_dir_all(dir.join("run")).unwrap();
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        let mut p = Program { dir, ns: ns.name.clone(), main: None };
        p.start();
        p
    }
    fn path(&self, n: &str) -> String {
        self.dir.join(n).display().to_string()
    }
    fn start(&mut self) {
        let log = std::fs::File::options().create(true).append(true).open(self.dir.join("log")).unwrap();
        let mut c = Command::new("ip");
        // As the systemd unit does it.
        c.args(["netns", "exec", &self.ns, env!("CARGO_BIN_EXE_frr"), "-r", "-g", "60", "-f", &self.path("frr.conf"), "-R", &self.path("run"), "-d", &self.path("state"), "-s", &self.path("vty")]);
        self.main = Some(c.stdin(Stdio::null()).stdout(log.try_clone().unwrap()).stderr(log).spawn().unwrap());
        eventually("the program answers", 60, || self.vtysh("show version").is_ok());
    }
    fn vtysh(&self, line: &str) -> Result<String, String> {
        sh(&format!("{} -s {} -c '{line}'", env!("CARGO_BIN_EXE_vtysh"), self.path("vty")))
    }
    fn show(&self, line: &str) -> String {
        self.vtysh(line).unwrap_or_default()
    }
    fn pid(&self, name: &str) -> Option<u32> {
        // Those in our namespace.
        let all = sh(&format!("ip netns pids {}", self.ns)).unwrap_or_default();
        all.lines().filter_map(|p| p.trim().parse().ok()).find(|p: &u32| std::fs::read_to_string(format!("/proc/{p}/comm")).is_ok_and(|c| c.trim() == name))
    }
    fn kill(&self, name: &str) -> u32 {
        let p = self.pid(name).unwrap_or_else(|| panic!("no process {name}"));
        sh(&format!("kill -9 {p}")).unwrap();
        p
    }
}

impl Drop for Program {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("---- {}\n{}", self.ns, std::fs::read_to_string(self.dir.join("log")).unwrap_or_default());
        }
        if let Some(mut c) = self.main.take() {
            let _ = sh(&format!("ip netns pids {} | xargs -r kill -9", self.ns));
            let _ = c.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn processes_die() {
    if !supported() {
        return;
    }
    let n = net(false);
    let conf = |i: usize| format!("mlag\n peer-link peer0\n backup-address 192.0.2.{}\n system-mac {SYSTEM}\n startup-delay 1\n timers 1000 5000\nexit\ninterface bond1\n mlag id 1\nexit\ninterface br0\n ip pim\n ip pim active-active\n ip igmp\nexit\n", 2 - i);
    let mut p = [0, 1].map(|i| Program::new(&n.r[i], &conf(i)));
    let together = |p: &[Program; 2]| {
        eventually("together", 60, || p.iter().all(|p| {
            let s = p.show("show mlag");
            s.contains("MLAG: together") && s.contains("Session: up") && s.contains("Bonds: in service")
        }) && n.ports() == 2);
        eventually("filters", 20, || (0..2).all(|i| n.closed(i) && !n.quiet(i)));
        eventually("PIM knows", 60, || p.iter().all(|p| p.show("show ip pim mlag summary").contains("Zebra peer state: up")));
    };
    together(&p);
    assert!(p[0].show("show modules").lines().any(|l| l.contains("mlag") && !l.contains("not in use")), "{}", p[0].show("show modules"));

    let a = send(&n.o[0], "eth0", 1, [2, 0, 0, 0, 0, 1], BROADCAST, 5);
    let b = send(&n.o[1], "eth0", 2, [2, 0, 0, 0, 0, 2], BROADCAST, 5);
    let (ra, rb) = (receive(&n.host, "bond0", 1), receive(&n.host, "bond0", 2));
    // From the host to one behind each router.
    let c = send(&n.host, "bond0", 3, HOST, BROADCAST, 5);
    let rc = [receive(&n.o[0], "eth0", 3), receive(&n.o[1], "eth0", 3)];
    wait(300);
    let all = |what: &str, lost: usize, f: &mut dyn FnMut()| {
        once(what, &a, &ra, lost, || once(what, &b, &rb, lost, || once(what, &c, &rc[0], lost, || once(what, &c, &rc[1], lost, f))));
    };
    all("nothing happens", 0, &mut || wait(1000));
    // Nobody is busy with nothing.
    let ticks = |name: &str| {
        let t = std::fs::read_to_string(format!("/proc/{}/stat", p[0].pid(name).unwrap())).unwrap();
        t.rsplit(") ").next().unwrap().split(' ').skip(11).take(2).map(|n| n.parse::<u64>().unwrap()).sum::<u64>()
    };
    let used = ["frr-zebra", "frr-mlag"].map(ticks);
    wait(5000);
    let used = [ticks("frr-zebra") - used[0], ticks("frr-mlag") - used[1]];
    eprintln!("hundredths of a second in 5 s: {used:?}");
    assert!(used.iter().all(|u| *u < 50), "{used:?}");
    let roles = || p.iter().map(|p| p.show("show mlag").contains("This router: primary")).collect::<Vec<_>>();
    let before = roles();
    for i in [0, 1] {
        all("the process of MLAG is killed", 0, &mut || {
            let old = p[i].kill("frr-mlag");
            eventually("a new one", 60, || p[i].pid("frr-mlag").is_some_and(|p| p != old));
            together(&p);
            assert!(!p[1 - i].show("show mlag").contains("alone"));
        });
        assert_eq!(roles(), before);
        // With it all others start again.
        all("the process of the RIB is killed", 0, &mut || {
            let old = p[i].kill("frr-zebra");
            eventually("a new one", 60, || p[i].pid("frr-zebra").is_some_and(|p| p != old));
            wait(1000);
            together(&p);
        });
        assert_eq!(roles(), before);
    }
    // Both go over to another program, one after the other: the other one notices nothing.
    // What the crashes have left has to be gone first.
    wait(10_000);
    for i in [0, 1] {
        let log = |i: usize| std::fs::read_to_string(p[i].dir.join("log")).unwrap();
        let said = log(1 - i).len();
        all("all processes are replaced", 0, &mut || {
            let t = sh(&format!("{} upgrade --all -s {} -R {} 2>&1", env!("CARGO_BIN_EXE_frr"), p[i].path("vty"), p[i].path("run"))).unwrap();
            println!("{t}");
            assert!(t.contains("\nmlag: replaced in ") && t.contains("\npim: replaced in ") && !t.contains("restarted"), "{t}");
            wait(7000);
        });
        together(&p);
        assert_eq!(&log(1 - i)[said..], "");
        assert_eq!(roles(), before);
    }
    // Everything at once. The kernel goes on by itself for a while.
    for i in [0, 1] {
        all("the whole program is killed, and starts again", 0, &mut || {
            sh(&format!("ip netns pids {} | xargs -r kill -9 2>/dev/null || true", p[i].ns)).unwrap();
            let _ = p[i].main.take().unwrap().wait();
            wait(500);
            p[i].start();
            together(&p);
        });
    }
    // In good order, as when the package is updated.
    all("the program is restarted", 0, &mut || {
        let main = p[1].main.as_mut().unwrap();
        sh(&format!("kill -TERM {0}", main.id())).unwrap();
        let _ = main.wait();
        wait(500);
        p[1].start();
        together(&p);
    });
    for p in &p {
        let log = std::fs::read_to_string(p.dir.join("log")).unwrap();
        assert!(!log.contains("Unknown command"), "a new process does not take its configuration: {log}");
    }
    // Its process is only there while it is configured.
    p[1].vtysh("configure terminal\nno mlag").unwrap();
    eventually("the process ends", 30, || p[1].pid("frr-mlag").is_none());
    eventually("the other one is alone", 30, || p[0].show("show mlag").contains("MLAG: alone"));
    assert!(p[1].show("show modules").lines().any(|l| l.contains("mlag") && l.contains("not in use")));
    assert!(!n.nft(1).contains("frr_mlag"));
}
