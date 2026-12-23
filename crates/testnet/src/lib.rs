//! Networks for tests: network namespaces joined by veth pairs, in which our
//! protocols and the original FRR daemons can run side by side.
//!
//! Needs root and `ip`. The FRR daemons are looked for in `$FRR_PREFIX`
//! (default `/opt/frr`), installed there from the frr-10.7.1 sources.

use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::time::{Duration, Instant};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A network namespace, deleted when dropped.
pub struct Ns {
    pub name: String,
}

pub fn sh(cmd: &str) -> Result<String, String> {
    let o = Command::new("sh").args(["-c", cmd]).output().map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into())
    } else {
        Err(format!("{cmd}: {}{}", String::from_utf8_lossy(&o.stdout), String::from_utf8_lossy(&o.stderr)))
    }
}

/// False, with a note, if tests in namespaces cannot run here. Panics instead
/// if FRR_TEST_ALL is set.
pub fn available() -> bool {
    let ok = unsafe { libc::geteuid() } == 0 && sh("ip netns add frrt-probe-$$ && ip netns del frrt-probe-$$").is_ok();
    skip_unless(ok, "network namespaces")
}

pub fn has_ipv6() -> bool {
    skip_unless(Path::new("/proc/sys/net/ipv6").exists(), "IPv6 in the kernel")
}

pub fn has_mpls() -> bool {
    skip_unless(Path::new("/proc/sys/net/mpls").exists(), "MPLS in the kernel")
}

pub fn has_frr() -> bool {
    skip_unless(frr_prefix().join("sbin/zebra").exists(), "FRR in $FRR_PREFIX")
}

fn skip_unless(ok: bool, what: &str) -> bool {
    assert!(ok || std::env::var_os("FRR_TEST_ALL").is_none(), "no {what}");
    if !ok {
        eprintln!("skipped: no {what}");
    }
    ok
}

fn frr_prefix() -> PathBuf {
    std::env::var_os("FRR_PREFIX").map_or_else(|| "/opt/frr".into(), PathBuf::from)
}

impl Ns {
    pub fn new(name: &str) -> Ns {
        let name = format!("t{}-{}-{name}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        sh(&format!("ip netns add {name} && ip -n {name} link set lo up")).unwrap();
        let ns = Ns { name };
        ns.sh("for f in /proc/sys/net/ipv4/conf/*/rp_filter; do echo 0 > $f; done; echo 1 > /proc/sys/net/ipv4/ip_forward; \
               [ ! -e /proc/sys/net/ipv6 ] || echo 1 > /proc/sys/net/ipv6/conf/all/forwarding");
        ns
    }
    /// Run a shell command inside.
    #[track_caller]
    pub fn sh(&self, cmd: &str) -> String {
        self.try_sh(cmd).unwrap()
    }
    pub fn try_sh(&self, cmd: &str) -> Result<String, String> {
        sh(&format!("ip netns exec {} sh -c '{}'", self.name, cmd.replace('\'', r"'\''")))
    }
    #[track_caller]
    pub fn ip(&self, args: &str) -> String {
        sh(&format!("ip -n {} {args}", self.name)).unwrap()
    }
    /// Run `f` on a thread inside. Threads and services started by it stay inside.
    pub fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let path = format!("/run/netns/{}", self.name);
        let t = std::thread::spawn(move || {
            use std::os::fd::AsRawFd;
            let h = std::fs::File::open(path).unwrap();
            assert_eq!(unsafe { libc::setns(h.as_raw_fd(), libc::CLONE_NEWNET) }, 0);
            f()
        });
        t.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
    }
    pub fn ifindex(&self, ifname: &str) -> u32 {
        self.ip(&format!("-o link show dev {ifname}")).split(':').next().unwrap().parse().unwrap()
    }
}

impl Drop for Ns {
    fn drop(&mut self) {
        let _ = sh(&format!("ip netns del {}", self.name));
    }
}

/// Join two namespaces by a link. Each end is (namespace, interface, addresses).
#[track_caller]
pub fn link(a: (&Ns, &str, &str), b: (&Ns, &str, &str)) {
    sh(&format!("ip link add {} netns {} type veth peer name {} netns {}", a.1, a.0.name, b.1, b.0.name)).unwrap();
    for (ns, i, addrs) in [a, b] {
        for x in addrs.split_whitespace() {
            ns.ip(&format!("addr add {x} dev {i}{}", if x.contains(':') { " nodad" } else { "" }));
        }
        let _ = ns.try_sh(&format!("echo 0 > /proc/sys/net/ipv6/conf/{i}/accept_dad"));
        ns.ip(&format!("link set {i} up"));
    }
}

#[track_caller]
pub fn eventually(what: &str, secs: u64, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(secs);
    while !f() {
        assert!(Instant::now() < end, "timed out after {secs} s: {what}");
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Original FRR daemons in a namespace, killed when dropped.
pub struct Frr {
    dir: PathBuf,
    procs: Vec<Child>,
}

impl Frr {
    /// `daemons` in addition to zebra, each optionally followed by options.
    #[track_caller]
    pub fn start(ns: &Ns, daemons: &[&str], conf: &str) -> Frr {
        let dir = std::env::temp_dir().join(format!("frr-{}", ns.name));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        let d = dir.display().to_string();
        let _ = sh(&format!("chown -R frr:frr {d}; chmod 755 {d}"));
        let mut f = Frr { dir, procs: vec![] };
        for (n, line) in ["zebra"].iter().chain(daemons).enumerate() {
            let (name, opts) = line.split_once(' ').unwrap_or((line, ""));
            let log = std::fs::File::create(f.dir.join(format!("{name}.log"))).unwrap();
            let c = Command::new("ip")
                .args(["netns", "exec", &ns.name])
                .arg(frr_prefix().join("sbin").join(name))
                .args(["-A", "127.0.0.1", "-z", &format!("{d}/zserv"), "-i", &format!("{d}/{name}.pid"), "--vty_socket", &d])
                .args(["-f", &format!("{d}/frr.conf"), "--log", "stdout", "--log-level", "debug"])
                .args(opts.split_whitespace())
                .stdin(Stdio::null())
                .stdout(log.try_clone().unwrap())
                .stderr(log)
                .spawn()
                .unwrap();
            f.procs.push(c);
            let sock = f.dir.join(format!("{name}.vty"));
            let end = Instant::now() + Duration::from_secs(20);
            while !sock.exists() {
                assert!(Instant::now() < end, "{name} does not start: {}", f.log(name));
                std::thread::sleep(Duration::from_millis(50));
            }
            if n == 0 {
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        f
    }
    /// Run commands in vtysh.
    pub fn vtysh(&self, cmds: &[&str]) -> String {
        let mut c = Command::new(frr_prefix().join("bin/vtysh"));
        c.arg("--vty_socket").arg(&self.dir);
        for x in cmds {
            c.args(["-c", x]);
        }
        let o = c.output().unwrap();
        String::from_utf8_lossy(&o.stdout).to_string() + &String::from_utf8_lossy(&o.stderr)
    }
    pub fn log(&self, daemon: &str) -> String {
        std::fs::read_to_string(self.dir.join(format!("{daemon}.log"))).unwrap_or_default()
    }
}

impl Drop for Frr {
    fn drop(&mut self) {
        for p in self.procs.iter_mut().rev() {
            let _ = p.kill();
            let _ = p.wait();
        }
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
