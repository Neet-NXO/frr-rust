//! Networks for tests: network namespaces joined by veth pairs, in which our
//! protocols and the original FRR daemons can run side by side.
//!
//! Needs root and `ip`. The FRR daemons are looked for in `$FRR_PREFIX`
//! (default `/opt/frr`), installed there from the frr-10.7.1 sources.

use module_api::config::{parse, ConfigLine};
use module_api::{handover, CmdError, Context, Failure, Instance, Module, Services, Setup, Stop};
use rib_api::{NextHop, NextHopGroup, Proto, RibService, RouteAttrs, RouteBatch, VrfId};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

mod apart;
mod formats;
pub mod meanwhile;
pub mod pair;

use apart::{Apart, Front};
pub use formats::formats;
pub use meanwhile::{Meanwhile, Unnoticed};

static NEXT: AtomicU32 = AtomicU32::new(0);

/// A network namespace, deleted when dropped.
pub struct Ns {
    pub name: String,
}

pub fn sh(cmd: &str) -> Result<String, String> {
    let o = Command::new("sh")
        .args(["-c", cmd])
        .output()
        .map_err(|e| e.to_string())?;
    if o.status.success() {
        Ok(String::from_utf8_lossy(&o.stdout).into())
    } else {
        Err(format!(
            "{cmd}: {}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        ))
    }
}

/// False, with a note, if tests in namespaces cannot run here. Panics instead
/// if FRR_TEST_ALL is set.
pub fn available() -> bool {
    let ok = rustix::process::geteuid().is_root()
        && sh("ip netns add frrt-probe-$$ && ip netns del frrt-probe-$$").is_ok();
    skip_unless(ok, "network namespaces")
}

pub fn has_ipv6() -> bool {
    skip_unless(
        Path::new("/proc/sys/net/ipv6").exists(),
        "IPv6 in the kernel",
    )
}

/// Whether the kernel can do something, found out as the program does it.
pub fn can(f: module_api::kernel::Feature) -> bool {
    skip_unless(!zebra::probe::missing().contains(&f), f.title())
}

/// Linux 4.1 and 4.2 have the switches, but no routes that add labels.
pub fn has_mpls() -> bool {
    can(module_api::kernel::Feature::Mpls) && skip_unless(
        Path::new("/proc/sys/net/mpls").exists(),
        "MPLS in the kernel",
    )
}

pub fn has_frr() -> bool {
    skip_unless(
        frr_prefix().join("sbin/zebra").exists(),
        "FRR in $FRR_PREFIX",
    )
}

/// In a machine without hardware support, which can take ten times as long as a real one
/// (tools/vmroot.sh sets this). What has to be quick may then be slower.
pub fn slow() -> bool {
    std::env::var_os("FRR_TEST_SLOW").is_some_and(|v| !v.is_empty())
}

/// Whether waiting takes no time (tools/uml.sh). Elsewhere a test that would go on for many
/// minutes does so for a shorter time, or not at all.
pub fn waiting_is_free() -> bool {
    std::fs::read_to_string("/proc/cmdline").is_ok_and(|t| t.split_whitespace().any(|w| w == "time-travel"))
}

pub fn have(what: &str, ok: bool) -> bool {
    skip_unless(ok, what)
}

fn skip_unless(ok: bool, what: &str) -> bool {
    assert!(
        ok || std::env::var_os("FRR_TEST_ALL").is_none(),
        "no {what}"
    );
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
        let name = format!(
            "t{}-{}-{name}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        );
        sh(&format!(
            "ip netns add {name} && ip -n {name} link set lo up"
        ))
        .unwrap();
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
        sh(&format!(
            "ip netns exec {} sh -c '{}'",
            self.name,
            cmd.replace('\'', r"'\''")
        ))
    }
    #[track_caller]
    pub fn ip(&self, args: &str) -> String {
        sh(&format!("ip -n {} {args}", self.name)).unwrap()
    }
    /// Run `f` on a thread inside. Threads and services started by it stay inside.
    pub fn run<T: Send + 'static>(&self, f: impl FnOnce() -> T + Send + 'static) -> T {
        let path = format!("/run/netns/{}", self.name);
        let t = std::thread::spawn(move || {
            use std::os::fd::AsFd;
            let h = std::fs::File::open(path).unwrap();
            rustix::thread::move_into_link_name_space(h.as_fd(), Some(rustix::thread::LinkNameSpaceType::Network)).unwrap();
            f()
        });
        t.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
    }
    pub fn ifindex(&self, ifname: &str) -> u32 {
        self.ip(&format!("-o link show dev {ifname}"))
            .split(':')
            .next()
            .unwrap()
            .parse()
            .unwrap()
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
    sh(&format!(
        "ip link add {} netns {} type veth peer name {} netns {}",
        a.1, a.0.name, b.1, b.0.name
    ))
    .unwrap();
    for (ns, i, addrs) in [a, b] {
        for x in addrs.split_whitespace() {
            ns.ip(&format!(
                "addr add {x} dev {i}{}",
                if x.contains(':') { " nodad" } else { "" }
            ));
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
    space: String,
    procs: Vec<Child>,
}

impl Frr {
    /// `daemons` in addition to zebra, each optionally followed by options.
    /// With mgmtd among them, the configuration is given to vtysh.
    #[track_caller]
    pub fn start(ns: &Ns, daemons: &[&str], conf: &str) -> Frr {
        let dir = std::env::temp_dir().join(format!("frr-{}", ns.name));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("frr.conf"), conf).unwrap();
        let d = dir.display().to_string();
        let _ = sh(&format!("chown -R frr:frr {d}; chmod 755 {d}"));
        // The sockets of mgmtd have fixed places below this directory.
        let space = format!("/var/run/frr/{}", ns.name);
        let _ = sh(&format!("mkdir -p {space}; chown frr:frr /var/run/frr {space}"));
        let mut f = Frr { dir, space, procs: vec![] };
        let mgmt = daemons.contains(&"mgmtd");
        for (n, line) in ["zebra"].iter().chain(daemons).enumerate() {
            let (name, opts) = line.split_once(' ').unwrap_or((line, ""));
            let log = std::fs::File::create(f.dir.join(format!("{name}.log"))).unwrap();
            let c = Command::new("ip")
                .args(["netns", "exec", &ns.name])
                .arg(frr_prefix().join("sbin").join(name))
                .args([
                    "-A",
                    "127.0.0.1",
                    "-z",
                    &format!("{d}/zserv"),
                    "-i",
                    &format!("{d}/{name}.pid"),
                    "--vty_socket",
                    &d,
                ])
                .args([
                    "--log",
                    "stdout",
                    "--log-level",
                    "debug",
                ])
                .args(if mgmt { vec!["-N".into(), ns.name.clone()] } else { vec!["-f".into(), format!("{d}/frr.conf")] })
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
                assert!(
                    Instant::now() < end,
                    "{name} does not start: {}",
                    f.log(name)
                );
                std::thread::sleep(Duration::from_millis(50));
            }
            if n == 0 {
                std::thread::sleep(Duration::from_millis(300));
            }
        }
        if mgmt {
            // The daemons connect to mgmtd after they have their sockets.
            std::thread::sleep(Duration::from_millis(500));
            let r = f.run_vtysh(&[], &["-f", &format!("{d}/frr.conf")]);
            assert!(!r.contains("% ") && !r.contains("rror"), "{r}");
        }
        f
    }
    /// Run commands in vtysh.
    pub fn vtysh(&self, cmds: &[&str]) -> String {
        self.run_vtysh(cmds, &[])
    }
    fn run_vtysh(&self, cmds: &[&str], opts: &[&str]) -> String {
        let mut c = Command::new(frr_prefix().join("bin/vtysh"));
        c.arg("--vty_socket").arg(&self.dir).args(opts);
        for x in cmds {
            c.args(["-c", x]);
        }
        let o = c.output().unwrap();
        // It complains about its own missing configuration file.
        let noise = |l: &&str| {
            !l.starts_with("% Can't open configuration file")
                && !l.starts_with("Configuration file[")
        };
        let err = String::from_utf8_lossy(&o.stderr)
            .lines()
            .filter(noise)
            .map(|l| format!("{l}\n"))
            .collect::<String>();
        String::from_utf8_lossy(&o.stdout)
            .trim_start_matches('\n')
            .to_string()
            + err.trim_start_matches('\n')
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
        let _ = std::fs::remove_dir_all(&self.space);
    }
}

/// Our own router: the zebra crate and protocol modules, in a namespace. All
/// calls into them are made from inside it, since they may start threads.
pub struct Host {
    ns: String,
    state: PathBuf,
    /// Zebra is the first.
    mods: Mutex<Vec<Arc<dyn Instance>>>,
    names: Vec<&'static str>,
    /// All that has been configured.
    text: Mutex<String>,
    pub services: Services,
    /// If the RIB does not share them.
    front: Option<Front>,
    failures: Arc<Mutex<Vec<Failure>>>,
}

fn context(module: &'static str, takes_over: bool, state: &Path, services: &Services, failures: &Arc<Mutex<Vec<Failure>>>) -> Context {
    let f = failures.clone();
    Context::new(Setup {
        module,
        generation: 0,
        restarted: false,
        takes_over,
        state_dir: state.into(),
        services: services.clone(),
        on_failure: Box::new(move |x| f.lock().unwrap().push(x)),
    })
}

fn inside<T: Send>(ns: &str, f: impl FnOnce() -> T + Send) -> T {
    let path = format!("/run/netns/{ns}");
    std::thread::scope(|s| {
        let t = s.spawn(move || {
            use std::os::fd::AsFd;
            let h = std::fs::File::open(path).unwrap();
            rustix::thread::move_into_link_name_space(h.as_fd(), Some(rustix::thread::LinkNameSpaceType::Network)).unwrap();
            f()
        });
        t.join().unwrap_or_else(|e| std::panic::resume_unwind(e))
    })
}

impl Host {
    #[track_caller]
    pub fn start(ns: &Ns, modules: &[&dyn Module], conf: &str) -> Host {
        Host::begin(ns, modules, conf, false)
    }
    /// The RIB is behind a socket, as if it were another process. Then it can be replaced too.
    #[track_caller]
    pub fn start_apart(ns: &Ns, modules: &[&dyn Module], conf: &str) -> Host {
        Host::begin(ns, modules, conf, true)
    }
    #[track_caller]
    fn begin(ns: &Ns, modules: &[&dyn Module], conf: &str, apart: bool) -> Host {
        let services = Services::default();
        let rib = apart.then(|| Apart::new(&services));
        let failures = Arc::new(Mutex::new(vec![]));
        let zebra = zebra::module::ZebraModule {
            graceful: Duration::ZERO,
            retain: false,
        };
        let state = std::env::temp_dir().join(format!("state-{}", ns.name));
        std::fs::create_dir_all(&state).unwrap();
        let (mods, front) = inside(&ns.name, || {
            let start = |m: &dyn Module, s: &Services| m.start(context(m.name(), false, &state, s, &failures)).unwrap();
            let zebra = start(&zebra, rib.as_ref().map_or(&services, |r| &r.services));
            let front = rib.map(|r| Front::new(&state, r, &services));
            ([zebra].into_iter().chain(modules.iter().map(|m| start(*m, &services))).collect::<Vec<_>>(), front)
        });
        let h = Host {
            ns: ns.name.clone(),
            state,
            mods: Mutex::new(mods),
            names: ["zebra"].into_iter().chain(modules.iter().map(|m| m.name())).collect(),
            text: Mutex::default(),
            services,
            front,
            failures,
        };
        h.conf(conf);
        h.mods().iter().for_each(|m| m.loaded(true));
        h
    }

    fn mods(&self) -> Vec<Arc<dyn Instance>> {
        self.mods.lock().unwrap().clone()
    }

    /// Let a new instance take the place of the one of this module, as an upgrade does with
    /// processes ([`module_api::handover`]). Returns for how long neither was at work.
    ///
    /// They share the [`Services`] here: a successor offers its own when it goes on.
    #[track_caller]
    pub fn replace(&self, m: &dyn Module) -> Duration {
        self.try_replace(m, || Ok(())).unwrap()
    }

    /// The same. `between` is called when both instances have everything and neither works: to
    /// change the network, or to let the new one fail, after which the old one goes on.
    #[track_caller]
    pub fn try_replace(&self, m: &dyn Module, between: impl FnOnce() -> Result<(), String>) -> Result<Duration, String> {
        let i = self.names.iter().position(|n| *n == m.name()).expect("a module of this host");
        let old = self.mods()[i].clone();
        let front = self.front.as_ref().filter(|_| i == 0);
        let rib = front.map(|_| Apart::new(&self.services));
        let ctx = context(m.name(), true, &self.state, rib.as_ref().map_or(&self.services, |r| &r.services), &self.failures);
        let new = inside(&self.ns, || {
            let new = m.start(ctx.clone()).unwrap();
            new.configure(&parse(&self.text.lock().unwrap()));
            new.loaded(true);
            new
        });
        assert_eq!(new.running_config(), old.running_config(), "the configuration of the successor");
        let (mut out, input) = handover::pair(m.handover_format()).unwrap();
        let start = Instant::now();
        let r = inside(&self.ns, || {
            // At the same time: the kernel keeps only so much between them.
            std::thread::scope(|s| {
                let reader = s.spawn(|| {
                    let mut i = input().map_err(|e| e.to_string())?;
                    new.adopt(&mut i)?;
                    i.finish().map(drop).map_err(|e| e.to_string())
                });
                let written = match old.export(&mut out) {
                    Ok(()) => out.finish().map(drop).map_err(|e| e.to_string()),
                    Err(e) => {
                        out.give_up(&e);
                        Err(e)
                    }
                };
                written.and(reader.join().unwrap_or(Err("a panic".into())))
            })
        });
        let r = r.and_then(|()| between());
        if let Err(e) = r {
            inside(&self.ns, || {
                old.resume();
                new.stop(Stop::Restart);
            });
            return Err(e);
        }
        let ready = Instant::now();
        inside(&self.ns, || {
            if let Some(f) = front {
                f.offer(None);
            }
            old.release();
            ctx.goes_on();
            new.go();
            if let Some(f) = front {
                f.offer(rib);
            }
        });
        eprintln!("{}: replaced after {:?} and {:?}", m.name(), ready - start, ready.elapsed());
        self.mods.lock().unwrap()[i] = new;
        // Not stopped: a process would have ended.
        drop(old);
        Ok(start.elapsed())
    }

    /// The RIB has routes (prefix, gateway, interface) of a process that has crashed. The next
    /// one of the protocol takes them over.
    pub fn crashed(&self, proto: Proto, distance: u8, ns: &Ns, routes: &[(&str, &str, &str)]) {
        let rib = self.services.get::<dyn RibService>().unwrap();
        let c = rib.connect(proto, Box::new(|_| {})).unwrap();
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        for (p, gateway, ifname) in routes {
            let hop = NextHop { ifindex: ns.ifindex(ifname), ..NextHop::gateway(gateway.parse().unwrap()) };
            let a = b.attrs(RouteAttrs::new(NextHopGroup::new(vec![hop], false), distance));
            b.add(p.parse().unwrap(), a);
        }
        c.submit(b).unwrap();
        c.hold_routes(Duration::from_secs(300)).unwrap();
    }

    pub fn inside<T: Send>(&self, f: impl FnOnce() -> T + Send) -> T {
        inside(&self.ns, f)
    }

    /// Configure all modules. Panics unless every line is accepted by one.
    #[track_caller]
    pub fn conf(&self, text: &str) {
        let e = self.try_conf(text);
        assert!(e.is_empty(), "{e:#?}");
    }
    pub fn try_conf(&self, text: &str) -> Vec<String> {
        let lines = parse(text);
        let all: Vec<_> = inside(&self.ns, || {
            self.mods().iter().map(|m| m.configure(&lines)).collect()
        });
        *self.text.lock().unwrap() += &format!("{text}\n");
        let verdict = |(i, l): (usize, &ConfigLine)| {
            if let Some(e) = all.iter().find_map(|r| {
                if let Err(CmdError::Failed(e)) = &r[i] {
                    Some(e)
                } else {
                    None
                }
            }) {
                return Some(format!("{}: {e}", l.line));
            }
            let shared = l.path.is_empty() && l.line.starts_with("interface ");
            (!shared && all.iter().all(|r| r[i].is_err())).then(|| format!("{}: unknown", l.line))
        };
        lines.iter().enumerate().filter_map(verdict).collect()
    }
    /// The configuration of all modules but zebra.
    pub fn config(&self) -> String {
        self.mods()[1..].iter().map(|m| m.running_config()).collect()
    }
    /// Run an operational command of a module or of zebra.
    #[track_caller]
    pub fn show(&self, line: &str) -> String {
        self.try_show(line)
            .unwrap_or_else(|e| panic!("{line}: {e}"))
    }
    pub fn try_show(&self, line: &str) -> Result<String, String> {
        for m in &self.mods() {
            let mut out = vec![];
            match inside(&self.ns, || m.command(line, &mut out)) {
                Ok(()) => return Ok(String::from_utf8(out).unwrap()),
                Err(CmdError::Unknown) => {}
                Err(CmdError::Failed(e) | CmdError::Absent(e)) => return Err(e),
            }
        }
        Err("Unknown command".into())
    }
}

impl Drop for Host {
    fn drop(&mut self) {
        for m in self.mods().into_iter().rev() {
            m.stop(Stop::Shutdown);
        }
        let _ = std::fs::remove_dir_all(&self.state);
        let f = self.failures.lock().unwrap();
        if !std::thread::panicking() {
            assert!(f.is_empty(), "{f:?}");
        }
    }
}
