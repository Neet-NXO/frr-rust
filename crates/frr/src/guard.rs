//! The main process. It starts the others, starts those again that end, and does
//! nothing else, so that there is little in it that could fail.
//!
//! It also owns all listening sockets. While a process restarts, connections to
//! it wait instead of being refused.

use crate::host::{delay, notify};
use crate::server;
use module_api::{error, info, warn};
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::io;
use std::net::{SocketAddr, TcpListener};
use rustix::io::FdFlags;
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::{Duration, Instant};
use sys::signal::{Kind as Signal, Signals};

/// In the run directory: the optional modules that are to run, one in a line. It stays
/// when the management restarts.
pub const WANTED: &str = "modules";
/// Exit status: start again at once, this is not a failure.
pub const RESTART: i32 = 75;
/// Exit status after a panic.
pub const FAILED: i32 = 70;
/// The process with the configuration and the command line.
pub const MGMT: &str = "mgmt";
/// Started first and stopped last.
const RIB_OWNER: &str = "zebra";

/// How long processes may take to end before they are killed.
const STOP: Duration = Duration::from_secs(12);
/// A process that ran for this long starts anew with short restart delays.
const STABLE: Duration = Duration::from_secs(300);
/// How long to wait for the remains of a previous run.
const LOCK: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(30);

static RETAIN: AtomicBool = AtomicBool::new(false);
pub fn set_retain(on: bool) {
    RETAIN.store(on, Ordering::Relaxed);
    module_api::context::set_retain(on);
}
/// Leave the routes in the kernel at the end.
pub fn retain() -> bool {
    RETAIN.load(Ordering::Relaxed)
}

/// What a child learns from the main process.
pub struct Env {
    pub run_dir: PathBuf,
    pub state_dir: PathBuf,
    /// This is not its first process.
    pub restarted: bool,
}

impl Env {
    pub fn socket(&self, name: &str) -> PathBuf {
        self.run_dir.join(format!("{name}.sock"))
    }
    /// The listening socket that the main process has made. Can be taken once.
    pub fn listener<T: From<OwnedFd>>(&self, name: &str) -> Option<T> {
        let fd = std::env::var(format!("FRR_FD_{name}")).ok()?.parse().ok()?;
        sys::inherited(fd).ok().map(T::from)
    }
}

static SIGNALS: OnceLock<Signals> = OnceLock::new();

/// To be called before threads start, so that all inherit it.
pub fn block_signals() -> io::Result<()> {
    let s = Signals::new(&[Signal::SIGTERM, Signal::SIGINT, Signal::SIGHUP, Signal::SIGUSR1, Signal::SIGUSR2, Signal::SIGCHLD])?;
    let _ = SIGNALS.set(s);
    Ok(())
}

/// Wait for a signal; SIGINT counts as SIGTERM.
pub fn next_signal(wait: Option<Duration>) -> Option<Signal> {
    match SIGNALS.get()?.next(wait)? {
        Signal::SIGINT => Some(Signal::SIGTERM),
        s => Some(s),
    }
}

pub fn kill(pid: i32, s: Signal) {
    let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(pid), s);
}

/// The number of the process that starts another one.
pub const PARENT: &str = "FRR_PARENT";

/// Get this signal if the process that has started us ends. False if it has already.
pub fn end_with_parent(s: rustix::process::Signal) -> bool {
    let Some(p) = std::env::var(PARENT).ok().and_then(|p| p.parse().ok()) else { return true };
    let _ = rustix::process::set_parent_process_death_signal(Some(s));
    rustix::process::getppid().map(|p| p.as_raw_nonzero().get()) == Some(p)
}

struct Proc {
    name: String,
    /// It is to run. Once it is not, it is ended by the time in `end_by`.
    wanted: bool,
    end_by: Option<Instant>,
    sockets: Vec<(String, OwnedFd)>,
    pid: Option<i32>,
    started: Instant,
    failures: u32,
    restarted: bool,
    start_at: Option<Instant>,
}

pub enum Listen {
    Tcp(SocketAddr),
    /// `NAME.sock` in the run directory, for the users of the command line.
    Users,
}

pub struct Guard {
    pub run_dir: PathBuf,
    /// Arguments for all children; `--child NAME` goes before them.
    pub args: Vec<OsString>,
    /// The command line's socket.
    pub vtysh: PathBuf,
    /// More sockets: the process that gets it, its name, and what it is.
    pub sockets: Vec<(&'static str, String, Listen)>,
    /// Modules that have a process, in the order in which they start.
    pub modules: Vec<String>,
    /// Of these, those that only run while the management wants them to: as long as they
    /// are named in the file [`WANTED`]. It sends SIGUSR2 after a change.
    pub optional: Vec<String>,
    /// Socket name and the module that listens on it.
    pub services: Vec<(String, String)>,
}

/// Two locks, both to be kept for the whole run. `main` is only held by the main
/// process, so another one that works is noticed at once. `lock` is held by all
/// processes of a run: a new one must not start while old ones are still cleaning
/// up, for example after the main process was killed. Those may even still answer on
/// the command line's socket, so an answer there tells nothing before that.
fn claim(dir: &Path) -> Result<[std::fs::File; 2], String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // A child has the first one for a moment while it starts.
    Ok([claim_one(&dir.join("main.lock"), Duration::from_secs(1), false)?, claim_one(&dir.join("lock"), LOCK, true)?])
}

fn claim_one(p: &Path, wait: Duration, tell: bool) -> Result<std::fs::File, String> {
    let f = std::fs::OpenOptions::new().create(true).truncate(false).write(true).open(p).map_err(|e| format!("{}: {e}", p.display()))?;
    let end = Instant::now() + wait;
    let mut told = !tell;
    loop {
        if f.try_lock().is_ok() {
            return Ok(f);
        }
        if Instant::now() > end {
            return Err(format!("{}: another instance is running", p.display()));
        }
        if !told {
            warn!("waiting for processes of another instance to end");
            told = true;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The allocator gives memory back at once and takes no huge pages. With several
/// processes that saves a third at the peak and two thirds when idle, with no measurable
/// difference in speed for a million routes.
const ALLOCATOR: [(&str, &str); 2] = [("MIMALLOC_PURGE_DELAY", "0"), ("MIMALLOC_ALLOW_THP", "0")];

impl Guard {
    /// Returns when all processes have ended after SIGTERM.
    pub fn run(self) -> Result<(), String> {
        let [_main, lock] = claim(&self.run_dir)?;
        // One with another directory.
        if std::os::unix::net::UnixStream::connect(&self.vtysh).is_ok() {
            return Err(format!("another instance answers on {}", self.vtysh.display()));
        }
        // From an earlier run, not from an earlier management process of this one.
        let _ = std::fs::remove_file(self.run_dir.join(crate::host::SNAPSHOT));
        let _ = std::fs::remove_file(self.run_dir.join(crate::host::CONFIRM));
        for f in [WANTED, crate::saving::RECORD, crate::saving::MARK] {
            let _ = std::fs::remove_file(self.run_dir.join(f));
        }
        let mut procs = vec![];
        for name in [MGMT.to_string()].iter().chain(&self.modules) {
            let mut sockets: Vec<(String, OwnedFd)> = vec![];
            if name == MGMT {
                sockets.push(("vtysh".into(), server::bind(&self.vtysh, true)?.into()));
                sockets.push((MGMT.into(), server::bind(&self.run_dir.join("mgmt.sock"), false)?.into()));
            }
            for (_, s, l) in self.sockets.iter().filter(|s| s.0 == name) {
                let fd = match l {
                    Listen::Tcp(a) => TcpListener::bind(a).map_err(|e| format!("{a}: {e}"))?.into(),
                    Listen::Users => server::bind(&self.run_dir.join(format!("{s}.sock")), true)?.into(),
                };
                sockets.push((s.clone(), fd));
            }
            for (s, _) in self.services.iter().filter(|s| s.1 == *name) {
                sockets.push((s.clone(), server::bind(&self.run_dir.join(format!("{s}.sock")), false)?.into()));
            }
            let wanted = !self.optional.contains(name);
            let start_at = wanted.then(Instant::now);
            procs.push(Proc { name: name.clone(), wanted, end_by: None, sockets, pid: None, started: Instant::now(), failures: 0, restarted: false, start_at });
        }
        self.supervise(&mut procs, &lock);
        info!("stopping");
        notify("STOPPING=1");
        self.stop(&mut procs);
        let _ = std::fs::remove_file(&self.vtysh);
        for p in &procs {
            p.sockets.iter().for_each(|s| drop(std::fs::remove_file(self.run_dir.join(format!("{}.sock", s.0)))));
        }
        Ok(())
    }

    fn supervise(&self, procs: &mut [Proc], lock: &std::fs::File) {
        loop {
            for p in procs.iter_mut().filter(|p| p.start_at.is_some_and(|t| t <= Instant::now())) {
                p.start_at = None;
                p.started = Instant::now();
                match self.spawn(p, lock) {
                    Ok(pid) => p.pid = Some(pid),
                    Err(e) => {
                        error!("cannot start {}: {e}", p.name);
                        p.failures += 1;
                        p.start_at = Some(Instant::now() + delay(p.failures).max(Duration::from_secs(1)));
                    }
                }
            }
            notify("WATCHDOG=1");
            for p in procs.iter_mut().filter(|p| p.end_by.is_some_and(|t| t <= Instant::now())) {
                warn!("{} does not end; killing it", p.name);
                p.pid.into_iter().for_each(|p| kill(p, Signal::SIGKILL));
                p.end_by = Some(Instant::now() + STOP);
            }
            let next = procs.iter().flat_map(|p| [p.start_at, p.end_by]).flatten().min();
            let wait = next.map_or(TICK, |t| t.saturating_duration_since(Instant::now()).min(TICK));
            let tell = |s: Signal, only: Option<&str>| {
                for p in procs.iter().filter(|p| only.is_none_or(|n| n == p.name)) {
                    if let Some(pid) = p.pid {
                        kill(pid, s);
                    }
                }
            };
            match next_signal(Some(wait)) {
                Some(Signal::SIGTERM) => return,
                Some(Signal::SIGHUP) => tell(Signal::SIGHUP, Some(MGMT)),
                Some(Signal::SIGUSR1) => tell(Signal::SIGUSR1, None),
                Some(Signal::SIGUSR2) => self.choose(procs),
                _ => {}
            }
            // Signals of the same kind are merged, so look at all.
            for (pid, st) in reap() {
                if let Some(p) = procs.iter_mut().find(|p| p.pid == Some(pid)) {
                    ended(p, st);
                }
            }
        }
    }

    /// Start and end processes as the management wants it.
    fn choose(&self, procs: &mut [Proc]) {
        let Ok(t) = std::fs::read_to_string(self.run_dir.join(WANTED)) else { return };
        for p in procs.iter_mut().filter(|p| self.optional.contains(&p.name)) {
            let wanted = t.lines().any(|l| l == p.name);
            if wanted == std::mem::replace(&mut p.wanted, wanted) {
                continue;
            }
            // One that is about to end is started again after that.
            match p.pid {
                Some(pid) if !wanted => {
                    kill(pid, Signal::SIGTERM);
                    p.end_by = Some(Instant::now() + STOP);
                }
                Some(_) => {}
                None => {
                    p.failures = 0;
                    p.start_at = wanted.then(Instant::now);
                }
            }
        }
    }

    fn spawn(&self, p: &Proc, lock: &std::fs::File) -> io::Result<i32> {
        // Not by name: after an update that is another program.
        let mut c = Command::new("/proc/self/exe");
        c.arg0(format!("frr-{}", p.name)).args(["--child", &p.name]).args(&self.args);
        c.envs(ALLOCATOR.into_iter().filter(|(k, _)| std::env::var_os(k).is_none()));
        if p.restarted {
            c.env("FRR_RESTARTED", "1");
        }
        c.env(module_api::kernel::LACKS, module_api::kernel::for_child());
        if p.name != MGMT {
            c.env_remove("NOTIFY_SOCKET");
        }
        if p.name == crate::app::NORTHBOUND {
            // Times are printed by a library that would give them in the local zone.
            c.env("TZ", "UTC");
        }
        let mut fds = vec![lock.as_fd()];
        for (n, l) in &p.sockets {
            c.env(format!("FRR_FD_{n}"), l.as_raw_fd().to_string());
            fds.push(l.as_fd());
        }
        c.env(PARENT, std::process::id().to_string());
        // Nothing else starts programs in this process, so only this one gets them.
        let leave_open = |on: bool| fds.iter().try_for_each(|f| rustix::io::fcntl_setfd(f, if on { FdFlags::empty() } else { FdFlags::CLOEXEC }));
        leave_open(true)?;
        let child = c.spawn();
        leave_open(false)?;
        // Reaped with all the others.
        Ok(child?.id() as i32)
    }

    /// The management first, so that it restarts nothing; the RIB last, so that
    /// protocols can withdraw their routes.
    fn stop(&self, procs: &mut [Proc]) {
        let owner = |n: &str| n == RIB_OWNER;
        let phases: [&dyn Fn(&str) -> bool; 3] = [&|n| n == MGMT, &|n| n != MGMT && !owner(n), &owner];
        for phase in phases {
            let set: BTreeMap<i32, String> = procs.iter().filter(|p| phase(&p.name)).filter_map(|p| Some((p.pid?, p.name.clone()))).collect();
            for p in set.keys() {
                kill(*p, Signal::SIGTERM);
            }
            let mut end = Instant::now() + STOP;
            let mut killed = false;
            while procs.iter().any(|p| p.pid.is_some_and(|p| set.contains_key(&p))) {
                for (pid, _) in reap() {
                    procs.iter_mut().filter(|p| p.pid == Some(pid)).for_each(|p| p.pid = None);
                }
                if !procs.iter().any(|p| p.pid.is_some_and(|p| set.contains_key(&p))) {
                    break;
                }
                if Instant::now() > end {
                    if killed {
                        break;
                    }
                    for p in procs.iter().filter(|p| p.pid.is_some_and(|p| set.contains_key(&p))) {
                        warn!("{} does not end; killing it", p.name);
                        p.pid.into_iter().for_each(|p| kill(p, Signal::SIGKILL));
                    }
                    killed = true;
                    end = Instant::now() + STOP;
                }
                next_signal(Some(Duration::from_millis(500)));
            }
        }
    }
}

fn reap() -> Vec<(i32, ExitStatus)> {
    let mut v = vec![];
    loop {
        match rustix::process::wait(rustix::process::WaitOptions::NOHANG) {
            Ok(Some((p, st))) => v.push((p.as_raw_nonzero().get(), ExitStatus::from_raw(st.as_raw()))),
            _ => return v,
        }
    }
}

fn ended(p: &mut Proc, st: ExitStatus) {
    p.pid = None;
    if p.end_by.take().is_some() {
        // As asked. The next one has nothing to go on with.
        (p.restarted, p.failures) = (false, 0);
        p.start_at = p.wanted.then(Instant::now);
        return;
    }
    p.restarted = true;
    if st.code() == Some(RESTART) {
        p.start_at = Some(Instant::now());
        return;
    }
    if p.started.elapsed() > STABLE {
        p.failures = 0;
    }
    p.failures += 1;
    let wait = delay(p.failures);
    p.start_at = Some(Instant::now() + wait);
    error!("the process of {} ended ({st}); starting it again in {} s", p.name, wait.as_secs());
}

/// The kernel should end a protocol rather than the main process if memory runs out.
pub fn offer_to_oom_killer() {
    let p = "/proc/self/oom_score_adj";
    if let Some(n) = std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
        let _ = std::fs::write(p, (n + 100).min(1000).to_string());
    }
}
