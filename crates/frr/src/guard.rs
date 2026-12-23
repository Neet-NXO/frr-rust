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
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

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
        let v = format!("FRR_FD_{name}");
        let fd = std::env::var(&v).ok()?.parse().ok()?;
        // SAFETY: only the main thread runs yet. The descriptor was made for us.
        unsafe {
            std::env::remove_var(&v);
            libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC);
            Some(T::from(OwnedFd::from_raw_fd(fd)))
        }
    }
}

const SIGNALS: [i32; 5] = [libc::SIGTERM, libc::SIGINT, libc::SIGHUP, libc::SIGUSR1, libc::SIGCHLD];

fn signals() -> libc::sigset_t {
    unsafe {
        let mut set = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        for s in SIGNALS {
            libc::sigaddset(&mut set, s);
        }
        set
    }
}

/// To be called before threads start, so that all inherit it.
pub fn block_signals() {
    unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &signals(), std::ptr::null_mut()) };
}

/// Wait for a signal; SIGINT counts as SIGTERM.
pub fn next_signal(wait: Option<Duration>) -> Option<i32> {
    let set = signals();
    let s = unsafe {
        match wait {
            Some(w) => {
                let t = libc::timespec { tv_sec: w.as_secs() as _, tv_nsec: w.subsec_nanos() as _ };
                libc::sigtimedwait(&set, std::ptr::null_mut(), &t)
            }
            None => libc::sigwaitinfo(&set, std::ptr::null_mut()),
        }
    };
    match s {
        libc::SIGINT => Some(libc::SIGTERM),
        s if s > 0 => Some(s),
        _ => None,
    }
}

struct Proc {
    name: String,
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
        if unsafe { libc::flock(f.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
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

fn inherit(fd: i32) -> io::Result<()> {
    if unsafe { libc::fcntl(fd, libc::F_SETFD, 0) } < 0 { Err(io::Error::last_os_error()) } else { Ok(()) }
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
            procs.push(Proc { name: name.clone(), sockets, pid: None, started: Instant::now(), failures: 0, restarted: false, start_at: Some(Instant::now()) });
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
            let next = procs.iter().filter_map(|p| p.start_at).min();
            let wait = next.map_or(TICK, |t| t.saturating_duration_since(Instant::now()).min(TICK));
            let tell = |s: i32, only: Option<&str>| {
                for p in procs.iter().filter(|p| only.is_none_or(|n| n == p.name)) {
                    if let Some(pid) = p.pid {
                        unsafe { libc::kill(pid, s) };
                    }
                }
            };
            match next_signal(Some(wait)) {
                Some(libc::SIGTERM) => return,
                Some(libc::SIGHUP) => tell(libc::SIGHUP, Some(MGMT)),
                Some(libc::SIGUSR1) => tell(libc::SIGUSR1, None),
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

    fn spawn(&self, p: &Proc, lock: &std::fs::File) -> io::Result<i32> {
        // Not by name: after an update that is another program.
        let mut c = Command::new("/proc/self/exe");
        c.arg0(format!("frr-{}", p.name)).args(["--child", &p.name]).args(&self.args);
        c.envs(ALLOCATOR.into_iter().filter(|(k, _)| std::env::var_os(k).is_none()));
        if p.restarted {
            c.env("FRR_RESTARTED", "1");
        }
        if p.name != MGMT {
            c.env_remove("NOTIFY_SOCKET");
        }
        let mut fds = vec![lock.as_raw_fd()];
        for (n, l) in &p.sockets {
            c.env(format!("FRR_FD_{n}"), l.as_raw_fd().to_string());
            fds.push(l.as_raw_fd());
        }
        let parent = std::process::id() as i32;
        // SAFETY: only system calls.
        unsafe {
            c.pre_exec(move || {
                fds.iter().try_for_each(|f| inherit(*f))?;
                // If the main process is killed, end in good order.
                libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM);
                if libc::getppid() != parent {
                    return Err(io::Error::from_raw_os_error(libc::ESRCH));
                }
                Ok(())
            });
        }
        // Reaped with all the others.
        Ok(c.spawn()?.id() as i32)
    }

    /// The management first, so that it restarts nothing; the RIB last, so that
    /// protocols can withdraw their routes.
    fn stop(&self, procs: &mut [Proc]) {
        let owner = |n: &str| n == RIB_OWNER;
        let phases: [&dyn Fn(&str) -> bool; 3] = [&|n| n == MGMT, &|n| n != MGMT && !owner(n), &owner];
        for phase in phases {
            let set: BTreeMap<i32, String> = procs.iter().filter(|p| phase(&p.name)).filter_map(|p| Some((p.pid?, p.name.clone()))).collect();
            for p in set.keys() {
                unsafe { libc::kill(*p, libc::SIGTERM) };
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
                        unsafe { libc::kill(p.pid.unwrap_or(0), libc::SIGKILL) };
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
        let mut st = 0;
        match unsafe { libc::waitpid(-1, &mut st, libc::WNOHANG) } {
            p if p > 0 => v.push((p, ExitStatus::from_raw(st))),
            _ => return v,
        }
    }
}

fn ended(p: &mut Proc, st: ExitStatus) {
    p.pid = None;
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
