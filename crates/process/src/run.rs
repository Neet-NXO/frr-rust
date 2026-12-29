//! What the main process and the others have in common: signals, exit codes, and what a
//! process learns when it starts.

use module_api::warn;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::OnceLock;
use std::time::Duration;
use sys::signal::{Kind as Signal, Signals};

// During an upgrade the processes of one version are the children of another one, so these
// numbers stay as they are.

/// Exit status: start again at once, this is not a failure.
pub const RESTART: i32 = 75;
/// Exit status after a panic.
pub const FAILED: i32 = 70;
/// Exit status: another process goes on with what this one did.
pub const REPLACED: i32 = 76;
/// Set for a process that is to take the place of one that works.
pub const SUCCESSOR: &str = "FRR_SUCCESSOR";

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
    /// Another one of the module works still: [`module_api::handover`].
    pub takes_over: bool,
}

impl Env {
    /// Of this process.
    pub fn new(run_dir: PathBuf, state_dir: PathBuf) -> Env {
        let set = |n| std::env::var_os(n).is_some();
        Env { run_dir, state_dir, restarted: set("FRR_RESTARTED"), takes_over: set(SUCCESSOR) }
    }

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

/// Until there is a signal, or something from another descriptor, or this time is over.
pub fn wait_for_signal(other: &impl AsRawFd, wait: Duration) {
    if let Some(s) = SIGNALS.get() {
        s.wait(other, wait);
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

/// Give up for good, and for programs that this process starts, what the superuser may do
/// besides what routing protocols need: use the network, and open files of others. To be
/// called before threads start.
pub fn only_the_network() {
    use rustix::thread::{capabilities, remove_capability_from_bounding_set as never, set_capabilities, CapabilitySet as Set};
    let keep = Set::NET_ADMIN | Set::NET_RAW | Set::NET_BIND_SERVICE | Set::DAC_OVERRIDE;
    let Ok(mut have) = capabilities(None) else { return };
    // One that the kernel does not know is refused, and it is not there then.
    for c in (0..u64::BITS).map(|n| Set::from_bits_retain(1 << n)).filter(|c| !keep.contains(*c)) {
        let _ = never(c);
    }
    have.permitted &= keep;
    have.effective &= keep;
    have.inheritable = Set::empty();
    if let Err(e) = set_capabilities(None, have) {
        warn!("the rights of this process stay as they are: {e}");
    }
}

/// Which process the kernel ends first if memory runs out: a protocol rather than the main
/// process, and a successor rather than the one that it is to replace. The value before.
pub fn offer_to_oom_killer(more: i32) -> i32 {
    let p = "/proc/self/oom_score_adj";
    let n = std::fs::read_to_string(p).ok().and_then(|s| s.trim().parse().ok()).unwrap_or(0);
    let _ = std::fs::write(p, (n + more).min(1000).to_string());
    n
}
