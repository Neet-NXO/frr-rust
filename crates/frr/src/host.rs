//! The management of the modules: holds the configuration together, feeds the
//! modules with it, and restores it to those that were restarted.
//!
//! A module is either in this process (`core`, and modules made for tests) or
//! in one of its own, which the main process starts and which then connects.

use crate::capabilities;
use crate::notices::{self, Notices};
use crate::gone::{self, Gone};
use crate::guard::WANTED;
use crate::grammar::{Grammar, Match};
use crate::monitor::Monitors;
use crate::remote::{Conn, End, NotReplaced, Old, Op, Remote};
use crate::saving::{Change, Saver};
use crate::tree::{self, Tree};
use crate::upgrade::Replaced;
use module_api::rib_api::wire;
use module_api::*;
pub use process::{lock, HOLD};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::os::unix::net::UnixListener;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};

/// How long a module may take to stop.
const STOP: Duration = Duration::from_secs(10);
/// How long a module may take over a configuration before it counts as hung.
const CONFIGURE: Duration = Duration::from_secs(300);
/// A module that ran for this long starts anew with short restart delays.
const STABLE: Duration = Duration::from_secs(300);
/// How long to wait at the start for the processes of all modules.
const ARRIVE: Duration = Duration::from_secs(30);
/// How long to wait for a process that restarts by command.
const RETURN: Duration = Duration::from_secs(15);
/// The least time between two copies of the running configuration.
const SNAPSHOT_EVERY: Duration = Duration::from_secs(1);
/// Follows the reason when a statement ends a module.
pub const RESTARTS: &str = "; it restarts with its previous configuration";
/// Copy of the running configuration, for a new management process.
pub const SNAPSHOT: &str = "running.conf";
/// Time and configuration to go back to, if a commit is not confirmed.
pub const CONFIRM: &str = "confirm.conf";
/// What `debug` as a command has done, see [`Debug`]: the configuration, an empty line, and
/// the commands.
const DEBUG: &str = "debug.conf";
const TICK: Duration = Duration::from_secs(10);
/// A process that nothing is configured for any more ends after this time: often the
/// next statements bring its protocol back.
const LINGER: Duration = Duration::from_secs(5);
/// Statements of which there can be very many, and that no protocol needs to see before
/// it runs.
const PLAIN: [&str; 6] = ["ip prefix-list ", "ipv6 prefix-list ", "access-list ", "ipv6 access-list ", "ip route ", "ipv6 route "];
/// The module that all after it depend on.
const RIB: &str = "zebra";

#[derive(Clone)]
struct Live {
    ctx: Context,
    instance: Arc<dyn Instance>,
    /// The same, if it is in another process.
    remote: Option<Arc<Remote>>,
}

#[derive(Default)]
struct State {
    live: Option<Live>,
    generation: u64,
    started: Option<Instant>,
    /// Since the module was last stable.
    failures: u32,
    restarts: u32,
    last_failure: Option<String>,
    retry_at: Option<Instant>,
    /// What to give the next instance.
    config: String,
    /// Statements from the time when this module was down.
    pending: Vec<Pending>,
    /// It has no process because it needs none. `config` is what it said last that nobody
    /// else keeps, such as settings of interfaces.
    idle: bool,
    /// Has a process, but does not need it any more.
    unused_since: Option<Instant>,
    /// `config` is not known yet: another management process was there before.
    unasked: bool,
    /// Since when it has been seen not to run.
    down_since: Option<Instant>,
    /// The process that the present one has replaced, in an upgrade.
    replaced: Option<i32>,
}

#[derive(Clone)]
struct Pending {
    line: ConfigLine,
    /// Another module knew it, which has it in its configuration.
    known: bool,
    /// It was configured before, so this module gets it until it has taken it.
    old: bool,
}

struct Slot {
    module: Box<dyn Module>,
    state: Mutex<State>,
    remote: bool,
    /// `None`: always runs.
    demand: Option<Demand>,
    /// A process that waits for its module's configuration.
    conn: Mutex<Option<Conn>>,
    /// One that is to take the place of the one that works.
    successor: Mutex<Option<Conn>>,
}

impl Slot {
    /// Including one whose end has been seen but not dealt with.
    fn is_down(&self) -> bool {
        let st = lock(&self.state);
        !st.idle && st.live.as_ref().is_none_or(|l| l.remote.as_ref().is_some_and(|r| r.has_ended()))
    }
}

enum Event {
    Failed(Failure),
    /// A process ended because it wanted to be started again.
    Left(usize, u64, String),
    Arrived(usize),
    Restart(usize, Sender<Result<(), String>>),
    Wake,
    Stop,
}

/// Since the system started. Unlike the time of day, nobody sets it.
fn uptime() -> Duration {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Boottime);
    Duration::new(t.tv_sec as u64, t.tv_nsec as u32)
}

/// What a change that fails or is not confirmed is taken back to.
#[derive(Default)]
pub struct Before {
    pub config: String,
    /// What commands have said about debugging, see [`Debug`].
    said: Vec<String>,
}

impl From<String> for Before {
    fn from(config: String) -> Before {
        Before { config, said: vec![] }
    }
}

/// `commit confirmed`
struct Confirm {
    /// When to go back, by [`uptime`], and to what.
    at: Duration,
    old: Arc<Before>,
    /// The next reminder comes when so much is left.
    remind: Option<Duration>,
}

impl Confirm {
    fn new(at: Duration, old: Arc<Before>) -> Confirm {
        let mut c = Confirm { at, old, remind: None };
        c.remind = notices::next(c.left());
        c
    }
    fn left(&self) -> Duration {
        self.at.saturating_sub(uptime())
    }
}

pub struct Options {
    pub config: PathBuf,
    pub state_dir: PathBuf,
}

/// For modules in other processes.
pub struct Processes {
    /// Where they connect.
    pub listener: UnixListener,
    /// For what must survive this process, but not all of them.
    pub run_dir: PathBuf,
    /// Names of the modules that are not in another process.
    pub local: Vec<&'static str>,
    /// Take over from a management process that has died.
    pub resume: bool,
}

/// The outcome of configuration statements.
#[derive(Debug, Default)]
pub struct Report {
    /// Index of the statement and what is wrong with it.
    pub errors: Vec<(usize, String)>,
    /// `no` statements that found nothing to take away, and what is not there.
    pub absent: Vec<(usize, String)>,
}

pub struct Host {
    pub opt: Options,
    slots: Vec<Slot>,
    services: Services,
    pub grammar: Grammar,
    /// Held while the configuration changes and while modules start and stop.
    order: Mutex<()>,
    /// The modules have what is in the configuration file.
    loaded: AtomicBool,
    tx: Mutex<Sender<Event>>,
    confirm: Mutex<Option<Confirm>>,
    /// Held during each change as a whole, see [`crate::saving`].
    pub(crate) change: Mutex<()>,
    pub(crate) saver: Saver,
    /// Terminals.
    listeners: Mutex<Vec<Weak<Notices>>>,
    /// Those that show log messages.
    monitors: Arc<Monitors>,
    run_dir: Option<PathBuf>,
    /// Signals a change of `Slot::conn`.
    arrived: Condvar,
    /// What `snapshot` has written, and what of it nobody but us knows.
    copy: Mutex<String>,
    core: Mutex<String>,
    /// Settings that the processes have.
    log: Mutex<String>,
    snmp: Mutex<String>,
    /// Sections that have been removed.
    gone: Mutex<Gone>,
    /// If `debug` as a command has made a difference.
    debug: Mutex<Option<Debug>>,
}

/// `debug` as a command is in effect, but no part of the configuration.
#[derive(Clone)]
struct Debug {
    /// The statements about it that are, each with the module that shows it.
    configured: Vec<(usize, String)>,
    /// What has been said since the first command, the last word about each thing.
    said: Vec<String>,
}

impl Debug {
    fn say(&mut self, what: &str) {
        let of = |s: &str| s.strip_prefix("no ").unwrap_or(s).to_string();
        self.said.retain(|s| what != "no debug all" && of(s) != of(what));
        self.said.push(what.into());
    }
}

/// For one instance of a module, so that nothing that it says is taken for that of another one.
fn new_generation() -> u64 {
    static NEXT: AtomicU64 = AtomicU64::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// What a configuration says about where to log to, and where the SNMP agent is.
fn settings_in(conf: &str) -> (String, String) {
    let log = conf.lines().filter(|l| l.starts_with("log ")).flat_map(|l| [l, "\n"]).collect();
    (log, conf.lines().find_map(crate::core::agent).unwrap_or_default().into())
}

/// Whether `no` with this stops what a statement about debugging has begun.
fn ends(off: &str, line: &str) -> bool {
    off == "debug all" || line.strip_prefix(off).is_some_and(|r| r.is_empty() || r.starts_with(' '))
}

fn is_debug(l: &ConfigLine) -> bool {
    l.words().1.first() == Some(&"debug")
}

pub struct ModuleInfo {
    pub name: &'static str,
    pub up: Option<Duration>,
    /// Nothing is configured for it.
    pub idle: bool,
    pub restarts: u32,
    pub last_failure: Option<String>,
    /// Its process, if it is not this one.
    pub pid: Option<i32>,
}

impl Host {
    /// The first modules start first; the RIB must come before its users.
    pub fn start(modules: Vec<Box<dyn Module>>, opt: Options, processes: Option<Processes>) -> Result<(Arc<Host>, std::thread::JoinHandle<()>), String> {
        std::fs::create_dir_all(&opt.state_dir).map_err(|e| format!("{}: {e}", opt.state_dir.display()))?;
        let grammar = Grammar::of(&modules)?;
        let (tx, rx) = channel();
        let remote = |n: &str| processes.as_ref().is_some_and(|p| !p.local.contains(&n));
        let saver = Saver::new(opt.config.clone(), processes.as_ref().map(|p| p.run_dir.clone()));
        let host = Arc::new(Host {
            opt,
            change: Mutex::default(),
            saver,
            slots: modules.into_iter().map(|module| {
                let remote = remote(module.name());
                let demand = module.demand().filter(|_| remote);
                Slot { remote, state: Mutex::new(State { idle: demand.is_some(), ..Default::default() }), demand, module, conn: Mutex::default(), successor: Mutex::default() }
            }).collect(),
            services: Services::default(),
            grammar,
            order: Mutex::default(),
            loaded: AtomicBool::new(false),
            tx: Mutex::new(tx),
            confirm: Mutex::default(),
            listeners: Mutex::default(),
            monitors: Arc::default(),
            gone: Mutex::default(),
            debug: Mutex::default(),
            run_dir: processes.as_ref().map(|p| p.run_dir.clone()),
            arrived: Condvar::new(),
            copy: Mutex::default(),
            core: Mutex::default(),
            log: Mutex::default(),
            snmp: Mutex::default(),
        });
        let mut old = None;
        if let Some(p) = processes {
            old = if p.resume { host.resume() } else { None };
            match std::fs::read_to_string(p.run_dir.join(DEBUG)) {
                Ok(t) if old.is_some() => host.resume_debug(&t),
                Ok(_) => host.keep_debug(None),
                Err(_) => {}
            }
            // To start what the configuration needs together with the rest.
            let mut needed = if old.is_some() { BTreeSet::new() } else {
                // Not for what will not be read.
                let all = tree::numbered(&std::fs::read_to_string(&host.opt.config).unwrap_or_default()).0;
                host.needed(&capabilities::screen_lines(&host.grammar, all).0)
            };
            if p.resume {
                let names = std::fs::read_to_string(p.run_dir.join(WANTED)).unwrap_or_default();
                needed.extend(host.slots.iter().enumerate().filter(|s| s.1.demand.is_some() && names.lines().any(|n| n == s.1.module.name())).map(|s| s.0));
            }
            for (i, s) in host.slots.iter().enumerate() {
                let mut st = lock(&s.state);
                st.idle &= !needed.contains(&i);
                if st.idle {
                    st.pending.clear();
                }
            }
            host.choose();
            let h = host.clone();
            std::thread::Builder::new().name("arrivals".into()).spawn(move || h.arrivals(p.listener)).map_err(|e| e.to_string())?;
            let end = Instant::now() + ARRIVE;
            for s in host.slots.iter().filter(|s| !lock(&s.state).idle) {
                if !host.wait_for(s, end) {
                    error!("{} does not start; going on without it", s.module.name());
                }
            }
        }
        {
            let _o = lock(&host.order);
            for i in (0..host.slots.len()).filter(|i| !host.idle(*i)) {
                if let Err(e) = host.launch(i, false) {
                    if host.slots[i].module.name() == RIB && !host.slots[i].remote {
                        return Err(format!("{RIB}: {e}"));
                    }
                }
            }
        }
        let mut read_now = None;
        match old {
            None => read_now = Some(host.load_startup()?),
            // The process that knew these has ended long ago.
            Some(old) => {
                let now = host.running();
                // The rest is that of processes which are not there yet.
                for s in &host.slots {
                    lock(&s.state).pending.iter_mut().for_each(|p| p.known = now.contains(&p.line));
                }
                let kept: Vec<ConfigLine> = old.into_iter().filter(|l| host.for_idle(l, Need::Shared).is_some() && !now.contains(l)).collect();
                if !kept.is_empty() {
                    host.configure(&kept);
                }
            }
        }
        host.all_loaded();
        host.begin_saving(read_now).map_err(|e| format!("cannot save the configuration: {e}"))?;
        let h = host.clone();
        let t = std::thread::Builder::new().name("supervisor".into()).spawn(move || h.supervise(rx)).map_err(|e| e.to_string())?;
        Ok((host, t))
    }

    // ---- processes ----

    fn arrivals(&self, l: UnixListener) {
        for s in l.incoming() {
            match s.and_then(Conn::accept) {
                Ok(c) => {
                    let Some(i) = self.slots.iter().position(|s| s.remote && s.module.name() == c.name) else {
                        warn!("unexpected process {} ({})", c.pid, c.name);
                        continue;
                    };
                    if c.takes_over {
                        // Somebody waits for it.
                        *lock(&self.slots[i].successor) = Some(c);
                        continue;
                    }
                    *lock(&self.slots[i].conn) = Some(c);
                    self.arrived.notify_all();
                    let _ = lock(&self.tx).send(Event::Arrived(i));
                }
                Err(e) => {
                    warn!("a process could not connect: {e}");
                    std::thread::sleep(Duration::from_millis(50));
                }
            }
        }
    }

    /// Whether the module's process is there, at the latest at `end`.
    fn wait_for(&self, s: &Slot, end: Instant) -> bool {
        if !s.remote {
            return true;
        }
        let g = lock(&s.conn);
        let left = end.saturating_duration_since(Instant::now());
        let (g, _) = self.arrived.wait_timeout_while(g, left, |c| c.is_none()).unwrap_or_else(PoisonError::into_inner);
        g.is_some()
    }

    /// Take over what the previous management process left, if there is anything.
    fn resume(&self) -> Option<Vec<ConfigLine>> {
        let d = self.run_dir.as_ref()?;
        let text = std::fs::read_to_string(d.join(SNAPSHOT)).ok()?;
        info!("taking over from the previous management process");
        // The processes have these and are told them again when they connect.
        (*lock(&self.log), *lock(&self.snmp)) = settings_in(&text);
        // Those that have their configuration still will not be given this.
        let (lines, _) = tree::numbered(&text);
        for s in &self.slots {
            let mut st = lock(&s.state);
            st.pending = lines.iter().map(|l| Pending { line: l.clone(), known: true, old: true }).collect();
            st.unasked = true;
        }
        if let Ok(t) = std::fs::read_to_string(d.join(CONFIRM)) {
            if let Some((at, old)) = t.split_once('\n').and_then(|(a, t)| Some((a.parse().ok()?, t))) {
                *lock(&self.confirm) = Some(Confirm::new(Duration::from_secs(at), Arc::new(old.to_string().into())));
            }
        }
        Some(lines)
    }

    // ---- processes that only run when needed; `order` is held ----

    fn idle(&self, i: usize) -> bool {
        lock(&self.slots[i].state).idle
    }

    /// Tell the main process which ones are to run.
    fn choose(&self) {
        let Some(d) = &self.run_dir else { return };
        let names: String = self.slots.iter().filter(|s| s.demand.is_some() && !lock(&s.state).idle).flat_map(|s| [s.module.name(), "\n"]).collect();
        if let Err(e) = save(&d.join(WANTED), &names) {
            error!("{}: {e}", d.join(WANTED).display());
        }
        if let Some(p) = rustix::process::getppid() {
            crate::guard::kill(p.as_raw_nonzero().get(), sys::signal::Kind::SIGUSR2);
        }
    }

    /// The first module without a process that needs this statement at least so much.
    fn for_idle(&self, l: &ConfigLine, least: Need) -> Option<usize> {
        self.slots.iter().position(|s| s.demand.is_some_and(|d| (d.need)(l) >= least) && lock(&s.state).idle)
    }

    /// Move a statement out of sections that do not know it, if one further out does: in
    /// files without `exit`, as FRR wrote them up to version 7.
    pub fn lift(&self, l: &mut ConfigLine) {
        let known = |l: &ConfigLine| {
            let (no, w) = l.words();
            !matches!(self.grammar.resolve(l.section(), &w, no), Match::Unknown(_))
        };
        if l.path.is_empty() || known(l) {
            return;
        }
        let mut out = l.clone();
        while let [rest @ .., _] = &*out.path {
            out.path = rest.into();
            if known(&out) {
                *l = out;
                return;
            }
        }
    }

    /// What the process of a module has written, to be given to another one. It is read like a
    /// file, so that a check of the configuration tells whether that one will accept it.
    fn own(&self, text: &str) -> Vec<ConfigLine> {
        let mut lines = tree::written(text);
        lines.iter_mut().for_each(|l| self.lift(l));
        lines
    }

    /// Modules without a process that has to judge these statements.
    fn needed(&self, lines: &[ConfigLine]) -> BTreeSet<usize> {
        let mut set = BTreeSet::new();
        for (i, s) in self.slots.iter().enumerate() {
            let Some(d) = s.demand else { continue };
            let kept = {
                let st = lock(&s.state);
                if !st.idle {
                    continue;
                }
                tree::written(&st.config)
            };
            let mut last: Option<&ConfigLine> = None;
            for l in lines {
                if d.word.is_some_and(|w| mentions(l, w)) {
                    set.insert(i);
                    break;
                }
                // All in one `router` section need the same.
                let same = last.replace(l).is_some_and(|o| Arc::ptr_eq(&o.path, &l.path)) && l.parent(0).is_some_and(|p| p.starts_with("router "));
                if same || l.path.is_empty() && kept.is_empty() && PLAIN.iter().any(|p| l.line.starts_with(p)) {
                    continue;
                }
                let (no, w) = l.words();
                let judge = (d.need)(l) >= Need::Judge;
                // To remove what is not there takes no process.
                let whole = l.path.is_empty() && (w[0] == "debug" || Section::Top.opens(&w).is_some());
                if judge && !(no && whole) || no && kept.iter().any(|k| goes_with(k, l, &w)) {
                    set.insert(i);
                    break;
                }
            }
        }
        set
    }

    /// Start these processes and tell them all that is configured.
    fn start_needed(&self, set: &BTreeSet<usize>) {
        if set.is_empty() {
            return;
        }
        let texts: Vec<String> = (0..self.slots.len()).map(|i| self.config_of(i)).collect();
        for &i in set {
            let mut others = Tree::default();
            for (_, t) in texts.iter().enumerate().filter(|(n, _)| *n != i && self.slots[*n].module.name() != crate::core::NAME) {
                others.merge(t);
            }
            let mut st = lock(&self.slots[i].state);
            info!("starting the process of {}, which the configuration needs", self.slots[i].module.name());
            (st.idle, st.unused_since, st.failures) = (false, None, 0);
            st.pending = tree::lines(&others).into_iter().map(|line| Pending { line, known: true, old: true }).collect();
        }
        self.choose();
        let end = Instant::now() + RETURN;
        for &i in set {
            if self.wait_for(&self.slots[i], end) {
                let _ = self.launch(i, false);
            } else {
                error!("{} does not start; going on without it", self.slots[i].module.name());
            }
        }
    }

    /// Whether a module has something to do. `others`: for those that work for them.
    fn in_use(&self, i: usize, others: bool) -> bool {
        let s = &self.slots[i];
        let Some(d) = s.demand else { return true };
        {
            let st = lock(&s.state);
            let runs = |l: &ConfigLine| !l.line.starts_with("no ") && (d.need)(l) == Need::Run;
            let mut c = module_api::Cursor::written();
            if st.config.lines().filter_map(|l| c.feed(l)).any(|l| runs(&l)) || st.pending.iter().any(|p| !p.known && runs(&p.line)) {
                return true;
            }
        }
        let Some(word) = d.word.filter(|_| others) else { return false };
        (0..self.slots.len()).filter(|j| *j != i && !self.idle(*j) && self.in_use(*j, false)).any(|j| {
            let t = lock(&self.slots[j].state).config.clone();
            t.contains(word) && tree::written(&t).iter().any(|l| mentions(l, word))
        })
    }

    /// End processes that have had nothing to do for a while, and start those that
    /// others need.
    fn review(&self) {
        // Somebody is configuring: next time.
        let Ok(_o) = self.order.try_lock() else { return };
        let mut start = BTreeSet::new();
        for (i, s) in self.slots.iter().enumerate().filter(|s| s.1.demand.is_some()) {
            let used = self.in_use(i, true);
            let mut st = lock(&s.state);
            if st.idle {
                if used {
                    start.insert(i);
                }
            } else if used {
                st.unused_since = None;
            } else if st.unused_since.get_or_insert_with(Instant::now).elapsed() >= LINGER {
                drop(st);
                self.retire(i);
            }
        }
        self.start_needed(&start);
    }

    fn retire(&self, i: usize) {
        let slot = &self.slots[i];
        let name = slot.module.name();
        // What others show is theirs to keep: they can change it.
        let mut others = Tree::default();
        (0..self.slots.len()).filter(|n| *n != i).for_each(|n| others.merge(&self.config_of(n)));
        let mut kept = Tree::default();
        tree::written(&self.config_of(i)).iter().filter(|l| !others.contains(l)).for_each(|l| kept.add(l));
        let live = {
            let mut st = lock(&slot.state);
            // Its end is no failure.
            st.generation = new_generation();
            (st.idle, st.unused_since, st.retry_at, st.config) = (true, None, None, kept.render());
            st.pending.clear();
            st.live.take()
        };
        info!("ending the process of {name}, which nothing needs any more");
        self.choose();
        // The next one must not meet it.
        let end = Instant::now() + STOP;
        if let Some(r) = live.as_ref().and_then(|l| l.remote.as_ref()) {
            while !r.has_ended() && Instant::now() < end {
                std::thread::sleep(Duration::from_millis(2));
            }
        }
        lock(&slot.conn).take();
    }

    /// Keep a copy of the running configuration.
    fn snapshot(&self) {
        if self.run_dir.is_some() {
            self.keep_copy(self.running().render());
        }
    }

    /// The same at the end, when somebody may have the lock who goes on for long.
    pub(crate) fn last_snapshot(&self) {
        let end = Instant::now() + Duration::from_secs(1);
        while self.run_dir.is_some() && Instant::now() < end {
            if let Ok(_o) = self.order.try_lock() {
                return self.keep_copy(self.tree_of(None).render());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    }

    fn keep_copy(&self, text: String) {
        let Some(d) = &self.run_dir else { return };
        let mut last = lock(&self.copy);
        if text != *last {
            match save(&d.join(SNAPSHOT), &text) {
                Ok(()) => *last = text,
                Err(e) => warn!("{}: {e}", d.join(SNAPSHOT).display()),
            }
        }
    }

    /// Pass on where to log to, and where the SNMP agent is.
    fn settings(&self) {
        let conf = self.core_config();
        let (log, snmp) = settings_in(&conf);
        for (op, last, new) in [(Op::Log, &self.log, log), (Op::Snmp, &self.snmp, snmp)] {
            let mut g = lock(last);
            if *g != new {
                for s in &self.slots {
                    let remote = lock(&s.state).live.as_ref().and_then(|l| l.remote.clone());
                    if let Some(r) = remote {
                        let _ = r.ask(op, new.as_bytes());
                    }
                }
                *g = new;
            }
        }
        self.sync_monitors(&conf);
    }

    fn sync_monitors(&self, conf: &str) {
        self.monitors.sync(crate::core::monitor_level(conf), || {
            let of = |s: &Slot| Some((s.module.name(), lock(&s.state).live.as_ref()?.remote.clone()?));
            self.slots.iter().filter_map(of).collect()
        });
    }

    /// Show log messages at a terminal, or no longer.
    pub fn monitor(&self, n: &Arc<Notices>, module: Option<&str>, on: bool) {
        self.monitors.choose(n, module, on);
        self.sync_monitors(&self.core_config());
    }

    /// By its name, or that of FRR's daemon.
    pub fn module_named(&self, name: &str) -> Option<&'static str> {
        let known = self.slots.iter().map(|s| s.module.name()).find(|n| *n == name);
        known.or_else(|| crate::core::module_of(name)).or((name == crate::guard::MGMT).then_some(crate::guard::MGMT))
    }

    /// The latest log messages of all processes.
    fn collect_log(&self) {
        let mut v = vec![];
        for s in &self.slots {
            let remote = lock(&s.state).live.as_ref().and_then(|l| l.remote.clone());
            if let Some(b) = remote.and_then(|r| r.ask(Op::Recent, &[])) {
                v.extend(wire::get::<Vec<String>>(&b).unwrap_or_default());
            }
        }
        crate::logging::set_others(v);
    }

    // ---- life of a module; `order` is held ----

    fn launch(&self, i: usize, restarted: bool) -> Result<(), String> {
        let slot = &self.slots[i];
        let name = slot.module.name();
        let r = self.try_launch(i, restarted);
        let mut st = lock(&slot.state);
        match &r {
            Ok(()) => st.retry_at = None,
            Err(e) => {
                error!("{name} did not start: {e}");
                st.last_failure = Some(e.clone());
                st.failures += 1;
                // The main process starts processes again.
                st.retry_at = (!slot.remote).then(|| Instant::now() + delay(st.failures));
            }
        }
        r
    }

    fn try_launch(&self, i: usize, restarted: bool) -> Result<(), String> {
        let slot = &self.slots[i];
        let name = slot.module.name();
        let rib_down = |s: &Slot| s.module.name() == RIB && lock(&s.state).live.is_none();
        // A process waits for the RIB itself, before it connects.
        if !slot.remote && self.slots[..i].iter().any(rib_down) {
            return Err(format!("{RIB} is not running"));
        }
        let (generation, config, pending) = {
            let mut st = lock(&slot.state);
            st.generation = new_generation();
            (st.generation, st.config.clone(), st.pending.clone())
        };
        let tx = Mutex::new(lock(&self.tx).clone());
        let conn = if slot.remote { Some(lock(&slot.conn).take().ok_or("its process is not running")?) } else { None };
        let ctx = Context::new(Setup {
            module: name,
            generation,
            restarted,
            takes_over: false,
            state_dir: self.opt.state_dir.clone(),
            services: self.services.clone(),
            on_failure: Box::new(move |f| {
                let _ = lock(&tx).send(Event::Failed(f));
            }),
        });
        let mut ready = false;
        let live = match conn {
            None => {
                let instance = ctx.guard(|| slot.module.start(ctx.clone())).unwrap_or_else(|e| Err(format!("panic: {e}")))?;
                Live { ctx, instance, remote: None }
            }
            Some(conn) => {
                ready = conn.ready;
                let (c, tx) = (ctx.clone(), Mutex::new(lock(&self.tx).clone()));
                let r = Remote::new(conn, move |e| match e {
                    End::Failed(e) => c.fail(e),
                    End::Restart(e) => drop(lock(&tx).send(Event::Left(i, generation, e))),
                });
                let r = Arc::new(r.map_err(|e| e.to_string())?);
                let _ = r.ask(Op::Log, lock(&self.log).as_bytes());
                self.monitors.attach(name, &r, !ready);
                Live { ctx, instance: r.clone(), remote: Some(r) }
            }
        };
        {
            let mut st = lock(&slot.state);
            st.live = Some(live.clone());
            st.down_since = None;
            st.started = Some(Instant::now());
        }
        // If it is ready, it was not away; this process was.
        let (mut lines, mut shared) = (vec![], 0);
        if !ready {
            // First the lists that it shares with others, which are not in its own text.
            lines = self.shared_lists(name);
            shared = lines.len();
            lines.extend(self.own(&config));
        }
        let own = lines.len();
        lines.extend(pending.into_iter().filter(|p| !(ready && p.old)).map(|p| p.line));
        // New ones are not tried again if they are what makes it crash.
        lock(&slot.state).pending.retain(|p| p.old);
        let r = if lines.is_empty() && !ready { vec![] } else { self.feed(i, &live, &lines)? };
        for (n, r) in r.into_iter().enumerate().take(lines.len()).skip(shared) {
            match r {
                Err(CmdError::Unknown) if n >= own => {}
                Err(CmdError::Unknown) if opens(&lines, n) => {}
                Err(e) => warn!("{name}: '{}' after the restart: {e}", lines[n].line),
                Ok(()) => {}
            }
        }
        if let Some(r) = &live.remote {
            // What SNMP shows is complete only now.
            let _ = r.ask(Op::Snmp, lock(&self.snmp).as_bytes());
        }
        if self.loaded.load(Ordering::Acquire) {
            let _ = live.ctx.guard(|| live.instance.loaded(true));
        }
        Ok(())
    }

    fn all_loaded(&self) {
        let _o = lock(&self.order);
        self.loaded.store(true, Ordering::Release);
        for s in &self.slots {
            let live = lock(&s.state).live.clone();
            if let Some(l) = live {
                let _ = l.ctx.guard(|| l.instance.loaded(true));
            }
        }
    }

    /// Prefix lists, access lists, route maps, key chains and the name, for a module that
    /// starts. `core` has them; what the others give as their configuration refers to them.
    fn shared_lists(&self, name: &str) -> Vec<ConfigLine> {
        if name == crate::core::NAME {
            return vec![];
        }
        let mut f = filter::Filters::default();
        let mut lines = tree::written(&self.core_config());
        lines.retain(|l| ["hostname ", "domainname ", "frr defaults ", "frr version "].iter().any(|p| l.line.starts_with(p)) || f.configure(l) != Err(CmdError::Unknown));
        lines
    }

    /// Stop a module and let go of it. A module that hangs is left behind.
    fn halt(&self, i: usize, why: Stop) {
        let slot = &self.slots[i];
        let Some(live) = lock(&slot.state).live.take() else { return };
        let name = slot.module.name();
        if why == Stop::Restart {
            live.ctx.hold_routes(HOLD);
        }
        let ctx = live.ctx.clone();
        let (tx, rx) = channel();
        let _ = std::thread::Builder::new().name(format!("{name}-stop")).spawn(move || {
            let c = live.ctx.clone();
            // Also dropped under guard, on this thread.
            let r = c.guard(move || {
                live.instance.stop(why);
                drop(live);
            });
            let _ = tx.send(r);
        });
        let end = Instant::now() + STOP;
        match rx.recv_timeout(STOP) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("{name}: panic while stopping: {e}"),
            Err(_) => warn!("{name} does not stop"),
        }
        while !ctx.threads().is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(5));
        }
        let left = ctx.threads();
        if !left.is_empty() {
            warn!("{name}: threads left behind: {}", left.join(", "));
        }
    }

    /// Give statements to one module and note its configuration.
    fn feed(&self, i: usize, live: &Live, lines: &[ConfigLine]) -> Result<Vec<Result<(), CmdError>>, String> {
        let (r, config) = self.deliver(i, live, lines)?;
        let mut st = lock(&self.slots[i].state);
        (st.config, st.unasked) = (config, false);
        st.pending.clear();
        Ok(r)
    }

    /// Give statements to one module. Returns what it says to each, and its configuration.
    fn deliver(&self, i: usize, live: &Live, lines: &[ConfigLine]) -> Result<(Vec<Result<(), CmdError>>, String), String> {
        let name = self.slots[i].module.name();
        let (tx, rx) = channel();
        let (l, v) = (live.clone(), lines.to_vec());
        // On its own thread, so that a module that hangs does not take the host along.
        std::thread::Builder::new()
            .name(format!("{name}-conf"))
            .spawn(move || {
                let r = match &l.remote {
                    Some(r) => match r.configure_all(&v) {
                        Some(r) => Ok(r),
                        None => {
                            // The process says why just before it ends.
                            let end = Instant::now() + Duration::from_secs(2);
                            while !l.ctx.has_failed() && Instant::now() < end {
                                std::thread::sleep(Duration::from_millis(2));
                            }
                            Err("the process died".into())
                        }
                    },
                    None => l.ctx.guard(|| {
                        let r = l.instance.configure(&v);
                        (r, l.instance.running_config())
                    }).map_err(|e| format!("panic: {e}")),
                };
                let _ = tx.send(r);
            })
            .map_err(|e| e.to_string())?;
        let end = Instant::now() + CONFIGURE;
        let mut failed = false;
        let r = loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(r) => break r,
                Err(RecvTimeoutError::Disconnected) => break Err("thread lost".into()),
                // The thread knows better what has happened, and may be about to say so.
                Err(RecvTimeoutError::Timeout) if std::mem::replace(&mut failed, live.ctx.has_failed()) => break Err("it failed".into()),
                Err(RecvTimeoutError::Timeout) if Instant::now() > end => break Err("it does not answer".into()),
                Err(RecvTimeoutError::Timeout) => {}
            }
        };
        match r {
            // If it failed meanwhile, these statements may be the reason: do not keep them.
            Ok(_) if live.ctx.has_failed() => Err("it failed".into()),
            Ok((r, config)) => {
                if r.len() != lines.len() {
                    warn!("{name}: {} results for {} statements", r.len(), lines.len());
                }
                Ok((r, config))
            }
            Err(e) => {
                live.ctx.fail(e.clone());
                Err(e)
            }
        }
    }

    // ---- upgrades ----

    /// Let a process of the new program take the place of one that works, so that nobody
    /// notices. `main` asks the main process. Returns what has happened; `None` if the module
    /// has no process just now.
    pub(crate) fn replace_process(&self, name: &str, main: &dyn Fn(&str) -> Result<String, String>) -> Result<Replaced, String> {
        let i = self.slots.iter().position(|s| s.remote && s.module.name() == name).ok_or("no such module")?;
        let slot = &self.slots[i];
        let o = lock(&self.order);
        let live = lock(&slot.state).live.clone();
        let Some(old) = live.and_then(|l| l.remote).filter(|r| !r.has_ended()) else { return Ok(Replaced::Away) };
        // This one has taken over just now, while the management was away, and the main process
        // still waits for the end of the one before it, which takes time if that has much memory.
        let status: crate::upgrade::Status = serde_json::from_str(&main("status")?).map_err(|e| e.to_string())?;
        if !status.processes.iter().any(|p| p.name == name && p.pid == old.pid) {
            return Ok(Replaced::Away);
        }
        if slot.module.handover_format() == 0 || old.format == 0 {
            drop(o);
            return self.restart_module(name).map(|()| Replaced::Yes("restarted, since it cannot hand over its work".into()));
        }
        crate::upgrade::enough_memory(old.pid)?;
        lock(&slot.successor).take();
        let start = Instant::now();
        let pid = main(&format!("successor {name}")).and_then(|p| p.parse::<i32>().map_err(|e| e.to_string()));
        let pid = pid.map_err(|why| NotReplaced { why, old: if old.ends() { Old::Died } else { Old::GoesOn } });
        match pid.and_then(|pid| self.replace_by(i, &old, pid)) {
            Ok((work, note)) => Ok(Replaced::Yes(format!("replaced in {:.1} s, during which it stood still for {} ms{note}", start.elapsed().as_secs_f32(), work.as_millis()))),
            Err(e) => {
                let _ = main(&format!("drop {name}"));
                match e.old {
                    Old::GoesOn => Err(e.why),
                    Old::Refuses => Ok(Replaced::NotNow(e.why)),
                    Old::HandedOver => Err(e.why + "; the old process has ended"),
                    // The new version has no part in it. The main process starts it again, as always.
                    Old::Died => Ok(Replaced::Yes("its process has died before it could be replaced; it starts again with the new version".into())),
                }
            }
        }
    }

    /// Whether the module has a process that works, if it needs one.
    pub(crate) fn runs(&self, name: &str) -> bool {
        // Not while it starts.
        let _o = lock(&self.order);
        self.slots.iter().any(|s| s.module.name() == name && !s.is_down())
    }

    /// `pid`: the new process. Returns how long none of the two has worked. `order` is held.
    fn replace_by(&self, i: usize, old: &Arc<Remote>, pid: i32) -> Result<(Duration, String), NotReplaced> {
        let slot = &self.slots[i];
        let name = slot.module.name();
        let end = Instant::now() + ARRIVE;
        let conn = loop {
            if let Some(c) = lock(&slot.successor).take_if(|c| c.pid == pid) {
                break c;
            }
            if Instant::now() > end {
                return Err("the new process does not start".to_string().into());
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        let generation = new_generation();
        let why = Arc::new(Mutex::new(None));
        let (tx, w) = (Mutex::new(lock(&self.tx).clone()), why.clone());
        let ctx = Context::new(Setup {
            module: name,
            generation,
            restarted: false,
            takes_over: true,
            state_dir: self.opt.state_dir.clone(),
            services: self.services.clone(),
            // Of no interest to anybody until it works.
            on_failure: Box::new(move |f| {
                lock(&w).get_or_insert(f.reason.clone());
                let _ = lock(&tx).send(Event::Failed(f));
            }),
        });
        let (c, tx) = (ctx.clone(), Mutex::new(lock(&self.tx).clone()));
        let new = Remote::new(conn, move |e| match e {
            End::Failed(e) => c.fail(e),
            End::Restart(e) => drop(lock(&tx).send(Event::Left(i, generation, e))),
        });
        let new = Arc::new(new.map_err(|e| e.to_string())?);
        let live = Live { ctx, instance: new.clone(), remote: Some(new.clone()) };
        let _ = new.ask(Op::Log, lock(&self.log).as_bytes());
        self.monitors.attach(name, &new, true);

        // It gets the same as after a restart.
        let config = old.config().ok_or(NotReplaced { why: "it has died".into(), old: Old::Died })?;
        let mut lines = self.shared_lists(name);
        let shared = lines.len();
        lines.extend(self.own(&config));
        let failed = |e: String| format!("the new process has failed: {}", lock(&why).take().unwrap_or(e));
        let r = self.deliver(i, &live, &lines).map_err(failed)?.0;
        for (n, r) in r.into_iter().enumerate().take(lines.len()).skip(shared) {
            match r {
                Err(CmdError::Unknown) if opens(&lines, n) => {}
                Err(e) => return Err(format!("the new version does not accept '{}': {e}", lines[n].line).into()),
                Ok(()) => {}
            }
        }
        // It returns once the RIB has answered with all that it has for this one.
        let (tx, rx) = channel();
        let l = live.clone();
        std::thread::Builder::new().name(format!("{name}-loaded")).spawn(move || {
            l.instance.loaded(true);
            let _ = tx.send(());
        }).map_err(|e| e.to_string())?;
        if rx.recv_timeout(CONFIGURE).is_err() || live.ctx.has_failed() {
            return Err(failed("it does not answer".into()).into());
        }
        let now = new.config().ok_or_else(|| failed("it does not answer".into()))?;
        let mut has = Tree::default();
        has.merge(&now);
        let less: Vec<_> = self.own(&config).into_iter().filter(|l| !has.contains(l)).collect();
        let note = less.first().map_or(String::new(), |l| format!("; its configuration is shown without '{}'{}", l.line, if less.len() > 1 { format!(" and {} others", less.len() - 1) } else { String::new() }));
        let start = Instant::now();
        crate::remote::replace(old, &new)?;
        let took = start.elapsed();
        {
            let mut st = lock(&slot.state);
            (st.live, st.generation, st.replaced, st.config) = (Some(live), generation, Some(old.pid), now);
        }
        // Somebody may have changed this meanwhile.
        let _ = new.ask(Op::Log, lock(&self.log).as_bytes());
        let _ = new.ask(Op::Snmp, lock(&self.snmp).as_bytes());
        Ok((took, note))
    }

    /// After a process has died over a command: whether that was because another one has
    /// taken its place.
    fn replaced(&self, i: usize, l: &Live) -> Option<Live> {
        let old = l.remote.as_ref()?.pid;
        let end = Instant::now() + STOP;
        loop {
            let st = lock(&self.slots[i].state);
            let now = st.live.clone()?;
            if now.remote.as_ref()?.pid != old {
                return Some(now).filter(|_| st.replaced == Some(old));
            }
            drop(st);
            if Instant::now() > end {
                return None;
            }
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    // ---- supervision ----

    fn supervise(&self, rx: Receiver<Event>) {
        let mut copy_at = Some(Instant::now());
        loop {
            // Time can be up while somebody is configuring: not again at once.
            let soon = Instant::now() + Duration::from_millis(5);
            let confirm = lock(&self.confirm).as_ref().map(|c| (Instant::now() + c.left().saturating_sub(c.remind.unwrap_or_default())).max(soon));
            let unused = self.slots.iter().filter_map(|s| lock(&s.state).unused_since).map(|t| (t + LINGER).max(soon)).collect::<Vec<_>>();
            let next = self.slots.iter().filter_map(|s| lock(&s.state).retry_at).chain(unused).chain(confirm).chain(copy_at).min();
            let wait = next.map_or(TICK, |t| t.saturating_duration_since(Instant::now()).min(TICK));
            let e = rx.recv_timeout(wait);
            if copy_at.is_none() {
                copy_at = Some(Instant::now() + SNAPSHOT_EVERY);
            }
            match e {
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(Event::Failed(f)) => self.failed(f),
                Ok(Event::Left(i, generation, why)) => self.left(i, generation, &why),
                Ok(Event::Arrived(i)) => self.arrival(i),
                Ok(Event::Restart(i, reply)) => {
                    let _ = reply.send(self.restart(i, Duration::ZERO));
                }
                Ok(Event::Wake) | Err(RecvTimeoutError::Timeout) => {}
            }
            self.retry();
            self.refresh();
            self.review();
            self.unconfirmed();
            if copy_at.is_some_and(|t| t <= Instant::now()) {
                copy_at = None;
                self.snapshot();
            }
        }
        // Processes are up to the main process.
        let _o = lock(&self.order);
        for i in (0..self.slots.len()).rev().filter(|i| !self.slots[*i].remote) {
            self.halt(i, Stop::Shutdown);
        }
    }

    fn failed(&self, f: Failure) {
        let Some(i) = self.slots.iter().position(|s| s.module.name() == f.module) else { return };
        // Another one can be about to take its place.
        let _o = self.slots[i].remote.then(|| lock(&self.order));
        let wait = {
            let mut st = lock(&self.slots[i].state);
            if st.generation != f.generation || (self.slots[i].remote && st.live.is_none()) {
                return;
            }
            if st.started.is_some_and(|t| t.elapsed() > STABLE) {
                st.failures = 0;
            }
            st.failures += 1;
            st.last_failure = Some(f.reason.clone());
            delay(st.failures)
        };
        if self.slots[i].remote {
            error!("{} failed: {}", f.module, f.reason);
            // The main process starts it again.
            self.halt(i, Stop::Restart);
            lock(&self.slots[i].state).restarts += 1;
            return;
        }
        error!("{} failed: {}; restarting it in {} s", f.module, f.reason, wait.as_secs());
        let _ = self.restart(i, wait);
    }

    fn left(&self, i: usize, generation: u64, why: &str) {
        let _o = lock(&self.order);
        let mut st = lock(&self.slots[i].state);
        if st.generation == generation && st.live.take().is_some() {
            st.restarts += 1;
            info!("{} restarts: {why}", self.slots[i].module.name());
        }
    }

    /// The process of a module is there.
    fn arrival(&self, i: usize) {
        let _o = lock(&self.order);
        let s = &self.slots[i];
        // It can have been taken care of already, or be about to end.
        if lock(&s.conn).is_none() || self.idle(i) {
            return;
        }
        let old = lock(&s.state).live.as_ref().and_then(|l| l.remote.clone());
        if let Some(old) = old {
            // There is only ever one, so the old one is dead, seen to be or not yet.
            if old.ends() {
                // Why is about to be said; first things first.
                std::thread::sleep(Duration::from_millis(1));
                let _ = lock(&self.tx).send(Event::Arrived(i));
                return;
            }
            self.halt(i, Stop::Restart);
        }
        if self.launch(i, true).is_ok() {
            info!("{} runs again", s.module.name());
        }
    }

    /// Restart a module; with the RIB, all that use it.
    fn restart(&self, i: usize, wait: Duration) -> Result<(), String> {
        let _o = lock(&self.order);
        let all = self.slots[i].module.name() == RIB;
        let mut set: Vec<usize> = if all { (i..self.slots.len()).collect() } else { vec![i] };
        set.retain(|n| !self.idle(*n));
        set.retain(|n| *n == i || !self.slots[*n].remote || (self.slots[*n].module.uses_rib() && !self.slots[*n].module.survives_rib()));
        // Processes that need the RIB end after it: a new one could otherwise find
        // the old RIB, and would have to start once more.
        let mut order: Vec<usize> = set.iter().rev().copied().collect();
        order.sort_by_key(|n| *n != i || !self.slots[i].remote);
        for i in order {
            self.halt(i, Stop::Restart);
            lock(&self.slots[i].state).restarts += 1;
        }
        if !wait.is_zero() {
            for &i in &set {
                lock(&self.slots[i].state).retry_at = Some(Instant::now() + wait);
            }
            return Ok(());
        }
        let end = Instant::now() + RETURN;
        set.iter().fold(Ok(()), |r, &i| {
            self.wait_for(&self.slots[i], end);
            r.and(self.launch(i, true))
        })
    }

    fn retry(&self) {
        let due = |s: &Slot| lock(&s.state).retry_at.is_some_and(|t| t <= Instant::now());
        if self.slots.iter().any(due) {
            let _o = lock(&self.order);
            for i in 0..self.slots.len() {
                if due(&self.slots[i]) && self.launch(i, true).is_ok() {
                    info!("{} runs again", self.slots[i].module.name());
                }
            }
        }
    }

    /// Modules that follow the system change their configuration by themselves.
    fn refresh(&self) {
        // Somebody is configuring: next time.
        let Ok(_o) = self.order.try_lock() else { return };
        for (i, s) in self.slots.iter().enumerate().filter(|s| s.1.module.follows_system()) {
            let live = lock(&s.state).live.clone();
            if let Some(l) = live {
                let _ = self.feed(i, &l, &[]);
            }
        }
    }

    fn unconfirmed(&self) {
        // The commit that is under way can be the confirmation.
        let Some(_c) = self.try_committing() else { return };
        let mut confirm = lock(&self.confirm);
        let Some(c) = &mut *confirm else { return };
        let left = c.left();
        if !left.is_zero() {
            if c.remind.is_some_and(|r| left <= r) {
                c.remind = notices::next(left);
                drop(confirm);
                self.announce(&notices::taken_back(left));
            }
            return;
        }
        let old = Arc::clone(&c.old);
        *confirm = None;
        drop(confirm);
        self.keep_confirm(&None);
        warn!("the last commit was not confirmed; going back");
        let errors = self.go_back(&old);
        errors.iter().for_each(|e| warn!("{e}"));
        let all = if errors.is_empty() { String::new() } else { format!(", except for {} statements, see `show logging`", errors.len()) };
        self.announce(&format!("the last commit was not confirmed and has been taken back{all}"));
    }

    /// Tell everybody who sits at a terminal.
    pub fn announce(&self, text: &str) {
        info!("to all terminals: {text}");
        lock(&self.listeners).retain(|l| l.upgrade().inspect(|l| l.push(text)).is_some());
    }

    /// Until the result is dropped.
    pub fn listen(&self) -> std::io::Result<Arc<Notices>> {
        let n = Arc::new(Notices::new()?);
        lock(&self.listeners).push(Arc::downgrade(&n));
        Ok(n)
    }

    /// Time that is left to confirm the last commit.
    pub fn to_confirm(&self) -> Option<Duration> {
        lock(&self.confirm).as_ref().map(Confirm::left)
    }

    /// Not to be forgotten if this process dies.
    fn keep_confirm(&self, c: &Option<Confirm>) {
        let Some(p) = self.run_dir.as_ref().map(|d| d.join(CONFIRM)) else { return };
        let r = match c {
            Some(c) => save(&p, &format!("{}\n{}", c.at.as_secs(), c.old.config)),
            None => Ok(drop(std::fs::remove_file(&p))),
        };
        if let Err(e) = r {
            warn!("{}: {e}", p.display());
        }
    }

    /// Go back to a configuration after some time. If that is still to come for an
    /// earlier change, it will be the configuration from before that one.
    pub fn set_confirm(&self, c: Option<(Duration, Before)>) -> bool {
        let mut confirm = lock(&self.confirm);
        let old = confirm.take();
        *confirm = c.map(|(d, s)| Confirm::new(uptime() + d, old.as_ref().map_or_else(|| Arc::new(s), |o| Arc::clone(&o.old))));
        self.keep_confirm(&confirm);
        drop(confirm);
        // To look at the time again.
        let _ = lock(&self.tx).send(Event::Wake);
        old.is_some()
    }

    /// Wait longer, or less, for the last commit to be confirmed. False if there is none.
    pub fn extend_confirm(&self, d: Duration) -> bool {
        let known = lock(&self.confirm).is_some();
        known && self.set_confirm(Some((d, Before::default())))
    }

    /// Go back at once. None if there is nothing to go back to.
    pub fn cancel_confirm(&self, _: &Change) -> Option<Vec<String>> {
        let c = lock(&self.confirm).take()?;
        self.keep_confirm(&None);
        let errors = self.go_back(&c.old);
        self.announce("the last commit has been taken back by `commit cancel`");
        Some(errors)
    }

    /// Statements that others entered since the commit go as well: keep them in the archive.
    fn go_back(&self, old: &Before) -> Vec<String> {
        self.archive(&self.running().render());
        self.take_back(old)
    }

    /// As it is now, for [`Host::take_back`].
    pub fn before(&self) -> Before {
        Before { config: self.running().render(), said: lock(&self.debug).as_ref().map_or(vec![], |d| d.said.clone()) }
    }

    /// Undo a change. Returns what could not be done.
    pub fn take_back(&self, old: &Before) -> Vec<String> {
        let errors = self.replace(&old.config);
        // The statements that were undone look like the last word about debugging.
        old.said.iter().for_each(|s| drop(self.debug(s)));
        errors
    }

    // ---- for the command line ----

    pub fn restart_module(&self, name: &str) -> Result<(), String> {
        let i = self.slots.iter().position(|s| s.module.name() == name).ok_or(format!("no module {name}"))?;
        if self.idle(i) {
            return Err(format!("{name} is not in use: nothing is configured for it"));
        }
        let (tx, rx) = channel();
        lock(&self.tx).send(Event::Restart(i, tx)).map_err(|_| "shutting down")?;
        rx.recv().unwrap_or_else(|_| Err("shutting down".into()))
    }

    /// Where the sockets are, if there are other processes.
    pub fn run_dir(&self) -> Result<&Path, String> {
        self.run_dir.as_deref().ok_or_else(|| "there is only one process".into())
    }

    /// Settings of the command line, lists and maps, as in the configuration.
    pub fn core_config(&self) -> String {
        self.slots.iter().find(|s| s.module.name() == crate::core::NAME).map(|s| lock(&s.state).config.clone()).unwrap_or_default()
    }

    pub fn hostname(&self) -> String {
        let conf = self.core_config().lines().find_map(|l| l.strip_prefix("hostname ").map(str::to_string));
        conf.or_else(|| Some(std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?.trim().to_string())).unwrap_or_else(|| "frr".into())
    }

    pub fn stop(&self) {
        self.finish();
        let _ = lock(&self.tx).send(Event::Stop);
    }

    pub fn modules(&self) -> Vec<ModuleInfo> {
        self.slots
            .iter()
            .map(|s| {
                let st = lock(&s.state);
                ModuleInfo {
                    name: s.module.name(),
                    up: st.live.as_ref().and(st.started).map(|t| t.elapsed()),
                    idle: st.idle,
                    restarts: st.restarts,
                    last_failure: st.last_failure.clone(),
                    pid: st.live.as_ref().and_then(|l| Some(l.remote.as_ref()?.pid)),
                }
            })
            .collect()
    }

    /// Apply statements. One that no module knows in its section is tried in the
    /// enclosing ones, because `exit` may be left out.
    ///
    /// Sections can be removed before what is in them. That is gone too then: another
    /// `no` for it has nothing left to do, and must not bring the section back.
    ///
    /// The caller holds [`Change`].
    pub fn configure(&self, lines: &[ConfigLine]) -> Report {
        if !lines.is_empty() {
            self.saver.touch();
        }
        let debug = lock(&self.debug).clone().filter(|_| lines.iter().any(is_debug));
        match debug {
            Some(d) => self.configure_debug(d, lines),
            None => self.apply(lines),
        }
    }

    fn apply(&self, lines: &[ConfigLine]) -> Report {
        // Not known to the lock: `running` takes it.
        let idle = gone::idle(lines, || self.running());
        let _o = lock(&self.order);
        // What the kernel cannot do does not exist, and must not mean something further out.
        let mut errors = capabilities::refused(&self.grammar, lines);
        let hidden: HashSet<usize> = errors.iter().map(|e| e.0).collect();
        let mut absent: Vec<(usize, String)> = vec![];
        // The section that a statement was meant for and that does not exist any more.
        let mut lost: HashMap<usize, Arc<str>> = HashMap::new();
        let mut todo: Vec<(usize, ConfigLine)> = vec![];
        for (n, l) in lines.iter().enumerate().filter(|(n, _)| !idle.contains(n) && !hidden.contains(n)) {
            let mut l = l.clone();
            let mut g = lock(&self.gone);
            if let Some(d) = g.depth(&l) {
                let (no, w) = l.words();
                let head = l.path[d].1.clone();
                if matches!(self.grammar.resolve(l.section(), &w, no), Match::Complete(..)) {
                    if !no {
                        errors.push((n, format!("'{head}' has been removed")));
                    }
                    continue;
                }
                // For a section further out: `exit` was left out.
                l.path = l.path[..d].into();
                lost.insert(n, head);
            }
            g.note(&l);
            todo.push((n, l));
        }
        if !self.loaded.load(Ordering::Acquire) {
            // The RIB has to know its rules before others go on. So it is not left to them to
            // find out that a statement is for a section further out.
            todo.iter_mut().for_each(|t| self.lift(&mut t.1));
        }
        let begun: Vec<usize> = todo.iter().map(|t| t.0).collect();
        let mine: Vec<ConfigLine> = todo.iter().map(|t| t.1.clone()).collect();
        self.start_needed(&self.needed(&mine));
        drop(mine);
        let mut unknown = vec![];
        let mut down: Vec<bool> = self.slots.iter().map(Slot::is_down).collect();
        while !todo.is_empty() {
            let batch: Vec<ConfigLine> = todo.iter().map(|t| t.1.clone()).collect();
            let mut known = vec![false; batch.len()];
            let mut done = vec![false; batch.len()];
            let mut nothing: Vec<Option<String>> = vec![None; batch.len()];
            let mut ask: BTreeSet<usize> = (0..self.slots.len()).collect();
            while !ask.is_empty() {
                for (i, s) in self.slots.iter().enumerate().filter(|s| ask.contains(&s.0)) {
                    let live = lock(&s.state).live.clone();
                    let Some(live) = live.filter(|_| !down[i]) else { continue };
                    match self.feed(i, &live, &batch) {
                        Ok(r) => {
                            if !self.loaded.load(Ordering::Acquire) {
                                // The RIB comes first and returns when its rules work.
                                let _ = live.ctx.guard(|| live.instance.loaded(false));
                            }
                            for (n, r) in r.into_iter().enumerate().take(batch.len()) {
                                known[n] |= r != Err(CmdError::Unknown);
                                match r {
                                    Ok(()) => done[n] = true,
                                    Err(CmdError::Absent(e)) if batch[n].words().0 => nothing[n] = Some(e),
                                    Err(CmdError::Failed(e) | CmdError::Absent(e)) => errors.push((todo[n].0, e)),
                                    Err(CmdError::Unknown) => {}
                                }
                            }
                        }
                        Err(e) => {
                            // Which statements it knew cannot be told any more.
                            known.fill(true);
                            errors.push((todo[0].0, format!("{}: {e}{RESTARTS}", s.module.name())));
                        }
                    }
                }
                // What nobody knows can still be for one that has no process.
                ask.clear();
                for n in (0..batch.len()).filter(|n| !known[*n]).collect::<Vec<_>>() {
                    let Some(i) = self.for_idle(&batch[n], Need::Shared) else { continue };
                    if batch[n].words().0 {
                        known[n] = true;
                        nothing[n] = Some("there is no such configuration".into());
                    } else {
                        ask.insert(i);
                    }
                }
                self.start_needed(&ask);
                ask.iter().for_each(|i| down[*i] = self.slots[*i].is_down());
            }
            // One of several modules may have had it.
            absent.extend(nothing.into_iter().enumerate().filter(|(n, _)| !done[*n]).filter_map(|(n, e)| Some((todo[n].0, e?))));
            todo = todo.into_iter().zip(known).filter(|t| !t.1).map(|t| t.0).collect();
            todo.retain_mut(|(n, l)| {
                if let (true, Some(head)) = (l.path.is_empty(), lost.get(n)) {
                    if !l.words().0 {
                        errors.push((*n, format!("'{head}' has been removed")));
                    }
                    return false;
                }
                if l.path.is_empty() {
                    // Perhaps a module that is down knows it.
                    let down: Vec<_> = self.slots.iter().zip(&down).filter(|s| *s.1).map(|s| s.0.module.name()).collect();
                    unknown.push(*n);
                    let hint = if down.is_empty() { String::new() } else { format!(" (kept for {}, which is not running)", down.join(", ")) };
                    errors.push((*n, format!("Unknown command: {}{hint}", lines[*n].line)));
                    return false;
                }
                l.path = l.path[..l.path.len() - 1].into();
                true
            });
        }
        for n in begun.into_iter().filter(|n| errors.iter().any(|e| e.0 == *n)) {
            lock(&self.gone).forget(&lines[n]);
        }
        // One that failed just now does not get them again.
        for (s, _) in self.slots.iter().zip(&down).filter(|s| *s.1) {
            let mut st = lock(&s.state);
            for (n, l) in lines.iter().enumerate().filter(|(n, _)| !hidden.contains(n)) {
                let (no, w) = l.words();
                if no {
                    let gone = w.join(" ");
                    st.pending.iter_mut().filter(|p| p.line.path == l.path && p.line.line == gone).for_each(|p| p.known = true);
                }
                st.pending.push(Pending { line: l.clone(), known: no || !unknown.contains(&n), old: false });
            }
        }
        drop(_o);
        self.settings();
        // The processes keep what is theirs. The rest, like passwords, would be lost
        // together with this process.
        if self.run_dir.is_some() {
            let new = self.core_config();
            if std::mem::replace(&mut *lock(&self.core), new.clone()) != new {
                self.snapshot();
            }
        }
        let _ = lock(&self.tx).send(Event::Wake);
        // Several modules can have the same complaint.
        errors.sort();
        errors.dedup();
        absent.retain(|a| !errors.iter().any(|e| e.0 == a.0));
        Report { errors, absent }
    }

    // ---- `debug` as a command; the caller holds `Change` ----

    /// The statements about debugging that are in effect, with the module that shows each.
    fn debugs(&self) -> Vec<(usize, String)> {
        let of = |(i, s): (usize, &Slot)| self.whole(Some(s.module.name())).top.iter().filter(|n| n.line.starts_with("debug ")).map(|n| (i, n.line.clone())).collect::<Vec<_>>();
        self.slots.iter().enumerate().flat_map(of).collect()
    }

    /// `debug WHAT` or `no debug WHAT` as a command: until the opposite or the next start, and
    /// no part of the configuration.
    pub fn debug(&self, what: &str) -> Report {
        let mut d = lock(&self.debug).clone().unwrap_or_else(|| Debug { configured: self.debugs(), said: vec![] });
        // Before it has an effect, which would look like configuration.
        self.keep_debug(Some(&d));
        let r = self.apply(&self.debug_lines(what));
        if r.errors.is_empty() {
            d.say(what);
        }
        self.settle_debug(&d);
        r
    }

    /// How many of these are in effect, whether in the configuration or not.
    pub fn debugged(&self) -> usize {
        self.debugs().len()
    }

    /// The statements for a command. The beginning is enough to stop something.
    fn debug_lines(&self, what: &str) -> Vec<ConfigLine> {
        let line = |l: &str| ConfigLine { path: Arc::new([]), line: l.into() };
        let Some(off) = what.strip_prefix("no ") else { return vec![line(what)] };
        let found: Vec<ConfigLine> = self.debugs().into_iter().filter(|l| ends(off, &l.1)).map(|l| line(&tree::negate(&l.1))).collect();
        if found.is_empty() && off != "debug all" { vec![line(what)] } else { found }
    }

    /// Statements about debugging while something else than the configuration is in effect.
    /// They are for the configuration, and after them the commands have their effect again:
    /// only the modules know what one has to do with the other.
    fn configure_debug(&self, mut d: Debug, lines: &[ConfigLine]) -> Report {
        let line = |l: &str| ConfigLine { path: Arc::new([]), line: l.into() };
        let other = |a: &[(usize, String)], b: &[(usize, String)]| a.iter().filter(|l| !b.contains(l)).map(|l| l.1.clone()).collect::<Vec<_>>();
        self.apply(&other(&self.debugs(), &d.configured).iter().map(|l| line(&tree::negate(l))).collect::<Vec<_>>());
        self.apply(&other(&d.configured, &self.debugs()).iter().map(|l| line(l)).collect::<Vec<_>>());
        let (before, down): (_, Vec<bool>) = (self.debugs(), self.slots.iter().map(Slot::is_down).collect());
        let mut r = self.apply(lines);
        for (_, l) in lines.iter().enumerate().filter(|(n, l)| is_debug(l) && !r.errors.iter().any(|e| e.0 == *n)) {
            d.say(&l.line);
        }
        // It has ended what a command has begun.
        r.absent.retain(|a| !is_debug(&lines[a.0]));
        // One that is down shows what it had, with that of the commands. Only what is new there
        // is from these statements.
        let now = self.debugs();
        for l in lines.iter().filter(|l| l.path.is_empty()) {
            if let Some(off) = l.line.strip_prefix("no ") {
                d.configured.retain(|(i, c)| !(down[*i] && ends(off, c)));
            }
        }
        d.configured.retain(|c| down[c.0] && !(now.contains(c) && !before.contains(c)));
        d.configured.extend(now.into_iter().filter(|l| !down[l.0] || !before.contains(l)));
        self.keep_debug(Some(&d));
        for s in &d.said {
            self.apply(&self.debug_lines(s));
        }
        self.settle_debug(&d);
        r
    }

    /// Forget about commands that make no difference any more.
    fn settle_debug(&self, d: &Debug) {
        let sorted = |mut v: Vec<(usize, String)>| {
            v.sort();
            v
        };
        self.keep_debug(Some(d).filter(|d| sorted(self.debugs()) != sorted(d.configured.clone())));
    }

    /// Also for a new management process.
    fn keep_debug(&self, d: Option<&Debug>) {
        if let Some(p) = self.run_dir.as_ref().map(|r| r.join(DEBUG)) {
            let r = match d {
                Some(d) => {
                    let c = d.configured.iter().map(|(i, l)| format!("{} {l}\n", self.slots[*i].module.name())).collect::<String>();
                    save(&p, &(c + "\n" + &d.said.join("\n")))
                }
                None => std::fs::remove_file(&p).or_else(|e| if e.kind() == std::io::ErrorKind::NotFound { Ok(()) } else { Err(e) }),
            };
            if let Err(e) = r {
                warn!("{}: {e}", p.display());
            }
        }
        *lock(&self.debug) = d.cloned();
    }

    fn resume_debug(&self, text: &str) {
        let (c, said) = text.split_once("\n\n").or_else(|| Some(("", text.strip_prefix('\n')?))).unwrap_or_default();
        let slot = |n: &str| self.slots.iter().position(|s| s.module.name() == n);
        let configured = c.lines().filter_map(|l| l.split_once(' ')).filter_map(|(n, l)| Some((slot(n)?, l.to_string()))).collect();
        *lock(&self.debug) = Some(Debug { configured, said: said.lines().map(str::to_string).collect() });
    }

    /// Make this the configuration. Returns what could not be done.
    pub fn replace(&self, text: &str) -> Vec<String> {
        let skipped = capabilities::screened(&self.grammar, text).1;
        if !skipped.is_empty() {
            warn!("{skipped}");
        }
        // Again each time: the new configuration can be what turns encryption on.
        let new = || capabilities::screened(&self.grammar, &crate::password::keep_encrypted(text, &self.core_config())).0;
        let mut problems = vec![];
        // A setting that is either on or off has no third state: with `no X` for X, there
        // is a `no X` afterwards. Then neither is wanted, and it stays off.
        let mut issued: HashSet<ConfigLine> = HashSet::new();
        let difference = |issued: &HashSet<ConfigLine>, replace| {
            let new = new();
            let mut lines = self.running().diff(&new, replace);
            lines.retain(|l| !issued.contains(&ConfigLine { line: tree::negate(&l.line), ..l.clone() }) || new.contains(l));
            lines
        };
        let mut failed: HashSet<ConfigLine> = HashSet::new();
        let mut settled = false;
        for round in 0..3 {
            let lines = difference(&issued, round == 0);
            if lines.is_empty() {
                return vec![];
            }
            // What has been taken back and is there again is another way to write something new.
            // That would go with it: with `no vrrp 5 version 3` for `vrrp 5` all of this group.
            let new = new();
            let lines: Vec<ConfigLine> = lines.into_iter().filter(|l| !issued.contains(l) || failed.contains(l) || new.contains(l)).collect();
            issued.extend(lines.iter().cloned());
            let before = (round == 2).then(|| self.running().render());
            let r = self.configure(&lines);
            failed = r.errors.iter().map(|e| lines[e.0].clone()).collect();
            settled = r.errors.is_empty() && before.is_some_and(|b| self.running().render() == b);
            // In the last round there is no further chance to get it right.
            problems = r.errors.into_iter().map(|(n, e)| format!("'{}': {e}", lines[n].line)).collect();
        }
        let mut left = difference(&issued, false);
        if settled {
            // Such as a mask in place of a length: what goes and what comes are the same, only
            // written in another way.
            let new = new();
            let count = |l: &ConfigLine, comes| left.iter().filter(|o| o.path == l.path && new.contains(o) == comes).count();
            let odd: Vec<ConfigLine> = left.iter().filter(|l| count(l, true) != count(l, false)).cloned().collect();
            left = odd;
        }
        if left.is_empty() {
            return vec![];
        }
        problems.extend(left.iter().map(|l| format!("left over: {}", l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" / "))));
        problems
    }

    /// As one module has it now. `order` is held.
    fn config_of(&self, i: usize) -> String {
        let (live, last) = {
            let st = lock(&self.slots[i].state);
            (st.live.clone(), st.config.clone())
        };
        // Of one that is down, what it will be started with.
        let now = live.and_then(|l| match &l.remote {
            // Ending without an answer is no empty configuration.
            Some(r) => r.config(),
            None => l.ctx.guard(|| l.instance.running_config()).ok(),
        });
        now.unwrap_or(last)
    }

    /// What each module has written.
    pub fn parts(&self) -> Vec<(&'static str, String)> {
        self.slots.iter().enumerate().map(|(i, s)| (s.module.name(), self.config_of(i))).collect()
    }

    /// The configuration of one module, or of all.
    pub fn running_of(&self, name: Option<&str>) -> Tree {
        let t = self.whole(name);
        let Some(d) = &*lock(&self.debug) else { return t };
        let mut t = t.without(|l| l.starts_with("debug "));
        for (_, l) in d.configured.iter().filter(|(i, _)| name.is_none_or(|n| n == self.slots[*i].module.name())) {
            t.add(&ConfigLine { path: Arc::new([]), line: l.clone() });
        }
        t
    }

    fn whole(&self, name: Option<&str>) -> Tree {
        // Not while a module starts and has only a part of it.
        let _o = lock(&self.order);
        self.tree_of(name)
    }

    /// The same; `order` is held.
    fn tree_of(&self, name: Option<&str>) -> Tree {
        let mut t = Tree::default();
        for (i, s) in self.slots.iter().enumerate().filter(|s| name.is_none_or(|n| n == s.1.module.name())) {
            t.merge(&self.config_of(i));
            let pending = lock(&s.state).pending.clone();
            pending.iter().filter(|p| !p.known).for_each(|p| t.add(&p.line));
        }
        t
    }
    pub fn running(&self) -> Tree {
        self.running_of(None)
    }

    /// The same with those that could not be asked for their part, and whether that is
    /// missing here. The others are down for less than `wait`; what they had is there.
    pub(crate) fn running_whole(&self, wait: Duration) -> (Tree, Vec<(&'static str, bool)>) {
        let t = self.running();
        let absent = self.slots.iter().filter_map(|s| {
            let mut st = lock(&s.state);
            let up = st.live.as_ref().is_some_and(|l| l.remote.as_ref().is_none_or(|r| !r.has_ended()));
            if st.idle || up && !st.unasked {
                return None;
            }
            let long = !up && st.down_since.get_or_insert_with(Instant::now).elapsed() >= wait;
            (st.unasked || !long).then_some((s.module.name(), st.unasked))
        }).collect();
        (t, absent)
    }

    /// Execute an operational command in the modules that know it; `owners` are
    /// asked first, all if they are none or do not know it after all.
    pub fn command(&self, line: &str, owners: &[usize], out: &mut dyn Write) -> Result<(), CmdError> {
        if line == "show logging" {
            self.collect_log();
        }
        if let Some(r) = crate::lists::show(line, || self.running()) {
            return Ok(out.write_all(r?.as_bytes())?);
        }
        // Everybody has some to tell.
        let owners = if line == "show debugging" { &[] } else { owners };
        if let Some(add) = crate::lists::link_params(line, || self.running()) {
            let mut answer = vec![];
            let r = self.ask(line, owners, &mut answer);
            out.write_all(add(&String::from_utf8_lossy(&answer)).as_bytes())?;
            return r;
        }
        self.ask(line, owners, out)
    }

    fn ask(&self, line: &str, owners: &[usize], out: &mut dyn Write) -> Result<(), CmdError> {
        let mut result = Err(CmdError::Unknown);
        // Of the owners, one that has no process and no words of its own for it.
        let mut without = None;
        for round in 0..2 {
            for (i, s) in self.slots.iter().enumerate() {
                if owners.contains(&i) != (round == 0) {
                    continue;
                }
                let live = lock(&s.state).live.clone();
                let Some(l) = live else {
                    if self.idle(i) {
                        match s.module.idle_command(line) {
                            Err(CmdError::Unknown) => without = without.or((round == 0).then(|| s.module.name())),
                            _ if result == Ok(()) => {}
                            r => result = r.and_then(|t| Ok(out.write_all(t.as_bytes())?)),
                        }
                    } else if round == 0 {
                        result = Err(CmdError::Failed(format!("{} is not running", s.module.name())));
                    }
                    continue;
                };
                // A crash here does not touch the module's threads, so it goes on.
                let mut out = Watched(out, false);
                let mut r = l.ctx.guard(|| l.instance.command(line, &mut out));
                let died = l.remote.as_ref().is_some_and(|r| r.has_ended()) && !matches!(r, Ok(Ok(())));
                if let Some(l) = (died && !out.1).then(|| self.replaced(i, &l)).flatten() {
                    r = l.ctx.guard(|| l.instance.command(line, &mut out));
                }
                match r {
                    Ok(Err(CmdError::Unknown)) => {}
                    Ok(r) => result = if result == Ok(()) { result } else { r },
                    Err(e) => result = Err(CmdError::Failed(format!("{}: internal error: {e}", s.module.name()))),
                }
            }
            if result != Err(CmdError::Unknown) {
                break;
            }
        }
        match without {
            // For programs, as FRR's daemons have it.
            Some(_) if result == Err(CmdError::Unknown) && line.ends_with(" json") => Ok(out.write_all(b"{}\n")?),
            Some(name) if result == Err(CmdError::Unknown) => Err(CmdError::Failed(format!("{name} is not configured"))),
            _ => result,
        }
    }

    // ---- files ----

    /// Load the configuration at start.
    fn load_startup(&self) -> Result<(Option<String>, usize), String> {
        let p = &self.opt.config;
        let text = match std::fs::read_to_string(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!("{} does not exist; starting without configuration", p.display());
                return Ok((None, 0));
            }
            r => r.map_err(|e| format!("{}: {e}", p.display()))?,
        };
        let (lines, at, skipped) = capabilities::numbered(&self.grammar, &text);
        if !skipped.is_empty() {
            warn!("{}: {skipped}", p.display());
        }
        let errors = self.configure(&lines).errors;
        for (n, e) in errors.iter().take(100) {
            error!("{} line {}: {e}", p.display(), at[*n]);
        }
        if errors.len() > 100 {
            error!("{}: {} more errors", p.display(), errors.len() - 100);
        }
        for hint in capabilities::returned(&self.grammar, p) {
            warn!("{hint}");
        }
        Ok((Some(text), errors.len() + skipped.count()))
    }

    fn history(&self) -> PathBuf {
        self.opt.state_dir.join("history")
    }

    /// Numbers of archived configurations, oldest first.
    pub fn archived(&self) -> Vec<(u64, std::time::SystemTime)> {
        let mut v: Vec<_> = std::fs::read_dir(self.history())
            .into_iter()
            .flatten()
            .flatten()
            .filter_map(|e| Some((e.file_name().to_str()?.strip_suffix(".conf")?.parse().ok()?, e.metadata().ok()?.modified().ok()?)))
            .collect();
        v.sort_unstable();
        v
    }
    pub fn archived_text(&self, n: u64) -> Result<String, String> {
        std::fs::read_to_string(self.history().join(format!("{n}.conf"))).map_err(|_| format!("no configuration {n}"))
    }
    /// Keep a configuration for `rollback`. The same one twice in a row is kept once.
    pub fn archive(&self, text: &str) {
        self.archive_as(text, None);
    }
    /// `go_on`: an entry that this one replaces, if it is still the last. Returns its number.
    pub(crate) fn archive_as(&self, text: &str, go_on: Option<u64>) -> Option<u64> {
        let old = self.archived();
        let last = old.last().map_or(0, |l| l.0);
        if last > 0 && self.archived_text(last).is_ok_and(|t| t == text) {
            return Some(last);
        }
        let n = go_on.filter(|n| *n == last).unwrap_or(last + 1);
        let r = std::fs::create_dir_all(self.history()).and_then(|_| save(&self.history().join(format!("{n}.conf")), text));
        if let Err(e) = r {
            warn!("cannot archive the configuration: {e}");
            return None;
        }
        for (n, _) in old.iter().rev().skip(19) {
            let _ = std::fs::remove_file(self.history().join(format!("{n}.conf")));
        }
        Some(n)
    }
}

/// Whether a statement begins a section that has something in it: a module may only know that.
fn opens(lines: &[ConfigLine], n: usize) -> bool {
    lines.get(n + 1).is_some_and(|l| l.path.last().is_some_and(|p| *p.1 == *lines[n].line))
}

/// Notes whether anything has been written.
struct Watched<'a>(&'a mut dyn Write, bool);
impl Write for Watched<'_> {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.1 |= !b.is_empty();
        self.0.write(b)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        self.0.flush()
    }
}

/// Whether this is a statement about something else that needs a module, by a word in it.
fn mentions(l: &ConfigLine, word: &str) -> bool {
    // By itself it is what opens the section of the module.
    let first = usize::from(l.path.is_empty());
    l.line.contains(word) && !l.line.starts_with("no ") && !l.line.starts_with("debug ") && l.line.split(' ').skip(first).any(|w| w == word)
}

/// Whether `no W` in the place of `l` takes a statement along, as itself or as part of a section.
fn goes_with(kept: &ConfigLine, l: &ConfigLine, w: &[&str]) -> bool {
    let d = l.path.len();
    let at = kept.path.get(d).map_or(&*kept.line, |p| &*p.1);
    kept.path.len() >= d && kept.path[..d] == l.path[..] && at.split(' ').zip(w).filter(|(a, b)| a == *b).count() == w.len()
}

pub fn delay(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        n => Duration::from_secs(1 << (n - 2).min(6)).min(Duration::from_secs(60)),
    }
}

/// Replace a file so that at any time the old or the new one is complete.
/// Readable by root only: there are passwords in it.
pub(crate) fn save(p: &Path, text: &str) -> std::io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    if let Some(d) = p.parent() {
        std::fs::create_dir_all(d)?;
    }
    let mut tmp = p.as_os_str().to_owned();
    tmp.push(".new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&tmp)?;
    f.write_all(text.as_bytes())?;
    f.sync_all()?;
    std::fs::rename(&tmp, p)
}

/// Tell systemd, if it is there.
pub fn notify(state: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(p) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let p = p.as_encoded_bytes();
    let addr = match p.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(std::str::from_utf8(p).unwrap_or("")),
    };
    if let (Ok(a), Ok(s)) = (addr, UnixDatagram::unbound()) {
        let _ = s.send_to_addr(state.as_bytes(), &a);
    }
}
