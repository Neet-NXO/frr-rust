//! Starts the modules, feeds them, and restarts those that fail.

use crate::grammar::Grammar;
use crate::tree::{self, Tree};
use module_api::*;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::mpsc::{channel, Receiver, RecvTimeoutError, Sender};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

/// How long the RIB keeps the routes of a module that restarts.
const HOLD: Duration = Duration::from_secs(300);
/// How long a module may take to stop.
const STOP: Duration = Duration::from_secs(10);
/// How long a module may take over a configuration before it counts as hung.
const CONFIGURE: Duration = Duration::from_secs(300);
/// A module that ran for this long starts anew with short restart delays.
const STABLE: Duration = Duration::from_secs(300);
const TICK: Duration = Duration::from_secs(10);
/// The module that all after it depend on.
const RIB: &str = "zebra";

pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Clone)]
struct Live {
    ctx: Context,
    instance: Arc<dyn Instance>,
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
    /// Statements that nobody else knew while this module was down. They may be its own.
    pending: Vec<ConfigLine>,
}

struct Slot {
    module: Box<dyn Module>,
    state: Mutex<State>,
}

enum Event {
    Failed(Failure),
    Restart(usize, Sender<Result<(), String>>),
    Wake,
    Stop,
}

pub struct Options {
    pub config: PathBuf,
    pub state_dir: PathBuf,
}

/// The outcome of configuration statements.
#[derive(Debug, Default)]
pub struct Report {
    /// Index of the statement and what is wrong with it.
    pub errors: Vec<(usize, String)>,
}

pub struct Host {
    pub opt: Options,
    slots: Vec<Slot>,
    services: Services,
    pub grammar: Grammar,
    /// Held while the configuration changes and while modules start and stop.
    order: Mutex<()>,
    tx: Mutex<Sender<Event>>,
    /// `commit confirmed`: when to go back, and to what.
    confirm: Mutex<Option<(Instant, String)>>,
}

pub struct ModuleInfo {
    pub name: &'static str,
    pub up: Option<Duration>,
    pub restarts: u32,
    pub last_failure: Option<String>,
}

impl Host {
    /// The first modules start first; the RIB must come before its users.
    pub fn start(modules: Vec<Box<dyn Module>>, opt: Options) -> Result<(Arc<Host>, std::thread::JoinHandle<()>), String> {
        std::fs::create_dir_all(&opt.state_dir).map_err(|e| format!("{}: {e}", opt.state_dir.display()))?;
        let mut grammar = Grammar::default();
        for (i, m) in modules.iter().enumerate() {
            for c in m.commands() {
                if let Err(e) = grammar.add(i, c) {
                    warn!("{}: {e}", m.name());
                }
            }
        }
        for c in crate::session::COMMANDS.iter().chain(crate::session::SECTIONS).chain(filter::COMMANDS) {
            grammar.add(usize::MAX, c)?;
        }
        let (tx, rx) = channel();
        let host = Arc::new(Host {
            opt,
            slots: modules.into_iter().map(|module| Slot { module, state: Mutex::default() }).collect(),
            services: Services::default(),
            grammar,
            order: Mutex::default(),
            tx: Mutex::new(tx),
            confirm: Mutex::default(),
        });
        {
            let _o = lock(&host.order);
            for i in 0..host.slots.len() {
                if let Err(e) = host.launch(i, false) {
                    if host.slots[i].module.name() == RIB {
                        return Err(format!("{RIB}: {e}"));
                    }
                }
            }
        }
        let h = host.clone();
        let t = std::thread::Builder::new().name("supervisor".into()).spawn(move || h.supervise(rx)).map_err(|e| e.to_string())?;
        Ok((host, t))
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
                st.retry_at = Some(Instant::now() + delay(st.failures));
            }
        }
        r
    }

    fn try_launch(&self, i: usize, restarted: bool) -> Result<(), String> {
        let slot = &self.slots[i];
        let name = slot.module.name();
        let rib_down = |s: &Slot| s.module.name() == RIB && lock(&s.state).live.is_none();
        if self.slots[..i].iter().any(rib_down) {
            return Err(format!("{RIB} is not running"));
        }
        let (generation, config, pending) = {
            let mut st = lock(&slot.state);
            st.generation += 1;
            (st.generation, st.config.clone(), st.pending.clone())
        };
        let tx = Mutex::new(lock(&self.tx).clone());
        let ctx = Context::new(Setup {
            module: name,
            generation,
            restarted,
            state_dir: self.opt.state_dir.clone(),
            services: self.services.clone(),
            on_failure: Box::new(move |f| {
                let _ = lock(&tx).send(Event::Failed(f));
            }),
        });
        let instance = ctx.guard(|| slot.module.start(ctx.clone())).unwrap_or_else(|e| Err(format!("panic: {e}")))?;
        let live = Live { ctx, instance };
        {
            let mut st = lock(&slot.state);
            st.live = Some(live.clone());
            st.started = Some(Instant::now());
        }
        if !config.is_empty() || !pending.is_empty() {
            let (mut lines, _) = tree::numbered(&config);
            let own = lines.len();
            lines.extend(pending);
            // Not tried again if they are what makes it crash.
            lock(&slot.state).pending.clear();
            for (n, r) in self.feed(i, &live, &lines)?.into_iter().enumerate().take(lines.len()) {
                match r {
                    Err(CmdError::Unknown) if n >= own => {}
                    Err(e) => warn!("{name}: '{}' after the restart: {e}", lines[n].line),
                    Ok(()) => {}
                }
            }
        }
        Ok(())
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
        let name = self.slots[i].module.name();
        let (tx, rx) = channel();
        let (l, v) = (live.clone(), lines.to_vec());
        // On its own thread, so that a module that hangs does not take the host along.
        std::thread::Builder::new()
            .name(format!("{name}-conf"))
            .spawn(move || {
                let r = l.ctx.guard(|| {
                    let r = l.instance.configure(&v);
                    (r, l.instance.running_config())
                });
                let _ = tx.send(r);
            })
            .map_err(|e| e.to_string())?;
        let end = Instant::now() + CONFIGURE;
        let r = loop {
            match rx.recv_timeout(Duration::from_millis(200)) {
                Ok(r) => break r.map_err(|e| format!("panic: {e}")),
                Err(RecvTimeoutError::Disconnected) => break Err("thread lost".into()),
                Err(RecvTimeoutError::Timeout) if live.ctx.has_failed() => break Err("it failed".into()),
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
                lock(&self.slots[i].state).config = config;
                Ok(r)
            }
            Err(e) => {
                live.ctx.fail(e.clone());
                Err(e)
            }
        }
    }

    // ---- supervision ----

    fn supervise(&self, rx: Receiver<Event>) {
        loop {
            let confirm = lock(&self.confirm).as_ref().map(|c| c.0);
            let next = self.slots.iter().filter_map(|s| lock(&s.state).retry_at).chain(confirm).min();
            let wait = next.map_or(TICK, |t| t.saturating_duration_since(Instant::now()).min(TICK));
            match rx.recv_timeout(wait) {
                Ok(Event::Stop) | Err(RecvTimeoutError::Disconnected) => break,
                Ok(Event::Failed(f)) => self.failed(f),
                Ok(Event::Restart(i, reply)) => {
                    let _ = reply.send(self.restart(i, Duration::ZERO));
                }
                Ok(Event::Wake) | Err(RecvTimeoutError::Timeout) => {}
            }
            self.retry();
            self.refresh();
            self.unconfirmed();
            notify("WATCHDOG=1");
        }
        let _o = lock(&self.order);
        for i in (0..self.slots.len()).rev() {
            self.halt(i, Stop::Shutdown);
        }
    }

    fn failed(&self, f: Failure) {
        let Some(i) = self.slots.iter().position(|s| s.module.name() == f.module) else { return };
        let wait = {
            let mut st = lock(&self.slots[i].state);
            if st.generation != f.generation {
                return;
            }
            if st.started.is_some_and(|t| t.elapsed() > STABLE) {
                st.failures = 0;
            }
            st.failures += 1;
            st.last_failure = Some(f.reason.clone());
            delay(st.failures)
        };
        error!("{} failed: {}; restarting it in {} s", f.module, f.reason, wait.as_secs());
        let _ = self.restart(i, wait);
    }

    /// Restart a module; with the RIB, all that use it.
    fn restart(&self, i: usize, wait: Duration) -> Result<(), String> {
        let _o = lock(&self.order);
        let all = self.slots[i].module.name() == RIB;
        let set: Vec<usize> = if all { (i..self.slots.len()).collect() } else { vec![i] };
        for &i in set.iter().rev() {
            self.halt(i, Stop::Restart);
            lock(&self.slots[i].state).restarts += 1;
        }
        if !wait.is_zero() {
            for &i in &set {
                lock(&self.slots[i].state).retry_at = Some(Instant::now() + wait);
            }
            return Ok(());
        }
        set.iter().fold(Ok(()), |r, &i| r.and(self.launch(i, true)))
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
        let due = lock(&self.confirm).take_if(|c| c.0 <= Instant::now());
        if let Some((_, old)) = due {
            warn!("the last commit was not confirmed; going back");
            for e in self.replace(&old) {
                warn!("{e}");
            }
        }
    }

    pub fn set_confirm(&self, c: Option<(Duration, String)>) -> bool {
        let new = c.map(|(d, s)| (Instant::now() + d, s));
        let old = std::mem::replace(&mut *lock(&self.confirm), new);
        // To look at the time again.
        let _ = lock(&self.tx).send(Event::Wake);
        old.is_some()
    }

    // ---- for the command line ----

    pub fn restart_module(&self, name: &str) -> Result<(), String> {
        let i = self.slots.iter().position(|s| s.module.name() == name).ok_or(format!("no module {name}"))?;
        let (tx, rx) = channel();
        lock(&self.tx).send(Event::Restart(i, tx)).map_err(|_| "shutting down")?;
        rx.recv().unwrap_or_else(|_| Err("shutting down".into()))
    }

    pub fn hostname(&self) -> String {
        let i = self.slots.iter().position(|s| s.module.name() == "core");
        let conf = i.and_then(|i| lock(&self.slots[i].state).config.lines().find_map(|l| l.strip_prefix("hostname ").map(str::to_string)));
        conf.or_else(|| Some(std::fs::read_to_string("/proc/sys/kernel/hostname").ok()?.trim().to_string())).unwrap_or_else(|| "frr".into())
    }

    pub fn stop(&self) {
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
                    restarts: st.restarts,
                    last_failure: st.last_failure.clone(),
                }
            })
            .collect()
    }

    /// Apply statements. One that no module knows in its section is tried in the
    /// enclosing ones, because `exit` may be left out.
    pub fn configure(&self, lines: &[ConfigLine]) -> Report {
        let _o = lock(&self.order);
        let mut errors: Vec<(usize, String)> = vec![];
        let mut todo: Vec<(usize, ConfigLine)> = lines.iter().cloned().enumerate().collect();
        while !todo.is_empty() {
            let batch: Vec<ConfigLine> = todo.iter().map(|t| t.1.clone()).collect();
            let mut known = vec![false; batch.len()];
            for (i, s) in self.slots.iter().enumerate() {
                let live = lock(&s.state).live.clone();
                let Some(live) = live else { continue };
                match self.feed(i, &live, &batch) {
                    Ok(r) => {
                        for (n, r) in r.into_iter().enumerate().take(batch.len()) {
                            known[n] |= r != Err(CmdError::Unknown);
                            if let Err(CmdError::Failed(e)) = r {
                                errors.push((todo[n].0, e));
                            }
                        }
                    }
                    Err(e) => {
                        // Which statements it knew cannot be told any more.
                        known.fill(true);
                        errors.push((todo[0].0, format!("{}: {e}; it restarts with its previous configuration", s.module.name())));
                    }
                }
            }
            todo = todo.into_iter().zip(known).filter(|t| !t.1).map(|t| t.0).collect();
            todo.retain_mut(|(n, l)| {
                if l.path.is_empty() {
                    // Perhaps a module that is down knows it.
                    let mut down = vec![];
                    for s in &self.slots {
                        let mut st = lock(&s.state);
                        if st.live.is_none() {
                            st.pending.push(lines[*n].clone());
                            down.push(s.module.name());
                        }
                    }
                    let hint = if down.is_empty() { String::new() } else { format!(" (kept for {}, which is not running)", down.join(", ")) };
                    errors.push((*n, format!("Unknown command: {}{hint}", lines[*n].line)));
                    return false;
                }
                l.path = l.path[..l.path.len() - 1].into();
                true
            });
        }
        // Several modules can have the same complaint.
        errors.sort();
        errors.dedup();
        Report { errors }
    }

    /// Make this the configuration. Returns what could not be done.
    pub fn replace(&self, text: &str) -> Vec<String> {
        let new = Tree::parse(text);
        let mut problems = vec![];
        for round in 0..3 {
            let lines = self.running().diff(&new, round == 0);
            if lines.is_empty() {
                return vec![];
            }
            let r = self.configure(&lines);
            // In the last round there is no further chance to get it right.
            problems = r.errors.into_iter().map(|(n, e)| format!("'{}': {e}", lines[n].line)).collect();
        }
        let left = self.running().diff(&new, false);
        if left.is_empty() {
            return vec![];
        }
        problems.extend(left.iter().map(|l| format!("left over: {}", l.path.iter().map(|p| &*p.1).chain([l.line.as_str()]).collect::<Vec<_>>().join(" / "))));
        problems
    }

    /// The configuration of one module, or of all.
    pub fn running_of(&self, name: Option<&str>) -> Tree {
        // Not while a module starts and has only a part of it.
        let _o = lock(&self.order);
        let mut t = Tree::default();
        for s in self.slots.iter().filter(|s| name.is_none_or(|n| n == s.module.name())) {
            let (live, last, pending) = {
                let st = lock(&s.state);
                (st.live.clone(), st.config.clone(), st.pending.clone())
            };
            // Of one that is down, what it will be started with.
            let c = live.and_then(|l| l.ctx.guard(|| l.instance.running_config()).ok()).unwrap_or(last);
            t.merge(&c);
            pending.iter().filter(|l| !l.line.starts_with("no ")).for_each(|l| t.add(l));
        }
        t
    }
    pub fn running(&self) -> Tree {
        self.running_of(None)
    }

    /// Execute an operational command in the modules that know it; `owners` are
    /// asked first, all if they are none or do not know it after all.
    pub fn command(&self, line: &str, owners: &[usize], out: &mut dyn Write) -> Result<(), CmdError> {
        let mut result = Err(CmdError::Unknown);
        for round in 0..2 {
            for (i, s) in self.slots.iter().enumerate() {
                if owners.contains(&i) != (round == 0) {
                    continue;
                }
                let live = lock(&s.state).live.clone();
                let Some(l) = live else {
                    if round == 0 {
                        result = Err(CmdError::Failed(format!("{} is not running", s.module.name())));
                    }
                    continue;
                };
                // A crash here does not touch the module's threads, so it goes on.
                match l.ctx.guard(|| l.instance.command(line, out)) {
                    Ok(Err(CmdError::Unknown)) => {}
                    Ok(r) => result = if result == Ok(()) { result } else { r },
                    Err(e) => result = Err(CmdError::Failed(format!("{}: internal error: {e}", s.module.name()))),
                }
            }
            if result != Err(CmdError::Unknown) {
                break;
            }
        }
        result
    }

    // ---- files ----

    /// Load the configuration at start.
    pub fn load_startup(&self) -> Result<(), String> {
        let p = &self.opt.config;
        let text = match std::fs::read_to_string(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                warn!("{} does not exist; starting without configuration", p.display());
                return Ok(());
            }
            r => r.map_err(|e| format!("{}: {e}", p.display()))?,
        };
        let (lines, at) = tree::numbered(&text);
        let errors = self.configure(&lines).errors;
        for (n, e) in errors.iter().take(100) {
            error!("{} line {}: {e}", p.display(), at[*n]);
        }
        if errors.len() > 100 {
            error!("{}: {} more errors", p.display(), errors.len() - 100);
        }
        Ok(())
    }

    /// Save the running configuration.
    pub fn write(&self) -> Result<String, String> {
        let p = &self.opt.config;
        let text = self.running().render();
        // In case something was not understood when the old file was read.
        let mut old = p.as_os_str().to_owned();
        old.push(".sav");
        let _ = std::fs::remove_file(&old);
        let _ = std::fs::hard_link(p, &old);
        save(p, &text).map_err(|e| format!("{}: {e}", p.display()))?;
        self.archive(&text);
        Ok(format!("Configuration saved to {}\n", p.display()))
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
        let old = self.archived();
        let last = old.last().map_or(0, |l| l.0);
        if last > 0 && self.archived_text(last).is_ok_and(|t| t == text) {
            return;
        }
        let r = std::fs::create_dir_all(self.history()).and_then(|_| save(&self.history().join(format!("{}.conf", last + 1)), text));
        if let Err(e) = r {
            warn!("cannot archive the configuration: {e}");
        }
        for (n, _) in old.iter().rev().skip(19) {
            let _ = std::fs::remove_file(self.history().join(format!("{n}.conf")));
        }
    }
}

fn delay(failures: u32) -> Duration {
    match failures {
        0 | 1 => Duration::ZERO,
        n => Duration::from_secs(1 << (n - 2).min(6)).min(Duration::from_secs(60)),
    }
}

/// Replace a file so that at any time the old or the new one is complete.
/// Readable by root only: there are passwords in it.
fn save(p: &Path, text: &str) -> std::io::Result<()> {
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
