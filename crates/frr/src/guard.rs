//! The main process. It starts the others, starts those again that end, and does
//! nothing else, so that there is little in it that could fail.
//!
//! It also owns all listening sockets. While a process restarts, connections to
//! it wait instead of being refused.

use crate::code::{self, Codes};
use crate::host::{delay, notify};
use crate::server;
use crate::upgrade::{self, Report, State, Status};
use module_api::{error, info, warn};
use rustix::io::FdFlags;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{CString, OsString};
use std::fs::File;
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::fd::{AsFd, AsRawFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::{UnixListener, UnixStream};
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::time::{Duration, Instant};
use sys::signal::Kind as Signal;

pub use process::run::*;

/// In the run directory: the optional modules that are to run, one in a line. It stays
/// when the management restarts.
pub const WANTED: &str = "modules";
/// The process with the configuration and the command line.
pub const MGMT: &str = "mgmt";
/// Name of the socket of the main process, see [`crate::upgrade`].
pub const CONTROL: &str = "main";
/// In the run directory: what the main process tells the program that it becomes.
const STATE: &str = "main.state";
/// Set for that program: `on` and the descriptor of the one that it was; if that has failed
/// and this is the old one again, `back` and why; and `check` for one that only looks
/// whether it could.
const BECOME: &str = "FRR_MAIN";
/// Started first and stopped last.
pub const RIB_OWNER: &str = "zebra";

/// How long processes may take to end before they are killed.
const STOP: Duration = Duration::from_secs(12);
/// A process that ran for this long starts anew with short restart delays.
const STABLE: Duration = Duration::from_secs(300);
/// How long to wait for the remains of a previous run.
const LOCK: Duration = Duration::from_secs(30);
const TICK: Duration = Duration::from_secs(30);
/// How long a new program may take to say whether it could go on here.
const CHECK: Duration = Duration::from_secs(30);
/// For how long the management may say nothing during an upgrade: longer than any of the
/// things that it waits for.
const SILENCE: Duration = Duration::from_secs(400);
/// How often the management may fail during an upgrade.
const TRIES: u32 = 3;

struct Proc {
    name: String,
    /// It is to run. Once it is not, it is ended by the time in `end_by`.
    wanted: bool,
    end_by: Option<Instant>,
    sockets: Vec<(String, OwnedFd)>,
    pid: Option<i32>,
    /// What it was started from.
    program: Program,
    /// To be replaced even if that is the same as now.
    stale: bool,
    /// One that is to take its place.
    successor: Option<i32>,
    started: Instant,
    failures: u32,
    restarted: bool,
    start_at: Option<Instant>,
}

/// Which code a process runs.
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(default)]
struct Program {
    version: String,
    /// See [`crate::code`].
    code: String,
}

/// What the main process keeps when it becomes another program, with the numbers of the
/// descriptors that it leaves open. The other one can be older, too: only add to this, and
/// nothing that the older one must not ignore.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Saved {
    locks: Vec<RawFd>,
    control: RawFd,
    procs: Vec<SavedProc>,
    report: Report,
    reload: bool,
}

/// Times in milliseconds from now.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct SavedProc {
    name: String,
    wanted: bool,
    end_in: Option<u64>,
    sockets: Vec<(String, RawFd)>,
    pid: Option<i32>,
    program: Program,
    stale: bool,
    ran: u64,
    failures: u32,
    restarted: bool,
    start_in: Option<u64>,
}

/// All that the main process has.
struct Work {
    /// Kept for the whole run.
    locks: [OwnedFd; 2],
    control: UnixListener,
    procs: Vec<Proc>,
    /// The last upgrade, or the one that is under way.
    report: Option<Report>,
    /// To go back to if the upgrade fails.
    previous: Option<OwnedFd>,
    check: Option<Check>,
    /// When the management has last said something about the upgrade.
    heard: Instant,
    /// The management is to read the configuration file.
    reload: bool,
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
    /// Of this program.
    pub codes: Codes,
}

/// Two locks, both to be kept for the whole run. `main` is only held by the main
/// process, so another one that works is noticed at once. `lock` is held by all
/// processes of a run: a new one must not start while old ones are still cleaning
/// up, for example after the main process was killed. Those may even still answer on
/// the command line's socket, so an answer there tells nothing before that.
fn claim(dir: &Path) -> Result<[File; 2], String> {
    std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    // A child has the first one for a moment while it starts.
    Ok([claim_one(&dir.join("main.lock"), Duration::from_secs(1), false)?, claim_one(&dir.join("lock"), LOCK, true)?])
}

fn claim_one(p: &Path, wait: Duration, tell: bool) -> Result<File, String> {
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

/// A program that is asked whether it could go on here.
struct Check {
    program: File,
    pid: i32,
    says: io::PipeReader,
    by: Instant,
}

fn at(ms: Option<u64>) -> Option<Instant> {
    ms.map(|m| Instant::now() + Duration::from_millis(m))
}

fn until(t: Option<Instant>) -> Option<u64> {
    t.map(|t| t.saturating_duration_since(Instant::now()).as_millis() as u64)
}

impl Guard {
    /// Returns when all processes have ended after SIGTERM.
    pub fn run(self) -> Result<(), String> {
        let how = std::env::var(BECOME).unwrap_or_default();
        // It can have been started as a number.
        let _ = rustix::thread::set_name(c"frr");
        let mut w = match how.split_once(' ') {
            _ if how == "check" => return self.saved().map(|_| println!("{}", self.version())),
            Some(("on", fd)) => self.go_on(fd.parse().ok())?,
            Some(("back", why)) => self.resume(&mut vec![], Err(why))?,
            _ => self.begin()?,
        };
        let _ = std::fs::remove_file(self.run_dir.join(STATE));
        self.supervise(&mut w);
        info!("stopping");
        notify("STOPPING=1");
        self.stop(&mut w);
        let _ = std::fs::remove_file(&self.vtysh);
        for n in w.procs.iter().flat_map(|p| p.sockets.iter().map(|s| s.0.as_str())).chain([CONTROL]) {
            let _ = std::fs::remove_file(self.socket(n));
        }
        Ok(())
    }

    fn version(&self) -> String {
        code::version(self.codes)
    }

    fn socket(&self, name: &str) -> PathBuf {
        self.run_dir.join(format!("{name}.sock"))
    }

    /// The processes with the sockets that each of them listens on. `have` gives those that
    /// there are already, by their names.
    fn processes(&self, mut have: impl FnMut(&str) -> Option<OwnedFd>) -> Result<Vec<Proc>, String> {
        let mut procs = vec![];
        for name in [MGMT.to_string()].iter().chain(&self.modules) {
            let mut sockets: Vec<(String, OwnedFd)> = vec![];
            if name == MGMT {
                for (s, p, users) in [("vtysh", self.vtysh.clone(), true), (MGMT, self.socket(MGMT), false)] {
                    sockets.push((s.into(), have(s).map_or_else(|| server::bind(&p, users).map(OwnedFd::from), Ok)?));
                }
            }
            for (_, s, l) in self.sockets.iter().filter(|s| s.0 == name) {
                let make = || {
                    Ok::<OwnedFd, String>(match l {
                        Listen::Tcp(a) => TcpListener::bind(a).map_err(|e| format!("{a}: {e}"))?.into(),
                        Listen::Users => server::bind(&self.socket(s), true)?.into(),
                    })
                };
                sockets.push((s.clone(), have(s).map_or_else(make, Ok)?));
            }
            for (s, _) in self.services.iter().filter(|s| s.1 == *name) {
                sockets.push((s.clone(), have(s).map_or_else(|| server::bind(&self.socket(s), false).map(OwnedFd::from), Ok)?));
            }
            procs.push(Proc::new(name, sockets, !self.optional.contains(name)));
        }
        Ok(procs)
    }

    fn begin(&self) -> Result<Work, String> {
        let locks = claim(&self.run_dir)?.map(OwnedFd::from);
        // One with another directory.
        if UnixStream::connect(&self.vtysh).is_ok() {
            return Err(format!("another instance answers on {}", self.vtysh.display()));
        }
        // From an earlier run, not from an earlier management process of this one.
        for f in [crate::host::SNAPSHOT, crate::host::CONFIRM, WANTED, crate::saving::RECORD, crate::saving::MARK, STATE] {
            let _ = std::fs::remove_file(self.run_dir.join(f));
        }
        let procs = self.processes(|_| None)?;
        let control = server::bind(&self.socket(CONTROL), false)?;
        Ok(Work { locks, control, procs, report: None, previous: None, check: None, heard: Instant::now(), reload: false })
    }

    // ---- becoming another program ----

    /// What the program has left behind that this process was before.
    fn saved(&self) -> Result<Saved, String> {
        let p = self.run_dir.join(STATE);
        let t = std::fs::read(&p).map_err(|e| format!("{}: {e}", p.display()))?;
        serde_json::from_slice(&t).map_err(|e| format!("{}: {e}", p.display()))
    }

    /// Be the main process that has been another program until now: `previous`.
    fn go_on(&self, previous: Option<RawFd>) -> Result<Work, String> {
        let mut held = vec![];
        // First of all, so that the other one does not get it, nor any child.
        let previous = previous.and_then(|p| sys::inherited(p).ok());
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| self.resume(&mut held, Ok(previous.as_ref()))));
        r.unwrap_or(Err("panic".into())).or_else(|e| {
            // Then the other one still can. What it has written is there.
            error!("version {} cannot go on here: {e}", self.version());
            let p = previous.as_ref().ok_or(e.clone())?;
            let p = format!("/proc/self/fd/{}", p.as_raw_fd());
            Err(self.become_program(&p, &format!("back {e}"), &held.iter().map(AsFd::as_fd).collect::<Vec<_>>()))
        })
    }

    /// `held`: what the other program has left open, unchanged until all has worked. `from`:
    /// what the program was before, or, if that is this one, why the other one did not work.
    fn resume(&self, held: &mut Vec<OwnedFd>, from: Result<Option<&OwnedFd>, &str>) -> Result<Work, String> {
        let s = self.saved()?;
        let mut own = |fd: RawFd| {
            let e = |e: io::Error| format!("descriptor {fd}: {e}");
            held.push(sys::inherited(fd).map_err(e)?);
            held[held.len() - 1].try_clone().map_err(e)
        };
        let locks: Vec<OwnedFd> = s.locks.iter().map(|f| own(*f)).collect::<Result<_, _>>()?;
        let locks = locks.try_into().map_err(|_| "there are no locks")?;
        let control = own(s.control)?.into();
        let previous = from.unwrap_or_default().map(OwnedFd::try_clone).transpose().map_err(|e| e.to_string())?;
        let mut there: BTreeMap<String, OwnedFd> = BTreeMap::new();
        for (n, fd) in s.procs.iter().flat_map(|p| &p.sockets) {
            there.insert(n.clone(), own(*fd)?);
        }
        let mut procs = self.processes(|n| there.remove(n))?;
        for o in s.procs {
            let i = procs.iter().position(|p| p.name == o.name).unwrap_or_else(|| {
                // This program does not have it.
                procs.push(Proc::new(&o.name, vec![], false));
                procs.len() - 1
            });
            let p = &mut procs[i];
            let known = p.name == MGMT || self.modules.contains(&p.name);
            // In the other program it can have been one that only runs when needed.
            p.wanted = known && (o.wanted || !self.optional.contains(&p.name));
            (p.pid, p.program, p.failures, p.restarted) = (o.pid, o.program, o.failures, o.restarted);
            p.stale = o.stale && from.is_ok();
            // One that waits before it is tried again does not have to: this is another program.
            (p.end_by, p.start_at) = (at(o.end_in), (p.wanted && p.pid.is_none()).then(Instant::now));
            if p.name == MGMT {
                // What it has done before says nothing about this upgrade, see `watch`.
                p.failures = 0;
            }
            p.started = Instant::now().checked_sub(Duration::from_millis(o.ran)).unwrap_or_else(Instant::now);
            // This one has nothing that it could not get again.
            if !known || p.name == crate::app::NORTHBOUND && self.differs(p) {
                p.end();
            }
        }
        // Nobody listens on these any more.
        there.keys().for_each(|n| drop(std::fs::remove_file(self.socket(n))));
        let mut report = s.report;
        report.state = State::Running;
        match from {
            Ok(_) => report.to = self.version(),
            Err(why) => report.back = why.into(),
        }
        info!("going on as version {}", self.version());
        let mut w = Work { locks, control, procs, report: Some(report), previous, check: None, heard: Instant::now(), reload: s.reload };
        // The management replaces the others when it starts.
        let more = !self.plan(&w).is_empty();
        match w.procs.iter_mut().find(|p| p.name == MGMT) {
            Some(m) if more || self.differs(m) => m.end(),
            _ => self.finished(&mut w),
        }
        Ok(w)
    }

    /// Become another program, with all that this one has. Returns only if that is not
    /// possible, and why.
    fn become_other(&self, w: &Work, program: &impl AsRawFd, back: Option<&str>) -> String {
        let r = self.write(w).and_then(|()| {
            let me = File::open("/proc/self/exe").map_err(|e| e.to_string())?;
            let how = back.map_or_else(|| format!("on {}", me.as_raw_fd()), |why| format!("back {why}"));
            let sockets = w.procs.iter().flat_map(|p| p.sockets.iter().map(|s| s.1.as_fd()));
            let mut fds: Vec<BorrowedFd<'_>> = sockets.chain(w.locks.iter().map(AsFd::as_fd)).chain([w.control.as_fd()]).collect();
            fds.extend(back.is_none().then_some(me.as_fd()));
            Err(self.become_program(&format!("/proc/self/fd/{}", program.as_raw_fd()), &how, &fds))
        });
        let _ = std::fs::remove_file(self.run_dir.join(STATE));
        r.unwrap_or_else(|e: String| e)
    }

    fn become_program(&self, path: &str, how: &str, fds: &[BorrowedFd<'_>]) -> String {
        let text = |s: &std::ffi::OsStr| CString::new(s.as_encoded_bytes()).unwrap_or_default();
        let args: Vec<CString> = std::env::args_os().map(|a| text(&a)).collect();
        let all = std::env::vars_os().filter(|(k, _)| k != BECOME).chain([(BECOME.into(), how.into())]);
        let env: Vec<CString> = all.map(|(mut k, v)| {
            k.push("=");
            k.push(v);
            text(&k)
        }).collect();
        // Signals stay blocked, unlike with `Command`: one could come before the other program
        // is ready for it.
        if let Err(e) = leave_open(fds, true) {
            return e.to_string();
        }
        let Err(e) = nix::unistd::execve(&text(path.as_ref()), &args, &env);
        let _ = leave_open(fds, false);
        format!("cannot start it: {e}")
    }

    /// For another program.
    fn write(&self, w: &Work) -> Result<(), String> {
        let s = Saved {
            locks: w.locks.iter().map(|l| l.as_raw_fd()).collect(),
            control: w.control.as_raw_fd(),
            procs: w.procs.iter().map(|p| SavedProc {
                name: p.name.clone(),
                wanted: p.wanted,
                end_in: until(p.end_by),
                sockets: p.sockets.iter().map(|(n, s)| (n.clone(), s.as_raw_fd())).collect(),
                pid: p.pid,
                program: p.program.clone(),
                stale: p.stale,
                ran: p.started.elapsed().as_millis() as u64,
                failures: p.failures,
                restarted: p.restarted,
                start_in: until(p.start_at),
            }).collect(),
            report: w.report.clone().unwrap_or_default(),
            reload: w.reload,
        };
        let p = self.run_dir.join(STATE);
        let t = serde_json::to_string(&s).map_err(|e| e.to_string())?;
        crate::host::save(&p, &t).map_err(|e| format!("{}: {e}", p.display()))
    }

    // ---- upgrades ----

    /// The process runs another code than one that this program would start.
    fn differs(&self, p: &Proc) -> bool {
        p.stale || p.program.code.is_empty() || p.program.code != code::of(self.codes, &p.name)
    }

    /// Those that the management has to replace.
    fn plan(&self, w: &Work) -> Vec<String> {
        w.procs.iter().filter(|p| p.pid.is_some() && p.wanted && ![MGMT, crate::app::NORTHBOUND].contains(&&*p.name) && self.differs(p)).map(|p| p.name.clone()).collect()
    }

    fn status(&self, w: &Work) -> Status {
        let processes = w.procs.iter().filter_map(|p| Some(upgrade::Process { name: p.name.clone(), pid: p.pid?, version: p.program.version.clone(), code: p.program.code.clone() })).collect();
        Status { version: self.version(), code: code::of(self.codes, MGMT), upgrade: w.report.clone(), processes }
    }

    /// Somebody wants something on the socket of the main process. Only root can.
    fn serve(&self, w: &mut Work) {
        while let Ok((mut s, _)) = w.control.accept() {
            let mut one = || -> io::Result<()> {
                s.set_nonblocking(false)?;
                s.set_read_timeout(Some(Duration::from_secs(1)))?;
                s.set_write_timeout(Some(Duration::from_secs(1)))?;
                let mut l = String::new();
                BufReader::new((&s).take(1 << 16)).read_line(&mut l)?;
                let a = self.answer(w, l.trim_end()).unwrap_or_else(|e| format!("{}{e}", upgrade::ERROR));
                s.write_all(a.as_bytes())
            };
            if let Err(e) = one() {
                module_api::debug!("a request to the main process: {e}");
            }
        }
    }

    fn answer(&self, w: &mut Work, line: &str) -> Result<String, String> {
        let (word, rest) = line.split_once(' ').unwrap_or((line, ""));
        let state = w.report.as_ref().map(|r| r.state);
        match word {
            "status" => return serde_json::to_string(&self.status(w)).map_err(|e| e.to_string()),
            "upgrade" if matches!(state, Some(State::Checking | State::Running)) => return Err("an upgrade is under way".into()),
            "upgrade" => return self.check(w, rest),
            _ if state != Some(State::Running) => return Err("no upgrade is under way".into()),
            _ => {}
        }
        w.heard = Instant::now();
        let find = |w: &mut Work| w.procs.iter().position(|p| p.name == rest && p.pid.is_some() && p.wanted).ok_or(format!("{rest} does not run"));
        match word {
            "plan" => return Ok(self.plan(w).join(" ")),
            "successor" => {
                let i = find(w)?;
                w.procs[i].drop_successor();
                let pid = self.spawn(&w.procs[i], &w.locks[1], true).map_err(|e| e.to_string())?;
                w.procs[i].successor = Some(pid);
                return Ok(pid.to_string());
            }
            "drop" => {
                let i = find(w)?;
                w.procs[i].drop_successor();
            }
            "say" => w.report.iter_mut().for_each(|r| r.steps.push(rest.into())),
            "finished" => self.finished(w),
            "failed" => self.failed(w, rest),
            _ => return Err(format!("unknown request {word}")),
        }
        Ok(String::new())
    }

    /// Ask a program whether it can go on here. If so, it will.
    fn check(&self, w: &mut Work, what: &str) -> Result<String, String> {
        let (all, path) = what.strip_prefix("all ").map_or((false, what), |p| (true, p));
        let e = |e: io::Error| format!("{path}: {e}");
        let program = File::open(path).map_err(e)?;
        // It reads what it would have to go on with.
        self.write(w)?;
        let (says, to) = io::pipe().map_err(e)?;
        let mut c = Command::new(format!("/proc/self/fd/{}", program.as_raw_fd()));
        c.arg0("frr-check").args(&self.args).env(BECOME, "check").env_remove("NOTIFY_SOCKET").stdin(Stdio::null());
        let pid = c.stdout(to.try_clone().map_err(e)?).stderr(to).spawn().map_err(e)?.id() as i32;
        w.check = Some(Check { program, pid, says, by: Instant::now() + CHECK });
        let began = std::time::SystemTime::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
        w.report = Some(Report { from: self.version(), began, all, ..Default::default() });
        info!("an upgrade to {path} is asked for");
        Ok(String::new())
    }

    /// The program has said whether it can.
    fn checked(&self, w: &mut Work, st: ExitStatus) {
        let Some(mut c) = w.check.take() else { return };
        let mut t = vec![];
        // Not more than fits into the pipe: something may still have the other end.
        let _ = rustix::io::ioctl_fionbio(&c.says, true);
        let _ = (&mut c.says).take(1 << 16).read_to_end(&mut t);
        let t = String::from_utf8_lossy(&t);
        let r = w.report.as_mut().expect("it has been asked for");
        if !st.success() {
            (r.state, r.back) = (State::Failed, format!("the new program does not work here ({st}): {}", t.trim()));
            error!("no upgrade: {}", r.back);
            return;
        }
        r.to = t.lines().last().unwrap_or("").into();
        if r.all {
            w.procs.iter_mut().for_each(|p| p.stale = true);
        }
        info!("becoming version {}", r.to);
        let e = self.become_other(w, &c.program, None);
        error!("no upgrade: {e}");
        w.procs.iter_mut().for_each(|p| p.stale = false);
        w.report.iter_mut().for_each(|r| (r.state, r.back) = (State::Failed, e.clone()));
    }

    fn finished(&self, w: &mut Work) {
        w.previous = None;
        let Some(r) = &mut w.report else { return };
        if r.back.is_empty() {
            r.state = State::Done;
            info!("upgraded from version {} to {}", r.from, r.to);
        } else {
            r.state = State::Failed;
            error!("the upgrade to version {} has failed, version {} goes on: {}", r.to, r.from, r.back);
        }
    }

    /// Go back to the program that worked.
    fn failed(&self, w: &mut Work, why: &str) {
        w.procs.iter_mut().for_each(Proc::drop_successor);
        // It becomes a variable of the environment.
        let why = why.replace(['\n', '\0'], " ");
        let left = w.previous.take().map(|p| {
            error!("the upgrade has failed: {why}; going back");
            self.become_other(w, &p, Some(&why))
        });
        w.procs.iter_mut().for_each(|p| p.stale = false);
        let Some(r) = &mut w.report else { return };
        r.state = State::Failed;
        // On the way back `back` says already why.
        (r.back, r.left) = if r.back.is_empty() { (why, left.unwrap_or_else(|| "the old program is not there any more".into())) } else { (std::mem::take(&mut r.back), why) };
        // Processes of both versions work together.
        error!("the upgrade has failed: {}; cannot go back: {}; some processes run version {}, some another one", r.back, r.left, self.version());
    }

    /// Is it still going on?
    fn watch(&self, w: &mut Work) {
        if let Some(c) = w.check.as_mut().filter(|c| c.by <= Instant::now()) {
            // Its end is noticed like any other.
            kill(c.pid, Signal::SIGKILL);
            c.by = Instant::now() + CHECK;
        }
        if w.report.as_ref().is_some_and(|r| r.state == State::Running) {
            let m = w.procs.iter().find(|p| p.name == MGMT);
            if m.is_some_and(|p| p.failures >= TRIES) {
                self.failed(w, "the management fails");
            } else if w.heard.elapsed() > SILENCE {
                self.failed(w, "the management does not answer");
            }
        }
    }

    // ---- processes ----

    fn supervise(&self, w: &mut Work) {
        let _ = w.control.set_nonblocking(true);
        // Some may have ended while this was another program.
        self.reaped(w);
        loop {
            for i in 0..w.procs.len() {
                if w.procs[i].start_at.is_none_or(|t| t > Instant::now()) {
                    continue;
                }
                w.procs[i].start_at = None;
                w.procs[i].started = Instant::now();
                let r = self.spawn(&w.procs[i], &w.locks[1], false);
                let p = &mut w.procs[i];
                match r {
                    Ok(pid) => (p.pid, p.program, p.stale) = (Some(pid), self.program(&p.name), false),
                    Err(e) => {
                        error!("cannot start {}: {e}", p.name);
                        p.failures += 1;
                        p.start_at = Some(Instant::now() + delay(p.failures).max(Duration::from_secs(1)));
                    }
                }
            }
            // The one that is about to end does it no more, but the next one does.
            if let Some(pid) = w.procs.iter().find(|p| p.name == MGMT && p.end_by.is_none()).and_then(|p| p.pid).filter(|_| w.reload) {
                kill(pid, Signal::SIGHUP);
                w.reload = false;
            }
            notify("WATCHDOG=1");
            for p in w.procs.iter_mut().filter(|p| p.end_by.is_some_and(|t| t <= Instant::now())) {
                warn!("{} does not end; killing it", p.name);
                p.pid.into_iter().for_each(|p| kill(p, Signal::SIGKILL));
                p.end_by = Some(Instant::now() + STOP);
            }
            self.watch(w);
            let next = w.procs.iter().flat_map(|p| [p.start_at, p.end_by]).chain([w.check.as_ref().map(|c| c.by)]).flatten().min();
            wait_for_signal(&w.control, next.map_or(TICK, |t| t.saturating_duration_since(Instant::now()).min(TICK)));
            match next_signal(Some(Duration::ZERO)) {
                Some(Signal::SIGTERM) => return,
                Some(Signal::SIGHUP) => w.reload = true,
                Some(Signal::SIGUSR1) => w.procs.iter().flat_map(|p| [p.pid, p.successor]).flatten().for_each(|p| kill(p, Signal::SIGUSR1)),
                Some(Signal::SIGUSR2) => self.choose(&mut w.procs),
                _ => {}
            }
            // Signals of the same kind are merged, so look at all.
            self.reaped(w);
            self.serve(w);
        }
    }

    fn program(&self, name: &str) -> Program {
        Program { version: self.version(), code: code::of(self.codes, name) }
    }

    /// Whoever has ended.
    fn reaped(&self, w: &mut Work) {
        for (pid, st) in reap() {
            if let Some(p) = w.procs.iter_mut().find(|p| p.successor == Some(pid)) {
                p.successor = None;
            } else if let Some(p) = w.procs.iter_mut().find(|p| p.pid == Some(pid)) {
                match p.successor.take() {
                    Some(s) if st.code() == Some(REPLACED) => {
                        info!("process {s} is that of {} now, instead of {pid}", p.name);
                        (p.pid, p.program, p.stale) = (Some(s), self.program(&p.name), false);
                        (p.started, p.failures, p.restarted) = (Instant::now(), 0, true);
                    }
                    s => {
                        // It has nothing to go on with.
                        s.into_iter().for_each(|s| kill(s, Signal::SIGKILL));
                        ended(p, st);
                    }
                }
            } else if w.check.as_ref().is_some_and(|c| c.pid == pid) {
                self.checked(w, st);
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
            p.drop_successor();
            // One that is about to end is started again after that.
            match p.pid {
                Some(_) if !wanted => p.end(),
                Some(_) => {}
                None => {
                    p.failures = 0;
                    p.start_at = wanted.then(Instant::now);
                }
            }
        }
    }

    /// `successor`: beside the one that there is.
    fn spawn(&self, p: &Proc, lock: &OwnedFd, successor: bool) -> io::Result<i32> {
        // Not by name: after an update that is another program.
        let mut c = Command::new("/proc/self/exe");
        c.arg0(format!("frr-{}", p.name)).args(["--child", &p.name]).args(&self.args);
        c.envs(ALLOCATOR.into_iter().filter(|(k, _)| std::env::var_os(k).is_none()));
        c.env_remove(BECOME);
        if successor {
            c.env(SUCCESSOR, "1");
        } else if p.restarted {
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
        leave_open(&fds, true)?;
        let child = c.spawn();
        leave_open(&fds, false)?;
        // Reaped with all the others.
        Ok(child?.id() as i32)
    }

    /// The management first, so that it restarts nothing; the RIB last, so that
    /// protocols can withdraw their routes.
    fn stop(&self, w: &mut Work) {
        let procs = &mut w.procs;
        procs.iter_mut().for_each(Proc::drop_successor);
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

impl Proc {
    fn new(name: &str, sockets: Vec<(String, OwnedFd)>, wanted: bool) -> Proc {
        let start_at = wanted.then(Instant::now);
        Proc { name: name.into(), wanted, end_by: None, sockets, pid: None, program: Program::default(), stale: false, successor: None, started: Instant::now(), failures: 0, restarted: false, start_at }
    }

    /// Whether it starts again is up to `wanted`.
    fn end(&mut self) {
        if let Some(pid) = self.pid {
            kill(pid, Signal::SIGTERM);
            self.end_by = Some(Instant::now() + STOP);
        }
    }

    fn drop_successor(&mut self) {
        self.successor.take().into_iter().for_each(|p| kill(p, Signal::SIGKILL));
    }
}

/// For a program that is about to start, or no longer.
fn leave_open(fds: &[BorrowedFd<'_>], on: bool) -> io::Result<()> {
    Ok(fds.iter().try_for_each(|f| rustix::io::fcntl_setfd(f, if on { FdFlags::empty() } else { FdFlags::CLOEXEC }))?)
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
        // As asked. The next one has nothing to go on with, except for the management.
        (p.restarted, p.failures) = (p.name == MGMT, 0);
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

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::Value;

    /// Whether all of `old` is in `new` as well.
    fn has(new: &Value, old: &Value) -> bool {
        match (new, old) {
            (Value::Object(n), Value::Object(o)) => o.iter().all(|(k, v)| n.get(k).is_some_and(|n| has(n, v))),
            (Value::Array(n), Value::Array(o)) => n.len() == o.len() && n.iter().zip(o).all(|(n, o)| has(n, o)),
            (n, o) => n == o,
        }
    }

    /// What programs of different versions tell each other: never change what is here. More
    /// fields may come, which others do not look at.
    #[test]
    fn same_as_in_the_last_release() {
        let report = r#"{"from":"10.7.1","to":"10.7.2","began":7,"all":true,"state":"Running","steps":["bgp: done"],"back":"x","left":"y"}"#;
        let saved = format!(r#"{{"locks":[3,4],"control":5,"procs":[{{"name":"bgp","wanted":true,"end_in":1,"sockets":[["rib",6]],"pid":8,"program":{{"version":"10.7.1","code":"ab"}},"stale":true,"ran":9,"failures":2,"restarted":true,"start_in":null}}],"report":{report},"reload":true}}"#);
        let status = format!(r#"{{"version":"10.7.1","code":"cd","upgrade":{report},"processes":[{{"name":"bgp","pid":8,"version":"10.7.1","code":"ab"}}]}}"#);
        let value = |t: &str| serde_json::from_str::<Value>(t).unwrap();
        let again = [
            serde_json::to_value(serde_json::from_str::<Saved>(&saved).unwrap()).unwrap(),
            serde_json::to_value(serde_json::from_str::<Status>(&status).unwrap()).unwrap(),
        ];
        assert!(has(&again[0], &value(&saved)) && has(&again[1], &value(&status)), "{again:?}");
        assert_eq!([State::Checking, State::Running, State::Done, State::Failed].map(|s| format!("{s:?}")), ["Checking", "Running", "Done", "Failed"]);
        // Without all that, and with something else.
        assert!(serde_json::from_str::<Saved>(r#"{"procs":[{"new":1}],"new":{}}"#).is_ok_and(|s| s.procs.len() == 1));
        // Files, sockets, exit status and environment.
        let names = [CONTROL, MGMT, STATE, BECOME, WANTED, crate::host::SNAPSHOT, crate::host::CONFIRM, crate::saving::RECORD, crate::saving::MARK];
        assert_eq!(names, ["main", "mgmt", "main.state", "FRR_MAIN", "modules", "running.conf", "confirm.conf", "saved.conf", "unsaved"]);
        assert_eq!((FAILED, RESTART, REPLACED), (70, 75, 76));
        let services: Vec<&str> = process::services::SERVICES.iter().map(|s| s.name).collect();
        assert!(services.starts_with(&["rib", "bfd", "ldp", "mlag", "ted-ospf", "ted-ospf6", "ted-isis", "ted-openfabric"]));
        // A vtysh stays when the server is another one.
        assert_eq!((server::TERMINAL, server::FINISH, server::NOTICE, server::FOLLOW), ("\x01", "\x03", 2, b'2'));
    }
}
