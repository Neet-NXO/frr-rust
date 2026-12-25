//! Where log messages go: `log file|syslog|stdout`, and a buffer for `show logging`.

use crate::lock;
use jiff::{tz::TimeZone, Timestamp};
use module_api::log::{self, Level};
use std::collections::VecDeque;
use nix::syslog::{syslog, Facility, Priority, Severity};
use std::fmt::Arguments;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::os::unix::net::UnixStream;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Mutex;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

const BUFFER: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    pub stdout: Option<Level>,
    pub syslog: Option<Level>,
    pub files: Vec<Target>,
    /// Messages for filtered files have to contain one of these.
    pub filters: Vec<String>,
    /// Digits of the fraction of a second.
    pub precision: usize,
    pub priority: bool,
    /// Which message it is, whatever is filled in.
    pub unique_id: bool,
    pub facility: Facility,
}

/// A file, perhaps only for some messages.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Target {
    pub path: PathBuf,
    pub level: Level,
    /// `log daemon`: of this module alone.
    pub module: Option<String>,
    /// `log filtered-file`
    pub filtered: bool,
}

impl Default for Targets {
    fn default() -> Targets {
        Targets { stdout: Some(Level::Info), syslog: None, files: vec![], filters: vec![], precision: 0, priority: false, unique_id: false, facility: Facility::LOG_DAEMON }
    }
}

struct Log {
    to: Targets,
    /// Those of `to.files`.
    files: Vec<File>,
    recent: VecDeque<String>,
    followers: Vec<Follower>,
}

/// Somebody who gets the messages as they come, with the module.
struct Follower {
    id: u64,
    level: Level,
    tx: SyncSender<(String, String)>,
    /// Messages that had no place in the queue.
    lost: usize,
}

static LOG: Mutex<Option<Log>> = Mutex::new(None);

fn open(p: &Path) -> std::io::Result<File> {
    std::fs::OpenOptions::new().create(true).append(true).open(p)
}

pub fn init() {
    let _ = set(Targets::default());
    log::set_sink(Box::new(write));
}

static DRY: AtomicBool = AtomicBool::new(false);

/// From now on log nowhere, whatever is configured.
pub fn dry_run() {
    let _ = set(Targets { stdout: None, ..Targets::default() });
    DRY.store(true, Ordering::Release);
}

pub fn set(to: Targets) -> Result<(), String> {
    if DRY.load(Ordering::Acquire) {
        // Whether the file could be written, without making it.
        let fits = |p: &Path| !p.is_dir() && p.parent().is_some_and(|d| d == Path::new("") || d.is_dir());
        let bad = to.files.iter().find(|f| !fits(&f.path));
        return bad.map_or(Ok(()), |f| Err(format!("{}: no such file or directory", f.path.display())));
    }
    let mut g = lock(&LOG);
    let files = to.files.iter().map(|f| open(&f.path).map_err(|e| format!("{}: {e}", f.path.display()))).collect::<Result<_, _>>()?;
    let (recent, followers) = g.take().map(|l| (l.recent, l.followers)).unwrap_or_default();
    let l = g.insert(Log { to, files, recent, followers });
    l.set_level();
    Ok(())
}

impl Log {
    fn set_level(&self) {
        let to = &self.to;
        let all = [to.stdout, to.syslog].into_iter().flatten().chain(to.files.iter().map(|f| f.level)).chain(self.followers.iter().map(|f| f.level));
        log::set_max_level(all.max().unwrap_or(Level::Info).max(Level::Info));
    }
}

/// Get messages from now on, until [`unfollow`] with the number. `all`: first those that
/// there have been, as in `show logging`.
pub fn follow(level: Level, all: bool) -> (u64, Receiver<(String, String)>) {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let id = NEXT.fetch_add(1, Ordering::Relaxed);
    let (tx, rx) = sync_channel(BUFFER);
    if let Some(l) = &mut *lock(&LOG) {
        // These no longer have a level.
        for m in l.recent.iter().filter(|_| all && level >= Level::Info) {
            let _ = tx.try_send((String::new(), m.clone()));
        }
        l.followers.push(Follower { id, level, tx, lost: 0 });
        l.set_level();
    }
    (id, rx)
}

pub fn unfollow(id: u64) {
    if let Some(l) = &mut *lock(&LOG) {
        l.followers.retain(|f| f.id != id);
        l.set_level();
    }
}

/// Open the file again after it was rotated.
pub fn reopen() {
    if let Some(l) = &mut *lock(&LOG) {
        for (f, t) in l.files.iter_mut().zip(&l.to.files) {
            if let Ok(new) = open(&t.path) {
                *f = new;
            }
        }
    }
}

static OTHERS: Mutex<Vec<String>> = Mutex::new(vec![]);

/// Messages of other processes, for `all`.
pub fn set_others(v: Vec<String>) {
    *lock(&OTHERS) = v;
}

/// The latest messages, of other processes too.
pub fn all() -> Vec<String> {
    let mut v = lock(&OTHERS).clone();
    v.extend(recent());
    // By time, as far as all show it; the order within a process stays.
    v.sort_by(|a, b| a.get(..19).cmp(&b.get(..19)));
    v.drain(..v.len().saturating_sub(BUFFER));
    v
}

pub fn recent() -> Vec<String> {
    lock(&LOG).iter().flat_map(|l| l.recent.iter().cloned()).collect()
}

pub fn local_time(t: SystemTime) -> String {
    let t = Timestamp::try_from(t).unwrap_or_default().to_zoned_datetime(TimeZone::system());
    t.strftime("%Y/%m/%d %H:%M:%S").to_string()
}

fn write(l: Level, module: &str, id: u64, a: Arguments<'_>) {
    // Formatted before the lock is taken: formatting can log, or panic.
    let msg = a.to_string();
    let now = SystemTime::now();
    let mut g = lock(&LOG);
    let Some(log) = &mut *g else { return };
    let mut s = local_time(now);
    if log.to.precision > 0 {
        let us = now.duration_since(UNIX_EPOCH).unwrap_or_default().subsec_micros();
        s.push('.');
        s.push_str(&format!("{us:06}")[..log.to.precision.min(6)]);
    }
    let id = if log.to.unique_id { format!("[{}] ", log::id_text(id)) } else { String::new() };
    s.push_str(&format!(" {}: {id}", module.to_uppercase()));
    if log.to.priority || l <= Level::Warn {
        s.push_str(&format!("{l}: "));
    }
    s.push_str(&msg);
    if log.to.stdout.is_some_and(|m| l <= m) {
        let _ = writeln!(std::io::stdout(), "{s}");
    }
    for (f, t) in log.files.iter_mut().zip(&log.to.files) {
        let wanted = l <= t.level && t.module.as_deref().is_none_or(|m| m == module) && (!t.filtered || log.to.filters.iter().any(|x| s.contains(x.as_str())));
        if wanted {
            let _ = f.write_all(format!("{s}\n").as_bytes());
        }
    }
    if log.to.syslog.is_some_and(|m| l <= m) {
        let p = match l {
            Level::Error => Severity::LOG_ERR,
            Level::Warn => Severity::LOG_WARNING,
            Level::Info => Severity::LOG_INFO,
            Level::Debug => Severity::LOG_DEBUG,
        };
        let m = format!("{}: {id}{msg}", module.to_uppercase()).replace('\0', " ");
        let _ = syslog(Priority::new(p, log.to.facility), m.as_str());
    }
    for f in log.followers.iter_mut().filter(|f| l <= f.level) {
        if f.lost > 0 && f.tx.try_send((module.into(), lost(f.lost))).is_ok() {
            f.lost = 0;
        }
        // Never wait: this can be any thread of a protocol.
        f.lost += usize::from(f.tx.try_send((module.into(), s.clone())).is_err());
    }
    if l <= Level::Info {
        if log.recent.len() == BUFFER {
            log.recent.pop_front();
        }
        log.recent.push_back(s);
    }
}

pub fn lost(n: usize) -> String {
    format!("({n} messages left out: too many at once)")
}

/// In the other processes: pass messages on until the management hangs up.
pub fn feed(s: &mut UnixStream, level: Level, all: bool) {
    let (id, rx) = follow(level, all);
    let _ = s.set_write_timeout(Some(Duration::from_secs(10)));
    // See `Remote::monitor`.
    let _ = s.write_all(b".");
    loop {
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok((_, l)) => {
                if s.write_all(format!("{}\n", l.replace('\n', " ")).as_bytes()).is_err() {
                    break;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                let mut fds = [sys::watch(&*s, false)];
                sys::poll(&mut fds, Some(Duration::ZERO));
                if sys::hung_up(&fds[0]) {
                    break;
                }
            }
            Err(RecvTimeoutError::Disconnected) => break,
        }
    }
    unfollow(id);
}
