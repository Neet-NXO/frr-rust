//! Where log messages go: `log file|syslog|stdout`, and a buffer for `show logging`.

use crate::host::lock;
use module_api::log::{self, Level};
use std::collections::VecDeque;
use std::ffi::CString;
use std::fmt::Arguments;
use std::fs::File;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Mutex;
use std::time::{SystemTime, UNIX_EPOCH};

const BUFFER: usize = 1000;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Targets {
    pub stdout: Option<Level>,
    pub syslog: Option<Level>,
    pub file: Option<(PathBuf, Level)>,
    /// Digits of the fraction of a second.
    pub precision: usize,
    pub priority: bool,
    pub facility: i32,
}

impl Default for Targets {
    fn default() -> Targets {
        Targets { stdout: Some(Level::Info), syslog: None, file: None, precision: 0, priority: false, facility: libc::LOG_DAEMON }
    }
}

struct Log {
    to: Targets,
    file: Option<File>,
    recent: VecDeque<String>,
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
        return match to.file.as_ref().map(|f| (&f.0, f.0.parent())) {
            Some((p, d)) if p.is_dir() || !d.is_some_and(|d| d == Path::new("") || d.is_dir()) => Err(format!("{}: no such file or directory", p.display())),
            _ => Ok(()),
        };
    }
    let mut g = lock(&LOG);
    let file = match &to.file {
        Some((p, _)) => Some(open(p).map_err(|e| format!("{}: {e}", p.display()))?),
        None => None,
    };
    let max = [to.stdout, to.syslog, to.file.as_ref().map(|f| f.1)].into_iter().flatten().max().unwrap_or(Level::Info);
    log::set_max_level(max.max(Level::Info));
    let recent = g.take().map(|l| l.recent).unwrap_or_default();
    *g = Some(Log { to, file, recent });
    Ok(())
}

/// Open the file again after it was rotated.
pub fn reopen() {
    if let Some(l) = &mut *lock(&LOG) {
        if let Some((p, _)) = &l.to.file {
            l.file = open(p).ok().or(l.file.take());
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
    let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
    let secs = d.as_secs() as libc::time_t;
    let tm = unsafe {
        let mut tm = std::mem::zeroed();
        libc::localtime_r(&secs, &mut tm);
        tm
    };
    format!("{:04}/{:02}/{:02} {:02}:{:02}:{:02}", tm.tm_year + 1900, tm.tm_mon + 1, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec)
}

fn write(l: Level, module: &str, a: Arguments<'_>) {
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
    s.push_str(&format!(" {}: ", module.to_uppercase()));
    if log.to.priority || l <= Level::Warn {
        s.push_str(&format!("{l}: "));
    }
    s.push_str(&msg);
    if log.to.stdout.is_some_and(|m| l <= m) {
        let _ = writeln!(std::io::stdout(), "{s}");
    }
    if let (Some(f), Some((_, m))) = (&mut log.file, &log.to.file) {
        if l <= *m {
            let _ = f.write_all(format!("{s}\n").as_bytes());
        }
    }
    if log.to.syslog.is_some_and(|m| l <= m) {
        let p = match l {
            Level::Error => libc::LOG_ERR,
            Level::Warn => libc::LOG_WARNING,
            Level::Info => libc::LOG_INFO,
            Level::Debug => libc::LOG_DEBUG,
        };
        if let Ok(m) = CString::new(format!("{}: {msg}", module.to_uppercase()).replace('\0', " ")) {
            unsafe { libc::syslog(p | log.to.facility, c"%s".as_ptr(), m.as_ptr()) };
        }
    }
    if l <= Level::Info {
        if log.recent.len() == BUFFER {
            log.recent.pop_front();
        }
        log.recent.push_back(s);
    }
}
