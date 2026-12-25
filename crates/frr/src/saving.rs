//! Changing and saving the configuration: one at a time, and the file follows.
//!
//! The file is the last confirmed running configuration. Whoever changes something holds
//! [`Change`] for as long as the whole takes, from the first look at the configuration to
//! the last statement, and so does whoever saves. What is written is therefore never a
//! state in the middle of something, and never older than what is there.
//!
//! Locks in the order in which they are taken: `Host::change`, `Host::order`, then those
//! of single things. The supervisor only tries to get the first one, so whoever has it
//! may wait for the supervisor.

use crate::capabilities;
use crate::host::{lock, Host};
use crate::notices::span;
use crate::session::checksum;
use crate::tree::Tree;
use module_api::{info, warn};
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant, SystemTime};

/// In the run directory, for a new management process: what is in the file.
pub const RECORD: &str = "saved.conf";
/// The same: there are changes that are not saved.
pub const MARK: &str = "unsaved";

/// Single statements are saved together when there has been none for so long,
const QUIET: Duration = Duration::from_secs(1);
/// but not later than this after the first one.
const LATEST: Duration = Duration::from_secs(5);
/// Until the next try if it was not possible.
const AGAIN: Duration = Duration::from_secs(30);
/// Single statements within this time are one entry in the archive.
const ENTRY: Duration = Duration::from_secs(600);
/// How long to wait at the end for a change that is under way.
const END: Duration = Duration::from_secs(8);
/// How long the file waits for a process that restarts.
const ABSENT: Duration = Duration::from_secs(30);

/// The right to change the configuration.
pub struct Change<'a>(#[allow(dead_code)] MutexGuard<'a, ()>);

/// The one who has reserved the configuration for changes.
#[derive(Clone)]
pub struct Holder {
    id: u64,
    name: String,
    since: SystemTime,
}

impl std::fmt::Display for Holder {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "the configuration is locked by {} since {}", self.name, crate::logging::local_time(self.since))
    }
}

/// Why the file is not what is in effect.
#[derive(Clone, PartialEq, Debug)]
pub enum Trouble {
    /// Somebody else has written to it.
    Theirs,
    Failed(String),
    /// This module cannot be asked for its configuration.
    Absent(&'static str),
    Unconfirmed,
}

struct Base {
    /// The running configuration when it was the same as the file.
    text: String,
    /// Checksums of the file: `None` if there is none. Two while it is being written.
    file: Vec<Option<String>>,
}

#[derive(Default)]
struct State {
    base: Option<Base>,
    /// The first and the last change that are not saved.
    changed: Option<(Instant, Instant)>,
    retry: Option<Instant>,
    trouble: Option<Trouble>,
    saved: Option<SystemTime>,
    /// The entry of the archive that goes on, and since when.
    entry: Option<(u64, Instant)>,
    /// Statements that were not accepted when the file was read.
    refused: usize,
    end: bool,
}

pub struct Saver {
    path: PathBuf,
    run_dir: Option<PathBuf>,
    on: AtomicBool,
    s: Mutex<State>,
    wake: Condvar,
    pub(crate) holder: Mutex<Option<Holder>>,
}

impl Saver {
    pub fn new(path: PathBuf, run_dir: Option<PathBuf>) -> Saver {
        Saver { path, run_dir, on: AtomicBool::new(false), s: Mutex::default(), wake: Condvar::new(), holder: Mutex::default() }
    }

    fn mark(&self) -> Option<PathBuf> {
        Some(self.run_dir.as_ref()?.join(MARK))
    }

    /// Something is about to change. `Host::change` is held.
    pub(crate) fn touch(&self) {
        if !self.on.load(Ordering::Relaxed) {
            return;
        }
        let mut s = lock(&self.s);
        let now = Instant::now();
        if s.changed.is_none() {
            // Not only when it is done: this process can end at any time.
            if let Some(Err(e)) = self.mark().map(std::fs::File::create) {
                warn!("cannot note that there are changes to save: {e}");
            }
        }
        s.changed = Some((s.changed.map_or(now, |c| c.0), now));
        s.retry = None;
        self.wake.notify_all();
    }

    fn settled(&self, s: &mut State) {
        s.changed = None;
        s.retry = None;
        if let Some(m) = self.mark() {
            let _ = std::fs::remove_file(m);
        }
    }

    fn record(&self, b: &Base) {
        let Some(d) = &self.run_dir else { return };
        let sums: Vec<&str> = b.file.iter().map(|s| s.as_deref().unwrap_or("-")).collect();
        if let Err(e) = crate::host::save(&d.join(RECORD), &format!("{}\n{}", sums.join(" "), b.text)) {
            warn!("{}: {e}", d.join(RECORD).display());
        }
    }

    fn recorded(&self) -> Option<Base> {
        let t = std::fs::read_to_string(self.run_dir.as_ref()?.join(RECORD)).ok()?;
        let (sums, text) = t.split_once('\n')?;
        Some(Base { text: text.into(), file: sums.split(' ').map(|s| (s != "-").then(|| s.to_string())).collect() })
    }

    /// Wait until something is to be saved. False at the end.
    fn wait(&self) -> bool {
        let mut s = lock(&self.s);
        loop {
            if s.end {
                return false;
            }
            let due = s.changed.map(|(first, last)| (last + QUIET).min(first + LATEST)).map(|d| s.retry.map_or(d, |r| r.max(d)));
            let left = due.map(|d| d.saturating_duration_since(Instant::now()));
            s = match left {
                Some(Duration::ZERO) => return true,
                Some(d) => self.wake.wait_timeout(s, d).unwrap_or_else(PoisonError::into_inner).0,
                None => self.wake.wait(s).unwrap_or_else(PoisonError::into_inner),
            };
        }
    }

    fn explain(&self, t: &Trouble) -> String {
        let p = self.path.display();
        match t {
            Trouble::Theirs => format!("not saved: {p} has been changed by another program; `configuration reload` takes that one, `write` replaces it and keeps it as {p}.orig"),
            Trouble::Failed(e) => format!("not saved: {e}; it is tried again"),
            Trouble::Absent(m) => format!("not saved yet: {m} is not running; it follows"),
            Trouble::Unconfirmed => "not saved: the last commit is not confirmed yet".into(),
        }
    }
}

/// `None`: there is no file.
fn read(p: &Path) -> io::Result<Option<String>> {
    match std::fs::read(p) {
        Ok(b) => Ok(Some(String::from_utf8_lossy(&b).into_owned())),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(e),
    }
}

/// So that at any time the old or the new one is complete, also after a power failure.
/// The file keeps its owner and its rights. `known`: what is there; if somebody has written to
/// it since, it stays, and the result is `false`.
fn write(p: &Path, text: &str, known: Option<&Option<String>>) -> io::Result<bool> {
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let old = std::fs::metadata(p).ok();
    if old.as_ref().is_some_and(|m| !m.is_file()) {
        return Err(io::Error::other("this is no file"));
    }
    let name = |end: &str| {
        let mut n = p.as_os_str().to_owned();
        n.push(end);
        PathBuf::from(n)
    };
    let tmp = name(".new");
    let _ = std::fs::remove_file(&tmp);
    let mut f = std::fs::OpenOptions::new().write(true).create_new(true).mode(0o640).open(&tmp)?;
    let r = (|| -> io::Result<bool> {
        if let Some(m) = &old {
            // Without the right to that it stays ours.
            let _ = std::os::unix::fs::fchown(&f, Some(m.uid()), Some(m.gid()));
            f.set_permissions(std::fs::Permissions::from_mode(m.mode() & 0o7777))?;
        }
        f.write_all(text.as_bytes())?;
        f.sync_all()?;
        // That may have taken long, unlike the rest.
        if known.is_some_and(|k| !read(p).is_ok_and(|t| t == *k)) {
            std::fs::remove_file(&tmp)?;
            return Ok(false);
        }
        match std::fs::rename(&tmp, p) {
            // A file that is mounted by itself, as into a container, cannot be replaced.
            Err(e) if e.kind() == io::ErrorKind::ResourceBusy => {
                let mut to = std::fs::OpenOptions::new().write(true).truncate(true).open(p)?;
                to.write_all(text.as_bytes())?;
                to.sync_all()?;
                std::fs::remove_file(&tmp)?;
            }
            r => r?,
        }
        Ok(true)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    if !r? {
        return Ok(false);
    }
    // The name as well.
    std::fs::File::open(p.parent().filter(|d| !d.as_os_str().is_empty()).unwrap_or(Path::new(".")))?.sync_all()?;
    Ok(true)
}

impl Host {
    // ---- one change at a time ----

    /// Until the result is dropped nobody else changes the configuration, and the time for
    /// `commit` does not run out. For what must be possible at any time.
    pub fn committing(&self) -> Change<'_> {
        Change(lock(&self.change))
    }

    /// The running configuration, not in the middle of a change.
    pub fn settled(&self) -> Tree {
        let _c = self.committing();
        self.running()
    }

    pub(crate) fn try_committing(&self) -> Option<Change<'_>> {
        self.change.try_lock().ok().map(Change)
    }

    /// The same for a user, unless somebody else has a lock on the configuration.
    pub fn change(&self, id: u64) -> Result<Change<'_>, String> {
        let c = self.committing();
        self.may_change(id)?;
        Ok(c)
    }

    pub fn may_change(&self, id: u64) -> Result<(), String> {
        match self.holder().filter(|h| h.id != id) {
            Some(h) => Err(format!("{h}; `clear configuration lock` ends that")),
            None => Ok(()),
        }
    }

    pub fn holder(&self) -> Option<Holder> {
        lock(&self.saver.holder).clone()
    }

    /// Reserve the configuration for one session. `confirming`: its own commit may still be
    /// unconfirmed.
    pub fn reserve(&self, id: u64, name: &str, confirming: bool) -> Result<(), String> {
        let _c = self.change(id)?;
        if self.to_confirm().is_some() && !confirming {
            return Err("a commit is still to be confirmed".into());
        }
        *lock(&self.saver.holder) = Some(Holder { id, name: name.into(), since: SystemTime::now() });
        info!("the configuration is locked by {name}");
        Ok(())
    }

    /// `None`: whoever has it. False: nobody, or not this one.
    pub fn release(&self, id: Option<u64>) -> bool {
        let mut h = lock(&self.saver.holder);
        let mine = h.as_ref().is_some_and(|h| id.is_none_or(|i| i == h.id));
        if mine {
            *h = None;
            info!("the configuration is no longer locked");
        }
        mine
    }

    // ---- the file ----

    /// From now on changes are saved. `text`: what has been read, with that many statements
    /// that were not accepted; nothing if another management process was there before.
    pub(crate) fn begin_saving(self: &Arc<Host>, read_now: Option<(Option<String>, usize)>) -> io::Result<()> {
        let k = &self.saver;
        // `-f /dev/null` is for those who do not want a file.
        if module_api::context::is_dry_run() || std::fs::metadata(&k.path).is_ok_and(|m| !m.is_file()) {
            return Ok(());
        }
        let mut s = lock(&k.s);
        match read_now {
            Some((text, refused)) => {
                s.refused = refused;
                let b = Base { text: self.running().render(), file: vec![text.map(|t| checksum(&t))] };
                k.record(&b);
                s.base = Some(b);
            }
            None => {
                let unsaved = k.mark().is_some_and(|m| m.exists());
                s.base = k.recorded();
                if unsaved {
                    s.changed = Some((Instant::now(), Instant::now()));
                }
            }
        }
        if s.base.is_none() {
            let file = read(&k.path)?.map(|t| checksum(&t));
            s.base = Some(Base { text: self.running().render(), file: vec![file] });
        }
        drop(s);
        k.on.store(true, Ordering::Relaxed);
        let h = self.clone();
        std::thread::Builder::new().name("saver".into()).spawn(move || {
            while h.saver.wait() {
                let c = h.committing();
                h.save(&c);
            }
        })?;
        Ok(())
    }

    /// Save what is in effect if it has changed and if it may be saved now.
    pub fn save(&self, c: &Change) -> Option<String> {
        self.save_as(c, false, false)
    }

    /// The same after something that is an entry of its own in the archive.
    pub fn save_commit(&self, c: &Change) -> Option<String> {
        self.save_as(c, false, true)
    }

    /// Returns why it is not saved.
    fn save_as(&self, _: &Change, force: bool, single: bool) -> Option<String> {
        let k = &self.saver;
        if !k.on.load(Ordering::Relaxed) || !force && lock(&k.s).changed.is_none() {
            return None;
        }
        let r = if self.to_confirm().is_some() { Err(Trouble::Unconfirmed) } else { self.save_now(force, single) };
        let mut s = lock(&k.s);
        let t = match r {
            Ok(()) => {
                k.settled(&mut s);
                let bad = s.trouble.take().is_some_and(|t| matches!(t, Trouble::Theirs | Trouble::Failed(_)));
                drop(s);
                if bad {
                    self.announce(&format!("the configuration is saved again to {}", k.path.display()));
                }
                return None;
            }
            Err(t) => t,
        };
        s.retry = Some(Instant::now() + if let Trouble::Absent(_) = t { QUIET } else { AGAIN });
        let text = k.explain(&t);
        let news = s.trouble.as_ref() != Some(&t);
        let loud = matches!(t, Trouble::Theirs | Trouble::Failed(_));
        s.trouble = Some(t);
        drop(s);
        if news && loud {
            self.announce(&format!("the configuration is {text}"));
        }
        Some(text)
    }

    fn save_now(&self, force: bool, single: bool) -> Result<(), Trouble> {
        let k = &self.saver;
        let failed = |e: io::Error| Trouble::Failed(format!("{}: {e}", k.path.display()));
        let (tree, absent) = self.running_whole(ABSENT);
        if let Some((m, _)) = absent.into_iter().find(|a| !force || a.1) {
            return Err(Trouble::Absent(m));
        }
        let text = tree.render();
        let mut s = lock(&k.s);
        let Some(b) = &s.base else { return Ok(()) };
        if text == b.text && !force {
            return Ok(());
        }
        // Where a link leads.
        let path = std::fs::canonicalize(&k.path).unwrap_or(k.path.clone());
        let there = read(&path).map_err(failed)?;
        let sum = there.as_ref().map(|t| checksum(t));
        let new = Some(checksum(&text));
        if there.is_some() && !force && !b.file.contains(&sum) && sum != new {
            return Err(Trouble::Theirs);
        }
        let last = b.text.clone();
        let mut b = Base { text, file: vec![sum.clone(), new.clone()] };
        // This process may end between here and there.
        k.record(&Base { text: last.clone(), file: b.file.clone() });
        if sum != new || force {
            if there.as_ref().is_some_and(|t| *t != last && *t != b.text) {
                self.keep_original(&path, s.refused).map_err(failed)?;
                s.refused = 0;
            }
            if let (true, Some(d)) = (force, path.parent()) {
                let _ = std::fs::create_dir_all(d);
            }
            if !write(&path, &b.text, (!force).then_some(&there)).map_err(failed)? {
                return Err(Trouble::Theirs);
            }
        }
        b.file = vec![new];
        k.record(&b);
        s.saved = Some(SystemTime::now());
        let entry = s.entry.take().filter(|e| !single && !force && e.1.elapsed() < ENTRY);
        // Commits have done that.
        if !single {
            self.archive(&last);
            s.entry = self.archive_as(&b.text, entry.map(|e| e.0)).filter(|_| !force).map(|n| (n, entry.map_or_else(Instant::now, |e| e.1)));
        }
        s.base = Some(b);
        Ok(())
    }

    /// The file has not been written by this program.
    fn keep_original(&self, p: &Path, refused: usize) -> io::Result<()> {
        let mut to = p.as_os_str().to_owned();
        to.push(".orig");
        let to = PathBuf::from(to);
        let kept = capabilities::keep(&self.grammar, p).map_err(|e| io::Error::new(e.kind(), format!("its statements for other kernels cannot be kept: {e}")))?;
        kept.into_iter().for_each(|n| self.announce(&n));
        let _ = std::fs::remove_file(&to);
        let r = std::fs::hard_link(p, &to).or_else(|_| std::fs::copy(p, &to).map(drop));
        let what = if refused > 0 { format!(" and {refused} statements that were not accepted") } else { String::new() };
        match r {
            Ok(()) => warn!("saving the configuration to {}: comments{what} are only in {} from now on", p.display(), to.display()),
            Err(e) => warn!("{}: {e}", to.display()),
        }
        Ok(())
    }

    /// `write`: at once, whoever has written to the file. For FRR's tools and habits.
    pub fn write(&self) -> Result<String, String> {
        let c = self.committing();
        if let Some(d) = self.to_confirm() {
            return Err(format!("not saved: the last commit is not confirmed yet ({} left); enter `commit` or `commit cancel` first", span(d)));
        }
        if !self.saver.on.load(Ordering::Relaxed) {
            return Err(format!("not saved: {} is not to be written", self.saver.path.display()));
        }
        let old = std::fs::read_to_string(&self.saver.path).unwrap_or_default();
        let to_lose = capabilities::numbered(&self.grammar, &old).2;
        // Where a link leads, as when saving.
        let path = std::fs::canonicalize(&self.saver.path).unwrap_or(self.saver.path.clone());
        match self.save_as(&c, true, false) {
            None if !to_lose.is_empty() => {
                let at = capabilities::kept_at(&path, &old).unwrap_or(path);
                Ok(format!("Configuration saved to {}\n{to_lose}; they are kept in {}\n", self.saver.path.display(), at.display()))
            }
            None => Ok(format!("Configuration saved to {}\n", self.saver.path.display())),
            Some(e) => Err(e),
        }
    }

    /// Make the file the running configuration. Returns what could not be done.
    pub fn reload(&self, id: u64) -> Result<Vec<String>, String> {
        let c = self.change(id)?;
        if self.to_confirm().is_some() {
            return Err("the last commit is not confirmed yet; enter `commit` or `commit cancel` first".into());
        }
        // If the file is still ours, what is not in it yet belongs there.
        let lost = self.save(&c).is_some();
        let k = &self.saver;
        let text = std::fs::read_to_string(&k.path).map_err(|e| format!("{}: {e}", k.path.display()))?;
        self.archive(&self.running().render());
        if lost {
            let n = self.archived().last().map_or(0, |a| a.0);
            self.announce(&format!("reading {}; what had not been saved is in the archive: `rollback configuration {n}`", k.path.display()));
        }
        let errors = self.replace(&text);
        let mut s = lock(&k.s);
        s.refused = errors.len() + capabilities::numbered(&self.grammar, &text).2.count();
        let b = Base { text: self.running().render(), file: vec![Some(checksum(&text))] };
        k.record(&b);
        (s.base, s.trouble, s.entry) = (Some(b), None, None);
        k.settled(&mut s);
        drop(c);
        Ok(errors)
    }

    /// The end is near: save what is still to be saved. Nobody changes anything after that.
    pub fn finish(&self) {
        if lock(&self.saver.s).end {
            return;
        }
        let end = Instant::now() + END;
        while Instant::now() < end {
            if let Some(c) = self.try_committing() {
                self.save(&c);
                // Never released. What would come now, or be taken back now, is neither saved
                // nor known to the next process.
                std::mem::forget(c);
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        self.saver.on.store(false, Ordering::Relaxed);
        lock(&self.saver.s).end = true;
        self.saver.wake.notify_all();
        // In an upgrade another process goes on from here.
        self.last_snapshot();
    }

    /// What to compare the running configuration with. False: the file is not the one that
    /// was read or written last, so it can only be taken at its word.
    pub fn saved_tree(&self) -> (Tree, bool) {
        let text = read(&self.saver.path).ok().flatten();
        let sum = text.as_ref().map(|t| checksum(t));
        match &lock(&self.saver.s).base {
            Some(b) if b.file.contains(&sum) => (Tree::parse(&b.text), true),
            _ => (Tree::parse(&text.unwrap_or_default()), false),
        }
    }

    /// Something is wrong that whoever changes the configuration should know.
    pub fn save_trouble(&self) -> Option<String> {
        let s = lock(&self.saver.s);
        s.trouble.as_ref().filter(|t| matches!(t, Trouble::Theirs | Trouble::Failed(_))).map(|t| self.saver.explain(t))
    }

    /// `show configuration status`
    pub fn save_status(&self, out: &mut dyn Write) -> io::Result<()> {
        let (saved, trouble, changed) = {
            let s = lock(&self.saver.s);
            (s.saved, s.trouble.as_ref().map(|t| self.saver.explain(t)), s.changed)
        };
        match (trouble, changed) {
            _ if !self.saver.on.load(Ordering::Relaxed) => writeln!(out, "The configuration is not saved: {} is not to be written", self.saver.path.display())?,
            (Some(t), Some(c)) => writeln!(out, "The configuration is {t} (changed {} ago)", span(c.0.elapsed()))?,
            (None, Some(_)) => writeln!(out, "The configuration is about to be saved to {}", self.saver.path.display())?,
            (_, None) => writeln!(out, "The configuration is saved in {}{}", self.saver.path.display(), saved.map_or(String::new(), |t| format!(", last changed {}", crate::logging::local_time(t))))?,
        }
        if let Some(d) = self.to_confirm() {
            writeln!(out, "Note: {}", crate::notices::taken_back(d))?;
        }
        if let Some(h) = self.holder() {
            writeln!(out, "Note: {h}")?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn files_are_replaced() {
        use std::os::unix::fs::PermissionsExt;
        let d = std::env::temp_dir().join(format!("frr-saving-{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let p = d.join("a");
        assert!(write(&p, "1", Some(&None)).unwrap());
        assert_eq!(std::fs::metadata(&p).unwrap().permissions().mode() & 0o777, 0o640);
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o604)).unwrap();
        assert!(!write(&p, "x", Some(&None)).unwrap() && std::fs::read_to_string(&p).unwrap() == "1");
        assert!(write(&p, "2", Some(&Some("1".into()))).unwrap());
        assert_eq!((read(&p).unwrap().as_deref(), std::fs::metadata(&p).unwrap().permissions().mode() & 0o777), (Some("2"), 0o604));
        assert!(write(Path::new("/dev/null"), "x", None).is_err() && write(&d, "x", None).is_err() && write(&d.join("no/a"), "x", None).is_err());
        assert_eq!((read(&d.join("b")).unwrap(), std::fs::read_dir(&d).unwrap().count()), (None, 1));
        std::fs::remove_dir_all(&d).unwrap();
    }
}
