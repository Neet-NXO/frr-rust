//! The configurations that clients work with, and what they have locked. The running
//! one is in the process with the command line; this asks for it and replaces it by
//! way of the socket that `vtysh` uses.

use crate::line::CommandLine;
use crate::config::Config;
use crate::data::Node;
use crate::edit::Refusal;
use std::collections::BTreeMap;
use std::io::Write;
use std::os::unix::fs::OpenOptionsExt;
use std::path::PathBuf;
use std::sync::{Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Another change came in between, says the command line.
const CHANGED: &str = "changed meanwhile";

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug)]
pub enum Datastore {
    Running,
    Candidate,
    Startup,
}

/// Whom a session is known by.
pub type Session = u32;

/// What a change means for a commit that is still to be confirmed, and for itself.
#[derive(Clone, Copy)]
pub enum Confirm {
    /// Nothing: if that is taken back, the change is as well.
    Leave,
    /// This confirms it.
    Now,
    /// To be taken back with it after this time.
    Within(Duration),
}

/// A commit that is taken back unless it is confirmed.
#[derive(Clone)]
struct Pending {
    by: Session,
    persist: Option<String>,
    until: Instant,
}

pub struct Transaction {
    pub id: u32,
    pub client: String,
    pub date: String,
    pub comment: String,
}

#[derive(Default)]
struct Inner {
    /// None: the same as the running configuration.
    candidate: Option<Node>,
    locks: BTreeMap<Datastore, Session>,
    pending: Option<Pending>,
    last: Session,
}

pub struct Settings {
    /// That of the command line.
    pub vtysh: PathBuf,
    /// For files of ours.
    pub run_dir: PathBuf,
    /// Where the history of the configuration is.
    pub state_dir: PathBuf,
    /// The configuration at start.
    pub startup: PathBuf,
}

pub struct Store {
    pub settings: Settings,
    inner: Mutex<Inner>,
    /// One change at a time.
    order: Mutex<()>,
    line: CommandLine,
}

type Result<T = ()> = std::result::Result<T, Refusal>;

fn failed(m: impl Into<String>) -> Refusal {
    Refusal::new("operation-failed", "", m)
}

/// The same as in the program `frr`, FNV-1a.
fn checksum(text: &str) -> String {
    format!("{:016x}", text.bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x100_0000_01b3)))
}

fn since_1970() -> Duration {
    SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default()
}

/// Where to start counting what clients name by number. What a process before this one has
/// given out must not mean something else now.
pub fn first_number() -> u32 {
    (since_1970().as_secs() as u32).max(1)
}

impl Store {
    pub fn new(settings: Settings) -> Store {
        let s = Store { line: CommandLine::new(settings.vtysh.clone()), settings, inner: Mutex::default(), order: Mutex::default() };
        let mut i = s.inner();
        i.last = first_number();
        // Until when, in milliseconds since 1970, and the persist-id.
        let kept = std::fs::read_to_string(s.kept()).unwrap_or_default();
        i.pending = kept.split_once(' ').and_then(|(until, id)| {
            let left = Duration::from_millis(until.parse().ok()?).checked_sub(since_1970())?;
            // It was made by a session that is no more.
            Some(Pending { by: 0, persist: Some(id.into()), until: Instant::now().checked_add(left)? })
        });
        drop(i);
        s
    }

    /// Where the persist-id is for the next process.
    fn kept(&self) -> PathBuf {
        self.settings.run_dir.join("northbound-commit")
    }

    fn keep(&self, p: &Option<Pending>) {
        let p = p.as_ref().and_then(|p| Some((p.until, p.persist.as_ref()?)));
        let r = match p {
            Some((until, id)) => {
                let until = since_1970() + until.saturating_duration_since(Instant::now());
                self.file(&format!("{} {id}", until.as_millis())).and_then(|f| std::fs::rename(f, self.kept()).map_err(|e| failed(e.to_string())))
            }
            None => {
                let _ = std::fs::remove_file(self.kept());
                Ok(())
            }
        };
        if let Err(e) = r {
            eprintln!("northbound: the persist-id is lost if this process ends: {}", e.message);
        }
    }

    fn inner(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Execute a command and return what it prints.
    pub fn ask(&self, line: &str) -> std::result::Result<String, String> {
        self.line.ask(line)
    }

    pub fn new_session(&self) -> Session {
        let mut i = self.inner();
        i.last += 1;
        i.last
    }

    /// Give back what a session has.
    pub fn end_session(&self, s: Session) {
        let mut i = self.inner();
        let mut locked = false;
        for d in [Datastore::Running, Datastore::Candidate, Datastore::Startup] {
            if i.locks.get(&d) == Some(&s) {
                i.locks.remove(&d);
                locked |= d == Datastore::Running;
                if d == Datastore::Candidate {
                    i.candidate = None;
                }
            }
        }
        let back = i.pending.take_if(|p| p.by == s && p.persist.is_none()).is_some_and(|p| p.until > Instant::now());
        drop(i);
        if back {
            let _ = self.line.change("commit cancel");
        }
        if locked {
            self.line.unlock();
        }
    }

    pub fn running(&self) -> Result<(String, Config)> {
        let t = self.ask("show running-config").map_err(failed)?;
        let c = Config::read(&t);
        Ok((t, c))
    }

    pub fn get(&self, d: Datastore) -> Result<Node> {
        match d {
            Datastore::Candidate => {
                if let Some(c) = &self.inner().candidate {
                    return Ok(c.clone());
                }
                Ok(Node::read(&self.running()?.1.tree))
            }
            Datastore::Running => Ok(Node::read(&self.running()?.1.tree)),
            Datastore::Startup => {
                let p = &self.settings.startup;
                let t = std::fs::read_to_string(p).map_err(|e| failed(format!("{}: {e}", p.display())))?;
                Ok(Node::read(&Config::read(&t).tree))
            }
        }
    }

    /// Whether another session holds a lock.
    pub fn allowed(&self, d: Datastore, s: Session) -> Result {
        match self.inner().locks.get(&d) {
            Some(o) if *o != s => Err(Refusal::new("in-use", "", format!("locked by session {o}"))),
            _ => Ok(()),
        }
    }

    pub fn lock(&self, d: Datastore, s: Session) -> std::result::Result<(), (Session, String)> {
        let mut i = self.inner();
        if let Some(o) = i.locks.get(&d) {
            return Err((*o, "locked already".into()));
        }
        if d == Datastore::Candidate && i.candidate.is_some() {
            return Err((0, "the candidate has changes".into()));
        }
        if let Some(p) = i.pending.as_ref().filter(|p| d == Datastore::Running && p.by != s && p.until > Instant::now()) {
            return Err((p.by, "a commit is to be confirmed".into()));
        }
        if d == Datastore::Running {
            // Users of the command line have no number.
            let own = i.pending.as_ref().is_some_and(|p| p.until > Instant::now());
            self.line.lock(&format!("northbound-session-{s}"), own).map_err(|e| (0, e))?;
        }
        i.locks.insert(d, s);
        Ok(())
    }

    pub fn unlock(&self, d: Datastore, s: Session) -> Result {
        let mut i = self.inner();
        if i.locks.get(&d) != Some(&s) {
            return Err(failed("not locked by this session"));
        }
        i.locks.remove(&d);
        if d == Datastore::Candidate {
            i.candidate = None;
        }
        if d == Datastore::Running {
            self.line.unlock();
        }
        Ok(())
    }

    /// Change the candidate or the running configuration. All or nothing.
    pub fn edit(&self, d: Datastore, s: Session, f: impl Fn(&mut Node) -> Result) -> Result {
        self.allowed(d, s)?;
        match d {
            Datastore::Candidate => {
                let mut n = self.get(d)?;
                f(&mut n)?;
                let n = check_form(&n)?;
                self.inner().candidate = Some(n);
                Ok(())
            }
            Datastore::Running => self.change(&f, Confirm::Leave, ""),
            Datastore::Startup => Err(Refusal::new("operation-not-supported", "", "change the running configuration and copy it")),
        }
    }

    pub fn discard(&self, s: Session) -> Result {
        self.allowed(Datastore::Candidate, s)?;
        self.inner().candidate = None;
        Ok(())
    }

    /// Whether data could be the configuration. `deep`: also by trying it out.
    pub fn validate(&self, n: &Node, deep: bool) -> Result {
        let n = check_form(n)?;
        let text = self.running()?.1.with(&n.write().0).map_err(refused)?;
        if deep {
            let p = self.file(&text)?;
            let r = self.ask(&format!("configuration apply {} strict check", p.display()));
            let _ = std::fs::remove_file(&p);
            r.map_err(|e| Refusal::new("operation-failed", "", e))?;
        }
        Ok(())
    }

    /// Make the candidate the running configuration.
    pub fn commit(&self, s: Session, confirmed: Option<(Duration, Option<String>)>, id: Option<&str>) -> Result {
        self.allowed(Datastore::Running, s)?;
        self.allowed(Datastore::Candidate, s)?;
        let mut i = self.inner();
        i.pending.take_if(|p| p.until <= Instant::now());
        match (&i.pending, id) {
            (Some(p), id) if p.persist.as_deref() != id || (id.is_none() && p.by != s) => {
                return Err(Refusal::new("invalid-value", "", "another commit is to be confirmed, with its persist-id or by its session"));
            }
            (None, Some(_)) => return Err(Refusal::new("invalid-value", "", "there is no commit with this persist-id")),
            _ => {}
        }
        let pending = i.pending.is_some();
        let candidate = i.candidate.clone();
        drop(i);
        match (candidate, &confirmed) {
            // Only a confirmation.
            (None, None) if pending => drop(self.line.change("commit").map_err(failed)?),
            (None, None) => {}
            (c, _) => {
                let c = match c {
                    Some(c) => c,
                    None => self.get(Datastore::Running)?,
                };
                self.replace(&c, confirmed.as_ref().map_or(Confirm::Now, |c| Confirm::Within(c.0)), "")?;
            }
        }
        let mut i = self.inner();
        i.candidate = None;
        i.pending = confirmed.map(|(d, persist)| Pending { by: s, persist, until: Instant::now() + d });
        self.keep(&i.pending);
        Ok(())
    }

    pub fn cancel_commit(&self, s: Session, id: Option<&str>) -> Result {
        let mut i = self.inner();
        match &i.pending {
            Some(p) if p.persist.as_deref() == id && (id.is_some() || p.by == s) => {}
            _ => return Err(Refusal::new("invalid-value", "", "no such commit is to be confirmed")),
        }
        i.pending = None;
        self.keep(&None);
        drop(i);
        self.line.change("commit cancel").map(drop).map_err(failed)
    }

    /// Make data the running configuration. Returns after all is done.
    pub fn replace(&self, n: &Node, confirm: Confirm, comment: &str) -> Result {
        self.change(&|to| {
            to.clone_from(n);
            Ok(())
        }, confirm, comment)
    }

    pub fn copy(&self, from: Option<Datastore>, inline: Option<&Node>, to: Datastore, s: Session) -> Result {
        self.allowed(to, s)?;
        match (from, to) {
            (Some(a), b) if a == b => Err(Refusal::new("invalid-value", "", "source and target are the same")),
            (Some(Datastore::Running), Datastore::Startup) => self.ask("write memory").map(drop).map_err(failed),
            (_, Datastore::Startup) => Err(Refusal::new("operation-not-supported", "", "only the running configuration can become the one at start")),
            (Some(Datastore::Startup), Datastore::Running) => self.line.change("configuration reload").map(drop).map_err(failed),
            (from, to) => {
                let n = match (from, inline) {
                    (Some(d), _) => self.get(d)?,
                    (None, Some(n)) => check_form(n)?,
                    (None, None) => return Err(Refusal::new("missing-element", "", "no source")),
                };
                if to == Datastore::Running {
                    return self.replace(&n, Confirm::Leave, "");
                }
                self.inner().candidate = Some(n);
                Ok(())
            }
        }
    }

    fn file(&self, text: &str) -> Result<PathBuf> {
        static N: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        let n = N.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let p = self.settings.run_dir.join(format!("northbound-{}-{n}.conf", std::process::id()));
        let e = |e: std::io::Error| failed(format!("{}: {e}", p.display()));
        // It can have passwords in it.
        let mut f = std::fs::OpenOptions::new().create(true).truncate(true).write(true).mode(0o600).open(&p).map_err(e)?;
        f.write_all(text.as_bytes()).map_err(e)?;
        Ok(p)
    }

    fn change(&self, f: &dyn Fn(&mut Node) -> Result, confirm: Confirm, comment: &str) -> Result {
        let _one = self.order.lock();
        for _ in 0..5 {
            let (text, c) = self.running()?;
            let mut n = Node::read(&c.tree);
            f(&mut n)?;
            let new = c.with(&check_form(&n)?.write().0).map_err(refused)?;
            let last = self.archived().last().map(|a| a.0);
            let p = self.file(&new)?;
            let confirm = match confirm {
                Confirm::Leave => String::new(),
                Confirm::Now => " confirm".into(),
                Confirm::Within(d) => format!(" confirmed {}", d.as_secs()),
            };
            let r = self.line.change(&format!("configuration apply {} since {} strict{confirm}", p.display(), checksum(&text)));
            let _ = std::fs::remove_file(&p);
            match r {
                Ok(_) => {
                    self.note(comment, last);
                    return Ok(());
                }
                Err(e) if e.contains(CHANGED) => {}
                // By a user of the command line or another program.
                Err(e) if e.starts_with("the configuration is locked by") => return Err(Refusal::new("in-use", "", e)),
                Err(e) => return Err(failed(e)),
            }
        }
        Err(failed("the configuration changes all the time"))
    }

    // The history is that of the command line. What clients say about their changes is
    // kept next to it.

    fn notes(&self) -> PathBuf {
        self.settings.state_dir.join("history").join("northbound")
    }

    /// Nothing is archived if nothing has changed.
    fn note(&self, comment: &str, before: Option<u32>) {
        let Some(t) = self.archived().pop().filter(|t| Some(t.0) != before) else { return };
        let mut lines: Vec<String> = std::fs::read_to_string(self.notes()).unwrap_or_default().lines().map(String::from).collect();
        lines.retain(|l| !l.starts_with(&format!("{} ", t.0)));
        lines.push(format!("{} {}", t.0, comment.replace(['\n', '\r'], " ")));
        let from = lines.len().saturating_sub(100);
        let _ = std::fs::write(self.notes(), lines[from..].join("\n") + "\n");
    }

    fn archived(&self) -> Vec<(u32, String)> {
        let t = self.ask("show configuration archive").unwrap_or_default();
        t.lines().filter_map(|l| l.trim().split_once(' ')).filter_map(|(n, d)| Some((n.parse().ok()?, d.trim().into()))).collect()
    }

    pub fn transactions(&self) -> Vec<Transaction> {
        let notes = std::fs::read_to_string(self.notes()).unwrap_or_default();
        let notes: BTreeMap<u32, &str> = notes.lines().filter_map(|l| l.split_once(' ')).filter_map(|(n, c)| Some((n.parse().ok()?, c))).collect();
        self.archived()
            .into_iter()
            .map(|(id, date)| Transaction { id, date, client: if notes.contains_key(&id) { "northbound" } else { "cli" }.into(), comment: notes.get(&id).unwrap_or(&"").to_string() })
            .collect()
    }

    pub fn transaction(&self, id: u32) -> Option<Node> {
        let t = std::fs::read_to_string(self.settings.state_dir.join("history").join(format!("{id}.conf"))).ok()?;
        Some(Node::read(&Config::read(&t).tree))
    }
}

/// Reasons why data cannot become the configuration.
fn refused(e: Vec<String>) -> Refusal {
    Refusal::new("operation-failed", "", e.join("; "))
}

/// Whether the values are of their types; returns them in the usual form.
pub fn check_form(n: &Node) -> Result<Node> {
    let (t, bad) = n.write();
    match bad.into_iter().next() {
        Some(b) => Err(Refusal::new("invalid-value", "", b)),
        None => Ok(Node::read(&t)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{BufRead, BufReader};
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::Arc;

    /// Another process knows the persist-id, and nobody is taken for somebody else.
    #[test]
    fn processes_come_and_go() {
        let dir = std::env::temp_dir().join(format!("northbound-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let vtysh = dir.join("vtysh");
        let l = UnixListener::bind(&vtysh).unwrap();
        // A command line that does everything, with what it was told to do.
        let asked = Arc::new(Mutex::new(vec![]));
        let to = asked.clone();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut line = String::new();
                let mut s = BufReader::new(s.unwrap());
                while s.read_line(&mut line).is_ok_and(|n| n > 0) {
                    if !line.starts_with("show") {
                        to.lock().unwrap().push(line.split(['/', '\n']).next().unwrap().to_string());
                    }
                    line.clear();
                    s.get_mut().write_all(b"\x000# \n").unwrap();
                }
            }
        });
        let asked = || std::mem::take(&mut *asked.lock().unwrap());
        let start = || Store::new(Settings { vtysh: vtysh.clone(), run_dir: dir.clone(), state_dir: dir.clone(), startup: dir.join("none") });
        let within = |secs, id: Option<&str>| Some((Duration::from_secs(secs), id.map(String::from)));

        let s = start();
        let a = s.new_session();
        s.commit(a, within(60, Some("my id")), None).unwrap();
        assert_eq!(std::fs::metadata(s.kept()).unwrap().permissions().mode() & 0o777, 0o600);
        assert_eq!(asked().len(), 1);
        std::thread::sleep(Duration::from_millis(1100));
        let s = start();
        let b = s.new_session();
        assert!(b > a);
        let left = s.inner().pending.as_ref().unwrap().until - Instant::now();
        assert!(left < Duration::from_secs(59) && left > Duration::from_secs(40), "{left:?}");
        s.commit(b, None, None).unwrap_err();
        s.commit(b, None, Some("your id")).unwrap_err();
        assert!(s.lock(Datastore::Running, b).is_err());
        // Its own sessions have nothing to do with it.
        s.end_session(b);
        assert!(asked().is_empty());
        s.commit(b, None, Some("my id")).unwrap();
        assert_eq!(asked(), ["commit"]);
        // It is confirmed, for the next one as well.
        start().commit(b, None, Some("my id")).unwrap_err();

        s.commit(b, within(60, Some("other")), None).unwrap();
        start().cancel_commit(b, Some("other")).unwrap();
        assert_eq!(asked().last().unwrap(), "commit cancel");
        start().cancel_commit(b, Some("other")).unwrap_err();

        // Too late, or without an id.
        start().commit(b, within(0, Some("late")), None).unwrap();
        start().commit(b, None, Some("late")).unwrap_err();
        start().commit(b, within(60, None), None).unwrap();
        assert!(start().inner().pending.is_none());
        std::fs::remove_dir_all(dir).unwrap();
    }
}
