//! Packet filters, written with `nft` as whole tables. This takes a while, so a
//! thread of its own does it, always with the latest state.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Sender};

type Done = Box<dyn Fn(String, Option<String>) + Send>;

pub struct Filters {
    /// All tables that this one may create: family and name.
    names: &'static [&'static str],
    /// Called with what has been written, and why it, or a rule of it, could not be.
    done: Option<Done>,
    tx: Option<Sender<String>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// What was asked for last.
    last: String,
    pub on_start: super::ThreadStart,
}

/// Those that follow from the state of the server.
pub const TABLES: [&str; 4] = ["inet frr_evpn", "bridge frr_evpn", "inet frr_flowspec", "inet frr_pbr"];

/// The rule that an error message is about: its line in the text, from 0.
fn culprit(text: &str, error: &str) -> Option<usize> {
    let n: usize = error.split_once("stdin:")?.1.split(':').next()?.parse().ok()?;
    // Not the beginning or end of a chain.
    let whole = |l: &str| !l.trim().is_empty() && l.matches('{').count() == l.matches('}').count() && !l.contains("type filter") && !l.contains("table ");
    text.lines().nth(n.checked_sub(1)?).filter(|l| whole(l)).map(|_| n - 1)
}

/// `old`: what is there now, as far as known. Older kernels cannot do all that rules can
/// say. One that they refuse must not take the others along; it is what this returns.
fn apply(names: &[&str], tables: &str, old: &str) -> io::Result<Option<String>> {
    let mut left = tables.to_string();
    let mut refused = None;
    for _ in 0..100 {
        let text = replacement(names, &left, old);
        let Err(e) = run(&text) else { return Ok(refused) };
        let error = e.to_string();
        let Some(n) = culprit(&text, &error) else { return Err(e) };
        let bad = text.lines().nth(n).unwrap_or("").trim();
        crate::log!("packet filters: the kernel refuses a rule, which has no effect: {bad} ({error})");
        refused.get_or_insert(format!("the kernel refuses a rule: {error}"));
        // Before the tables there are lines for the old ones.
        let before = text.lines().count() - left.lines().count();
        left = left.lines().enumerate().filter(|(i, _)| i + before != n).flat_map(|(_, l)| [l, "\n"]).collect();
    }
    Err(io::Error::other("too many rules that the kernel does not know"))
}

fn replacement(names: &[&str], tables: &str, old: &str) -> String {
    // Declaring a table first makes it safe to delete it. All of this is one
    // transaction.
    let mut text = String::new();
    // Not all kernels know all families, so leave the others alone.
    for t in names.iter().filter(|t| tables.contains(*t) || old.contains(*t)) {
        text += &format!("table {t}\ndelete table {t}\n");
    }
    text + tables
}

fn run(text: &str) -> io::Result<()> {
    let mut c = Command::new("nft").args(["-f", "-"]).stdin(Stdio::piped()).stdout(Stdio::null()).stderr(Stdio::piped()).spawn()
        .map_err(|e| io::Error::new(e.kind(), format!("cannot run nft: {e}")))?;
    let mut err = String::new();
    // A dropped pipe is explained by the error output.
    let _ = c.stdin.take().expect("piped").write_all(text.as_bytes());
    c.stderr.take().expect("piped").read_to_string(&mut err)?;
    if c.wait()?.success() { Ok(()) } else { Err(io::Error::other(err.lines().next().unwrap_or("nft failed").to_string())) }
}

impl Filters {
    pub fn new(names: &'static [&'static str], on_start: super::ThreadStart, done: Option<Done>) -> Filters {
        Filters { names, done, tx: None, thread: None, last: String::new(), on_start }
    }

    /// To be called first: replaces the tables of a previous run.
    pub fn start(&mut self, tables: String) {
        self.last = "unknown".into();
        self.set(tables);
    }

    pub fn active(&self) -> bool {
        !self.last.is_empty()
    }

    pub fn set(&mut self, tables: String) {
        if tables == self.last {
            return;
        }
        self.last = tables.clone();
        if self.tx.is_none() {
            let (tx, rx) = channel::<String>();
            let (start, names, done) = (self.on_start.clone(), self.names, self.done.take());
            let t = std::thread::Builder::new().name("filters".into()).spawn(move || {
                (start.0)();
                let mut old = Command::new("nft").args(["list", "tables"]).output().map_or(String::new(), |o| String::from_utf8_lossy(&o.stdout).into_owned());
                while let Ok(mut t) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        t = newer;
                    }
                    let mut error = None;
                    if names.iter().any(|n| t.contains(n) || old.contains(n)) {
                        match apply(names, &t, &old) {
                            Ok(refused) => {
                                old = t.clone();
                                error = refused;
                            }
                            Err(e) => {
                                crate::log!("packet filters: {e}");
                                error = Some(e.to_string());
                            }
                        }
                    }
                    if let Some(f) = &done {
                        f(t, error);
                    }
                }
            });
            match t {
                Ok(t) => (self.tx, self.thread) = (Some(tx), Some(t)),
                Err(e) => return crate::log!("packet filters: {e}"),
            }
        }
        if let Some(tx) = &self.tx {
            let _ = tx.send(tables);
        }
    }

    /// Remove everything and wait until that is done.
    pub fn stop(&mut self) {
        if !self.last.is_empty() {
            self.set(String::new());
        }
        self.tx = None;
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_rule_at_fault() {
        let t = "table inet t {\n chain c {\n  type filter hook prerouting priority -150;\n  ip saddr 10.0.0.1 drop\n  meta l4proto { 6, 17 } drop\n }\n}\n";
        let at = |n: u32| culprit(t, &format!("/dev/stdin:{n}:3-9: Error: Could not process rule: Operation not supported"));
        assert_eq!([at(1), at(3), at(4), at(5), at(6), at(9)], [None, None, Some(3), Some(4), None, None]);
        assert_eq!(culprit(t, "nft failed"), None);
    }
}
