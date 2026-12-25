//! Packet filters, written with `nft` as whole tables. This takes a while, so a
//! thread of its own does it, always with the latest state.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::Arc;

type Done = Box<dyn Fn(String, Option<String>) + Send>;

pub struct Filters {
    /// All tables that this one may create: family and name.
    names: &'static [&'static str],
    /// Called with what has been written, and why it could not be.
    done: Option<Done>,
    tx: Option<Sender<(u64, String, Vec<&'static str>)>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// What was asked for last.
    last: String,
    /// How often something was asked for, and how much of that has been dealt with.
    asked: u64,
    settled: Arc<AtomicU64>,
    /// Tables of a previous run that stay as they are for now.
    keep: Vec<&'static str>,
    pub on_start: super::ThreadStart,
}

/// Those that follow from the state of the server.
pub const TABLES: [&str; 4] = [EVPN[0], EVPN[1], FLOWS, "inet frr_pbr"];
pub const EVPN: [&str; 2] = ["inet frr_evpn", "bridge frr_evpn"];
pub const FLOWS: &str = "inet frr_flowspec";

/// The tables in the kernel, one per line.
fn there() -> String {
    Command::new("nft").args(["list", "tables"]).output().map_or(String::new(), |o| String::from_utf8_lossy(&o.stdout).into_owned())
}

/// `text` without the tables `names`.
fn without(text: &str, names: &[&str]) -> String {
    text.split_inclusive("\n}\n").filter(|t| !names.iter().any(|n| t.starts_with(&format!("table {n} ")))).collect()
}

/// `old`: what is there now, as far as known.
fn apply(names: &[&str], tables: &str, old: &str) -> io::Result<()> {
    // Declaring a table first makes it safe to delete it. All of this is one
    // transaction.
    let mut text = String::new();
    // Not all kernels know all families, so leave the others alone.
    for t in names.iter().filter(|t| tables.contains(*t) || old.contains(*t)) {
        text += &format!("table {t}\ndelete table {t}\n");
    }
    text += tables;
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
        Filters { names, done, tx: None, thread: None, last: String::new(), asked: 0, settled: Arc::default(), keep: vec![], on_start }
    }

    /// To be called first, if at all. What a previous run has left goes with the next `set`,
    /// but those of `names` stay until `release`, as what they are made from comes from
    /// elsewhere. Returns those of them that are there.
    pub fn keep_old(&mut self, names: &[&'static str]) -> Vec<&'static str> {
        let old = there();
        self.keep = names.iter().copied().filter(|n| old.contains(n)).collect();
        if self.names.iter().any(|n| old.contains(n)) {
            self.last = "unknown".into();
        }
        self.keep.clone()
    }

    /// The next `set` replaces these.
    pub fn release(&mut self, names: &[&str]) {
        let n = self.keep.len();
        self.keep.retain(|k| !names.contains(k));
        if self.keep.len() != n {
            self.last = "unknown".into();
        }
    }

    /// Replaces the tables of a previous run.
    pub fn start(&mut self, tables: String) {
        self.replace_next();
        self.set(tables);
    }

    /// The next `set` replaces what a previous run has left, in one step. To be used instead of
    /// `start` if it is not known yet by what: there must not be a moment without a filter.
    pub fn replace_next(&mut self) {
        self.keep.clear();
        self.last = "unknown".into();
    }

    /// The kernel does not have yet what was asked for last.
    pub fn pending(&self) -> bool {
        self.settled.load(Ordering::Acquire) != self.asked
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
            let (tx, rx) = channel::<(u64, String, Vec<&'static str>)>();
            let (start, names, done, settled) = (self.on_start.clone(), self.names, self.done.take(), self.settled.clone());
            let t = std::thread::Builder::new().name("filters".into()).spawn(move || {
                (start.0)();
                let mut old = there();
                while let Ok((mut n, mut t, mut kept)) = rx.recv() {
                    while let Ok(newer) = rx.try_recv() {
                        (n, t, kept) = newer;
                    }
                    let names: Vec<&str> = names.iter().copied().filter(|n| !kept.contains(n)).collect();
                    if !kept.is_empty() {
                        t = without(&t, &kept);
                    }
                    let mut error = None;
                    if names.iter().any(|n| t.contains(n) || old.contains(n)) {
                        match apply(&names, &t, &old) {
                            Ok(()) => old = t.clone() + &kept.join("\n"),
                            Err(e) => {
                                crate::log!("packet filters: {e}");
                                error = Some(e.to_string());
                            }
                        }
                    }
                    settled.store(n, Ordering::Release);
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
            self.asked += 1;
            let _ = tx.send((self.asked, tables, self.keep.clone()));
        }
    }

    /// Remove everything and wait until that is done.
    pub fn stop(&mut self) {
        self.keep.clear();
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
    fn tables_left_out() {
        let [a, b, c] = ["inet a", "bridge a", "inet b"].map(|n| format!("table {n} {{\n chain x {{\n  drop\n }}\n chain in {{\n  jump x\n }}\n}}\n"));
        let all = format!("{a}{b}{c}");
        assert_eq!(without(&all, &[]), all);
        assert_eq!(without(&all, &["bridge a"]), format!("{a}{c}"));
        assert_eq!(without(&all, &["inet a", "inet b", "inet c"]), b);
    }
}
