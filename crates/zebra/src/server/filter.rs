//! Packet filters, written with `nft` as whole tables. This takes a while, so a
//! thread of its own does it, always with the latest state.

use std::io::{self, Read, Write};
use std::process::{Command, Stdio};
use std::sync::mpsc::{channel, Sender};

type Done = Box<dyn Fn(String, Option<String>) + Send>;

pub struct Filters {
    /// All tables that this one may create: family and name.
    names: &'static [&'static str],
    /// Called with what has been written, and why it could not be.
    done: Option<Done>,
    tx: Option<Sender<String>>,
    thread: Option<std::thread::JoinHandle<()>>,
    /// What was asked for last.
    last: String,
    pub on_start: super::ThreadStart,
}

/// Those that follow from the state of the server.
pub const TABLES: [&str; 4] = ["inet frr_evpn", "bridge frr_evpn", "inet frr_flowspec", "inet frr_pbr"];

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
                            Ok(()) => old = t.clone(),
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
