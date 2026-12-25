//! `terminal monitor`: the log messages of all processes on a terminal, as they come.
//! `log monitor LEVEL` says which.
//!
//! Every process passes its messages on only while somebody watches. Nothing waits for a
//! terminal: one that is too slow gets fewer messages, and is told so.

use crate::host::lock;
use crate::logging;
use crate::notices::Notices;
use crate::remote::Remote;
use module_api::log::Level;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Write};
use std::net::Shutdown;
use std::os::unix::net::UnixStream;
use std::sync::mpsc::RecvTimeoutError;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;

/// Which modules a terminal wants to hear of. `None`: all.
type Chosen = Option<BTreeSet<String>>;

#[derive(Default)]
struct State {
    terminals: Vec<(Weak<Notices>, Chosen)>,
    /// What the streams below are for. `None`: there are none.
    level: Option<Level>,
    /// To end those from other processes.
    streams: Vec<UnixStream>,
    /// How often they were started.
    round: u64,
    /// Ours.
    own: Option<u64>,
}

#[derive(Default)]
pub struct Monitors(Mutex<State>);

impl Monitors {
    /// A terminal wants the messages of a module, or of all; or no longer.
    pub fn choose(&self, n: &Arc<Notices>, module: Option<&str>, on: bool) {
        let mut g = lock(&self.0);
        let at = g.terminals.iter().position(|t| std::ptr::eq(t.0.as_ptr(), Arc::as_ptr(n)));
        let old = at.map(|i| g.terminals.remove(i).1);
        let new: Option<Chosen> = match (module, on) {
            (None, true) => Some(None),
            (None, false) => None,
            (Some(m), true) => Some(match old {
                Some(None) => None,
                o => Some(o.flatten().unwrap_or_default().into_iter().chain([m.to_string()]).collect()),
            }),
            // Of all but one there is no list.
            (Some(m), false) => old.map(|o| o.map(|s| s.into_iter().filter(|x| x != m).collect())),
        };
        if let Some(c) = new.filter(|c| c.as_ref().is_none_or(|s| !s.is_empty())) {
            g.terminals.push((Arc::downgrade(n), c));
        }
    }

    /// Start or end the streams, after a change of the terminals or of the level.
    pub fn sync(self: &Arc<Self>, level: Level, all: impl FnOnce() -> Vec<(&'static str, Arc<Remote>)>) {
        let mut g = lock(&self.0);
        g.terminals.retain(|t| t.0.strong_count() > 0);
        let want = (!g.terminals.is_empty()).then_some(level);
        if g.level == want {
            return;
        }
        g.stop();
        g.level = want;
        if want.is_none() {
            return;
        }
        let (id, rx) = logging::follow(level, false);
        g.own = Some(id);
        g.round += 1;
        drop(g);
        let me = self.clone();
        let _ = std::thread::Builder::new().name("monitor".into()).spawn(move || rx.into_iter().for_each(|(m, l)| me.deliver(&m, &l)));
        all().into_iter().for_each(|(name, r)| self.attach(name, &r, false));
    }

    /// A process is there. If somebody watches, it has to know. `new`: it has only just
    /// started, and may have said something already. From the return on nothing is missed.
    pub fn attach(self: &Arc<Self>, name: &'static str, r: &Remote, new: bool) {
        let g = lock(&self.0);
        let (Some(level), round) = (g.level, g.round) else { return };
        // It may take a while to answer, and others go on.
        drop(g);
        let Ok((s, end)) = r.monitor(level, new).and_then(|s| Ok((s.try_clone()?, s))) else { return };
        let mut g = lock(&self.0);
        if g.level.is_none() || g.round != round {
            // Changed meanwhile.
            return;
        }
        g.streams.push(end);
        drop(g);
        let me = self.clone();
        let _ = std::thread::Builder::new().name(format!("{name}-monitor")).spawn(move || {
            // They begin with the time; for the dot see `Remote::monitor`.
            BufReader::new(s).lines().map_while(Result::ok).for_each(|l| me.deliver(name, l.trim_start_matches('.')));
        });
    }

    fn deliver(&self, module: &str, line: &str) {
        let mut g = lock(&self.0);
        g.terminals.retain(|(n, chosen)| {
            let Some(n) = n.upgrade() else { return false };
            if chosen.as_ref().is_none_or(|c| c.contains(module)) {
                n.push(line);
            }
            true
        });
        if g.terminals.is_empty() {
            g.stop();
        }
    }
}

impl State {
    fn stop(&mut self) {
        self.level = None;
        for s in self.streams.drain(..) {
            let _ = s.shutdown(Shutdown::Both);
        }
        if let Some(id) = self.own.take() {
            logging::unfollow(id);
        }
    }
}

/// In the other processes: pass messages on until the management hangs up.
pub fn feed(s: &mut UnixStream, level: Level, all: bool) {
    let (id, rx) = logging::follow(level, all);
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
    logging::unfollow(id);
}
