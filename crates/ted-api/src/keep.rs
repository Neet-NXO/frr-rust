//! What a user knows of a protocol stays for a while when its process has gone. As a rule
//! another one comes soon and knows the same, or learns it from its neighbours.

use crate::{Change, Event, Origin, Topology};
use rib_api::wire::lock;
use std::collections::BTreeMap;
use std::sync::{Arc, Condvar, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// How long there may be nobody who has the database.
const GONE: Duration = Duration::from_secs(3);

/// Between a user and the database of one protocol, wherever that is.
pub struct Keeper {
    keep: Duration,
    state: Mutex<State>,
    changed: Condvar,
}

struct State {
    /// `None`: the user wants no more.
    sink: Option<Box<dyn Fn(Event) + Send + Sync>>,
    /// What the user has been told.
    known: BTreeMap<Origin, Topology>,
    /// The one who said it has gone. Until when the next one may take its time, and what
    /// that has said.
    next: Option<(Instant, BTreeMap<Origin, Topology>)>,
    timer: bool,
}

impl State {
    fn tell(&mut self, e: Event) {
        match &e {
            Event::Update { origin, changes } => self.known.entry(origin.clone()).or_default().apply(changes.clone()),
            Event::Gone(o) => drop(self.known.remove(o)),
            Event::Closed => self.known.clear(),
        }
        if let Some(f) = &self.sink {
            f(e);
        }
    }

    /// From now on only the next one counts.
    fn settle(&mut self) {
        let Some((_, mut next)) = self.next.take() else { return };
        if next.is_empty() {
            return self.tell(Event::Closed);
        }
        for origin in self.known.keys().cloned().collect::<Vec<_>>() {
            let changes = next.remove(&origin).map(|t| t.changes_since(&self.known[&origin]));
            match changes {
                None => self.tell(Event::Gone(origin)),
                Some(changes) if changes.is_empty() => {}
                Some(changes) => self.tell(Event::Update { origin, changes }),
            }
        }
    }
}

impl Keeper {
    pub fn new(keep: Duration, sink: impl Fn(Event) + Send + Sync + 'static) -> Arc<Keeper> {
        let state = State { sink: Some(Box::new(sink)), known: BTreeMap::new(), next: None, timer: false };
        Arc::new(Keeper { keep, state: Mutex::new(state), changed: Condvar::new() })
    }

    pub fn handle(self: &Arc<Self>, e: Event) {
        let mut s = lock(&self.state);
        let s = &mut *s;
        match (e, &mut s.next) {
            (Event::Closed, _) => self.lost(s),
            (Event::Update { origin, mut changes }, Some((until, next))) => {
                if !next.contains_key(&origin) {
                    *until = Instant::now() + self.keep;
                }
                next.entry(origin.clone()).or_default().apply(changes.clone());
                // What is missing can still come.
                let known = s.known.get(&origin);
                changes.retain(|c| known.is_none_or(|k| !k.has(c)));
                if known.is_none() || !changes.is_empty() {
                    s.tell(Event::Update { origin, changes });
                }
            }
            (e, next) => {
                if let (Event::Gone(o), Some((_, next))) = (&e, next) {
                    next.remove(o);
                }
                s.tell(e);
            }
        }
    }

    /// The user has been told all this already, by a process that has gone.
    pub fn knows(self: &Arc<Self>, all: BTreeMap<Origin, Topology>) {
        let mut s = lock(&self.state);
        s.known = all;
        self.lost(&mut s);
    }

    /// The database has gone.
    pub fn close(self: &Arc<Self>) {
        self.lost(&mut lock(&self.state));
    }

    /// There is one, but it may still have to find out what the last one had.
    pub fn found(&self) {
        if let Some((until, _)) = &mut lock(&self.state).next {
            *until = Instant::now() + self.keep;
        }
    }

    fn lost(self: &Arc<Self>, s: &mut State) {
        if s.known.is_empty() {
            return;
        }
        s.next = Some((Instant::now() + self.keep.min(GONE), BTreeMap::new()));
        self.changed.notify_all();
        if !std::mem::replace(&mut s.timer, true) {
            let k = self.clone();
            if std::thread::Builder::new().name("ted-keep".into()).spawn(move || k.wait()).is_err() {
                s.timer = false;
                s.settle();
            }
        }
    }

    fn wait(&self) {
        let mut s = lock(&self.state);
        while let (Some((until, _)), true) = (&s.next, s.sink.is_some()) {
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                s.settle();
            } else {
                s = self.changed.wait_timeout(s, left).unwrap_or_else(PoisonError::into_inner).0;
            }
        }
        s.timer = false;
    }
}

/// Ends it when dropped.
pub struct End(pub Arc<Keeper>);

impl Drop for End {
    fn drop(&mut self) {
        lock(&self.0.state).sink = None;
        self.0.changed.notify_all();
    }
}

impl Topology {
    /// Is it already as this change makes it?
    fn has(&self, c: &Change) -> bool {
        match c {
            Change::Node(k, v) => self.nodes.get(k) == v.as_ref(),
            Change::Link(k, v) => self.links.get(k) == v.as_ref(),
            Change::Prefix(k, v) => self.prefixes.get(k) == v.as_ref(),
        }
    }
}
