//! The traffic engineering database: what link state protocols know of the network, for
//! others that compute paths or pass it on (SR policies, BGP-LS).
//!
//! A protocol that has it keeps a [`Database`] and offers it as [`Provider`]:
//!
//! ```ignore
//! let ted = Database::new(move |wanted| tx.send(Msg::Ted(wanted)));
//! let sub = ctx.services().provide(Arc::new(Provider::<ISIS>(ted.clone())));
//! // while it is wanted, after each change of the link state database:
//! ted.publish(origin, topology);
//! // when an area, a level or the instance has ended:
//! ted.withdraw(&origin);
//! ```
//!
//! What is published is the whole state; only the differences are sent. While nobody wants
//! it nothing is kept, and nothing has to be computed.
//!
//! Users call [`watch`], and may keep everything in a [`View`].

pub mod ipc;
mod keep;
mod model;

pub use model::*;
use serde::{Deserialize, Serialize};
use module_api::{Services, Subscription};
use rib_api::wire::lock;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// This and everything in it goes from one process to another of a different version: only new
/// variants of enums are possible, at their end.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq)]
pub enum Event {
    /// The first one for an origin has everything there is, even if that is nothing.
    /// Afterwards the state is complete again.
    Update { origin: Origin, changes: Vec<Change> },
    /// There is nothing from this origin any more.
    Gone(Origin),
    /// Everything from this protocol is to be forgotten: it has ended, or the connection to
    /// it. If it is still there, or again, all comes anew.
    Closed,
}

/// Must neither block nor call the database.
pub type Sink = Box<dyn Fn(Event) + Send + Sync>;

pub trait Ted: Send + Sync {
    /// First comes what is there, then every change. Ends when the result is dropped.
    fn watch(&self, sink: Sink) -> Box<dyn Send + Sync>;
}

/// The database of one protocol, as a service. The number is one of the constants below.
pub struct Provider<const P: usize>(pub Arc<dyn Ted>);

pub const OSPF: usize = Protocol::Ospf as usize;
pub const OSPF6: usize = Protocol::Ospf6 as usize;
pub const ISIS: usize = Protocol::Isis as usize;
pub const FABRIC: usize = Protocol::Fabric as usize;

/// How long the next one who has the database may take to repeat what is known of it. So
/// nothing changes for users when the process of a protocol is replaced, or starts again and
/// soon has its neighbours back.
const KEEP: Duration = Duration::from_secs(15);

/// Watch the databases of some protocols, whenever they run. Ends when the result is
/// dropped, which must not happen in the sink.
pub fn watch(services: &Services, from: &[Protocol], sink: impl Fn(Protocol, Event) + Send + Sync + 'static) -> Vec<Subscription> {
    watch_and_keep(services, from, KEEP, &View::default(), sink)
}

/// The same for a user that knows all this already, from the process before it. It hears
/// only of what is new, and what has gone.
pub fn watch_on(services: &Services, from: &[Protocol], known: &View, sink: impl Fn(Protocol, Event) + Send + Sync + 'static) -> Vec<Subscription> {
    watch_and_keep(services, from, KEEP, known, sink)
}

fn watch_and_keep(services: &Services, from: &[Protocol], keep: Duration, known: &View, sink: impl Fn(Protocol, Event) + Send + Sync + 'static) -> Vec<Subscription> {
    let sink = Arc::new(sink);
    let one = |p: &Protocol| {
        let known = known.0.iter().filter(|(o, _)| o.protocol == *p).map(|(o, t)| (o.clone(), t.clone())).collect();
        match p {
            Protocol::Ospf => follow::<OSPF>(services, keep, known, sink.clone()),
            Protocol::Ospf6 => follow::<OSPF6>(services, keep, known, sink.clone()),
            Protocol::Isis => follow::<ISIS>(services, keep, known, sink.clone()),
            Protocol::Fabric => follow::<FABRIC>(services, keep, known, sink.clone()),
        }
    };
    from.iter().map(one).collect()
}

fn follow<const P: usize>(services: &Services, keep: Duration, known: BTreeMap<Origin, Topology>, sink: Arc<dyn Fn(Protocol, Event) + Send + Sync>) -> Subscription {
    let now = Mutex::new(None);
    let to = keep::End(keep::Keeper::new(keep, move |e| sink(Protocol::ALL[P], e)));
    to.0.knows(known);
    services.watch::<Provider<P>>(move |p| {
        let mut now = lock(&now);
        // Nothing of the old one may come after this.
        if now.take().is_some() {
            to.0.close();
        }
        if p.is_some() {
            to.0.found();
        }
        let to = to.0.clone();
        *now = p.map(|p| p.0.watch(Box::new(move |e| to.handle(e))));
    })
}

// ---- the side that has the data ----

#[derive(Default)]
struct State {
    all: BTreeMap<Origin, Topology>,
    sinks: Vec<(u64, Sink)>,
    next: u64,
}

struct Shared {
    state: Mutex<State>,
    wanted: Box<dyn Fn(bool) + Send + Sync>,
}

/// Cheap to clone; all clones are the same database.
#[derive(Clone)]
pub struct Database(Arc<Shared>);

struct Watcher(u64, Arc<Shared>);

impl Database {
    /// `wanted` is told when the first user comes, and when the last one has left. Then
    /// everything is to be published anew, or no longer. It must not call the database.
    pub fn new(wanted: impl Fn(bool) + Send + Sync + 'static) -> Database {
        Database(Arc::new(Shared { state: Mutex::default(), wanted: Box::new(wanted) }))
    }

    pub fn is_wanted(&self) -> bool {
        !lock(&self.0.state).sinks.is_empty()
    }

    /// All that is known from this origin now. Does nothing while nobody wants it.
    pub fn publish(&self, origin: Origin, new: Topology) {
        let mut s = lock(&self.0.state);
        if s.sinks.is_empty() {
            return;
        }
        let old = s.all.get(&origin);
        let changes = new.changes_since(old.unwrap_or(&Topology::default()));
        if old.is_some() && changes.is_empty() {
            return;
        }
        let e = Event::Update { origin: origin.clone(), changes };
        s.sinks.iter().for_each(|(_, f)| f(e.clone()));
        s.all.insert(origin, new);
    }

    pub fn withdraw(&self, origin: &Origin) {
        let mut s = lock(&self.0.state);
        if s.all.remove(origin).is_some() {
            s.sinks.iter().for_each(|(_, f)| f(Event::Gone(origin.clone())));
        }
    }
}

impl Ted for Database {
    fn watch(&self, sink: Sink) -> Box<dyn Send + Sync> {
        let mut s = lock(&self.0.state);
        for (origin, t) in &s.all {
            sink(Event::Update { origin: origin.clone(), changes: t.changes_since(&Topology::default()) });
        }
        s.next += 1;
        let id = s.next;
        s.sinks.push((id, sink));
        if s.sinks.len() == 1 {
            (self.0.wanted)(true);
        }
        Box::new(Watcher(id, self.0.clone()))
    }
}

impl Drop for Watcher {
    fn drop(&mut self) {
        let mut s = lock(&self.1.state);
        s.sinks.retain(|x| x.0 != self.0);
        if s.sinks.is_empty() {
            s.all.clear();
            (self.1.wanted)(false);
        }
    }
}

// ---- the side that uses it ----

/// Everything from all origins.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct View(pub BTreeMap<Origin, Topology>);

impl View {
    pub fn handle(&mut self, from: Protocol, e: Event) {
        match e {
            Event::Update { origin, changes } => self.0.entry(origin).or_default().apply(changes),
            Event::Gone(origin) => drop(self.0.remove(&origin)),
            Event::Closed => self.0.retain(|o, _| o.protocol != from),
        }
    }
}

#[cfg(test)]
mod tests;
