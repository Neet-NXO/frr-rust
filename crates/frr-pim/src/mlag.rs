//! The module that looks after a pair of routers with common links (MLAG), in a process of
//! its own. It passes on what an entry costs the other router, and what it costs us.
//!
//! If it goes away it is probably about to come back. For some time everything stays as it
//! was then, so that hosts do not notice.

use crate::engine::{Pair, Role};
use mlag_api::{Client, Entry, EntryKey, Event, Mlag, HOLD};
use module_api::handover::maybe_time;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// So long after a connection stands the entries of the other router should all be there.
const REPEAT: Duration = Duration::from_secs(2);

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub conn_downs: u32,
    pub peer_downs: u32,
    pub peer_frr_downs: u32,
    pub add_rx: u32,
    pub add_tx: u32,
    pub del_rx: u32,
    pub del_tx: u32,
    pub status: u32,
}

/// The connection, and what has come through it. The next process gets the latter, so the
/// fields are a format.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    #[serde(skip)]
    service: Option<Arc<dyn Mlag>>,
    #[serde(skip)]
    client: Option<Box<dyn Client>>,
    /// Tells events of the current connection from those of earlier ones.
    #[serde(skip)]
    pub turn: u64,
    /// It has said nothing yet.
    #[serde(skip)]
    new: bool,
    /// Somebody has a use for it.
    #[serde(skip)]
    wanted: bool,
    /// What is known is from before, and valid until then.
    #[serde(with = "maybe_time")]
    until: Option<Instant>,
    #[serde(skip)]
    old: BTreeSet<EntryKey>,
    /// As told by the service, and as it counts.
    #[serde(skip)]
    told: Option<mlag_api::Pair>,
    pair: Option<mlag_api::Pair>,
    pub peers: BTreeMap<EntryKey, u32>,
    ours: BTreeMap<EntryKey, Entry>,
    pub stats: Stats,
    /// Entries of the other router that are new, others or gone.
    #[serde(skip)]
    changed: Vec<(EntryKey, Option<u32>)>,
}

impl Link {
    pub fn connected(&self) -> bool {
        self.client.is_some()
    }
    /// What the engines need to know. None if there is no pair.
    pub fn pair(&self) -> Option<Pair> {
        let p = self.pair.as_ref()?;
        Some(Pair { role: self.role(), peer: p.peer, peer_frr: p.ready, peerlink: p.peerlink.clone(), shared: p.anycast.is_some(), local: p.local, others: p.addresses.clone() })
    }
    pub fn role(&self) -> Role {
        match self.pair.as_ref().map(|p| p.role) {
            Some(mlag_api::Role::Primary) => Role::Primary,
            Some(mlag_api::Role::Secondary) => Role::Secondary,
            _ => Role::None,
        }
    }
    pub fn anycast(&self) -> Option<IpAddr> {
        self.pair.as_ref()?.anycast
    }

    /// Whether somebody has a use for it.
    pub fn want(&mut self, on: bool, v6: bool, sink: impl Fn(u64, Event) + Send + 'static) {
        if on == self.wanted {
            return;
        }
        self.wanted = on;
        if on {
            return self.connect(v6, sink);
        }
        self.client = None;
        self.until = None;
        self.forget();
    }

    /// Go on with what another process knew. The service gets a connection from us when
    /// somebody [wants](Link::want) it.
    pub fn adopt(&mut self, l: Link, now: Instant) {
        *self = Link { service: self.service.take(), ..l };
        self.keep(now);
    }
    /// What is known stays valid for some time.
    fn keep(&mut self, now: Instant) {
        if self.pair.is_some() {
            self.until.get_or_insert(now + HOLD);
            self.old = self.peers.keys().cloned().collect();
        }
    }

    /// The service is there, or gone.
    pub fn service(&mut self, s: Option<Arc<dyn Mlag>>, v6: bool, sink: impl Fn(u64, Event) + Send + 'static, now: Instant) {
        self.closed(now);
        self.service = s;
        if self.wanted {
            self.connect(v6, sink);
        }
    }

    fn connect(&mut self, v6: bool, sink: impl Fn(u64, Event) + Send + 'static) {
        let Some(s) = &self.service else { return };
        self.turn += 1;
        let turn = self.turn;
        let Ok(c) = s.connect(v6, Box::new(move |e| sink(turn, e))) else { return };
        for (k, e) in &self.ours {
            let _ = c.set_entry(k.clone(), Some(*e));
        }
        let _ = c.complete();
        self.client = Some(c);
        self.new = true;
    }

    fn closed(&mut self, now: Instant) {
        if self.client.take().is_none() {
            return;
        }
        self.stats.conn_downs += 1;
        self.told = None;
        self.until = None;
        self.keep(now);
    }

    /// Nothing that was said counts any more.
    fn forget(&mut self) {
        self.told = None;
        self.old.clear();
        self.set_pair(None);
        let gone = std::mem::take(&mut self.peers);
        self.changed.extend(gone.into_keys().map(|k| (k, None)));
    }

    fn set_pair(&mut self, p: Option<mlag_api::Pair>) {
        let was = |f: fn(&mlag_api::Pair) -> bool, p: &Option<mlag_api::Pair>| p.as_ref().is_some_and(f);
        self.stats.peer_downs += u32::from(was(|p| p.peer, &self.pair) && !was(|p| p.peer, &p));
        self.stats.peer_frr_downs += u32::from(was(|p| p.ready, &self.pair) && !was(|p| p.ready, &p));
        self.pair = p;
    }

    pub fn event(&mut self, turn: u64, e: Event, now: Instant) {
        if turn != self.turn {
            return;
        }
        let first = std::mem::take(&mut self.new);
        match e {
            Event::Closed => self.closed(now),
            Event::Pair(p) => {
                self.stats.status += 1;
                self.told = p;
                let sure = self.told.as_ref().is_some_and(|p| p.ready || !p.peer);
                match self.until {
                    // A process that has just started does not know everything at once.
                    Some(_) if !sure => {}
                    // This one knows all entries. They follow now.
                    Some(until) if first => {
                        self.until = Some(until.min(now + REPEAT));
                        self.set_pair(self.told.clone());
                    }
                    _ => self.settle(),
                }
            }
            Event::Entry(k, e) => {
                if e.is_some() { self.stats.add_rx += 1 } else { self.stats.del_rx += 1 };
                self.old.remove(&k);
                let old = match e {
                    Some(e) => self.peers.insert(k.clone(), e.cost),
                    None => self.peers.remove(&k),
                };
                if old != e.map(|e| e.cost) {
                    self.changed.push((k, e.map(|e| e.cost)));
                }
            }
        }
    }

    /// What has been told counts from now on, and only that.
    fn settle(&mut self) {
        self.until = None;
        for k in std::mem::take(&mut self.old) {
            if self.peers.remove(&k).is_some() {
                self.changed.push((k, None));
            }
        }
        self.set_pair(self.told.clone());
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.until
    }
    /// True if something has changed.
    pub fn tick(&mut self, now: Instant) -> bool {
        let over = self.until.is_some_and(|t| t <= now);
        if over {
            self.settle();
        }
        over
    }

    /// Entries of the other router that are others than the last time.
    pub fn news(&mut self) -> Vec<(EntryKey, Option<u32>)> {
        std::mem::take(&mut self.changed)
    }

    /// Tell the other router about an entry of ours: cost, and whether we forward.
    pub fn send(&mut self, vrf: &str, source: IpAddr, group: IpAddr, entry: Option<(u32, bool)>) {
        let k = (vrf.to_string(), source, group);
        let e = entry.map(|(cost, forwarder)| Entry { cost, forwarder });
        match e {
            Some(e) => self.ours.insert(k.clone(), e),
            None => self.ours.remove(&k),
        };
        if let Some(c) = &self.client {
            if e.is_some() { self.stats.add_tx += 1 } else { self.stats.del_tx += 1 };
            let _ = c.set_entry(k, e);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use mlag_api::{Closed, EventSink};
    use std::sync::Mutex;
    use std::time::Duration;

    #[derive(Default)]
    struct Fake(Arc<Mutex<Vec<(EntryKey, Option<Entry>)>>>);
    impl Mlag for Fake {
        fn connect(&self, _: bool, _: EventSink) -> Result<Box<dyn Client>, Closed> {
            Ok(Box::new(Fake(self.0.clone())))
        }
    }
    impl Client for Fake {
        fn set_entry(&self, k: EntryKey, e: Option<Entry>) -> Result<(), Closed> {
            self.0.lock().unwrap().push((k, e));
            Ok(())
        }
        fn complete(&self) -> Result<(), Closed> {
            Ok(())
        }
    }

    #[test]
    fn a_service_comes_and_goes() {
        let ip = |a: &str| a.parse::<IpAddr>().unwrap();
        let k = |g: &str| ("red".to_string(), ip("::"), ip(g));
        let e = |cost| Some(Entry { cost, forwarder: false });
        let (mut l, t, seen) = (Link::default(), Instant::now(), Fake::default());
        let service = || Some(Arc::new(Fake(seen.0.clone())) as Arc<dyn Mlag>);
        l.service(service(), true, |_, _| (), t);
        assert!(!l.connected());
        l.want(true, true, |_, _| ());
        l.send("red", ip("::"), ip("ff0e::1"), Some((9, true)));
        assert_eq!(*seen.0.lock().unwrap(), [(k("ff0e::1"), Some(Entry { cost: 9, forwarder: true }))]);
        assert!(l.connected() && l.pair().is_none());
        let pair = |ready| Event::Pair(Some(mlag_api::Pair { role: mlag_api::Role::Secondary, peer: true, ready, ..Default::default() }));
        l.event(1, Event::Entry(k("ff0e::1"), e(5)), t);
        l.event(1, Event::Entry(k("ff0e::2"), e(6)), t);
        l.event(1, pair(true), t);
        l.event(0, Event::Entry(k("ff0e::9"), e(6)), t);
        assert_eq!(l.news(), [(k("ff0e::1"), Some(5)), (k("ff0e::2"), Some(6))]);
        // Its process starts again. Nobody notices until the new one knows as much.
        l.event(1, Event::Closed, t);
        l.service(None, true, |_, _| (), t);
        assert!(!l.connected() && l.pair().is_some_and(|p| p.peer_frr) && l.deadline() == Some(t + HOLD));
        l.service(service(), true, |_, _| (), t);
        assert_eq!(seen.0.lock().unwrap().len(), 2, "our entry was told again");
        l.event(2, Event::Pair(None), t);
        l.event(2, Event::Entry(k("ff0e::2"), e(7)), t);
        l.event(2, pair(false), t);
        assert!(l.pair().is_some_and(|p| p.peer_frr) && l.news() == [(k("ff0e::2"), Some(7))]);
        l.event(2, pair(true), t);
        assert_eq!((l.news(), l.deadline(), l.stats.peer_downs), (vec![(k("ff0e::1"), None)], None, 0));
        // It does not come back.
        l.service(None, true, |_, _| (), t);
        assert!(!l.tick(t + Duration::from_secs(1)) && l.tick(t + HOLD) && l.pair().is_none());
        assert_eq!((l.news(), l.stats.conn_downs, l.stats.peer_downs, l.stats.peer_frr_downs), (vec![(k("ff0e::2"), None)], 2, 1, 1));
        // Nobody has a use for it.
        l.service(service(), true, |_, _| (), t);
        l.event(3, pair(true), t);
        l.want(false, true, |_, _| ());
        assert!(!l.connected() && l.pair().is_none() && l.deadline().is_none());
    }

    #[test]
    fn format() {
        crate::run::remains::<Link>(
            r#"{"until":null,"pair":{"role":"Primary","peer":true,"ready":true,"peerlink":"p","local":null,"anycast":"10.0.0.1","addresses":[]},
                "peers":{},"ours":{},"stats":{"conn_downs":1,"peer_downs":2,"peer_frr_downs":3,"add_rx":4,"add_tx":5,"del_rx":6,"del_tx":7,"status":8}}"#,
        );
    }

    /// Our process is replaced, or that of the service, or both one after the other. What they
    /// have agreed upon stays.
    #[test]
    fn new_processes() {
        let ip = |a: &str| a.parse::<IpAddr>().unwrap();
        let k = |g: &str| (String::new(), ip("0.0.0.0"), ip(g));
        let (t, second) = (Instant::now(), Duration::from_secs(1));
        let pair = |ready| Some(mlag_api::Pair { role: mlag_api::Role::Primary, peer: true, ready, peerlink: "peer0".into(), ..Default::default() });
        let entry = |g, cost| Event::Entry(k(g), Some(Entry { cost, forwarder: false }));
        let connected = |seen: &Fake| {
            let mut l = Link::default();
            l.service(Some(Arc::new(Fake(seen.0.clone()))), false, |_, _| (), t);
            l
        };
        let first = Fake::default();
        let mut l = connected(&first);
        l.want(true, false, |_, _| ());
        l.send("", ip("0.0.0.0"), ip("239.1.1.1"), Some((9, true)));
        [entry("239.1.1.1", 5), entry("239.1.1.2", 6), Event::Pair(pair(true))].into_iter().for_each(|e| l.event(1, e, t));
        l.news();

        let handed_over = |l: &Link, seen: &Fake| {
            let (mut to, from) = module_api::handover::pair(1).unwrap();
            to.put("mlag", l).unwrap();
            to.finish().unwrap();
            let mut new = connected(seen);
            new.adopt(from().unwrap().next().unwrap().unwrap().get().unwrap(), t);
            assert!(!new.connected() && seen.0.lock().unwrap().is_empty(), "the old one is still there");
            new.want(true, false, |_, _| ());
            new
        };
        for ready_at_once in [false, true] {
            let seen = Fake::default();
            let mut n = handed_over(&l, &seen);
            assert_eq!(*seen.0.lock().unwrap(), [(k("239.1.1.1"), Some(Entry { cost: 9, forwarder: true }))]);
            assert_eq!((n.pair(), n.news(), n.deadline()), (l.pair(), vec![], Some(t + HOLD)));
            if ready_at_once {
                // The service has gone on. It says about the pair first.
                n.event(1, Event::Pair(pair(true)), t);
                assert_eq!((n.pair(), n.news(), n.deadline()), (l.pair(), vec![], Some(t + REPEAT)));
                n.event(1, entry("239.1.1.1", 5), t);
                // The other entry has gone meanwhile.
                assert!(!n.tick(t + second) && n.news().is_empty() && n.tick(t + REPEAT));
            } else {
                // One that has just started, too.
                n.event(1, Event::Pair(pair(false)), t);
                n.event(1, entry("239.1.1.1", 5), t);
                assert_eq!((n.pair(), n.news()), (l.pair(), vec![]));
                n.event(1, Event::Pair(pair(true)), t);
            }
            assert_eq!((n.pair(), n.news(), n.deadline(), n.stats.conn_downs), (l.pair(), vec![(k("239.1.1.2"), None)], None, 0));
        }

        // The service gets a successor, and is never away.
        let next = Fake::default();
        l.service(Some(Arc::new(Fake(next.0.clone()))), false, |_, _| (), t);
        assert!(l.connected() && next.0.lock().unwrap().len() == 1 && l.pair().is_some_and(|p| p.peer_frr));
        l.event(1, Event::Closed, t);
        [Event::Pair(pair(true)), entry("239.1.1.2", 6), entry("239.1.1.1", 5)].into_iter().for_each(|e| l.event(2, e, t));
        assert!(l.tick(t + REPEAT) && l.news().is_empty() && l.pair().is_some_and(|p| p.peer_frr) && l.connected());
        assert_eq!((l.stats.peer_downs, l.stats.peer_frr_downs, first.0.lock().unwrap().len()), (0, 0, 1));
    }
}
