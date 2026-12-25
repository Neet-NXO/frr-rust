//! The topology table and the Diffusing Update Algorithm, which keeps it free of loops.
//!
//! A destination is *passive* when we have a route, or know that there is none. When the
//! best path is not known to be free of loops (no neighbor on it was ever closer to the
//! destination than we), it becomes *active*: all neighbors are asked, and nothing
//! changes until they have answered.

use crate::packet::{External, Metric, Route, Weights, INFINITY};
use module_api::handover::time;
use proto_rt::SmallMap;
use rib_api::Proto;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;
use std::time::Instant;

/// Interface and address.
pub type Nbr = (u32, Ipv4Addr);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum From {
    /// On this interface.
    Connected(u32),
    Redistributed(Proto),
    /// There are more specific routes.
    Summary,
    Neighbor(Nbr),
}

impl From {
    pub fn neighbor(self) -> Option<Nbr> {
        if let From::Neighbor(n) = self { Some(n) } else { None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Path {
    /// As it was received; for local ones as we use it.
    pub route: Route,
    /// As seen from here.
    pub total: Metric,
    pub distance: u32,
    /// Distance of the neighbor. 0 for local ones.
    pub reported: u32,
}

/// What neighbors get to know of a destination.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Advert {
    pub metric: Metric,
    pub tag: u8,
    pub external: Option<External>,
    /// Not told on this interface, because the route leads there. 0: none.
    pub split: u32,
    /// Only for interfaces that have it configured.
    pub summary: bool,
}

pub const NOTHING: Advert = Advert { metric: Metric::UNREACHABLE, tag: 0, external: None, split: 0, summary: false };

/// How the computation that is under way began, and what has happened since. Named by the
/// numbers of the RFC's state machine.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Origin {
    /// By ourselves, and the distance has grown since.
    A0,
    /// By ourselves.
    A1,
    /// A successor has asked, and the distance has grown since.
    A2,
    /// A successor has asked.
    A3,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Active {
    pub origin: Origin,
    /// The successor that waits for our answer.
    pub asked_by: Option<Nbr>,
    pub waiting: BTreeSet<Nbr>,
    #[serde(with = "time")]
    pub since: Instant,
    /// How often neighbors were asked whether they are still at it, and whether they
    /// have answered the last time.
    pub reminded: BTreeMap<Nbr, (u8, bool)>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Dest {
    pub paths: SmallMap<From, Path>,
    /// The lowest distance since the last time that it was active.
    pub feasible: u32,
    pub distance: u32,
    /// The best one is first.
    pub successors: Vec<From>,
    pub active: Option<Active>,
    /// Current, and as neighbors know it.
    pub advert: Advert,
    pub sent: Advert,
    pub serial: u64,
}

impl Default for Dest {
    fn default() -> Dest {
        Dest { paths: SmallMap::new(), feasible: INFINITY, distance: INFINITY, successors: vec![], active: None, advert: NOTHING, sent: NOTHING, serial: 0 }
    }
}

/// What has to be done after an event.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Todo {
    /// The route or what we tell about it is another one.
    pub changed: bool,
    /// It has become active: ask all neighbors but those on this interface (0: all).
    pub query: Option<u32>,
    /// Now this neighbor gets its answer.
    pub reply: Option<Nbr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Event {
    Update,
    Query,
    Reply,
    /// The path is gone with the neighbor.
    Lost,
}

impl Dest {
    pub fn distance_of(&self, f: From) -> u32 {
        self.paths.get(&f).map_or(INFINITY, |p| p.distance)
    }
    fn nearest(&self) -> u32 {
        self.paths.values().map(|p| p.distance).min().unwrap_or(INFINITY)
    }
    fn is_feasible(&self, p: &Path) -> bool {
        p.reported < self.feasible
    }

    /// Something about a path: a new one, or that there is none.
    pub fn event(&mut self, from: From, path: Option<Path>, ev: Event, neighbors: &BTreeSet<Nbr>, now: Instant) -> Todo {
        let old = self.distance_of(from);
        match path.filter(|p| p.distance != INFINITY) {
            Some(p) => drop(self.paths.insert(from, p)),
            None => drop(self.paths.remove(&from)),
        }
        let new = self.distance_of(from);
        let was = self.successors.contains(&from);
        let sender = from.neighbor();
        let Some(a) = &mut self.active else {
            let query = if ev == Event::Query { sender } else { None };
            let mut t = self.evaluate(query.filter(|_| was), neighbors, now);
            // A successor waits for the end, others do not.
            if query.is_some() && !(was && self.active.is_some()) {
                t.reply = query;
            }
            return t;
        };
        let mut t = Todo::default();
        use Origin::*;
        match ev {
            Event::Query if was && a.asked_by.is_none() => {
                (a.origin, a.asked_by) = (A2, sender);
            }
            Event::Query => t.reply = sender,
            Event::Lost if a.asked_by == sender => {
                a.asked_by = None;
                a.origin = if a.origin == A2 { A0 } else { A1 };
            }
            _ => {}
        }
        if ev != Event::Query && was && new > old {
            a.origin = match a.origin {
                A1 => A0,
                A3 => A2,
                x => x,
            };
        }
        if matches!(ev, Event::Reply | Event::Lost) {
            if let Some(n) = sender {
                a.waiting.remove(&n);
                a.reminded.remove(&n);
            }
        }
        if a.waiting.is_empty() {
            let end = self.finish(neighbors, now);
            // Both only if two different ones ask, and the second is no successor.
            debug_assert!(t.reply.is_none() || end.reply.is_none());
            t = Todo { reply: t.reply.or(end.reply), ..end };
        } else if self.drop_dead_successors() {
            t.changed = true;
        }
        t
    }

    /// While passive: go on, or begin to ask.
    fn evaluate(&mut self, asked_by: Option<Nbr>, neighbors: &BTreeSet<Nbr>, now: Instant) -> Todo {
        let min = self.nearest();
        if min == INFINITY && self.distance == INFINITY {
            return Todo::default();
        }
        if min != INFINITY && self.paths.values().any(|p| p.distance == min && self.is_feasible(p)) {
            return self.settle();
        }
        self.activate(asked_by, neighbors, now)
    }

    fn activate(&mut self, asked_by: Option<Nbr>, neighbors: &BTreeSet<Nbr>, now: Instant) -> Todo {
        // Neighbors where the route leads to do not use us, so there is no need to ask.
        let link = self.successors.first().and_then(|s| s.neighbor()).map_or(0, |n| n.0);
        let best = self.successors.iter().map(|s| self.distance_of(*s)).min().unwrap_or(INFINITY);
        let except = if best != INFINITY || asked_by.is_some() { link } else { 0 };
        self.successors.retain(|s| self.paths.get(s).is_some_and(|p| p.distance == best));
        self.distance = best;
        self.advert = Advert { split: if best == INFINITY { except } else { link }, ..self.describe() };
        self.active = Some(Active {
            origin: if asked_by.is_some() { Origin::A3 } else { Origin::A1 },
            asked_by,
            waiting: neighbors.iter().filter(|n| except == 0 || n.0 != except).copied().collect(),
            since: now,
            reminded: BTreeMap::new(),
        });
        if self.active.as_ref().is_some_and(|a| a.waiting.is_empty()) {
            return self.finish(neighbors, now);
        }
        Todo { changed: true, query: Some(except), reply: None }
    }

    /// Everybody has answered.
    fn finish(&mut self, neighbors: &BTreeSet<Nbr>, now: Instant) -> Todo {
        let Some(a) = self.active.take() else { return Todo::default() };
        if matches!(a.origin, Origin::A1 | Origin::A3) {
            self.feasible = INFINITY;
        } else {
            let min = self.nearest();
            if min == INFINITY || !self.paths.values().any(|p| p.distance == min && self.is_feasible(p)) {
                // What they have answered was about our old distance.
                return self.activate(a.asked_by, neighbors, now);
            }
        }
        Todo { reply: a.asked_by, ..self.settle() }
    }

    /// Take the best path.
    fn settle(&mut self) -> Todo {
        let min = self.nearest();
        self.feasible = self.feasible.min(min);
        let first = self.successors.first().copied();
        let mut all: Vec<From> = self.paths.iter().filter(|(_, p)| p.distance == min && self.is_feasible(p)).map(|p| *p.0).collect();
        // Do not move without need.
        all.sort_by_key(|f| Some(*f) != first);
        self.successors = all;
        self.distance = min;
        self.advert = self.describe();
        Todo { changed: true, ..Todo::default() }
    }

    fn describe(&self) -> Advert {
        let Some((f, p)) = self.successors.first().and_then(|f| Some((f, self.paths.get(f)?))) else { return NOTHING };
        Advert {
            metric: p.total,
            tag: p.route.tag,
            external: p.route.external,
            split: f.neighbor().map_or(0, |n| n.0),
            summary: *f == From::Summary,
        }
    }

    /// While active, packets still go to the old successor, unless it has nothing any more.
    fn drop_dead_successors(&mut self) -> bool {
        let n = self.successors.len();
        self.successors.retain(|s| self.paths.contains_key(s));
        n != self.successors.len()
    }

    /// The paths to use, the best first, that are at most `variance` times as long.
    pub fn usable(&self, variance: u8, paths: u8) -> Vec<(From, &Path)> {
        let path = |f: &From| self.paths.get(f).map(|p| (*f, p));
        let mut v: Vec<(From, &Path)> = self.successors.iter().filter_map(path).collect();
        if self.active.is_none() && variance > 1 && v.first().is_some_and(|f| f.0.neighbor().is_some()) {
            let limit = self.distance as u64 * variance as u64;
            let more = self.paths.iter().filter(|(f, p)| p.distance as u64 <= limit && self.is_feasible(p) && !self.successors.contains(f));
            let mut more: Vec<(From, &Path)> = more.map(|(f, p)| (*f, p)).collect();
            more.sort_by_key(|x| x.1.distance);
            v.extend(more);
        }
        v.truncate(paths as usize);
        v
    }

    /// Nobody needs to know about it any more.
    pub fn is_over(&self) -> bool {
        self.active.is_none() && self.paths.is_empty() && !self.sent.metric.is_reachable()
    }
}

/// A path as it looks from here; `None` if it leads nowhere.
pub fn path(route: Route, link: &Metric, k: &Weights) -> Option<Path> {
    let total = route.metric.over(link);
    let p = Path { route, total, distance: total.distance(k), reported: route.metric.distance(k) };
    (p.distance != INFINITY).then_some(p)
}

/// One of our own.
pub fn local(route: Route, k: &Weights) -> Option<Path> {
    let p = Path { route, total: route.metric, distance: route.metric.distance(k), reported: 0 };
    (p.distance != INFINITY).then_some(p)
}
