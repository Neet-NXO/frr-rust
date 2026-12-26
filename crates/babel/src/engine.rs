//! One Babel router without input and output; what has to be done is left in `out`.
//!
//! A route may only be used if it is *feasible*: closer to its source than anything that we
//! have announced since the source last raised its sequence number. This is what keeps the
//! network free of loops. If all routes are infeasible, the source is asked for a new number.

use crate::config::{Channel, Dir, IfConf, Instance};
use crate::packet::{self, seqno_diff, Msg, RouterId, Update, Writer, CHANNELS, INFINITY};
use filter::Filters;
use module_api::handover::{maybe_time, time};
use module_api::{debug, info};
use proto_rt::ifaces::{ipv4_of, link_local_of};
use proto_rt::{Ifaces, Rng, SmallMap, Timers};
use rib_api::{InterfaceInfo, NextHop, NextHopGroup, Prefix, Proto, RouteAttrs, RouteBatch, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const DISTANCE: u8 = 100;
/// IPv6 and UDP headers.
const OVERHEAD: usize = 48;
/// A neighbor says once per so many hellos what our packets cost.
const HELLOS_PER_IHU: u32 = 3;
const SOURCE_LIFE: Duration = Duration::from_secs(200);
const SOURCE_CHECK: Duration = Duration::from_secs(60);
const RTT_LIFE: Duration = Duration::from_secs(180);
const HOPS: u8 = 64;
/// Requests for a new number are sent so often, with growing pauses.
const TRIES: u32 = 5;
/// The same request is not forwarded twice within this time.
const FORWARDED: Duration = Duration::from_secs(10);
/// New routes have to prove themselves: this is what smoothing begins with.
const UNPROVEN: f64 = 32767.0;

/// Interface and address.
pub type Nbr = (u32, Ipv6Addr);

#[derive(Debug)]
pub enum Out {
    Join { ifindex: u32, on: bool },
    /// `to`: `None` means the group.
    Send { ifindex: u32, src: Ipv6Addr, to: Option<Ipv6Addr>, data: Vec<u8> },
    Routes(RouteBatch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
enum Timer {
    Hello(u32),
    Update(u32),
    /// Send what has been collected.
    Flush(u32),
    /// Repeat what is important.
    Again(u32),
    /// No hello has come; the flag is for those to us alone.
    Missed(Nbr, bool),
    Ihu(Nbr),
    Route(Prefix, Nbr),
    Smooth(Prefix),
    Request(Prefix, RouterId),
    Sources,
}

#[derive(Clone, Debug)]
pub struct Link {
    pub info: InterfaceInfo,
    pub conf: IfConf,
    pub enabled: bool,
    pub running: bool,
    addr: Ipv6Addr,
    /// Next hop for IPv4 routes.
    v4: Option<Ipv4Addr>,
}

/// Which of the last 16 hellos have come; the highest bit is the latest.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
struct History {
    reach: u16,
    expected: Option<u16>,
    interval: Duration,
}

impl History {
    fn hello(&mut self, seqno: u16, interval: u16) {
        let missed = self.expected.map_or(0, |e| seqno_diff(seqno, e));
        match missed {
            // It has started again.
            -16..=16 => {}
            _ => self.reach = 0,
        }
        match missed {
            1..=16 => self.reach = self.reach.checked_shr(missed as u32).unwrap_or(0),
            // We have counted some as missed too early.
            -16..=-1 => self.reach = self.reach.checked_shl(-missed as u32).unwrap_or(0),
            _ => {}
        }
        self.reach = self.reach >> 1 | 0x8000;
        self.expected = Some(seqno.wrapping_add(1));
        self.interval = Duration::from_millis(interval as u64 * 10);
    }
    fn missed(&mut self) {
        self.reach >>= 1;
        self.expected = self.expected.map(|e| e.wrapping_add(1));
    }

    /// What packets from there cost.
    fn cost(&self, c: &IfConf) -> u16 {
        let r = self.reach;
        if c.wired {
            // Two of the last three.
            return if (r >> 13).count_ones() >= 2 { c.cost() } else { INFINITY };
        }
        if r & 0xfff0 == 0 {
            return INFINITY;
        }
        // How many arrive, the latest counting most.
        let share = ((r & 0x8000) >> 2) as u32 + ((r & 0x4000) >> 1) as u32 + (r & 0x3fff) as u32;
        (0x8000 * c.cost() as u32 / (share + 1)).min(INFINITY as u32) as u16
    }
}

/// When a neighbor sent its last hello, on its clock, and when we received it, on ours.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Clock(u32, u32, #[serde(with = "time")] Instant);

/// The average of a metric up to then.
#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Smooth(f64, #[serde(with = "time")] Instant);

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Neighbor {
    hellos: History,
    unicast: History,
    /// What our packets cost, as it says.
    pub txcost: u16,
    /// Microseconds.
    pub rtt: u32,
    #[serde(default, with = "maybe_time")]
    rtt_time: Option<Instant>,
    clock: Option<Clock>,
    /// Of its packets and ours together.
    pub cost: u16,
    #[serde(default, with = "maybe_time")]
    last_dump: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Stage {
    Fresh,
    /// It should have been announced again by now.
    Late,
    /// Kept for a while, in case others still use it.
    Retracted,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Route {
    pub id: RouterId,
    pub seqno: u16,
    /// As announced by the neighbor.
    pub refmetric: u16,
    pub nexthop: IpAddr,
    pub channels: [u8; CHANNELS],
    #[serde(with = "time")]
    pub time: Instant,
    hold: Duration,
    stage: Stage,
    smooth: Smooth,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Dest {
    pub routes: SmallMap<Nbr, Route>,
    pub selected: Option<Nbr>,
    /// Routes of our own, with their metric.
    pub local: Option<u16>,
    /// Interfaces where neighbors believe that we have a route: its source and number.
    told: SmallMap<u32, (RouterId, u16)>,
    /// What we have last announced.
    last: Option<(RouterId, u16)>,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Source {
    seqno: u16,
    metric: u16,
    #[serde(with = "time")]
    used: Instant,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Request {
    seqno: u16,
    tries: u32,
    #[serde(with = "time")]
    since: Instant,
    /// For somebody else: not repeated.
    forwarded: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
enum Installed {
    Via(IpAddr, u32, u16),
    Unreachable,
}

/// This is what a new process gets from an old one, see [`Engine::adopt`]. So the fields that
/// are not skipped, and those of the types in them, are a format: there can be new ones with
/// `serde(default)`, but the others keep their names and meanings.
#[derive(Serialize, Deserialize)]
pub struct Engine {
    pub id: RouterId,
    pub vrf: VrfId,
    #[serde(skip)]
    pub conf: Instance,
    #[serde(skip)]
    filters: Arc<Filters>,
    #[serde(skip)]
    pub debug: Arc<BTreeSet<String>>,
    #[serde(skip)]
    pub links: BTreeMap<u32, Link>,
    pub neighbors: BTreeMap<Nbr, Neighbor>,
    pub table: BTreeMap<Prefix, Dest>,
    sources: BTreeMap<(Prefix, RouterId), Source>,
    requests: BTreeMap<(Prefix, RouterId), Request>,
    foreign: BTreeMap<(Prefix, Proto), u16>,
    /// To be announced per interface. True: even if it was never announced there.
    pending: BTreeMap<u32, BTreeMap<Prefix, bool>>,
    again: BTreeMap<u32, BTreeSet<Prefix>>,
    fib: BTreeMap<Prefix, Installed>,
    /// Of our own routes.
    seqno: u16,
    /// Of the next hello, and how many have been sent.
    hellos: BTreeMap<u32, (u16, u32)>,
    /// Where they begin on an interface.
    first_hello: u16,
    timers: Timers<Timer>,
    #[serde(skip, default = "Rng::from_system")]
    pub rng: Rng,
    /// Our clock for round trip times.
    #[serde(with = "time")]
    epoch: Instant,
    /// What is received has waited for a while: not good for round trip times.
    #[serde(skip)]
    pub late: bool,
    #[serde(skip)]
    batch: RouteBatch,
    #[serde(skip)]
    pub out: Vec<Out>,
}

fn unusable(p: &Prefix) -> bool {
    match p.addr() {
        IpAddr::V4(a) => a.is_loopback() || a.is_multicast() || a.is_link_local() || (a.is_unspecified() && !p.is_default()),
        IpAddr::V6(a) => a.is_loopback() || a.is_multicast() || a.segments()[0] & 0xffc0 == 0xfe80 || (a.is_unspecified() && !p.is_default()),
    }
}

fn plus(a: u16, b: u16) -> u16 {
    a.saturating_add(b)
}

fn centis(ms: u32) -> u16 {
    (ms / 10).clamp(1, 0xffff) as u16
}

impl Engine {
    pub fn new(vrf: VrfId, mut rng: Rng, now: Instant) -> Engine {
        // A number that was used before a restart would need the sequence number of then.
        let mut id = rng.u64().to_be_bytes();
        id[0] = id[0] & 0xfc | 2;
        let mut timers = Timers::default();
        timers.set(Timer::Sources, now + SOURCE_CHECK);
        Engine {
            id: RouterId(id),
            vrf,
            conf: Instance::default(),
            filters: Default::default(),
            debug: Default::default(),
            links: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            table: BTreeMap::new(),
            sources: BTreeMap::new(),
            requests: BTreeMap::new(),
            foreign: BTreeMap::new(),
            pending: BTreeMap::new(),
            again: BTreeMap::new(),
            fib: BTreeMap::new(),
            seqno: rng.u64() as u16,
            hellos: BTreeMap::new(),
            first_hello: 0,
            timers,
            rng,
            epoch: now,
            late: false,
            batch: RouteBatch::new(vrf),
            out: vec![],
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }
    pub fn name(&self, ifindex: u32) -> &str {
        self.links.get(&ifindex).map_or("?", |l| &l.info.name)
    }
    fn logs(&self, what: &str) -> bool {
        self.debug.contains(what) || self.debug.contains("all")
    }
    fn micros(&self, now: Instant) -> u32 {
        now.saturating_duration_since(self.epoch).as_micros() as u32
    }

    // ---- Configuration

    /// Take over the configuration and the state of the interfaces.
    pub fn configure(&mut self, conf: &Instance, filters: &Arc<Filters>, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>, now: Instant) {
        let links = self.links_of(conf, all, ifs);
        let same = |a: &Link, b: &Link| a.running && b.running && a.addr == b.addr;
        let ended: Vec<u32> = self.links.iter().filter(|(i, l)| l.running && !links.get(i).is_some_and(|n| same(l, n))).map(|l| *l.0).collect();
        for i in ended {
            self.goodbye(i);
            self.out.push(Out::Join { ifindex: i, on: false });
            for t in [Timer::Hello(i), Timer::Update(i), Timer::Flush(i), Timer::Again(i)] {
                self.timers.cancel(&t);
            }
            self.pending.remove(&i);
            self.again.remove(&i);
            let gone: Vec<Nbr> = self.neighbors.keys().filter(|n| n.0 == i).copied().collect();
            gone.into_iter().for_each(|n| self.lose(n, now));
            for d in self.table.values_mut() {
                d.told.remove(&i);
            }
            self.table.keys().copied().collect::<Vec<_>>().into_iter().for_each(|p| self.forget(p));
        }
        let old = std::mem::replace(&mut self.links, links);
        let new_lists = conf.lists != self.conf.lists || (!Arc::ptr_eq(filters, &self.filters) && !conf.lists.is_empty());
        let metrics = conf.diversity != self.conf.diversity || conf.factor != self.conf.factor || conf.half_life != self.conf.half_life;
        self.conf = conf.clone();
        self.filters = filters.clone();

        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        for i in running {
            let l = &self.links[&i];
            match old.get(&i).filter(|o| same(o, l)) {
                None => {
                    if self.logs("interface") {
                        debug!("babel: running on {}", l.info.name);
                    }
                    self.out.push(Out::Join { ifindex: i, on: true });
                    self.start(i, now);
                }
                Some(o) if o.conf != l.conf || o.v4 != l.v4 => {
                    if o.conf.hello != l.conf.hello || o.conf.wired != l.conf.wired {
                        self.timers.set(Timer::Hello(i), now);
                    }
                    let here: Vec<Nbr> = self.neighbors.keys().filter(|n| n.0 == i).copied().collect();
                    here.into_iter().for_each(|n| self.update_cost(n, now));
                    self.timers.set(Timer::Update(i), now);
                }
                _ => {}
            }
        }
        if new_lists {
            self.refilter(now);
        }
        let known: BTreeSet<Prefix> = self.foreign.keys().map(|k| k.0).chain(self.table.iter().filter(|d| d.1.local.is_some()).map(|d| *d.0)).collect();
        known.into_iter().for_each(|p| self.update_local(p, now));
        if metrics {
            let all: Vec<Prefix> = self.table.keys().copied().collect();
            all.into_iter().for_each(|p| self.select(p, now));
        }
        self.flush_routes();
    }

    fn links_of(&self, conf: &Instance, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>) -> BTreeMap<u32, Link> {
        let link = |i: &InterfaceInfo| {
            let enabled = conf.interfaces.contains(&i.name);
            let addr = link_local_of(i);
            Link {
                conf: ifs.get(&i.name).map(|c| c.1.clone()).unwrap_or_default(),
                enabled,
                running: enabled && i.oper_up && addr.is_some() && !i.loopback,
                addr: addr.unwrap_or(Ipv6Addr::UNSPECIFIED),
                v4: ipv4_of(i).next().map(|a| a.0),
                info: i.clone(),
            }
        };
        all.ifs.values().filter(|i| i.vrf == self.vrf).map(|i| (i.ifindex, link(i))).collect()
    }

    /// Go on with what another process has written. `joined`: where it receives. Nobody is told
    /// anything; the next [`Engine::configure`] finds out about what is different by then.
    pub fn adopt(&mut self, conf: &Instance, filters: &Arc<Filters>, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>, joined: &BTreeSet<u32>) {
        self.conf = conf.clone();
        self.filters = filters.clone();
        self.batch = RouteBatch::new(self.vrf);
        self.links = self.links_of(conf, all, ifs);
        for (i, l) in &mut self.links {
            l.running &= joined.contains(i);
        }
    }

    /// What is redistributed.
    pub fn foreign(&self) -> impl Iterator<Item = (Prefix, Proto)> + '_ {
        self.foreign.keys().copied()
    }

    fn permits(&self, i: u32, d: Dir, p: &Prefix) -> bool {
        let name = self.name(i);
        self.conf.lists.iter().filter(|((v6, n, dir, _), _)| *v6 == p.is_ipv6() && *dir == d && n.as_ref().is_none_or(|n| n == name)).all(|((.., prefix), list)| {
            let r = if *prefix { self.filters.prefix_list(list, p) } else { self.filters.access_list(list, p) };
            r == Some(true)
        })
    }

    /// Filters have changed: some routes must go, and others are to be sent again.
    fn refilter(&mut self, now: Instant) {
        let mut gone = vec![];
        for (p, d) in &self.table {
            gone.extend(d.routes.iter().filter(|(n, r)| r.refmetric != INFINITY && !self.permits(n.0, Dir::In, p)).map(|(n, _)| (*p, *n)));
        }
        gone.into_iter().for_each(|(p, n)| self.retract(p, n, now));
        let up: Vec<Nbr> = self.neighbors.iter().filter(|n| n.1.cost != INFINITY).map(|n| *n.0).collect();
        up.into_iter().for_each(|n| self.send(n.0, Some(n.1), &[Msg::RouteRequest(None)]));
        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        running.into_iter().for_each(|i| self.timers.set(Timer::Update(i), now));
    }

    /// A selected route of another protocol, or its end.
    pub fn redistributed(&mut self, p: Prefix, proto: Proto, r: Option<&RouteAttrs>, now: Instant) {
        if unusable(&p) || proto == Proto::Babel {
            return;
        }
        match r {
            Some(r) => drop(self.foreign.insert((p, proto), r.metric.min(INFINITY as u32 - 1) as u16)),
            None => drop(self.foreign.remove(&(p, proto))),
        }
        self.update_local(p, now);
        self.flush_routes();
    }

    fn update_local(&mut self, p: Prefix, now: Instant) {
        let wanted = self.foreign.range((p, Proto::Kernel)..).take_while(|(k, _)| k.0 == p);
        let new = wanted.filter(|(k, _)| self.conf.redistribute.contains(&(p.is_ipv6(), k.1))).map(|(_, m)| *m).min();
        if self.table.get(&p).and_then(|d| d.local) != new {
            self.table.entry(p).or_default().local = new;
            self.select(p, now);
        }
    }

    // ---- Costs and metrics

    fn cost_of(&self, n: &Neighbor, l: &Link, now: Instant) -> u16 {
        let rx = n.hellos.cost(&l.conf).min(n.unicast.cost(&l.conf));
        if n.txcost == INFINITY || rx == INFINITY || !l.running {
            return INFINITY;
        }
        let mut c = n.txcost as u32;
        if !l.conf.wired && (n.txcost >= 256 || rx >= 256) {
            // The expected number of transmissions, times 256.
            c = (n.txcost.max(256) as u32 * rx.max(256) as u32 + 128) >> 8;
        }
        c.saturating_add(self.rtt_cost(n, l, now) as u32).min(INFINITY as u32) as u16
    }
    pub fn rxcost(&self, k: &Nbr) -> u16 {
        let (Some(n), Some(l)) = (self.neighbors.get(k), self.links.get(&k.0)) else { return INFINITY };
        n.hellos.cost(&l.conf).min(n.unicast.cost(&l.conf))
    }
    pub fn rtt_cost(&self, n: &Neighbor, l: &Link, now: Instant) -> u16 {
        let c = &l.conf;
        if c.rtt_penalty == 0 || !n.rtt_time.is_some_and(|t| now.saturating_duration_since(t) < RTT_LIFE) {
            return 0;
        }
        let (min, max) = (c.rtt_min as u64 * 1000, c.rtt_max as u64 * 1000);
        let rtt = n.rtt as u64;
        match rtt {
            _ if rtt <= min => 0,
            _ if rtt >= max => c.rtt_penalty,
            _ => (c.rtt_penalty as u64 * (rtt - min) / (max - min)) as u16,
        }
    }
    pub fn reach(n: &Neighbor) -> u16 {
        if n.hellos.reach != 0 { n.hellos.reach } else { n.unicast.reach }
    }

    /// Something about a neighbor has changed.
    fn update_cost(&mut self, k: Nbr, now: Instant) {
        let (Some(n), Some(l)) = (self.neighbors.get(&k), self.links.get(&k.0)) else { return };
        let (old, new) = (n.cost, self.cost_of(n, l, now));
        if old == new {
            return;
        }
        let through: Vec<Prefix> = self.table.iter().filter(|d| d.1.routes.contains_key(&k)).map(|d| *d.0).collect();
        // What it was so far has to go into the averages.
        through.iter().for_each(|p| self.settle(*p, k, now));
        if let Some(n) = self.neighbors.get_mut(&k) {
            n.cost = new;
        }
        if old == INFINITY {
            info!("babel: neighbor {} ({}) is up, cost {new}", k.1, self.name(k.0));
            self.send(k.0, Some(k.1), &[Msg::RouteRequest(None)]);
        } else if new == INFINITY {
            info!("babel: neighbor {} ({}) is not reachable", k.1, self.name(k.0));
        }
        through.into_iter().for_each(|p| self.select(p, now));
    }

    pub fn metric(&self, k: &Nbr, r: &Route) -> u16 {
        let cost = self.neighbors.get(k).map_or(INFINITY, |n| n.cost);
        plus(r.refmetric, cost)
    }

    /// The metric to announce on an interface: less, if the two do not disturb each other.
    fn metric_on(&self, k: &Nbr, r: &Route, i: u32) -> u16 {
        let m = self.metric(k, r);
        if m == INFINITY || !self.conf.diversity || self.disturbs(k, r, i) {
            return m;
        }
        let cost = self.neighbors.get(k).map_or(INFINITY, |n| n.cost) as u32;
        plus(r.refmetric, (cost * self.conf.factor as u32 / 256).max(1) as u16)
    }

    fn disturbs(&self, k: &Nbr, r: &Route, i: u32) -> bool {
        let clash = |a: Channel, b: Channel| match (a, b) {
            (Channel::Noninterfering, _) | (_, Channel::Noninterfering) => false,
            (Channel::Interfering, _) | (_, Channel::Interfering) => true,
            (a, b) => a == b,
        };
        let radio = |i: u32| self.links.get(&i).map_or(Channel::Interfering, |l| l.conf.radio());
        let on = |c: &u8| if *c == 255 { Channel::Interfering } else { Channel::Number(*c) };
        k.0 == i || clash(radio(i), radio(k.0)) || r.channels.iter().take_while(|c| **c != 0).any(|c| clash(radio(i), on(c)))
    }

    fn smoothed(&self, k: &Nbr, r: &Route, now: Instant) -> f64 {
        let m = self.metric(k, r) as f64;
        if self.conf.half_life == 0 || m >= INFINITY as f64 {
            return m;
        }
        let t = now.saturating_duration_since(r.smooth.1).as_secs_f64();
        let v = m + (r.smooth.0 - m) * (-t / self.conf.half_life as f64).exp2();
        if (v - m).abs() < 4.0 { m } else { v }
    }

    /// Fix the average so far, before the metric changes.
    fn settle(&mut self, p: Prefix, k: Nbr, now: Instant) {
        let Some(r) = self.table.get(&p).and_then(|d| d.routes.get(&k)) else { return };
        let v = self.smoothed(&k, r, now).min(UNPROVEN);
        if let Some(r) = self.table.get_mut(&p).and_then(|d| d.routes.get_mut(&k)) {
            r.smooth = Smooth(v, now);
        }
    }

    // ---- Routes

    fn is_feasible(&self, p: Prefix, id: RouterId, seqno: u16, metric: u16) -> bool {
        metric == INFINITY
            || self.sources.get(&(p, id)).is_none_or(|s| {
                let d = seqno_diff(seqno, s.seqno);
                d > 0 || (d == 0 && metric < s.metric)
            })
    }
    pub fn route_is_feasible(&self, p: Prefix, r: &Route) -> bool {
        r.refmetric != INFINITY && self.is_feasible(p, r.id, r.seqno, r.refmetric)
    }

    /// Choose the route to a prefix again, and tell everybody if that matters.
    fn select(&mut self, p: Prefix, now: Instant) {
        let Some(d) = self.table.get(&p) else { return };
        let before = d.selected;
        let mut unproven = false;
        let choice = if d.local.is_some() {
            None
        } else {
            let usable: Vec<(Nbr, u16, f64)> = d.routes.iter().map(|(k, r)| (*k, self.metric(k, r), r)).filter(|(_, m, r)| *m != INFINITY && self.route_is_feasible(p, r)).map(|(k, m, r)| (k, m, self.smoothed(&k, r, now))).collect();
            match usable.iter().find(|u| Some(u.0) == before) {
                None => usable.iter().min_by_key(|u| u.1).map(|u| u.0),
                Some(cur) => {
                    // Others have to be better now, and to have been so for some time.
                    let better = usable.iter().filter(|u| u.1 < cur.1);
                    let proven = better.clone().filter(|u| u.2 < cur.2).min_by(|a, b| a.2.total_cmp(&b.2));
                    unproven = proven.is_none() && better.count() > 0;
                    Some(proven.unwrap_or(cur).0)
                }
            }
        };
        if unproven {
            self.timers.set_if_idle(Timer::Smooth(p), now + Duration::from_secs(1));
        } else {
            self.timers.cancel(&Timer::Smooth(p));
        }
        if let Some(d) = self.table.get_mut(&p) {
            d.selected = choice;
        }
        self.install(p);
        self.trigger(p, now);
        self.forget(p);
    }

    /// Our own announcement of a prefix, before filters: source, number, metric, and
    /// channels.
    fn announcement(&self, p: &Prefix, i: Option<u32>) -> Option<(RouterId, u16, u16, [u8; CHANNELS])> {
        let d = self.table.get(p)?;
        if let Some(m) = d.local {
            return Some((self.id, self.seqno, m, [0; CHANNELS]));
        }
        let k = d.selected?;
        let r = d.routes.get(&k)?;
        let m = i.map_or(self.metric(&k, r), |i| self.metric_on(&k, r, i));
        let mut channels = [0; CHANNELS];
        if self.conf.diversity {
            let radio = match self.links.get(&k.0).map(|l| l.conf.radio()) {
                Some(Channel::Number(n)) => Some(n),
                Some(Channel::Interfering) => Some(255),
                _ => None,
            };
            let all = radio.into_iter().chain(r.channels.iter().copied().take_while(|c| *c != 0));
            channels.iter_mut().zip(all).for_each(|(c, x)| *c = x);
        }
        (m != INFINITY).then_some((r.id, r.seqno, m, channels))
    }

    /// Decide whether a change is worth an update before the next regular one.
    fn trigger(&mut self, p: Prefix, now: Instant) {
        let new = self.announcement(&p, None).map(|a| (a.0, a.2));
        let Some(d) = self.table.get(&p) else { return };
        let old = d.last;
        // Somebody waits for this number.
        let awaited = self.announcement(&p, None).is_some_and(|a| self.requests.get(&(p, a.0)).is_some_and(|r| seqno_diff(a.1, r.seqno) >= 0));
        if awaited {
            if let Some(a) = new {
                self.requests.remove(&(p, a.0));
                self.timers.cancel(&Timer::Request(p, a.0));
            }
        }
        match (old, new) {
            (None, None) => {}
            (None, Some(_)) => self.announce(p, false, now),
            (Some((id, _)), None) => {
                self.announce(p, true, now);
                self.repeat(p, now);
                self.request(p, id, now);
            }
            (Some(o), Some(n)) if o.0 != n.0 => {
                // Switching between sources can cause short loops at others.
                self.announce(p, true, now);
                self.repeat(p, now);
            }
            (Some(_), Some(_)) if awaited => self.announce(p, true, now),
            (Some(o), Some(n)) => {
                // Small changes can wait. So can good ones, as announcing them makes routes
                // infeasible if they do not last.
                let (worse, better) = (n.1.saturating_sub(o.1), o.1.saturating_sub(n.1));
                if worse < 384 && better < 1024 {
                    return;
                }
                self.announce(p, worse >= 512, now);
            }
        }
        if let Some(d) = self.table.get_mut(&p) {
            d.last = new;
        }
    }

    fn announce(&mut self, p: Prefix, urgent: bool, now: Instant) {
        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        for i in running {
            self.pending.entry(i).or_default().entry(p).or_insert(false);
            let ms = if urgent { self.rng.range(5, 40) } else { self.rng.range(50, 500) };
            self.sooner(Timer::Flush(i), now + Duration::from_millis(ms));
        }
    }

    /// Say it once more later, since nobody confirms anything.
    fn repeat(&mut self, p: Prefix, now: Instant) {
        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        for i in running {
            self.again.entry(i).or_default().insert(p);
            self.timers.set_if_idle(Timer::Again(i), now + Duration::from_millis(self.conf.resend as u64));
        }
    }

    fn sooner(&mut self, t: Timer, at: Instant) {
        if self.timers.get(&t).is_none_or(|x| x > at) {
            self.timers.set(t, at);
        }
    }

    /// The route of a prefix for the rest of the router.
    fn install(&mut self, p: Prefix) {
        let new = self.table.get(&p).filter(|d| d.local.is_none()).and_then(|d| match d.selected {
            Some(k) => d.routes.get(&k).map(|r| Installed::Via(r.nexthop, k.0, self.metric(&k, r))),
            // As long as others may still send us packets, these must not take a less
            // specific route that could lead back to them.
            None if !d.routes.is_empty() && self.fib.contains_key(&p) => Some(Installed::Unreachable),
            None => None,
        });
        if self.fib.get(&p) == new.as_ref() {
            return;
        }
        if self.logs("route") {
            debug!("babel: {p}: {new:?}");
        }
        match &new {
            None => self.batch.withdraw(p),
            Some(i) => {
                let (hop, metric) = match i {
                    Installed::Via(g, ifindex, m) => (NextHop { ifindex: *ifindex, onlink: g.is_ipv4(), ..NextHop::gateway(*g) }, *m as u32),
                    Installed::Unreachable => (NextHop::blackhole(), INFINITY as u32),
                };
                let a = self.batch.attrs(RouteAttrs::new(NextHopGroup::new(vec![hop], false), DISTANCE).metric(metric));
                self.batch.add(p, a);
            }
        }
        match new {
            Some(i) => drop(self.fib.insert(p, i)),
            None => drop(self.fib.remove(&p)),
        }
    }

    fn flush_routes(&mut self) {
        if !self.batch.is_empty() {
            let b = std::mem::replace(&mut self.batch, RouteBatch::new(self.vrf));
            self.out.push(Out::Routes(b));
        }
    }

    /// Remove what has no meaning any more.
    fn forget(&mut self, p: Prefix) {
        if self.table.get(&p).is_some_and(|d| d.routes.is_empty() && d.local.is_none()) {
            self.install(p);
            // Neighbors still have to hear of it.
            if self.table.get(&p).is_some_and(|d| d.told.is_empty()) {
                self.table.remove(&p);
            }
        }
    }

    /// A route is no longer usable. It stays for a while, as neighbors may not know yet.
    fn retract(&mut self, p: Prefix, k: Nbr, now: Instant) {
        self.settle(p, k, now);
        let Some(r) = self.table.get_mut(&p).and_then(|d| d.routes.get_mut(&k)) else { return };
        (r.refmetric, r.stage) = (INFINITY, Stage::Retracted);
        self.timers.set(Timer::Route(p, k), now + r.hold);
        self.select(p, now);
    }

    /// A neighbor and all that it has said.
    fn lose(&mut self, k: Nbr, now: Instant) {
        if self.neighbors.remove(&k).is_none() {
            return;
        }
        for t in [Timer::Missed(k, false), Timer::Missed(k, true), Timer::Ihu(k)] {
            self.timers.cancel(&t);
        }
        // What it has taken back itself is on its way out already.
        let all: Vec<Prefix> = self.table.iter().filter(|d| d.1.routes.get(&k).is_some_and(|r| r.refmetric != INFINITY)).map(|d| *d.0).collect();
        for p in all {
            self.retract(p, k, now);
        }
    }

    // ---- Requests for new sequence numbers

    /// Ask everybody for a newer route from this source.
    fn request(&mut self, p: Prefix, id: RouterId, now: Instant) {
        let Some(s) = self.sources.get(&(p, id)) else { return };
        let seqno = s.seqno.wrapping_add(1);
        if self.requests.get(&(p, id)).is_some_and(|r| !r.forwarded && seqno_diff(r.seqno, seqno) >= 0) || id == self.id {
            return;
        }
        self.requests.insert((p, id), Request { seqno, tries: 0, since: now, forwarded: false });
        self.ask(p, id, now);
    }

    fn ask(&mut self, p: Prefix, id: RouterId, now: Instant) {
        let Some(r) = self.requests.get_mut(&(p, id)) else { return };
        r.tries += 1;
        let (seqno, tries) = (r.seqno, r.tries);
        if tries > TRIES {
            self.requests.remove(&(p, id));
            return;
        }
        let pause = Duration::from_millis(self.conf.resend as u64) * (1 << (tries - 1));
        self.timers.set(Timer::Request(p, id), now + pause);
        let m = Msg::SeqnoRequest { prefix: p, seqno, hops: HOPS, id };
        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        running.into_iter().for_each(|i| self.send(i, None, std::slice::from_ref(&m)));
    }

    /// Somebody needs a newer route.
    fn requested(&mut self, from: Nbr, p: Prefix, seqno: u16, hops: u8, id: RouterId, now: Instant) {
        let Some((our_id, our_seqno, ..)) = self.announcement(&p, None) else { return self.forward(from, p, seqno, hops, id, now) };
        if our_id != id || seqno_diff(our_seqno, seqno) >= 0 {
            // What we have is good enough.
            self.answer(from, p, now);
        } else if id == self.id {
            self.seqno = self.seqno.wrapping_add(1);
            self.announce(p, true, now);
        } else {
            self.forward(from, p, seqno, hops, id, now);
        }
    }

    /// Pass a request on to one neighbor that is likely to be closer to the source.
    fn forward(&mut self, from: Nbr, p: Prefix, seqno: u16, hops: u8, id: RouterId, now: Instant) {
        let known = |r: &Request| seqno_diff(r.seqno, seqno) >= 0 && now.saturating_duration_since(r.since) < FORWARDED;
        if hops < 2 || self.requests.get(&(p, id)).is_some_and(known) {
            return;
        }
        let Some(d) = self.table.get(&p) else { return };
        let ways = d.routes.iter().filter(|(k, r)| **k != from && self.metric(k, r) != INFINITY);
        let Some(to) = ways.min_by_key(|(k, r)| (!self.route_is_feasible(p, r), self.metric(k, r))).map(|w| *w.0) else { return };
        self.requests.insert((p, id), Request { seqno, tries: TRIES, since: now, forwarded: true });
        self.send(to.0, Some(to.1), &[Msg::SeqnoRequest { prefix: p, seqno, hops: hops - 1, id }]);
    }

    // ---- Sending

    fn send(&mut self, i: u32, to: Option<Ipv6Addr>, all: &[Msg]) {
        let Some(l) = self.links.get(&i).filter(|l| l.running) else { return };
        let max = (l.info.mtu.clamp(576, 9000) as usize) - OVERHEAD;
        let mut w = Writer::new(max, l.addr);
        for m in all {
            if self.logs("common") {
                debug!("babel: to {} on {}: {m:?}", to.map_or("all".into(), |t| t.to_string()), l.info.name);
            }
            w.add(m);
        }
        let src = l.addr;
        self.out.extend(w.finish().into_iter().map(|data| Out::Send { ifindex: i, src, to, data }));
    }

    fn hello(&mut self, i: u32, now: Instant) {
        let Some(l) = self.links.get(&i).filter(|l| l.running) else { return };
        let (hello, stamps) = (l.conf.hello, l.conf.timestamps);
        let interval = centis(hello);
        let (seqno, count) = *self.hellos.entry(i).or_insert((self.first_hello, 0));
        self.hellos.insert(i, (seqno.wrapping_add(1), count.wrapping_add(1)));
        let sent = stamps.then(|| self.micros(now));
        let mut all = vec![Msg::Hello { unicast: false, seqno, interval, sent }];
        for (k, n) in self.neighbors.iter().filter(|n| n.0 .0 == i) {
            // New ones want to know soon.
            if count % HELLOS_PER_IHU == 0 || n.txcost == INFINITY || n.cost == INFINITY {
                all.push(self.ihu(k, n, stamps, now));
            }
        }
        self.send(i, None, &all);
        let pause = self.rng.jitter(Duration::from_millis(hello as u64), 90, 100);
        self.timers.set(Timer::Hello(i), now + pause);
    }

    fn ihu(&self, k: &Nbr, n: &Neighbor, stamps: bool, now: Instant) -> Msg {
        let hello = self.links.get(&k.0).map_or(0, |l| l.conf.hello);
        let times = n.clock.filter(|c| stamps && now.saturating_duration_since(c.2) < RTT_LIFE).map(|c| (c.0, c.1));
        Msg::Ihu { addr: Some(k.1.into()), rxcost: self.rxcost(k), interval: centis(hello.saturating_mul(HELLOS_PER_IHU)), times }
    }

    /// The update for a prefix on an interface. `must`: even if nobody there has heard of it.
    fn compose(&mut self, p: Prefix, i: u32, must: bool, now: Instant) -> Option<Msg> {
        let l = self.links.get(&i)?;
        let interval = centis(l.conf.update);
        let nexthop: Option<IpAddr> = if p.is_ipv6() { Some(l.addr.into()) } else { l.v4.map(|a| a.into()) };
        let back = l.conf.splits() && self.table.get(&p).is_some_and(|d| d.local.is_none() && d.selected.is_some_and(|k| k.0 == i));
        let a = self.announcement(&p, Some(i)).filter(|_| !back && nexthop.is_some() && self.permits(i, Dir::Out, &p));
        let Some((id, seqno, metric, channels)) = a else {
            let told = self.table.get_mut(&p).and_then(|d| d.told.remove(&i));
            // The RFC needs neither source nor next hop here, but FRR ignores retractions of
            // IPv4 routes without them, and makes up a source.
            let (id, seqno) = told.unwrap_or((self.id, self.seqno));
            let u = Update { prefix: Some(p), id: Some(id), nexthop, interval, seqno, metric: INFINITY, channels: [0; CHANNELS] };
            return (told.is_some() || must).then_some(Msg::Update(u));
        };
        let last = self.announcement(&p, None).map(|a| (a.0, a.2));
        if let Some(d) = self.table.get_mut(&p) {
            d.told.insert(i, (id, seqno));
            d.last = last;
        }
        if id != self.id {
            // From now on, only what is better than this is free of loops.
            let s = self.sources.entry((p, id)).or_insert(Source { seqno, metric, used: now });
            let d = seqno_diff(seqno, s.seqno);
            if d > 0 || (d == 0 && metric < s.metric) {
                (s.seqno, s.metric) = (seqno, metric);
            }
            s.used = now;
        }
        Some(Msg::Update(Update { prefix: Some(p), id: Some(id), nexthop, interval, seqno, metric, channels }))
    }

    fn flush_updates(&mut self, i: u32, now: Instant) {
        self.timers.cancel(&Timer::Flush(i));
        let all = self.pending.remove(&i).unwrap_or_default();
        let msgs: Vec<Msg> = all.iter().filter_map(|(p, must)| self.compose(*p, i, *must, now)).collect();
        self.send(i, None, &msgs);
        all.keys().for_each(|p| self.forget(*p));
    }

    fn answer(&mut self, to: Nbr, p: Prefix, now: Instant) {
        if let Some(m) = self.compose(p, to.0, true, now) {
            self.send(to.0, Some(to.1), &[m]);
        }
    }

    fn start(&mut self, i: u32, now: Instant) {
        self.first_hello = self.rng.u64() as u16;
        self.hellos.remove(&i);
        // Whatever was said from this address before does not count any more.
        self.send(i, None, &[wildcard(), Msg::RouteRequest(None)]);
        self.hello(i, now);
        let l = self.links.get(&i).map_or(0, |l| l.conf.update);
        self.sooner(Timer::Update(i), now + Duration::from_millis(l as u64));
        // The second one soon, so that new neighbors need not wait.
        let soon = Duration::from_millis(self.rng.range(100, 500));
        self.sooner(Timer::Hello(i), now + soon);
    }

    fn goodbye(&mut self, i: u32) {
        self.send(i, None, &[wildcard()]);
    }

    pub fn stop(&mut self) {
        let running: Vec<u32> = self.links.iter().filter(|l| l.1.running).map(|l| *l.0).collect();
        running.into_iter().for_each(|i| self.goodbye(i));
    }

    // ---- Receiving

    pub fn receive(&mut self, src: Ipv6Addr, ifindex: u32, data: &[u8], now: Instant) {
        let Some(l) = self.links.get(&ifindex).filter(|l| l.running) else { return };
        if src.segments()[0] & 0xffc0 != 0xfe80 || src == l.addr {
            return;
        }
        let all = match packet::decode(data, src) {
            Ok(m) => m,
            Err(e) => {
                if self.logs("common") {
                    debug!("babel: from {src} on {}: {e}", l.info.name);
                }
                return;
            }
        };
        let k = (ifindex, src);
        // Only a hello makes a neighbor. Before that there is nothing to believe.
        if !self.neighbors.contains_key(&k) && !all.iter().any(|m| matches!(m, Msg::Hello { interval: 1.., .. })) {
            return;
        }
        self.neighbors.entry(k).or_insert(Neighbor { txcost: INFINITY, cost: INFINITY, ..Neighbor::default() });
        let mut sent = None;
        for m in all {
            if self.logs("common") {
                debug!("babel: from {src} on {}: {m:?}", self.name(ifindex));
            }
            match m {
                Msg::AckRequest { nonce, .. } => self.send(ifindex, Some(src), &[Msg::Ack { nonce }]),
                Msg::Ack { .. } => {}
                Msg::Hello { unicast, seqno, interval, sent: t } => {
                    sent = t.or(sent);
                    self.got_hello(k, unicast, seqno, interval, t, now);
                }
                Msg::Ihu { addr, rxcost, interval, times } => {
                    if addr.is_none_or(|a| self.links.get(&ifindex).is_some_and(|l| a == l.addr)) {
                        self.got_ihu(k, rxcost, interval, times.zip(sent), now);
                    }
                }
                Msg::Update(u) => self.got_update(k, u, now),
                Msg::RouteRequest(Some(p)) => self.answer(k, p, now),
                Msg::RouteRequest(None) => self.dump(k, now),
                Msg::SeqnoRequest { prefix, seqno, hops, id } => self.requested(k, prefix, seqno, hops, id, now),
            }
        }
        self.flush_routes();
    }

    fn got_hello(&mut self, k: Nbr, unicast: bool, seqno: u16, interval: u16, sent: Option<u32>, now: Instant) {
        let micros = self.micros(now);
        let before = self.rxcost(&k);
        let Some(n) = self.neighbors.get_mut(&k) else { return };
        let h = if unicast { &mut n.unicast } else { &mut n.hellos };
        h.hello(seqno, interval);
        let (reach, wait) = (h.reach, h.interval * 3 / 2);
        if let Some(t) = sent {
            n.clock = (!self.late).then_some(Clock(t, micros, now));
        }
        if interval > 0 {
            self.timers.set(Timer::Missed(k, unicast), now + wait);
        }
        self.update_cost(k, now);
        if reach & 0xbf00 == 0x8000 {
            // A new one: let it know us soon.
            let soon = Duration::from_millis(self.rng.range(10, 100));
            self.sooner(Timer::Hello(k.0), now + soon);
        } else if (before == INFINITY) != (self.rxcost(&k) == INFINITY) {
            let stamps = self.links.get(&k.0).is_some_and(|l| l.conf.timestamps);
            if let Some(n) = self.neighbors.get(&k) {
                let m = self.ihu(&k, n, stamps, now);
                self.send(k.0, Some(k.1), &[m]);
            }
        }
    }

    /// `times`: when we sent our last hello, when it was received, and when this was sent.
    fn got_ihu(&mut self, k: Nbr, cost: u16, interval: u16, times: Option<((u32, u32), u32)>, now: Instant) {
        let micros = self.micros(now);
        let decay = self.links.get(&k.0).map_or(256, |l| l.conf.rtt_decay) as u64;
        let Some(n) = self.neighbors.get_mut(&k) else { return };
        n.txcost = cost;
        if let Some(((ours, received), sent)) = times.filter(|_| !self.late) {
            // On our side the whole time, on the other what it took to answer.
            let rtt = micros.wrapping_sub(ours).saturating_sub(sent.wrapping_sub(received));
            if rtt < 60_000_000 && sent.wrapping_sub(received) < 1_000_000_000 {
                let old = if n.rtt_time.is_some_and(|t| now.saturating_duration_since(t) < RTT_LIFE) { n.rtt as u64 } else { rtt as u64 };
                n.rtt = ((decay * rtt as u64 + (256 - decay) * old) / 256) as u32;
                n.rtt_time = Some(now);
            }
        }
        let hold = Duration::from_millis(interval.max(1) as u64 * 35);
        self.timers.set(Timer::Ihu(k), now + hold);
        self.update_cost(k, now);
    }

    fn dump(&mut self, k: Nbr, now: Instant) {
        let Some(n) = self.neighbors.get_mut(&k) else { return };
        if n.last_dump.is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1)) {
            return;
        }
        n.last_dump = Some(now);
        let all: Vec<Prefix> = self.table.keys().filter(|p| self.announcement(p, None).is_some()).copied().collect();
        let msgs: Vec<Msg> = all.into_iter().filter_map(|p| self.tell(p, k.0, now)).collect();
        self.send(k.0, Some(k.1), &msgs);
    }

    /// Like `compose`, but only if there is a route. Its end is not for one neighbor alone.
    fn tell(&mut self, p: Prefix, i: u32, now: Instant) -> Option<Msg> {
        let told = self.table.get(&p).and_then(|d| d.told.get(&i).copied());
        let m = self.compose(p, i, false, now);
        if matches!(m, Some(Msg::Update(Update { metric: INFINITY, .. }))) {
            if let Some(d) = self.table.get_mut(&p).filter(|_| told.is_some()) {
                told.map(|t| d.told.insert(i, t));
            }
            return None;
        }
        m
    }

    fn got_update(&mut self, k: Nbr, mut u: Update, now: Instant) {
        let Some(p) = u.prefix else {
            let all: Vec<Prefix> = self.table.iter().filter(|d| d.1.routes.get(&k).is_some_and(|r| r.refmetric != INFINITY)).map(|d| *d.0).collect();
            return all.into_iter().for_each(|p| self.retract(p, k, now));
        };
        let reachable = p.is_ipv6() || self.links.get(&k.0).is_some_and(|l| l.v4.is_some());
        if unusable(&p) || u.id == Some(self.id) || !reachable || !self.permits(k.0, Dir::In, &p) {
            u.metric = INFINITY;
        }
        // Number of its source, and whether it can be used.
        let known = self.table.get(&p).and_then(|d| d.routes.get(&k)).map(|r| (r.id, r.refmetric != INFINITY));
        let (Some(id), Some(nexthop), true) = (u.id, u.nexthop, u.metric != INFINITY) else {
            if known.is_some_and(|r| r.1) {
                self.retract(p, k, now);
            }
            return;
        };
        let feasible = self.is_feasible(p, id, u.seqno, u.metric);
        let selected = self.table.get(&p).is_some_and(|d| d.selected == Some(k));
        if !feasible {
            // Would it be better than what we have? Then a new number helps.
            let cost = self.neighbors.get(&k).map_or(INFINITY, |n| n.cost);
            let ours = self.announcement(&p, None).map_or(INFINITY, |a| a.2);
            if selected || plus(u.metric, cost) < ours {
                self.request(p, id, now);
            }
            if selected && known.is_some_and(|r| r.0 == id) {
                return;
            }
        }
        self.settle(p, k, now);
        let hold = Duration::from_millis(u.interval.max(1) as u64 * 35);
        let d = self.table.entry(p).or_default();
        let r = d.routes.get_or_insert(k, Route { id, seqno: 0, refmetric: INFINITY, nexthop, channels: u.channels, time: now, hold, stage: Stage::Fresh, smooth: Smooth(UNPROVEN, now) });
        *r = Route { id, seqno: u.seqno, refmetric: u.metric, nexthop, channels: u.channels, time: now, hold, stage: Stage::Fresh, smooth: r.smooth };
        self.timers.set(Timer::Route(p, k), now + hold * 7 / 8);
        self.select(p, now);
    }

    // ---- Time

    pub fn next_hello(&self) -> Option<Instant> {
        self.timers.iter().find(|t| matches!(t.0, Timer::Hello(_))).map(|t| t.1)
    }
    fn interval(&self, i: u32) -> Duration {
        Duration::from_millis(self.links.get(&i).map_or(4000, |l| l.conf.hello.max(20)) as u64)
    }
    fn due(&self, now: Instant) -> Vec<(u32, Instant)> {
        let due = self.timers.iter().take_while(|t| t.1 <= now);
        due.filter_map(|(t, at)| if let Timer::Hello(i) = t { Some((*i, at)) } else { None }).collect()
    }
    /// Only the hellos of `tick`, while another process begins to go on with what this one was.
    /// They come at regular times, so that the other one knows which numbers have been used.
    pub fn hellos(&mut self, now: Instant) {
        for (i, at) in self.due(now) {
            self.hello(i, now);
            self.timers.set(Timer::Hello(i), at + self.interval(i));
        }
    }
    /// This is the other one, and has to go on now. A number that is used twice does no harm,
    /// but one that is missing does.
    pub fn go(&mut self, now: Instant) {
        self.late = true;
        for (i, at) in self.due(now) {
            let interval = self.interval(i);
            let sent = (now - at + interval).saturating_sub(interval.min(Duration::from_millis(100))).as_millis() / interval.as_millis();
            if let Some(h) = self.hellos.get_mut(&i) {
                *h = (h.0.wrapping_add(sent as u16), h.1.wrapping_add(sent as u32));
            }
            self.timers.set(Timer::Hello(i), at + interval * sent as u32);
        }
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Hello(i) => self.hello(i, now),
                Timer::Update(i) => {
                    let Some(l) = self.links.get(&i) else { continue };
                    let pause = Duration::from_millis(l.conf.update as u64);
                    let all = self.pending.entry(i).or_default();
                    for p in self.table.keys() {
                        all.entry(*p).or_insert(false);
                    }
                    self.flush_updates(i, now);
                    let pause = self.rng.jitter(pause, 90, 100);
                    self.timers.set(Timer::Update(i), now + pause);
                }
                Timer::Flush(i) => self.flush_updates(i, now),
                Timer::Again(i) => {
                    let all = self.again.remove(&i).unwrap_or_default();
                    self.pending.entry(i).or_default().extend(all.into_iter().map(|p| (p, true)));
                    self.flush_updates(i, now);
                }
                Timer::Missed(k, unicast) => self.missed(k, unicast, now),
                Timer::Ihu(k) => {
                    if let Some(n) = self.neighbors.get_mut(&k) {
                        n.txcost = INFINITY;
                    }
                    self.update_cost(k, now);
                }
                Timer::Route(p, k) => self.route_timer(p, k, now),
                Timer::Smooth(p) => self.select(p, now),
                Timer::Request(p, id) => self.ask(p, id, now),
                Timer::Sources => {
                    let table = &self.table;
                    let used = |p: &Prefix, id: &RouterId| table.get(p).is_some_and(|d| d.routes.values().any(|r| r.id == *id));
                    self.sources.retain(|(p, id), s| now.saturating_duration_since(s.used) < SOURCE_LIFE || used(p, id));
                    self.requests.retain(|_, r| !r.forwarded || now.saturating_duration_since(r.since) < FORWARDED);
                    self.timers.set(Timer::Sources, now + SOURCE_CHECK);
                }
            }
        }
        self.flush_routes();
    }

    fn missed(&mut self, k: Nbr, unicast: bool, now: Instant) {
        let Some(n) = self.neighbors.get_mut(&k) else { return };
        let h = if unicast { &mut n.unicast } else { &mut n.hellos };
        h.missed();
        let (reach, interval) = (h.reach, h.interval);
        if n.hellos.reach == 0 && n.unicast.reach == 0 {
            info!("babel: neighbor {} ({}) is gone", k.1, self.name(k.0));
            return self.lose(k, now);
        }
        if reach != 0 {
            self.timers.set(Timer::Missed(k, unicast), now + interval);
        }
        self.update_cost(k, now);
    }

    fn route_timer(&mut self, p: Prefix, k: Nbr, now: Instant) {
        let Some(d) = self.table.get_mut(&p) else { return };
        let selected = d.selected == Some(k);
        let Some(r) = d.routes.get_mut(&k) else { return };
        match r.stage {
            Stage::Fresh => {
                r.stage = Stage::Late;
                let rest = r.hold / 8;
                self.timers.set(Timer::Route(p, k), now + rest);
                if selected {
                    self.send(k.0, Some(k.1), &[Msg::RouteRequest(Some(p))]);
                }
            }
            Stage::Late => self.retract(p, k, now),
            Stage::Retracted => {
                d.routes.remove(&k);
                self.select(p, now);
            }
        }
    }
}

/// Takes back everything that we have ever announced.
fn wildcard() -> Msg {
    Msg::Update(Update { prefix: None, id: None, nexthop: None, interval: 1, seqno: 0, metric: INFINITY, channels: [0; CHANNELS] })
}
