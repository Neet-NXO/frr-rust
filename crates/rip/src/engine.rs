//! One instance of RIP or RIPng, without I/O: packets and events go in, [`Out`]
//! comes out.

use crate::config::{Dir, IfConf, Instance, SplitHorizon, DISTANCE};
use crate::packet::{self, AuthMode, Claim, Rte, Secret, HEADER, INFINITY, REQUEST, RESPONSE};
use filter::{unix_time, Filters, Route};
use module_api::handover::{maybe_time, time};
use module_api::{debug, info};
use proto_rt::ifaces::{ipv4_of, is_link_local, link_local_of, Ifaces};
use proto_rt::{Rng, Timers};
use rib_api::{InterfaceInfo, NextHop, NextHopGroup, Prefix, Proto, RouteAttrs, RouteBatch, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const PEER_TIMEOUT: Duration = Duration::from_secs(180);
/// So many are remembered even if they only send nonsense.
const MAX_PEERS: usize = 1000;
/// First regular update after the start.
const FIRST_UPDATE: Duration = Duration::from_secs(2);

pub const fn port(v6: bool) -> u16 {
    if v6 {
        521
    } else {
        520
    }
}

/// Where a route comes from.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    /// The network of an interface that runs RIP.
    Interface,
    /// `route`
    Static,
    /// `default-information originate`
    Default,
    Redistributed,
    Learned,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Path {
    pub kind: Kind,
    pub proto: Proto,
    pub from: Option<IpAddr>,
    pub nexthop: Option<IpAddr>,
    pub blackhole: bool,
    pub ifindex: u32,
    pub metric: u8,
    pub tag: u16,
    pub distance: u8,
    /// Metric in the protocol it is redistributed from.
    pub external: u32,
    /// Metric, tag and next hop as a neighbor sent them, for when the rules change.
    received: Option<(u8, u16, Option<IpAddr>)>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Entry {
    /// By priority; at most one of each kind.
    locals: Vec<Path>,
    /// All equally good.
    learned: Vec<Path>,
    /// What there was, to be advertised as unreachable for a while.
    dying: Option<Path>,
    changed: bool,
    installed: Option<RouteAttrs>,
}

impl Entry {
    /// The routes in use.
    pub fn active(&self) -> &[Path] {
        match (self.locals.first(), self.learned.first()) {
            (None, None) => self.dying.as_slice(),
            (Some(l), Some(r)) if l.kind == Kind::Redistributed && r.distance <= l.distance => {
                &self.learned
            }
            (Some(_), _) => &self.locals[..1],
            (None, _) => &self.learned,
        }
    }
    fn alive(&self) -> bool {
        !(self.locals.is_empty() && self.learned.is_empty())
    }
}

/// An interface of the VRF.
#[derive(Clone, Debug, PartialEq)]
pub struct Link {
    pub info: InterfaceInfo,
    pub conf: IfConf,
    /// Selected by `network`.
    pub enabled: bool,
    /// Enabled and up.
    pub running: bool,
    pub passive: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Peer {
    #[serde(with = "time")]
    pub seen: Instant,
    pub bad_packets: u32,
    pub bad_routes: u32,
    pub version: u8,
    /// Key and sequence number of the last packet with MD5.
    last: Option<(u8, u32)>,
}

pub type PeerKey = (IpAddr, u32);

/// Counted per interface for SNMP.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    pub bad_packets: u32,
    pub bad_routes: u32,
    /// Triggered updates sent.
    pub triggered: u32,
}

/// A summary route of RIPng.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Aggregate {
    pub active: bool,
    changed: bool,
    /// Advertised as unreachable until then.
    #[serde(default, with = "maybe_time")]
    until: Option<Instant>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    /// Start or stop receiving on an interface.
    Join {
        ifindex: u32,
        on: bool,
    },
    /// `to` is `None` for the multicast group.
    Send {
        ifindex: u32,
        src: Option<IpAddr>,
        to: Option<SocketAddr>,
        data: Vec<u8>,
    },
    Routes(RouteBatch),
    Watch {
        peer: IpAddr,
        ifindex: u32,
        profile: Option<String>,
    },
    Unwatch {
        peer: IpAddr,
        ifindex: u32,
    },
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
enum Timer {
    Update,
    Triggered,
    /// No triggered updates meanwhile.
    Hold,
    Expire(Prefix, IpAddr, u32),
    Collect(Prefix),
    Peer(PeerKey),
    Aggregates,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
struct Until(#[serde(with = "time")] Instant);

/// This is what a new process gets from an old one, see [`Engine::adopt`]. So the fields that
/// are not skipped, and those of the types in them, are a format: there can be new ones with
/// `serde(default)`, but the others keep their names and meanings.
#[derive(Serialize, Deserialize)]
pub struct Engine {
    pub v6: bool,
    pub vrf: VrfId,
    #[serde(skip)]
    pub conf: Instance,
    #[serde(skip)]
    filters: Arc<Filters>,
    #[serde(skip)]
    pub debug: Arc<BTreeSet<String>>,
    #[serde(skip)]
    pub links: BTreeMap<u32, Link>,
    pub table: BTreeMap<Prefix, Entry>,
    pub aggregates: BTreeMap<Prefix, Aggregate>,
    pub peers: BTreeMap<PeerKey, Peer>,
    pub counters: BTreeMap<u32, Counters>,
    /// Changes of the routing table.
    pub changes: u32,
    /// Requests that were answered.
    pub queries: u32,
    /// Routes that the rules no longer allow out on an interface, although they are still
    /// there. Until then they are advertised as unreachable.
    pulled: BTreeMap<(u32, Prefix), Until>,
    watched: BTreeMap<PeerKey, Option<String>>,
    timers: Timers<Timer>,
    /// Something changed while triggered updates were held.
    pending: bool,
    #[serde(skip, default = "Rng::from_system")]
    pub rng: Rng,
    #[serde(skip)]
    batch: RouteBatch,
    #[serde(skip)]
    pub out: Vec<Out>,
}

#[derive(Clone, Copy, PartialEq)]
enum Which {
    All,
    Changed,
}

/// Lower is better.
fn rank(x: &Path) -> (u8, u8) {
    (x.metric, x.distance)
}

fn local(kind: Kind, proto: Proto, ifindex: u32) -> Path {
    Path {
        kind,
        proto,
        from: None,
        nexthop: None,
        blackhole: false,
        ifindex,
        metric: 1,
        tag: 0,
        distance: 0,
        external: 0,
        received: None,
    }
}

impl Engine {
    pub fn new(v6: bool, vrf: VrfId, rng: Rng, now: Instant) -> Engine {
        let mut timers = Timers::default();
        timers.set(Timer::Update, now + FIRST_UPDATE);
        Engine {
            v6,
            vrf,
            conf: Instance::default(),
            filters: Default::default(),
            debug: Default::default(),
            links: BTreeMap::new(),
            table: BTreeMap::new(),
            aggregates: BTreeMap::new(),
            peers: BTreeMap::new(),
            counters: BTreeMap::new(),
            changes: 0,
            queries: 0,
            pulled: BTreeMap::new(),
            watched: BTreeMap::new(),
            timers,
            pending: false,
            rng,
            batch: RouteBatch::new(vrf),
            out: vec![],
        }
    }

    fn name(&self) -> &'static str {
        if self.v6 {
            "ripng"
        } else {
            "rip"
        }
    }
    fn proto(&self) -> Proto {
        if self.v6 {
            Proto::Ripng
        } else {
            Proto::Rip
        }
    }
    fn events(&self) -> bool {
        self.debug.contains("events")
    }

    pub fn next_update(&self) -> Option<Instant> {
        self.timers.get(&Timer::Update)
    }
    /// When an active route times out, or an unreachable one is forgotten.
    pub fn time_of(&self, p: &Prefix, path: &Path) -> Option<Instant> {
        match path.from.filter(|_| path.metric < INFINITY) {
            Some(from) => self.timers.get(&Timer::Expire(*p, from, path.ifindex)),
            None => self.timers.get(&Timer::Collect(*p)),
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }

    // ---- the table ----

    /// Change a route, and draw the consequences.
    fn edit(&mut self, p: Prefix, now: Instant, f: impl FnOnce(&mut Entry)) {
        let garbage = Duration::from_secs(self.conf.times.garbage as u64);
        let proto = self.proto();
        let e = self.table.entry(p).or_default();
        let before = e.active().to_vec();
        f(e);
        if e.alive() {
            e.dying = None;
            self.timers.cancel(&Timer::Collect(p));
        } else if e.dying.is_none() {
            match before.first() {
                Some(b) => {
                    e.dying = Some(Path {
                        metric: INFINITY,
                        ..b.clone()
                    });
                    self.timers.set(Timer::Collect(p), now + garbage);
                }
                None => {
                    self.table.remove(&p);
                    return;
                }
            }
        }
        let active = e.active();
        if active == before {
            return;
        }
        let installed = active
            .first()
            .filter(|a| a.kind == Kind::Learned && a.metric < INFINITY)
            .map(|a| {
                let hops = active.iter().map(|a| match a.nexthop.or(a.from) {
                    Some(g) => NextHop {
                        ifindex: a.ifindex,
                        ..NextHop::gateway(g)
                    },
                    None => NextHop::interface(a.ifindex),
                });
                let mut r = RouteAttrs::new(NextHopGroup::new(hops.collect(), false), a.distance)
                    .metric(a.metric as u32);
                r.tag = a.tag as u32;
                r
            });
        if installed != e.installed {
            match &installed {
                Some(a) => {
                    let a = self.batch.attrs(a.clone());
                    self.batch.add(p, a);
                }
                None => self.batch.withdraw(p),
            }
            if self.debug.contains("zebra") {
                debug!(
                    "{}: {p}: {}",
                    proto.name(),
                    if installed.is_some() {
                        "installed"
                    } else {
                        "withdrawn"
                    }
                );
            }
            e.installed = installed;
            self.changes = self.changes.wrapping_add(1);
        }
        e.changed = true;
        self.trigger(now);
    }

    fn set_local(&mut self, p: Prefix, kind: Kind, path: Option<Path>, now: Instant) {
        self.edit(p, now, |e| {
            e.locals.retain(|l| l.kind != kind);
            if let Some(path) = path {
                let at = e.locals.partition_point(|l| l.kind < kind);
                e.locals.insert(at, path);
            }
        });
    }

    /// Make the local routes of a kind the given ones.
    fn replace_locals(&mut self, kind: Kind, want: BTreeMap<Prefix, Path>, now: Instant) {
        let gone: Vec<Prefix> = self
            .table
            .iter()
            .filter(|(p, e)| !want.contains_key(p) && e.locals.iter().any(|l| l.kind == kind))
            .map(|(p, _)| *p)
            .collect();
        gone.into_iter()
            .for_each(|p| self.set_local(p, kind, None, now));
        for (p, path) in want {
            if !self.table.get(&p).is_some_and(|e| e.locals.contains(&path)) {
                self.set_local(p, kind, Some(path), now);
            }
        }
    }

    fn drop_learned(&mut self, now: Instant, gone: impl Fn(&Path) -> bool) {
        let list: Vec<Prefix> = self
            .table
            .iter()
            .filter(|(_, e)| e.learned.iter().any(&gone))
            .map(|(p, _)| *p)
            .collect();
        for p in list {
            let paths: Vec<Path> = self.table[&p]
                .learned
                .iter()
                .filter(|l| gone(l))
                .cloned()
                .collect();
            for l in &paths {
                self.stop_expiry(&p, l);
            }
            self.edit(p, now, |e| e.learned.retain(|l| !gone(l)));
        }
    }

    fn stop_expiry(&mut self, p: &Prefix, l: &Path) {
        if let Some(from) = l.from {
            self.timers.cancel(&Timer::Expire(*p, from, l.ifindex));
        }
    }

    /// A selected route of another protocol, or its end.
    pub fn redistributed(&mut self, p: Prefix, proto: Proto, r: Option<&RouteAttrs>, now: Instant) {
        if p.is_ipv6() != self.v6 || proto == self.proto() {
            return;
        }
        if matches!(p.addr(), IpAddr::V6(a) if is_link_local(a) || a.is_loopback() || a.is_multicast())
            || matches!(p.addr(), IpAddr::V4(a) if a.is_loopback() || a.is_multicast())
        {
            return;
        }
        let r = r.filter(|_| self.conf.redistribute.contains_key(&proto));
        let path = r.map(|r| {
            let h = r.group.nexthops().first();
            Path {
                // RIPng can only carry link-local ones.
                nexthop: h
                    .and_then(|h| h.gateway)
                    .filter(|g| !matches!(g, IpAddr::V6(a) if !is_link_local(*a))),
                blackhole: h.is_some_and(|h| h.blackhole),
                ifindex: h.map_or(0, |h| h.ifindex),
                tag: u16::try_from(r.tag).unwrap_or(0),
                distance: r.distance,
                external: r.metric,
                ..local(Kind::Redistributed, proto, 0)
            }
        });
        let had = self
            .table
            .get(&p)
            .and_then(|e| e.locals.iter().find(|l| l.kind == Kind::Redistributed));
        // Another protocol may have taken over already.
        if path.is_none() && had.is_none_or(|h| h.proto != proto) {
            return;
        }
        self.set_local(p, Kind::Redistributed, path, now);
    }

    // ---- configuration ----

    pub fn set_config(&mut self, conf: &Instance, filters: &Arc<Filters>, now: Instant) {
        if self.conf == *conf && self.filters == *filters {
            return;
        }
        let rules = |c: &Instance| {
            (
                c.distribute.clone(),
                c.route_maps.clone(),
                c.offsets.clone(),
                c.redistribute.clone(),
                (c.distances.clone(), c.distance),
            )
        };
        let moved = self.filters != *filters || rules(&self.conf) != rules(conf);
        let sent = if moved { self.sent() } else { vec![] };
        let old = std::mem::replace(&mut self.conf, conf.clone());
        self.filters = filters.clone();
        let want = |list: &mut dyn Iterator<Item = Prefix>, kind, proto| {
            list.map(|p| (p, local(kind, proto, 0))).collect()
        };
        let proto = self.proto();
        let routes = want(&mut self.conf.routes.iter().copied(), Kind::Static, proto);
        self.replace_locals(Kind::Static, routes, now);
        let any = if self.v6 {
            Prefix::v6(0, 0)
        } else {
            Prefix::v4(0, 0)
        };
        let default = want(
            &mut self.conf.originate_default.then_some(any).into_iter(),
            Kind::Default,
            proto,
        );
        self.replace_locals(Kind::Default, default, now);
        let gone: Vec<Prefix> = self
            .table
            .iter()
            .filter(|(_, e)| {
                e.locals.iter().any(|l| {
                    l.kind == Kind::Redistributed && !self.conf.redistribute.contains_key(&l.proto)
                })
            })
            .map(|(p, _)| *p)
            .collect();
        gone.into_iter()
            .for_each(|p| self.set_local(p, Kind::Redistributed, None, now));
        // Metrics may be different now.
        for e in self.table.values_mut() {
            let l = e.active().first();
            if l.is_some_and(|l| {
                old.redistribute.get(&l.proto) != self.conf.redistribute.get(&l.proto)
            }) {
                e.changed = true;
                self.pending = true;
            }
        }
        if old.default_metric != self.conf.default_metric {
            self.table
                .values_mut()
                .filter(|e| {
                    e.active()
                        .first()
                        .is_some_and(|l| l.kind == Kind::Redistributed)
                })
                .for_each(|e| e.changed = true);
            self.pending = true;
        }
        if std::mem::take(&mut self.pending) {
            self.trigger(now);
        }

        let limit = self.limit();
        let many: Vec<Prefix> = self
            .table
            .iter()
            .filter(|(_, e)| e.learned.len() > limit)
            .map(|(p, _)| *p)
            .collect();
        for p in many {
            let paths = self.table[&p].learned[limit..].to_vec();
            paths.iter().for_each(|l| self.stop_expiry(&p, l));
            self.edit(p, now, |e| e.learned.truncate(limit));
        }
        if old.times.update != self.conf.times.update {
            self.schedule_update(now);
        }
        let aggregates = self.conf.aggregates.clone();
        self.aggregates.retain(|p, _| aggregates.contains(p));
        for p in aggregates {
            self.aggregates.entry(p).or_default();
        }
        if moved {
            self.rejudge(now);
            let allowed: BTreeSet<_> = self.sent().into_iter().collect();
            let until = Until(now + Duration::from_secs(self.conf.times.garbage as u64));
            self.pulled.retain(|k, _| !allowed.contains(k));
            let gone = sent.into_iter().filter(|k| !allowed.contains(k));
            self.pulled.extend(gone.map(|k| (k, until)));
            // The neighbors must know at once.
            self.table.values_mut().for_each(|e| e.changed = true);
            self.timers.cancel(&Timer::Hold);
            self.trigger(now);
        }
    }

    /// What is advertised where.
    fn sent(&self) -> Vec<(u32, Prefix)> {
        let on = self.links.iter().filter(|(_, l)| l.running);
        on.flat_map(|(i, l)| {
            let routes = self.routes_for(l, Which::All, None).into_iter();
            routes
                .filter(|r| r.metric < INFINITY)
                .map(|r| (*i, r.prefix))
        })
        .collect()
    }

    /// Apply changed rules to what was learned before.
    fn rejudge(&mut self, now: Instant) {
        let list: Vec<(Prefix, Vec<Path>)> = self
            .table
            .iter()
            .filter(|(_, e)| !e.learned.is_empty())
            .map(|(p, e)| (*p, e.learned.clone()))
            .collect();
        for (p, have) in list {
            let again = |x: &Path| {
                let (metric, tag, nexthop) = x.received?;
                let r = Rte {
                    prefix: p,
                    tag,
                    metric,
                    nexthop,
                };
                self.judge((x.from?, x.ifindex), &r)
            };
            let mut want: Vec<Path> = have.iter().filter_map(again).collect();
            let best = want.iter().map(rank).min();
            want.retain(|x| Some(rank(x)) == best);
            self.set_learned(p, &have, want, now);
        }
    }

    /// Replace what was learned about a prefix.
    fn set_learned(&mut self, p: Prefix, have: &[Path], want: Vec<Path>, now: Instant) {
        let same = |x: &Path, w: &Path| (w.from, w.ifindex) == (x.from, x.ifindex);
        for x in have.iter().filter(|x| !want.iter().any(|w| same(x, w))) {
            self.stop_expiry(&p, x);
        }
        if want != have {
            self.edit(p, now, |e| e.learned = want);
        }
    }

    fn limit(&self) -> usize {
        self.conf.ecmp.unwrap_or(1).max(1) as usize
    }

    fn links_of(&self, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>) -> BTreeMap<u32, Link> {
        let mut links = BTreeMap::new();
        for i in all.ifs.values().filter(|i| i.vrf == self.vrf) {
            let covered = |n: &Prefix| {
                i.addrs
                    .iter()
                    .any(|a| a.len >= n.len() && n.contains(a.peer.unwrap_or(a.addr)))
            };
            let enabled =
                self.conf.interfaces.contains(&i.name) || self.conf.networks.iter().any(covered);
            let usable = if self.v6 {
                link_local_of(i).is_some() || i.loopback
            } else {
                ipv4_of(i).next().is_some()
            };
            links.insert(
                i.ifindex,
                Link {
                    conf: ifs.get(&i.name).map(|c| c.1.clone()).unwrap_or_default(),
                    enabled,
                    running: enabled && i.oper_up && usable,
                    passive: self.conf.is_passive(&i.name),
                    info: i.clone(),
                },
            );
        }
        links
    }

    /// Go on with what another process has written. `joined`: where it receives. Nobody is told
    /// anything; the next [`Engine::set_config`] and [`Engine::set_links`] find out about
    /// what is different by then.
    pub fn adopt(&mut self, conf: &Instance, filters: &Arc<Filters>, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>, joined: &BTreeSet<u32>) {
        self.conf = conf.clone();
        self.filters = filters.clone();
        self.batch = RouteBatch::new(self.vrf);
        self.links = self.links_of(all, ifs);
        for (i, l) in &mut self.links {
            l.running &= l.info.loopback || joined.contains(i);
        }
    }

    /// What is redistributed.
    pub fn foreign(&self) -> impl Iterator<Item = (Prefix, Proto)> + '_ {
        let all = self.table.iter().flat_map(|(p, e)| e.locals.iter().map(|l| (*p, l)));
        all.filter(|(_, l)| l.kind == Kind::Redistributed).map(|(p, l)| (p, l.proto))
    }

    /// Interfaces or their configuration may have changed.
    pub fn set_links(
        &mut self,
        all: &Ifaces,
        ifs: &BTreeMap<String, (String, IfConf)>,
        now: Instant,
    ) {
        let links = self.links_of(all, ifs);
        let old = std::mem::replace(&mut self.links, links);
        let runs = |l: &BTreeMap<u32, Link>, i: &u32| {
            l.get(i).is_some_and(|l| l.running && !l.info.loopback)
        };
        for i in old
            .keys()
            .filter(|i| runs(&old, i) && !runs(&self.links, i))
            .copied()
            .collect::<Vec<_>>()
        {
            self.out.push(Out::Join {
                ifindex: i,
                on: false,
            });
            self.drop_learned(now, |l| l.ifindex == i);
        }
        let mut nets = BTreeMap::new();
        for (i, l) in self.links.iter().filter(|(_, l)| l.running) {
            for a in l.info.addrs.iter().filter(|a| a.addr.is_ipv6() == self.v6) {
                if !matches!(a.addr, IpAddr::V6(a) if is_link_local(a)) {
                    nets.entry(Prefix::new(a.peer.unwrap_or(a.addr), a.len))
                        .or_insert(local(Kind::Interface, Proto::Connected, *i));
                }
            }
        }
        self.replace_locals(Kind::Interface, nets, now);
        let new: Vec<u32> = self
            .links
            .keys()
            .filter(|i| runs(&self.links, i) && !runs(&old, i))
            .copied()
            .collect();
        for i in new {
            if self.events() {
                debug!("{}: running on {}", self.name(), self.links[&i].info.name);
            }
            self.out.push(Out::Join {
                ifindex: i,
                on: true,
            });
            self.request(i, now);
        }
        self.watch_peers();
        self.flush();
    }

    /// The addresses to send from on an interface, with their targets if there is
    /// no multicast.
    fn sources(&self, l: &Link, version: u8) -> Vec<((Ipv4Addr, u8), Option<SocketAddr>)> {
        let i = &l.info;
        if self.v6 {
            return vec![((Ipv4Addr::UNSPECIFIED, 0), None)];
        }
        let multicast = version == 2 && i.multicast && !l.conf.broadcast;
        let target = |a: &rib_api::InterfaceAddr| -> Option<Option<SocketAddr>> {
            if multicast {
                return Some(None);
            }
            let to = match (a.peer, a.addr) {
                (Some(p), _) => p,
                (None, IpAddr::V4(v)) if a.len < 32 => {
                    Ipv4Addr::from(u32::from(v) | u32::MAX >> a.len).into()
                }
                _ => return None,
            };
            (i.broadcast || i.pointopoint).then_some(Some(SocketAddr::new(to, port(false))))
        };
        i.addrs
            .iter()
            .filter_map(|a| match a.addr {
                IpAddr::V4(v) => target(a).map(|t| ((v, a.len), t)),
                _ => None,
            })
            .collect()
    }

    /// Ask for everything that the neighbors know.
    fn request(&mut self, ifindex: u32, _now: Instant) {
        let l = &self.links[&ifindex];
        if l.passive || l.info.loopback {
            return;
        }
        let versions = if self.v6 {
            1
        } else {
            l.conf.versions(&self.conf).0
        };
        let mut out = vec![];
        for version in [1u8, 2].into_iter().filter(|v| versions & v != 0) {
            for (src, to) in self.sources(l, version) {
                let whole = packet::whole_table(self.v6, version);
                let data = match self.secret(l) {
                    Some(s) if version == 2 => {
                        packet::sealed(&whole, &whole[HEADER..], l.conf.auth, s, unix_time() as u32)
                    }
                    None if version == 2 && l.conf.auth != AuthMode::None => continue,
                    _ => whole,
                };
                out.push(Out::Send {
                    ifindex,
                    src: self.source(src),
                    to,
                    data,
                });
            }
        }
        self.out.extend(out);
    }

    fn source(&self, a: (Ipv4Addr, u8)) -> Option<IpAddr> {
        (!self.v6).then_some(a.0.into())
    }

    /// `clear ip rip`: forget what was learned and ask again.
    pub fn clear(&mut self, now: Instant) {
        self.drop_learned(now, |_| true);
        let l: Vec<u32> = self
            .links
            .iter()
            .filter(|(_, l)| l.running)
            .map(|(i, _)| *i)
            .collect();
        l.into_iter().for_each(|i| self.request(i, now));
        self.flush();
    }

    // ---- filters ----

    fn permitted(&self, dir: Dir, ifname: &str, p: &Prefix) -> bool {
        [Some(ifname.to_string()), None].into_iter().all(|scope| {
            [false, true].into_iter().all(|is_prefix| {
                self.conf
                    .distribute
                    .get(&(scope.clone(), dir, is_prefix))
                    .is_none_or(|n| {
                        let r = if is_prefix {
                            self.filters.prefix_list(n, p)
                        } else {
                            self.filters.access_list(n, p)
                        };
                        r == Some(true)
                    })
            })
        })
    }

    fn offset(&self, dir: Dir, ifname: &str, p: &Prefix) -> Option<u8> {
        let get = |s| self.conf.offsets.get(&(s, dir));
        let (acl, m) = get(Some(ifname.to_string())).or_else(|| get(None))?;
        (self.filters.access_list(acl, p) == Some(true)).then_some(*m)
    }

    fn distance(&self, from: IpAddr, p: &Prefix) -> u8 {
        let best = self
            .conf
            .distances
            .iter()
            .filter(|(n, _)| n.contains(from))
            .max_by_key(|(n, _)| n.len());
        match best {
            Some((_, (d, None))) => *d,
            Some((_, (d, Some(a)))) if self.filters.access_list(a, p) == Some(true) => *d,
            Some(_) => DISTANCE,
            None => self.conf.distance.unwrap_or(DISTANCE),
        }
    }

    /// Run a route map. `None`: denied. Otherwise whether it has set the metric.
    fn map(&self, name: &str, r: &mut Route) -> Option<bool> {
        self.filters.route_map(name, r)?.then_some(r.metric_set)
    }

    // ---- receiving ----

    pub fn receive(
        &mut self,
        src: SocketAddr,
        ifindex: u32,
        hops: Option<u8>,
        multicast: bool,
        p: &[u8],
        now: Instant,
    ) {
        let Some(l) = self
            .links
            .get(&ifindex)
            .filter(|l| l.running && !l.info.loopback)
        else {
            return;
        };
        let from = src.ip();
        // Our own packets come back when there are two interfaces on a network.
        if self
            .links
            .values()
            .any(|l| l.info.addrs.iter().any(|a| a.addr == from))
        {
            return;
        }
        let key = (from, ifindex);
        let Some((command, version)) = packet::header(p).filter(|h| h.1 != 0) else {
            return self.bad_packet(key, now);
        };
        // Later versions are to be read like the last one that is known.
        let version = version.min(if self.v6 { 1 } else { 2 });
        if self.debug.contains("packet recv") {
            debug!(
                "{}: from {from} on {}: command {command}, version {version}, {} bytes",
                self.name(),
                l.info.name,
                p.len()
            );
        }
        if !self.v6 {
            let accepted = l.conf.versions(&self.conf).1;
            if accepted & version == 0 {
                return self.bad_packet(key, now);
            }
        }
        let entries = match self.authentic(l, key, version, command, p) {
            Some((e, last)) => {
                if last.is_some() {
                    self.peer(key, now).last = last;
                }
                e
            }
            None => {
                if self.events() {
                    debug!("{}: from {from}: not authentic", self.name());
                }
                return self.bad_packet(key, now);
            }
        };
        match command {
            REQUEST => self.requested(src, ifindex, version, entries, now),
            RESPONSE => self.response(src, ifindex, hops, multicast, version, entries, now),
            _ => {}
        }
        self.flush();
    }

    fn secret(&self, l: &Link) -> Option<Secret> {
        if l.conf.auth == AuthMode::None {
            return None;
        }
        let pad = |s: &str| proto_rt::cli::fixed::<16>(s);
        if let Some(c) = &l.conf.key_chain {
            let k = self.filters.key_chains.get(c)?.send(unix_time())?;
            return Some((k.id as u8, pad(&k.secret)));
        }
        l.conf.password.as_ref().map(|p| (1, pad(p)))
    }

    /// The entries of a packet if its authentication is as configured, and for MD5
    /// key and sequence number.
    #[allow(clippy::type_complexity)]
    fn authentic<'a>(
        &self,
        l: &Link,
        from: PeerKey,
        version: u8,
        command: u8,
        p: &'a [u8],
    ) -> Option<(&'a [u8], Option<(u8, u32)>)> {
        if self.v6 {
            return Some((&p[HEADER..], None));
        }
        if version == 1 {
            // It has none. Old hosts may still ask.
            return (l.conf.auth == AuthMode::None || command == REQUEST)
                .then_some((&p[HEADER..], None));
        }
        let pad = |s: &str| proto_rt::cli::fixed::<16>(s);
        let chain = l
            .conf
            .key_chain
            .as_ref()
            .map(|c| self.filters.key_chains.get(c));
        let (entries, claim) = packet::split_auth(p)?;
        match (l.conf.auth, claim) {
            (AuthMode::None, Claim::None) => Some((entries, None)),
            (AuthMode::Text, Claim::Text(t)) => {
                let ok = match chain {
                    Some(c) => c?.accepted(unix_time()).any(|k| pad(&k.secret) == t),
                    None => l
                        .conf
                        .password
                        .as_ref()
                        .is_some_and(|s| proto_rt::auth::equal(&pad(s), t)),
                };
                ok.then_some((entries, None))
            }
            (AuthMode::Md5 { .. }, Claim::Md5(id, seq)) => {
                let key = match chain {
                    Some(c) => c?
                        .accepted(unix_time())
                        .find(|k| k.id as u8 == id)?
                        .secret
                        .clone(),
                    None => l.conf.password.clone()?,
                };
                // Zero is what a router without a clock starts with.
                let replayed = self
                    .peers
                    .get(&from)
                    .and_then(|p| p.last)
                    .is_some_and(|(k, s)| k == id && seq < s && seq != 0);
                (!replayed && packet::md5_correct(p, &pad(&key)))
                    .then_some((entries, Some((id, seq))))
            }
            _ => None,
        }
    }

    fn requested(
        &mut self,
        src: SocketAddr,
        ifindex: u32,
        version: u8,
        entries: &[u8],
        now: Instant,
    ) {
        let l = &self.links[&ifindex];
        if l.passive || entries.is_empty() {
            return;
        }
        // Replies to a request from the port of RIP itself are for everyone there.
        self.peer((src.ip(), ifindex), now).version = version;
        self.queries = self.queries.wrapping_add(1);
        if packet::wants_all(self.v6, entries) {
            return self.send_routes(ifindex, Some(src), version, Which::All, now);
        }
        let metric = |p: &Prefix| {
            self.table
                .get(p)
                .and_then(|e| e.active().first())
                .map_or(INFINITY, |a| a.metric)
        };
        let data = packet::answer(self.v6, version, entries, metric);
        self.out.push(Out::Send {
            ifindex,
            src: None,
            to: Some(src),
            data,
        });
    }

    #[allow(clippy::too_many_arguments)]
    fn response(
        &mut self,
        src: SocketAddr,
        ifindex: u32,
        hops: Option<u8>,
        multicast: bool,
        version: u8,
        entries: &[u8],
        now: Instant,
    ) {
        let l = &self.links[&ifindex];
        let from = src.ip();
        let key = (from, ifindex);
        let neighbor = l
            .info
            .addrs
            .iter()
            .find(|a| {
                a.peer == Some(from)
                    || (a.peer.is_none() && Prefix::new(a.addr, a.len).contains(from))
            })
            .copied();
        let ok = src.port() == port(self.v6)
            && match from {
                IpAddr::V6(a) => is_link_local(a) && (!multicast || hops.is_none_or(|h| h == 255)),
                _ => neighbor.is_some(),
            };
        if !ok {
            return self.bad_packet(key, now);
        }
        let (routes, bad) = match neighbor.map(|n| (n.addr, n.len)) {
            Some((IpAddr::V4(a), len)) if !self.v6 => packet::parse_v4(version, entries, (a, len)),
            _ => packet::parse_v6(entries),
        };
        let peer = self.peer(key, now);
        peer.version = version;
        peer.bad_routes += bad;
        self.count(ifindex).bad_routes += bad;
        for r in routes {
            self.learn(key, r, now);
        }
    }

    /// Apply the rules to a route from a neighbor. `None`: it must not be used.
    fn judge(&self, (from, ifindex): PeerKey, r: &Rte) -> Option<Path> {
        let l = self.links.get(&ifindex)?;
        let name = &l.info.name;
        let p = r.prefix;
        if !self.permitted(Dir::In, name, &p) {
            return None;
        }
        let (mut metric, mut tag, mut nexthop) = (r.metric as u32, r.tag, r.nexthop);
        if let Some(m) = self.conf.route_maps.get(&(name.clone(), Dir::In)) {
            let mut route = Route {
                metric: Some(metric),
                tag: tag as u32,
                proto: Some(self.proto()),
                nexthop,
                ifname: name,
                ..Route::new(p)
            };
            self.map(m, &mut route)?;
            metric = route.metric.unwrap_or(metric);
            tag = route.tag as u16;
            nexthop = route.nexthop.filter(|n| n.is_ipv6() == self.v6);
        }
        let metric = metric.saturating_add(self.offset(Dir::In, name, &p).unwrap_or(1) as u32);
        // A next hop that is not on this link is of no use.
        let on_link = |a: IpAddr| match a {
            IpAddr::V6(a) => is_link_local(a),
            a => l
                .info
                .addrs
                .iter()
                .any(|x| x.peer == Some(a) || Prefix::new(x.addr, x.len).contains(a)),
        };
        let nexthop = nexthop.filter(|a| on_link(*a)).unwrap_or(from);
        let mut ours = self.links.values().flat_map(|l| &l.info.addrs);
        if metric >= INFINITY as u32 || ours.any(|a| a.addr == nexthop) {
            return None;
        }
        Some(Path {
            from: Some(from),
            nexthop: Some(nexthop),
            metric: metric as u8,
            tag,
            distance: if self.v6 {
                DISTANCE
            } else {
                self.distance(from, &p)
            },
            received: Some((r.metric, r.tag, r.nexthop)),
            ..local(Kind::Learned, self.proto(), ifindex)
        })
    }

    fn learn(&mut self, (from, ifindex): PeerKey, r: Rte, now: Instant) {
        let p = r.prefix;
        let new = self.judge((from, ifindex), &r);
        let have = self
            .table
            .get(&p)
            .map(|e| e.learned.clone())
            .unwrap_or_default();
        let at = have
            .iter()
            .position(|x| (x.from, x.ifindex) == (Some(from), ifindex));
        let others = have
            .iter()
            .enumerate()
            .filter(|(i, _)| Some(*i) != at)
            .map(|(_, x)| x);
        let best = others.clone().map(rank).min();
        let mut want = have.clone();
        let Some(new) = new.filter(|n| best.is_none_or(|b| b >= rank(n))) else {
            if let Some(i) = at {
                want.remove(i);
                self.set_learned(p, &have, want, now);
            }
            return;
        };
        if best.is_some_and(|b| b == rank(&new)) {
            match at {
                Some(i) => want[i] = new.clone(),
                None if want.len() < self.limit() => want.push(new.clone()),
                None => {
                    // The lowest addresses are preferred, but only among several.
                    let (i, last) = want.iter().enumerate().max_by_key(|x| x.1.from).unwrap();
                    if self.limit() == 1 || last.from <= new.from {
                        return;
                    }
                    want.remove(i);
                    want.push(new.clone());
                }
            }
        } else {
            want = vec![new.clone()];
        }
        if want.contains(&new) {
            let timeout = Duration::from_secs(self.conf.times.timeout as u64);
            self.timers
                .set(Timer::Expire(p, from, ifindex), now + timeout);
        }
        self.set_learned(p, &have, want, now);
    }

    // ---- neighbors ----

    fn count(&mut self, ifindex: u32) -> &mut Counters {
        self.counters.entry(ifindex).or_default()
    }

    /// Count it, unless the source is made up.
    fn bad_packet(&mut self, key: PeerKey, now: Instant) {
        self.count(key.1).bad_packets += 1;
        let near = match key.0 {
            IpAddr::V6(a) => is_link_local(a),
            a => self.links[&key.1]
                .info
                .addrs
                .iter()
                .any(|x| Prefix::new(x.addr, x.len).contains(a)),
        };
        if self.peers.contains_key(&key) || (near && self.peers.len() < MAX_PEERS) {
            self.peer(key, now).bad_packets += 1;
        }
    }

    fn peer(&mut self, key: PeerKey, now: Instant) -> &mut Peer {
        self.timers.set(Timer::Peer(key), now + PEER_TIMEOUT);
        if !self.peers.contains_key(&key) {
            if self.conf.log_changes {
                info!(
                    "{}: neighbor {} on {} up",
                    self.name(),
                    key.0,
                    self.links.get(&key.1).map_or("?", |l| &l.info.name)
                );
            }
            self.peers.insert(
                key,
                Peer {
                    seen: now,
                    bad_packets: 0,
                    bad_routes: 0,
                    version: 0,
                    last: None,
                },
            );
            self.watch_peers();
        }
        let p = self.peers.get_mut(&key).unwrap();
        p.seen = now;
        p
    }

    fn peer_gone(&mut self, key: PeerKey, why: &str) {
        if self.peers.remove(&key).is_some() && self.conf.log_changes {
            info!("{}: neighbor {} down: {why}", self.name(), key.0);
        }
        self.timers.cancel(&Timer::Peer(key));
        self.watch_peers();
    }

    /// Have BFD sessions with the neighbors that should have one.
    fn watch_peers(&mut self) {
        if self.v6 {
            return;
        }
        let want: BTreeMap<PeerKey, Option<String>> = self
            .peers
            .keys()
            .filter_map(|k| {
                let l = self.links.get(&k.1).filter(|l| l.running && l.conf.bfd)?;
                Some((
                    *k,
                    l.conf
                        .bfd_profile
                        .clone()
                        .or_else(|| self.conf.bfd_profile.clone()),
                ))
            })
            .collect();
        for k in self.watched.keys().filter(|k| !want.contains_key(k)) {
            self.out.push(Out::Unwatch {
                peer: k.0,
                ifindex: k.1,
            });
        }
        for (k, profile) in want.iter().filter(|(k, p)| self.watched.get(k) != Some(p)) {
            self.out.push(Out::Watch {
                peer: k.0,
                ifindex: k.1,
                profile: profile.clone(),
            });
        }
        self.watched = want;
    }

    /// The neighbors to watch, for a new BFD.
    pub fn watched(&self) -> impl Iterator<Item = (&PeerKey, &Option<String>)> {
        self.watched.iter()
    }

    /// BFD says that a neighbor cannot be reached.
    pub fn peer_failed(&mut self, key: PeerKey, now: Instant) {
        self.drop_learned(now, |l| (l.from, l.ifindex) == (Some(key.0), key.1));
        // The session stays, to notice when the neighbor is back; the entry
        // times out by itself.
        self.flush();
    }

    // ---- sending ----

    fn schedule_update(&mut self, now: Instant) {
        let d = self
            .rng
            .jitter(Duration::from_secs(self.conf.times.update as u64), 50, 150);
        self.timers.set(Timer::Update, now + d);
    }

    fn trigger(&mut self, now: Instant) {
        if self.timers.get(&Timer::Hold).is_some() {
            self.pending = true;
        } else {
            self.timers.set_if_idle(Timer::Triggered, now);
        }
    }

    /// The routes to send on an interface.
    fn routes_for(&self, l: &Link, which: Which, v1_from: Option<(Ipv4Addr, u8)>) -> Vec<Rte> {
        let mut v = vec![];
        let name = &l.info.name;
        let map = self.conf.route_maps.get(&(name.clone(), Dir::Out));
        let pulled = |p: &Prefix| self.pulled.contains_key(&(l.info.ifindex, *p));
        let refused = |p: &Prefix| {
            pulled(p).then_some(Rte {
                prefix: *p,
                tag: 0,
                metric: INFINITY,
                nexthop: None,
            })
        };
        let connected = |p: &Prefix| {
            l.info
                .addrs
                .iter()
                .any(|a| a.len >= p.len() && p.contains(a.addr))
        };
        let poison = l.conf.split_horizon == SplitHorizon::Poison;
        for (p, e) in &self.table {
            let Some(first) = e.active().first() else {
                continue;
            };
            if which == Which::Changed && !e.changed && !pulled(p) {
                continue;
            }
            if v1_from.is_some_and(|a| !packet::v1_can_carry(p, a)) {
                continue;
            }
            if !self.permitted(Dir::Out, name, p) {
                v.extend(refused(p));
                continue;
            }
            if self
                .aggregates
                .iter()
                .any(|(a, s)| s.active && a.len() <= p.len() && a.contains(p.addr()))
            {
                continue;
            }
            // Split horizon also holds for the network of the link itself.
            let back = e
                .active()
                .iter()
                .any(|x| x.kind == Kind::Learned && x.ifindex == l.info.ifindex)
                || (!self.v6 && first.proto == Proto::Connected && connected(p));
            if back && l.conf.split_horizon == SplitHorizon::Simple {
                continue;
            }
            // Only useful to others on the same link.
            let nexthop = first.nexthop.filter(|_| first.ifindex == l.info.ifindex);
            let mut r = Route {
                metric: Some(first.metric as u32),
                tag: first.tag as u32,
                proto: Some(first.proto),
                nexthop,
                blackhole: first.blackhole,
                ifname: name,
                ..Route::new(*p)
            };
            let mut set = false;
            if let Some(m) = map {
                match self.map(m, &mut r) {
                    Some(s) => set |= s,
                    None => {
                        v.extend(refused(p));
                        continue;
                    }
                }
            }
            let redist = self
                .conf
                .redistribute
                .get(&first.proto)
                .filter(|_| first.kind == Kind::Redistributed);
            if let Some(m) = redist.and_then(|r| r.route_map.as_ref()) {
                match self.map(m, &mut r) {
                    Some(s) => set |= s,
                    None => {
                        v.extend(refused(p));
                        continue;
                    }
                }
            }
            let mut metric = r.metric.unwrap_or(1);
            if first.metric >= INFINITY {
                metric = INFINITY as u32;
            } else if !set && first.kind == Kind::Redistributed {
                metric = match redist.and_then(|r| r.metric) {
                    Some(m) => m.max(1) as u32,
                    None if first.proto == Proto::Connected => 1,
                    None => self.conf.default_metric.unwrap_or(1) as u32,
                };
            }
            metric = metric.saturating_add(self.offset(Dir::Out, name, p).unwrap_or(0) as u32);
            if back && poison {
                metric = INFINITY as u32;
            }
            v.push(Rte {
                prefix: *p,
                tag: r.tag as u16,
                metric: metric.clamp(1, INFINITY as u32) as u8,
                nexthop: r.nexthop,
            });
        }
        for (p, a) in &self.aggregates {
            if (which == Which::Changed && !a.changed && !pulled(p))
                || !(a.active || a.until.is_some())
            {
                continue;
            }
            if !self.permitted(Dir::Out, name, p) {
                v.extend(refused(p));
                continue;
            }
            let mut r = Route {
                metric: Some(1),
                proto: Some(self.proto()),
                ifname: name,
                ..Route::new(*p)
            };
            if map.is_some_and(|m| self.map(m, &mut r).is_none()) {
                v.extend(refused(p));
                continue;
            }
            let metric = r
                .metric
                .unwrap_or(1)
                .saturating_add(self.offset(Dir::Out, name, p).unwrap_or(0) as u32);
            let metric = if a.active {
                metric.clamp(1, INFINITY as u32) as u8
            } else {
                INFINITY
            };
            v.push(Rte {
                prefix: *p,
                tag: r.tag as u16,
                metric,
                nexthop: r.nexthop,
            });
        }
        v
    }

    /// Bring the summaries up to date.
    fn update_aggregates(&mut self, now: Instant) {
        let garbage = Duration::from_secs(self.conf.times.garbage as u64);
        for (p, a) in &mut self.aggregates {
            let covered = self
                .table
                .range(*p..)
                .take_while(|(x, _)| p.contains(x.addr()));
            let active = covered
                .filter(|(x, _)| x.len() >= p.len())
                .any(|(_, e)| e.alive());
            if active != a.active {
                a.active = active;
                a.changed = true;
                a.until = (!active).then_some(now + garbage);
            } else if a.until.is_some_and(|t| t <= now) {
                a.until = None;
            }
        }
        match self.aggregates.values().filter_map(|a| a.until).min() {
            Some(t) => self.timers.set(Timer::Aggregates, t),
            None => self.timers.cancel(&Timer::Aggregates),
        }
    }

    /// Send routes on an interface: to one address, or to all neighbors.
    fn send_routes(
        &mut self,
        ifindex: u32,
        to: Option<SocketAddr>,
        version: u8,
        which: Which,
        now: Instant,
    ) {
        self.update_aggregates(now);
        let l = &self.links[&ifindex];
        let mut targets = self.sources(l, version);
        if let Some(to) = to {
            // One reply, from the address on the same network.
            let near = |a: &(Ipv4Addr, u8)| Prefix::new(a.0.into(), a.1).contains(to.ip());
            let a = targets
                .iter()
                .map(|t| t.0)
                .find(near)
                .or(ipv4_of(&l.info).find(near))
                .or(ipv4_of(&l.info).next());
            targets = vec![(a.unwrap_or((Ipv4Addr::UNSPECIFIED, 0)), Some(to))];
        }
        let v2 = (self.v6 || version == 2).then(|| self.routes_for(l, which, None));
        let mut out = vec![];
        for (from, to) in targets {
            let mut routes = v2
                .clone()
                .unwrap_or_else(|| self.routes_for(l, which, Some(from)));
            if routes.is_empty() {
                continue;
            }
            let packets = if self.v6 {
                packet::responses_v6(&mut routes, l.info.mtu as usize)
            } else {
                let secret = self.secret(l);
                if version == 2 && l.conf.auth != AuthMode::None && secret.is_none() {
                    // Without a key it is better to say nothing.
                    return;
                }
                packet::responses_v4(
                    version,
                    &routes,
                    l.conf.auth,
                    secret.unwrap_or_default(),
                    unix_time() as u32,
                )
            };
            if self.debug.contains("packet send") {
                debug!(
                    "{}: {} routes to {} on {}",
                    self.name(),
                    routes.len(),
                    to.map_or("all".into(), |t| t.to_string()),
                    l.info.name
                );
            }
            // The system picks the link-local address.
            let src = self.source(from);
            out.extend(packets.into_iter().map(|data| Out::Send {
                ifindex,
                src,
                to,
                data,
            }));
        }
        if which == Which::Changed && !out.is_empty() {
            self.count(ifindex).triggered += 1;
        }
        self.out.extend(out);
    }

    fn update(&mut self, which: Which, now: Instant) {
        if self.events() {
            debug!(
                "{}: {} update",
                self.name(),
                if which == Which::All {
                    "regular"
                } else {
                    "triggered"
                }
            );
        }
        let ifs: Vec<(u32, u8)> = self
            .links
            .iter()
            .filter(|(_, l)| l.running && !l.passive && !l.info.loopback)
            .map(|(i, l)| {
                (
                    *i,
                    if self.v6 {
                        1
                    } else {
                        l.conf.versions(&self.conf).0
                    },
                )
            })
            .collect();
        for (i, versions) in ifs {
            for v in [1, 2].into_iter().filter(|v| versions & v != 0) {
                self.send_routes(i, None, v, which, now);
            }
        }
        for a in self.conf.neighbors.clone() {
            let near = |l: &Link| {
                l.info.addrs.iter().any(|x| {
                    x.peer == Some(a.into()) || Prefix::new(x.addr, x.len).contains(a.into())
                })
            };
            if let Some(i) = self
                .links
                .iter()
                .find(|(_, l)| l.running && near(l))
                .map(|(i, _)| *i)
            {
                let to = SocketAddr::new(a.into(), port(false));
                self.send_routes(i, Some(to), self.conf.version.unwrap_or(2), which, now);
            }
        }
        self.table.values_mut().for_each(|e| e.changed = false);
        self.aggregates.values_mut().for_each(|a| a.changed = false);
        self.pulled.retain(|_, until| until.0 > now);
        self.timers.cancel(&Timer::Triggered);
        self.pending = false;
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Update => {
                    self.update(Which::All, now);
                    self.timers.cancel(&Timer::Hold);
                    self.schedule_update(now);
                }
                Timer::Triggered => {
                    self.update(Which::Changed, now);
                    let hold = self.rng.range(1000, 5000);
                    self.timers
                        .set(Timer::Hold, now + Duration::from_millis(hold));
                }
                Timer::Hold => {
                    if std::mem::take(&mut self.pending) {
                        self.timers.set(Timer::Triggered, now);
                    }
                }
                Timer::Expire(p, from, ifindex) => {
                    self.edit(p, now, |e| {
                        e.learned
                            .retain(|l| (l.from, l.ifindex) != (Some(from), ifindex))
                    });
                }
                Timer::Collect(p) => {
                    self.table.remove(&p);
                }
                Timer::Peer(k) => self.peer_gone(k, "nothing heard"),
                Timer::Aggregates => self.update_aggregates(now),
            }
        }
        self.flush();
    }

    /// Pass route changes on.
    pub fn flush(&mut self) {
        if !self.batch.is_empty() {
            let b = std::mem::replace(&mut self.batch, RouteBatch::new(self.vrf));
            self.out.push(Out::Routes(b));
        }
    }

    /// Tell the neighbors that nothing can be reached through us any more.
    pub fn stop(&mut self, now: Instant) {
        for e in self.table.values_mut() {
            if let Some(a) = e.active().first().cloned() {
                e.locals.clear();
                e.learned.clear();
                e.dying = Some(Path {
                    metric: INFINITY,
                    ..a
                });
            }
        }
        self.update(Which::All, now);
    }
}
