//! One EIGRP process: neighbors, reliable transport and the use of the topology table.
//! It knows nothing of sockets; what has to be done is left in `out`.

use crate::config::{Dir, IfConf, Instance};
use crate::dual::{self, Advert, Dest, Event, From, Nbr, Path};
use crate::mib::{LinkTraffic, Traffic};
use crate::packet::{self, auth_of, flag, AuthMode, External, Hello, Metric, Op, Packet, Route, Signer, ROUTE_ACTIVE};
use filter::{unix_time, Filters, KeyChain};
use module_api::handover::{bytes, maybe_time, time};
use module_api::{debug, info, warn};
use proto_rt::ifaces::ipv4_of;
use proto_rt::{Ifaces, Rng, Timers};
use rib_api::{InterfaceInfo, NextHop, NextHopGroup, Prefix, Proto, RouteAttrs, RouteBatch, VrfId};
use serde::{de, Deserialize, Deserializer, Serialize, Serializer};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

const INTERNAL: u8 = 90;
const EXTERNAL: u8 = 170;
const SUMMARY: u8 = 5;
/// Before the first acknowledgement, and the limits afterwards.
const RTO: Duration = Duration::from_secs(2);
const MIN_RTO: Duration = Duration::from_millis(200);
const MAX_RTO: Duration = Duration::from_secs(5);
/// A neighbor that does not acknowledge a packet sent so often is gone.
const RETRIES: u32 = 16;
/// So often neighbors may say that they are still waiting for others.
const REMINDERS: u8 = 3;
const MAX_HOPS: u8 = 100;
/// IP header and ours.
const OVERHEAD: usize = 40;
const GOODBYE: packet::Weights = [255; 6];

#[derive(Debug)]
pub enum Out {
    /// Receive packets to the group on this interface.
    Join { ifindex: u32, on: bool },
    /// `to`: `None` means the group.
    Send { ifindex: u32, src: Ipv4Addr, to: Option<Ipv4Addr>, data: Vec<u8> },
    Routes(RouteBatch),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
enum Timer {
    Hello(u32),
    Hold(Nbr),
    Resend(Nbr),
    Stuck(Prefix),
}

#[derive(Clone, Debug)]
pub struct Link {
    pub info: InterfaceInfo,
    pub conf: IfConf,
    /// Up, and with an address in one of the networks.
    pub running: bool,
    pub passive: bool,
    pub addr: Ipv4Addr,
    pub nets: BTreeSet<Prefix>,
    pub metric: Metric,
    pub summaries: BTreeSet<Prefix>,
    pub mode: AuthMode,
    chain: Option<KeyChain>,
    /// Names of the lists that apply: both of those for all interfaces and for this one.
    lists: Vec<(Dir, bool, String)>,
    /// Configured neighbors that are on this link.
    fixed: BTreeSet<Ipv4Addr>,
}

impl Link {
    fn speaks(&self) -> bool {
        self.running && !self.info.loopback && (!self.passive || !self.fixed.is_empty())
    }
    fn permits(&self, f: &Filters, d: Dir, p: &Prefix) -> bool {
        self.lists.iter().filter(|l| l.0 == d).all(|(_, prefix, n)| {
            let r = if *prefix { f.prefix_list(n, p) } else { f.access_list(n, p) };
            r == Some(true)
        })
    }
    fn is_summarized(&self, p: &Prefix) -> bool {
        self.summaries.iter().any(|s| s.len() < p.len() && s.contains(p.addr()))
    }
}

/// A packet that must arrive.
#[derive(Clone, Debug, Serialize, Deserialize)]
struct Item {
    #[serde(with = "encoded")]
    packet: Arc<Packet>,
    #[serde(with = "maybe_time")]
    first: Option<Instant>,
    tries: u32,
}

mod encoded {
    use super::*;

    pub fn serialize<S: Serializer>(p: &Packet, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_bytes(&p.encode(None))
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Arc<Packet>, D::Error> {
        Packet::decode(&bytes::deserialize(d)?).map(Arc::new).map_err(de::Error::custom)
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Neighbor {
    #[serde(with = "time")]
    pub since: Instant,
    pub hold: Duration,
    /// Software, and version of the route entries.
    pub version: [u8; 4],
    greeted: bool,
    acknowledged: bool,
    queue: VecDeque<Item>,
    /// Number and digest of the last one received. FRR uses numbers twice.
    pub last: Option<(u32, u64)>,
    pub srtt: Option<Duration>,
    rttvar: Duration,
    pub retransmits: u64,
    /// The number of the packet for those that keep up.
    expects: Option<u32>,
    /// While it sends all routes again: those that have come.
    resync: Option<BTreeSet<Prefix>>,
    /// Refused by filters, to be able to change those.
    refused: BTreeMap<Prefix, Route>,
}

impl Neighbor {
    fn new(now: Instant) -> Neighbor {
        Neighbor {
            since: now,
            hold: Duration::from_secs(crate::config::HOLD as u64),
            version: [0; 4],
            greeted: false,
            acknowledged: false,
            queue: VecDeque::new(),
            last: None,
            srtt: None,
            rttvar: Duration::ZERO,
            retransmits: 0,
            expects: None,
            resync: None,
            refused: BTreeMap::new(),
        }
    }
    pub fn is_up(&self) -> bool {
        self.greeted && self.acknowledged
    }
    pub fn queued(&self) -> usize {
        self.queue.len()
    }
    pub fn queued_routes(&self) -> usize {
        self.queue.iter().map(|i| i.packet.routes.len()).sum()
    }
    pub fn retries(&self) -> u32 {
        self.queue.front().map_or(0, |i| i.tries.saturating_sub(1))
    }
    pub fn rto(&self) -> Duration {
        self.srtt.map_or(RTO, |s| (s + self.rttvar * 4).clamp(MIN_RTO, MAX_RTO))
    }
    fn measured(&mut self, t: Duration) {
        match self.srtt {
            None => (self.srtt, self.rttvar) = (Some(t), t / 2),
            Some(s) => {
                self.rttvar = (self.rttvar * 3 + s.abs_diff(t)) / 4;
                self.srtt = Some((s * 7 + t) / 8);
            }
        }
    }
}

/// What the rest of the router has from us.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Installed {
    hops: Vec<NextHop>,
    metric: u32,
    distance: u8,
    tag: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Foreign {
    tag: u32,
    metric: u32,
    ifindex: u32,
}

#[derive(Default)]
struct Work {
    dirty: BTreeSet<Prefix>,
    /// With the interface that is not to be asked.
    queries: BTreeMap<Prefix, u32>,
    replies: BTreeMap<Nbr, BTreeSet<Prefix>>,
}

/// This is what a new process gets from an old one, see [`Engine::adopt`]. So the fields that
/// are not skipped, and those of the types in them, are a format: there can be new ones with
/// `serde(default)`, but the others keep their names and meanings.
#[derive(Serialize, Deserialize)]
pub struct Engine {
    pub asn: u16,
    pub vrf: VrfId,
    pub id: Ipv4Addr,
    #[serde(skip)]
    pub conf: Instance,
    #[serde(skip)]
    filters: Arc<Filters>,
    #[serde(skip)]
    pub debug: Arc<BTreeSet<String>>,
    #[serde(skip)]
    pub links: BTreeMap<u32, Link>,
    pub neighbors: BTreeMap<Nbr, Neighbor>,
    up: BTreeSet<Nbr>,
    pub table: BTreeMap<Prefix, Dest>,
    connected: BTreeMap<(Prefix, u32), Metric>,
    foreign: BTreeMap<(Prefix, Proto), Foreign>,
    fib: BTreeMap<Prefix, Installed>,
    /// Nothing, unless `redistributed` has been called without `done`.
    #[serde(skip)]
    work: Work,
    /// Of the last reliable packet.
    seq: u32,
    serial: u64,
    timers: Timers<Timer>,
    #[serde(skip, default = "Rng::from_system")]
    pub rng: Rng,
    #[serde(skip)]
    batch: RouteBatch,
    pub(crate) traffic: Traffic,
    pub(crate) link_traffic: BTreeMap<u32, LinkTraffic>,
    /// When we have last told that a packet was not authentic.
    #[serde(default, with = "maybe_time")]
    complained: Option<Instant>,
    #[serde(skip)]
    pub out: Vec<Out>,
}

/// As numbered in external routes.
fn proto_number(p: Proto) -> u8 {
    match p {
        Proto::Static => 3,
        Proto::Rip => 4,
        Proto::Ospf => 6,
        Proto::Isis | Proto::OpenFabric => 7,
        Proto::Bgp => 9,
        Proto::Connected => 11,
        _ => 0,
    }
}

fn unreachable(prefix: Prefix) -> Route {
    Route { prefix, nexthop: Ipv4Addr::UNSPECIFIED, metric: Metric::UNREACHABLE, tag: 0, flags: 0, external: None }
}

fn unusable(p: &Prefix) -> bool {
    let IpAddr::V4(a) = p.addr() else { return true };
    a.is_loopback() || a.is_multicast() || a.is_broadcast() || (a.is_unspecified() && !p.is_default())
}

impl Engine {
    pub fn new(asn: u16, vrf: VrfId, mut rng: Rng) -> Engine {
        Engine {
            asn,
            vrf,
            id: Ipv4Addr::UNSPECIFIED,
            conf: Instance::default(),
            filters: Default::default(),
            debug: Default::default(),
            links: BTreeMap::new(),
            neighbors: BTreeMap::new(),
            up: BTreeSet::new(),
            table: BTreeMap::new(),
            connected: BTreeMap::new(),
            foreign: BTreeMap::new(),
            fib: BTreeMap::new(),
            work: Work::default(),
            // Neighbors shall not take a new process for the old one.
            seq: rng.range(1, 1 << 30) as u32,
            serial: 0,
            timers: Timers::default(),
            rng,
            batch: RouteBatch::new(vrf),
            traffic: Traffic::default(),
            link_traffic: BTreeMap::new(),
            complained: None,
            out: vec![],
        }
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }
    /// The number of the last change of the topology.
    pub fn serial(&self) -> u64 {
        self.serial
    }
    pub fn name(&self, ifindex: u32) -> &str {
        self.links.get(&ifindex).map_or("?", |l| &l.info.name)
    }
    pub fn hold_left(&self, n: Nbr, now: Instant) -> Duration {
        self.timers.get(&Timer::Hold(n)).map_or(Duration::ZERO, |t| t.saturating_duration_since(now))
    }

    // ---- Configuration

    /// Take over the configuration and the state of the interfaces.
    pub fn configure(&mut self, conf: &Instance, filters: &Arc<Filters>, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>, now: Instant) {
        let old = std::mem::replace(&mut self.conf, conf.clone());
        let new_filters = !Arc::ptr_eq(&self.filters, filters);
        self.filters = filters.clone();
        self.choose_id(all);
        if old.weights != conf.weights {
            self.reset(|_| true, "metric changed", now);
        }
        let links = self.links_of(all, ifs);
        // Neighbors that we cannot or must not talk to any more. They are told through
        // the interface as it was.
        let gone = |links: &BTreeMap<u32, Link>, n: &Nbr, old: &BTreeMap<u32, Link>| {
            let (l, o) = (links.get(&n.0), old.get(&n.0));
            !l.is_some_and(|l| l.speaks() && o.is_some_and(|o| o.addr == l.addr) && (!l.passive || l.fixed.contains(&n.1)) && l.on_link(n.1))
        };
        let left: BTreeSet<Nbr> = self.neighbors.keys().filter(|n| gone(&links, n, &self.links)).copied().collect();
        self.reset(|n| left.contains(n), "interface down or changed", now);
        let old_links = std::mem::take(&mut self.links);
        for (i, o) in old_links.iter().filter(|(_, o)| o.speaks()) {
            if !links.get(i).is_some_and(|l| l.speaks()) {
                self.out.push(Out::Join { ifindex: *i, on: false });
                self.timers.cancel(&Timer::Hello(*i));
                debug_assert!(o.running);
            }
        }
        self.links = links;
        self.link_traffic.retain(|i, _| self.links.contains_key(i));
        let mut resync = vec![];
        let mut relearn = new_filters || old.weights != conf.weights;
        for (i, l) in &self.links {
            let o = old_links.get(i);
            if l.speaks() {
                let before = o.filter(|o| o.speaks());
                if before.is_none() {
                    self.out.push(Out::Join { ifindex: *i, on: true });
                }
                if before.is_none_or(|b| b.conf.hello != l.conf.hello || b.addr != l.addr || b.fixed != l.fixed || b.conf.hold != l.conf.hold) {
                    self.timers.set(Timer::Hello(*i), now);
                }
            }
            let Some(o) = o else { continue };
            let lists = |l: &Link, d| l.lists.iter().filter(|x| x.0 == d).cloned().collect::<Vec<_>>();
            let out = lists(l, Dir::Out);
            if o.summaries != l.summaries || lists(o, Dir::Out) != out || (new_filters && !out.is_empty()) {
                resync.push(*i);
            }
            relearn |= o.metric != l.metric || lists(o, Dir::In) != lists(l, Dir::In);
        }
        if relearn {
            self.relearn(now);
        }
        self.update_connected(now);
        let known: Vec<(Prefix, Proto)> = self.foreign.keys().copied().collect();
        for (p, proto) in known {
            self.advertise_foreign(p, proto, now);
        }
        if old.paths != conf.paths || old.variance != conf.variance {
            self.work.dirty.extend(self.table.keys());
        }
        let all: BTreeSet<Prefix> = old_links.values().chain(self.links.values()).flat_map(|l| l.summaries.iter().copied()).collect();
        all.into_iter().for_each(|s| self.summarize(s, now));
        self.commit(now);
        for i in resync {
            let all: Vec<Nbr> = self.up.iter().filter(|n| n.0 == i).copied().collect();
            all.into_iter().for_each(|n| self.send_table(n, true, now));
        }
    }

    fn links_of(&self, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>) -> BTreeMap<u32, Link> {
        let here = all.ifs.values().filter(|i| i.vrf == self.vrf);
        here.map(|i| (i.ifindex, self.link(i, ifs.get(&i.name).map(|c| c.1.clone()).unwrap_or_default()))).collect()
    }

    /// Go on with what another process has written. `joined`: where it receives. Nobody is told
    /// anything; the next [`Engine::configure`] finds out about what is different by then.
    pub fn adopt(&mut self, conf: &Instance, filters: &Arc<Filters>, all: &Ifaces, ifs: &BTreeMap<String, (String, IfConf)>, joined: &BTreeSet<u32>) {
        self.conf = conf.clone();
        self.filters = filters.clone();
        self.batch = RouteBatch::new(self.vrf);
        self.links = self.links_of(all, ifs);
        for (i, l) in &mut self.links {
            l.running &= !l.speaks() || joined.contains(i);
        }
    }

    /// What is redistributed.
    pub fn foreign(&self) -> impl Iterator<Item = (Prefix, Proto)> + '_ {
        self.foreign.keys().copied()
    }

    fn choose_id(&mut self, all: &Ifaces) {
        let addrs = all.ifs.values().filter(|i| i.vrf == self.vrf).flat_map(|i| ipv4_of(i).map(|a| (i.loopback, a.0)));
        let best = addrs.filter(|a| !a.1.is_loopback()).max().map(|a| a.1);
        let vrf = all.vrfs.get(&self.vrf).and_then(|v| v.router_id);
        // Do not change it without need.
        let keep = Some(self.id).filter(|i| !i.is_unspecified());
        if let Some(i) = self.conf.router_id.or(keep).or(vrf).or(best) {
            self.id = i;
        }
    }

    fn link(&self, i: &InterfaceInfo, conf: IfConf) -> Link {
        let covered = |a: Ipv4Addr| self.conf.networks.iter().any(|n| n.contains(a.into()));
        let addrs: Vec<_> = i.addrs.iter().filter(|a| matches!(a.addr, IpAddr::V4(v) if covered(v))).collect();
        let nets = addrs.iter().map(|a| Prefix::new(a.peer.unwrap_or(a.addr), a.len)).filter(|p| !unusable(p)).collect();
        let addr = addrs.iter().find_map(|a| if let IpAddr::V4(v) = a.addr { Some(v) } else { None });
        let auth = conf.auth.get(&self.asn).cloned().unwrap_or_default();
        let lists = self.conf.distribute.iter().filter(|((s, ..), _)| s.as_ref().is_none_or(|s| *s == i.name));
        let mut l = Link {
            running: i.oper_up && addr.is_some(),
            passive: self.conf.passive.contains(&i.name),
            addr: addr.unwrap_or(Ipv4Addr::UNSPECIFIED),
            nets,
            metric: Metric::new(conf.bandwidth, conf.delay, 255, 1, i.mtu),
            summaries: conf.summaries.iter().filter(|s| s.0 == self.asn).map(|s| s.1).collect(),
            mode: auth.mode,
            chain: auth.chain.and_then(|c| self.filters.key_chains.get(&c).cloned()),
            lists: lists.map(|((_, d, p), n)| (*d, *p, n.clone())).collect(),
            fixed: BTreeSet::new(),
            info: i.clone(),
            conf,
        };
        l.fixed = self.conf.neighbors.iter().filter(|a| l.on_link(**a)).copied().collect();
        l
    }

    fn update_connected(&mut self, now: Instant) {
        let links = self.links.iter().filter(|l| l.1.running);
        let new: BTreeMap<_, _> = links.flat_map(|(i, l)| l.nets.iter().map(|p| ((*p, *i), l.metric))).collect();
        let old = std::mem::replace(&mut self.connected, new.clone());
        for k in old.keys().filter(|k| !new.contains_key(k)) {
            self.feed(k.0, From::Connected(k.1), None, Event::Update, now);
        }
        for (k, m) in new.iter().filter(|(k, m)| old.get(k) != Some(m)) {
            let path = dual::local(Route { metric: *m, ..unreachable(k.0) }, &self.conf.weights);
            self.feed(k.0, From::Connected(k.1), path, Event::Update, now);
        }
        // Distances may be counted in another way now.
        for (k, m) in &new {
            let d = m.distance(&self.conf.weights);
            if self.table.get(&k.0).is_some_and(|t| t.distance_of(From::Connected(k.1)) != d) {
                let path = dual::local(Route { metric: *m, ..unreachable(k.0) }, &self.conf.weights);
                self.feed(k.0, From::Connected(k.1), path, Event::Update, now);
            }
        }
    }

    /// A selected route of another protocol, or its end.
    pub fn redistributed(&mut self, p: Prefix, proto: Proto, r: Option<&RouteAttrs>, now: Instant) {
        if unusable(&p) || proto == Proto::Eigrp {
            return;
        }
        match r {
            Some(r) => {
                let ifindex = r.group.nexthops().first().map_or(0, |h| h.ifindex);
                self.foreign.insert((p, proto), Foreign { tag: r.tag, metric: r.metric, ifindex });
            }
            None => drop(self.foreign.remove(&(p, proto))),
        }
        self.advertise_foreign(p, proto, now);
        // `commit` is left to `flush`, as they come by the thousand.
    }

    fn advertise_foreign(&mut self, p: Prefix, proto: Proto, now: Instant) {
        let from = From::Redistributed(proto);
        let path = self.foreign.get(&(p, proto)).and_then(|f| {
            let metric = match self.conf.redistribute.get(&proto)? {
                Some((b, d, r, l, m)) => Metric::new(*b, *d, *r, *l, *m as u32),
                None => self.links.get(&f.ifindex).map_or(Metric::new(crate::config::BANDWIDTH, crate::config::DELAY, 255, 1, 1500), |l| l.metric),
            };
            let external = External { router: self.id, asn: 0, tag: f.tag, metric: f.metric, proto: proto_number(proto), flags: 0 };
            dual::local(Route { metric, external: Some(external), ..unreachable(p) }, &self.conf.weights)
        });
        let known = self.table.get(&p).and_then(|d| d.paths.get(&from));
        if known != path.as_ref() {
            self.feed(p, from, path, Event::Update, now);
        }
    }

    // ---- Topology

    fn feed(&mut self, p: Prefix, from: From, path: Option<Path>, ev: Event, now: Instant) {
        let d = self.table.entry(p).or_default();
        let t = d.event(from, path, ev, &self.up, now);
        if t.changed {
            self.serial += 1;
            d.serial = self.serial;
        }
        match &d.active {
            None => self.timers.cancel(&Timer::Stuck(p)),
            Some(a) if self.conf.active != 0 => {
                self.timers.set_if_idle(Timer::Stuck(p), a.since + Duration::from_secs(self.conf.active as u64) / 2);
            }
            _ => {}
        }
        self.work.dirty.insert(p);
        if let Some(except) = t.query {
            self.work.queries.insert(p, except);
        }
        if let Some(n) = t.reply {
            self.work.replies.entry(n).or_default().insert(p);
        }
    }

    /// A route as a neighbor has sent it: a path, unless it is useless or refused.
    fn judge(&mut self, n: Nbr, r: &Route) -> Option<Path> {
        let l = self.links.get(&n.0)?;
        let usable = r.metric.is_reachable() && r.metric.hops < MAX_HOPS && !unusable(&r.prefix);
        let ours = r.external.is_some_and(|e| e.router == self.id);
        let refused = usable && !l.permits(&self.filters, Dir::In, &r.prefix);
        if let Some(x) = self.neighbors.get_mut(&n) {
            if refused {
                x.refused.insert(r.prefix, *r);
            } else {
                x.refused.remove(&r.prefix);
            }
        }
        if !usable || ours || refused { None } else { dual::path(*r, &l.metric, &self.conf.weights) }
    }

    /// Judge again what neighbors have sent.
    fn relearn(&mut self, now: Instant) {
        let mut all: Vec<(Nbr, Route)> = vec![];
        for d in self.table.values() {
            all.extend(d.paths.iter().filter_map(|(f, p)| Some((f.neighbor()?, p.route))));
        }
        for (n, x) in &self.neighbors {
            all.extend(x.refused.values().map(|r| (*n, *r)));
        }
        for (n, r) in all {
            let path = self.judge(n, &r);
            let known = self.table.get(&r.prefix).and_then(|d| d.paths.get(&From::Neighbor(n)));
            if known != path.as_ref() {
                self.feed(r.prefix, From::Neighbor(n), path, Event::Update, now);
            }
        }
    }

    /// Find out what a summary has to look like.
    fn summarize(&mut self, s: Prefix, now: Instant) {
        let wanted = self.links.values().any(|l| l.running && l.summaries.contains(&s));
        let inside = self.table.range(s..).take_while(|(p, _)| s.contains(p.addr()));
        let parts = inside.filter(|(p, d)| p.len() > s.len() && d.advert.metric.is_reachable() && !d.advert.summary);
        let best = parts.map(|(_, d)| d.advert.metric).min_by_key(|m| m.distance(&self.conf.weights)).filter(|_| wanted);
        let path = best.and_then(|metric| dual::local(Route { metric, ..unreachable(s) }, &self.conf.weights));
        let known = self.table.get(&s).and_then(|d| d.paths.get(&From::Summary));
        if known != path.as_ref() {
            self.feed(s, From::Summary, path, Event::Update, now);
        }
    }

    /// What to tell on an interface; `None`: nothing at all.
    fn told(&self, a: &Advert, p: Prefix, l: &Link) -> Option<Route> {
        if l.is_summarized(&p) || !l.permits(&self.filters, Dir::Out, &p) || (a.summary && !l.summaries.contains(&p)) {
            return None;
        }
        if a.split == l.info.ifindex || !a.metric.is_reachable() {
            return Some(unreachable(p));
        }
        Some(Route { metric: a.metric, tag: a.tag, external: a.external, ..unreachable(p) })
    }

    /// Bring routes and neighbors up to date after changes of the topology.
    fn commit(&mut self, now: Instant) {
        let summaries: BTreeSet<Prefix> = self.links.values().flat_map(|l| l.summaries.iter().copied()).collect();
        let mut dirty = BTreeSet::new();
        loop {
            let new = std::mem::take(&mut self.work.dirty);
            if new.is_empty() {
                break;
            }
            for s in &summaries {
                if new.iter().any(|p| p.len() > s.len() && s.contains(p.addr())) {
                    self.summarize(*s, now);
                }
            }
            dirty.extend(new);
        }
        let Work { queries, replies, .. } = std::mem::take(&mut self.work);
        // What neighbors know, what they shall know, and which ones are to be asked.
        let mut news = vec![];
        for p in &dirty {
            self.install(*p);
            let Some(d) = self.table.get_mut(p) else { continue };
            let except = queries.get(p).copied().filter(|_| d.active.is_some());
            if d.advert != d.sent || except.is_some() {
                news.push((*p, d.sent, d.advert, except));
                d.sent = d.advert;
            }
        }
        let speaking: BTreeSet<u32> = self.up.iter().map(|n| n.0).collect();
        for i in speaking {
            let Some(l) = self.links.get(&i) else { continue };
            let said = |a: &Advert, p: Prefix| self.told(a, p, l).unwrap_or(unreachable(p));
            let (mut ask, mut tell) = (vec![], vec![]);
            for (p, old, new, except) in &news {
                let (old, new) = (said(old, *p), said(new, *p));
                if except.is_some_and(|e| e == 0 || e != i) {
                    ask.push(Route { flags: ROUTE_ACTIVE, ..new });
                } else if old != new {
                    // Neighbors where a route leads to have never heard of it.
                    tell.push(new);
                }
            }
            self.send_all(i, Op::Query, ask, now);
            self.send_all(i, Op::Update, tell, now);
        }
        for (n, all) in replies.into_iter().filter(|r| !r.1.is_empty()) {
            let Some(l) = self.links.get(&n.0).filter(|_| self.up.contains(&n)) else { continue };
            let answer = |p: &Prefix| self.table.get(p).and_then(|d| self.told(&d.advert, *p, l)).unwrap_or(unreachable(*p));
            let all: Vec<Route> = all.iter().map(answer).collect();
            for p in self.packets(n.0, Op::Reply, all) {
                self.enqueue(n, Arc::new(p), now);
            }
        }
        for p in &dirty {
            if self.table.get(p).is_some_and(|d| d.is_over()) {
                self.table.remove(p);
            }
        }
        self.flush();
    }

    /// The route of a prefix for the rest of the router.
    fn install(&mut self, p: Prefix) {
        let route = self.table.get(&p).and_then(|d| {
            let paths = d.usable(self.conf.variance, self.conf.paths);
            let (from, best) = paths.first()?;
            let external = best.route.external;
            let route = |hops, distance| Installed { hops, distance, metric: best.distance, tag: external.map_or(best.route.tag as u32, |e| e.tag) };
            match from {
                From::Connected(_) | From::Redistributed(_) => None,
                From::Summary => Some(route(vec![NextHop::blackhole()], SUMMARY)),
                From::Neighbor(_) => {
                    let even = paths.iter().all(|x| x.1.distance == best.distance);
                    let hop = |(f, x): &(From, &Path)| {
                        let n = f.neighbor()?;
                        let l = self.links.get(&n.0)?;
                        let to = Some(x.route.nexthop).filter(|h| l.on_link(*h) && *h != l.addr).unwrap_or(n.1);
                        let share = 240 * best.distance as u64 / x.distance.max(1) as u64;
                        let weight = if even { 1 } else { share.clamp(1, 240) as u8 };
                        Some(NextHop { ifindex: n.0, weight, onlink: l.info.pointopoint, ..NextHop::gateway(to.into()) })
                    };
                    let hops: Vec<NextHop> = paths.iter().filter_map(hop).collect();
                    (!hops.is_empty()).then(|| route(hops, if external.is_some() { EXTERNAL } else { INTERNAL }))
                }
            }
        });
        if self.fib.get(&p) == route.as_ref() {
            return;
        }
        match route {
            None => {
                self.fib.remove(&p);
                self.batch.withdraw(p);
            }
            Some(r) => {
                let mut a = RouteAttrs::new(NextHopGroup::new(r.hops.clone(), false), r.distance).metric(r.metric);
                a.tag = r.tag;
                let a = self.batch.attrs(a);
                self.batch.add(p, a);
                self.fib.insert(p, r);
            }
        }
    }

    /// Finish what `redistributed` has begun.
    pub fn done(&mut self, now: Instant) {
        self.commit(now);
    }

    fn flush(&mut self) {
        if !self.batch.is_empty() {
            let b = std::mem::replace(&mut self.batch, RouteBatch::new(self.vrf));
            self.out.push(Out::Routes(b));
        }
    }

    // ---- Sending

    fn log_packet(&self, dir: &str, op: Op, p: &Packet, n: Nbr) {
        let name = if op == Op::Hello && p.ack != 0 { "ack".into() } else { format!("{op:?}").to_lowercase() };
        if self.debug.contains(&format!("{name} {dir}")) || self.debug.contains(&format!("transmit {dir}")) {
            let peer = if n.1.is_unspecified() { packet::GROUP } else { n.1 };
            debug!("eigrp {}: {dir} {name} {peer} on {}, flags {:#x}, seq {}, ack {}, {} routes", self.asn, self.name(n.0), p.flags, p.seq, p.ack, p.routes.len());
        }
    }

    fn transmit(&mut self, ifindex: u32, to: Option<Ipv4Addr>, p: &Packet) {
        self.log_packet("send", p.op, p, (ifindex, to.unwrap_or(Ipv4Addr::UNSPECIFIED)));
        let Some(l) = self.links.get(&ifindex) else { return };
        let key = l.chain.as_ref().and_then(|c| c.send(unix_time()));
        let sign = match key {
            Some(k) => Signer { mode: l.mode, id: k.id, secret: &k.secret, source: l.addr },
            None if l.mode == AuthMode::None => Signer { mode: AuthMode::None, id: 0, secret: "", source: l.addr },
            // Better silent than without protection.
            None => return,
        };
        let data = p.encode(Some(sign));
        self.traffic.count(p, false);
        let t = self.link_traffic.entry(ifindex).or_default();
        let c = &mut t.sent[(p.seq == 0) as usize][to.is_some() as usize];
        *c = c.wrapping_add(1);
        self.out.push(Out::Send { ifindex, src: l.addr, to, data });
    }

    fn hello(&mut self, ifindex: u32, now: Instant) {
        let Some(l) = self.links.get(&ifindex).filter(|l| l.speaks()) else { return };
        let h = Hello { parameters: Some((self.conf.weights, l.conf.hold)), software: Some(packet::SOFTWARE), ..Hello::default() };
        let (p, fixed, passive) = (Packet { hello: h, ..Packet::new(Op::Hello, self.asn) }, l.fixed.clone(), l.passive);
        let interval = Duration::from_secs(l.conf.hello as u64);
        fixed.into_iter().for_each(|a| self.transmit(ifindex, Some(a), &p));
        if !passive {
            self.transmit(ifindex, None, &p);
        }
        let next = self.rng.jitter(interval, 85, 100);
        self.timers.set(Timer::Hello(ifindex), now + next);
    }

    fn acknowledge(&mut self, n: Nbr, seq: u32) {
        self.transmit(n.0, Some(n.1), &Packet { ack: seq, ..Packet::new(Op::Hello, self.asn) });
    }

    fn next_seq(&mut self) -> u32 {
        self.seq = self.seq.wrapping_add(1).max(1);
        self.seq
    }

    /// Distribute routes to packets that fit.
    fn packets(&mut self, ifindex: u32, op: Op, routes: Vec<Route>) -> Vec<Packet> {
        let (mtu, mode) = self.links.get(&ifindex).map_or((1500, AuthMode::None), |l| (l.info.mtu, l.mode));
        let room = (mtu.min(9000) as usize).saturating_sub(OVERHEAD + packet::auth_size(mode)) / Route::SIZE;
        let new = |s: &mut Engine, r: &[Route]| Packet { seq: s.next_seq(), routes: r.to_vec(), ..Packet::new(op, s.asn) };
        routes.chunks(room.max(1)).map(|r| new(self, r)).collect()
    }

    /// Reliably to all neighbors of an interface.
    fn send_all(&mut self, ifindex: u32, op: Op, routes: Vec<Route>, now: Instant) {
        if routes.is_empty() {
            return;
        }
        for p in self.packets(ifindex, op, routes) {
            let here = || self.neighbors.range((ifindex, Ipv4Addr::UNSPECIFIED)..=(ifindex, Ipv4Addr::BROADCAST));
            // Once for everybody, if they all wait for nothing else.
            let group = here().count() > 1 && here().all(|(_, n)| n.is_up() && n.queue.is_empty()) && self.links.get(&ifindex).is_some_and(|l| !l.passive);
            let up: Vec<Nbr> = here().map(|n| *n.0).filter(|n| self.up.contains(n)).collect();
            let p = Arc::new(p);
            if group {
                self.transmit(ifindex, None, &p);
                for n in up {
                    self.wait_for(n, Item { packet: p.clone(), first: Some(now), tries: 1 }, now);
                }
            } else {
                if up.len() > 1 {
                    self.link_traffic.entry(ifindex).or_default().exceptions += 1;
                }
                up.into_iter().for_each(|n| self.enqueue(n, p.clone(), now));
            }
        }
    }

    fn wait_for(&mut self, n: Nbr, i: Item, now: Instant) {
        if let Some(x) = self.neighbors.get_mut(&n) {
            x.queue.push_back(i);
            self.timers.set(Timer::Resend(n), now + x.rto());
        }
    }

    fn enqueue(&mut self, n: Nbr, packet: Arc<Packet>, now: Instant) {
        let Some(x) = self.neighbors.get_mut(&n) else { return };
        x.queue.push_back(Item { packet, first: None, tries: 0 });
        if x.queue.len() == 1 {
            self.send_first(n, now);
        }
    }

    /// The first packet of the queue, for the first time or again.
    fn send_first(&mut self, n: Nbr, now: Instant) {
        let Some(x) = self.neighbors.get_mut(&n) else { return };
        let mut rto = x.rto();
        let last = x.last.map_or(0, |l| l.0);
        let Some(i) = x.queue.front_mut() else { return };
        i.first = i.first.or(Some(now));
        i.tries += 1;
        for _ in 1..i.tries {
            rto = (rto * 3 / 2).min(MAX_RTO);
        }
        if i.tries > 1 {
            x.retransmits += 1;
            self.link_traffic.entry(n.0).or_default().again += 1;
        }
        let mut p = (*i.packet).clone();
        // FRR only listens to a neighbor whose first packet has confirmed its own.
        if p.flags & flag::INIT != 0 && x.greeted {
            p.ack = last;
        }
        self.timers.set(Timer::Resend(n), now + rto);
        self.transmit(n.0, Some(n.1), &p);
    }

    /// All routes to one neighbor. `again`: it has some already.
    fn send_table(&mut self, n: Nbr, again: bool, now: Instant) {
        let Some(l) = self.links.get(&n.0) else { return };
        let all = self.table.iter().filter_map(|(p, d)| self.told(&d.sent, *p, l));
        let all: Vec<Route> = all.filter(|r| r.metric.is_reachable()).collect();
        let mut all = self.packets(n.0, Op::Update, all);
        if all.is_empty() {
            all.push(Packet { seq: self.next_seq(), ..Packet::new(Op::Update, self.asn) });
        }
        if again {
            all.iter_mut().for_each(|p| p.flags |= flag::RESTART);
            all[0].flags |= flag::INIT;
        }
        if let Some(p) = all.last_mut() {
            p.flags |= flag::END_OF_TABLE;
        }
        all.into_iter().for_each(|p| self.enqueue(n, Arc::new(p), now));
    }

    // ---- Neighbors

    fn greet(&mut self, n: Nbr, now: Instant) {
        let p = Packet { flags: flag::INIT, seq: self.next_seq(), ..Packet::new(Op::Update, self.asn) };
        self.enqueue(n, Arc::new(p), now);
    }

    /// Forget everything that a neighbor has said.
    fn forget(&mut self, n: Nbr, now: Instant) {
        self.up.remove(&n);
        self.work.replies.remove(&n);
        self.timers.cancel(&Timer::Resend(n));
        let from = From::Neighbor(n);
        let concerned = |d: &Dest| d.paths.contains_key(&from) || d.active.as_ref().is_some_and(|a| a.asked_by == Some(n) || a.waiting.contains(&n));
        let all: Vec<Prefix> = self.table.iter().filter(|(_, d)| concerned(d)).map(|(p, _)| *p).collect();
        all.into_iter().for_each(|p| self.feed(p, from, None, Event::Lost, now));
    }

    fn down(&mut self, n: Nbr, why: &str, now: Instant) {
        if self.up.contains(&n) {
            self.notify_down(n);
        }
        if self.neighbors.remove(&n).is_some() {
            info!("eigrp {}: neighbor {} ({}) is down: {why}", self.asn, n.1, self.name(n.0));
            self.timers.cancel(&Timer::Hold(n));
            self.forget(n, now);
        }
    }

    /// End the relation to some neighbors, and tell them.
    fn reset(&mut self, f: impl Fn(&Nbr) -> bool, why: &str, now: Instant) {
        let all: Vec<Nbr> = self.neighbors.keys().filter(|n| f(n)).copied().collect();
        for n in all {
            let hold = self.links.get(&n.0).map_or(0, |l| l.conf.hold);
            let h = Hello { parameters: Some((self.conf.weights, hold)), software: Some(packet::SOFTWARE), terminated: vec![n.1], ..Hello::default() };
            self.transmit(n.0, Some(n.1), &Packet { hello: h, ..Packet::new(Op::Hello, self.asn) });
            self.down(n, why, now);
        }
    }

    /// `clear ip eigrp neighbors`: returns those that were reset. `soft`: only exchange
    /// the routes again.
    pub fn clear(&mut self, ifindex: Option<u32>, addr: Option<Ipv4Addr>, soft: bool, now: Instant) -> Vec<Nbr> {
        let chosen = |n: &&Nbr| ifindex.is_none_or(|i| n.0 == i) && addr.is_none_or(|a| n.1 == a);
        let all: Vec<Nbr> = self.neighbors.keys().filter(chosen).copied().collect();
        if soft {
            all.iter().filter(|n| self.up.contains(n)).copied().collect::<Vec<_>>().into_iter().for_each(|n| self.send_table(n, true, now));
        } else {
            self.reset(|n| all.contains(n), "manually cleared", now);
            self.commit(now);
        }
        all
    }

    /// Say goodbye.
    pub fn stop(&mut self) {
        let all: Vec<u32> = self.links.iter().filter(|l| l.1.speaks()).map(|l| *l.0).collect();
        for i in all {
            let h = Hello { parameters: Some((GOODBYE, self.links[&i].conf.hold)), ..Hello::default() };
            let p = Packet { hello: h, ..Packet::new(Op::Hello, self.asn) };
            let fixed: Vec<Ipv4Addr> = self.links[&i].fixed.iter().copied().collect();
            fixed.into_iter().for_each(|a| self.transmit(i, Some(a), &p));
            if !self.links[&i].passive {
                self.transmit(i, None, &p);
            }
        }
    }

    // ---- Receiving

    pub fn receive(&mut self, src: Ipv4Addr, ifindex: u32, multicast: bool, data: &[u8], now: Instant) {
        let n = (ifindex, src);
        let Some(l) = self.links.get(&ifindex).filter(|l| l.speaks()) else { return };
        if self.links.values().any(|l| l.addr == src) || !l.on_link(src) || (l.passive && !l.fixed.contains(&src)) {
            return;
        }
        let bad = |why: &str| {
            if self.debug.iter().any(|d| d.ends_with("recv")) {
                debug!("eigrp {}: from {src} on {}: {why}", self.asn, l.info.name);
            }
        };
        let p = match Packet::decode(data) {
            Ok(p) => p,
            Err(e) => return bad(e),
        };
        if p.asn != self.asn {
            return;
        }
        if l.mode != AuthMode::None {
            let (mode, id) = auth_of(data);
            let key = l.chain.as_ref().and_then(|c| c.accept(id, unix_time()));
            if mode != l.mode || !key.is_some_and(|k| packet::verify(data, Signer { mode, id, secret: &k.secret, source: src })) {
                bad("authentication failed");
                // Whoever sends them must not make us send as many.
                if self.complained.is_none_or(|t| now - t >= Duration::from_secs(1)) {
                    self.complained = Some(now);
                    self.notify_bad_auth(n);
                }
                return;
            }
        }
        self.log_packet("recv", p.op, &p, n);
        self.traffic.count(&p, true);
        self.handle(n, &p, multicast, now);
        self.commit(now);
    }

    fn handle(&mut self, n: Nbr, p: &Packet, multicast: bool, now: Instant) {
        if p.op == Op::Hello && p.ack == 0 && !self.handle_hello(n, &p.hello, now) {
            return;
        }
        let Some(x) = self.neighbors.get_mut(&n) else { return };
        self.timers.set(Timer::Hold(n), now + x.hold);
        // As long as it has not confirmed our first packet, its own is no new beginning. Otherwise
        // both could go on forever to answer the other one's with another one.
        let known = x.greeted && x.acknowledged;
        if p.ack != 0 {
            self.acked(n, p.ack, now);
        }
        if p.seq == 0 {
            return;
        }
        let Some(x) = self.neighbors.get_mut(&n) else { return };
        if p.flags & flag::CONDITIONAL != 0 && multicast && x.expects.take() != Some(p.seq) {
            // It comes again for us alone.
            self.link_traffic.entry(n.0).or_default().unexpected += 1;
            return;
        }
        let this = (p.seq, p.digest());
        if x.last == Some(this) {
            return self.acknowledge(n, p.seq);
        }
        let first = p.op == Op::Update && p.flags & flag::INIT != 0 && p.flags & flag::RESTART == 0;
        if first {
            if known {
                info!("eigrp {}: neighbor {} ({}) is down: peer restarted", self.asn, n.1, self.name(n.0));
                if self.up.contains(&n) {
                    self.notify_down(n);
                }
                self.forget(n, now);
                let old = self.neighbors.remove(&n).unwrap();
                let new = Neighbor { hold: old.hold, version: old.version, greeted: true, last: Some(this), ..Neighbor::new(now) };
                self.neighbors.insert(n, new);
                self.greet(n, now);
            } else {
                x.greeted = true;
                x.last = Some(this);
                if !x.acknowledged {
                    self.send_first(n, now);
                }
            }
            self.acknowledge(n, p.seq);
            return self.check_up(n, now);
        }
        // Until it has sent its first packet it is not talking to us.
        if !x.is_up() {
            return;
        }
        x.last = Some(this);
        self.acknowledge(n, p.seq);
        self.routes(n, p, now);
    }

    /// Returns whether it is a neighbor afterwards.
    fn handle_hello(&mut self, n: Nbr, h: &Hello, now: Instant) -> bool {
        let known = self.neighbors.contains_key(&n);
        let ours = self.links.get(&n.0).map_or(Ipv4Addr::UNSPECIFIED, |l| l.addr);
        if let Some((k, hold)) = h.parameters {
            if k[..5] == GOODBYE[..5] {
                self.down(n, "interface goodbye received", now);
                return false;
            }
            if k[..5] != self.conf.weights[..5] {
                if known {
                    self.down(n, "K-value mismatch", now);
                } else if self.debug.contains("hello recv") {
                    debug!("eigrp {}: K-value mismatch with {} on {}", self.asn, n.1, self.name(n.0));
                }
                return false;
            }
            if h.terminated.contains(&ours) {
                self.down(n, "peer termination received", now);
                return false;
            }
            let x = self.neighbors.entry(n).or_insert_with(|| Neighbor::new(now));
            x.hold = Duration::from_secs(hold.max(1) as u64);
            x.version = h.software.unwrap_or(x.version);
        }
        let Some(x) = self.neighbors.get_mut(&n) else { return false };
        if let Some(next) = h.next_multicast {
            x.expects = (!h.busy.contains(&ours)).then_some(next);
        }
        if !known {
            // It has to know us before it accepts anything else.
            self.hello(n.0, now);
            self.greet(n, now);
        }
        true
    }

    fn acked(&mut self, n: Nbr, seq: u32, now: Instant) {
        let Some(x) = self.neighbors.get_mut(&n) else { return };
        let Some(i) = x.queue.front().filter(|i| i.packet.seq == seq && i.tries > 0) else { return };
        let first = i.packet.flags & (flag::INIT | flag::RESTART) == flag::INIT;
        // Of what was sent twice nobody knows which one is meant.
        let sent = i.first.filter(|_| i.tries == 1);
        x.queue.pop_front();
        if let Some(t) = sent {
            x.measured(now - t);
        }
        self.timers.cancel(&Timer::Resend(n));
        if first {
            x.acknowledged = true;
            self.check_up(n, now);
        }
        // `check_up` may have sent something already.
        if self.neighbors.get(&n).and_then(|x| x.queue.front()).is_some_and(|i| i.tries == 0) {
            self.send_first(n, now);
        }
    }

    fn check_up(&mut self, n: Nbr, now: Instant) {
        let Some(x) = self.neighbors.get_mut(&n).filter(|x| x.is_up()) else { return };
        if self.up.insert(n) {
            x.since = now;
            info!("eigrp {}: neighbor {} ({}) is up", self.asn, n.1, self.name(n.0));
            self.send_table(n, false, now);
        }
    }

    fn routes(&mut self, n: Nbr, p: &Packet, now: Instant) {
        let from = From::Neighbor(n);
        if p.op == Op::Update && p.flags & flag::RESTART != 0 && (p.flags & flag::INIT != 0) {
            if let Some(x) = self.neighbors.get_mut(&n) {
                x.resync = Some(BTreeSet::new());
            }
        }
        let mut answers = vec![];
        for r in &p.routes {
            let ev = match p.op {
                Op::Query => Event::Query,
                Op::Reply => Event::Reply,
                Op::SiaReply if r.flags & ROUTE_ACTIVE == 0 => Event::Reply,
                Op::SiaReply => {
                    if let Some(m) = self.table.get_mut(&r.prefix).and_then(|d| d.active.as_mut()?.reminded.get_mut(&n)) {
                        m.1 = true;
                    }
                    continue;
                }
                Op::SiaQuery => {
                    answers.push(r.prefix);
                    continue;
                }
                Op::Update => Event::Update,
                _ => continue,
            };
            if let Some(s) = self.neighbors.get_mut(&n).and_then(|x| x.resync.as_mut()) {
                s.insert(r.prefix);
            }
            let path = self.judge(n, r);
            // Nothing new about something unknown needs no work, but a query needs an answer.
            if path.is_none() && ev != Event::Query && !self.table.contains_key(&r.prefix) {
                continue;
            }
            self.feed(r.prefix, from, path, ev, now);
        }
        if p.flags & flag::END_OF_TABLE != 0 {
            if let Some(seen) = self.neighbors.get_mut(&n).and_then(|x| x.resync.take()) {
                let gone = |(p, d): (&Prefix, &Dest)| (d.paths.contains_key(&from) && !seen.contains(p)).then_some(*p);
                let gone: Vec<Prefix> = self.table.iter().filter_map(gone).collect();
                gone.into_iter().for_each(|p| self.feed(p, from, None, Event::Update, now));
                if let Some(x) = self.neighbors.get_mut(&n) {
                    x.refused.retain(|p, _| seen.contains(p));
                }
            }
        }
        if !answers.is_empty() {
            let Some(l) = self.links.get(&n.0) else { return };
            let answer = |p: &Prefix| {
                let Some(d) = self.table.get(p) else { return unreachable(*p) };
                let r = self.told(&d.advert, *p, l).unwrap_or(unreachable(*p));
                Route { flags: if d.active.is_some() { ROUTE_ACTIVE } else { 0 }, ..r }
            };
            let all = answers.iter().map(answer).collect();
            for p in self.packets(n.0, Op::SiaReply, all) {
                self.enqueue(n, Arc::new(p), now);
            }
        }
    }

    // ---- Time

    pub fn next_hello(&self) -> Option<Instant> {
        self.timers.iter().find(|t| matches!(t.0, Timer::Hello(_))).map(|t| t.1)
    }
    /// Only the hellos of `tick`. They have no numbers, so they can still be sent while
    /// another process begins to go on with what this one was.
    pub fn hellos(&mut self, now: Instant) {
        let due = self.timers.iter().take_while(|t| t.1 <= now);
        let due: Vec<u32> = due.filter_map(|(t, _)| if let Timer::Hello(i) = t { Some(*i) } else { None }).collect();
        due.into_iter().for_each(|i| self.hello(i, now));
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Hello(i) => self.hello(i, now),
                Timer::Hold(n) => self.down(n, "holding time expired", now),
                Timer::Resend(n) => {
                    if self.neighbors.get(&n).and_then(|x| x.queue.front()).is_some_and(|i| i.tries > RETRIES) {
                        self.reset(|x| *x == n, "retry limit exceeded", now);
                    } else {
                        self.send_first(n, now);
                    }
                }
                Timer::Stuck(p) => self.stuck(p, now),
            }
        }
        self.commit(now);
    }

    /// Answers have not come for a long time.
    fn stuck(&mut self, p: Prefix, now: Instant) {
        let Some(d) = self.table.get_mut(&p) else { return };
        let advert = d.advert;
        let Some(a) = &mut d.active else { return };
        let (mut ask, mut lost) = (vec![], BTreeSet::new());
        for n in &a.waiting {
            let m = a.reminded.entry(*n).or_insert((0, true));
            if m.1 && m.0 < REMINDERS {
                *m = (m.0 + 1, false);
                ask.push(*n);
            } else {
                lost.insert(*n);
            }
        }
        let next = now + Duration::from_secs(self.conf.active.max(1) as u64) / 2;
        self.timers.set(Timer::Stuck(p), next);
        for n in ask {
            let Some(l) = self.links.get(&n.0) else { continue };
            let r = Route { flags: ROUTE_ACTIVE, ..self.told(&advert, p, l).unwrap_or(unreachable(p)) };
            for p in self.packets(n.0, Op::SiaQuery, vec![r]) {
                self.enqueue(n, Arc::new(p), now);
            }
        }
        if !lost.is_empty() {
            warn!("eigrp {}: {p} is stuck in active", self.asn);
            lost.iter().for_each(|n| self.notify_stuck(&p, *n));
            self.reset(|n| lost.contains(n), "stuck in active", now);
        }
    }

    #[cfg(test)]
    pub fn up_count(&self) -> usize {
        self.up.len()
    }
    /// Is everything in order, and has everybody been told?
    #[cfg(test)]
    pub fn is_settled(&self) -> bool {
        self.table.values().all(|d| d.active.is_none() && d.distance != packet::INFINITY) && self.neighbors.values().all(|n| n.is_up() && n.queue.is_empty())
    }
}

impl Link {
    /// Is an address one that a neighbor on this link can have?
    fn on_link(&self, a: Ipv4Addr) -> bool {
        self.info.addrs.iter().any(|x| match x.peer {
            Some(p) => p == a,
            None => Prefix::new(x.addr, x.len).contains(a.into()) || (self.info.pointopoint && x.len == 32),
        }) && !a.is_unspecified() && !a.is_multicast()
    }
}
