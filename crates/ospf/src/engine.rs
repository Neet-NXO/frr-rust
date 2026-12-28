//! One OSPF instance: its state, its timers and its interfaces.
//!
//! What can be serialized here goes to a new process of the program ([`crate::handover`]).
//! The names are a format: another version reads them.

use crate::conf::*;
use crate::lsa::*;
use crate::spf::Routes;
use igp::throttle::Throttle;
use igp::timer::{Ms, Rng, Timers};
use igp::wire::ip4;
use rib_api::{InterfaceInfo, Prefix, Proto, RedistributedRoute, RouteAttrs, RouteBatch, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

/// An interface of the engine. OSPFv2 has one for each subnet of a link.
pub type IfId = u32;
/// A neighbor on an interface: by router id, or by address where version 2 says so.
pub type NbrId = u32;

/// What the engine wants done.
#[derive(Clone, Debug)]
pub enum Out {
    Send { ifindex: u32, src: Option<IpAddr>, dst: IpAddr, pkt: Vec<u8> },
    /// Receive packets for this multicast group.
    Member { ifindex: u32, group: IpAddr, on: bool },
    Routes(RouteBatch),
    /// Claim a block of labels, by first label and size, or give it back.
    Reserve(u32, u32),
    Release(u32, u32),
    /// Watch this neighbor with BFD, or no longer.
    Bfd { ifindex: u32, local: IpAddr, peer: IpAddr, conf: Option<BfdConf> },
    /// Labels, for segment routing: the whole new state of those that changed.
    Labels(Vec<(u32, Option<rib_api::LabelAction>)>),
    /// The RIB may forget what our predecessor had installed.
    Sweep,
    /// What others may know of an area.
    Ted(u32, Option<ted_api::Topology>),
    Trap(module_api::snmp::Trap),
    /// For the clients of the OSPF API.
    Api(crate::api::Event),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum T {
    Hello(IfId),
    Wait(IfId),
    Ack(IfId),
    Inactive(IfId, NbrId),
    Dd(IfId, NbrId),
    Req(IfId, NbrId),
    Rxmt(IfId, NbrId),
    Poll(IfId, NbrId),
    /// The other side restarts gracefully.
    Helper(IfId, NbrId),
    Spf,
    /// Refresh our own LSA, or flush one that reached its maximum age.
    Lsa(DbKey),
    /// Originate what was held back by the minimum interval.
    Pending(DbKey),
    /// Max-metric, on startup.
    StubEnd,
    /// Our own graceful restart.
    GrEnd,
    Aggregate,
    Purge,
    /// Announce our restart again.
    Grace(IfId),
    /// Our restart: do not wait for adjacencies that will not come.
    GrCheck,
    /// By now we have all the routes that there are.
    Sweep,
    /// Do not wait any longer for LDP.
    Ldp(IfId),
    /// Others need to know what has changed.
    Ted,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum IfState {
    Down,
    Loopback,
    Waiting,
    P2p,
    DrOther,
    Backup,
    Dr,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum NbrState {
    Down,
    Attempt,
    Init,
    TwoWay,
    ExStart,
    Exchange,
    Loading,
    Full,
}

/// What makes a new calculation necessary, as FRR abbreviates it: `R+`, `R-`, `N+`, `N-`, `L+` and
/// `L-` for router, network and link LSAs that come or go, `R*` for our own, `C` for the
/// configuration and interfaces, `A` for our role, `GR` for a restart. `S`, `E` and `O` are for
/// summaries, external routes and opaque LSAs, for which only the routes are calculated again.
pub type Why = &'static str;

/// Why something has happened.
pub type Reason = &'static str;

#[derive(Serialize, Deserialize)]
pub struct Nbr {
    pub rid: u32,
    pub addr: IpAddr,
    pub state: NbrState,
    pub prio: u8,
    pub dr: u32,
    pub bdr: u32,
    pub options: u32,
    /// Version 3.
    pub iface_id: u32,
    pub dd_seq: u32,
    /// We are the master of the exchange.
    pub master: bool,
    pub last_dd: (u8, u32, u32),
    /// Last description packet, for retransmission.
    pub dd_sent: Vec<u8>,
    /// What is still to be described, in reverse.
    pub summary: Vec<DbKey>,
    pub peer_more: bool,
    pub requests: BTreeMap<LsaKey, (i32, u16, u16)>,
    /// The last of those in the latest request packet.
    pub asked: Option<LsaKey>,
    /// Sent and not yet acknowledged: as it is in the database.
    #[serde(with = "crate::handover::keys")]
    pub rxmt: BTreeMap<DbKey, Arc<[u8]>>,
    pub crypt_seq: u64,
    pub changes: u32,
    /// Update packets sent again.
    pub resent: u32,
    /// Why and when it last lost state.
    pub regressed: Option<(String, Ms)>,
    pub full_since: Ms,
    pub last_change: Ms,
    pub bfd: bool,
    /// Configured (NBMA).
    #[serde(skip)]
    pub conf: Option<NbrConf>,
    /// We help it restart: until then, and why.
    pub helper: Option<Helper>,
    /// Why we last stopped helping, or did not begin.
    #[serde(deserialize_with = "crate::handover::reason")]
    pub helped: Option<Reason>,
    #[serde(deserialize_with = "crate::handover::reason")]
    pub refused: Option<Reason>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug)]
pub struct Helper {
    pub until: Ms,
    /// In seconds: as asked for, and as granted.
    pub period: u32,
    pub actual: u32,
    pub reason: u8,
}

impl Nbr {
    pub fn new(rid: u32, addr: IpAddr) -> Nbr {
        Nbr {
            rid, addr, state: NbrState::Down, prio: 0, dr: 0, bdr: 0, options: 0, iface_id: 0, dd_seq: 0, master: false,
            last_dd: (0, 0, 0), dd_sent: vec![], summary: vec![], peer_more: true, requests: BTreeMap::new(), asked: None, rxmt: BTreeMap::new(),
            crypt_seq: 0, changes: 0, resent: 0, regressed: None, full_since: 0, last_change: 0, bfd: false, conf: None, helper: None, helped: None, refused: None,
        }
    }
    /// Fully, or it is about to be so again after a restart that we help it with.
    pub fn adjacent(&self) -> bool {
        self.state == NbrState::Full || self.helper.is_some()
    }
    /// How hello packets name it as designated router.
    pub fn ident(&self, v3: bool) -> u32 {
        match self.addr {
            IpAddr::V4(a) if !v3 => a.into(),
            _ => self.rid,
        }
    }
}

/// What is known about a neighbor that BFD looks for.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Quick {
    pub local: IpAddr,
    pub id: NbrId,
    pub rid: u32,
    pub prio: u8,
    /// BFD hears it.
    pub up: bool,
    /// Name of the interface.
    pub name: String,
}

impl Quick {
    pub fn new(f: &Iface, id: NbrId, n: &Nbr) -> Quick {
        Quick { local: f.addr, id, rid: n.rid, prio: n.prio, up: false, name: f.name.clone() }
    }
}

/// Whether labels for the neighbor are awaited (RFC 5443).
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum LdpSync {
    Off,
    /// At most until then. In the meantime the link has the highest metric.
    Waiting(Option<Ms>),
    Done,
}

#[derive(Serialize, Deserialize)]
pub struct Iface {
    pub ifindex: u32,
    pub name: String,
    pub area: u32,
    pub kind: NetType,
    pub state: IfState,
    /// Version 3: link-local.
    pub addr: IpAddr,
    pub plen: u8,
    pub peer: Option<Ipv4Addr>,
    /// Version 3: global prefixes.
    #[serde(with = "igp::wire::rib")]
    pub prefixes: Vec<Prefix>,
    pub mtu: u32,
    pub cost: u32,
    #[serde(skip)]
    pub params: IfParams,
    pub passive: bool,
    pub dr: u32,
    pub bdr: u32,
    pub nbrs: BTreeMap<NbrId, Nbr>,
    /// Link scope.
    #[serde(skip)]
    pub db: Db,
    pub acks: Vec<[u8; HDR]>,
    /// To send when the current events are dealt with.
    #[serde(skip)]
    pub flood: BTreeSet<DbKey>,
    /// Transit area and router id of the other end.
    pub vlink: Option<(u32, u32)>,
    pub changes: u32,
    /// Packets received and sent, by type.
    pub rx: [u64; 5],
    pub tx: [u64; 5],
    /// Has joined AllSPFRouters, AllDRouters.
    pub groups: (bool, bool),
    pub ldp: LdpSync,
}

impl Iface {
    pub fn hello(&self) -> Ms {
        match self.params.hello_multiplier {
            Some(m) => 1000 / m as Ms,
            None => self.params.hello.unwrap_or(10) as Ms * 1000,
        }
    }
    pub fn dead(&self) -> Ms {
        // As in FRR, where both ends of a link may count on it: only for OSPFv2 does it follow
        // the hello interval.
        let hellos = || self.params.hello.filter(|_| self.addr.is_ipv4()).map_or(40_000, |h| h as Ms * 4000);
        self.params.dead.map_or_else(hellos, |d| d as Ms)
    }
    pub fn retransmit(&self) -> Ms {
        self.params.retransmit.unwrap_or(5) as Ms * 1000
    }
    /// What we tell others that it costs.
    pub fn metric(&self) -> u32 {
        if matches!(self.ldp, LdpSync::Waiting(_)) { 0xffff } else { self.cost }
    }
    pub fn delay(&self) -> u16 {
        self.params.transmit_delay.unwrap_or(1)
    }
    pub fn prio(&self) -> u8 {
        self.params.priority.unwrap_or(1)
    }
    /// How we are named as designated router.
    pub fn ident(&self, v3: bool, rid: u32) -> u32 {
        match self.addr {
            IpAddr::V4(a) if !v3 => a.into(),
            _ => rid,
        }
    }
    /// Elects a designated router.
    pub fn multi_access(&self) -> bool {
        matches!(self.kind, NetType::Broadcast | NetType::Nbma)
    }
    pub fn full(&self) -> impl Iterator<Item = &Nbr> {
        self.nbrs.values().filter(|n| n.adjacent())
    }
    /// The subnet, version 2.
    pub fn subnet(&self) -> Prefix {
        Prefix::new(self.addr, self.plen)
    }
    /// The network counts as transit: it has a designated router with a full adjacency.
    pub fn transit(&self, v3: bool, rid: u32) -> bool {
        if !self.multi_access() || self.dr == 0 {
            return false;
        }
        if self.state == IfState::Dr {
            self.full().next().is_some()
        } else {
            self.state >= IfState::DrOther && self.dr != self.ident(v3, rid) && self.full().any(|n| n.ident(v3) == self.dr)
        }
    }
}

#[derive(Serialize, Deserialize, Default)]
pub struct Area {
    #[serde(skip)]
    pub conf: AreaConf,
    #[serde(skip)]
    pub db: Db,
    /// Virtual links pass through it.
    pub transit: bool,
    pub spf_runs: u32,
    /// Router or network LSAs have changed since the last calculation.
    #[serde(skip)]
    pub topology: bool,
    #[serde(skip)]
    pub spf: crate::spf::AreaSpf,
}

pub struct Engine {
    pub v3: bool,
    pub conf: Conf,
    pub vrf: VrfId,
    /// 0 until one is known.
    pub rid: u32,
    /// From the RIB, if none is configured.
    pub auto_rid: u32,
    pub now: Ms,
    /// Unix time in milliseconds at `now == 0`.
    pub wall: i64,
    pub links: BTreeMap<u32, InterfaceInfo>,
    pub ifs: BTreeMap<IfId, Iface>,
    pub(crate) next_if: IfId,
    pub areas: BTreeMap<u32, Area>,
    pub as_db: Db,
    pub timers: Timers<T>,
    pub rng: Rng,
    pub out: Vec<Out>,
    pub throttle: Throttle,
    /// Router, network and similar LSAs must be computed again.
    pub dirty: bool,
    /// The same for external ones.
    pub dirty_ext: bool,
    pub abr: bool,
    pub asbr: bool,
    /// Held back by the minimum interval.
    pub pending: BTreeMap<DbKey, (u8, Vec<u8>)>,
    /// LSAs at their maximum age, to be removed when all neighbors know.
    pub aged: BTreeSet<DbKey>,
    pub routes: Routes,
    /// Routes of other protocols.
    pub redist: BTreeMap<Prefix, BTreeMap<Proto, RouteAttrs>>,
    pub crypt_seq: u64,
    pub started: Ms,
    /// Advertise ourselves as no way through.
    pub stub_router: bool,
    pub stopping: bool,
    /// Graceful restart: do not originate until the adjacencies are back.
    pub restarting: bool,
    pub restart: Option<crate::gr::Restart>,
    /// The neighbors know that we are about to go away.
    pub prepared: Option<crate::gr::Restart>,
    pub last_helped: Option<Reason>,
    /// Neighbors that are looked for with BFD, whether there or not (`ip ospf bfd quick`), by
    /// interface and address.
    pub quick: BTreeMap<(u32, IpAddr), Quick>,
    /// Links on which LDP is ready.
    pub ldp_ready: BTreeSet<u32>,
    pub stats: Stats,
    /// The BFD sessions with neighbors, by interface and address. Only there for show commands.
    pub bfd_info: BTreeMap<(u32, IpAddr), bfd_api::SessionInfo>,
    /// Why the next calculation is to run.
    pub why: BTreeSet<Why>,
    /// Numbers of version 3 LSAs, by what they describe.
    pub ids: Ids,
    /// NSSA translation: areas where another router does it.
    pub translating: BTreeSet<u32>,
    pub sr: crate::sr::Sr,
    pub api: crate::api::Api,
    pub ted_wanted: bool,
    /// Areas about which others are to be told.
    pub(crate) ted_dirty: BTreeSet<u32>,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Stats {
    pub spf_runs: u32,
    pub spf_last: Ms,
    pub spf_us: u64,
    /// Why it ran last, see [`Why`].
    #[serde(default)]
    pub spf_why: String,
    pub originated: u32,
    pub received: u32,
    pub rx: [u64; 5],
    pub tx: [u64; 5],
    #[serde(deserialize_with = "crate::handover::counters")]
    pub errors: BTreeMap<Reason, u64>,
}

/// Stable numbers for LSAs that have no natural identifier.
#[derive(Serialize, Deserialize, Default)]
pub struct Ids {
    #[serde(with = "igp::wire::rib")]
    map: BTreeMap<(u16, u32, Prefix), u32>,
    /// By kind of LSA.
    next: BTreeMap<u16, u32>,
}

impl Ids {
    /// The number that it has, if any.
    pub fn of(&self, kind: u16, area: u32, p: Prefix) -> Option<u32> {
        self.map.get(&(kind, area, p)).copied()
    }

    pub fn get(&mut self, kind: u16, area: u32, p: Prefix) -> u32 {
        let next = self.next.entry(kind).or_default();
        *self.map.entry((kind, area, p)).or_insert_with(|| {
            *next += 1;
            *next
        })
    }
    pub fn put(&mut self, kind: u16, area: u32, p: Prefix, id: u32) {
        self.map.insert((kind, area, p), id);
        let next = self.next.entry(kind).or_default();
        *next = id.max(*next);
    }
}

pub fn all_spf(v3: bool) -> IpAddr {
    if v3 { Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 5).into() } else { Ipv4Addr::new(224, 0, 0, 5).into() }
}
pub fn all_dr(v3: bool) -> IpAddr {
    if v3 { Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 6).into() } else { Ipv4Addr::new(224, 0, 0, 6).into() }
}

impl Engine {
    /// `wall` is the Unix time in milliseconds that corresponds to time 0.
    pub fn new(v3: bool, vrf: VrfId, now: Ms, wall: i64, seed: u64) -> Engine {
        Engine {
            v3,
            conf: Conf::new(v3),
            vrf,
            rid: 0,
            auto_rid: 0,
            now,
            wall,
            links: BTreeMap::new(),
            ifs: BTreeMap::new(),
            next_if: 1,
            areas: BTreeMap::new(),
            as_db: Db::default(),
            timers: Timers::default(),
            rng: Rng::new(seed),
            out: vec![],
            throttle: Throttle::new(),
            dirty: false,
            dirty_ext: false,
            abr: false,
            asbr: false,
            pending: BTreeMap::new(),
            aged: BTreeSet::new(),
            routes: Routes::default(),
            redist: BTreeMap::new(),
            crypt_seq: 0,
            started: now,
            stub_router: false,
            stopping: false,
            restarting: false,
            restart: None,
            why: BTreeSet::new(),
            bfd_info: BTreeMap::new(),
            prepared: None,
            last_helped: None,
            ldp_ready: BTreeSet::new(), quick: BTreeMap::new(),
            stats: Stats::default(),
            ids: Ids::default(),
            translating: BTreeSet::new(),
            sr: Default::default(),
            api: Default::default(),
            ted_wanted: false,
            ted_dirty: BTreeSet::new(),
        }
    }

    pub fn unix(&self) -> i64 {
        (self.wall + self.now as i64) / 1000
    }

    pub fn db(&self, s: Scope) -> Option<&Db> {
        match s {
            Scope::As => Some(&self.as_db),
            Scope::Area(a) => self.areas.get(&a).map(|a| &a.db),
            Scope::Link(i) => self.ifs.get(&i).map(|i| &i.db),
        }
    }
    pub fn db_mut(&mut self, s: Scope) -> Option<&mut Db> {
        match s {
            Scope::As => Some(&mut self.as_db),
            Scope::Area(a) => self.areas.get_mut(&a).map(|a| &mut a.db),
            Scope::Link(i) => self.ifs.get_mut(&i).map(|i| &mut i.db),
        }
    }
    pub fn lsa(&self, k: &DbKey) -> Option<&Lsa> {
        self.db(k.0)?.get(&k.1)
    }

    pub fn deadline(&self) -> Option<Ms> {
        let now = self.dirty || self.dirty_ext || !self.out.is_empty() || self.ifs.values().any(|f| !f.flood.is_empty());
        if now { Some(self.now) } else { self.timers.next() }
    }

    /// Advance the time, run what is due, and gather what is to be sent.
    pub fn tick(&mut self, now: Ms) {
        self.now = self.now.max(now);
        while let Some(t) = self.timers.pop(self.now) {
            self.timer(t);
        }
        if self.dirty {
            self.dirty = false;
            self.originate();
        }
        if self.dirty_ext {
            self.dirty_ext = false;
            self.originate_external();
        }
        self.send_floods();
    }

    fn timer(&mut self, t: T) {
        match t {
            T::Hello(i) => self.hello_timer(i),
            T::Wait(i) => {
                if self.ifs.get(&i).is_some_and(|f| f.state == IfState::Waiting) {
                    self.elect(i);
                }
            }
            T::Ack(i) => self.send_acks(i),
            T::Inactive(i, n) => self.nbr_down(i, n, "inactivity timer"),
            T::Dd(i, n) => self.dd_timer(i, n),
            T::Req(i, n) => self.send_requests(i, n),
            T::Rxmt(i, n) => self.retransmit(i, n),
            T::Poll(i, n) => self.poll_timer(i, n),
            T::Helper(i, n) => self.helper_end(i, n, crate::gr::TIMEOUT),
            T::Spf => self.run_spf(),
            T::Lsa(k) => self.lsa_timer(k),
            T::Pending(k) => {
                if let Some((opt, body)) = self.pending.remove(&k) {
                    self.put_own(k, opt, body);
                }
            }
            T::StubEnd => {
                self.stub_router = false;
                self.dirty = true;
            }
            T::GrEnd => self.restart_end("grace period over"),
            T::Aggregate => self.dirty_ext = true,
            T::Purge => self.purge(),
            T::Ted => self.give_ted(),
            T::Grace(i) => self.grace_timer(i),
            T::GrCheck => self.late_check(),
            T::Ldp(i) => self.ldp_done(i),
            T::Sweep => self.out.push(Out::Sweep),
        }
    }

    /// Interfaces or neighbors have changed: calculate everything again.
    pub fn schedule_spf(&mut self, why: Why) {
        self.areas.values_mut().for_each(|a| a.topology = true);
        self.schedule_routes(why);
    }

    /// As above, but the shortest path trees are still good.
    pub fn schedule_routes(&mut self, why: Why) {
        self.why.insert(why);
        if !self.timers.active(T::Spf) {
            let at = self.throttle.schedule(self.now, &self.conf.spf);
            self.timers.set(T::Spf, at);
        }
    }

    // ---- configuration and interfaces ----

    pub fn configure(&mut self, conf: Conf) {
        if conf == self.conf {
            return;
        }
        let opaque: BTreeMap<IfId, bool> = self.ifs.iter().map(|(i, f)| (*i, self.says_opaque(f))).collect();
        let old = std::mem::replace(&mut self.conf, conf);
        let c = &self.conf;
        self.routes.again |= (c.distance, &c.distance_for, c.max_paths) != (old.distance, &old.distance_for, old.max_paths);
        self.update_rid();
        if self.conf.max_metric_startup.is_some() && old.max_metric_startup.is_none() && self.now < self.started + 1000 {
            self.stub_router = true;
            let s = self.conf.max_metric_startup.unwrap_or(0) as Ms;
            self.timers.set(T::StubEnd, self.now + s * 1000);
        }
        self.sync_areas();
        self.sync_ifaces();
        let other = |(i, f): &(&IfId, &Iface)| opaque.get(i).is_some_and(|o| *o != self.says_opaque(f));
        let nbrs: Vec<(IfId, NbrId)> = self.ifs.iter().filter(other).flat_map(|(i, f)| f.nbrs.iter().filter(|(_, x)| x.state >= NbrState::ExStart).map(|(n, _)| (*i, *n))).collect();
        nbrs.into_iter().for_each(|(i, n)| self.mismatch(i, n, "another opaque capability"));
        let nbma: Vec<IfId> = self.ifs.iter().filter(|(_, f)| f.kind == NetType::Nbma).map(|(i, _)| *i).collect();
        for i in nbma {
            self.sync_nbma(i);
        }
        self.check_helpers();
        self.sync_ldp();
        self.sr_configure();
        self.ted_soon(Scope::As);
        self.dirty = true;
        self.dirty_ext = true;
        self.schedule_spf("C");
    }

    fn update_rid(&mut self) {
        let want = self.conf.router_id.unwrap_or_else(|| {
            // Keep what we have: a change resets all adjacencies.
            if self.rid != 0 && old_rid_still_valid(self) { self.rid } else { self.auto_rid }
        });
        if want == self.rid {
            return;
        }
        if self.rid != 0 {
            self.reset();
        }
        self.rid = want;
        self.api_rid();
    }

    pub fn set_auto_rid(&mut self, rid: u32) {
        self.auto_rid = rid;
        if self.rid == 0 && self.conf.router_id.is_none() {
            self.rid = rid;
            self.api_rid();
            self.sync_ifaces();
            self.dirty = true;
            self.dirty_ext = true;
        }
    }

    /// Forget all adjacencies and the database, as `clear ip ospf process` does.
    pub fn reset(&mut self) {
        self.flush_all();
        let ids: Vec<IfId> = self.ifs.keys().copied().collect();
        for i in ids {
            self.remove_iface(i);
        }
        for a in self.areas.values_mut() {
            a.db.0.clear();
        }
        self.as_db.0.clear();
        self.pending.clear();
        self.timers.cancel_if(|t| matches!(t, T::Lsa(_) | T::Pending(_)));
        self.sync_ifaces();
        self.dirty = true;
        self.dirty_ext = true;
        self.schedule_spf("C");
    }

    fn sync_areas(&mut self) {
        let mut changed = vec![];
        for (id, a) in &mut self.areas {
            let c = self.conf.area(*id);
            if c.kind != a.conf.kind {
                changed.push(*id);
            }
            a.conf = c;
        }
        // Another kind of area has other options in its hellos.
        for id in changed {
            let ids: Vec<IfId> = self.ifs.iter().filter(|(_, f)| f.area == id).map(|(i, _)| *i).collect();
            for i in ids {
                self.remove_iface(i);
            }
            if let Some(a) = self.areas.get_mut(&id) {
                a.db.0.clear();
            }
            self.timers.cancel_if(|t| matches!(t, T::Lsa((Scope::Area(a), _)) | T::Pending((Scope::Area(a), _)) if *a == id));
            self.pending.retain(|k, _| k.0 != Scope::Area(id));
        }
    }

    pub fn set_link(&mut self, info: InterfaceInfo) {
        if info.vrf != self.vrf {
            return self.del_link(info.ifindex);
        }
        self.links.insert(info.ifindex, info);
        self.sync_ifaces();
    }

    pub fn del_link(&mut self, ifindex: u32) {
        if self.links.remove(&ifindex).is_some() {
            self.sync_ifaces();
        }
    }

    pub fn auto_cost(&self, l: &InterfaceInfo) -> u32 {
        if l.loopback {
            return 0;
        }
        // Without a known speed FRR assumes 10 Gbit/s.
        let bw = l.speed.filter(|s| *s > 0).unwrap_or(10_000) as u64;
        ((self.conf.ref_bw as u64 * 2 + bw) / (bw * 2)).clamp(1, 65535) as u32
    }

    /// The interfaces that should be running, by what tells them apart.
    pub(crate) fn wanted(&self) -> BTreeMap<(u32, IpAddr), Iface> {
        let mut out = BTreeMap::new();
        if self.rid == 0 {
            return out;
        }
        for l in self.links.values() {
            if !l.admin_up || !l.oper_up {
                continue;
            }
            if self.v3 {
                let p = self.conf.if_params(&l.name, None);
                let Some(area) = p.area else { continue };
                let ll = l.addrs.iter().find_map(|a| match a.addr {
                    IpAddr::V6(x) if x.is_unicast_link_local() => Some(a.addr),
                    _ => None,
                });
                let Some(addr) = ll.or(l.loopback.then_some(Ipv6Addr::LOCALHOST.into())) else { continue };
                let mut prefixes: Vec<Prefix> = l
                    .addrs
                    .iter()
                    .filter_map(|a| match a.addr {
                        IpAddr::V6(x) if !x.is_unicast_link_local() && !x.is_loopback() => Some(if l.loopback { Prefix::host(a.addr) } else { Prefix::new(a.addr, a.len) }),
                        _ => None,
                    })
                    .filter(|p2| p.advertise_list.as_ref().is_none_or(|n| self.conf.prefix_list(n, p2)))
                    .collect();
                prefixes.sort_unstable();
                prefixes.dedup();
                out.insert((l.ifindex, addr), self.new_iface(l, addr, 64, None, area, p, prefixes));
                continue;
            }
            let mut seen: Vec<Prefix> = vec![];
            for a in &l.addrs {
                let IpAddr::V4(ip) = a.addr else { continue };
                if ip.is_loopback() {
                    continue;
                }
                let net = Prefix::new(a.addr, a.len);
                // Secondary addresses.
                if seen.contains(&net) {
                    continue;
                }
                let p = self.conf.if_params(&l.name, Some(ip));
                let by_net = || {
                    let of = |x: IpAddr| self.conf.networks.iter().filter(|(n, _)| n.contains(x)).max_by_key(|(n, _)| n.len()).map(|(_, a)| *a);
                    of(a.peer.unwrap_or(a.addr))
                };
                let Some(area) = p.area.or_else(by_net) else { continue };
                seen.push(net);
                let peer = match a.peer {
                    Some(IpAddr::V4(p)) => Some(p),
                    _ => None,
                };
                out.insert((l.ifindex, a.addr), self.new_iface(l, a.addr, a.len, peer, area, p, vec![]));
            }
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn new_iface(&self, l: &InterfaceInfo, addr: IpAddr, plen: u8, peer: Option<Ipv4Addr>, area: u32, p: IfParams, prefixes: Vec<Prefix>) -> Iface {
        let kind = if l.loopback {
            NetType::Loopback
        } else {
            p.kind.unwrap_or(if l.pointopoint { NetType::P2p } else { NetType::Broadcast })
        };
        let v4 = match addr {
            IpAddr::V4(a) => Some(a),
            _ => None,
        };
        let cost = p.cost.unwrap_or_else(|| self.auto_cost(l));
        let passive = self.conf.is_passive(&l.name, v4) && kind != NetType::Loopback;
        Iface {
            ifindex: l.ifindex, name: l.name.clone(), area, kind, state: IfState::Down, addr, plen, peer, prefixes,
            mtu: p.ifmtu.unwrap_or(l.mtu).min(l.mtu.max(1)), cost, params: p, passive, dr: 0, bdr: 0, nbrs: BTreeMap::new(),
            db: Db::default(), acks: vec![], flood: BTreeSet::new(), vlink: None, changes: 0, rx: [0; 5], tx: [0; 5], groups: (false, false), ldp: LdpSync::Off,
        }
    }

    /// Bring the running interfaces in line with links and configuration.
    pub fn sync_ifaces(&mut self) {
        let mut want = self.wanted();
        let have: Vec<IfId> = self.ifs.iter().filter(|(_, f)| f.vlink.is_none()).map(|(i, _)| *i).collect();
        for i in have {
            let f = &self.ifs[&i];
            // Version 3 follows a changed link-local address.
            let key = match self.v3 {
                false => Some((f.ifindex, f.addr)),
                true => want.keys().find(|k| k.0 == f.ifindex).copied(),
            };
            match key.and_then(|k| want.remove(&k)) {
                Some(n) if n.area == f.area && n.kind == f.kind && n.plen == f.plen && n.passive == f.passive && n.name == f.name && n.addr == f.addr
                    && n.params.instance_id == f.params.instance_id =>
                {
                    let Some(f) = self.ifs.get_mut(&i) else { continue };
                    let timers = f.hello() != n.hello();
                    let prio = f.prio() != n.prio();
                    let bfd = f.params.bfd != n.params.bfd;
                    f.params = n.params;
                    f.mtu = n.mtu;
                    f.cost = n.cost;
                    f.peer = n.peer;
                    f.prefixes = n.prefixes;
                    if timers && self.timers.active(T::Hello(i)) {
                        self.timers.set(T::Hello(i), self.now);
                    }
                    if prio && f.multi_access() && f.state > IfState::Waiting {
                        self.elect(i);
                    }
                    if bfd {
                        self.update_bfd(i);
                    }
                }
                Some(n) => {
                    self.remove_iface(i);
                    self.add_iface(n);
                }
                None => self.remove_iface(i),
            }
        }
        for n in want.into_values() {
            self.add_iface(n);
        }
        self.sync_vlinks();
        self.quick_sync();
        self.dirty = true;
        self.dirty_ext = true;
    }

    fn sync_vlinks(&mut self) {
        let want: BTreeMap<(u32, u32), IfParams> = self
            .conf
            .areas
            .iter()
            .flat_map(|(a, c)| c.vlinks.iter().map(|(r, p)| ((*a, *r), p.clone())))
            .filter(|(k, _)| k.0 != 0)
            .collect();
        let have: Vec<(IfId, (u32, u32))> = self.ifs.iter().filter_map(|(i, f)| f.vlink.map(|v| (*i, v))).collect();
        for (i, v) in &have {
            match want.get(v) {
                Some(p) => {
                    if let Some(f) = self.ifs.get_mut(i) {
                        f.params = p.clone();
                    }
                }
                None => self.remove_iface(*i),
            }
        }
        for (v, p) in want {
            if have.iter().any(|h| h.1 == v) || self.rid == 0 {
                continue;
            }
            let id = self.next_if;
            self.next_if += 1;
            self.areas.entry(0).or_insert_with(|| Area { conf: self.conf.area(0), ..Default::default() });
            let f = Iface {
                ifindex: 0, name: format!("VLINK{}", id - 1), area: 0, kind: NetType::Virtual, state: IfState::Down,
                addr: Ipv4Addr::UNSPECIFIED.into(), plen: 32, peer: None, prefixes: vec![], mtu: 1500, cost: 0, params: p,
                passive: false, dr: 0, bdr: 0, nbrs: BTreeMap::new(), db: Db::default(), acks: vec![], flood: BTreeSet::new(),
                vlink: Some(v), changes: 0, rx: [0; 5], tx: [0; 5], groups: (true, false), ldp: LdpSync::Off,
            };
            // It comes up when the shortest path tree reaches the other end.
            self.ifs.insert(id, f);
            self.schedule_spf("C");
        }
    }

    fn add_iface(&mut self, f: Iface) {
        let id = self.next_if;
        self.next_if += 1;
        let new_area = !self.areas.contains_key(&f.area);
        if new_area {
            self.areas.insert(f.area, Area { conf: self.conf.area(f.area), ..Default::default() });
            self.schedule_spf("C");
        }
        self.ifs.insert(id, f);
        self.api_new_if(id, new_area);
        self.iface_up(id);
    }

    pub fn iface_up(&mut self, id: IfId) {
        let Some(f) = self.ifs.get_mut(&id) else { return };
        let state = match f.kind {
            NetType::Loopback => IfState::Loopback,
            NetType::P2p | NetType::P2mp | NetType::Virtual => IfState::P2p,
            _ if f.prio() == 0 => IfState::DrOther,
            _ => IfState::Waiting,
        };
        f.changes += 1;
        let old = f.state;
        f.state = state;
        if state == IfState::Loopback || f.passive {
            if state == IfState::Waiting {
                // Alone on the network.
                let me = f.ident(self.v3, self.rid);
                f.state = IfState::Dr;
                f.dr = me;
            }
            self.if_changed(id, old);
            self.dirty = true;
            return;
        }
        if state == IfState::Waiting {
            let at = self.now + f.dead();
            self.timers.set(T::Wait(id), at);
        }
        self.if_changed(id, old);
        self.ldp_start(id);
        let hello = self.restart_iface(id);
        self.timers.set(T::Hello(id), hello);
        self.update_groups(id);
        self.sync_nbma(id);
        self.quick_all(id);
        self.dirty = true;
    }

    /// Stop the interface and forget it.
    pub fn remove_iface(&mut self, id: IfId) {
        self.iface_down(id);
        let Some(f) = self.ifs.remove(&id) else { return };
        self.timers.cancel_if(|t| match t {
            T::Hello(i) | T::Wait(i) | T::Ack(i) | T::Grace(i) | T::Ldp(i) => *i == id,
            T::Lsa((Scope::Link(i), _)) | T::Pending((Scope::Link(i), _)) => *i == id,
            T::Poll(i, _) => *i == id,
            _ => false,
        });
        self.pending.retain(|k, _| k.0 != Scope::Link(id));
        if !self.ifs.values().any(|x| x.area == f.area) {
            self.areas.remove(&f.area);
            self.timers.cancel_if(|t| matches!(t, T::Lsa((Scope::Area(a), _)) | T::Pending((Scope::Area(a), _)) if *a == f.area));
            self.pending.retain(|k, _| k.0 != Scope::Area(f.area));
        }
        self.api_del_if(id, &f);
        self.dirty = true;
        self.dirty_ext = true;
        self.schedule_spf("C");
    }

    pub fn iface_down(&mut self, id: IfId) {
        let Some(f) = self.ifs.get(&id) else { return };
        for n in f.nbrs.keys().copied().collect::<Vec<_>>() {
            self.nbr_kill(id, n, "interface down");
        }
        let Some(f) = self.ifs.get_mut(&id) else { return };
        f.nbrs.clear();
        let old = f.state;
        f.state = IfState::Down;
        (f.dr, f.bdr) = (0, 0);
        f.acks.clear();
        f.flood.clear();
        self.if_changed(id, old);
        self.timers.cancel(T::Hello(id));
        self.timers.cancel(T::Wait(id));
        self.timers.cancel(T::Ack(id));
        self.timers.cancel(T::Grace(id));
        self.update_groups(id);
        self.dirty = true;
    }

    /// Join the groups that the interface's state calls for.
    pub fn update_groups(&mut self, id: IfId) {
        let v3 = self.v3;
        let Some(ifindex) = self.ifs.get(&id).filter(|f| f.vlink.is_none()).map(|f| f.ifindex) else { return };
        // Several subnets can share a link, and the memberships with it.
        let before = self.link_groups(ifindex);
        if let Some(f) = self.ifs.get_mut(&id) {
            f.groups = (f.state > IfState::Loopback && !f.passive, matches!(f.state, IfState::Dr | IfState::Backup) && !f.passive);
        }
        let after = self.link_groups(ifindex);
        if before.0 != after.0 {
            self.out.push(Out::Member { ifindex, group: all_spf(v3), on: after.0 });
        }
        if before.1 != after.1 {
            self.out.push(Out::Member { ifindex, group: all_dr(v3), on: after.1 });
        }
    }

    fn link_groups(&self, ifindex: u32) -> (bool, bool) {
        self.ifs.values().filter(|f| f.ifindex == ifindex && f.vlink.is_none()).fold((false, false), |g, f| (g.0 | f.groups.0, g.1 | f.groups.1))
    }

    // ---- LDP ----

    /// Settings of an interface: whether, and for how long, to wait for LDP.
    pub fn ldp_conf(&self, f: &Iface) -> (bool, u16) {
        let (all, one) = (self.conf.ldp_sync, f.params.ldp_sync.unwrap_or_default());
        let on = one.enable.or(all.enable).unwrap_or(false) && self.vrf == VrfId::DEFAULT && !self.v3 && f.kind != NetType::Loopback && f.vlink.is_none();
        (on, one.holddown.or(all.holddown).unwrap_or(0))
    }

    /// Start or stop waiting where the configuration has changed.
    fn sync_ldp(&mut self) {
        for i in self.ifs.keys().copied().collect::<Vec<_>>() {
            let f = &self.ifs[&i];
            if (self.ldp_conf(f).0 && f.kind == NetType::P2p) != (f.ldp != LdpSync::Off) {
                self.ldp_start(i);
            }
        }
    }

    fn ldp_start(&mut self, i: IfId) {
        let Some(f) = self.ifs.get(&i) else { return };
        let (on, hold) = self.ldp_conf(f);
        let until = (hold > 0).then_some(self.now + hold as Ms * 1000);
        let want = match (on && f.kind == NetType::P2p, self.ldp_ready.contains(&f.ifindex)) {
            (false, _) => LdpSync::Off,
            (_, true) => LdpSync::Done,
            _ => LdpSync::Waiting(until),
        };
        self.timers.cancel(T::Ldp(i));
        if let LdpSync::Waiting(Some(t)) = want {
            self.timers.set(T::Ldp(i), t);
        }
        if let Some(f) = self.ifs.get_mut(&i) {
            self.dirty |= f.ldp != want;
            f.ldp = want;
        }
    }

    fn ldp_done(&mut self, i: IfId) {
        self.timers.cancel(T::Ldp(i));
        if let Some(f) = self.ifs.get_mut(&i).filter(|f| matches!(f.ldp, LdpSync::Waiting(_))) {
            f.ldp = LdpSync::Done;
            self.dirty = true;
        }
    }

    /// LDP has, or no longer has, exchanged all labels on this link.
    pub fn ldp_synced(&mut self, ifindex: u32, up: bool) {
        if up { self.ldp_ready.insert(ifindex) } else { self.ldp_ready.remove(&ifindex) };
        for i in self.ifs.iter().filter(|(_, f)| f.ifindex == ifindex).map(|(i, _)| *i).collect::<Vec<_>>() {
            if up { self.ldp_done(i) } else { self.ldp_start(i) }
        }
    }

    // ---- redistribution ----

    pub fn redistributed(&mut self, routes: Vec<RedistributedRoute>) {
        let want = self.conf.redist_protos();
        for r in routes {
            if r.prefix.is_ipv6() != self.v3 {
                continue;
            }
            match r.route.filter(|_| want.contains(&r.proto)) {
                Some(a) => {
                    self.redist.entry(r.prefix).or_default().insert(r.proto, a);
                }
                None => {
                    if let Some(m) = self.redist.get_mut(&r.prefix) {
                        m.remove(&r.proto);
                        if m.is_empty() {
                            self.redist.remove(&r.prefix);
                        }
                    }
                }
            }
        }
        self.dirty_ext = true;
    }

    pub fn clear_neighbors(&mut self, ifname: Option<&str>) {
        let all: Vec<(IfId, NbrId)> = self
            .ifs
            .iter()
            .filter(|(_, f)| ifname.is_none_or(|n| f.name == n))
            .flat_map(|(i, f)| f.nbrs.keys().map(|n| (*i, *n)))
            .collect();
        for (i, n) in all {
            self.nbr_down(i, n, "cleared by command");
        }
    }

    pub fn clear_neighbor(&mut self, rid: u32) {
        let all: Vec<(IfId, NbrId)> =
            self.ifs.iter().flat_map(|(i, f)| f.nbrs.iter().filter(|(_, x)| x.rid == rid).map(|(n, _)| (*i, *n))).collect();
        for (i, n) in all {
            self.nbr_down(i, n, "cleared by command");
        }
    }

    /// Before the end: withdraw what we have said.
    pub fn stop(&mut self) {
        self.stopping = true;
        if self.is_prepared() {
            // The neighbors go on as if we were there.
            self.send_floods();
            return;
        }
        self.flush_all();
        let ids: Vec<IfId> = self.ifs.keys().copied().collect();
        self.send_floods();
        for i in ids {
            self.iface_down(i);
        }
    }

    pub fn log_nbr(&self, i: IfId, n: NbrId, old: NbrState, new: NbrState, why: &str) {
        let detail = self.conf.log_adj_detail;
        if !(detail || self.conf.log_adj && (old == NbrState::Full || new == NbrState::Full || new < old)) {
            return;
        }
        if let Some((f, x)) = self.ifs.get(&i).and_then(|f| Some((f, f.nbrs.get(&n)?))) {
            module_api::info!("adjacency to {} on {} from {old:?} to {new:?}: {why}", ip4(x.rid), f.name);
        }
    }
}

fn old_rid_still_valid(e: &Engine) -> bool {
    e.auto_rid == e.rid || e.ifs.values().any(|f| f.state > IfState::Down)
}
