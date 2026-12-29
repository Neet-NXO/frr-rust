//! The routing engine: one thread owns all tables.
//!
//! Sessions parse and hash UPDATEs on their own tasks and hand over batches.
//! The engine applies import policy, stores paths, marks destinations dirty,
//! and runs the decision process and the update groups over the dirty sets.
//! Because work is deferred to dirty sets, a destination that changes five
//! times while the engine is busy is decided and advertised once.

pub mod evpn;
pub mod flow;
mod gate;
pub mod export;
mod handover;
mod import;
mod labels;
mod local;
pub mod ls;
mod monitor;
mod capabilities;
mod rejoin;
pub mod show;
mod show_misc;
mod show_path;
mod show_peer;
pub mod snmp;
pub mod srv6;
mod vpn;
#[cfg(test)]
mod tests;

use crate::config::{Bandwidth, Config, GrMode, LocalAs, Instance, PeerAf, PeerConf, RemoteAs, Tree};
use crate::decision::{self, PeerInfo};
use crate::policy::{Changes, PeerNames};
use crate::scope;
use crate::store::{AttrId, AttrStore, NO_NH};
use crate::table::*;
use crate::wire::{
    self,
    attr::{self, Attrs},
    nlri::{Family, KeyRef, Prefix, FAMILIES, NFAM},
    open::Negotiated,
    update::{end_of_rib, Batch, Packed},
    Notification,
};
use crate::debug::{self, dbg_log, dbg_peer};
use crossbeam_channel::{Receiver, RecvTimeoutError, Sender};
use export::Group;
use serde::{Deserialize, Serialize};
use rib_api::{NextHop, NextHopGroup, RibClient, RibEvent, RouteAttrs, RouteBatch, VrfId};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub use handover::{Live, Resting, Step, Told};

pub type PeerId = u16;
/// Paths originated here.
pub const LOCAL: PeerId = 0;

/// Pseudo path ids of local paths, by origin.
pub const PID_NETWORK: u32 = 1;
pub const PID_REDIST: u32 = 2;
pub const PID_AGGREGATE: u32 = 3;
/// In BGP-LS: what BGP itself knows, then what other protocols do.
pub const PID_LS: u32 = 0x0100_0000;
/// VPN route exported from instance n: PID_EXPORT + n.
pub const PID_EXPORT: u32 = 0x4000_0000;
/// `network` of a VPN family.
pub const PID_VPN_NETWORK: u32 = 0x40ff_ffff;
/// Route imported from the VPN table: PID_IMPORT + destination id there.
pub const PID_IMPORT: u32 = 0x8000_0000;
/// Same from the EVPN table.
pub const PID_IMPORT_EVPN: u32 = 0xc000_0000;

/// Data for a session's writer. Messages may be shared between sessions.
#[derive(Debug, Clone)]
pub enum Out {
    /// Messages and this session's next hop bytes.
    /// Announcements also have the switch that their session shares until rules change.
    Shared(Arc<Packed>, Arc<[u8]>, Option<Arc<AtomicBool>>),
    Own(Vec<u8>),
    Close(Notification),
}

/// Engine side of a session's transmit queue.
pub struct Outbox {
    pub tx: tokio::sync::mpsc::UnboundedSender<Out>,
    /// Bytes queued and not yet handed to the kernel.
    pub queued: Arc<AtomicUsize>,
    /// The families to accept routes for.
    pub families: Arc<std::sync::Mutex<Vec<Family>>>,
}

impl Out {
    /// The rules have changed since: something else will be sent instead.
    pub fn is_void(&self) -> bool {
        matches!(self, Out::Shared(_, _, Some(x)) if x.load(Relaxed))
    }
}

impl Outbox {
    fn send(&self, o: Out) {
        let n = match &o {
            Out::Shared(p, ..) => p.data.len(),
            Out::Own(v) => v.len(),
            Out::Close(_) => 0,
        };
        self.queued.fetch_add(n, Relaxed);
        let _ = self.tx.send(o);
    }
}

/// Queue length above which an update group is paused.
pub const HIGH_WATER: usize = 48 << 20;

/// Reasons to refuse routes; indices in `Stats::rejects`.
pub const FILTERED: usize = 0;
pub const AS_LOOP: usize = 1;
pub const ORIGINATOR_LOOP: usize = 2;
pub const CLUSTER_LOOP: usize = 3;
pub const OWN_NEXTHOP: usize = 4;
/// Not refusals, but counted with them.
pub const UNKNOWN_WITHDRAW: usize = 5;
pub const MALFORMED: usize = 6;
pub const REJECTS: usize = 7;

#[derive(Default, Debug)]
pub struct Stats {
    /// Messages received and sent, by type.
    pub rx: [AtomicU64; 7],
    pub tx: [AtomicU64; 7],
    /// When the last message was received, sent, and the last UPDATE received.
    pub last_rx: AtomicU32,
    pub last_tx: AtomicU32,
    pub last_update: AtomicU32,
    pub state: AtomicU32,
    /// Round trip time in ms.
    pub rtt: AtomicU32,
    /// Size of the TCP segments that are sent.
    pub mss: AtomicU32,
    /// Somebody wants a copy of the received messages.
    pub tap: AtomicBool,
    /// Routes refused, by reason.
    pub rejects: [AtomicU32; REJECTS],
}

/// Seconds since the system started, the same in all processes. From 1: 0 stands for never.
pub fn clock() -> u32 {
    module_api::handover::time::to_duration(Instant::now()).as_secs() as u32 + 1
}

impl Stats {
    pub fn received(&self, kind: u8) {
        self.rx[(kind as usize).min(6)].fetch_add(1, Relaxed);
        self.last_rx.store(clock(), Relaxed);
        if kind == wire::MSG_UPDATE {
            self.last_update.store(clock(), Relaxed);
        }
    }
    pub fn sent(&self, kind: u8, n: u64) {
        self.tx[(kind as usize).min(6)].fetch_add(n, Relaxed);
        self.last_tx.store(clock(), Relaxed);
    }
    pub fn clear(&self) {
        self.rx.iter().chain(&self.tx).for_each(|x| x.store(0, Relaxed));
    }
    pub fn total(of: &[AtomicU64; 7]) -> u64 {
        of.iter().map(|x| x.load(Relaxed)).sum()
    }
}

#[derive(Debug, Clone)]
pub enum Down {
    Sent(Notification),
    Received(Notification),
    /// Sent, and stay down until the user acts.
    Shutdown(Notification),
    /// Transport failure, hold timer or [`REPLACED`].
    Lost(&'static str),
}

pub const REPLACED: &str = "replaced by a new connection";

pub enum Event {
    Established { peer: PeerId, epoch: u32, neg: Box<Negotiated>, local: SocketAddr, remote: SocketAddr, out: Outbox },
    Down { peer: PeerId, epoch: u32, why: Down },
    Updates { peer: PeerId, epoch: u32, batch: Batch, permit: Option<tokio::sync::OwnedSemaphorePermit> },
    /// ORF received. `defer`: more will follow before it counts.
    Orf { peer: PeerId, epoch: u32, family: Family, entries: Vec<OrfOp>, defer: bool },
    /// CAPABILITY message: (set, code, value).
    /// `done` is dropped when the change is in effect.
    Capability { peer: PeerId, epoch: u32, caps: Vec<(bool, u8, Vec<u8>)>, done: tokio::sync::oneshot::Sender<()> },
    /// A paused session has room again.
    Drained,
    /// Connection from an address inside a listen range.
    Dynamic { inst: Option<String>, addr: IpAddr, reply: tokio::sync::oneshot::Sender<bool> },
    /// The session of a dynamic neighbour has ended. Gets an answer if it stays nevertheless.
    Stays { peer: PeerId, epoch: u32, reply: tokio::sync::oneshot::Sender<()> },
    /// `from`: where the previous part of the output ended.
    Command { line: String, from: Option<show::Cursor>, reply: Sender<show::Page> },
    Configure { text: String, reply: Sender<Result<Vec<String>, String>> },
    Rib(RibEvent),
    /// The RIB has restarted; this is the new connection.
    RibService(Arc<dyn RibClient>),
    Bfd(bfd_api::BfdEvent),
    BfdService(Option<Box<dyn bfd_api::BfdClient>>),
    /// A complete new configuration.
    Apply(Box<Config>),
    Rpki(crate::rpki::Update),
    Bmp(crate::bmp::BmpEvent),
    Ted(ls::TedEvent),
    /// Received messages, for those who want a copy.
    Tap { peer: PeerId, epoch: u32, data: Vec<u8> },
    /// SNMP asks for an object, or for the one after it.
    Mib { oid: Vec<u32>, next: bool, reply: Sender<Option<(Vec<u32>, module_api::snmp::Value)>> },
    /// `back`: this process or another one goes on soon, and packets are forwarded meanwhile.
    Stop { back: bool },
    /// Stop where we are and write everything for another process, which has the answer.
    Export { to: module_api::handover::Out, reply: Sender<Result<(), String>> },
    /// It does not go on.
    Resume,
    /// It goes on: end, but let nobody notice. `done` is dropped when that is so.
    Release { done: Sender<()> },
    /// Become what another process was, which has written this. See `succeed`.
    Adopt { conf: Option<Box<Config>>, from: module_api::handover::In, reply: Sender<(module_api::handover::In, Result<(), String>)> },
    /// It has released everything.
    Go,
}

#[derive(Debug, Clone)]
pub enum OrfOp {
    Clear,
    Add { seq: u32, rule: crate::policy::PrefixRule },
    Remove { seq: u32 },
}

/// Requests from the engine to the session layer.
pub enum Ctl {
    Start { peer: PeerId, conf: Box<PeerConf>, sess: Box<SessionConf>, stats: Arc<Stats> },
    Stop { peer: PeerId, why: Notification, remove: bool },
    /// For the next session with this neighbour.
    Update { peer: PeerId, conf: Box<(PeerConf, SessionConf)> },
    /// Accept connections in a VRF, or stop doing so.
    Listen { vrf: Option<String>, on: bool },
    /// Who connects from these addresses to a VRF has to know the password. Neighbours with an
    /// address of their own have theirs in `Start`. Takes the place of what was sent before.
    Keys { vrf: Option<String>, keys: Vec<(Prefix, String)> },
    /// Use these RPKI cache servers in a VRF from now on. `run` is part of
    /// their updates.
    Rpki { run: u32, conf: crate::rpki::Rpki, before: Vec<crate::rpki::Before> },
    /// Go on with the session of another process.
    Adopt(Box<Live>),
    /// Use its listening sockets. `default`: also for connections in no VRF.
    Listeners { all: Vec<(Option<String>, std::os::fd::OwnedFd)>, default: bool },
    /// All sessions and listeners do this.
    Rest(Step),
    /// Keep connections to these monitoring collectors, or end them.
    Bmp { run: u32, conf: Option<(Arc<crate::bmp::Targets>, crate::bmp::StatusList)> },
}

/// Instance-wide settings a session needs.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionConf {
    pub vrf: Option<String>,
    pub local_as: u32,
    pub router_id: [u8; 4],
    pub confed: bool,
    pub ebgp: bool,
    pub martian: bool,
    pub hostname: String,
    pub domainname: String,
    pub gr_time: u16,
    pub gr_restarting: bool,
    pub gr_forwarding: bool,
    /// Announce graceful restart, and that we do it ourselves.
    pub gr: bool,
    pub gr_restarter: bool,
    pub llgr_time: u32,
    pub gr_notification: bool,
    /// AS of the instance, and the one to try as well with `dual-as`.
    pub asn: u32,
    pub dual_as: Option<u32>,
    pub min_hold: u16,
    pub tos: u8,
    pub tcp_keepalive: Option<(u16, u16, u8)>,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, Serialize, Deserialize)]
pub enum PeerKind {
    Ibgp,
    Confed,
    Ebgp,
}

pub struct Session {
    pub neg: Negotiated,
    pub local: SocketAddr,
    pub remote: SocketAddr,
    pub out: Outbox,
    pub since: Instant,
    /// Interface with the local address, or 0.
    pub ifindex: u32,
}

#[derive(Default, Clone, Copy)]
pub struct AfCount {
    /// Paths in the table, filtered ones included.
    pub paths: u32,
    pub filtered: u32,
    pub eor: bool,
    /// Policy has refused routes that were not kept.
    pub refused: bool,
}

/// RPKI in one VRF.
pub struct Rpki {
    pub conf: crate::rpki::Rpki,
    pub vrps: crate::rpki::Vrps,
    /// The current clients. 0: stopped by command.
    run: u32,
}

/// What instances without RPKI use.
static NO_VRPS: std::sync::LazyLock<crate::rpki::Vrps> = std::sync::LazyLock::new(Default::default);

pub struct Peer {
    pub id: PeerId,
    pub inst: usize,
    pub conf: PeerConf,
    /// What its session was started with.
    given: Option<Box<(PeerConf, SessionConf)>>,
    pub names: Arc<PeerNames>,
    /// The neighbour's address, with the interface if it is link-local.
    /// `None` until it is known.
    pub addr: Option<IpAddr>,
    /// Interface the session runs over.
    iface: Option<Arc<str>>,
    /// Tracked address of the neighbour (`bgp fast-convergence`).
    reach: Option<u32>,
    pub kind: PeerKind,
    pub epoch: u32,
    pub sess: Option<Session>,
    pub remote_as: u32,
    pub remote_id: [u8; 4],
    pub count: [AfCount; NFAM],
    pub stats: Arc<Stats>,
    pub last_reset: Option<String>,
    pub reset_at: Option<Instant>,
    /// The last NOTIFICATION, and whether we sent it.
    pub last_notify: Option<(bool, Notification)>,
    /// Sessions that came up, and that ended.
    pub ups: u32,
    pub flaps: u32,
    /// Stale paths are dropped at this time (graceful restart).
    gr_until: Option<Instant>,
    llgr: [Option<Instant>; NFAM],
    gr_cap: Vec<Family>,
    llgr_cap: Vec<(Family, bool, u32)>,
    /// Maximum-prefix exceeded: retry at this time (`None` = never).
    held: Option<Option<Instant>>,
    orf: [Option<crate::policy::PrefixList>; NFAM],
    /// Nothing is advertised before the neighbour has sent its filter.
    orf_wait: Vec<Family>,
    /// Filters of which more is to come before they count.
    orf_next: [Option<crate::policy::PrefixList>; NFAM],
    /// The limit of the family was logged.
    warned: [bool; NFAM],
    pub errors: u64,
    /// BFD session asked for, and whether it was seen up.
    bfd: Option<(bfd_api::SessionKey, bool)>,
    /// A dynamic neighbour that had no connection when the timer looked last.
    idle: bool,
}

impl Peer {
    pub fn info(&self) -> PeerInfo {
        PeerInfo {
            ebgp: self.kind == PeerKind::Ebgp,
            confed: self.kind == PeerKind::Confed,
            oad: self.conf.oad,
            router_id: self.remote_id,
            addr: self.ip(),
        }
    }
    /// What it calls itself.
    fn hostname(&self) -> Option<&str> {
        self.sess.as_ref()?.neg.hostname.as_deref()
    }
    /// Its address, or what stands for it.
    fn ip(&self) -> IpAddr {
        self.addr.unwrap_or(self.conf.addr)
    }
    /// How users call it.
    pub fn name(&self) -> String {
        match &self.conf.interface {
            Some(i) if self.conf.unnumbered => i.clone(),
            _ => self.conf.addr.to_string(),
        }
    }
    pub fn af(&self, f: Family) -> Option<&PeerAf> {
        self.conf.af[f as usize].as_ref()
    }
    /// The family in which routes of a table are exchanged with this
    /// neighbour. Nobody has both unicast and labeled unicast.
    pub fn fam(&self, table: Family) -> Family {
        let l = match table {
            Family::V4Unicast => Family::V4Labeled,
            Family::V6Unicast => Family::V6Labeled,
            f => return f,
        };
        if self.conf.af[l as usize].is_some() { l } else { table }
    }
    /// `local-as`, unless the neighbour expected the real one (`dual-as`).
    fn local_as(&self, n: &Instance) -> Option<&LocalAs> {
        let real = self.sess.as_ref().is_some_and(|s| s.neg.local_as == n.public_as());
        self.conf.local_as.as_ref().filter(|l| !(l.dual_as && real))
    }
    fn active(&self, f: Family) -> bool {
        self.sess.as_ref().is_some_and(|s| s.neg.families.contains(&f))
    }
}

/// Next hop tracking entry. Its fields are a format: see `handover`.
#[derive(Clone, Serialize, Deserialize)]
pub struct Nh {
    inst: u16,
    addr: IpAddr,
    /// Through the segment routing policy with this color, 0: none.
    color: u32,
    #[serde(skip)]
    refs: u32,
    pub ok: bool,
    pub connected: bool,
    pub metric: u32,
    /// Reached through a label switched path.
    pub labeled: bool,
    /// Outgoing interface, 0 if unknown, and number of neighbours to send to.
    pub ifindex: u32,
    pub hops: usize,
    /// Prefix of the resolving route, and where packets go: (gateway, interface).
    resolved: Option<rib_api::Prefix>,
    gates: Vec<(Option<IpAddr>, u32)>,
    /// Last change.
    #[serde(with = "handover::time")]
    at: Instant,
}

/// Flap history of a path. Its fields are a format: see `handover`.
#[derive(Clone, Copy, Serialize, Deserialize)]
struct Flap {
    penalty: f32,
    /// When `penalty` was computed, and the first flap.
    time: u32,
    start: u32,
    flaps: u32,
}

impl Flap {
    /// Seconds until a damped path is used again.
    fn reuse_in(&self, c: &crate::config::Damp, now: u32) -> u32 {
        let v = self.at(c, now);
        (c.half_life as f32 * (v / c.reuse as f32).log2()).max(0.0) as u32
    }
    fn at(&self, c: &crate::config::Damp, now: u32) -> f32 {
        self.penalty * 0.5f32.powf((now - self.time) as f32 / c.half_life as f32)
    }
}

#[derive(Default)]
pub struct Nexthops {
    list: Vec<Nh>,
    free: Vec<u32>,
    /// By instance, address and color.
    map: HashMap<(u16, IpAddr, u32), u32>,
}

/// What the RIB gets for a route, and the table if it is not that of the VRF (`set table`).
type Fib = (RouteAttrs, u32);

/// Next hop sets given to the RIB, shared and numbered (0 = none).
#[derive(Default)]
struct FibSets {
    list: Vec<(Option<Fib>, u32)>,
    map: HashMap<Fib, u32>,
    free: Vec<u32>,
}

impl FibSets {
    /// Where a route with this set goes.
    fn target(&self, i: u32, vrf: VrfId) -> VrfId {
        match self.list[i as usize].0 {
            Some((_, t)) if t != 0 => VrfId::table(t),
            _ => vrf,
        }
    }
    fn get(&mut self, a: Fib) -> u32 {
        if let Some(&i) = self.map.get(&a) {
            return i;
        }
        let i = self.free.pop().unwrap_or_else(|| {
            if self.list.is_empty() {
                self.list.push((None, 0));
            }
            self.list.push((None, 0));
            self.list.len() as u32 - 1
        });
        self.list[i as usize] = (Some(a.clone()), 0);
        self.map.insert(a, i);
        i
    }
    fn retain(&mut self, i: u32) {
        self.list[i as usize].1 += 1;
    }
    /// From another process. Then all users are counted, and in the end comes `restored`.
    fn restore(&mut self, i: u32, a: Fib) -> Result<(), &'static str> {
        let i = i as usize;
        if self.list.len() <= i {
            self.list.resize(i + 1, (None, 0));
        }
        self.map.insert(a.clone(), i as u32);
        if i == 0 || self.list[i].0.replace(a).is_some() { Err("a set of next hops comes twice") } else { Ok(()) }
    }
    fn count(&mut self, i: u32) -> Result<(), &'static str> {
        let e = if i == 0 { return Ok(()) } else { self.list.get_mut(i as usize).filter(|e| e.0.is_some()).ok_or("next hops of a route are missing")? };
        e.1 += 1;
        Ok(())
    }
    fn restored(&mut self) {
        for e in self.list.iter_mut().filter(|e| e.1 == 0) {
            e.0.take().map(|a| self.map.remove(&a));
        }
        self.free = (1..self.list.len() as u32).rev().filter(|i| self.list[*i as usize].0.is_none()).collect();
    }
    fn release(&mut self, i: u32) {
        let e = &mut self.list[i as usize];
        e.1 -= 1;
        if e.1 == 0 {
            if let Some(a) = e.0.take() {
                self.map.remove(&a);
            }
            self.free.push(i);
        }
    }
}

/// One address family of one instance.
pub struct Tab {
    pub t: Table,
    dirty: Vec<DestId>,
    /// Empty destinations to free once no update group refers to them.
    reap: Vec<DestId>,
    pub groups: Vec<Group>,
    damp: HashMap<(DestId, PeerId, u32), Flap>,
    /// Attributes and neighbour of leaked paths in the table they came from.
    origin: HashMap<(DestId, u32), (AttrId, PeerId)>,
    aggs: Vec<local::Agg>,
    /// With labeled unicast neighbours only.
    labels: Option<labels::PerPrefix>,
    /// What monitoring wants to know of this table (`bmp::PRE` ...), and
    /// what changed.
    watch: u8,
    log: Vec<monitor::Change>,
    /// To be sent, by [`RouteBatch::vrf`]. Almost always one.
    fib_batch: Vec<(RouteBatch, HashMap<u32, rib_api::AttrsRef>)>,
    pub version: u64,
}

/// Its fields are a format: see `handover`.
#[derive(Serialize, Deserialize)]
pub struct Inst {
    #[serde(skip, default = "handover::nobody")]
    pub conf: Instance,
    pub vrf: VrfId,
    pub vrf_ready: bool,
    pub router_id: Ipv4Addr,
    #[serde(skip)]
    pub tabs: [Option<Box<Tab>>; NFAM],
    /// Routes offered by the RIB for redistribution and import checks.
    /// (protocol, metric, gateway, distance)
    #[serde(with = "handover::map")]
    rib_routes: HashMap<Prefix, (rib_api::Proto, u32, Option<IpAddr>, u8)>,
    /// What else route maps can ask about these: tag and interface.
    #[serde(default, with = "handover::map")]
    rib_more: HashMap<Prefix, (u32, u32)>,
    /// Local routes present in the tables: (family, prefix, pseudo path id).
    #[serde(with = "handover::set")]
    local: HashSet<(Family, Prefix, u32)>,
    /// Advertise nothing before this time (restarting speaker, update-delay).
    #[serde(with = "handover::maybe_time")]
    hold_until: Option<Instant>,
    /// Same, counted from the first session (`advertisement-delay`).
    #[serde(with = "handover::maybe_time")]
    adv_until: Option<Instant>,
    /// Advertise the start-up MED before this time.
    #[serde(with = "handover::maybe_time")]
    max_med_until: Option<Instant>,
    /// When this instance was created, and whether a session ever came up.
    #[serde(with = "handover::time")]
    since: Instant,
    started: bool,
    /// Some route had a link bandwidth.
    saw_bandwidth: bool,
    /// Installed routes, advertised after `fib_delay`.
    #[serde(with = "handover::queue")]
    fib_wait: std::collections::VecDeque<(Instant, Family, VrfId, Vec<Prefix>)>,
    /// By which the RIB knows packets for this VRF: IPv4 and IPv6 routes.
    vpn_label: [Option<vpn::VrfLabel>; 2],
    pub(self) stats: snmp::VrfStats,
    /// Installed Flowspec rules, and for which VRF.
    flows: (VrfId, Vec<rib_api::FlowRule>),
    /// Unicast routes that changed since the rules were last compared with them.
    flow_moved: BTreeSet<Prefix>,
}

pub struct Engine {
    pub start: Instant,
    rx: Receiver<Event>,
    ctl: tokio::sync::mpsc::UnboundedSender<Ctl>,
    pub tree: Tree,
    pub conf: Arc<Config>,
    pub store: AttrStore,
    pub nhs: Nexthops,
    pub insts: Vec<Inst>,
    pub peers: Vec<Option<Peer>>,
    by_addr: HashMap<(usize, IpAddr), PeerId>,
    rib: Option<Arc<dyn RibClient>>,
    bfd: Option<Box<dyn bfd_api::BfdClient>>,
    fib_tx: Option<Sender<rejoin::Fib>>,
    fibs: FibSets,
    labels: labels::Pool,
    /// Interface index -> (name, vrf, addresses).
    ifaces: BTreeMap<u32, rib_api::InterfaceInfo>,
    /// Routers seen on links, for neighbours without an address.
    routers: BTreeMap<u32, Ipv6Addr>,
    /// Interfaces where we asked for router advertisements.
    advertise: BTreeSet<u32>,
    vrfs: HashMap<String, rib_api::VrfInfo>,
    /// RPKI data by VRF.
    pub rpki: HashMap<Option<String>, Rpki>,
    rpki_run: u32,
    mon: monitor::Monitor,
    dirty_since: Option<Instant>,
    /// Policy has changed since the last run of the update groups.
    rules_moved: bool,
    hostname: String,
    /// It ends, or another process has everything.
    stopping: bool,
    vpn: vpn::VpnState,
    srv6: srv6::State,
    pub evpn: evpn::State,
    /// Look at the Flowspec rules again.
    flows_dirty: bool,
    /// The command being answered asks for wide columns.
    wide: bool,
    /// With `json brief`: only how many paths each route has.
    brief: bool,
    /// It is about IPv6 unless it says something else.
    v6_first: bool,
    /// It asks only for neighbours that are up, or for those that are not.
    up: Option<bool>,
    pub ls: ls::State,
    snmp: snmp::State,
    rejoin: rejoin::Rejoin,
    left: rejoin::Left,
    gate: gate::Gate,
    /// The last answer of the RIB to [`RibClient::sync`].
    synced: u64,
    /// BFD sessions that are up.
    bfd_known: BTreeSet<bfd_api::SessionKey>,
    bfd_states: bfd_api::States,
    /// Packets were forwarded all the time since an earlier process of BGP.
    pub kept_forwarding: bool,
    tx_ids: export::TxIds,
    spawn: Spawn,
}

pub struct Handle {
    pub tx: Sender<Event>,
    pub ctl: tokio::sync::mpsc::UnboundedReceiver<Ctl>,
}

/// Starts a thread, given its name and what it runs.
pub type Spawn = Arc<dyn Fn(&str, Box<dyn FnOnce() + Send>) -> std::io::Result<()> + Send + Sync>;

/// Plain threads.
pub fn spawner() -> Spawn {
    Arc::new(|name, f| std::thread::Builder::new().name(name.into()).spawn(f).map(|_| ()))
}

pub type Services = (Option<Arc<dyn RibClient>>, Option<Box<dyn bfd_api::BfdClient>>);

const LOOP_BATCH: usize = 256;

impl Engine {
    pub fn new(rib: Option<Arc<dyn RibClient>>) -> (Engine, Handle) {
        Engine::with(&spawner(), |_| (rib, None))
    }

    /// `connect` attaches the engine to the services it uses; their events go
    /// to the channel it is given.
    pub fn with(spawn: &Spawn, connect: impl FnOnce(&Sender<Event>) -> Services) -> (Engine, Handle) {
        let (tx, rx) = crossbeam_channel::unbounded();
        let (rib, bfd) = connect(&tx);
        let (ctl, ctl_rx) = tokio::sync::mpsc::unbounded_channel();
        let fib_tx = rib.as_ref().map(|r| rejoin::fib_thread(spawn, r).expect("spawn"));
        let e = Engine {
            start: Instant::now(),
            rx,
            ctl,
            tree: Tree::default(),
            conf: Arc::default(),
            store: AttrStore::new(),
            nhs: Nexthops::default(),
            insts: vec![],
            peers: vec![None],
            by_addr: HashMap::new(),
            rib,
            bfd,
            fib_tx,
            fibs: FibSets::default(),
            ifaces: BTreeMap::new(),
            routers: BTreeMap::new(),
            advertise: BTreeSet::new(),
            vrfs: HashMap::new(),
            rpki: HashMap::new(),
            rpki_run: 0,
            mon: Default::default(),
            dirty_since: None,
            rules_moved: false,
            hostname: String::new(),
            stopping: false,
            labels: Default::default(),
            vpn: Default::default(),
            srv6: Default::default(),
            evpn: Default::default(),
            flows_dirty: false,
            wide: false,
            brief: false,
            v6_first: false,
            up: None,
            ls: Default::default(),
            snmp: Default::default(),
            rejoin: Default::default(),
            left: Default::default(),
            gate: gate::Gate::new(true),
            synced: 0,
            bfd_known: BTreeSet::new(),
            bfd_states: Default::default(),
            kept_forwarding: false,
            tx_ids: Default::default(),
            spawn: spawn.clone(),
        };
        (e, Handle { tx, ctl: ctl_rx })
    }

    fn now(&self) -> u32 {
        self.start.elapsed().as_secs() as u32
    }

    pub fn run(mut self) {
        let mut tick = Instant::now();
        loop {
            let wait = if self.dirty_since.is_some() {
                Duration::from_millis(5)
            } else if self.insts.iter().any(|i| !i.fib_wait.is_empty()) {
                Duration::from_millis(50)
            } else {
                Duration::from_millis(500)
            };
            let mut n = 0;
            match self.rx.recv_timeout(wait) {
                Ok(ev) => {
                    self.handle(ev);
                    n = 1;
                    while n < LOOP_BATCH && !self.stopping {
                        match self.rx.try_recv() {
                            Ok(ev) => self.handle(ev),
                            Err(_) => break,
                        }
                        n += 1;
                    }
                    if self.stopping {
                        // That the sessions end now must not withdraw routes, which may be
                        // there to stay.
                        return;
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => return,
            }
            // Sessions that end now are no reason to withdraw anything: the RIB does that,
            // unless the routes are to stay.
            if self.stopping {
                return;
            }
            // Decide when idle; under load only every coalesce interval, which
            // lets several neighbours' copies of a route arrive first.
            let idle = n == 0 || self.rx.is_empty() && n < 4;
            let limit = Duration::from_millis(self.insts.iter().map(|i| i.conf.coalesce_ms).max().unwrap_or(0).max(500) as u64);
            if self.dirty_since.is_some_and(|t| idle || t.elapsed() >= limit) {
                self.settle(idle);
            }
            self.fib_ready();
            if tick.elapsed() >= Duration::from_secs(1) {
                tick = Instant::now();
                self.tick();
            }
        }
    }

    /// Process everything pending (used by tests and at shutdown).
    pub fn drain(&mut self) {
        while let Ok(ev) = self.rx.try_recv() {
            self.handle(ev);
        }
        self.settle(true);
    }

    pub fn handle(&mut self, ev: Event) {
        match ev {
            Event::Established { peer, epoch, neg, local, remote, out } => {
                self.established(peer, epoch, *neg, local, remote, out)
            }
            Event::Down { peer, epoch, why } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch && p.sess.is_some()) {
                    self.down(peer, why);
                }
            }
            Event::Updates { peer, epoch, batch, permit } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch && p.sess.is_some()) {
                    self.updates(peer, batch);
                }
                drop(permit);
            }
            Event::Orf { peer, epoch, family, entries, defer } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch && p.sess.is_some()) {
                    self.orf(peer, family, entries, defer);
                }
            }
            Event::Capability { peer, epoch, caps, done: _done } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch && p.sess.is_some()) {
                    self.capabilities(peer, caps);
                }
            }
            Event::Drained => self.mark(),
            Event::Dynamic { inst, addr, reply } => {
                let _ = reply.send(self.dynamic(inst, addr));
            }
            Event::Stays { peer, epoch, reply } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch) {
                    let _ = reply.send(());
                }
            }
            Event::Command { line, from, reply } => {
                let _ = reply.send(self.page(&line, from));
            }
            Event::Mib { oid, next, reply } => {
                let _ = reply.send(self.mib(&oid, next));
            }
            Event::Configure { text, reply } => {
                let _ = reply.send(self.configure(&text));
            }
            Event::Apply(c) => self.apply(*c),
            Event::BfdService(b) => self.bfd_service(b),
            Event::Rib(ev) => self.rib_event(ev),
            Event::RibService(r) => self.rib_back(r),
            Event::Bfd(ev) => self.bfd_event(ev),
            Event::Rpki(u) => self.rpki_update(u),
            Event::Bmp(e) => self.bmp_event(e),
            Event::Ted(e) => self.ted_event(e),
            Event::Tap { peer, epoch, data } => {
                if self.peers[peer as usize].as_ref().is_some_and(|p| p.epoch == epoch && p.sess.is_some()) {
                    self.tap(peer, &data);
                }
            }
            Event::Stop { back } => self.stop(back),
            Event::Export { to, reply } => {
                if !self.hand_over(to, reply) {
                    self.stopping = true;
                }
            }
            // Only while `hand_over` waits for it.
            Event::Resume | Event::Release { .. } => {}
            // Only at the beginning.
            Event::Adopt { .. } | Event::Go => {}
        }
    }

    /// Shut down. With graceful restart the connections just end, and the
    /// neighbours keep our routes until we are back. Without a way for their packets
    /// until then, they had better look for another one at once.
    fn stop(&mut self, back: bool) {
        self.stopping = true;
        let ids: Vec<PeerId> = self.live_peers().filter(|p| !back || self.insts[p.inst].conf.gr_mode(&p.conf) != GrMode::Restart).map(|p| p.id).collect();
        for id in ids {
            if let Some(s) = &self.peer(id).sess {
                s.out.send(Out::Close(self.hard_reset(id, Notification::cease(2, ""))));
            }
        }
    }

    fn mark(&mut self) {
        self.dirty_since.get_or_insert_with(Instant::now);
    }

    pub fn peer(&self, id: PeerId) -> &Peer {
        self.peers[id as usize].as_ref().expect("live peer")
    }
    fn peer_mut(&mut self, id: PeerId) -> &mut Peer {
        self.peers[id as usize].as_mut().expect("live peer")
    }
    pub fn live_peers(&self) -> impl Iterator<Item = &Peer> {
        self.peers.iter().flatten()
    }

    fn tab(&mut self, inst: usize, f: Family) -> &mut Tab {
        let f = f.table();
        let conf = &self.insts[inst].conf;
        let aggs = || conf.af[f as usize].aggregates.iter().cloned().map(local::Agg::new).collect();
        if self.insts[inst].tabs[f as usize].is_none() {
            let aggs = aggs();
            let watch = self.watched(inst, f);
            self.insts[inst].tabs[f as usize] = Some(Box::new(Tab {
                t: Table::new(f),
                dirty: vec![],
                reap: vec![],
                groups: vec![],
                damp: HashMap::new(),
                origin: HashMap::new(),
                aggs,
                labels: None,
                watch,
                log: vec![],
                fib_batch: vec![],
                version: 0,
            }));
        }
        self.insts[inst].tabs[f as usize].as_mut().unwrap()
    }

    // ---- configuration -------------------------------------------------

    /// Apply configuration commands. On error nothing changes.
    pub fn configure(&mut self, text: &str) -> Result<Vec<String>, String> {
        let mut tree = self.tree.clone();
        tree.apply(text)?;
        let (conf, warn) = tree.compile()?;
        self.tree = tree;
        self.apply(conf);
        Ok(warn)
    }

    /// Returns the old configuration.
    fn take_conf(&mut self, mut new: Config) -> Arc<Config> {
        self.implied(&mut new);
        debug::configure(new.debug.clone());
        self.hostname = new.hostname.clone().unwrap_or_else(|| {
            std::fs::read_to_string("/proc/sys/kernel/hostname").unwrap_or_default().trim().to_string()
        });
        std::mem::replace(&mut self.conf, Arc::new(new))
    }

    fn apply(&mut self, new: Config) {
        self.rules_moved = false;
        let old = self.take_conf(new);
        let new = self.conf.clone();
        let mut checked = vec![];
        for r in &old.rpki {
            if !new.rpki.iter().any(|n| n.vrf == r.vrf) {
                self.rpki.remove(&r.vrf);
                let _ = self.ctl.send(Ctl::Rpki { run: 0, conf: crate::rpki::Rpki::new(r.vrf.clone()), before: vec![] });
                checked.push(r.vrf.clone());
            }
        }
        for r in new.rpki.iter().filter(|r| !old.rpki.contains(r)) {
            self.rpki_start(&r.vrf);
            checked.push(r.vrf.clone());
        }
        // Instances keep their index for the lifetime of the process.
        for i in 0..self.insts.len() {
            if !new.instances.iter().any(|n| n.vrf == self.insts[i].conf.vrf) {
                let ids: Vec<_> = self.live_peers().filter(|p| p.inst == i).map(|p| p.id).collect();
                for id in ids {
                    self.remove_peer(id, Notification::cease(3, ""));
                }
                let vrf = self.insts[i].conf.vrf.clone();
                self.insts[i].conf = Instance { vrf, view: self.insts[i].conf.view, ..handover::nobody() };
                self.listen(i);
                for f in FAMILIES {
                    if self.insts[i].tabs[f as usize].as_ref().is_some_and(|t| !t.aggs.is_empty()) {
                        self.reset_aggregates(i, f);
                    }
                }
                self.sync_local(i);
            }
        }
        let old_srgb = old.srgb;
        let changed = if old.policy_text != new.policy_text {
            Changes::between(&old.policies, &new.policies)
        } else {
            Changes::default()
        };
        self.rules_moved |= changed != Changes::default();
        for n in &new.instances {
            let (i, fresh) = match self.insts.iter().position(|x| x.conf.vrf == n.vrf) {
                Some(i) => (i, false),
                None => {
                    self.insts.push(Inst {
                        conf: n.clone(),
                        vrf: VrfId::DEFAULT,
                        vrf_ready: n.device().is_none(),
                        router_id: Ipv4Addr::UNSPECIFIED,
                        tabs: Default::default(),
                        rib_routes: HashMap::new(),
                        rib_more: HashMap::new(),
                        local: HashSet::new(),
                        hold_until: None,
                        adv_until: None,
                        max_med_until: None,
                        since: Instant::now(),
                        started: false,
                        saw_bandwidth: false,
                        fib_wait: Default::default(),
                        vpn_label: [None; 2],
                        stats: snmp::VrfStats::new(),
                        flows: Default::default(),
                        flow_moved: Default::default(),
                    });
                    (self.insts.len() - 1, true)
                }
            };
            let was = std::mem::replace(&mut self.insts[i].conf, n.clone());
            if fresh {
                let d = if n.gr_restart { n.gr_select_defer as u64 } else { n.update_delay as u64 };
                if d > 0 {
                    self.insts[i].hold_until = Some(Instant::now() + Duration::from_secs(d));
                }
            }
            self.pick_vrf(i);
            if !fresh && was.view != n.view {
                self.now_a_view(i, n.view);
            }
            self.listen(i);
            let rid_changed = self.pick_router_id(i);
            let global = fresh || was.asn != n.asn || was.confed_id != n.confed_id || was.confed_peers != n.confed_peers || rid_changed;
            self.sync_peers(i, global, &was, &changed);
            for f in FAMILIES {
                if f == f.table() && (self.insts[i].tabs[f as usize].is_some() || n.af[f as usize] != Default::default()) {
                    let aggs = &n.af[f as usize].aggregates;
                    let aggs_changed = was.af[f as usize].aggregates != *aggs
                        || aggs.iter().any(|a| changed.map(&a.route_map) || changed.map(&a.suppress_map))
                        || was.graceful_shutdown != n.graceful_shutdown;
                    self.tab(i, f);
                    if aggs_changed || fresh {
                        self.reset_aggregates(i, f);
                    }
                }
            }
            self.sync_local(i);
            // Anything that enters the decision process may have changed.
            let sel = |c: &Instance| {
                let mut c = c.clone();
                c.peers.clear();
                c.groups.clear();
                c.listen_ranges.clear();
                c
            };
            if !fresh && was.srv6.reduced != n.srv6.reduced {
                // Routes imported from here are installed by other instances.
                (0..self.insts.len()).for_each(|j| self.redecide(j));
            } else if !fresh && (sel(&was) != sel(n) || n.af.iter().any(|a| changed.map(&a.table_map))) {
                self.redecide(i);
            }
        }
        self.configure_labels(old_srgb);
        self.sync_vrf_labels();
        self.sync_sids();
        self.sync_leaks();
        self.evpn.stale = true;
        self.flows_dirty = true;
        self.flow_recheck_all();
        self.ls_configure();
        self.tell_limit();
        self.subscribe();
        self.find_neighbours();
        for v in checked {
            self.revalidate(&v);
        }
        self.monitor_configure();
        self.update_sessions();
        self.regroup(&changed);
        self.vrf_check(None, 0);
        // Nobody uses or gets anything by the old rules from now on.
        self.settle(false);
        self.mark();
    }

    fn pick_vrf(&mut self, i: usize) {
        let Some(name) = self.insts[i].conf.device().cloned() else {
            self.insts[i].vrf = VrfId::DEFAULT;
            // Sessions from before the router ID is known would only be ended again.
            self.insts[i].vrf_ready = !self.gate.used || self.insts[i].conf.router_id.is_some() || self.vrfs.contains_key("default");
            return;
        };
        match self.vrfs.get(&name) {
            Some(v) => {
                self.insts[i].vrf = v.id;
                self.insts[i].vrf_ready = true;
            }
            None => self.insts[i].vrf_ready = self.rib.is_none(),
        }
    }

    /// Open or close the socket for incoming sessions of the instance. Views share that of the
    /// default VRF.
    fn listen(&self, i: usize) {
        let vrf = self.insts[i].conf.device().cloned();
        let there = |x: &&Inst| x.conf.device() == vrf.as_ref() && self.conf.instances.iter().any(|n| n.vrf == x.conf.vrf);
        let on = self.insts.iter().filter(there).any(|x| x.vrf_ready);
        // Before anybody can connect.
        let _ = self.ctl.send(Ctl::Keys { vrf: vrf.clone(), keys: self.range_keys(&vrf) });
        let _ = self.ctl.send(Ctl::Listen { vrf, on });
    }

    /// The passwords of listen ranges in a VRF. The kernel takes the longest prefix that has
    /// one, so what belongs to nobody with a password is left out.
    fn range_keys(&self, vrf: &Option<String>) -> Vec<(Prefix, String)> {
        let mut keys: Vec<(Prefix, String)> = vec![];
        for c in self.insts.iter().map(|x| &x.conf).filter(|c| c.device() == vrf.as_ref()) {
            let password = |g: &String| c.groups.get(g).and_then(|g| g.password.as_ref());
            let open = c.listen_ranges.iter().filter(|(_, g)| password(g).is_none()).map(|r| r.0);
            let holes: Vec<Prefix> = open.chain(c.peers.values().filter(|p| p.password.is_none()).map(|p| Prefix::host(scope::bare(p.addr)))).collect();
            for (r, g) in &c.listen_ranges {
                let Some(k) = password(g) else { continue };
                let mut parts = vec![*r];
                for h in holes.iter().filter(|h| r.contains(h) && r != *h) {
                    parts = parts.iter().flat_map(|p| p.without(h)).collect();
                }
                for p in parts {
                    if !keys.iter().any(|k| k.0 == p) {
                        keys.push((p, k.clone()));
                    }
                }
            }
        }
        keys
    }

    /// Returns true if the router id changed.
    fn pick_router_id(&mut self, i: usize) -> bool {
        let inst = &self.insts[i];
        let name = inst.conf.device().map_or("default", |v| v);
        let id = inst.conf.router_id
            .or_else(|| self.vrfs.get(name).and_then(|v| v.router_id))
            .or_else(|| (!inst.router_id.is_unspecified()).then_some(inst.router_id))
            .unwrap_or_else(default_router_id);
        let changed = id != inst.router_id;
        self.ls.stale |= changed;
        self.insts[i].router_id = id;
        changed
    }

    fn session_conf(&self, i: usize, c: &PeerConf, kind: PeerKind) -> SessionConf {
        let inst = &self.insts[i];
        let n = &inst.conf;
        let local_as = match (&c.local_as, kind) {
            (Some(l), _) => l.asn,
            (None, PeerKind::Ebgp) => n.public_as(),
            _ => n.asn,
        };
        SessionConf {
            vrf: n.device().cloned(),
            local_as,
            router_id: inst.router_id.octets(),
            confed: kind == PeerKind::Confed,
            ebgp: kind == PeerKind::Ebgp,
            martian: n.martian,
            hostname: self.hostname.clone(),
            domainname: self.conf.domainname.clone().unwrap_or_default(),
            gr_time: n.gr_restart_time,
            gr_restarting: inst.hold_until.is_some() && n.gr_restart,
            // Also since an earlier session of this process.
            gr_forwarding: n.gr_preserve_fw && (self.kept_forwarding || self.by_addr.get(&(i, c.addr)).is_some_and(|p| self.peer(*p).ups > 0)),
            gr: n.gr_mode(c) != GrMode::Disable,
            gr_restarter: n.gr_mode(c) == GrMode::Restart,
            llgr_time: n.llgr_stale_time,
            gr_notification: n.gr_notification,
            asn: n.asn,
            dual_as: c.local_as.as_ref().filter(|l| l.dual_as).map(|_| n.public_as()),
            min_hold: n.min_hold,
            tos: n.tos,
            tcp_keepalive: n.tcp_keepalive,
        }
    }

    fn names(c: &PeerConf, addr: Option<IpAddr>) -> Arc<PeerNames> {
        Arc::new(PeerNames { addr: scope::bare(addr.unwrap_or(c.addr)), interface: c.interface.clone(), group: c.group.clone() })
    }

    fn sync_peers(&mut self, i: usize, all: bool, was: &Instance, changed: &Changes) {
        let conf = self.insts[i].conf.clone();
        let gone: Vec<_> = self
            .live_peers()
            .filter(|p| p.inst == i && !p.conf.dynamic && !conf.peers.contains_key(&p.conf.addr))
            .map(|p| p.id)
            .collect();
        for id in gone {
            self.remove_peer(id, Notification::cease(3, ""));
        }
        for c in conf.peers.values() {
            match self.by_addr.get(&(i, c.addr)).copied() {
                None => {
                    self.add_peer(i, c.clone());
                }
                Some(id) => self.sync_peer(id, c, all, was, changed),
            }
        }
        let dynamic: Vec<_> = self.live_peers().filter(|p| p.inst == i && p.conf.dynamic).map(|p| p.id).collect();
        for id in dynamic {
            let (g, addr) = (self.peer(id).conf.group.clone().unwrap_or_default(), self.peer(id).conf.addr);
            match conf.groups.get(&g) {
                Some(t) if conf.listen_ranges.iter().any(|(r, n)| *n == g && r.contains_addr(addr)) => {
                    self.sync_peer(id, &from_group(t, &g, addr), all, was, changed)
                }
                _ => self.remove_peer(id, Notification::cease(3, "")),
            }
        }
    }

    /// The configuration of a neighbour, or something that it depends on, may have changed.
    fn sync_peer(&mut self, id: PeerId, c: &PeerConf, all: bool, was: &Instance, changed: &Changes) {
        let conf = self.insts[self.peer(id).inst].conf.clone();
        let kind = kind_of(&conf, c);
        let p = self.peer_mut(id);
        let old = std::mem::replace(&mut p.conf, c.clone());
        if kind != PeerKind::Ebgp || c.remote_as != RemoteAs::Auto || p.sess.is_none() {
            p.kind = kind;
        }
        p.names = Self::names(c, p.addr);
        if old.bfd != c.bfd {
            self.bfd_release(id);
            if let Some(a) = self.peer(id).sess.as_ref().map(|s| s.local.ip()) {
                self.bfd_register(id, Some(a));
            }
        }
        let differs = old.session_differs(c) || was.gr_mode(&old) != conf.gr_mode(c);
        let told = !all && old.only_capabilities_differ(c) && self.changes_capabilities(id);
        if all || differs && !told {
            if c.dynamic {
                // The neighbour connects again and gets the new configuration.
                return self.remove_peer(id, Notification::cease(6, ""));
            }
            self.held_clear(id);
            self.restart_peer(id, Notification::cease(6, ""));
            return;
        }
        for f in FAMILIES {
            let (Some(a), Some(b)) = (&old.af[f as usize], &c.af[f as usize]) else { continue };
            let policy = changed.inbound(b)
                || a.inbound_differs(b)
                || was.ebgp_requires_policy != conf.ebgp_requires_policy && !b.has_in_policy()
                || was.reject_as_sets != conf.reject_as_sets
                || was.graceful_shutdown != conf.graceful_shutdown
                || old.graceful_shutdown != c.graceful_shutdown
                || old.enforce_first_as != c.enforce_first_as
                || was.af[f as usize].prefer_global != conf.af[f as usize].prefer_global
                || was.af[f as usize].drop_unwanted != conf.af[f as usize].drop_unwanted;
            if policy {
                self.soft_in(id, f);
            }
            // The new limit counts for what is there, too.
            if a.max_prefix != b.max_prefix && self.over_limit(id, f) {
                return;
            }
        }
    }

    fn add_peer(&mut self, i: usize, c: PeerConf) -> Option<PeerId> {
        let kind = kind_of(&self.insts[i].conf, &c);
        let id = match (1..self.peers.len()).find(|&x| self.peers[x].is_none()) {
            Some(x) => x,
            None if self.peers.len() < u16::MAX as usize => {
                self.peers.push(None);
                self.peers.len() - 1
            }
            None => return None,
        } as PeerId;
        self.by_addr.insert((i, c.addr), id);
        let addr = self.resolve(i, &c);
        self.peers[id as usize] = Some(Peer {
            id,
            inst: i,
            kind,
            epoch: 0,
            sess: None,
            remote_as: match c.remote_as { RemoteAs::As(a) => a, _ => 0 },
            names: Self::names(&c, addr),
            addr,
            iface: None,
            reach: None,
            conf: c,
            given: None,
            remote_id: [0; 4],
            count: Default::default(),
            stats: Arc::default(),
            last_reset: None,
            reset_at: None,
            last_notify: None,
            ups: 0,
            flaps: 0,
            gr_until: None,
            llgr: Default::default(),
            gr_cap: vec![],
            llgr_cap: vec![],
            held: None,
            orf: Default::default(),
            orf_wait: vec![],
            orf_next: Default::default(),
            warned: [false; NFAM],
            errors: 0,
            bfd: None,
            idle: false,
        });
        self.start_peer(id);
        Some(id)
    }

    /// What a session is started with.
    fn to_start(&self, id: PeerId, kind: PeerKind) -> (PeerConf, SessionConf) {
        let p = self.peer(id);
        (PeerConf { addr: p.addr.unwrap_or(p.conf.addr), ..p.conf.clone() }, self.session_conf(p.inst, &p.conf, kind))
    }

    fn start_peer(&mut self, id: PeerId) {
        let p = self.peer(id);
        let inst = &self.insts[p.inst];
        if p.conf.shutdown.is_some() || inst.conf.shutdown || !inst.vrf_ready || p.held.is_some() {
            return;
        }
        if p.conf.rpki_strict && !self.vrps(p.inst).connected() {
            return; // `rpki_update` starts the session
        }
        if self.bfd.is_some() && p.conf.bfd.as_ref().is_some_and(|b| b.strict) && !p.bfd.is_some_and(|b| b.1) {
            // Strict mode: `bfd_event` starts the session.
            self.bfd_register(id, p.conf.update_source.as_ref().and_then(|a| a.parse().ok()));
            return;
        }
        let p = self.peer(id);
        // `find_neighbours` starts the session.
        if p.addr.is_none() {
            return;
        }
        let conf = Box::new(self.to_start(id, p.kind));
        let _ = self.ctl.send(Ctl::Start { peer: id, conf: Box::new(conf.0.clone()), sess: Box::new(conf.1.clone()), stats: p.stats.clone() });
        self.peer_mut(id).given = Some(conf);
    }

    /// Address of a neighbour that is configured by interface, or whose
    /// address is only valid on one.
    fn resolve(&self, i: usize, c: &PeerConf) -> Option<IpAddr> {
        let name = match &c.interface {
            Some(n) if c.unnumbered || scope::is_link_local(c.addr) => n,
            _ => return Some(c.addr),
        };
        let info = self.ifaces.values().find(|x| x.name == *name && x.vrf == self.insts[i].vrf);
        if self.rib.is_none() && !c.unnumbered {
            return Some(scope::with(c.addr, ifindex_by_name(name)?));
        }
        let info = info?;
        if !c.unnumbered {
            return Some(scope::with(c.addr, info.ifindex));
        }
        // The other end of a /30 or /31.
        let other = info.addrs.iter().find_map(|a| match (a.addr, a.len) {
            (IpAddr::V4(v), 31) => Some(u32::from(v) ^ 1),
            (IpAddr::V4(v), 30) if matches!(u32::from(v) & 3, 1 | 2) => Some(u32::from(v) ^ 3),
            _ => None,
        });
        match other {
            Some(a) if !c.v6only => Some(IpAddr::V4(a.into())),
            _ => self.routers.get(&info.ifindex).map(|a| scope::with(IpAddr::V6(*a), info.ifindex)),
        }
    }

    /// Addresses or interfaces changed: look for neighbours that depend on them.
    fn find_neighbours(&mut self) {
        let mut on = BTreeSet::new();
        for p in self.live_peers().filter(|p| p.conf.unnumbered && self.insts[p.inst].conf.ipv6_auto_ra) {
            let vrf = self.insts[p.inst].vrf;
            on.extend(self.ifaces.values().filter(|x| Some(&x.name) == p.conf.interface.as_ref() && x.vrf == vrf).map(|x| x.ifindex));
        }
        if let Some(r) = &self.rib {
            for x in on.symmetric_difference(&self.advertise) {
                let _ = r.set_advertise(*x, on.contains(x));
            }
            self.advertise = on;
        }
        let changed: Vec<(PeerId, Option<IpAddr>)> =
            self.live_peers().map(|p| (p.id, self.resolve(p.inst, &p.conf))).filter(|(id, a)| self.peer(*id).addr != *a).collect();
        for (id, a) in changed {
            self.bfd_release(id);
            let p = self.peer_mut(id);
            p.addr = a;
            p.names = Self::names(&p.conf, a);
            self.restart_peer(id, Notification::cease(6, ""));
        }
    }

    fn restart_peer(&mut self, id: PeerId, why: Notification) {
        if self.peer(id).sess.is_some() {
            let w = match &self.peer(id).conf.shutdown {
                Some(m) => Notification::cease(2, m),
                None => why.clone(),
            };
            self.down(id, Down::Sent(w));
            if self.peers[id as usize].is_none() {
                return; // a dynamic neighbour
            }
        }
        let why = match &self.peer(id).conf.shutdown {
            Some(m) => Notification::cease(2, m),
            None => why,
        };
        let _ = self.ctl.send(Ctl::Stop { peer: id, why, remove: false });
        self.peer_mut(id).given = None;
        self.start_peer(id);
    }

    fn held_clear(&mut self, id: PeerId) {
        self.peer_mut(id).held = None;
        self.peer_mut(id).warned = [false; NFAM];
    }

    /// `why`: what its neighbour is told.
    fn remove_peer(&mut self, id: PeerId, why: Notification) {
        self.down(id, Down::Sent(why.clone()));
        self.forget_peer(id, why);
    }

    /// Remove a neighbour without a session. That of a dynamic one may have been the reason why
    /// it existed: then it is gone already.
    fn forget_peer(&mut self, id: PeerId, why: Notification) {
        if self.peers[id as usize].is_none() {
            return;
        }
        self.bfd_release(id);
        self.purge(id, None, |_| true);
        let _ = self.ctl.send(Ctl::Stop { peer: id, why, remove: true });
        if let Some(p) = self.peers[id as usize].take() {
            self.by_addr.remove(&(p.inst, p.conf.addr));
        }
    }

    fn dynamic(&mut self, vrf: Option<String>, addr: IpAddr) -> bool {
        // Views share the sockets of the default VRF, which comes first.
        let mut of: Vec<usize> = (0..self.insts.len()).filter(|i| self.insts[*i].conf.device() == vrf.as_ref()).collect();
        of.sort_by_key(|i| self.insts[*i].conf.view);
        of.into_iter().any(|i| self.dynamic_in(i, addr))
    }

    fn dynamic_in(&mut self, i: usize, addr: IpAddr) -> bool {
        if self.by_addr.contains_key(&(i, addr)) {
            return true;
        }
        let c = &self.insts[i].conf;
        let n = self.live_peers().filter(|p| p.inst == i && p.conf.dynamic).count();
        let Some((_, g)) = c.listen_ranges.iter().filter(|(r, _)| r.contains_addr(addr)).max_by_key(|(r, _)| r.len) else {
            return false;
        };
        let (Some(t), true) = (c.groups.get(g), n < c.listen_limit) else { return false };
        let t = from_group(t, g, addr);
        self.add_peer(i, t).is_some()
    }

    // ---- sessions ------------------------------------------------------

    fn established(&mut self, id: PeerId, epoch: u32, neg: Negotiated, local: SocketAddr, remote: SocketAddr, out: Outbox) {
        let Some(p) = self.peers[id as usize].as_mut() else { return };
        if p.sess.is_some() {
            self.down(id, Down::Lost(REPLACED));
        }
        let p = self.peers[id as usize].as_mut().unwrap();
        p.epoch = epoch;
        p.remote_as = neg.remote_as;
        p.remote_id = neg.remote_id;
        let remote_as = neg.remote_as;
        (p.orf, p.orf_next) = Default::default();
        for c in &mut p.count {
            (c.eor, c.refused) = (false, false);
        }
        // Families the peer did not keep forwarding for lose their stale paths. Labeled routes
        // are in the same table as others.
        let kept: Vec<Family> = neg.gr.iter().flat_map(|g| &g.families).filter(|x| x.1 && neg.families.contains(&x.0)).map(|x| x.0).collect();
        let stale = p.gr_until.take().is_some() || p.llgr.iter().any(|l| l.is_some());
        p.gr_cap = neg.gr.iter().flat_map(|g| &g.families).map(|f| f.0).collect();
        p.llgr_cap = neg.llgr.clone();
        let inst = p.inst;
        let fams = neg.families.clone();
        let refresh = neg.refresh;
        p.orf_wait = neg.orf_rx.iter().copied().filter(|f| p.af(*f).is_some_and(|a| a.orf_recv)).collect();
        let ifindex = match scope::of(scope::from_socket(local)) {
            0 => self.ifindex_of(local.ip()).unwrap_or(0),
            i => i,
        };
        let p = self.peers[id as usize].as_mut().unwrap();
        p.ups += 1;
        p.sess = Some(Session { neg, local, remote, out, since: Instant::now(), ifindex });
        p.iface = self.ifaces.get(&ifindex).map(|i| i.name.as_str().into());
        if self.peer(id).conf.remote_as == RemoteAs::Auto {
            let same = remote_as == self.insts[inst].conf.asn;
            self.peer_mut(id).kind = if same { PeerKind::Ibgp } else { PeerKind::Ebgp };
        }
        self.ls.stale = true;
        self.monitor_up(id);
        self.first_session(inst);
        if self.insts[inst].conf.fast_convergence && self.peer(id).reach.is_none() {
            let n = self.nh_get(inst as u16, scope::from_socket(remote), 0);
            self.nhs.list[n as usize].refs += 1;
            self.peer_mut(id).reach = Some(n);
        }
        self.bfd_register(id, Some(local.ip()));
        if stale {
            for f in FAMILIES.into_iter().filter(|f| !kept.contains(f)) {
                if !kept.iter().any(|k| k.table() == f.table()) {
                    self.purge(id, Some(f), |x| x.flags & (P_STALE | P_LLGR) != 0);
                }
                self.peer_mut(id).llgr[f as usize] = None;
            }
            // The rest waits for End-of-RIB, but not forever.
            let t = self.insts[inst].conf.gr_stale_time as u64;
            self.peer_mut(id).gr_until = Some(Instant::now() + Duration::from_secs(t));
        }
        for f in fams {
            self.tab(inst, f);
            if self.peer(id).af(f).is_some_and(|a| a.orf_send) && refresh {
                self.send_orf(id, f, true);
            }
            if !self.peer(id).orf_wait.contains(&f) {
                self.join_group(id, f);
            }
        }
        self.peer_traps(id, true);
        self.mark();
    }

    /// Timers that start when the first neighbour comes up.
    fn first_session(&mut self, i: usize) {
        let x = &mut self.insts[i];
        if std::mem::replace(&mut x.started, true) {
            return;
        }
        let after = |s: u32| Some(Instant::now() + Duration::from_secs(s as u64));
        if x.conf.adv_delay > 0 {
            x.adv_until = after(x.conf.adv_delay);
        }
        if let Some((s, _)) = x.conf.max_med_startup {
            x.max_med_until = after(s);
        }
    }

    /// RFC 8538 3.1: a session that ends for good says so, or the neighbour
    /// would keep our routes.
    fn hard_reset(&self, id: PeerId, n: Notification) -> Notification {
        let p = self.peer(id);
        let both = p.sess.as_ref().is_some_and(|s| s.neg.gr_notification);
        let hard = matches!(n.sub, 1 | 2 | 3 | 10) || n.sub == 4 && self.insts[p.inst].conf.hard_admin_reset;
        if both && n.code == 6 && hard {
            return Notification { code: 6, sub: 9, data: [&[n.code, n.sub], &n.data[..]].concat() };
        }
        n
    }

    /// A session ends. That is also the end of a dynamic neighbour, unless its routes stay for
    /// now: look if it is still there before doing anything else with it.
    fn down(&mut self, id: PeerId, mut why: Down) {
        if let Down::Sent(n) | Down::Shutdown(n) = &mut why {
            *n = self.hard_reset(id, n.clone());
        }
        if self.peer(id).sess.is_some() {
            self.monitor_down(id, &why);
        }
        dbg_peer!(debug::EVENTS, self.peer(id).name(), "{} session ends: {why:?}", self.peer(id).name());
        let p = self.peer_mut(id);
        let Some(s) = p.sess.take() else { return };
        self.ls.stale = true;
        let p = self.peer_mut(id);
        if let Some(n) = p.reach.take() {
            self.nh_release(n);
        }
        let p = self.peer_mut(id);
        if matches!(why, Down::Shutdown(_)) {
            p.held = Some(None);
        }
        p.iface = None;
        p.flaps += 1;
        p.reset_at = Some(Instant::now());
        p.last_notify = match &why {
            Down::Sent(n) | Down::Shutdown(n) => Some((true, n.clone())),
            Down::Received(n) => Some((false, n.clone())),
            Down::Lost(_) => None,
        };
        p.last_reset = Some(match &why {
            Down::Sent(n) | Down::Shutdown(n) => format!("notification sent: {n}"),
            Down::Received(n) => format!("notification received: {n}"),
            Down::Lost(w) => w.to_string(),
        });
        if let Down::Sent(n) | Down::Shutdown(n) = &why {
            s.out.send(Out::Close(n.clone()));
        }
        self.peer_traps(id, false);
        // The next session begins differently from the first one after a restart.
        self.update_sessions();
        let p = self.peer(id);
        let inst = p.inst;
        let conf = &self.insts[inst].conf;
        let nbit = s.neg.gr_notification;
        let keep = match &why {
            Down::Lost(_) => true,
            // RFC 8538: with the N bit, only a hard reset flushes.
            Down::Received(n) => nbit && (n.code, n.sub) != (6, 9),
            Down::Sent(n) => nbit && n.code == 4,
            Down::Shutdown(_) => false,
        } && conf.gr_mode(&p.conf) != GrMode::Disable;
        let time = s.neg.gr.as_ref().map_or(0, |g| g.time);
        for f in s.neg.families.iter().copied() {
            self.leave_groups(id, f);
            let gr = keep && time > 0 && self.peer(id).gr_cap.contains(&f);
            let ll = keep && self.llgr_time(id, f).is_some();
            if gr || ll {
                self.flag_paths(id, f, P_STALE, 0);
                if !gr {
                    self.enter_llgr(id, f);
                }
            } else {
                self.purge(id, Some(f), |_| true);
            }
        }
        if keep && time > 0 && !self.peer(id).gr_cap.is_empty() {
            self.peer_mut(id).gr_until = Some(Instant::now() + Duration::from_secs(time as u64));
        }
        if self.peer(id).conf.dynamic && self.peer(id).gr_until.is_none() && !matches!(why, Down::Lost(REPLACED)) {
            // Dynamic neighbours exist only while connected.
            self.forget_peer(id, Notification::cease(3, ""));
        }
        self.mark();
    }

    fn llgr_time(&self, id: PeerId, f: Family) -> Option<u32> {
        let p = self.peer(id);
        let local = self.insts[p.inst].conf.llgr_stale_time;
        p.llgr_cap.iter().find(|x| x.0 == f).map(|x| x.2.min(local)).filter(|t| *t > 0)
    }

    fn enter_llgr(&mut self, id: PeerId, f: Family) {
        let Some(t) = self.llgr_time(id, f) else { return };
        let no: HashSet<AttrId> = self.store.iter().filter(|(_, e)| e.attrs.has_community(attr::C_NO_LLGR)).map(|x| x.0).collect();
        self.purge(id, Some(f), |p| no.contains(&p.attr));
        // Neighbours learn from the community that these routes are stale.
        let inst = self.peer(id).inst;
        let mut marked: HashMap<AttrId, AttrId> = HashMap::new();
        for d in 0..self.insts[inst].tabs[f.table() as usize].as_ref().map_or(0, |t| t.t.slots()) as u32 {
            for k in 0..self.insts[inst].tabs[f.table() as usize].as_ref().unwrap().t.paths(d).len() {
                let p = self.insts[inst].tabs[f.table() as usize].as_ref().unwrap().t.paths(d)[k];
                if p.peer != id || p.flags & P_FILTERED != 0 {
                    continue;
                }
                let new = *marked.entry(p.attr).or_insert_with(|| {
                    let mut a = self.store.get(p.attr).attrs.clone();
                    a.set_communities(a.communities().chain([attr::C_LLGR_STALE]).collect());
                    let h = crate::store::hash_of(&a);
                    self.store.intern_from(a, h, self.store.raw(p.attr))
                });
                self.store.retain(new, 1);
                self.attach_nh(new);
                self.insts[inst].tabs[f.table() as usize].as_mut().unwrap().t.paths_mut(d)[k].attr = new;
                self.release(p.attr, 1);
            }
        }
        for a in marked.into_values() {
            self.release(a, 1);
        }
        self.flag_paths(id, f, P_LLGR | P_STALE, 0);
        self.peer_mut(id).llgr[f as usize] = Some(Instant::now() + Duration::from_secs(t as u64));
    }

    /// Set and clear flags on all paths of a peer in one family.
    fn flag_paths(&mut self, id: PeerId, f: Family, set: u16, clear: u16) {
        let inst = self.peer(id).inst;
        let Some(tab) = self.insts[inst].tabs[f.table() as usize].as_mut() else { return };
        for d in 0..tab.t.slots() as u32 {
            let mut hit = false;
            for p in tab.t.paths_mut(d) {
                if p.peer == id && (p.flags | set) & !clear != p.flags {
                    p.flags = (p.flags | set) & !clear;
                    hit = true;
                }
            }
            if hit {
                tab.touch(d, true);
            }
        }
        self.mark();
    }

    /// Remove a peer's paths that satisfy `which`.
    fn purge(&mut self, id: PeerId, fam: Option<Family>, which: impl Fn(&Path) -> bool) {
        let inst = self.peer(id).inst;
        for f in FAMILIES {
            if fam.is_some_and(|x| x.table() != f) || self.peer(id).count[f as usize].paths == 0 {
                continue;
            }
            for d in 0..self.insts[inst].tabs[f as usize].as_ref().map_or(0, |t| t.t.slots() as u32) {
                loop {
                    let tab = self.insts[inst].tabs[f as usize].as_mut().unwrap();
                    let Some(i) = tab.t.paths(d).iter().position(|p| p.peer == id && which(p)) else { break };
                    self.drop_path(inst, f, d, i);
                }
            }
        }
        self.mark();
    }

    /// Remove one path and everything that hangs on it.
    fn drop_path(&mut self, inst: usize, f: Family, d: DestId, i: usize) {
        let f = f.table();
        let tab = self.insts[inst].tabs[f as usize].as_mut().unwrap();
        let was_best = tab.t.dest(d).best as usize == i;
        let p = tab.t.remove_path(d, i);
        tab.touch(d, was_best);
        tab.note(d, &p);
        if p.flags & P_MULTIPATH != 0 {
            tab.t.dest_mut(d).flags |= D_MULTIMOD;
        }
        let origin = if p.peer == LOCAL { tab.origin.remove(&(d, p.path_id)) } else { None };
        if p.peer != LOCAL {
            if let Some(x) = self.peers[p.peer as usize].as_mut() {
                let c = &mut x.count[f as usize];
                c.paths -= 1;
                if p.flags & P_FILTERED != 0 {
                    c.filtered -= 1;
                }
            }
        }
        self.release(p.attr, 1);
        if matches!(f, Family::V4Unicast | Family::V6Unicast) {
            self.insts[inst].stats.deleted += 1;
        }
        if let Some((a, _)) = origin {
            self.release(a, 1);
        }
    }

    fn release(&mut self, a: AttrId, n: u32) {
        if let Some((nh, raw)) = self.store.release(a, n) {
            if nh != NO_NH {
                self.nh_release(nh);
            }
            if raw != 0 {
                self.release(raw, 1);
            }
        }
    }

    // ---- next hops -----------------------------------------------------

    /// Attach next hop tracking to a freshly interned attribute set.
    fn attach_nh(&mut self, a: AttrId) {
        let e = self.store.get(a);
        if e.nh != NO_NH || !e.attrs.has(attr::F_NEXTHOP) {
            return;
        }
        let (scope, addr, color) = (e.attrs.scope, tracked_nexthop(&e.attrs), e.attrs.x().color);
        let i = self.nh_get(scope, addr, color);
        self.nhs.list[i as usize].refs += 1;
        self.store.set_nh(a, i);
    }

    /// Tracking entry of a next hop, without a reference.
    fn nh_get(&mut self, scope: u16, addr: IpAddr, color: u32) -> u32 {
        let key = (scope, addr, color);
        match self.nhs.map.get(&key) {
            Some(&i) => i,
            None => {
                let tracked = self.rib.is_some() && !self.insts[scope as usize].conf.view;
                // Link-local addresses are as good as their interface.
                let up = match scope::of(addr) {
                    0 => !tracked,
                    i => !tracked || self.ifaces.get(&i).is_some_and(|i| i.oper_up),
                };
                let n = Nh { inst: scope, addr, color, refs: 0, ok: up, connected: up, metric: 0, labeled: false, ifindex: scope::of(addr), hops: 1, resolved: None, gates: vec![], at: Instant::now() };
                let i = match self.nhs.free.pop() {
                    Some(i) => {
                        self.nhs.list[i as usize] = n;
                        i
                    }
                    None => {
                        self.nhs.list.push(n);
                        self.nhs.list.len() as u32 - 1
                    }
                };
                self.nhs.map.insert(key, i);
                if let Some(r) = self.rib.as_ref().filter(|_| tracked && scope::of(addr) == 0) {
                    let _ = r.track_colored(self.insts[scope as usize].vrf, addr, color);
                }
                i
            }
        }
    }

    fn nh_release(&mut self, i: u32) {
        let n = &mut self.nhs.list[i as usize];
        n.refs -= 1;
        if n.refs == 0 {
            self.nhs.map.remove(&(n.inst, n.addr, n.color));
            self.nhs.free.push(i);
            if let Some(r) = self.rib.as_ref().filter(|_| scope::of(n.addr) == 0 && !self.insts[n.inst as usize].conf.view) {
                let _ = r.untrack_colored(self.insts[n.inst as usize].vrf, n.addr, n.color);
            }
        }
    }

    fn rib_event(&mut self, ev: RibEvent) {
        let Some(ev) = self.rejoin_filter(ev) else { return };
        match ev {
            RibEvent::NextHop(s) => {
                for i in 0..self.insts.len() {
                    if self.insts[i].vrf != s.vrf || self.insts[i].conf.view {
                        continue;
                    }
                    let Some(&n) = self.nhs.map.get(&(i as u16, s.addr, s.color)) else { continue };
                    let e = &mut self.nhs.list[n as usize];
                    e.resolved = s.prefix;
                    e.gates = s.nexthops.iter().map(|n| (n.gateway, n.ifindex)).collect();
                    let new = (s.reachable, s.connected, s.metric, !s.labels.is_empty(), s.ifindexes.first().copied().unwrap_or(0), s.nexthops.len());
                    if (e.ok, e.connected, e.metric, e.labeled, e.ifindex, e.hops) != new {
                        (e.ok, e.connected, e.metric, e.labeled, e.ifindex, e.hops) = new;
                        e.at = Instant::now();
                        self.nh_changed(i, n);
                        if !s.reachable {
                            // `bgp fast-convergence`: do not wait for the hold timer.
                            let ids: Vec<PeerId> = self.live_peers().filter(|p| p.reach == Some(n)).map(|p| p.id).collect();
                            for id in ids {
                                self.lost(id, "neighbour unreachable");
                            }
                        }
                    }
                }
            }
            RibEvent::Interface(info) => {
                let was = self.ifaces.insert(info.ifindex, info.clone());
                let down = was.as_ref().is_some_and(|w| w.oper_up) && !info.oper_up;
                if down {
                    self.fast_failover(&info);
                }
                self.link_changed(info.ifindex);
                // A session can be there before we hear of the address that it uses.
                for p in self.peers.iter_mut().flatten() {
                    if let Some(s) = p.sess.as_mut().filter(|s| s.ifindex == 0 && info.addrs.iter().any(|a| a.addr == s.local.ip())) {
                        s.ifindex = info.ifindex;
                        p.iface = Some(info.name.as_str().into());
                    }
                }
                if info.oper_up && was.as_ref().is_none_or(|w| !w.oper_up || w.addrs != info.addrs) {
                    self.readdressed(info.ifindex);
                }
                if was.as_ref() != Some(&info) {
                    self.vrf_check(Some(info.vrf), info.ifindex);
                }
            }
            RibEvent::InterfaceGone { ifindex, .. } => {
                self.routers.remove(&ifindex);
                self.advertise.remove(&ifindex);
                let gone = self.ifaces.remove(&ifindex);
                if let Some(i) = &gone {
                    self.fast_failover(i);
                }
                self.link_changed(ifindex);
                if let Some(i) = gone {
                    self.vrf_check(Some(i.vrf), ifindex);
                }
            }
            ev @ (RibEvent::Vni(_) | RibEvent::VniGone { .. } | RibEvent::LocalMac(_) | RibEvent::LocalMacGone { .. } | RibEvent::Segment(_) | RibEvent::SegmentGone { .. }) => self.evpn_event(ev),
            RibEvent::RouterNeighbor { ifindex, addr, up, .. } => {
                if up {
                    self.routers.insert(ifindex, addr);
                } else if self.routers.get(&ifindex) == Some(&addr) {
                    self.routers.remove(&ifindex);
                }
                self.find_neighbours();
            }
            RibEvent::Vrf(v) => {
                self.vrfs.insert(v.name.clone(), v);
                self.flows_dirty = true;
                for i in 0..self.insts.len() {
                    let was = (self.insts[i].vrf, self.insts[i].vrf_ready);
                    self.pick_vrf(i);
                    let rid = self.pick_router_id(i);
                    if was.0 != self.insts[i].vrf || was.1 != self.insts[i].vrf_ready {
                        self.listen(i);
                    }
                    if was != (self.insts[i].vrf, self.insts[i].vrf_ready) || rid {
                        if was.0 != self.insts[i].vrf {
                            self.retrack(i);
                        }
                        let ids: Vec<_> = self.live_peers().filter(|p| p.inst == i).map(|p| p.id).collect();
                        for id in ids {
                            self.restart_peer(id, Notification::cease(6, ""));
                        }
                    }
                }
                self.sync_vrf_labels();
                self.sync_sids();
                self.sync_leaks();
                self.evpn.stale = true;
                self.mark();
            }
            RibEvent::VrfGone { name, .. } => {
                self.vrfs.remove(&name);
                self.flows_dirty = true;
                for i in 0..self.insts.len() {
                    if self.insts[i].conf.device() == Some(&name) {
                        self.insts[i].vrf_ready = false;
                        self.forget_fib(i);
                        self.listen(i);
                        let ids: Vec<_> = self.live_peers().filter(|p| p.inst == i).map(|p| p.id).collect();
                        for id in ids {
                            self.restart_peer(id, Notification::cease(6, ""));
                        }
                    }
                }
                self.sync_vrf_labels();
                self.sync_sids();
                self.sync_leaks();
                self.evpn.stale = true;
                self.mark();
            }
            RibEvent::Redistribute { vrf, routes } => {
                for i in 0..self.insts.len() {
                    if self.insts[i].vrf != vrf || !self.insts[i].vrf_ready {
                        continue;
                    }
                    for r in &routes {
                        let Some(p) = Prefix::new(r.prefix.addr(), r.prefix.len()) else { continue };
                        match &r.route {
                            Some(a) => {
                                let hops = a.group.nexthops();
                                let gw = hops.iter().find_map(|n| n.gateway);
                                self.insts[i].rib_routes.insert(p, (r.proto, a.metric, gw, a.distance));
                                let more = (a.tag, hops.first().map_or(0, |n| n.ifindex));
                                match more {
                                    (0, 0) => self.insts[i].rib_more.remove(&p),
                                    _ => self.insts[i].rib_more.insert(p, more),
                                };
                            }
                            None => {
                                self.insts[i].rib_routes.remove(&p);
                                self.insts[i].rib_more.remove(&p);
                            }
                        }
                        self.sync_rib_route(i, p);
                    }
                }
            }
            RibEvent::FibResult { vrf, installed, .. } => {
                for i in 0..self.insts.len() {
                    if self.insts[i].vrf != vrf && vrf.as_table().is_none() || !self.insts[i].conf.suppress_fib_pending {
                        continue;
                    }
                    let due = Instant::now() + Duration::from_millis(self.insts[i].conf.fib_delay as u64);
                    for (f, v6) in [(Family::V4Unicast, false), (Family::V6Unicast, true)] {
                        let list: Vec<Prefix> =
                            installed.iter().filter(|p| p.is_ipv6() == v6).filter_map(|p| Prefix::new(p.addr(), p.len())).collect();
                        if !list.is_empty() {
                            self.insts[i].fib_wait.push_back((due, f, vrf, list));
                        }
                    }
                }
                self.fib_ready();
            }
            RibEvent::Labels { start, size } => self.labels_event(start, size),
            RibEvent::LabelFailed { label, error } => module_api::info!("label {label} was not installed: {error}"),
            RibEvent::Locator(l) => self.locator_event(l),
            RibEvent::StaticSid(s) => self.ls_sid(s.sid, Some(s)),
            RibEvent::StaticSidGone { sid } => self.ls_sid(sid, None),
            RibEvent::LocatorGone { name } => self.locator_gone(&name),
            RibEvent::SidFailed { sid, error } => module_api::info!("segment {sid} was not installed: {error}"),
            RibEvent::Closed => module_api::info!("the RIB has ended; sessions and routes stay until it is back"),
            RibEvent::Synced(n) => self.rib_synced(n),
            RibEvent::LabelBindings(l) => self.label_bindings(l),
            RibEvent::VxlanGroups(_) | RibEvent::MulticastTable(_) | RibEvent::Policy { .. } => {}
            RibEvent::MlagPorts(_) | RibEvent::MlagApplied { .. } | RibEvent::MlagNews(_) => {}
        }
        self.mark();
    }

    /// An interface appeared, changed or went away.
    fn link_changed(&mut self, ifindex: u32) {
        // Or one on top of it.
        let on_top = self.ifaces.get(&ifindex).is_none_or(|i| i.kind == "macvlan");
        if self.evpn.vnis.values().any(|v| v.svi == ifindex || on_top) {
            self.evpn.stale = true;
            self.mark();
        }
        let up = self.ifaces.get(&ifindex).is_some_and(|i| i.oper_up);
        for n in 0..self.nhs.list.len() {
            let e = &mut self.nhs.list[n];
            if e.refs > 0 && scope::of(e.addr) == ifindex && e.ok != up && !self.insts[e.inst as usize].conf.view {
                (e.ok, e.connected) = (up, up);
                let i = e.inst as usize;
                self.nh_changed(i, n as u32);
            }
        }
        self.find_neighbours();
    }

    /// The next hops of a view need no tracking.
    fn now_a_view(&mut self, i: usize, yes: bool) {
        for n in 0..self.nhs.list.len() {
            let e = &mut self.nhs.list[n];
            if e.refs > 0 && e.inst as usize == i && scope::of(e.addr) == 0 {
                (e.ok, e.connected) = (yes, yes);
                self.nh_changed(i, n as u32);
            }
        }
        self.retrack(i);
    }

    /// The VRF got a new kernel id: track next hops and install routes again.
    fn retrack(&mut self, i: usize) {
        if let Some(r) = &self.rib {
            for n in &self.nhs.list {
                if n.refs > 0 && n.inst as usize == i && scope::of(n.addr) == 0 && !self.insts[i].conf.view {
                    let _ = r.track_colored(self.insts[i].vrf, n.addr, n.color);
                }
            }
        }
        self.forget_fib(i);
        self.redecide(i);
    }

    /// The RIB dropped all routes of this VRF.
    fn forget_fib(&mut self, i: usize) {
        let vrf = self.insts[i].vrf;
        // Those that are in a table of their own are still there.
        let mut left: Vec<RouteBatch> = vec![];
        for (f, tab) in FAMILIES.into_iter().zip(&mut self.insts[i].tabs) {
            let Some(tab) = tab else { continue };
            for d in 0..tab.t.slots() as u32 {
                let x = tab.t.dest_mut(d);
                if x.fib != 0 {
                    let t = self.fibs.target(x.fib, vrf);
                    self.fibs.release(x.fib);
                    x.fib = 0;
                    if let (Some(_), Some(p)) = (t.as_table(), tab.t.key(d).prefix(f)) {
                        let n = left.iter().position(|b| b.vrf == t).unwrap_or_else(|| {
                            left.push(RouteBatch::new(t));
                            left.len() - 1
                        });
                        left[n].withdraw(rib_api::Prefix::new(p.addr, p.len));
                    }
                }
            }
        }
        for b in left {
            self.submit(b);
        }
    }

    /// Drop single-hop eBGP sessions on an interface that went down.
    fn fast_failover(&mut self, info: &rib_api::InterfaceInfo) {
        let ids: Vec<PeerId> = self
            .live_peers()
            .filter(|p| {
                p.kind == PeerKind::Ebgp
                    && p.conf.ebgp_multihop.is_none()
                    && self.insts[p.inst].conf.fast_external_failover
                    && p.sess.as_ref().is_some_and(|s| s.ifindex == info.ifindex)
            })
            .map(|p| p.id)
            .collect();
        for id in ids {
            self.lost(id, "interface down");
        }
    }

    /// End a session whose neighbour cannot be reached any more.
    fn lost(&mut self, id: PeerId, why: &'static str) {
        self.down(id, Down::Lost(why));
        if self.peers[id as usize].is_some() {
            let _ = self.ctl.send(Ctl::Stop { peer: id, why: Notification::cease(6, ""), remove: false });
            self.peer_mut(id).given = None;
            self.start_peer(id);
        }
    }

    /// Decide again where a next hop counts, also for routes leaked elsewhere.
    fn nh_changed(&mut self, i: usize, n: u32) {
        let h = &self.nhs.list[n as usize];
        dbg_log!(debug::NHT, "nexthop {} in {}: {}, metric {}, {} ways", h.addr, self.vname(i), if h.ok { "valid" } else { "unreachable" }, h.metric, h.gates.len());
        self.redecide_where(i, |st, p| st.get(p.attr).nh == n);
        for x in &mut self.insts {
            for tab in x.tabs.iter_mut().flatten() {
                let hit: Vec<DestId> =
                    tab.origin.iter().filter(|(_, o)| o.1 != LOCAL && self.store.get(o.0).nh == n).map(|(k, _)| k.0).collect();
                for d in hit {
                    tab.touch(d, false);
                }
            }
        }
    }

    /// Advertise routes whose installation was confirmed `fib_delay` ago.
    fn fib_ready(&mut self) {
        let now = Instant::now();
        let mut hit = false;
        for x in &mut self.insts {
            while x.fib_wait.front().is_some_and(|w| w.0 <= now) {
                let (_, f, vrf, list) = x.fib_wait.pop_front().unwrap();
                let Some(tab) = x.tabs[f as usize].as_mut() else { continue };
                for q in list {
                    let Some(d) = tab.t.find_prefix(&q) else { continue };
                    let e = tab.t.dest_mut(d);
                    if e.flags & D_INSTALLED == 0 && e.fib != 0 && self.fibs.target(e.fib, x.vrf) == vrf {
                        e.flags |= D_INSTALLED;
                        tab.advertise(d);
                        hit = true;
                    }
                }
            }
        }
        if hit {
            self.mark();
        }
    }

    // ---- BFD -------------------------------------------------------------

    pub(super) fn bfd_params(&self, id: PeerId, multihop: bool) -> Option<bfd_api::SessionParams> {
        let p = self.peer(id);
        let c = p.conf.bfd.as_ref()?;
        Some(bfd_api::SessionParams {
            profile: c.profile.clone(),
            detect_mult: c.timers.map(|t| t.0),
            min_rx_ms: c.timers.map(|t| t.1),
            min_tx_ms: c.timers.map(|t| t.2),
            min_ttl: multihop.then(|| 255 - p.conf.ebgp_multihop.unwrap_or(254).min(254)).filter(|t| *t > 0),
            control_plane_independent: c.check_control_plane,
        })
    }

    fn bfd_register(&mut self, id: PeerId, local: Option<IpAddr>) {
        let p = self.peer(id);
        let Some(client) = &self.bfd else { return };
        let vrf = self.insts[p.inst].vrf;
        // The neighbour is adjacent if it is on one of our subnets.
        let Some(addr) = p.addr else { return };
        let on = match (&p.sess, local) {
            (_, _) if scope::of(addr) != 0 => self.ifaces.get(&scope::of(addr)),
            (Some(s), _) => self.ifaces.get(&s.ifindex),
            (None, Some(l)) => self.ifindex_of(l).and_then(|i| self.ifaces.get(&i)),
            _ => None,
        };
        let shared = scope::of(addr) != 0
            || on.is_some_and(|i| i.addrs.iter().any(|a| Prefix::new(a.addr, a.len).is_some_and(|n| n.contains_addr(addr))));
        let multihop = p.conf.ebgp_multihop.is_some() || p.kind == PeerKind::Ibgp && !shared;
        let mut key = match (multihop, local) {
            (true, Some(l)) => bfd_api::SessionKey::multihop(addr, l, vrf),
            _ => bfd_api::SessionKey::single_hop(scope::bare(addr), on.map_or(0, |i| i.ifindex), vrf),
        };
        key.local = local;
        let Some(params) = self.bfd_params(id, multihop) else { return };
        // Strict mode starts before the local address is known. That session
        // stays in use.
        let early = bfd_api::SessionKey { local: None, ifindex: 0, ..key };
        if p.bfd.is_some_and(|b| b.0 == key || b.0 == early) {
            return;
        }
        let up = p.bfd.is_some_and(|b| b.1);
        let _ = client.register(key, params);
        if let Some((old, _)) = self.peer_mut(id).bfd.replace((key, up)) {
            let _ = self.bfd.as_ref().unwrap().deregister(&old);
        }
    }

    /// The BFD service came or went, or another process has it, and perhaps we are another one
    /// ourselves. Then the sessions are still there.
    fn bfd_service(&mut self, client: Option<Box<dyn bfd_api::BfdClient>>) {
        // The old connection ends after the sessions have been registered on this one.
        let _old = std::mem::replace(&mut self.bfd, client);
        self.bfd_known.clear();
        self.bfd_states.clear();
        let ids: Vec<PeerId> = self.live_peers().map(|p| p.id).collect();
        for id in ids {
            if let (Some((key, _)), true) = (self.peer(id).bfd, self.bfd.is_some()) {
                self.bfd_again(id, key);
                continue;
            }
            self.peer_mut(id).bfd = None;
            let p = self.peer(id);
            let strict = p.conf.bfd.as_ref().is_some_and(|b| b.strict);
            let local = p.sess.as_ref().map(|s| s.local.ip());
            if local.is_some() || strict {
                self.bfd_register(id, local.or_else(|| self.peer(id).conf.update_source.as_ref().and_then(|a| a.parse().ok())));
            }
        }
    }

    /// Go on with a session that BFD has from another connection.
    fn bfd_again(&mut self, id: PeerId, key: bfd_api::SessionKey) {
        let Some(c) = &self.bfd else { return };
        if let Some(params) = self.bfd_params(id, key.multihop) {
            let _ = c.register(key, params);
        }
        if self.peer(id).bfd.is_some_and(|b| b.1) {
            self.bfd_known.insert(key);
        }
    }

    fn bfd_release(&mut self, id: PeerId) {
        if let (Some((k, _)), Some(c)) = (self.peer_mut(id).bfd.take(), &self.bfd) {
            self.bfd_known.remove(&k);
            self.bfd_states.remove(&k);
            let _ = c.deregister(&k);
        }
    }

    fn bfd_event(&mut self, ev: bfd_api::BfdEvent) {
        let up = ev.state == bfd_api::SessionState::Up;
        dbg_log!(debug::BFD, "bfd: {:?}", ev);
        self.bfd_states.event(&ev);
        let ids: Vec<PeerId> = self.live_peers().filter(|p| p.bfd.is_some_and(|b| b.0 == ev.key)).map(|p| p.id).collect();
        // The first event of a connection only says how it is, but we may know it from another.
        let was_up = self.bfd_known.remove(&ev.key);
        if up && !ids.is_empty() {
            self.bfd_known.insert(ev.key);
        }
        let failed = ev.failed() || was_up && ev.state == bfd_api::SessionState::Down;
        for id in ids {
            self.peer_mut(id).bfd = Some((ev.key, up));
            let p = self.peer(id);
            let strict = p.conf.bfd.as_ref().is_some_and(|b| b.strict);
            if failed && p.sess.is_some() {
                // During a graceful restart BFD may only have died with the
                // control plane, unless it runs independently of it.
                let check = p.conf.bfd.as_ref().is_some_and(|b| b.check_control_plane);
                if p.gr_until.is_some() && check && !ev.remote_control_plane_independent {
                    continue;
                }
                self.restart_peer(id, Notification::cease(10, ""));
            } else if up && strict && p.sess.is_none() {
                self.start_peer(id);
            }
        }
    }

    fn subscribe(&self) {
        let Some(r) = &self.rib else { return };
        use rib_api::Proto::*;
        let mut protos: Vec<rib_api::Proto> = vec![];
        let mut fib = false;
        for i in &self.insts {
            fib |= i.conf.suppress_fib_pending;
            for a in &i.conf.af {
                if !a.networks.is_empty() && i.conf.import_check {
                    protos.extend([Kernel, Connected, Static, Ospf, Ospf6, Isis, OpenFabric, Rip, Ripng, Eigrp, Babel]);
                }
                protos.extend(a.redistribute.iter().filter_map(|x| rib_api::Proto::ALL.into_iter().find(|p| p.name() == x.0)));
            }
        }
        let locators = self.ls.fabric.is_some() || self.insts.iter().any(|i| i.conf.srv6.locator.is_some());
        let evpn = self.conf.instances.iter().any(|i| i.evpn.all_vni);
        protos.sort_unstable();
        protos.dedup();
        let _ = r.subscribe(rib_api::Subscription { interfaces: true, vrfs: true, redistribute: protos, fib_results: fib, locators, static_sids: self.ls.fabric.is_some(), evpn, label_bindings: true, ..Default::default() });
    }

    // ---- decision process ----------------------------------------------

    fn redecide(&mut self, i: usize) {
        self.redecide_where(i, |_, _| true);
        for tab in self.insts[i].tabs.iter_mut().flatten() {
            for d in 0..tab.t.slots() as u32 {
                if tab.t.used(d) {
                    tab.touch(d, true);
                }
            }
        }
    }

    fn redecide_where(&mut self, i: usize, f: impl Fn(&AttrStore, &Path) -> bool) {
        for tab in self.insts[i].tabs.iter_mut().flatten() {
            for d in 0..tab.t.slots() as u32 {
                if tab.t.paths(d).iter().any(|p| f(&self.store, p)) {
                    tab.touch(d, false);
                }
            }
        }
        self.mark();
    }

    /// Run the decision process and the update groups until nothing is pending.
    pub fn settle(&mut self, idle: bool) {
        self.evpn_refresh();
        self.ls_refresh();
        self.dirty_since = None;
        self.gate_prepare();
        // New ones suppress routes that must not get out before.
        for i in 0..self.insts.len() {
            self.update_aggregates(i);
        }
        for _ in 0..8 {
            let mut again = false;
            for i in 0..self.insts.len() {
                for f in FAMILIES {
                    // After the unicast routes, which decide who may send which rule.
                    if f == Family::V4Flowspec {
                        self.flow_recheck(i);
                    }
                    if self.insts[i].tabs[f as usize].as_ref().is_some_and(|t| !t.dirty.is_empty()) {
                        self.decide(i, f);
                        again = true;
                    }
                }
            }
            for i in 0..self.insts.len() {
                again |= self.update_aggregates(i);
            }
            if !again {
                break;
            }
        }
        self.gate_pass();
        self.monitor();
        if std::mem::take(&mut self.rules_moved) {
            self.conditional_tick();
            self.default_tick();
        }
        self.flush_groups(idle);
    }

    /// Single-hop eBGP requires a connected next hop.
    fn needs_connected(&self, p: PeerId) -> bool {
        self.peers[p as usize].as_ref().is_some_and(|p| {
            p.kind == PeerKind::Ebgp && p.conf.ebgp_multihop.is_none() && p.conf.ttl_security.is_none() && !p.conf.disable_connected_check
                && !self.insts[p.inst].conf.no_connected_check
        })
    }

    /// Can the path be used, and how far away is the next hop?
    fn usable(&self, f: Family, p: &Path, nh: u32, from: PeerId, need_conn: bool) -> (bool, u32) {
        let nhs = &self.nhs.list;
        match nhs.get(nh as usize) {
            _ if f.flowspec() || f == Family::LinkState => (p.flags & P_INFEASIBLE == 0, 0),
            // VPN routes are passed on whether or not we could use them.
            n if f.vpn() && p.peer != LOCAL => (true, n.map_or(0, |n| n.metric)),
            // Endpoints of tunnels can be anywhere.
            Some(n) if f == Family::Evpn => (n.ok, n.metric),
            // Through a gateway in the VRF itself.
            _ if p.peer == LOCAL && p.path_id >= PID_IMPORT_EVPN && self.store.get(p.attr).nh != NO_NH => {
                nhs.get(self.store.get(p.attr).nh as usize).map_or((false, 0), |n| (n.ok, n.metric))
            }
            Some(n) if n.ok && p.peer == LOCAL && p.path_id >= PID_IMPORT => {
                let a = &self.store.get(p.attr).attrs;
                let ok = a.label == 0 || attr::srv6_service(a).is_some() || self.label_path(n, from, a.has(attr::F_GRE));
                (ok, n.metric)
            }
            Some(n) => (n.ok && (n.connected || !need_conn), n.metric),
            None => (false, 0),
        }
    }

    fn decide(&mut self, i: usize, f: Family) {
        let mut tab = self.insts[i].tabs[f as usize].take().unwrap();
        let dirty = std::mem::take(&mut tab.dirty);
        self.flow_verify(i, f, &mut tab, &dirty);
        let flows = [(Family::V4Unicast, Family::V4Flowspec), (Family::V6Unicast, Family::V6Flowspec)]
            .iter()
            .any(|(u, t)| *u == f && self.insts[i].tabs[*t as usize].as_ref().is_some_and(|t| !t.t.is_empty()));
        let mut moved = vec![];
        let conf = &self.insts[i].conf;
        let af = &conf.af[f as usize];
        let max = af.paths();
        let vpn_src = matches!(f, Family::V4Unicast | Family::V6Unicast) && self.exports(i, f);
        let vpn_dst = f.vpn() && conf.vrf.is_none() && self.insts.iter().any(|x| self.imports(x, f));
        self.flows_dirty |= f.flowspec();
        let evpn_src = self.evpn_exports(i, f);
        let evpn_dst = f == Family::Evpn && self.evpn.inst == Some(i);
        let ls_src = self.ls.fabric.is_some() && conf.vrf.is_none() && matches!(f, Family::V4Unicast | Family::V6Unicast);
        let to_fib = self.fib_tx.is_some()
            && matches!(f, Family::V4Unicast | Family::V6Unicast)
            && self.insts[i].vrf_ready
            && !conf.no_rib;
        let mut leaks = vec![];
        let mut multi = vec![];
        let infos: Vec<PeerInfo> = self.peers.iter().map(|p| p.as_ref().map_or(decision::LOCAL_PEER, |p| p.info())).collect();
        let need_conn: Vec<bool> = (0..self.peers.len()).map(|p| self.needs_connected(p as PeerId)).collect();
        let peers = |p: PeerId| infos[p as usize];
        let nexthop = |p: &Path, e: &crate::store::Entry, from: PeerId| self.usable(f, p, e.nh, from, need_conn[from as usize]);
        // Destination being decided, for the lookups below.
        let cur: std::cell::Cell<(DestId, Option<Prefix>)> = Default::default();
        let origins = std::mem::take(&mut tab.origin);
        let origin = |p: &Path| origins.get(&(cur.get().0, p.path_id)).copied();
        let distance = |p: &Path| self.distance(i, f, cur.get().1, p, origin(p).map_or(p.peer, |o| o.1));
        let mac = |a: &Attrs| evpn::rank(a, &|e| self.evpn.attached(e));
        let cx = decision::Ctx {
            conf,
            store: &self.store,
            peers: &peers,
            nexthop: &nexthop,
            origin: &origin,
            distance: &distance,
            equal_cluster: af.equal_cluster,
            mac: (f == Family::Evpn).then_some(&mac),
        };
        let mut changes: Vec<DestId> = Vec::with_capacity(if to_fib { dirty.len() } else { 0 });
        let mut relabel = vec![];
        // Depends on the next hop, even if that does not affect the selection.
        let switching = f.vpn() && !self.conf.mpls_switching.is_empty();
        for d in dirty {
            let x = tab.t.dest_mut(d);
            let touched = x.flags & D_BESTMOD != 0;
            let mut multi_changed = x.flags & D_MULTIMOD != 0;
            x.flags &= !(D_DIRTY | D_BESTMOD | D_MULTIMOD);
            let was = x.best;
            let n = tab.t.paths(d).len();
            if n == 0 {
                tab.reap.push(d);
            }
            cur.set((d, tab.t.key(d).prefix(f)));
            let s = decision::select(&cx, tab.t.paths(d), (was != NO_BEST).then_some(was as usize), max, &mut multi);
            let best = s.best.map_or(NO_BEST, |b| b as u16);
            tab.t.dest_mut(d).best = best;
            if max.0 > 1 || max.1 > 1 {
                for (k, p) in tab.t.paths_mut(d).iter_mut().enumerate() {
                    let fl = if multi.contains(&k) { p.flags | P_MULTIPATH } else { p.flags & !P_MULTIPATH };
                    multi_changed |= fl != p.flags || p.flags & P_MULTIPATH != 0;
                    p.flags = fl;
                }
            }
            let changed = touched || best != was;
            if flows && changed {
                moved.extend(cur.get().1);
            }
            if let Some(p) = cur.get().1.filter(|_| debug::on(debug::BESTPATH)).filter(|p| debug::prefix(debug::BESTPATH, p)) {
                let name = |b: u16| tab.t.paths(d).get(b as usize).map_or("none".into(), |x| self.peers[x.peer as usize].as_ref().map_or("self".into(), |p| p.name()));
                module_api::debug!("{p}({}): {n} paths, best path from {}, {} multipaths{}", self.vname(i), name(best), multi.len(), if changed { ", changed" } else { "" });
            }
            // Leaking is about all paths, not only the selected ones.
            if vpn_src || vpn_dst || evpn_src || evpn_dst || ls_src {
                leaks.push(d);
            }
            if changed && tab.watch & crate::bmp::LOC_RIB != 0 {
                tab.log.push((d, LOCAL, 0));
            }
            if changed || multi_changed {
                tab.version += 1;
                if to_fib {
                    changes.push(d);
                }
            }
            if (changed || multi_changed) && tab.labels.is_some() || switching {
                relabel.push(d);
            }
            if !tab.aggs.is_empty() {
                let has = best != NO_BEST && tab.t.paths(d)[best as usize].path_id != PID_AGGREGATE;
                tab.agg_track(d, has, changed);
            }
            // Messages may carry a sum over all selected paths.
            let sums = multi_changed && (self.insts[i].saw_bandwidth || self.insts[i].conf.peers.values().any(|p| p.send_nhc));
            for g in &mut tab.groups {
                if sums {
                    g.mark_force(d);
                } else if changed || g.all_paths() {
                    g.mark(d);
                }
            }
        }
        tab.origin = origins;
        for d in changes {
            self.fib_update(i, f, &mut tab, d);
        }
        for d in relabel {
            if f.vpn() {
                self.switch_label(f, &mut tab, d);
            } else {
                self.label_update(i, f, &mut tab, d);
            }
        }
        self.send_labels();
        for (b, _) in tab.fib_batch.drain(..) {
            self.submit(b);
        }
        self.insts[i].tabs[f as usize] = Some(tab);
        self.insts[i].flow_moved.extend(moved);
        if vpn_src {
            self.leak_export(i, f, &leaks);
        }
        if vpn_dst {
            self.leak_import(i, f, &leaks);
        }
        if evpn_src {
            self.evpn_export(i, f, &leaks);
        }
        if ls_src {
            self.ls_prefixes(i, f, &leaks);
        }
        if evpn_dst {
            self.evpn_decided(i, &leaks);
        }
        self.mark();
    }

    /// Bring the RIB in line with the selected path(s) of one destination.
    fn fib_update(&mut self, i: usize, f: Family, tab: &mut Tab, d: DestId) {
        let inst = &self.insts[i];
        let set = tab.t.best(d).copied().and_then(|b| self.route_attrs(i, f, tab, d, &b));
        let old = tab.t.dest(d).fib;
        let new = match set {
            Some(a) => self.fibs.get(a),
            None => 0,
        };
        if new == old {
            return;
        }
        let vrf = inst.vrf;
        let (from, to) = (self.fibs.target(old, vrf), self.fibs.target(new, vrf));
        if new != 0 {
            self.fibs.retain(new);
        }
        if old != 0 {
            self.fibs.release(old);
        }
        let x = tab.t.dest_mut(d);
        x.fib = new;
        if old == 0 || new == 0 {
            x.flags &= !D_INSTALLED;
        }
        if new != 0 && !inst.conf.suppress_fib_pending {
            // Nobody waits for it, and if somebody does later, the RIB will not say it again.
            x.flags |= D_INSTALLED;
        }
        let Some(p) = tab.t.key(d).prefix(f) else { return };
        let q = rib_api::Prefix::new(p.addr, p.len);
        if debug::on(debug::ZEBRA) && debug::prefix(debug::ZEBRA, &p) {
            let what = if new == 0 { "withdraw".into() } else { format!("install, attributes {:?}", self.fibs.list[new as usize].0.as_ref().map(|a| &a.0)) };
            module_api::debug!("zebra: {p} VRF {}: {what}", vrf.0);
        }
        for t in [Some(from).filter(|t| old != 0 && (new == 0 || *t != to)), Some(to).filter(|_| new != 0)].into_iter().flatten() {
            let n = tab.fib_batch.iter().position(|b| b.0.vrf == t).unwrap_or_else(|| {
                tab.fib_batch.push((RouteBatch::with_capacity(t, 4096), HashMap::new()));
                tab.fib_batch.len() - 1
            });
            let (b, refs) = &mut tab.fib_batch[n];
            if new == 0 || t != to {
                b.withdraw(q);
            } else {
                let list = &self.fibs.list;
                let r = *refs.entry(new).or_insert_with(|| b.attrs(list[new as usize].0.clone().expect("in use").0));
                b.add(q, r);
            }
            if b.len() >= 8192 {
                let (b, _) = tab.fib_batch.swap_remove(n);
                self.submit(b);
            }
        }
    }

    fn route_attrs(&self, i: usize, f: Family, tab: &Tab, d: DestId, b: &Path) -> Option<Fib> {
        let conf = &self.insts[i].conf;
        let af = &conf.af[f as usize];
        let e = self.store.get(b.attr);
        if b.peer == LOCAL {
            // Networks and redistributed routes are in the RIB already.
            if b.path_id == PID_AGGREGATE {
                return Some((RouteAttrs::new(NextHopGroup::new(vec![NextHop::blackhole()], false), af.distance.map_or(200, |x| x.2)), 0));
            }
            if b.path_id < PID_IMPORT {
                return None;
            }
        }
        // Leaked routes behave like in the table they came from.
        let from = if b.peer == LOCAL { tab.origin.get(&(d, b.path_id)).map_or(LOCAL, |o| o.1) } else { b.peer };
        let multihop = self.peers[from as usize].as_ref().is_none_or(|p| {
            p.kind != PeerKind::Ebgp || p.conf.ebgp_multihop.is_some() || p.conf.disable_connected_check || conf.no_connected_check
        });
        let key = tab.t.key(d);
        let mut a = e.attrs.clone();
        if let Some(m) = &af.table_map {
            let mut c = self.copy_ctx(f, key, from, &a, conf.asn);
            if !self.conf.policies.run(m, &mut a, &mut c) {
                return None;
            }
        }
        let dist = match a.x().distance {
            0 => self.distance(i, f, key.prefix(f), b, from),
            n => n,
        };
        let hop = |a: &Attrs| -> Option<NextHop> {
            let via = tracked_nexthop(a);
            // Routes made in another VRF: look the packet up there.
            if via.is_unspecified() {
                let src = &self.insts[a.scope as usize];
                let q = key.prefix(f).expect("unicast");
                let mut n = match &src.conf.vrf {
                    Some(v) => NextHop::interface(self.ifaces.values().find(|i| i.name == *v)?.ifindex),
                    None => NextHop::gateway(src.rib_routes.get(&q)?.2?),
                };
                n.vrf = Some(src.vrf);
                return Some(n);
            }
            let sid = attr::srv6_service(a).filter(|_| !a.has(attr::F_OWN_SID));
            let mut n = NextHop::gateway(scope::bare(via));
            n.ifindex = scope::of(via);
            n.color = a.x().color;
            if a.scope as usize != i {
                n.vrf = Some(self.insts[a.scope as usize].vrf);
            }
            n.encap = match sid {
                Some(_) => {
                    // What is tracked is the segment, and the RIB finds the way there.
                    n.gateway = None;
                    let s = rib_api::Segments::new(&[attr::srv6_sid(a)?])?;
                    rib_api::Encap::Srv6(s.reduced(self.insts[a.scope as usize].conf.srv6.reduced))
                }
                None => labels::encap(a.label),
            };
            Some(n)
        };
        let mut hops = vec![];
        let more = tab.t.paths(d).iter().filter(|p| p.flags & P_MULTIPATH != 0).map(|p| &self.store.get(p.attr).attrs);
        for a in std::iter::once(&a).chain(more) {
            match &a.x().overlay {
                Some(o) => hops.extend(self.overlay_hops(i, a.nexthop, o).into_iter().filter(|h| !hops.contains(h)).collect::<Vec<_>>()),
                None => hops.push(hop(a)?),
            }
        }
        if hops.len() > 1 && a.x().overlay.is_none() {
            self.weigh(conf.bandwidth, tab, d, b, &mut hops);
        }
        let table = a.x().table;
        if table != 0 {
            for h in &mut hops {
                h.vrf = h.vrf.or(Some(self.insts[i].vrf));
            }
        }
        // A segment need not be on the link, wherever the neighbour is.
        let recursive = multihop || hops.iter().any(|h| matches!(h.encap, rib_api::Encap::Srv6(_)));
        let mut group = NextHopGroup::new(hops, recursive);
        group.underlay_weights = conf.underlay_weights && group.nexthops().iter().all(|h| h.weight == 1);
        let mut r = RouteAttrs::new(group, dist);
        r.metric = if a.has(attr::F_MED) { a.med } else { 0 };
        r.tag = a.x().tag;
        r.learned = self.peers[from as usize].as_ref().map(|p| rib_api::Learned { from: p.ip(), asn: crate::wire::aspath::neighbor_as(&a.as_path) });
        Some((r, table))
    }

    /// Weighted ECMP by link bandwidth, or by the number of nodes behind each
    /// next hop.
    fn weigh(&self, how: Bandwidth, tab: &Tab, d: DestId, b: &Path, hops: &mut Vec<NextHop>) {
        let paths: Vec<&Path> = std::iter::once(b).chain(tab.t.paths(d).iter().filter(|p| p.flags & P_MULTIPATH != 0)).collect();
        let bw = |p: &Path| {
            let int = self.peers[p.peer as usize].as_ref().is_some_and(|p| p.conf.no_ieee_bw);
            attr::bandwidth(&self.store.get(p.attr).attrs, int)
        };
        let mut w: Vec<Option<u64>> = if how == Bandwidth::Ignore {
            let w: Vec<_> = paths.iter().map(|p| attr::next_next_hops(&self.store.get(p.attr).attrs)).collect();
            if w.iter().any(|x| x.is_none()) {
                return;
            }
            w
        } else {
            paths.iter().map(|p| bw(p)).collect()
        };
        match how {
            _ if w.iter().all(|x| x.is_none()) => return,
            Bandwidth::All if w.iter().any(|x| x.is_none()) => return,
            Bandwidth::SkipMissing => {
                let mut it = w.iter();
                hops.retain(|_| it.next().is_some_and(|x| x.is_some()));
                w.retain(|x| x.is_some());
            }
            _ => {}
        }
        let max = w.iter().flatten().copied().max().unwrap_or(1).max(1);
        for (h, w) in hops.iter_mut().zip(w) {
            h.weight = w.map_or(1, |w| (w as f64 / max as f64 * 100.0).round().clamp(1.0, 255.0) as u8);
        }
    }

    /// Administrative distance of a path. `from`: the neighbour it is from.
    fn distance(&self, i: usize, f: Family, q: Option<Prefix>, p: &Path, from: PeerId) -> u8 {
        let set = self.store.get(p.attr).attrs.x().distance;
        if set != 0 {
            return set;
        }
        let af = &self.insts[i].conf.af[f as usize];
        let peer = self.peers[from as usize].as_ref();
        if let (Some(p), Some(q)) = (peer, q) {
            let best = af.distances.iter().filter(|x| x.1.contains_addr(scope::bare(p.ip()))).max_by_key(|x| x.1.len);
            if let Some((n, _, acl)) = best {
                if acl.as_ref().is_none_or(|l| self.conf.policies.prefix_permitted(&format!("acl:{l}"), &q)) {
                    return *n;
                }
            }
            if af.networks.iter().any(|n| n.backdoor && n.prefix == q) {
                return af.distance.map_or(200, |x| x.2);
            }
        }
        match (peer.map(|p| p.kind), af.distance) {
            (Some(PeerKind::Ebgp), Some((e, _, _))) => e,
            (Some(PeerKind::Ebgp), None) => 20,
            (Some(PeerKind::Ibgp), Some((_, i, _))) => i,
            (_, Some((_, _, l))) => l,
            _ => 200,
        }
    }

    /// The interface a session runs over.
    fn session_iface(&self, s: &Session) -> Option<&rib_api::InterfaceInfo> {
        self.ifaces.get(&s.ifindex)
    }

    fn ifindex_of(&self, a: IpAddr) -> Option<u32> {
        self.ifaces.values().find(|i| i.addrs.iter().any(|x| x.addr == a)).map(|i| i.ifindex)
    }

    // ---- timers --------------------------------------------------------

    fn tick(&mut self) {
        self.sweep_labels();
        self.evpn_tick();
        self.mib_tick();
        self.rejoin_tick();
        self.ted_tick();
        let now = Instant::now();
        let ids: Vec<PeerId> = self.live_peers().map(|p| p.id).collect();
        for id in ids {
            let p = self.peer(id);
            if p.gr_until.is_some_and(|t| t <= now) {
                let up = p.sess.is_some();
                self.peer_mut(id).gr_until = None;
                for f in FAMILIES {
                    if !up && self.llgr_time(id, f).is_some() && self.peer(id).count[f.table() as usize].paths > 0 {
                        self.enter_llgr(id, f);
                    }
                }
                self.purge(id, None, |x| x.flags & P_STALE != 0 && x.flags & P_LLGR == 0);
                if self.peer(id).conf.dynamic && !up {
                    self.forget_peer(id, Notification::cease(3, ""));
                    continue;
                }
            }
            // It has connected, but no session has come of it.
            let p = self.peer_mut(id);
            let idle = p.conf.dynamic && p.sess.is_none() && p.gr_until.is_none() && matches!(p.stats.state.load(Relaxed), 0 | 2);
            if std::mem::replace(&mut p.idle, idle) && idle {
                self.forget_peer(id, Notification::cease(3, ""));
                continue;
            }
            for f in FAMILIES {
                if self.peer(id).llgr[f as usize].is_some_and(|t| t <= now) {
                    self.peer_mut(id).llgr[f as usize] = None;
                    self.purge(id, Some(f), |x| x.flags & P_LLGR != 0);
                }
            }
            if matches!(self.peer(id).held, Some(Some(t)) if t <= now) {
                self.held_clear(id);
                self.start_peer(id);
            }
        }
        for i in 0..self.insts.len() {
            if let Some(t) = self.insts[i].hold_until {
                if t <= now || if self.insts[i].conf.gr_restart { self.helpers_done(i) } else { self.initial_sync_done(i) } {
                    self.insts[i].hold_until = None;
                    self.mark();
                }
            }
        }
        for i in 0..self.insts.len() {
            if self.insts[i].adv_until.is_some_and(|t| t <= now) {
                self.insts[i].adv_until = None;
                self.mark();
            }
            if self.insts[i].max_med_until.is_some_and(|t| t <= now) {
                self.insts[i].max_med_until = None;
                self.regroup(&Changes::default());
            }
        }
        self.gate_tick();
        self.left_tick();
        self.damp_tick();
        self.sweep_tx_ids();
        self.monitor_tick();
        self.conditional_tick();
        self.default_tick();
        let left = self.insts.iter().flat_map(|i| i.tabs.iter().flatten()).any(|t| !t.reap.is_empty() || t.groups.iter().any(|g| g.pending()));
        if left {
            self.mark();
        }
        if self.dirty_since.is_none() {
            self.store.shrink();
        }
    }

    /// Is there a neighbour that kept our routes while we restarted?
    fn helper_there(&self, i: usize) -> bool {
        self.live_peers().any(|p| {
            let there = p.sess.as_ref().and_then(|s| s.neg.gr.as_ref()).is_some_and(|g| !g.restarting);
            p.inst == i && there && matches!(p.conf.graceful_restart, None | Some(GrMode::Restart))
        })
    }

    /// Neighbours without graceful restart, or that restarted as well, are not waited for.
    fn helpers_done(&self, i: usize) -> bool {
        self.helper_there(i)
            && self.live_peers().filter(|p| p.inst == i && p.conf.shutdown.is_none() && matches!(p.conf.graceful_restart, None | Some(GrMode::Restart))).all(|p| {
                p.sess.as_ref().is_some_and(|s| s.neg.gr.as_ref().is_none_or(|g| g.restarting) || s.neg.families.iter().all(|f| p.count[*f as usize].eor))
            })
    }

    /// Announcements wait for what the neighbours have to say.
    fn holding(&self, i: usize) -> bool {
        let n = &self.insts[i];
        n.hold_until.is_some() && (!n.conf.gr_restart || self.helper_there(i))
    }

    /// All configured neighbours have sent End-of-RIB for all families.
    fn initial_sync_done(&self, i: usize) -> bool {
        let mut any = false;
        let n = &self.insts[i];
        // After `establish-wait`, only neighbours that are there count.
        let wait = n.conf.gr_restart || n.conf.establish_wait == 0 || n.since.elapsed().as_secs() < n.conf.establish_wait as u64;
        let ok = self.live_peers().filter(|p| p.inst == i && p.conf.shutdown.is_none() && (wait || p.sess.is_some())).all(|p| {
            any = true;
            p.sess.as_ref().is_some_and(|s| s.neg.families.iter().all(|f| p.count[*f as usize].eor))
        });
        any && ok
    }

    fn send(&self, id: PeerId, o: Out) {
        if let Some(s) = &self.peer(id).sess {
            s.out.send(o);
        }
    }

    pub fn send_eor(&self, id: PeerId, f: Family) {
        if !self.insts[self.peer(id).inst].conf.gr_no_eor {
            self.send(id, Out::Own(end_of_rib(f)));
        }
    }

    fn send_refresh(&self, id: PeerId, f: Family) {
        self.send(id, Out::Own(wire::route_refresh(f, 0)));
    }
}

impl Tab {
    /// Queue `d` for the decision process. `best`: the best path itself changed.
    #[inline]
    fn touch(&mut self, d: DestId, best: bool) {
        let x = self.t.dest_mut(d);
        if best {
            x.flags |= D_BESTMOD;
        }
        if x.flags & D_DIRTY == 0 {
            x.flags |= D_DIRTY;
            self.dirty.push(d);
        }
    }
    /// A received path changed or went away.
    #[inline]
    fn note(&mut self, d: DestId, p: &Path) {
        if self.watch & (crate::bmp::PRE | crate::bmp::POST) != 0 && p.peer != LOCAL {
            self.log.push((d, p.peer, p.path_id));
        }
    }
    /// Re-evaluate advertisement of `d` in all groups.
    fn advertise(&mut self, d: DestId) {
        for g in &mut self.groups {
            g.mark(d);
        }
    }
    /// An aggregate hides a route, or does not any more. The unsuppress map takes the place of the
    /// outbound one then, so what is sent can change without the route.
    pub(super) fn hidden_or_not(&mut self, d: DestId) {
        for g in &mut self.groups {
            if g.unsuppresses() {
                g.mark_force(d);
            } else {
                g.mark(d);
            }
        }
    }
    pub fn lookup_key(&self, k: KeyRef<'_>) -> Option<DestId> {
        self.t.find(k)
    }
}

/// The configuration of a neighbour at `addr` that matches a listen range of group `g`.
fn from_group(t: &PeerConf, g: &str, addr: IpAddr) -> PeerConf {
    PeerConf { addr, dynamic: true, passive: true, group: Some(g.into()), ..t.clone() }
}

pub fn kind_of(n: &Instance, c: &PeerConf) -> PeerKind {
    match c.remote_as {
        RemoteAs::Internal => PeerKind::Ibgp,
        // `Auto` is settled by the OPEN message.
        RemoteAs::External | RemoteAs::Auto => PeerKind::Ebgp,
        RemoteAs::As(a) if a == n.asn || c.local_as.as_ref().is_some_and(|l| l.asn == a) => PeerKind::Ibgp,
        RemoteAs::As(a) if n.confed_id.is_some() && n.confed_peers.contains(&a) => PeerKind::Confed,
        RemoteAs::As(_) => PeerKind::Ebgp,
    }
}

/// Address of the default route's interface; used without a RIB.
fn default_router_id() -> Ipv4Addr {
    let a = std::net::UdpSocket::bind("0.0.0.0:0").and_then(|s| {
        s.connect("192.0.2.1:9")?;
        s.local_addr()
    });
    match a {
        Ok(SocketAddr::V4(a)) if !a.ip().is_unspecified() => *a.ip(),
        _ => Ipv4Addr::new(127, 0, 0, 1),
    }
}

/// The address that decides whether a next hop can be used.
fn tracked_nexthop(a: &Attrs) -> IpAddr {
    if let Some(s) = attr::srv6_sid(a).filter(|_| !a.has(attr::F_OWN_SID)) {
        return s.into();
    }
    match a.x().nh_ll.map(|l| IpAddr::V6(l.into())) {
        Some(l) if scope::of(l) != 0 => l,
        _ => a.nexthop,
    }
}

fn ifindex_by_name(n: &str) -> Option<u32> {
    nix::net::if_::if_nametoindex(n).ok()
}
