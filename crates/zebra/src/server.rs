//! The thread that owns all state. It alone reads kernel events, changes
//! interfaces and runs the RIB; everything else talks to it through a queue.
//!
//! Two-way synchronization works like this. Configuration says how the system
//! should be, and [`Server::reconcile`] makes it so whenever something is
//! missing: an interface appears, or an IPv6 address was lost because the link
//! went down or moved to a VRF. But when somebody changes a configured setting
//! with other tools (`ip addr del`, `ip link set ... mtu`), the system wins and
//! the configuration follows.

mod evpn;
mod filter;
mod mpls;
mod flow;
mod handover;
mod maps;
mod mlag;
mod owned;
pub mod pbr;
mod ra;
mod restart;
mod rules;
mod show_if;
mod show_json;
mod show_more;
mod srv6;
mod statics;
mod tuning;
mod rewrite;
pub use mpls::load_module;
pub use srv6::SID_METRIC;

use crate::config::*;
use crate::dplane::{self, Batch, Done};
use crate::fpm::{self, Export, Tap};
use crate::inline::{self, Caps};
use crate::net::{self, *};
use crate::nl::{self, Msg, Msgs, NlError, NlSock};
use crate::rib::{self, Rib, RouteView, Topology};
use crate::table::{FastMap, PrefixTable};
use module_api::handover::{maybe_time, time, In, Out, Record};
use handover::times;
use owned::*;
use rib_api::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::os::fd::{AsFd, OwnedFd};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use sys::Wake;
use std::sync::mpsc::{channel, sync_channel, Receiver, Sender, SyncSender, TryRecvError};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How long to wait for an explanation (link down, parent deleted) before taking
/// the disappearance of an address or interface for the administrator's wish.
const GRACE: Duration = Duration::from_millis(200);
/// The kernel shuts an interface down before it deletes it, with those on top of it.
const ENDING: Duration = Duration::from_millis(500);
/// How long to leave the events of the kernel alone when they come one after the other. Who adds
/// many routes spends a third of the time on waking us up, if we wait for each.
const REST: Duration = Duration::from_millis(1);
/// First delay before trying a refused route again; doubles each time.
const RETRY: Duration = Duration::from_secs(1);
/// Batches handed to the kernel thread at a time. Few, so that routes that
/// change again while waiting are written only once.
const IN_FLIGHT: usize = 4;

#[derive(Clone, Debug, Default)]
pub struct Options {
    /// Read at start, written by `write`.
    pub config: Option<PathBuf>,
    /// Keep the routes of a previous run for this long, to be replaced one by one. Without,
    /// they go as soon as the rules of this one are complete.
    pub graceful: Duration,
    /// The configuration comes from somebody who also says when it is complete
    /// ([`Handle::loaded`]). No route is written before.
    pub wait: bool,
    /// Leave our routes in the kernel at exit.
    pub retain: bool,
    /// Another process does the work until it hands it over: [`Handle::adopt`].
    pub successor: bool,
    /// Called first by every thread.
    pub on_thread_start: ThreadStart,
}

#[derive(Clone)]
pub struct ThreadStart(pub Arc<dyn Fn() + Send + Sync>);

impl Default for ThreadStart {
    fn default() -> ThreadStart {
        ThreadStart(Arc::new(|| {}))
    }
}
impl std::fmt::Debug for ThreadStart {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ThreadStart")
    }
}

const NO_ADDRESS: &str = "no such address";

/// Why a command was not carried out.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum CmdError {
    /// Not a command of this crate.
    Unknown,
    Failed(String),
    /// There is nothing to take away.
    Absent(&'static str),
}

impl std::fmt::Display for CmdError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            CmdError::Unknown => f.write_str("unknown command"),
            CmdError::Failed(e) => f.write_str(e),
            CmdError::Absent(e) => f.write_str(e),
        }
    }
}
impl std::error::Error for CmdError {}
impl From<String> for CmdError {
    fn from(e: String) -> CmdError {
        CmdError::Failed(e)
    }
}
impl From<&str> for CmdError {
    fn from(e: &str) -> CmdError {
        CmdError::Failed(e.into())
    }
}

pub enum Reply {
    Text(Result<String, CmdError>),
    Routes(Vec<RouteView>),
}

enum Cmd {
    Connect(u64, Proto, EventSink),
    Disconnect(u64),
    Batch(Proto, RouteBatch),
    Subscribe(u64, Subscription),
    Track(u64, (u32, IpAddr, u32), bool),
    Flush(Proto, Option<u32>),
    Done(Done),
    Cli(String, Sender<Reply>),
    Configure(Option<Box<::filter::Filters>>, Vec<String>, Sender<Vec<Result<String, CmdError>>>),
    Labels(u64, LabelRequest),
    SetLabels(Proto, Vec<(u32, Option<LabelAction>)>),
    Set(Proto, Set),
    Hold(u64, Proto, Duration),
    Sweep(Proto),
    Sync(u64, u64),
    Renew(Proto, Duration),
    WillSweep(Proto, Option<Duration>),
    FlowsComplete(Proto),
    Loaded(bool, Option<Sender<()>>),
    Router(ra::Heard),
    MlagPeer(MlagPeer),
    MlagFiltered(String, Option<String>),
    Filters(Box<::filter::Filters>),
    Bfd(Option<Arc<dyn bfd_api::Bfd>>),
    BfdEvent(bfd_api::BfdEvent),
    Attach(u64, EventSink),
    Leave(handover::Leave),
    Resume,
    Release(Sender<()>),
    Adopt(In, Sender<(In, Result<Vec<ipc::Connection>, String>)>),
    Go(Sender<()>),
    /// `true`: another run follows at once, so everything stays as it is.
    Stop(bool),
}

enum LabelRequest {
    Allocate(u32),
    Reserve(u32, u32),
    Release(u32, u32),
}

/// Settings that belong to a protocol, see [`Owned`].
enum Set {
    Fec(Prefix, Option<Vec<FecLabel>>),
    Policy((u32, IpAddr), Option<NextHopGroup>),
    Protodown(u32, Option<()>),
    Flood((u32, IpAddr), Option<()>),
    Mac(evpn::HostKey, Option<RemoteMac>),
    EsVteps(Esi, Option<Vec<IpAddr>>),
    EsDf(Esi, Option<bool>),
    Sid(Ipv6Addr, Option<SidAction>),
    Flows(u32, Option<Vec<FlowRule>>),
    Advertise(u32, Option<()>),
    Mlag(Option<Box<MlagSetup>>),
}

#[derive(Default)]
struct Owners {
    fecs: Owned<Prefix, Vec<FecLabel>>,
    policies: Owned<(u32, IpAddr), NextHopGroup>,
    protodown: Owned<u32, ()>,
    flood: Owned<(u32, IpAddr), ()>,
    macs: Owned<evpn::HostKey, RemoteMac>,
    es_vteps: Owned<Esi, Vec<IpAddr>>,
    es_df: Owned<Esi, bool>,
    sids: Owned<Ipv6Addr, (Proto, SidAction)>,
    flows: Owned<u32, Vec<FlowRule>>,
    adv: Owned<u32, ()>,
    mlag: Owned<(), MlagSetup>,
}

/// What a protocol left behind for its next connection.
struct Hold {
    until: Instant,
    /// The next connection is there.
    resumed: bool,
}

/// Reaches the RIB thread from anywhere.
#[derive(Clone)]
pub struct Handle {
    tx: SyncSender<Cmd>,
    waker: Arc<Wake>,
    next_client: Arc<AtomicU64>,
    fronts: Arc<std::sync::Mutex<handover::Fronts>>,
}

/// Equal if they reach the same RIB.
impl PartialEq for Handle {
    fn eq(&self, o: &Handle) -> bool {
        Arc::ptr_eq(&self.waker, &o.waker)
    }
}

impl Handle {
    fn send(&self, c: Cmd) -> Result<(), RibClosed> {
        self.tx.send(c).map_err(|_| RibClosed)?;
        self.waker.wake();
        Ok(())
    }

    /// Connect a protocol. See [`EventSink`] for what the sink must not do.
    pub fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        let id = self.next_client.fetch_add(1, Ordering::Relaxed);
        self.send(Cmd::Connect(id, proto, sink))?;
        Ok(Box::new(Client { h: self.clone(), id, proto }))
    }

    /// The prefix lists and route maps that commands refer to.
    pub fn set_filters(&self, f: ::filter::Filters) {
        let _ = self.send(Cmd::Filters(Box::new(f)));
    }

    /// The service that watches gateways of static routes, or that it is gone.
    pub fn set_bfd(&self, b: Option<Arc<dyn bfd_api::Bfd>>) {
        let _ = self.send(Cmd::Bfd(b));
    }

    /// Execute one complete command; see [`Sections`] for multi-line configuration.
    pub fn command(&self, line: &str) -> Reply {
        let (tx, rx) = channel();
        let closed = || Reply::Text(Err(RibClosed.to_string().into()));
        if self.send(Cmd::Cli(line.into(), tx)).is_err() {
            return closed();
        }
        rx.recv().unwrap_or_else(|_| closed())
    }

    /// Execute configuration commands and apply them to the system all at once.
    /// The answers may contain warnings about settings the kernel refused.
    pub fn configure(&self, lines: Vec<String>) -> Vec<Result<String, CmdError>> {
        self.configure_with(None, lines)
    }

    /// The same together with changed prefix lists and route maps, so that no route passes
    /// by half of them.
    pub fn configure_with(&self, f: Option<::filter::Filters>, lines: Vec<String>) -> Vec<Result<String, CmdError>> {
        let n = lines.len();
        let (tx, rx) = channel();
        let r = self.send(Cmd::Configure(f.map(Box::new), lines, tx)).ok().and_then(|_| rx.recv().ok());
        r.unwrap_or_else(|| vec![Err(RibClosed.to_string().into()); n])
    }

    /// The configuration is complete; `all`: that of the protocols as well. Returns when
    /// the kernel has all rules, so that nothing is routed without them.
    pub fn loaded(&self, all: bool) {
        let (tx, rx) = channel();
        if self.send(Cmd::Loaded(all, Some(tx))).is_ok() {
            let _ = rx.recv();
        }
    }

    /// Like [`Handle::command`], for commands that answer with text.
    pub fn run(&self, line: &str) -> Result<String, String> {
        match self.command(line) {
            Reply::Text(t) => t.map_err(|e| e.to_string()),
            Reply::Routes(v) => {
                let mut b = vec![];
                crate::cli::write_routes(&mut b, v).map_err(|e| e.to_string())?;
                String::from_utf8(b).map_err(|e| e.to_string())
            }
        }
    }
}

impl RibService for Handle {
    fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        Handle::connect(self, proto, sink)
    }
    fn served(&self, by: ipc::Front) -> Vec<ipc::Connection> {
        self.serve(by)
    }
    fn attach(&self, id: u64, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        self.send(Cmd::Attach(id, sink))?;
        Ok(Box::new(Client { h: self.clone(), id, proto }))
    }
}

struct Client {
    h: Handle,
    id: u64,
    proto: Proto,
}

impl RibClient for Client {
    fn number(&self) -> Option<u64> {
        Some(self.id)
    }
    fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
        self.h.send(Cmd::Batch(self.proto, b))
    }
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed> {
        self.h.send(Cmd::Subscribe(self.id, s))
    }
    fn track_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.h.send(Cmd::Track(self.id, (vrf.0, a, 0), true))
    }
    fn untrack_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.h.send(Cmd::Track(self.id, (vrf.0, a, 0), false))
    }
    fn flush(&self, vrf: Option<VrfId>) -> Result<(), RibClosed> {
        self.h.send(Cmd::Flush(self.proto, vrf.map(|v| v.0)))
    }
    fn allocate_labels(&self, size: u32) -> Result<(), RibClosed> {
        self.h.send(Cmd::Labels(self.id, LabelRequest::Allocate(size)))
    }
    fn reserve_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.h.send(Cmd::Labels(self.id, LabelRequest::Reserve(start, size)))
    }
    fn release_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.h.send(Cmd::Labels(self.id, LabelRequest::Release(start, size)))
    }
    fn set_labels(&self, l: Vec<(u32, Option<LabelAction>)>) -> Result<(), RibClosed> {
        self.h.send(Cmd::SetLabels(self.proto, l))
    }
    fn set_fec(&self, p: Prefix, l: Vec<FecLabel>) -> Result<(), RibClosed> {
        self.set(Set::Fec(p, (!l.is_empty()).then_some(l)))
    }
    fn set_policy(&self, color: u32, end: IpAddr, path: Option<NextHopGroup>) -> Result<(), RibClosed> {
        self.set(Set::Policy((color, end), path))
    }
    fn track_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.h.send(Cmd::Track(self.id, (vrf.0, a, color), true))
    }
    fn untrack_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.h.send(Cmd::Track(self.id, (vrf.0, a, color), false))
    }
    fn hold_routes(&self, time: Duration) -> Result<(), RibClosed> {
        self.h.send(Cmd::Hold(self.id, self.proto, time))
    }
    fn sync(&self, n: u64) -> Result<(), RibClosed> {
        self.h.send(Cmd::Sync(self.id, n))
    }
    fn renew(&self, limit: Duration) -> Result<(), RibClosed> {
        self.h.send(Cmd::Renew(self.proto, limit))
    }
    fn sweep(&self) -> Result<(), RibClosed> {
        self.h.send(Cmd::Sweep(self.proto))
    }
    fn will_sweep(&self, limit: Option<Duration>) -> Result<(), RibClosed> {
        self.h.send(Cmd::WillSweep(self.proto, limit))
    }
    fn flows_complete(&self) -> Result<(), RibClosed> {
        self.h.send(Cmd::FlowsComplete(self.proto))
    }
    fn set_protodown(&self, ifindex: u32, down: bool) -> Result<(), RibClosed> {
        self.set(Set::Protodown(ifindex, down.then_some(())))
    }
    fn set_flood(&self, vni: u32, vtep: IpAddr, on: bool) -> Result<(), RibClosed> {
        self.set(Set::Flood((vni, vtep), on.then_some(())))
    }
    fn set_remote_mac(&self, vni: u32, mac: Mac, ip: Option<IpAddr>, r: Option<RemoteMac>) -> Result<(), RibClosed> {
        self.set(Set::Mac((vni, mac, ip), r))
    }
    fn set_es_vteps(&self, esi: Esi, v: Vec<IpAddr>) -> Result<(), RibClosed> {
        self.set(Set::EsVteps(esi, (!v.is_empty()).then_some(v)))
    }
    fn set_es_df(&self, esi: Esi, df: bool) -> Result<(), RibClosed> {
        self.set(Set::EsDf(esi, Some(df)))
    }
    fn set_sid(&self, sid: Ipv6Addr, a: Option<SidAction>) -> Result<(), RibClosed> {
        self.set(Set::Sid(sid, a))
    }
    fn set_flows(&self, vrf: VrfId, rules: Vec<FlowRule>) -> Result<(), RibClosed> {
        self.set(Set::Flows(vrf.0, (!rules.is_empty()).then_some(rules)))
    }
    fn set_advertise(&self, ifindex: u32, on: bool) -> Result<(), RibClosed> {
        self.set(Set::Advertise(ifindex, on.then_some(())))
    }
    fn set_mlag(&self, s: Option<MlagSetup>) -> Result<(), RibClosed> {
        self.set(Set::Mlag(s.map(Box::new)))
    }
    fn mlag_peer(&self, p: MlagPeer) -> Result<(), RibClosed> {
        self.h.send(Cmd::MlagPeer(p))
    }
}
impl Client {
    fn set(&self, s: Set) -> Result<(), RibClosed> {
        self.h.send(Cmd::Set(self.proto, s))
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.h.send(Cmd::Disconnect(self.id));
    }
}

/// The running service. Works in the network namespace of the thread that
/// starts it. Stops when dropped.
pub struct Zebra {
    handle: Handle,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl Zebra {
    pub fn start(opt: Options) -> io::Result<Zebra> {
        let (tx, rx) = sync_channel(256);
        let waker = Arc::new(Wake::new()?);
        let handle = Handle { tx, waker: waker.clone(), next_client: Arc::new(AtomicU64::new(1)), fronts: Arc::default() };
        let (ready_tx, ready) = channel();
        let h = handle.clone();
        let thread = std::thread::Builder::new().name("rib".into()).spawn(move || {
            (opt.on_thread_start.0)();
            match Server::new(opt, h, rx, waker) {
                Ok(mut s) => {
                    let _ = ready_tx.send(Ok(()));
                    s.run();
                }
                Err(e) => drop(ready_tx.send(Err(e))),
            }
        })?;
        ready.recv().unwrap_or_else(|_| Err(io::Error::other("the RIB thread died")))?;
        Ok(Zebra { handle, thread: Some(thread) })
    }

    pub fn handle(&self) -> Handle {
        self.handle.clone()
    }
}

impl Zebra {
    /// End, but leave everything as it is for the next run, which follows at once.
    pub fn restart(self) {
        let _ = self.handle.send(Cmd::Stop(true));
    }
}

impl Drop for Zebra {
    fn drop(&mut self) {
        let _ = self.handle.send(Cmd::Stop(false));
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

struct ClientState {
    proto: Proto,
    sink: EventSink,
    sub: Subscription,
    tracked: HashSet<(u32, IpAddr, u32)>,
    since: Instant,
    /// Routes announced or withdrawn.
    changes: u64,
}

/// The settings of a link that can also be configured.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, PartialEq, Serialize, Deserialize)]
struct Seen {
    up: bool,
    mtu: u32,
    mac: Vec<u8>,
    alias: String,
    master: u32,
}

/// What we remember about a configured interface.
// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct IfState {
    seen: Option<Seen>,
    /// Configured addresses that were on the interface.
    applied: BTreeSet<Cidr>,
    /// Those that have disappeared, and when.
    #[serde(skip)]
    missing: Vec<(Cidr, Instant)>,
    #[serde(with = "maybe_time")]
    last_down: Option<Instant>,
    /// Shut down on the system, which may be the beginning of its end.
    #[serde(skip)]
    lowered: Option<Instant>,
    #[serde(skip)]
    gone: Option<Instant>,
    /// Changes the kernel refused. Not tried again until something changes.
    failed: BTreeMap<String, String>,
    /// Something has changed: forget the refusals at the next opportunity.
    again: bool,
    /// Kernel switches as last set, with the ifindex.
    switches: HashMap<String, (u32, bool)>,
}

/// How often an interface has come up or gone down since we have watched it, and when it last did.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
struct Flaps {
    ups: u32,
    downs: u32,
    /// Seconds since 1970; 0: never.
    last_up: u64,
    last_down: u64,
}

impl Flaps {
    fn count(&mut self, up: bool) {
        let (n, last) = if up { (&mut self.ups, &mut self.last_up) } else { (&mut self.downs, &mut self.last_down) };
        *n = n.saturating_add(1);
        *last = std::time::UNIX_EPOCH.elapsed().unwrap_or_default().as_secs();
    }
}

struct Server {
    opt: Options,
    rx: Receiver<Cmd>,
    waker: Arc<Wake>,
    mon: NlSock,
    /// When the kernel had last something to say, and until when we do not listen.
    heard: Option<Instant>,
    rest: Option<Instant>,
    ctl: NlSock,
    dp_pid: u32,
    /// The socket of the thread, for another process.
    dp_fd: OwnedFd,
    dp_tx: Option<Sender<Batch>>,
    dp_thread: Option<std::thread::JoinHandle<()>>,
    in_flight: usize,
    /// Batches, and the changes in them; refused ones.
    written: (u64, u64, u64),

    net: Net,
    net_dirty: bool,
    conf: Config,
    ifs: HashMap<String, IfState>,
    vrf_gone: HashMap<String, Instant>,
    speeds: HashMap<u32, Option<u32>>,
    flaps: HashMap<u32, Flaps>,

    rib: Rib,
    connected: HashSet<(u32, Prefix, u32)>,
    statics: statics::Statics,
    /// Prefix lists and route maps.
    routing: ::filter::Filters,
    /// Routes of others by (VRF, prefix, metric), with their protocol number.
    foreign: HashMap<(u32, Prefix, u32), u8>,
    /// Next hop objects of others.
    foreign_nh: HashMap<u32, KNexthop>,
    /// Our routes that somebody touched.
    touched: Vec<(u32, Prefix)>,

    clients: BTreeMap<u64, ClientState>,
    /// What those have to hear who have been taken over and are not served yet.
    early: HashMap<u64, Receiver<RibEvent>>,
    /// We are a successor, and it is not our turn yet.
    waiting: bool,
    leave: Option<handover::Leave>,
    /// It is time to end; see [`Cmd::Stop`].
    stopping: Option<bool>,
    own: Owners,
    pool: LabelPool,
    /// Interfaces that are shut down only because a protocol wants it.
    /// With their IPv6 addresses, which the kernel deletes then.
    held_down: BTreeMap<u32, Vec<Addr>>,
    /// Members of bonds that are to be down.
    held_members: BTreeSet<u32>,
    mlag: mlag::Mlag,
    /// Static label switched paths as last set.
    lsps: BTreeMap<u32, Vec<NextHop>>,
    /// The kernel accepts labels below this.
    label_room: u32,
    holds: BTreeMap<Proto, Hold>,
    evpn: evpn::Evpn,
    srv6: srv6::Srv6,
    tuning: tuning::Tuning,
    pbr: pbr::Pbr,
    ra: ra::Ra,
    /// The kernel has no MPLS, and that has been reported.
    no_mpls: bool,
    tap: Tap,
    export: Option<Export>,
    handle: Handle,
    /// Packet filters have to be written again.
    filters_dirty: bool,
    filters: filter::Filters,
    sent_ifs: BTreeMap<u32, InterfaceInfo>,
    sent_vrfs: BTreeMap<u32, VrfInfo>,

    resync_at: Option<Instant>,
    foreign_audit_at: Option<Instant>,
    retry_at: Option<Instant>,
    retry_delay: Duration,
    /// When to remove what is left of the previous run.
    sweep_at: Option<Instant>,
    /// Decides about that.
    restart: Option<restart::Restart>,
    rules: rules::Rules,
    old_range: u32,
    since_trim: usize,
    /// What the kernel can do. What of that is used is in the RIB.
    kernel: Caps,
    /// Next hop objects of ours have to go, once no route needs them any more.
    objects_left: bool,
}

/// Our bit among the reasons to keep an interface down, as in FRR.
const PROTODOWN_BIT: u8 = 7;

fn now() -> Instant {
    Instant::now()
}

impl Server {
    fn new(opt: Options, handle: Handle, rx: Receiver<Cmd>, waker: Arc<Wake>) -> io::Result<Server> {
        let groups = [
            nl::RTNLGRP_LINK, nl::RTNLGRP_IPV4_IFADDR, nl::RTNLGRP_IPV6_IFADDR,
            nl::RTNLGRP_IPV4_ROUTE, nl::RTNLGRP_IPV6_ROUTE, nl::RTNLGRP_NEXTHOP,
        ];
        let successor = opt.successor;
        let dp = NlSock::open(&[], 4 << 20)?;
        let mut ctl = NlSock::open(&[], 1 << 20)?;
        ctl.ext_ack();
        // Listen first, then dump, so that no change is missed. A successor gets these two.
        let mon = NlSock::open(if successor { &[] } else { &groups }, 32 << 20)?;
        mon.ignore_routes_of(dp.pid)?;

        let caps = if successor { Caps::default() } else { Caps::find(&mut ctl) };
        let old = if caps.objects { dump_nexthops(&mut ctl)? } else { vec![] };
        if !caps.objects && !successor {
            crate::log!("the kernel has no next hop objects; routes are written with their next hops");
        }
        let used = |r| old.iter().any(|n| n.proto == rib::RTPROT_ZEBRA && rib::id_range(n.id) == Some(r));
        let range = if used(0) { 1 } else { 0 };

        let start = opt.on_thread_start.clone();
        let h3 = handle.clone();
        let filters = filter::Filters::new(&filter::TABLES, start.clone(), Some(Box::new(move |_, _| {
            let _ = h3.waker.wake();
        })));
        let h3 = handle.clone();
        let mlag = mlag::Mlag::new(filter::Filters::new(&[mlag::TABLE], start, Some(Box::new(move |text, error| {
            let _ = h3.send(Cmd::MlagFiltered(text, error));
        }))));
        let tap = Tap::default();
        ctl.tap = Some(tap.clone());
        let mut s = Server {
            opt, rx, waker, mon, heard: None, rest: None, ctl, dp_pid: dp.pid, dp_fd: dp.as_fd().try_clone_to_owned()?,
            dp_tx: None, dp_thread: None, in_flight: 0, written: (0, 0, 0),
            net: Net::default(), net_dirty: true, conf: Config::default(), ifs: HashMap::new(), vrf_gone: HashMap::new(), speeds: HashMap::new(), flaps: HashMap::new(),
            rib: Rib::new(range), connected: HashSet::new(), statics: Default::default(), routing: Default::default(),
            foreign: HashMap::new(), foreign_nh: HashMap::new(), touched: vec![],
            clients: BTreeMap::new(), early: HashMap::new(), waiting: successor, leave: None, stopping: None, own: Owners::default(), pool: LabelPool::default(), held_down: BTreeMap::new(), held_members: BTreeSet::new(), mlag, lsps: BTreeMap::new(), label_room: 0, holds: BTreeMap::new(), evpn: Default::default(), srv6: Default::default(), tuning: Default::default(), pbr: Default::default(), ra: Default::default(), no_mpls: false, handle, tap, export: None, filters_dirty: false, filters, sent_ifs: BTreeMap::new(), sent_vrfs: BTreeMap::new(),
            resync_at: None, foreign_audit_at: None, retry_at: None, retry_delay: RETRY, sweep_at: None, restart: None, rules: Default::default(),
            old_range: 1 - range, since_trim: 0, kernel: caps, objects_left: false,
        };
        s.rib.set_caps(caps);
        if successor {
            // For VRFs that the configuration mentions.
            s.net.links = dump_links(&mut s.ctl)?;
            return Ok(s);
        }
        s.start_dplane(dp)?;
        // After a restart of this process alone the network is as it was.
        if s.opt.graceful.is_zero() {
            s.delay_segments();
        }
        s.rib.add_vrf(0, libc::RT_TABLE_MAIN as u32);
        s.rib.add_vrf(rib::MULTICAST, 0);
        s.net.links = dump_links(&mut s.ctl)?;
        s.net.addrs = dump_addrs(&mut s.ctl)?;
        s.begin_restart();
        for n in old {
            s.on_nexthop(n, false);
        }
        s.sync_net();
        s.dump_foreign()?;
        s.load_config()?;
        if !s.opt.wait {
            s.loaded(true, None);
        }
        Ok(s)
    }

    fn start_dplane(&mut self, s: NlSock) -> io::Result<()> {
        (self.dp_pid, self.dp_fd) = (s.pid, s.as_fd().try_clone_to_owned()?);
        let (tx, rx) = channel();
        let (h, t, start) = (self.handle.clone(), self.tap.clone(), self.opt.on_thread_start.clone());
        t.set_inline(!self.rib.caps().objects);
        self.dp_thread = Some(std::thread::Builder::new().name("dplane".into()).spawn(move || {
            (start.0)();
            dplane::run(s, rx, &t, |d| {
                let _ = h.send(Cmd::Done(d));
            })
        })?);
        self.dp_tx = Some(tx);
        Ok(())
    }

    fn load_config(&mut self) -> io::Result<()> {
        let Some(path) = self.opt.config.clone() else { return Ok(()) };
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                crate::log!("{} does not exist; starting without configuration", path.display());
                return Ok(());
            }
            Err(e) => return Err(io::Error::new(e.kind(), format!("{}: {e}", path.display()))),
        };
        let mut sections = Sections::default();
        for (n, line) in text.lines().enumerate() {
            if let Some(c) = sections.command(line) {
                if let Err(e) = self.configure(&c) {
                    crate::log!("{} line {}: {e}", path.display(), n + 1);
                }
            }
        }
        self.settle_net();
        Ok(())
    }

    // ---- main loop ----

    fn run(&mut self) {
        if self.waiting && !self.wait_for_go() {
            return;
        }
        let mut more = true;
        loop {
            let busy = more || self.net_dirty || self.stopping.is_some();
            let mut wait = if busy { Some(Duration::ZERO) } else { self.timeout() };
            let mut fds = [sys::watch(&*self.waker, false), sys::watch(&self.mon.raw(), false)];
            let mut n = fds.len();
            if let Some(t) = self.rest.map(|t| t.saturating_duration_since(now())).filter(|t| !busy && !t.is_zero()) {
                wait = Some(wait.map_or(t, |w| w.min(t)));
                n = 1;
            }
            sys::poll(&mut fds[..n], wait);
            // A command comes after everything that has happened before.
            if fds[1].revents != 0 || self.net_dirty || n == 1 && fds[0].revents != 0 {
                self.settle_net();
            }
            if fds[0].revents != 0 {
                self.waker.clear();
                more = true;
            }
            if more {
                more = false;
                for n in 0..64 {
                    match self.rx.try_recv() {
                        Ok(c) => self.handle(c),
                        Err(TryRecvError::Empty) => break,
                        Err(TryRecvError::Disconnected) => self.stopping = Some(false),
                    }
                    more = n == 63;
                    if self.stopping.is_some() {
                        break;
                    }
                }
            }
            if let Some(keep) = self.stopping {
                return self.stop(keep);
            }
            more |= self.settle();
            if self.leave.is_some() && !self.try_leave() {
                return;
            }
        }
    }

    /// Do what follows from everything that has come. True: again at once.
    fn settle(&mut self) -> bool {
        self.timers();
        self.settle_rib();
        self.settle_pbr();
        // With the marks and tables that they refer to.
        if self.filters_dirty && self.rules.loaded.is_some() && !self.pbr.unfinished && !self.net_dirty && !self.rules.locked() && !self.is_leaving() {
            self.filters_dirty = false;
            self.rules.asked = true;
            let t = self.evpn_filters() + &self.flow_filters() + &self.pbr_filters();
            self.filters.set(t);
        }
        let more = self.finish_pbr();
        self.mlag_flush();
        let locked = self.rules.locked();
        self.feed();
        // It is the turn of the filters again.
        more || locked && !self.rules.locked()
    }

    fn timeout(&self) -> Option<Duration> {
        let t = now();
        let soon = self.ifs.values().any(|i| !i.missing.is_empty() || i.gone.is_some() || i.lowered.is_some()) || !self.vrf_gone.is_empty();
        let hold = self.holds.values().map(|h| h.until).min();
        let leave = self.leave.as_ref().map(|l| l.end);
        [self.resync_at, self.foreign_audit_at, self.retry_at, self.sweep_at, self.statics.bfd.next(), self.evpn_next(), self.mlag.next(), self.tuning.next(), self.rib.next_death(), self.rules_next(), hold, leave, soon.then(|| t + GRACE / 2)]
            .into_iter()
            .flatten()
            .min()
            // Rounded up, or the last millisecond would be spent spinning.
            .map(|d| d.saturating_duration_since(t) + Duration::from_millis(1))
    }

    fn settle_rib(&mut self) {
        if self.statics.import {
            self.sync_imports();
        }
        self.rib.settle();
        // After settling: routes that went away with their next hop are not our problem.
        for (vrf, p) in std::mem::take(&mut self.touched) {
            self.rib.reassert(vrf, p);
        }
        for s in std::mem::take(&mut self.rib.nh_events) {
            self.debug("nht", || format!("{} {}, metric {}", s.addr, if s.reachable { "reachable" } else { "unreachable" }, s.metric));
            let told: Vec<(u64, Proto)> = self.clients.iter().filter(|c| c.1.tracked.contains(&(s.vrf.0, s.addr, s.color))).map(|c| (*c.0, c.1.proto)).collect();
            for (id, proto) in told {
                let s = self.mapped_status(proto, &s);
                self.clients.get_mut(&id).into_iter().for_each(|c| (c.sink)(RibEvent::NextHop(s.clone())));
            }
        }
        for (color, endpoint, up) in std::mem::take(&mut self.rib.policy_events) {
            self.tell(Proto::SrTe, RibEvent::Policy { color, endpoint, up });
        }
        let routes = self.rib.take_redistributed();
        if !routes.is_empty() {
            for c in self.clients.values_mut() {
                send_redistributed(c, &routes);
            }
        }
        let keys = self.rib.take_there();
        if !keys.is_empty() {
            self.report_fib(&Done { keys, errors: vec![], lost: false });
        }
    }

    fn feed(&mut self) {
        // Let the kernel come to rest before comparing with it.
        if self.resync_at.is_some_and(|t| t <= now()) {
            return;
        }
        let open = self.rules_first();
        let other_way = self.uses_objects() != self.rib.caps().objects && !self.objects_left;
        while self.in_flight < IN_FLIGHT {
            let b = match () {
                _ if self.is_leaving() => self.rib.next_sealed(),
                // What has been made up for the present way goes first.
                _ if other_way => self.rib.next_batch_in([]),
                _ if open => self.rib.next_batch(),
                _ => self.rib.next_batch_in(self.pbr_vrfs()),
            };
            let Some(b) = b else { break };
            if self.dp_tx.as_ref().is_some_and(|tx| tx.send(b).is_ok()) {
                self.in_flight += 1;
            }
        }
        if other_way && self.in_flight == 0 {
            self.change_way();
            return self.feed();
        }
        if self.objects_left && self.in_flight == 0 && self.rib.is_idle() {
            self.objects_left = false;
            self.sweep_own_nexthops();
        }
        if self.in_flight == 0 && self.since_trim > 100_000 && self.rib.is_idle() {
            self.since_trim = 0;
            sys::trim_heap();
        }
    }

    fn timers(&mut self) {
        let t = now();
        let due = |d: Option<Instant>| d.is_some_and(|d| d <= t);
        if self.ifs.values().any(|i| !i.missing.is_empty() || i.gone.is_some() || i.lowered.is_some()) || !self.vrf_gone.is_empty() {
            self.net_dirty = true;
            self.settle_net();
        }
        let over: Vec<Proto> = self.holds.iter().filter(|(_, h)| h.until <= t).map(|(p, _)| *p).collect();
        over.into_iter().for_each(|p| self.end_hold(p));
        self.bfd_timer(t);
        self.evpn_timers(t);
        self.mlag_timers(t);
        self.tuning_timer(t);
        if due(self.foreign_audit_at) {
            self.foreign_audit_at = None;
            self.audit_foreign();
        }
        self.rules_timer();
        self.restart_timer();
        let t = now();
        let due = |d: Option<Instant>| d.is_some_and(|d| d <= t);
        if due(self.sweep_at) && !due(self.resync_at) {
            self.sweep_at = None;
            if !self.opt.graceful.is_zero() {
                // It was BGP's turn to say that they are complete.
                self.flows_complete();
            }
            self.filters.release(&filter::EVPN);
            self.filters_dirty = true;
            self.sweep_kernel();
        }
        if due(self.resync_at) && self.in_flight == 0 {
            self.resync_at = None;
            if let Err(e) = self.resync() {
                crate::log!("synchronizing with the kernel: {e}");
                self.resync_at = Some(t + Duration::from_secs(1));
            }
        }
        if due(self.retry_at) {
            self.retry_at = None;
            self.rib.retry();
        } else if self.retry_at.is_none() && self.rib.has_failures() {
            self.retry_at = Some(t + self.retry_delay);
            self.retry_delay = (self.retry_delay * 2).min(Duration::from_secs(60));
        } else if self.retry_at.is_none() && self.in_flight == 0 {
            self.retry_delay = RETRY;
        }
    }

    /// Are routes to refer to next hop objects?
    fn uses_objects(&self) -> bool {
        self.kernel.objects && !self.conf.no_objects && !self.conf.proto_objects
    }

    /// Write all routes once more, with next hop objects if they had none, or without.
    fn change_way(&mut self) {
        let on = self.uses_objects();
        let mut have = vec![];
        let r = dump_routes(&mut self.ctl, 0, |r| {
            if r.prefix.is_ipv6() && inline::is_ours(&r) && (!on || r.metric != rib::KERNEL_METRIC) {
                have.push(r);
            }
        });
        if !matches!(r, Ok(true)) {
            self.resync_at = Some(now());
        }
        self.rib.use_objects(on, &have);
        self.tap.set_inline(!on);
        self.objects_left = !on;
        if !on {
            // As in `dump_foreign`.
            self.sweep_sources(false);
        }
        crate::log!("{}", if on { "routes refer to next hop objects of the kernel" } else { "routes are written with their next hops, without next hop objects" });
    }

    /// Delete the next hop objects that routes had, except those of bridges.
    fn sweep_own_nexthops(&mut self) {
        let ours = self.rib.route_nexthops();
        match dump_nexthops(&mut self.ctl) {
            Ok(all) => self.delete_nexthops(&all, |n| ours.contains(&n.id)),
            Err(e) => crate::log!("reading next hop objects: {e}"),
        }
    }

    /// Remove what a previous run has left.
    fn sweep_kernel(&mut self) {
        if !self.rib.caps().objects {
            // Comparing the routes finds the old ones, but only in the tables that we use.
            let used: HashSet<u32> = self.net.links.values().filter(|l| l.is_vrf()).map(|l| l.table).chain([libc::RT_TABLE_MAIN as u32])
                .chain(self.rib.extra_tables()).chain(self.rules.old_tables()).collect();
            inline::sweep(&mut self.ctl, |t| !used.contains(&t));
        }
        self.sweep_nexthops();
        self.sweep_labels(false);
        self.sweep_evpn(false);
        self.sweep_sources(false);
        self.sweep_srv6(false);
        self.sweep_rules(false);
        self.resync_at = Some(now());
    }

    /// `keep`: another run follows at once.
    fn stop(&mut self, keep: bool) {
        self.dp_tx = None;
        if let Some(t) = self.dp_thread.take() {
            self.wait_for(t);
        }
        self.stop_ra(!keep);
        for (_, mut c) in std::mem::take(&mut self.clients) {
            (c.sink)(RibEvent::Closed);
        }
        if !keep && !self.opt.retain {
            self.rules = Default::default();
            if !self.rib.caps().objects {
                inline::sweep(&mut self.ctl, |_| true);
            }
            self.sweep_nexthops();
            self.old_range = 1 - self.old_range;
            self.sweep_nexthops();
            self.sweep_labels(true);
            self.sweep_evpn(true);
            self.sweep_sources(true);
            self.sweep_srv6(true);
            self.sweep_rules(true);
            self.filters.stop();
            self.mlag_stop();
            // Only what comes from the configuration, see `RibClient::set_protodown`.
            for i in self.own.protodown.purge(|o| o.0 == Proto::Static) {
                self.apply_protodown(i);
            }
        }
    }

    /// Wait for a thread that may in turn be waiting for room in our queue.
    fn wait_for(&mut self, t: std::thread::JoinHandle<()>) {
        while !t.is_finished() {
            let _ = self.rx.recv_timeout(Duration::from_millis(5));
        }
        let _ = t.join();
    }

    /// Delete the next hop objects of the previous run, and so its routes.
    fn sweep_nexthops(&mut self) {
        if !self.kernel.objects {
            return;
        }
        let Ok(all) = dump_nexthops(&mut self.ctl) else { return };
        let (needed, range) = (self.rules.needed_nexthops(&all), self.old_range);
        self.delete_nexthops(&all, |n| rib::id_range(n.id) == Some(range) && !needed.contains(&n.id));
    }

    fn delete_nexthops(&mut self, all: &[KNexthop], doomed: impl Fn(&KNexthop) -> bool) {
        // Groups first; that is what routes refer to.
        let (g, s): (Vec<_>, Vec<_>) = all.iter().filter(|n| n.proto == rib::RTPROT_ZEBRA && doomed(n)).partition(|n| !n.group.is_empty());
        for n in g.into_iter().chain(s) {
            let r = self.ctl.request(nl::RTM_DELNEXTHOP, 0, &nl::nhmsg(0, 0, 0), |m| m.u32(nl::NHA_ID, n.id));
            if let Err(e) = r.map_err(|e| e.errno).or_else(|e| if e == libc::ENOENT { Ok(()) } else { Err(e) }) {
                crate::log!("deleting next hop {}: {}", n.id, io::Error::from_raw_os_error(e));
            }
        }
    }

    // ---- clients ----

    fn handle(&mut self, c: Cmd) {
        match c {
            Cmd::Batch(proto, mut b) => {
                self.since_trim += b.len();
                if let Some(c) = self.clients.values_mut().find(|c| c.proto == proto) {
                    c.changes += b.len() as u64;
                }
                if let Some(t) = b.vrf.as_table() {
                    b.vrf = VrfId(self.vrf_of_table(t).unwrap_or(b.vrf.0));
                    if b.vrf.as_table().is_some() && !self.rib.has_vrf(b.vrf.0) {
                        self.rib.add_vrf(b.vrf.0, t);
                    }
                }
                self.debug("rib", || format!("{} changes by {} in VRF {}", b.len(), proto.name(), b.vrf.0));
                // Unknown VRF: it was deleted; the client hears of it separately.
                self.rib.apply(proto, &b);
            }
            Cmd::Done(d) => {
                self.in_flight -= 1;
                self.written = (self.written.0 + 1, self.written.1 + d.keys.len() as u64, self.written.2 + d.errors.len() as u64);
                self.debug("kernel", || format!("{} changes written, {} refused", d.keys.len(), d.errors.len()));
                self.rib.done(&d);
                if !self.pbr.sequence_marks.is_empty() {
                    // Whether a rule has a way decides about the filters.
                    self.filters_dirty |= d.keys.iter().any(|k| matches!(k, dplane::Key::Route { vrf, .. } if *vrf & rib::INTERNAL != 0));
                }
                if d.lost {
                    self.resync_at = Some(now());
                }
                self.report_fib(&d);
                self.report_labels();
            }
            Cmd::Connect(id, proto, sink) => {
                let c = ClientState { proto, sink, sub: Subscription::default(), tracked: HashSet::new(), since: now(), changes: 0 };
                self.clients.insert(id, c);
                if self.holds.get(&proto).is_some_and(|h| !h.resumed) {
                    self.purge(proto, false);
                    self.rib.new_generation(proto);
                    self.holds.get_mut(&proto).expect("just seen").resumed = true;
                }
            }
            Cmd::Disconnect(id) => {
                if let Some(c) = self.clients.remove(&id) {
                    for (vrf, a, color) in c.tracked {
                        self.rib.untrack(vrf, a, color);
                    }
                    let held = self.holds.get(&c.proto).is_some_and(|h| !h.resumed);
                    if !held && !self.clients.values().any(|o| o.proto == c.proto) {
                        self.holds.remove(&c.proto);
                        self.purge(c.proto, true);
                        self.restart_done(c.proto);
                    }
                    self.update_redistribution();
                }
            }
            Cmd::Subscribe(id, sub) => self.subscribe(id, sub),
            Cmd::Track(id, k, on) => {
                let Some(c) = self.clients.get_mut(&id) else { return };
                if on && c.tracked.insert(k) {
                    self.rib.track(k.0, k.1, k.2);
                } else if !on && c.tracked.remove(&k) {
                    self.rib.untrack(k.0, k.1, k.2);
                }
            }
            Cmd::Flush(proto, vrf) => {
                self.rib.flush(vrf, proto);
                self.since_trim = usize::MAX / 2;
            }
            Cmd::Labels(id, r) => {
                let Some(c) = self.clients.get_mut(&id) else { return };
                let who = (c.proto, self.rib.generation(c.proto));
                let (start, size) = match r {
                    LabelRequest::Allocate(n) => self.pool.allocate(who, n).map_or((0, 0), |s| (s, n)),
                    LabelRequest::Reserve(s, n) => (s, if self.pool.reserve(who, s, n) { n } else { 0 }),
                    LabelRequest::Release(s, n) => return self.pool.release(c.proto, s, n),
                };
                (c.sink)(RibEvent::Labels { start, size });
            }
            Cmd::Router(r) => self.on_router(r),
            Cmd::MlagPeer(p) => self.mlag_peer(p),
            Cmd::MlagFiltered(text, error) => self.mlag_filtered(text, error),
            Cmd::Filters(f) => self.set_routing_filters(*f),
            Cmd::Bfd(b) => self.set_bfd(b),
            Cmd::BfdEvent(e) => self.on_bfd(e),
            Cmd::SetLabels(proto, l) => self.set_labels(proto, l),
            Cmd::Set(proto, s) => self.set(proto, s),
            Cmd::Hold(id, proto, time) => {
                // If another client goes on, nothing depends on this one.
                if !self.clients.iter().any(|(i, c)| *i != id && c.proto == proto) {
                    self.holds.insert(proto, Hold { until: now() + time, resumed: false });
                }
            }
            Cmd::Sync(id, n) => {
                self.settle_rib();
                if let Some(c) = self.clients.get_mut(&id) {
                    (c.sink)(RibEvent::Synced(n));
                }
            }
            Cmd::Renew(proto, limit) => {
                self.purge(proto, false);
                self.rib.new_generation(proto);
                self.holds.insert(proto, Hold { until: now() + limit, resumed: true });
            }
            Cmd::WillSweep(proto, limit) => {
                if proto == Proto::Bgp {
                    self.limit_old_flows(limit);
                }
                self.will_sweep(proto, limit);
            }
            Cmd::FlowsComplete(proto) => if proto == Proto::Bgp {
                self.flows_complete();
            },
            Cmd::Loaded(all, tell) => self.loaded(all, tell),
            Cmd::Sweep(proto) => {
                self.restart_done(proto);
                if self.holds.get(&proto).is_some_and(|h| h.resumed) {
                    self.end_hold(proto);
                }
            }
            Cmd::Configure(filters, lines, tx) => {
                // What has been changed on the system before comes before this.
                self.settle_net();
                let old = self.failures();
                let filters = filters.and_then(|f| self.delay_filters(*f));
                if let Some(f) = filters {
                    self.routing = f;
                    self.statics.import = true;
                    self.net_dirty = true;
                    self.tuning.report |= !self.conf.nht_maps.is_empty();
                }
                let mut r: Vec<_> = lines.iter().map(|l| self.configure(l).map(|_| String::new())).collect();
                // This passes routes through the maps, once everything is there.
                self.settle_net();
                let warnings = self.new_failures(&old);
                if let Some(Ok(t)) = r.iter_mut().rev().find(|r| r.is_ok()) {
                    *t = warnings;
                }
                let _ = tx.send(r);
            }
            Cmd::Cli(line, tx) => {
                // The same.
                self.settle_net();
                let r = self.command(&line);
                let _ = tx.send(r);
            }
            Cmd::Attach(id, sink) => self.attach(id, sink),
            Cmd::Leave(l) => self.leave = Some(l),
            Cmd::Resume => {
                self.leave = None;
                self.resume_ra();
            }
            Cmd::Adopt(from, tell) => drop(tell.send((from, Err("it does not wait for that".into())))),
            Cmd::Go(tell) | Cmd::Release(tell) => drop(tell.send(())),
            Cmd::Stop(keep) => self.stopping = Some(keep),
        }
    }

    fn tell(&mut self, proto: Proto, e: RibEvent) {
        self.clients.values_mut().filter(|c| c.proto == proto).for_each(|c| (c.sink)(e.clone()));
    }

    fn set(&mut self, proto: Proto, s: Set) {
        let who = (proto, self.rib.generation(proto));
        match s {
            // Without support in the kernel, routes with labels would fail, while
            // those without still lead to the neighbor.
            Set::Fec(p, l) => if l.is_some() && !self.mpls_ready() {
            } else if self.own.fecs.set(who, &p, l) {
                self.apply_fec(p);
            },
            // Also the same one again: a process that has restarted waits to hear whether it can be used.
            Set::Policy(k, path) => {
                let again = path.is_some();
                if self.own.policies.set(who, &k, path) || again {
                    self.apply_policy(k);
                }
            }
            // A protocol may release what was set before this process started.
            Set::Protodown(i, on) => if self.own.protodown.set(who, &i, on) || on.is_none() && proto != Proto::Static {
                self.apply_protodown(i);
            },
            Set::Flood(k, on) => if self.own.flood.set(who, &k, on) {
                self.apply_flood(k);
            },
            Set::Mac(k, r) => {
                let newer = self.own.macs.get(&k).copied().filter(|o| self.conf.keep_newer_macs && r.is_some_and(|r| r.seq < o.seq));
                if self.own.macs.set(who, &k, newer.or(r)) {
                    self.apply_mac(k);
                }
            }
            Set::EsVteps(e, v) => if self.own.es_vteps.set(who, &e, v) {
                self.apply_es_vteps(e);
            },
            Set::Advertise(i, on) => {
                if on.is_some() && !self.own.adv.owners(&i).contains(&proto) {
                    self.tell_routers(proto, i);
                }
                self.net_dirty |= self.own.adv.set(who, &i, on);
            }
            Set::Flows(vrf, r) => self.net_dirty |= self.own.flows.set(who, &vrf, r),
            Set::Sid(s, a) => self.net_dirty |= self.own.sids.set(who, &s, a.map(|a| (proto, a))),
            Set::Mlag(m) => if self.own.mlag.set(who, &(), m.as_deref().cloned()) || m.is_none() {
                self.mlag_setup(m.map(|m| *m), true);
            },
            Set::EsDf(e, df) => self.filters_dirty |= self.own.es_df.set(who, &e, df),
        }
    }

    fn apply_fec(&mut self, p: Prefix) {
        self.rib.set_fec(p, self.own.fecs.get(&p).cloned().unwrap_or_default());
    }
    fn apply_policy(&mut self, k: (u32, IpAddr)) {
        self.rib.set_policy(k.0, k.1, self.own.policies.get(&k).cloned());
    }
    fn apply_protodown(&mut self, i: u32) {
        if self.net.links.get(&i).is_some_and(|l| l.kind == "bond") {
            return self.sync_held_bonds();
        }
        self.hold_down(i, self.own.protodown.get(&i).is_some());
    }

    fn hold_down(&mut self, i: u32, down: bool) {
        let Some(l) = self.net.links.get(&i) else {
            self.held_down.remove(&i);
            return;
        };
        let (name, up) = (l.name.clone(), l.up());
        let held = if down { None } else { self.held_down.remove(&i) };
        let mut r = if held.is_some() || self.held_down.contains_key(&i) { Ok(()) } else { net::set_protodown(&mut self.ctl, i, down, self.conf.protodown_bit.unwrap_or(PROTODOWN_BIT)) };
        if down && r.as_ref().is_err_and(|e| e.errno == libc::EOPNOTSUPP) {
            // Few drivers know this state. Shut the others down instead. A previous process
            // can have done that.
            if !self.held_down.contains_key(&i) {
                let lost = self.net.addrs(i).iter().filter(|a| matches!(a.cidr.addr, IpAddr::V6(x) if x.segments()[0] & 0xffc0 != 0xfe80 || !l.makes(x)) && !a.dynamic());
                self.held_down.insert(i, lost.copied().collect());
            }
            r = net::set_up(&mut self.ctl, i, false);
        } else if let (false, Some(lost)) = (down, held) {
            if self.conf.ifs.get(&name).is_none_or(|c| c.up != Some(false)) {
                r = net::set_up(&mut self.ctl, i, true);
                for a in lost {
                    let _ = net::restore_addr(&mut self.ctl, i, &a);
                }
            }
        } else if !down && (!up && r.as_ref().is_err_and(|e| e.errno == libc::EOPNOTSUPP)) && self.conf.ifs.get(&name).is_none_or(|c| c.up != Some(false)) {
            r = net::set_up(&mut self.ctl, i, true);
        }
        if let Err(e) = r.or_else(|e| if !down && e.errno == libc::EOPNOTSUPP { Ok(()) } else { Err(e) }) {
            crate::log!("{name}: protodown: {e}");
        }
    }

    /// Undo what a protocol has done: everything, or only what its previous
    /// connection did and the current one has not repeated.
    fn purge(&mut self, proto: Proto, all: bool) {
        self.since_trim = usize::MAX / 2;
        let g = self.rib.generation(proto);
        let doomed = move |o: Owner| o.0 == proto && (all || o.1 != g);
        if all {
            self.rib.flush(None, proto);
            self.rib.flush_labels(proto, true);
        } else {
            self.rib.flush_old(proto);
        }
        self.pool.purge(doomed);
        self.own.fecs.purge(doomed).into_iter().for_each(|k| self.apply_fec(k));
        self.own.policies.purge(doomed).into_iter().for_each(|k| self.apply_policy(k));
        self.own.flood.purge(doomed).into_iter().for_each(|k| self.apply_flood(k));
        if all && proto == Proto::Bgp {
            self.forget_segment_hosts();
        }
        self.own.macs.purge(doomed).into_iter().for_each(|k| self.apply_mac(k));
        self.own.es_vteps.purge(doomed).into_iter().for_each(|k| self.apply_es_vteps(k));
        self.net_dirty |= !self.own.sids.purge(doomed).is_empty();
        self.net_dirty |= !self.own.flows.purge(doomed).is_empty();
        self.net_dirty |= !self.own.adv.purge(doomed).is_empty();
        self.filters_dirty |= !self.own.es_df.purge(doomed).is_empty();
        if !self.own.mlag.purge(doomed).is_empty() {
            self.mlag_setup(None, false);
        }
    }

    /// The time to come back after a restart is over.
    fn end_hold(&mut self, proto: Proto) {
        self.holds.remove(&proto);
        let connected = self.clients.values().any(|c| c.proto == proto);
        self.purge(proto, !connected);
    }

    fn update_redistribution(&mut self) {
        let protos: Vec<Proto> = self.clients.values().flat_map(|c| c.sub.redistribute.iter().copied()).collect();
        self.rib.set_redistribution(protos.into_iter());
        self.rib.set_reports(self.clients.values().filter(|c| c.sub.fib_results).map(|c| c.proto));
    }

    fn subscribe(&mut self, id: u64, sub: Subscription) {
        // Changes so far go to the old subscriptions.
        self.settle_rib();
        let routes = self.rib.selected(&sub.redistribute);
        let Some(c) = self.clients.get_mut(&id) else { return };
        let old = std::mem::replace(&mut c.sub, sub);
        let locators = c.sub.locators && !old.locators;
        let static_sids = c.sub.static_sids && !old.static_sids;
        let evpn = c.sub.evpn && !old.evpn;
        let mlag = c.sub.mlag && !old.mlag;
        if c.sub.multicast_table && !old.multicast_table {
            (c.sink)(RibEvent::MulticastTable(self.statics.multicast));
        }
        if c.sub.label_bindings && !old.label_bindings {
            (c.sink)(RibEvent::LabelBindings(self.conf.bindings.iter().map(|(p, l)| (*p, *l)).collect()));
        }
        if c.sub.vxlan_groups && !old.vxlan_groups && !self.evpn.vxlan_groups.is_empty() {
            (c.sink)(RibEvent::VxlanGroups(self.evpn.vxlan_groups.clone()));
        }
        if c.sub.vrfs && !old.vrfs {
            self.sent_vrfs.values().for_each(|v| (c.sink)(RibEvent::Vrf(v.clone())));
        }
        if c.sub.interfaces && !old.interfaces {
            self.sent_ifs.values().for_each(|i| (c.sink)(RibEvent::Interface(i.clone())));
        }
        let new: Vec<_> = routes.into_iter().filter(|r| !old.redistribute.contains(&r.1.proto)).collect();
        send_redistributed(c, &new);
        self.update_redistribution();
        if evpn {
            self.evpn_subscribe(id);
        }
        if mlag {
            self.mlag_subscribe(id);
        }
        if locators {
            self.locators_subscribe(id);
        }
        if static_sids {
            self.static_sids_subscribe(id);
        }
    }

    fn report_fib(&mut self, d: &Done) {
        for c in self.clients.values_mut().filter(|c| c.sub.fib_results) {
            let mut by_vrf: BTreeMap<u32, (Vec<Prefix>, Vec<Prefix>)> = BTreeMap::new();
            let mut failed = d.errors.iter().map(|e| e.0).peekable();
            for (i, k) in d.keys.iter().enumerate() {
                let bad = failed.next_if_eq(&(i as u32)).is_some();
                if let dplane::Key::Route { vrf, prefix, installed: Some(p) } = k {
                    if *p == c.proto {
                        let e = by_vrf.entry(*vrf).or_default();
                        if bad { &mut e.1 } else { &mut e.0 }.push(*prefix);
                    }
                }
            }
            for (vrf, (installed, failed)) in by_vrf {
                (c.sink)(RibEvent::FibResult { vrf: VrfId(vrf), installed, failed });
            }
        }
    }

    // ---- kernel events ----

    /// Read all pending events.
    fn drain(&mut self) {
        let pid = self.dp_pid;
        let mut first = true;
        loop {
            // Borrowed separately so that events can be handled while parsing.
            let mut ev = vec![];
            match self.mon.recv(false) {
                Ok(None) => return,
                Ok(Some(b)) => {
                    if std::mem::take(&mut first) {
                        let t = now();
                        self.rest = self.heard.replace(t).filter(|h| t - *h < 2 * REST).map(|_| t + REST);
                    }
                    Msgs(b).for_each(|m| ev.extend(parse_event(&m, pid)));
                }
                Err(e) if e.raw_os_error() == Some(libc::ENOBUFS) => {
                    crate::log!("kernel events were lost; comparing everything");
                    self.resync_at = Some(now());
                }
                Err(e) => {
                    crate::log!("reading kernel events: {e}");
                    return;
                }
            }
            for e in ev {
                match e {
                    Event::Neigh(n, add) => self.on_neigh(n, add),
                    Event::Rule => {
                        self.pbr.check = true;
                        self.net_dirty = true;
                    }
                    Event::PortVlans => {
                        self.evpn.vlans_dirty = true;
                        self.net_dirty = true;
                    }
                    Event::Link(l) => self.on_link(l),
                    Event::LinkGone(i) => self.on_link_gone(i),
                    Event::Addr(i, a) => self.on_addr(i, a),
                    Event::AddrGone(i, a) => self.on_addr_gone(i, a),
                    Event::Route(r, replaced) => self.on_route(r, replaced),
                    Event::RouteGone(r) => self.on_route_gone(r),
                    Event::SourceRouteGone(r) => self.rib.source_route_gone(&r),
                    Event::Nexthop(n, ours) => self.on_nexthop(n, ours),
                    Event::NexthopGone(id, ours) => {
                        self.foreign_nh.remove(&id);
                        if !ours {
                            self.rib.kernel_deleted_nexthop(id);
                        }
                    }
                }
            }
        }
    }

    fn on_link(&mut self, l: Link) {
        self.net_dirty = true;
        self.debug("events", || format!("interface {} {}{}", l.name, if l.up() { "up" } else { "down" }, if l.usable() { "" } else { ", not usable" }));
        if let Some(old) = self.net.links.get(&l.index) {
            if old.name != l.name {
                crate::log!("interface {} renamed to {}", old.name, l.name);
                let old = old.name.clone();
                if let Some(c) = self.conf.ifs.remove(&old) {
                    self.conf.ifs.insert(l.name.clone(), c);
                }
                if let Some(c) = self.conf.vrfs.remove(&old) {
                    self.conf.vrfs.insert(l.name.clone(), c);
                    self.conf.statics.iter_mut().filter(|s| s.vrf == old).for_each(|s| s.vrf = l.name.clone());
                }
                for c in self.conf.ifs.values_mut().filter(|c| c.master.as_ref() == Some(&old)) {
                    c.master = Some(l.name.clone());
                }
                if let Some(s) = self.ifs.remove(&old) {
                    self.ifs.insert(l.name.clone(), s);
                }
            } else if old.usable() != l.usable() {
                self.flaps.entry(l.index).or_default().count(l.usable());
            }
            if old.usable() && !l.usable() {
                // IPv4 routes vanish with the link without notice.
                self.foreign_audit_at = Some(now());
            }
        }
        if !l.usable() {
            self.rib.link_down(l.index);
        }
        if let Some(s) = self.ifs.get_mut(&l.name) {
            if !l.up() {
                s.last_down = Some(now());
            }
            s.gone = None;
            s.again = true;
        }
        self.vrf_gone.remove(&l.name);
        self.net.links.insert(l.index, l);
    }

    fn on_link_gone(&mut self, index: u32) {
        self.flaps.remove(&index);
        self.net.addrs.remove(&index);
        self.rib.link_down(index);
        let Some(l) = self.net.links.remove(&index) else { return };
        self.net_dirty = true;
        self.own.protodown.forget(&index);
        self.held_down.remove(&index);
        self.foreign_audit_at.get_or_insert(now() + GRACE / 2);
        if let Some(s) = self.ifs.get_mut(&l.name) {
            *s = IfState { gone: Some(now()), ..Default::default() };
        }
        if self.conf.vrfs.contains_key(&l.name) {
            self.vrf_gone.insert(l.name, now());
        }
    }

    fn on_addr(&mut self, index: u32, a: Addr) {
        self.net_dirty = true;
        let v = self.net.addrs.entry(index).or_default();
        match v.iter_mut().find(|o| (o.cidr, o.peer) == (a.cidr, a.peer)) {
            Some(o) => *o = a,
            None => v.push(a),
        }
    }

    fn on_addr_gone(&mut self, index: u32, a: Addr) {
        self.net_dirty = true;
        // Takes routes with it that use it as their source, without notice.
        self.foreign_audit_at.get_or_insert(now() + GRACE / 2);
        if let Some(v) = self.net.addrs.get_mut(&index) {
            v.retain(|o| (o.cidr, o.peer) != (a.cidr, a.peer));
        }
        if !self.rib.caps().objects && a.cidr.addr.is_ipv4() && !self.net.addrs(index).iter().any(|a| a.cidr.addr.is_ipv4()) {
            // With the last one all IPv4 routes on the interface go, without notice.
            self.rib.link_down(index);
        }
        let Some((name, up)) = self.net.links.get(&index).map(|l| (&l.name, l.up())) else { return };
        let configured = self.conf.ifs.get(name).is_some_and(|c| c.addrs.contains(&a.cidr));
        if let (true, Some(s)) = (configured, self.ifs.get_mut(name)) {
            if !up {
                // Lost with the link, which newer kernels report down first. To be added again,
                // even if the link has long been up when we look at all of this.
                s.applied.remove(&a.cidr);
            } else if s.applied.contains(&a.cidr) {
                s.missing.push((a.cidr, now()));
            }
        }
    }

    fn vrf_of_table(&self, table: u32) -> Option<u32> {
        if table == libc::RT_TABLE_MAIN as u32 {
            return Some(0);
        }
        let vrf = self.net.links.values().find(|l| l.is_vrf() && l.table == table).map(|l| l.index);
        vrf.or_else(|| Some(rib::INTERNAL | table).filter(|v| self.rib.has_vrf(*v)))
    }

    fn on_route(&mut self, r: KRoute, replaced: bool) {
        let Some(vrf) = self.vrf_of_table(r.table) else { return };
        let same_slot = self.our_metric(&r);
        let overwritten = replaced && same_slot && !self.foreign.contains_key(&(vrf, r.prefix, r.metric)) && self.rib.owns(vrf, &r.prefix);
        if overwritten && self.conf.external_updates && !rib::is_our_rtprot(r.proto) {
            // From now on a route like others of the administrator.
            self.debug("kernel", || format!("{} was replaced by another program", r.prefix));
            self.rib.disown(vrf, r.prefix);
            return self.add_foreign(vrf, r);
        }
        if rib::is_our_rtprot(r.proto) || overwritten {
            if same_slot {
                self.touched.push((vrf, r.prefix));
            }
            return;
        }
        self.add_foreign(vrf, r);
    }

    fn our_metric(&self, r: &KRoute) -> bool {
        r.metric == rib::KERNEL_METRIC || !self.rib.caps().objects && inline::is_ours(r)
    }

    fn add_foreign(&mut self, vrf: u32, r: KRoute) {
        // The kernel's own routes follow from the addresses.
        if matches!(r.proto, 0..=2) || r.prefix.addr().is_multicast() || !matches!(r.ty, libc::RTN_UNICAST | libc::RTN_BLACKHOLE | libc::RTN_UNREACHABLE | libc::RTN_PROHIBIT) {
            return;
        }
        let nhs = match self.foreign_nh.get(&r.nhid) {
            Some(n) if n.group.is_empty() => vec![n.nh],
            Some(n) => {
                let of = |(id, w): &(u32, u8)| self.foreign_nh.get(id).map(|n| NextHop { weight: *w, ..n.nh });
                n.group.iter().filter_map(of).collect()
            }
            None => r.nhs,
        };
        let known = self.foreign.insert((vrf, r.prefix, r.metric), r.proto).is_some();
        if known && r.prefix.is_ipv6() && !self.kernel.objects {
            // One more next hop, or instead of the old ones? Older kernels do not tell.
            self.foreign_audit_at.get_or_insert(now() + GRACE / 4);
        }
        self.statics.import = true;
        let a = RouteAttrs::new(NextHopGroup::new(nhs, false), 0).metric(r.metric);
        self.rib.set(vrf, r.prefix, Proto::Kernel, Ok(&a));
    }

    fn on_route_gone(&mut self, r: KRoute) {
        let Some(vrf) = self.vrf_of_table(r.table) else { return };
        if rib::is_our_rtprot(r.proto) {
            if self.our_metric(&r) {
                self.touched.push((vrf, r.prefix));
            } else if r.metric == srv6::SID_METRIC && vrf == 0 {
                self.sid_touched(r.prefix);
            }
            return;
        }
        if !self.foreign.contains_key(&(vrf, r.prefix, r.metric)) {
            return;
        }
        // IPv6 next hops can be deleted one at a time.
        if r.prefix.is_ipv6() && r.nhid == 0 {
            if let Some(a) = self.rib.attrs_of(vrf, &r.prefix, Proto::Kernel, r.metric) {
                let same = |a: &NextHop, b: &NextHop| (a.gateway, a.ifindex) == (b.gateway, b.ifindex);
                let left: Vec<NextHop> = a.group.nexthops().iter().filter(|n| !r.nhs.iter().any(|d| same(n, d))).copied().collect();
                if !left.is_empty() && left.len() < a.group.nexthops().len() {
                    let a = RouteAttrs { group: NextHopGroup::new(left, false), ..a };
                    return self.rib.set(vrf, r.prefix, Proto::Kernel, Ok(&a));
                }
            }
        }
        self.del_foreign((vrf, r.prefix, r.metric));
    }

    fn del_foreign(&mut self, k: (u32, Prefix, u32)) {
        self.foreign.remove(&k);
        self.statics.import = true;
        self.rib.set(k.0, k.1, Proto::Kernel, Err(k.2));
    }

    fn on_nexthop(&mut self, n: KNexthop, ours: bool) {
        if n.proto != rib::RTPROT_ZEBRA {
            self.foreign_nh.insert(n.id, n);
        } else if !ours && !n.group.is_empty() {
            self.rib.kernel_changed_group(n.id, &n.group);
        }
    }

    /// Routes from a dump, with all their next hops.
    fn whole(&self, v: Vec<KRoute>) -> Vec<KRoute> {
        if self.kernel.objects { v } else { inline::merge(v) }
    }

    /// All routes of others, at start.
    fn dump_foreign(&mut self) -> io::Result<()> {
        let mut v = vec![];
        let mut old = vec![];
        let (mut left, rules) = (BTreeSet::new(), &mut self.rules);
        dump_routes(&mut self.ctl, 0, |r| {
            if rib::is_our_rtprot(r.proto) {
                left.insert((r.proto, r.prefix.is_ipv6()));
                rules.old_route(r.table, r.nhid);
                if r.prefix.is_ipv6() && (!self.rib.caps().objects || r.metric != rib::KERNEL_METRIC && inline::is_ours(&r)) {
                    old.push(r);
                }
            } else {
                v.push(r);
            }
        })?;
        self.left_behind(left);
        self.rib.read_placed(&old);
        if !self.rib.caps().objects {
            // The next hops of those that depend on the source would mix with the new ones.
            self.sweep_sources(true);
        }
        for r in self.whole(v) {
            if let Some(vrf) = self.vrf_of_table(r.table) {
                self.add_foreign(vrf, r);
            }
        }
        Ok(())
    }

    /// The kernel does not announce all routes that go away with a link or an
    /// address. Look which routes of others are still there.
    fn audit_foreign(&mut self) {
        let mut protos: BTreeSet<u8> = self.foreign.values().copied().collect();
        let objects = self.kernel.objects;
        if !objects && !protos.is_empty() {
            // Older kernels do not select.
            protos = BTreeSet::from([0]);
        }
        let mut seen = HashSet::new();
        let mut six = vec![];
        for p in &protos {
            match dump_routes(&mut self.ctl, *p, |r| {
                seen.insert((r.table, r.prefix, r.metric));
                if !objects && r.prefix.is_ipv6() && !rib::is_our_rtprot(r.proto) {
                    six.push(r);
                }
            }) {
                Ok(true) => {}
                Ok(false) => {
                    self.foreign_audit_at = Some(now() + GRACE);
                    return;
                }
                Err(e) => return crate::log!("reading routes: {e}"),
            }
        }
        let table = |vrf: u32| if vrf == 0 { libc::RT_TABLE_MAIN as u32 } else if vrf & rib::INTERNAL != 0 { vrf & !rib::INTERNAL } else { self.net.links.get(&vrf).map_or(0, |l| l.table) };
        let gone: Vec<_> = self.foreign.keys().filter(|k| !seen.contains(&(table(k.0), k.1, k.2))).copied().collect();
        for k in gone {
            self.del_foreign(k);
        }
        let again = self.foreign_audit_at;
        for r in inline::merge(six) {
            if let Some(vrf) = self.vrf_of_table(r.table) {
                self.add_foreign(vrf, r);
            }
        }
        self.foreign_audit_at = again;
    }

    /// Compare everything with the kernel and fix the differences.
    fn resync(&mut self) -> io::Result<()> {
        let links = dump_links(&mut self.ctl)?;
        let addrs = dump_addrs(&mut self.ctl)?;
        let gone: Vec<u32> = self.net.links.keys().filter(|i| !links.contains_key(i)).copied().collect();
        gone.into_iter().for_each(|i| self.on_link_gone(i));
        for l in links.into_values() {
            if self.net.links.get(&l.index) != Some(&l) {
                self.on_link(l);
            }
        }
        let have: Vec<(u32, Addr)> = self.net.addrs.iter().flat_map(|(i, v)| v.iter().map(|a| (*i, *a))).collect();
        for (i, a) in have {
            if !addrs.get(&i).is_some_and(|v| v.iter().any(|o| (o.cidr, o.peer) == (a.cidr, a.peer))) {
                self.on_addr_gone(i, a);
            }
        }
        for (i, v) in addrs {
            v.into_iter().for_each(|a| self.on_addr(i, a));
        }
        self.sync_net();
        self.resync_evpn();
        self.resync_srv6();
        self.pbr.check = true;
        self.sync_pbr();

        let objects = self.rib.caps().objects;
        let nhs = if self.kernel.objects { dump_nexthops(&mut self.ctl)? } else { vec![] };
        let ids: HashSet<u32> = nhs.iter().map(|n| n.id).collect();
        let want: HashSet<u32> = self.rib.kernel_nexthops().into_iter().chain(self.bridge_nexthops()).collect();
        want.iter().filter(|i| !ids.contains(i)).for_each(|i| self.rib.kernel_deleted_nexthop(*i));
        self.foreign_nh.clear();
        for n in nhs {
            // As long as there are any left, routes may still need them.
            if n.proto == rib::RTPROT_ZEBRA && rib::id_range(n.id) == Some(1 - self.old_range) && !want.contains(&n.id) && !self.objects_left {
                self.rib.delete_kernel_nexthop(n.id);
            }
            self.on_nexthop(n, false);
        }
        self.settle_rib();
        self.rib.rewrite_labels();
        self.sweep_labels(false);
        if self.sweep_at.is_none() {
            self.sweep_sources(false);
        }

        let mut tables: HashMap<u32, u32> = self.net.links.values().filter(|l| l.is_vrf()).map(|l| (l.table, l.index)).collect();
        tables.insert(libc::RT_TABLE_MAIN as u32, 0);
        tables.extend(self.rib.extra_tables().map(|t| (t, rib::INTERNAL | t)));
        let mut ours: FastMap<u32, PrefixTable> = Default::default();
        let mut foreign = vec![];
        let sweeping = self.sweep_at.is_some();
        let (mut inline, mut left) = (vec![], vec![]);
        let complete = dump_routes(&mut self.ctl, 0, |r| {
            let Some(vrf) = tables.get(&r.table) else { return };
            if !rib::is_our_rtprot(r.proto) {
                foreign.push((*vrf, r));
            } else if !objects {
                if inline::is_ours(&r) {
                    inline.push(r);
                }
            } else if r.metric != rib::KERNEL_METRIC {
                if inline::is_ours(&r) {
                    left.push(r);
                }
            } else if !(sweeping && rib::id_range(r.nhid) != Some(1 - self.old_range)) {
                ours.entry(*vrf).or_default().update(&r.prefix, |v| *v = Some(r.nhid));
            }
        })?;
        self.rib.read_placed(if objects { &left } else { &inline });
        for r in left {
            // From a time without next hop objects. Goes when the route is written again.
            let vrf = tables[&r.table];
            if !sweeping || self.rib.owns(vrf, &r.prefix) {
                ours.entry(vrf).or_default().update(&r.prefix, |v| *v = Some(u32::MAX));
            }
        }
        for r in inline::merge(inline) {
            let vrf = tables[&r.table];
            // Until it is time to sweep, others can be of the previous run.
            if !sweeping || self.rib.owns(vrf, &r.prefix) {
                // Those left with the other metric make a difference.
                ours.entry(vrf).or_default().update(&r.prefix, |v| *v = Some(v.map_or(0, |v| v ^ 2) ^ inline::digest_of(&r)));
            }
        }
        if !objects {
            let (tables, list): (Vec<u32>, Vec<KRoute>) = foreign.into_iter().unzip();
            let of: HashMap<u32, u32> = list.iter().map(|r| r.table).zip(tables).collect();
            foreign = inline::merge(list).into_iter().map(|r| (of[&r.table], r)).collect();
        }
        let n = self.rib.audit(&ours);
        if n > 0 {
            crate::log!("{n} routes differed from the kernel's and are being corrected");
        }
        let seen: HashSet<_> = foreign.iter().map(|(v, r)| (*v, r.prefix, r.metric)).collect();
        for (vrf, r) in foreign {
            self.add_foreign(vrf, r);
        }
        if complete {
            let gone: Vec<_> = self.foreign.keys().filter(|k| !seen.contains(k)).copied().collect();
            gone.into_iter().for_each(|k| self.del_foreign(k));
        } else {
            self.foreign_audit_at = Some(now() + GRACE);
        }
        drop(ours);
        sys::trim_heap();
        Ok(())
    }

    // ---- interfaces ----

    /// Handle events and their consequences until nothing changes any more.
    fn settle_net(&mut self) {
        for _ in 0..20 {
            self.drain();
            if !std::mem::take(&mut self.net_dirty) {
                break;
            }
            self.adopt();
            self.sync_net();
            self.reconcile();
        }
        if std::mem::take(&mut self.tuning.report) {
            self.rib.report_all();
        }
    }

    /// Let the configuration follow what was changed on the system.
    fn adopt(&mut self) {
        let t = now();
        let net = &self.net;
        for (name, c) in &mut self.conf.ifs {
            let Some(l) = net.by_name(name) else { continue };
            let s = self.ifs.entry(name.clone()).or_default();
            let new = Seen { up: l.up(), mtu: l.mtu, mac: l.mac.clone(), alias: l.alias.clone(), master: l.master };
            if let Some(old) = s.seen.replace(new.clone()) {
                if old.up != new.up && !self.held_down.contains_key(&l.index) && c.up.is_some_and(|u| u != new.up) {
                    if new.up {
                        crate::log!("{name}: set up on the system");
                        c.up = Some(true);
                    } else {
                        s.lowered = Some(t);
                    }
                }
                if old.mtu != new.mtu && c.mtu.is_some_and(|m| m != new.mtu) {
                    crate::log!("{name}: MTU set to {} on the system", new.mtu);
                    c.mtu = Some(new.mtu);
                }
                if old.mac != new.mac && c.mac.is_some_and(|m| m[..] != new.mac) {
                    c.mac = new.mac.clone().try_into().ok();
                }
                if old.alias != new.alias && c.descr.as_ref().is_some_and(|d| *d != new.alias) {
                    c.descr = Some(new.alias).filter(|a| !a.is_empty());
                }
                let master = (new.master != 0).then(|| net.name(new.master));
                if old.master != new.master && c.master.is_some() && c.master != master {
                    crate::log!("{name}: master changed to {} on the system", master.as_deref().unwrap_or("none"));
                    c.master = master;
                }
            }
            if l.up() || c.up != Some(true) {
                s.lowered = None;
            } else if s.lowered.is_some_and(|d| t >= d + ENDING) {
                s.lowered = None;
                crate::log!("{name}: set down on the system");
                c.up = Some(false);
            }
            let have = net.addrs(l.index);
            let on = |a: &Cidr| have.iter().any(|h| h.cidr == *a);
            for (a, since) in std::mem::take(&mut s.missing) {
                if on(&a) || !s.applied.contains(&a) {
                    continue;
                }
                // Older kernels: the address goes first, then the link is reported down.
                let flapped = s.last_down.is_some_and(|d| d >= since);
                if !l.up() || flapped {
                    // Lost with the link. To be added again.
                    s.applied.remove(&a);
                } else if t < since + GRACE {
                    s.missing.push((a, since));
                } else {
                    crate::log!("{name}: address {a} was removed on the system");
                    s.applied.remove(&a);
                    c.addrs.remove(&a);
                }
            }
            s.applied.extend(c.addrs.iter().filter(|a| on(a)));
        }
        // Interfaces and VRFs of ours that were deleted.
        let expired = |g: Instant| t >= g + GRACE;
        for (name, s) in &mut self.ifs {
            let Some(gone) = s.gone else { continue };
            let kind = self.conf.ifs.get(name).and_then(|c| c.kind.as_ref());
            // If the parent is gone as well, come back together with it, however soon that is.
            let orphan = kind.and_then(|k| k.parent()).is_some_and(|p| self.net.by_name(p).is_none());
            if !orphan && !expired(gone) {
                continue;
            }
            s.gone = None;
            if !orphan && kind.is_some() {
                crate::log!("{name} was deleted on the system");
                self.conf.ifs.remove(name);
            }
        }
        let conf = &mut self.conf;
        self.vrf_gone.retain(|name, g| {
            if expired(*g) {
                crate::log!("VRF {name} was deleted on the system");
                conf.vrfs.remove(name);
                conf.statics.retain(|s| s.vrf != *name);
            }
            !expired(*g)
        });
        self.ifs.retain(|name, _| conf.ifs.contains_key(name) || conf.vrfs.contains_key(name));
        for (name, table) in &mut conf.vrfs {
            if let Some(l) = self.net.by_name(name).filter(|l| l.is_vrf() && l.table != *table) {
                crate::log!("VRF {name} exists with table {}, not {table}", l.table);
                *table = l.table;
            }
        }
    }

    /// Derive VRFs, connected routes and next hop reachability from the links.
    fn sync_net(&mut self) {
        let vrfs: BTreeMap<u32, u32> = self.net.links.values().filter(|l| l.is_vrf()).map(|l| (l.index, l.table)).collect();
        let gone: Vec<u32> = self.sent_vrfs.keys().filter(|v| **v != 0 && !vrfs.contains_key(v)).copied().collect();
        for v in &gone {
            self.rib.remove_vrf(*v);
            let ids: Vec<u32> = self.rib.sources(*v).into_iter().map(|s| s.0).chain([*v]).collect();
            self.connected.retain(|c| c.0 != *v);
            self.foreign.retain(|k, _| k.0 != *v);
            self.statics.routes.retain(|k, _| !ids.contains(&k.0));
        }
        for (v, table) in vrfs {
            if self.rib.has_vrf(v) {
                continue;
            }
            self.rib.add_vrf(v, table);
            self.read_table(v, table);
        }

        let l3vnis = self.sync_evpn();
        self.sync_mlag();
        self.sync_held_bonds();
        let mut topo = Topology { l3vnis, ..Default::default() };
        let mut connected = HashSet::new();
        for l in self.net.links.values() {
            let vrf = self.net.vrf_of(l);
            if l.usable() {
                topo.usable.insert(l.index);
            }
            for a in self.net.addrs(l.index) {
                topo.local.insert((vrf, a.cidr.addr));
                if let Some(p) = a.connected() {
                    topo.subnets.push((l.index, p));
                    if !(l.loopback() && a.cidr.addr.is_loopback()) {
                        connected.insert((vrf, p, l.index));
                    }
                }
            }
        }
        self.rib.set_topology(topo);
        for (v, p, i) in self.connected.difference(&connected) {
            self.rib.del_connected(*v, *p, *i);
        }
        for (v, p, i) in connected.difference(&self.connected) {
            self.rib.add_connected(*v, *p, *i);
        }
        self.connected = connected;
        self.sync_maps();
        self.sync_statics();
        self.sync_lsps();
        self.sync_srv6();
        self.sync_pbr();
        self.sync_ra();
        self.sync_fpm();
        // Written only if the text has changed.
        self.filters_dirty |= self.own.flows.iter().next().is_some() || self.filters.active();
        self.announce(gone);
    }

    /// The other router on a link, if there is just one.
    fn router_on(&self, ifindex: u32) -> Option<IpAddr> {
        let mut r = self.ra.routers.keys().filter(|r| r.0 == ifindex);
        r.next().filter(|_| r.next().is_none()).map(|r| r.1.into())
    }

    /// Tell the clients about interfaces and VRFs.
    fn announce(&mut self, vrfs_gone: Vec<u32>) {
        // Known once the link is up.
        for l in self.net.links.values() {
            if self.sent_ifs.get(&l.index).is_none_or(|i| i.oper_up != l.usable()) {
                self.speeds.insert(l.index, net::speed(&l.name));
            }
        }
        self.speeds.retain(|i, _| self.net.links.contains_key(i));
        let mut ifs = BTreeMap::new();
        let mut ids: BTreeMap<u32, (bool, Ipv4Addr)> = BTreeMap::new();
        for l in self.net.links.values() {
            let vrf = self.net.vrf_of(l);
            let addrs: Vec<InterfaceAddr> = self.net.addrs(l.index).iter()
                .map(|a| InterfaceAddr { addr: a.cidr.addr, len: a.cidr.len, peer: a.peer })
                .collect();
            for a in &addrs {
                if let IpAddr::V4(a) = a.addr {
                    if !a.is_loopback() && !a.is_link_local() {
                        let e = ids.entry(vrf).or_insert((false, a));
                        *e = (*e).max((l.loopback() || l.is_vrf(), a));
                    }
                }
            }
            ifs.insert(l.index, InterfaceInfo {
                ifindex: l.index, name: l.name.clone(), vrf: VrfId(vrf), mtu: l.mtu, mac: l.mac.clone(),
                admin_up: l.up(), oper_up: l.usable(), kind: l.kind.clone(), parent: l.parent,
                speed: self.conf.ifs.get(&l.name).and_then(|c| c.bandwidth).or(self.speeds.get(&l.index).copied().flatten()),
                loopback: l.loopback(), broadcast: l.flags & libc::IFF_BROADCAST as u32 != 0,
                pointopoint: l.flags & libc::IFF_POINTOPOINT as u32 != 0, multicast: l.flags & libc::IFF_MULTICAST as u32 != 0, addrs,
            });
        }
        let mut vrfs = BTreeMap::new();
        let default = (0, "default".to_string(), libc::RT_TABLE_MAIN as u32);
        let others = self.net.links.values().filter(|l| l.is_vrf()).map(|l| (l.index, l.name.clone(), l.table));
        for (i, name, table) in std::iter::once(default).chain(others) {
            let set = match self.conf.router_ids.get(&(name.clone(), false)) {
                Some(IpAddr::V4(a)) => Some(*a),
                _ => None,
            };
            vrfs.insert(i, VrfInfo { id: VrfId(i), name, table, router_id: set.or(ids.get(&i).map(|r| r.1)) });
        }

        let (mut vrf_ev, mut if_ev) = (vec![], vec![]);
        vrf_ev.extend(vrfs.iter().filter(|(i, v)| self.sent_vrfs.get(i) != Some(v)).map(|(_, v)| RibEvent::Vrf(v.clone())));
        if_ev.extend(self.sent_ifs.iter().filter(|(i, _)| !ifs.contains_key(i))
            .map(|(i, f)| RibEvent::InterfaceGone { ifindex: *i, name: f.name.clone() }));
        if_ev.extend(ifs.iter().filter(|(i, f)| self.sent_ifs.get(i) != Some(f)).map(|(_, f)| RibEvent::Interface(f.clone())));
        let gone_ev: Vec<RibEvent> = vrfs_gone.iter().filter_map(|i| self.sent_vrfs.get(i))
            .map(|v| RibEvent::VrfGone { id: v.id, name: v.name.clone() }).collect();
        for c in self.clients.values_mut() {
            if c.sub.vrfs {
                vrf_ev.iter().for_each(|e| (c.sink)(e.clone()));
            }
            if c.sub.interfaces {
                if_ev.iter().for_each(|e| (c.sink)(e.clone()));
            }
            if c.sub.vrfs {
                gone_ev.iter().for_each(|e| (c.sink)(e.clone()));
            }
        }
        self.sent_ifs = ifs;
        self.sent_vrfs = vrfs;
    }

    /// Older kernels do not say that it has been set.
    fn description<'a>(&'a self, l: &'a Link) -> &'a str {
        self.conf.ifs.get(&l.name).and_then(|c| c.descr.as_deref()).unwrap_or(&l.alias)
    }

    /// Make the system as configured. Does one round; the resulting events
    /// lead to the next.
    fn reconcile(&mut self) {
        for s in self.ifs.values_mut().filter(|s| s.again) {
            s.again = false;
            s.failed.clear();
        }
        if self.conf.ifs.values().any(|c| c.mpls == Some(true)) {
            // The switches of the interfaces come with the module.
            self.mpls_ready();
        }
        for (name, table) in &self.conf.vrfs {
            if self.net.by_name(name).is_none() && !self.vrf_gone.contains_key(name) {
                let s = self.ifs.entry(name.clone()).or_default();
                attempt(s, name, &format!("create VRF with table {table}"), || create_vrf(&mut self.ctl, name, *table));
            }
        }
        let mut quiet = vec![];
        for (name, c) in &self.conf.ifs {
            let s = self.ifs.entry(name.clone()).or_default();
            let Some(l) = self.net.by_name(name) else {
                if let (Some(k), None) = (&c.kind, s.gone) {
                    let parent = match k.parent() {
                        None => 0,
                        Some(p) => match self.net.by_name(p) {
                            Some(l) => l.index,
                            None => continue,
                        },
                    };
                    attempt(s, name, &format!("create {k}"), || create_link(&mut self.ctl, name, k, parent));
                }
                continue;
            };
            let (i, ctl) = (l.index, &mut self.ctl);
            if let Some(d) = c.descr.as_ref().filter(|d| **d != l.alias) {
                attempt(s, name, "set description", || set_alias(ctl, i, d));
            }
            if let Some(m) = c.master.as_ref().and_then(|m| self.net.by_name(m)).filter(|m| m.index != l.master) {
                // The kernel takes the link down and up to do this, which
                // costs it its IPv6 addresses; the next round restores them.
                if attempt(s, name, &format!("join {}", m.name), || set_master(ctl, i, m.index)) {
                    continue;
                }
            }
            if let Some(m) = c.mac.filter(|m| m[..] != l.mac) {
                attempt(s, name, &format!("set MAC address {}", fmt_mac(&m)), || set_mac(ctl, i, &m));
            }
            if let Some(m) = c.mtu.filter(|m| *m != l.mtu) {
                attempt(s, name, &format!("set MTU {m}"), || set_mtu(ctl, i, m));
            }
            if let Some(up) = c.up.filter(|u| *u != l.up() && !self.held_down.contains_key(&i) && s.lowered.is_none()) {
                let what = if up { "bring up" } else { "shut down" };
                if attempt(s, name, what, || set_up(ctl, i, up)) {
                    continue;
                }
            }
            if let Some(on) = c.multicast.filter(|on| *on != (l.flags & libc::IFF_MULTICAST as u32 != 0)) {
                attempt(s, name, "change multicast", || set_flag(ctl, i, libc::IFF_MULTICAST as u32, on));
            }
            for (what, path, on) in c.switches(name) {
                if s.switches.get(what) != Some(&(i, on)) {
                    s.switches.insert(what.into(), (i, on));
                    if attempt(s, name, what, || sysctl(&path, on)) && on {
                        // Even without labels of our own: neighbors may send explicit null,
                        // which the kernel drops as long as its table has no room at all.
                        attempt(s, name, "make room for labels", || mpls::make_room(0).map_err(io::Error::other));
                    }
                }
            }
            if matches!(c.kind, Some(Kind::Vxlan { .. })) && self.evpn.wanted() {
                if l.vxlan.is_some_and(|v| v.learning) {
                    attempt(s, name, "turn off learning", || set_vxlan_learning(ctl, i, false));
                }
                let bridged = self.net.links.get(&l.master).is_some_and(|b| b.kind == "bridge");
                if bridged && (l.learning || !l.suppress) && attempt(s, name, "turn off learning on the bridge port", || set_port_learning(ctl, i, false, true)) {
                    quiet.push(i);
                }
            }
            let have = self.net.addrs(i);
            for a in &c.addrs {
                let there = have.iter().any(|h| h.cidr == *a) || s.applied.contains(a);
                // An IPv6 address does not survive on a link that is down.
                if !there && (a.addr.is_ipv4() || l.up()) {
                    attempt(s, name, &format!("add address {a}"), || add_addr(ctl, i, *a, c.addr_options.get(a).unwrap_or(&AddrOptions::default())));
                }
            }
        }
        // The kernel only tells about this in the terms of bridges.
        for i in quiet {
            self.net.links.entry(i).and_modify(|l| (l.learning, l.suppress) = (false, true));
        }
    }

    // ---- commands ----

    fn command(&mut self, line: &str) -> Reply {
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["show", f @ ("ip" | "ipv6"), t @ ("route" | "fib"), rest @ ..] => self.show_route(*f == "ipv6", *t == "fib", rest),
            ["show", rest @ ..] if !rest.is_empty() => Reply::Text(self.show_more(rest).unwrap_or_else(|| self.show(rest))),
            ["clear", "fpm", "counters"] => {
                if let Some(e) = &self.export {
                    e.feed.messages.store(0, Ordering::Relaxed);
                    e.feed.connects.store(0, Ordering::Relaxed);
                }
                Reply::Text(Ok(String::new()))
            }
            ["write", ..] => Reply::Text(self.write_config()),
            ["resync"] => {
                self.resync_at = Some(now());
                Reply::Text(Ok(String::new()))
            }
            _ => {
                let old: Vec<(String, String)> = self.failures();
                let r = self.configure(line).map(|_| {
                    self.settle_net();
                    self.new_failures(&old)
                });
                Reply::Text(r)
            }
        }
    }

    fn failures(&self) -> Vec<(String, String)> {
        self.ifs.iter().flat_map(|(n, s)| s.failed.iter().map(move |(w, e)| (n.clone(), format!("cannot {w}: {e}")))).collect()
    }

    fn new_failures(&self, old: &[(String, String)]) -> String {
        self.failures().iter().filter(|f| !old.contains(f)).map(|(n, e)| format!("% {n}: {e}\n")).collect()
    }

    fn write_config(&self) -> Result<String, CmdError> {
        let path = self.opt.config.as_ref().ok_or("no configuration file given at start")?;
        let tmp = path.with_extension("tmp");
        path.parent().map_or(Ok(()), std::fs::create_dir_all)
            .and_then(|_| std::fs::write(&tmp, self.conf.render()))
            .and_then(|_| std::fs::rename(&tmp, path))
            .map_err(|e| format!("{}: {e}", path.display()))?;
        Ok(format!("Configuration saved to {}\n", path.display()))
    }

    /// Change the configuration. [`Server::settle_net`] then applies it.
    fn configure(&mut self, line: &str) -> Result<(), CmdError> {
        let w: Vec<&str> = line.split_whitespace().collect();
        self.net_dirty = true;
        match w.as_slice() {
            // Opens a section. Creating the VRF takes a table, but one that the
            // system has can be taken over like this.
            ["vrf", name] => {
                check_name(name)?;
                if self.net.by_name(name).is_some() { self.add_vrf_conf(name, None) } else { Ok(()) }
            }
            ["vrf", name, "table", "auto"] => {
                check_name(name)?;
                self.add_vrf_conf(name, None)
            }
            ["vrf", name, "table", t] => {
                check_name(name)?;
                let t: u32 = t.parse().ok().filter(|t| !matches!(t, 0 | 253..=255)).ok_or("invalid table")?;
                self.add_vrf_conf(name, Some(t))
            }
            ["vrf", name, "no", "table", ..] => {
                if self.net.by_name(name).is_some() {
                    return Err(CmdError::Absent("the table goes together with the VRF"));
                }
                self.conf.vrfs.remove(*name);
                Ok(())
            }
            ["vrf", name, "vni", n, o @ ..] => self.set_vni(name, n, o),
            ["vni", n, o @ ..] => self.set_vni("default", n, o),
            ["vrf", name, "no", "vni", ..] => self.no_vni(name),
            ["no", "vni", ..] => self.no_vni("default"),
            ["no", "vrf", name] => {
                self.no_vni(name)?;
                self.conf.vrfs.remove(*name);
                self.conf.statics.retain(|s| s.vrf != *name);
                self.ifs.remove(*name);
                match self.net.by_name(name) {
                    Some(l) if l.is_vrf() => self.delete_link(l.index),
                    _ => Ok(()),
                }
            }
            ["interface", name] => {
                self.conf.ifs.entry(check_name(name)?).or_default();
                Ok(())
            }
            ["interface", name, "vrf", v] => {
                let m = check_name(v)?;
                self.conf.ifs.entry(check_name(name)?).or_default().master = Some(m);
                self.retry(name);
                Ok(())
            }
            ["interface", name, rest @ ..] => self.configure_if(name, rest, line),
            ["no", "interface", name] => {
                let c = self.conf.ifs.remove(*name);
                self.ifs.remove(*name);
                let Some(l) = self.net.by_name(name) else { return Ok(()) };
                if c.as_ref().is_some_and(|c| c.kind.is_some()) || !matches!(l.kind.as_str(), "" | "vrf") {
                    return self.delete_link(l.index);
                }
                // Hardware stays; take back what was configured.
                for a in c.into_iter().flat_map(|c| c.addrs) {
                    let _ = net::del_addr(&mut self.ctl, l.index, a);
                }
                Ok(())
            }
            ["ip", "route", rest @ ..] | ["ipv6", "route", rest @ ..] => {
                let r = StaticRoute::parse(w[0] == "ipv6", rest)?;
                r.is_complete()?;
                let same = |o: &StaticRoute| (&o.vrf, o.table, o.prefix, o.from, o.gateway, &o.ifname, o.blackhole) == (&r.vrf, r.table, r.prefix, r.from, r.gateway, &r.ifname, r.blackhole);
                self.conf.statics.retain(|o| !same(o));
                self.conf.statics.push(r);
                Ok(())
            }
            ["no", "ip", "route", rest @ ..] | ["no", "ipv6", "route", rest @ ..] => {
                let r = StaticRoute::parse(w[1] == "ipv6", rest)?;
                let any = r.is_complete().is_err();
                let n = self.conf.statics.len();
                self.conf.statics.retain(|o| {
                    let hit = (&o.vrf, o.table, o.prefix, o.from) == (&r.vrf, r.table, r.prefix, r.from) && (any || (o.gateway, &o.ifname, o.blackhole) == (r.gateway, &r.ifname, r.blackhole));
                    !hit
                });
                if n == self.conf.statics.len() { Err(CmdError::Absent("no such route")) } else { Ok(()) }
            }
            ["fpm", "address", a, rest @ ..] => {
                let port = match rest {
                    [] => Some(fpm::PORT),
                    ["port", p] => p.parse().ok().filter(|p| *p != 0),
                    _ => return Err(CmdError::Unknown),
                };
                match (a.parse::<IpAddr>(), port) {
                    (Ok(a), Some(p)) => {
                        self.conf.fpm = Some((a, p).into());
                        Ok(())
                    }
                    _ => Err("expected: fpm address ADDRESS [port (1-65535)]".into()),
                }
            }
            ["no", "fpm", "address", ..] => {
                self.conf.fpm = None;
                Ok(())
            }
            ["mpls", "lsp", rest @ ..] if !rest.is_empty() => self.configure_lsp(true, rest),
            ["no", "mpls", "lsp", rest @ ..] if !rest.is_empty() => self.configure_lsp(false, rest),
            ["mpls", "label", "bind", p, l] => self.configure_binding(p, Some(l)),
            ["no", "mpls", "label", "bind", p, ..] => self.configure_binding(p, None),
            ["mpls", "label", "dynamic-block", a, b] => match (a.parse(), b.parse()) {
                (Ok(a), Ok(b)) if a < b && a >= *Labels::DYNAMIC.start() && b <= *Labels::DYNAMIC.end() => {
                    self.pool.dynamic = (a, b);
                    self.conf.label_block = Some((a, b));
                    Ok(())
                }
                _ => Err("invalid range".into()),
            },
            ["no", "mpls", "label", "dynamic-block", ..] => {
                self.pool.dynamic = DYNAMIC;
                self.conf.label_block = None;
                Ok(())
            }
            ["pbr-map", name, "seq", n, "no", rest @ ..] => self.configure_pbr(name, n, false, rest),
            ["pbr-map", name, "seq", n, rest @ ..] => self.configure_pbr(name, n, true, rest),
            ["no", "pbr-map", name, "seq", n] => self.configure_pbr(name, n, false, &[]),
            ["no", "pbr-map", name] => {
                self.conf.pbr_maps.retain(|k, _| k.0 != *name);
                Ok(())
            }
            ["nexthop-group", name, "no", rest @ ..] => self.configure_nexthop_group(name, false, rest),
            ["nexthop-group", name, rest @ ..] => self.configure_nexthop_group(name, true, rest),
            ["no", "nexthop-group", name] => self.configure_nexthop_group(name, false, &[]),
            ["pbr", "table", "range", a, _] => {
                self.conf.pbr_table = Some(a.parse().ok().filter(|t| *t >= pbr::FIRST_TABLE).ok_or("invalid table")?);
                Ok(())
            }
            ["no", "pbr", "table", "range", ..] => {
                self.conf.pbr_table = None;
                Ok(())
            }
            ["ip", "table", "range", a, b] => {
                let n = |t: &str| t.parse::<u32>().ok().filter(|t| *t != 0 && !(253..=255).contains(t));
                self.conf.table_range = Some(n(a).zip(n(b)).filter(|(a, b)| a <= b).ok_or("invalid range of tables")?);
                Ok(())
            }
            ["no", "ip", "table", "range", ..] => {
                self.conf.table_range = None;
                Ok(())
            }
            ["segment-routing"] => Ok(()),
            ["segment-routing", "srv6", rest @ ..] => match rest.iter().position(|x| *x == "no") {
                Some(i) => self.configure_srv6(false, &[&rest[..i], &rest[i + 1..]].concat()),
                None => self.configure_srv6(true, rest),
            },
            ["segment-routing", "no", rest @ ..] | ["no", "segment-routing", rest @ ..] => match rest {
                [] => self.configure_srv6(false, &[]),
                ["srv6", rest @ ..] => self.configure_srv6(false, rest),
                _ => Err(CmdError::Unknown),
            },
            ["ip", "forwarding"] | ["no", "ip", "forwarding"] => {
                let on = w[0] != "no";
                if !self.waiting {
                    forwarding(false, on)?;
                }
                self.conf.forward4 = Some(on);
                Ok(())
            }
            ["ipv6", "forwarding"] | ["no", "ipv6", "forwarding"] => {
                let on = w[0] != "no";
                if !self.waiting {
                    forwarding(true, on)?;
                }
                self.conf.forward6 = Some(on);
                Ok(())
            }
            ["ip" | "ipv6", "import-table", rest @ ..] if !rest.is_empty() => self.configure_import(true, w[0] == "ipv6", rest),
            ["no", "ip" | "ipv6", "import-table", rest @ ..] if !rest.is_empty() => self.configure_import(false, w[1] == "ipv6", rest),
            ["allow-external-route-update"] | ["no", "allow-external-route-update"] => {
                self.conf.external_updates = w[0] != "no";
                if !self.conf.external_updates {
                    // Take back what was given up.
                    let lost: Vec<_> = self.foreign.keys().filter(|k| k.2 == rib::KERNEL_METRIC && self.rib.gave_up(k.0, &k.1)).copied().collect();
                    lost.into_iter().for_each(|k| self.del_foreign(k));
                }
                Ok(())
            }
            // Of what it changes, only the resolution of next hops is our business.
            ["zebra", "route-map" | "nexthop-group" | "nexthop", ..] | ["no", "zebra", "route-map" | "nexthop-group" | "nexthop", ..]
            | ["mpls", "fec", ..] | ["no", "mpls", "fec", ..] | ["fpm", _] | ["no", "fpm", _] => {
                let (on, w) = if w[0] == "no" { (false, &w[1..]) } else { (true, &w[..]) };
                self.configure_tuning(on, w)
            }
            ["frr", "defaults", p] => {
                self.conf.datacenter = *p == "datacenter";
                Ok(())
            }
            ["no", "frr", "defaults", ..] => {
                self.conf.datacenter = false;
                Ok(())
            }
            ["evpn", "mh", rest @ ..] => self.configure_multihoming(true, rest),
            ["no", "evpn", "mh", rest @ ..] => self.configure_multihoming(false, rest),
            ["evpn", "accept-bgp-seq"] => {
                self.conf.keep_newer_macs = false;
                Ok(())
            }
            ["no", "evpn", "accept-bgp-seq"] => {
                self.conf.keep_newer_macs = true;
                Ok(())
            }
            ["zebra", "protodown", "reason-bit", b] => {
                self.conf.protodown_bit = Some(b.parse().ok().filter(|b| *b < 32).ok_or("invalid bit")?);
                Ok(())
            }
            ["no", "zebra", "protodown", "reason-bit", ..] => {
                self.conf.protodown_bit = None;
                Ok(())
            }
            ["no", "debug", rest @ ..] => self.configure_debug(false, rest),
            ["debug", rest @ ..] => self.configure_debug(true, rest),
            ["router-id", ..] | ["no", "router-id", ..] | ["ip" | "ipv6", "router-id" | "protocol" | "nht", ..] | ["no", "ip" | "ipv6", "router-id" | "protocol" | "nht", ..] => {
                let (on, w) = if w[0] == "no" { (false, &w[1..]) } else { (true, &w[..]) };
                match w {
                    [rest @ .., "vrf", v] if !rest.is_empty() => self.configure_vrf(on, v, rest),
                    w => self.configure_vrf(on, "default", w),
                }
            }
            _ => Err(CmdError::Unknown),
        }
    }

    /// The next line may create it again. It must not take our own deletion for one on the system.
    fn delete_link(&mut self, index: u32) -> Result<(), CmdError> {
        let r = net::delete_link(&mut self.ctl, index);
        self.drain();
        r.map_err(|e| e.to_string().into())
    }

    /// Try again what was refused earlier.
    fn retry(&mut self, name: &str) {
        if let Some(s) = self.ifs.get_mut(name) {
            s.again = true;
        }
    }

    fn add_vrf_conf(&mut self, name: &str, table: Option<u32>) -> Result<(), CmdError> {
        if name == "default" {
            return if table.is_some() { Err("the default VRF uses table 254".into()) } else { Ok(()) };
        }
        let existing = self.net.by_name(name);
        if existing.is_some_and(|l| !l.is_vrf()) {
            return Err(format!("{name} is an interface, not a VRF").into());
        }
        let current = existing.map(|l| l.table);
        if let (Some(t), Some(c)) = (table, current) {
            if t != c {
                return Err(format!("VRF {name} uses table {c}; delete it first to change that").into());
            }
        }
        let used = |t: u32| {
            self.net.links.values().any(|l| l.is_vrf() && l.table == t && l.name != name)
                || self.conf.vrfs.iter().any(|(n, o)| *o == t && n != name)
        };
        if let Some(t) = table.filter(|t| used(*t)) {
            return Err(format!("table {t} belongs to another VRF").into());
        }
        let t = table.or(current).or(self.conf.vrfs.get(name).copied());
        let t = t.unwrap_or_else(|| (1001..).find(|t| !used(*t)).expect("a free table"));
        self.conf.vrfs.insert(name.into(), t);
        // This is newer than its deletion on the system.
        self.vrf_gone.remove(name);
        self.retry(name);
        Ok(())
    }

    fn configure_if(&mut self, name: &str, w: &[&str], line: &str) -> Result<(), CmdError> {
        let name = check_name(name)?;
        let index = self.net.by_name(&name).map(|l| l.index);
        let master = self.net.by_name(&name).map_or(0, |l| l.master);
        let was_there = self.conf.ifs.contains_key(&name);
        let ctl = &mut self.ctl;
        let c = self.conf.ifs.entry(name.clone()).or_default();
        let s = self.ifs.entry(name.clone()).or_default();
        s.again = true;
        let text = |e: NlError| e.to_string();
        let r: Result<(), String> = match w {
            ["type", k @ ..] => parse_kind(k).and_then(|k| {
                if index.is_some() && c.kind.as_ref().is_some_and(|o| *o != k) {
                    return Err(format!("delete {name} first to change its type"));
                }
                c.kind = Some(k);
                c.up = c.up.or(Some(true));
                // This is newer than its deletion on the system. The same goes for addresses.
                s.gone = None;
                Ok(())
            }),
            ["shutdown"] => {
                c.up = Some(false);
                Ok(())
            }
            ["no", "shutdown"] => {
                c.up = Some(true);
                if let Some(s) = self.ifs.get_mut(&name) {
                    s.lowered = None;
                }
                Ok(())
            }
            ["mtu", m] => m.parse().map(|m| c.mtu = Some(m)).map_err(|_| "invalid MTU".into()),
            ["no", "mtu", ..] => {
                c.mtu = None;
                Ok(())
            }
            ["mac-address", m] => parse_mac(m).map(|m| c.mac = Some(m)),
            ["no", "mac-address", ..] => {
                c.mac = None;
                Ok(())
            }
            ["description", ..] => {
                let at = line.find(" description ").map_or(line.len(), |i| i + 13);
                c.descr = Some(line[at..].trim().into());
                Ok(())
            }
            ["no", "description", ..] => {
                c.descr = None;
                index.map_or(Ok(()), |i| {
                    s.seen.iter_mut().for_each(|o| o.alias.clear());
                    self.net.links.entry(i).and_modify(|l| l.alias.clear());
                    net::set_alias(ctl, i, "").map_err(text)
                })
            }
            ["mpls", "enable"] => {
                c.mpls = Some(true);
                Ok(())
            }
            ["mpls", "disable"] => {
                c.mpls = Some(false);
                Ok(())
            }
            ["no", "mpls", ..] => {
                // Unlike FRR do not go on accepting labels because of what is not configured.
                if c.mpls.take() == Some(true) {
                    let _ = sysctl(&format!("net/mpls/conf/{name}/input"), false);
                }
                Ok(())
            }
            ["evpn", "mh", "es-id", n] => match (evpn::parse_esi(n), n.parse::<u32>()) {
                (Some(e), _) => {
                    c.es_id = Some(EsId::Esi(e));
                    Ok(())
                }
                (_, Ok(n)) if (1..1 << 24).contains(&n) => {
                    c.es_id = Some(EsId::Local(n));
                    Ok(())
                }
                _ => Err("invalid segment identifier".into()),
            },
            ["evpn", "mh", "es-sys-mac", m] => parse_mac(m).map(|m| c.es_sys_mac = Some(m)),
            ["evpn", "mh", "es-df-pref", p] => p.parse().map(|p| c.df_pref = Some(p)).map_err(|_| "invalid preference".into()),
            ["evpn", "mh", "uplink"] => {
                c.uplink = true;
                Ok(())
            }
            ["evpn", "mh", "bypass"] => {
                c.es_bypass = true;
                Ok(())
            }
            ["no", "evpn", "mh", what @ ("es-id" | "es-sys-mac" | "es-df-pref" | "uplink" | "bypass"), ..] => {
                match *what {
                    "es-id" => c.es_id = None,
                    "es-sys-mac" => c.es_sys_mac = None,
                    "es-df-pref" => c.df_pref = None,
                    "bypass" => c.es_bypass = false,
                    _ => c.uplink = false,
                }
                Ok(())
            }
            ["ipv6", "nd", rest @ ..] | ["no", "ipv6", "nd", rest @ ..] => match c.nd.configure(w[0] != "no", rest) {
                Some(r) => r,
                None => return Err(CmdError::Unknown),
            },
            ["pbr-policy", m] => {
                c.pbr_policy = Some(m.to_string());
                Ok(())
            }
            ["no", "pbr-policy", ..] => {
                c.pbr_policy = None;
                Ok(())
            }
            ["master", m] => check_name(m).map(|m| c.master = Some(m)),
            ["no", "master" | "vrf", ..] => {
                c.master = None;
                index.filter(|_| master != 0).map_or(Ok(()), |i| {
                    // Not to be taken for a change on the system, if another one follows.
                    s.seen.iter_mut().for_each(|o| o.master = 0);
                    net::set_master(ctl, i, 0).map_err(text)
                })
            }
            ["bandwidth", b] => b.parse().ok().filter(|b| (1..=1_000_000).contains(b)).map(|b| c.bandwidth = Some(b)).ok_or("invalid bandwidth".into()),
            ["no", "bandwidth", ..] => {
                c.bandwidth = None;
                Ok(())
            }
            ["multicast", on @ ("enable" | "disable")] => {
                c.multicast = Some(*on == "enable");
                Ok(())
            }
            ["multicast"] | ["no", "multicast", ..] => {
                c.multicast = (w[0] != "no").then_some(true);
                Ok(())
            }
            ["ip", "address", a, "peer", p] | ["ip", "address", a, "peer", p, "label", _] => {
                let label = w.get(6).map(|l| l.to_string());
                match (a.parse::<Ipv4Addr>(), p.parse::<Cidr>()) {
                    (Ok(a), Ok(Cidr { addr: IpAddr::V4(p), len })) => {
                        let a = Cidr { addr: a.into(), len };
                        s.applied.remove(&a);
                        c.addrs.insert(a);
                        c.addr_options.insert(a, AddrOptions { peer: Some(p), label });
                        Ok(())
                    }
                    _ => Err("expected: ip address A.B.C.D peer A.B.C.D/M".into()),
                }
            }
            ["ip", "address", a, "label", l] => a.parse::<Cidr>().map(|a| {
                s.applied.remove(&a);
                c.addrs.insert(a);
                c.addr_options.insert(a, AddrOptions { peer: None, label: Some(l.to_string()) });
            }),
            ["ip" | "ipv6", "address", a] => a.parse::<Cidr>().and_then(|a| {
                if a.addr.is_ipv6() != (w[0] == "ipv6") {
                    return Err(format!("{a} is of the wrong address family"));
                }
                s.applied.remove(&a);
                c.addrs.insert(a);
                Ok(())
            }),
            ["no", "ip" | "ipv6", "address", a, rest @ ..] if matches!(rest, [] | ["label", _] | ["peer", _, ..]) => match rest {
                ["peer", p, ..] => p.parse::<Cidr>().and_then(|p| format!("{a}/{}", p.len).parse()),
                _ => a.parse::<Cidr>(),
            }.and_then(|a| {
                let known = c.addrs.remove(&a);
                c.addr_options.remove(&a);
                s.applied.remove(&a);
                // Also deletes addresses that were not configured here.
                match index.map(|i| net::del_addr(ctl, i, a)) {
                    Some(Err(e)) if e.errno != libc::EADDRNOTAVAIL => Err(e.to_string()),
                    Some(Err(_)) | None if !known => Err(NO_ADDRESS.into()),
                    _ => Ok(()),
                }
            }),
            _ => {
                if !was_there {
                    self.conf.ifs.remove(&name);
                }
                return Err(CmdError::Unknown);
            }
        };
        if r.is_err() && !was_there {
            self.conf.ifs.remove(&name);
        }
        r.map_err(|e| if e == NO_ADDRESS { CmdError::Absent(NO_ADDRESS) } else { CmdError::Failed(e) })
    }

    fn sync_fpm(&mut self) {
        let without = self.conf.fpm_without;
        if self.export.as_ref().map(|e| e.to) == self.conf.fpm && self.export.as_ref().is_none_or(|e| e.without == without) {
            return;
        }
        self.export = None;
        if let Some(to) = self.conf.fpm {
            match Export::start(to, without, self.tap.clone(), self.opt.on_thread_start.clone()) {
                Ok(e) => self.export = Some(e),
                Err(e) => crate::log!("FPM: {e}"),
            }
        }
    }

    fn json_fpm(&self) -> Json {
        let Some(e) = &self.export else { return json!({ "configured": false }) };
        json!({
            "configured": true, "address": e.to.ip().to_string(), "port": e.to.port() as u32, "connected": e.feed.connected(),
            "connections": e.feed.connects.load(Ordering::Relaxed), "messagesSent": e.feed.messages.load(Ordering::Relaxed),
        })
    }

    fn show(&self, w: &[&str]) -> Result<String, CmdError> {
        use std::fmt::Write;
        let mut s = String::new();
        if let [w @ .., "json"] = w {
            return self.show_json(w);
        }
        match w {
            ["running-config"] => return Ok(self.conf.render()),
            ["vrf"] => {
                for v in self.sent_vrfs.values() {
                    let members: Vec<&str> = self.net.links.values().filter(|l| !l.is_vrf() && v.id.0 != 0 && l.master == v.id.0).map(|l| l.name.as_str()).collect();
                    let origin = if v.id.0 == 0 || self.conf.vrfs.contains_key(&v.name) { "" } else { " (system)" };
                    let _ = writeln!(s, "vrf {} id {} table {}{origin} {}", v.name, v.id.0, v.table, members.join(" "));
                }
                for (n, t) in self.conf.vrfs.iter().filter(|(n, _)| self.net.by_name(n).is_none()) {
                    let _ = writeln!(s, "vrf {n} table {t} inactive");
                }
            }
            ["memory"] | ["zebra"] => {
                let r = self.rib.stats();
                let _ = writeln!(s, "IPv4 prefixes          {}", r.routes4);
                let _ = writeln!(s, "IPv6 prefixes          {}", r.routes6);
                let _ = writeln!(s, "Prefix tables          {:.1} MiB", r.table_bytes as f64 / 1048576.0);
                let _ = writeln!(s, "Distinct paths         {}", r.paths);
                let _ = writeln!(s, "Next hop groups        {}", r.groups);
                let _ = writeln!(s, "Kernel next hops       {}", r.nexthops);
                let _ = writeln!(s, "Waiting for the kernel {}", r.queued + self.in_flight);
                let _ = writeln!(s, "Failed installations   {}", self.rib.failed);
            }
            ["fpm", "status" | "counters"] => match &self.export {
                None => s += "FPM is not configured\n",
                Some(e) => {
                    let _ = writeln!(s, "FPM {} {}", e.to, if e.feed.connected() { "connected" } else { "not connected" });
                    let _ = writeln!(s, "Connections   {}\nMessages sent {}", e.feed.connects.load(Ordering::Relaxed), e.feed.messages.load(Ordering::Relaxed));
                }
            },
            ["evpn", rest @ ..] => return self.show_evpn(rest),
            ["pbr", rest @ ..] => return self.show_pbr(rest),
            ["ipv6", "nd", "ra-interfaces", ..] => return Ok(self.show_ra(&|_| true)),
            ["segment-routing", "srv6", rest @ ..] => return self.show_srv6(rest),
            ["mpls", "table"] => return Ok(self.show_mpls()),
            ["label-table"] => {
                let _ = writeln!(s, "Dynamic labels: {} to {}", self.pool.dynamic.0, self.pool.dynamic.1);
                for (a, b, p) in self.pool.iter() {
                    let _ = writeln!(s, "{a}-{b} {}", p.name());
                }
            }
            _ => return Err("expected: show interface [NAME|brief] | vrf | ip route ... | ipv6 route ... | nexthop-group | running-config | memory".into()),
        }
        Ok(s)
    }

    /// `show ip (route|fib) [vrf NAME|all] [table N] [WHICH] [json]`
    fn show_route(&self, v6: bool, fib: bool, w: &[&str]) -> Reply {
        self.routes(v6, fib, w).unwrap_or_else(|e| Reply::Text(Err(e.into())))
    }

    fn routes(&self, v6: bool, fib: bool, w: &[&str]) -> Result<Reply, String> {
        let (mut json, mut summary, mut all) = (false, false, false);
        let mrib = w.contains(&"mrib");
        let number = |s: &str| s.parse::<u32>().is_ok();
        let mut vrfs = vec![0];
        let mut want: Vec<Box<dyn Fn(&Prefix, Proto, u32) -> bool>> = vec![];
        let mut address = None;
        // Routes of the system take part in the selection, but are not ours to list.
        // They are shown to those who ask for them, or for something certain.
        let mut system = false;
        let (mut brief, mut ids, mut counts, mut by_prefix, mut local, mut one) = (false, false, false, false, false, false);
        // Number of next hops, and which rows are of interest.
        let mut ecmp: Option<(std::cmp::Ordering, usize)> = None;
        let mut failed = false;
        let mut i = 0;
        while i < w.len() {
            let arg = || w.get(i + 1).copied().ok_or(format!("'{}' needs a value", w[i]));
            let mut words = 1;
            match w[i] {
                "json" => json = true,
                "brief" if json => brief = true,
                "summary" if i > 0 && w[i - 1] == "nexthop-group" => counts = true,
                "summary" => summary = true,
                "prefix" if summary => by_prefix = true,
                "failed" => failed = true,
                "ecmp-count" if counts => {
                    words = 3;
                    let how = match arg()? {
                        "eq" => std::cmp::Ordering::Equal,
                        "lt" => std::cmp::Ordering::Less,
                        "gt" => std::cmp::Ordering::Greater,
                        x => return Err(format!("unknown word '{x}'")),
                    };
                    ecmp = Some((how, w.get(i + 2).and_then(|n| n.parse().ok()).ok_or("'ecmp-count' needs a number")?));
                }
                // Our own addresses are no routes here, but this says which there are.
                "local" => local = true,
                // Protocols that do not exist here.
                "sharp" | "vnc" | "vnc-direct" | "pbr" | "table-direct" => want.push(Box::new(|_, _, _| false)),
                "ospf" if w.get(i + 1).is_some_and(|n| number(n)) => return Err("routes do not tell which instance of OSPF they are from".into()),
                "mrib" => {}
                // There is one, for the default VRF.
                "vrf" | "table" if mrib && arg().is_ok_and(|a| w[i] == "table" && number(a) && a != "254" || w[i] == "vrf" && !matches!(a, "all" | "default")) => return Err("only the default VRF has a multicast RIB".into()),
                "nexthop-group" => ids = true,
                "vrf" => {
                    words = 2;
                    match arg()? {
                        "all" => (all, vrfs) = (true, self.sent_vrfs.keys().copied().collect()),
                        n => vrfs = vec![self.sent_vrfs.values().find(|v| v.name == n).ok_or(format!("no VRF {n}"))?.id.0],
                    }
                }
                // Without a number it is the protocol of that name.
                "table" if arg().is_ok_and(|t| t == "all" || number(t)) => {
                    words = 2;
                    let t = arg()?;
                    if t == "all" {
                        (all, vrfs) = (true, self.rib.table_sizes().iter().map(|t| t.0).collect());
                    } else {
                        system = true;
                        vrfs = vec![t.parse().ok().and_then(|t| self.vrf_of_table(t)).ok_or(format!("no routes in table {t}"))?];
                    }
                }
                "tag" => {
                    words = 2;
                    let t: u32 = arg()?.parse().map_err(|_| "invalid tag")?;
                    want.push(Box::new(move |_, _, tag| tag == t));
                }
                // Shorter than its class.
                "supernets-only" => want.push(Box::new(|p, _, _| match p.addr() {
                    IpAddr::V4(a) => p.len() < match a.octets()[0] {
                        0..=127 => 8,
                        128..=191 => 16,
                        _ => 24,
                    },
                    _ => false,
                })),
                x => {
                    if let Some(proto) = ::filter::parse_proto(x) {
                        system |= proto == Proto::Kernel;
                        want.push(Box::new(move |_, r, _| r == proto));
                    } else if let Ok(p) = x.parse::<Prefix>().map_err(|_| ()).and_then(|p| if x.contains('/') { Ok(p) } else { Err(()) }) {
                        system = true;
                        if w.get(i + 1) == Some(&"longer-prefixes") {
                            words = 2;
                            want.push(Box::new(move |q, _, _| q.len() >= p.len() && p.contains(q.addr())));
                        } else {
                            one = true;
                            want.push(Box::new(move |q, _, _| *q == p));
                        }
                    } else if let Ok(a) = x.parse::<IpAddr>() {
                        (address, system, one) = (Some(a), true, true);
                    } else {
                        return Err(format!("unknown word '{x}'"));
                    }
                }
            }
            i += words;
        }
        if mrib {
            (all, vrfs) = (false, vec![rib::MULTICAST]);
        }
        let name = |i: u32| self.net.name(i);
        let views: Vec<RouteView> = vrfs.iter().map(|vrf| {
            let hit = address.map(|a| self.rib.covering(*vrf, a));
            let hidden = std::cell::Cell::new(0);
            let fits = |p: &Prefix, r: Proto, tag: u32| {
                let fits = p.is_ipv6() == v6 && hit.is_none_or(|h| h == Some(*p)) && want.iter().all(|f| f(p, r, tag));
                let hide = fits && r == Proto::Kernel && !system;
                hidden.set(hidden.get() + hide as usize);
                fits && !hide
            };
            let mut v = self.rib.view(*vrf, &fits, &name, json);
            for (id, _) in self.rib.sources(*vrf).into_iter().filter(|_| v6 && address.is_none()) {
                // Not the copies that the kernel needs.
                let s = self.rib.view(id, |p, r, tag| r != Proto::Table && fits(p, r, tag), &name, json);
                v.rows.extend(s.rows);
                v.paths.extend(s.paths);
            }
            v.hidden = hidden.get();
            if local {
                v = self.local_routes(*vrf, v6, &want, json);
            }
            if fib {
                v.rows.retain(|r| r.mark == '*');
            }
            if failed {
                v.rows.retain(|r| r.mark == 'r');
            }
            if let Some((how, n)) = ecmp {
                v.rows.retain(|r| v.paths[&r.path].hops.0.cmp(&n) == how);
            }
            let extra = vrf & rib::INTERNAL != 0;
            let table = if *vrf == rib::MULTICAST { 0 } else if extra { vrf & !rib::INTERNAL } else { self.sent_vrfs.get(vrf).map_or(254, |v| v.table) };
            let vrf = if extra { 0 } else { *vrf };
            RouteView { vrf: (vrf, self.net.vrf_name(vrf), table), json, titled: all, detail: one && !counts, ids, counts, brief, ..v }
        }).collect();
        if !summary {
            return Ok(Reply::Routes(views));
        }
        let mut s = String::new();
        let mut j = vec![];
        for v in &views {
            let mut n: BTreeMap<Proto, (usize, usize)> = BTreeMap::new();
            // With `prefix` each one only counts once, for the route that is in use.
            let mut seen = HashSet::new();
            let mut rows: Vec<&rib::RouteRow> = v.rows.iter().collect();
            rows.sort_by_key(|r| !r.selected);
            for r in rows.into_iter().filter(|r| !by_prefix || seen.insert((r.prefix, r.from))) {
                let e = n.entry(v.paths[&r.path].proto).or_default();
                e.0 += 1;
                e.1 += (r.mark == '*') as usize;
            }
            let sum = |f: fn(&(usize, usize)) -> usize| n.values().map(f).sum::<usize>();
            let (rib, fib) = (sum(|x| x.0), sum(|x| x.1));
            if json {
                let one = |(p, (a, b)): (&Proto, &(usize, usize))| json!({ "type": p.name(), "rib": *a, "fib": *b });
                j.push((v.vrf.1.clone(), json!({ (if by_prefix { "prefixRoutes" } else { "routes" }): n.iter().map(one).collect::<Vec<_>>(), (if by_prefix { "prefixRoutesTotal" } else { "routesTotal" }): rib, (if by_prefix { "prefixRoutesTotalFib" } else { "routesTotalFib" }): fib })));
                continue;
            }
            s += &format!("{:<12}{:>10}{:>10}  (vrf {})\n", "Source", if by_prefix { "Prefixes" } else { "Routes" }, "FIB", v.vrf.1);
            for (p, (a, b)) in n {
                s += &format!("{:<12}{a:>10}{b:>10}\n", p.name());
            }
            s += &format!("{:<12}{rib:>10}{fib:>10}\n", "Total");
        }
        Ok(Reply::Text(Ok(match j.pop() {
            Some(last) if !all => format!("{}\n", last.1),
            Some(last) => {
                j.push(last);
                format!("{}\n", Json::from_iter(j))
            }
            None => s,
        })))
    }
}

impl Server {
    /// The addresses of this router, as if they were routes.
    fn local_routes(&self, vrf: u32, v6: bool, want: &[Box<dyn Fn(&Prefix, Proto, u32) -> bool>], json: bool) -> RouteView {
        let mut v = RouteView { local: true, ..RouteView::default() };
        for l in self.net.links.values().filter(|l| l.up() && self.net.vrf_of(l) == vrf) {
            for a in self.net.addrs(l.index) {
                let p = Prefix::host(a.cidr.addr);
                if p.is_ipv6() != v6 || a.cidr.is_link_local6() || !want.iter().all(|f| f(&p, Proto::Connected, 0)) {
                    continue;
                }
                v.rows.push(rib::RouteRow { prefix: p, from: None, path: l.index, selected: true, mark: '*', since: 0 });
                v.paths.entry(l.index).or_insert_with(|| {
                    let hop = json!({ "directlyConnected": true, "interfaceIndex": l.index, "interfaceName": l.name, "active": true, "fib": true });
                    let text = if json { format!("\"protocol\":\"local\",\"distance\":0,\"metric\":0,\"nexthops\":[{hop}]") } else { format!(" is directly connected, {}", l.name) };
                    rib::Shown { proto: Proto::Connected, distance: 0, metric: 0, tag: 0, group: None, hops: (1, 1), text }
                });
            }
        }
        v
    }
}

fn sysctl_is(path: &str) -> Option<bool> {
    std::fs::read_to_string(format!("/proc/sys/{path}")).ok().map(|v| v.trim() != "0")
}

/// Forwarding on all interfaces. The kernel passes the switch for all on to each interface
/// only when it changes; one that somebody has set differently before keeps its state.
fn forwarding(v6: bool, on: bool) -> Result<(), String> {
    let (all, each) = if v6 { ("net/ipv6/conf/all/forwarding", "net/ipv6/conf") } else { ("net/ipv4/ip_forward", "net/ipv4/conf") };
    // In a container this can be right already but not to be written.
    if sysctl_is(all) != Some(on) {
        // Without IPv6 in the kernel there is nothing to turn off.
        if !on && !std::path::Path::new("/proc/sys/net/ipv6").exists() && v6 {
            return Ok(());
        }
        sysctl(all, on)?;
    }
    let names = std::fs::read_dir(format!("/proc/sys/{each}")).into_iter().flatten().flatten().map(|e| e.file_name().to_string_lossy().into_owned());
    for path in names.map(|n| format!("{each}/{n}/forwarding")) {
        if sysctl_is(&path) == Some(!on) {
            if let Err(e) = sysctl(&path, on) {
                crate::log!("cannot switch forwarding: {e}");
            }
        }
    }
    Ok(())
}

fn sysctl(path: &str, on: bool) -> Result<(), String> {
    std::fs::write(format!("/proc/sys/{path}"), if on { "1" } else { "0" }).map_err(|e| format!("{path}: {e}"))
}

/// Do something unless it failed before. True if it succeeded now.
fn attempt<E: std::fmt::Display>(s: &mut IfState, name: &str, what: &str, f: impl FnOnce() -> Result<(), E>) -> bool {
    if s.failed.contains_key(what) {
        return false;
    }
    match f() {
        Ok(()) => true,
        Err(e) => {
            crate::log!("{name}: cannot {what}: {e}");
            s.failed.insert(what.into(), e.to_string());
            false
        }
    }
}

fn send_redistributed(c: &mut ClientState, all: &[(VrfId, RedistributedRoute)]) {
    let mut i = 0;
    while i < all.len() {
        let vrf = all[i].0;
        let n = all[i..].iter().take(4096).take_while(|r| r.0 == vrf).count();
        let routes: Vec<_> = all[i..i + n].iter().filter(|r| c.sub.redistribute.contains(&r.1.proto)).map(|r| r.1.clone()).collect();
        if !routes.is_empty() {
            (c.sink)(RibEvent::Redistribute { vrf, routes });
        }
        i += n;
    }
}

enum Event {
    Neigh(KNeigh, bool),
    /// Something about a bridge port has changed.
    PortVlans,
    /// One of our policy routing rules is gone.
    Rule,
    Link(Link),
    LinkGone(u32),
    Addr(u32, Addr),
    AddrGone(u32, Addr),
    /// `true`: replaced another route.
    Route(KRoute, bool),
    RouteGone(KRoute),
    /// One of ours that depends on the source address.
    SourceRouteGone(rib::SourceRoute),
    /// `true`: caused by ourselves.
    Nexthop(KNexthop, bool),
    NexthopGone(u32, bool),
}

fn parse_event(m: &Msg, our_pid: u32) -> Option<Event> {
    let ours = m.pid == our_pid;
    Some(match m.ty {
        libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH => Event::Neigh(KNeigh { ours, ..parse_neigh(m.body)? }, m.ty == libc::RTM_NEWNEIGH),
        libc::RTM_DELRULE => parse_rule(m.body).map(|_| Event::Rule)?,
        libc::RTM_NEWLINK if m.body.first() == Some(&(libc::AF_BRIDGE as u8)) => Event::PortVlans,
        libc::RTM_NEWLINK => Event::Link(parse_link(m.body)?),
        libc::RTM_DELLINK => Event::LinkGone(parse_link(m.body)?.index),
        libc::RTM_NEWADDR => parse_addr(m.body).map(|(i, a)| Event::Addr(i, a))?,
        libc::RTM_DELADDR => parse_addr(m.body).map(|(i, a)| Event::AddrGone(i, a))?,
        libc::RTM_NEWROUTE => Event::Route(parse_route(m.body)?, m.flags & nl::NLM_F_REPLACE != 0),
        libc::RTM_DELROUTE if net::parse_source_route(m.body).is_some() => Event::SourceRouteGone(net::parse_source_route(m.body)?),
        libc::RTM_DELROUTE => Event::RouteGone(parse_route(m.body)?),
        nl::RTM_NEWNEXTHOP => Event::Nexthop(parse_nexthop(m.body)?, ours),
        nl::RTM_DELNEXTHOP => Event::NexthopGone(parse_nexthop(m.body)?.id, ours),
        _ => return None,
    })
}
