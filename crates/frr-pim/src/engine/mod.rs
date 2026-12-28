//! The multicast routing engine of one VRF and address family.
//!
//! Everything it does to the outside goes through [`Io`], everything it learns
//! comes in through methods of [`Engine`], and time is a number it is told.
//!
//! The protocol state of a group is kept as sets of interfaces (`VifSet`), and
//! the macros of RFC 7761 (`joins`, `pim_include`, `inherited_olist`, ...) are
//! computed from them. An event changes the inputs and marks the entry dirty;
//! [`Engine::settle`] then recomputes it, compares with what neighbors and the
//! kernel were last told, and sends the difference. There are no incremental
//! updates that could drift.
//!
//! The fields of all that can be serialized are a format, see [`handover`].

mod autorp;
mod bsr;
mod clear;
pub mod config;
mod dense;
mod gm;
mod handover;
mod hello;
mod jp;
mod mlag;
mod msdp;
mod mtrace;
mod paths;
mod register;
mod rp;
mod rpf;
mod statics;
mod tib;
mod vxlan;
mod assert;
#[cfg(test)]
mod sim;

pub use autorp::{AnnouncedRp, AutoRpState};
pub use bsr::*;
pub use config::*;
pub use dense::{Dense, DenseState};
pub use gm::*;
pub use hello::Neighbor;
pub use mlag::{Mlag, MlagConfig, Pair, Role};
pub use msdp::{MsdpState, Peer, PeerState, Sa};
pub use paths::{Path, PathBfd, PathState};
pub use rp::{RpEntry, RpSource};
pub use rpf::{NextHop, Rpf, Route};
pub use statics::Fixed;
pub use tib::*;
pub use vxlan::Tunnel;

use crate::wire::{self, pim};
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Milliseconds since some moment before the engine was made. 0 means "not running"
/// where a timer is stored.
pub type Ms = u64;

/// A set of kernel multicast interfaces, by number.
pub type VifSet = u32;
/// The kernel's limit.
pub const MAX_VIFS: usize = 32;
/// The kernel's virtual interface for PIM Registers.
pub const REG_VIF: u8 = 0;

pub fn bit(v: u8) -> VifSet {
    1 << v
}
/// The members of a set.
pub fn vifs(mut s: VifSet) -> impl Iterator<Item = u8> {
    std::iter::from_fn(move || {
        if s == 0 {
            return None;
        }
        let v = s.trailing_zeros() as u8;
        s &= s - 1;
        Some(v)
    })
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Counters {
    pub packets: u64,
    pub bytes: u64,
    pub wrong_if: u64,
}

/// A packet to send.
#[derive(Clone, Copy, Debug)]
pub struct SendTo {
    /// 0: wherever the unicast route leads.
    pub ifindex: u32,
    pub src: IpAddr,
    pub dst: IpAddr,
    pub proto: u8,
    pub ttl: u8,
}

/// The engine's hands: sockets, the kernel's multicast forwarding and the RIB.
pub trait Io {
    fn send(&mut self, to: SendTo, data: &[u8]);
    fn vif_add(&mut self, vif: u8, ifindex: u32) -> Result<(), String>;
    fn vif_del(&mut self, vif: u8, ifindex: u32);
    /// `source` is unspecified for a (*,G) entry.
    fn mfc_set(&mut self, source: IpAddr, group: IpAddr, iif: u8, oifs: VifSet) -> Result<(), String>;
    fn mfc_del(&mut self, source: IpAddr, group: IpAddr);
    fn mfc_count(&mut self, source: IpAddr, group: IpAddr) -> Option<Counters>;
    /// Follow the unicast route to an address; answered with [`Engine::route`].
    fn track(&mut self, addr: IpAddr, on: bool);
    /// Join a group as a host does, or leave it.
    fn host_join(&mut self, ifindex: u32, group: IpAddr, source: Option<IpAddr>, on: bool) -> Result<(), String>;
    /// From UDP port 496 to the same port.
    fn send_autorp(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, ttl: u8, data: &[u8]);
    /// Connect to port 639 of an MSDP peer; [`Engine::msdp_connected`] tells of
    /// success. Then, and for connections accepted, [`Engine::msdp_data`] and
    /// [`Engine::msdp_closed`].
    fn msdp_connect(&mut self, _peer: IpAddr, _local: IpAddr, _password: Option<&str>) {}
    /// Take connections from a peer, or stop that. `false`: not possible for now.
    fn msdp_listen(&mut self, _peer: IpAddr, _local: IpAddr, _password: Option<&str>, _on: bool) -> bool {
        true
    }
    fn msdp_send(&mut self, _peer: IpAddr, _data: &[u8]) {}
    fn msdp_close(&mut self, _peer: IpAddr) {}
    /// Middle 32 bits of the time as in NTP.
    fn ntp_time(&mut self) -> u32 {
        0
    }
    fn log(&mut self, _message: &str) {}
    /// Follow a neighbor with BFD, or stop; [`Engine::bfd_down`] tells of a failure.
    fn bfd(&mut self, _ifindex: u32, _local: IpAddr, _peer: IpAddr, _on: Option<&BfdConfig>) {}
    /// What BFD says about a neighbor.
    fn bfd_info(&self, _ifindex: u32, _local: IpAddr, _peer: IpAddr) -> Option<bfd_api::SessionInfo> {
        None
    }
    /// Follow the gateway of a static route with BFD, or stop; [`Engine::path_event`]
    /// tells what it finds.
    fn bfd_path(&mut self, _p: &Path, _profile: Option<&str>, _on: bool) {}
    /// Tell the other router of an MLAG pair what an entry costs us and whether we are the
    /// forwarder, or that it is gone.
    fn mlag(&mut self, _source: IpAddr, _group: IpAddr, _entry: Option<(u32, bool)>) {}
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Match {
    /// There is no list of this name.
    Missing,
    Deny,
    /// With the prefix length in the rule that matched.
    Permit(u8),
}

/// Named filters, which are configured outside of the multicast protocols.
pub trait Filters {
    fn prefix_list(&self, name: &str, p: rib_api::Prefix) -> Match;
    /// All rules of a list, in order: the range, and whether it is permitted.
    fn prefix_list_rules(&self, _name: &str) -> Vec<(rib_api::Prefix, bool)> {
        vec![]
    }
    /// Extended access list for a source and group. `None` if there is no such list.
    fn access_list(&self, name: &str, s: IpAddr, g: IpAddr) -> Option<bool>;
    /// Route map with match on group, source, and interface.
    fn route_map(&self, name: &str, s: IpAddr, g: IpAddr, ifname: &str) -> Option<bool>;
}

/// No filters are configured.
pub struct NoFilters;
impl Filters for NoFilters {
    fn prefix_list(&self, _: &str, _: rib_api::Prefix) -> Match {
        Match::Missing
    }
    fn access_list(&self, _: &str, _: IpAddr, _: IpAddr) -> Option<bool> {
        None
    }
    fn route_map(&self, _: &str, _: IpAddr, _: IpAddr, _: &str) -> Option<bool> {
        None
    }
}

/// An interface as the system has it.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub ifindex: u32,
    pub name: String,
    pub up: bool,
    pub mtu: u32,
    pub loopback: bool,
    pub pointopoint: bool,
    pub multicast: bool,
    /// Address with host bits, prefix length, remote end.
    pub addrs: Vec<(IpAddr, u8, Option<IpAddr>)>,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct IfStats {
    pub hello_rx: u32, pub hello_tx: u32,
    pub join_rx: u32, pub join_tx: u32,
    pub prune_rx: u32, pub prune_tx: u32,
    pub register_rx: u32, pub register_tx: u32,
    pub register_stop_rx: u32, pub register_stop_tx: u32,
    pub assert_rx: u32, pub assert_tx: u32,
    pub bsm_rx: u32, pub bsm_tx: u32,
    pub graft_rx: u32, pub graft_tx: u32,
    pub graft_ack_rx: u32, pub graft_ack_tx: u32,
    pub state_refresh_rx: u32, pub state_refresh_tx: u32,
    /// Could not be decoded, or not from a neighbor.
    pub hello_errors: u32,
    /// Bootstrap messages refused: configured so, unicast, or another scope.
    pub bsm_refused: [u32; 3],
    pub errors: u32,
}

/// What the engine has done, for `show`.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Ops {
    /// Routes looked up, and events that made that necessary for many entries.
    pub lookups: u64,
    pub scans: u64,
    pub scan_at: Ms,
    pub mfc_adds: u64,
    pub mfc_add_at: Ms,
    pub mfc_dels: u64,
    pub mfc_del_at: Ms,
    pub since: Ms,
}

/// An interface that takes part in multicast routing.
#[derive(Serialize, Deserialize)]
pub struct Vif {
    pub vif: u8,
    pub link: Link,
    #[serde(skip, default = "handover::later")]
    pub conf: IfConfig,
    /// Our address in PIM messages: link-local for IPv6.
    pub addr: IpAddr,
    pub gen_id: u32,
    pub neighbors: BTreeMap<IpAddr, Neighbor>,
    /// The elected designated router; ourselves without neighbors.
    pub dr: IpAddr,
    pub dr_since: Ms,
    pub dr_changes: u32,
    pub since: Ms,
    hello_at: Ms,
    pub stats: IfStats,
    pub gm: Option<Box<GmIf>>,
    statics: BTreeSet<(IpAddr, Option<IpAddr>)>,
}

impl Vif {
    pub fn hello_at(&self) -> Ms {
        self.hello_at
    }
    pub fn is_dr(&self) -> bool {
        self.dr == self.addr
    }
    pub fn is_mine(&self, a: IpAddr) -> bool {
        self.addr == a || self.link.addrs.iter().any(|x| x.0 == a)
    }
    /// Is this address on the interface's subnet?
    pub fn on_link(&self, a: IpAddr) -> bool {
        self.link.addrs.iter().any(|(x, len, peer)| {
            peer.map_or_else(|| rib_api::Prefix::new(*x, *len).contains(a), |p| p == a || *x == a)
        })
    }
}

const HEAP_MIN: usize = 1024;

/// What the timer queue points to. The time in the queue is only a time to look:
/// the entry itself knows what is due.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Key {
    Hello(u8),
    Neighbors(u8),
    Star(IpAddr),
    Sg(IpAddr, IpAddr),
    GmIf(u8),
    Gm(u8, IpAddr),
    Bsr,
    AutoRp,
    Msdp,
    Vxlan,
    Paths,
}

pub struct Engine {
    pub v6: bool,
    pub now: Ms,
    pub conf: Config,
    /// By name: configuration can exist before the interface.
    pub if_conf: BTreeMap<String, IfConfig>,
    pub links: BTreeMap<u32, Link>,
    pub vifs: Vec<Option<Box<Vif>>>,
    pub groups: BTreeMap<IpAddr, Group>,
    pub io: Box<dyn Io>,
    pub filters: Box<dyn Filters>,
    pub last_error: Option<String>,
    pub ops: Ops,

    /// Interfaces on which we are the designated router.
    dr_set: VifSet,
    /// Interfaces with PIM, as opposed to IGMP or MLD only.
    pim_set: VifSet,
    /// Interfaces that allow dense mode.
    dense_set: VifSet,
    heap: BinaryHeap<Reverse<(Ms, Key)>>,
    /// Tidy the queue up when it has grown to this.
    heap_limit: usize,
    /// No timer runs out. What we have not read yet could have renewed it.
    pub hold: bool,
    rng: proto_rt::Rng,

    dirty: Vec<Dirty>,
    routes: HashMap<IpAddr, rpf::Tracked>,
    /// From the RIB's table for multicast, to the same addresses. Only those that there are.
    imported: HashMap<IpAddr, rpf::Route>,
    routes_changed: HashSet<IpAddr>,
    /// Neighbors or interfaces changed: look at the RPF of everything.
    all_changed: bool,
    rps_changed: bool,
    pub rps: rp::RpSet,
    out: jp::Queue,
    proxy_dirty: bool,
    pub bsr: Bsr,
    pub autorp: AutoRpState,
    pub msdp: MsdpState,
    fixed: BTreeMap<(IpAddr, IpAddr), Fixed>,
    /// By source and group; the source is unspecified for the receiving side.
    pub vxlan: BTreeMap<(IpAddr, IpAddr), Tunnel>,
    pub mlag: Mlag,
    /// Gateways of static routes that BFD follows.
    pub paths: BTreeMap<Path, PathState>,
    /// Gateways of static routes, for which we follow the unicast route.
    mrib_gateways: BTreeSet<IpAddr>,
    /// The last traceroute query.
    mtrace_last: Option<(IpAddr, u32)>,
    /// What was registered last: a hash without the TTL, and the TTL.
    registered: VecDeque<(u64, u8)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Dirty {
    Star(IpAddr),
    Sg(IpAddr, IpAddr),
}

impl Engine {
    pub fn new(v6: bool, seed: u64, io: Box<dyn Io>, filters: Box<dyn Filters>) -> Engine {
        let mut vifs = Vec::new();
        vifs.resize_with(MAX_VIFS, || None);
        Engine {
            v6,
            now: 1,
            conf: Config::default(),
            if_conf: BTreeMap::new(),
            links: BTreeMap::new(),
            vifs,
            groups: BTreeMap::new(),
            io,
            filters,
            last_error: None,
            ops: Ops::default(),
            dr_set: 0,
            pim_set: 0,
            dense_set: 0,
            heap: BinaryHeap::new(),
            heap_limit: HEAP_MIN,
            hold: false,
            rng: proto_rt::Rng::new(seed),
            dirty: vec![],
            routes: HashMap::new(),
            imported: HashMap::new(),
            routes_changed: HashSet::new(),
            all_changed: false,
            rps_changed: false,
            rps: Default::default(),
            out: Default::default(),
            proxy_dirty: false,
            bsr: Bsr::new(),
            autorp: Default::default(),
            msdp: Default::default(),
            fixed: BTreeMap::new(),
            vxlan: BTreeMap::new(),
            mlag: Mlag::default(),
            paths: BTreeMap::new(),
            mrib_gateways: BTreeSet::new(),
            mtrace_last: None,
            registered: VecDeque::new(),
        }
    }

    pub fn any(&self) -> IpAddr {
        if self.v6 { Ipv6Addr::UNSPECIFIED.into() } else { Ipv4Addr::UNSPECIFIED.into() }
    }
    /// ALL-PIM-ROUTERS.
    fn all_routers(&self) -> IpAddr {
        if self.v6 { Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 0xd).into() } else { Ipv4Addr::new(224, 0, 0, 13).into() }
    }

    /// A number below `n`.
    fn random(&mut self, n: u64) -> u64 {
        self.rng.range(0, n.max(1) - 1)
    }

    pub fn vif(&self, v: u8) -> Option<&Vif> {
        self.vifs[v as usize].as_deref()
    }
    fn vif_mut(&mut self, v: u8) -> Option<&mut Vif> {
        self.vifs[v as usize].as_deref_mut()
    }
    pub fn active(&self) -> impl Iterator<Item = &Vif> {
        self.vifs.iter().flatten().map(|v| &**v)
    }
    pub fn vif_by_index(&self, ifindex: u32) -> Option<&Vif> {
        self.active().find(|v| v.link.ifindex == ifindex)
    }
    /// An address of this router, on an interface with multicast routing?
    pub fn is_me(&self, a: IpAddr) -> bool {
        self.active().any(|v| v.is_mine(a))
    }
    pub fn vif_name(&self, v: u8) -> &str {
        match self.vif(v) {
            Some(x) => &x.link.name,
            None if v == REG_VIF => self.reg_link().map_or(if self.v6 { "pim6reg" } else { "pimreg" }, |l| &l.name),
            None => "<unknown>",
        }
    }

    /// The kernel's interface for Registers, which has the number of the routing
    /// table in its name.
    pub fn reg_link(&self) -> Option<&Link> {
        let base = if self.v6 { "pim6reg" } else { "pimreg" };
        self.links.values().find(|l| l.name.strip_prefix(base).is_some_and(|n| n.bytes().all(|b| b.is_ascii_digit())))
    }

    /// A prefix list that is missing permits nothing, as in FRR.
    fn permits(&self, list: &str, a: IpAddr) -> bool {
        matches!(self.filters.prefix_list(list, rib_api::Prefix::host(a)), Match::Permit(_))
    }
    /// Does the multicast boundary of an interface stop this? Unlike elsewhere,
    /// lists that do not exist stop nothing.
    fn filtered(&self, v: u8, s: IpAddr, g: IpAddr) -> bool {
        let Some(x) = self.vif(v) else { return false };
        x.conf.boundary_oil.as_ref().is_some_and(|l| self.filters.prefix_list(l, rib_api::Prefix::host(g)) == Match::Deny)
            || x.conf.boundary.as_ref().is_some_and(|l| self.filters.access_list(l, s, g) == Some(false))
    }

    // ---- Time ----

    fn at(&mut self, when: Ms, k: Key) {
        self.heap.push(Reverse((when, k)));
        if self.heap.len() >= self.heap_limit {
            self.tidy_heap();
        }
    }
    /// What is removed or due earlier leaves its old place in the queue behind.
    /// With holdtimes of minutes and members that come and go this adds up.
    fn tidy_heap(&mut self) {
        let mut h = std::mem::take(&mut self.heap);
        h.retain(|Reverse((t, k))| {
            let queued = match k {
                Key::Star(g) => self.groups.get(g).and_then(|e| e.star.as_ref()).map(|x| x.e.queued),
                Key::Sg(s, g) => self.groups.get(g).and_then(|e| e.sources.get(s)).map(|x| x.e.queued),
                Key::Gm(v, g) => self.vif(*v).and_then(|x| x.gm.as_ref()).and_then(|m| m.groups.get(g)).map(|e| e.queued),
                _ => return true,
            };
            queued == Some(*t)
        });
        self.heap_limit = (2 * h.len()).max(HEAP_MIN);
        h.shrink_to(self.heap_limit);
        self.heap = h;
    }

    /// When [`Engine::advance`] has to be called next.
    pub fn deadline(&self) -> Option<Ms> {
        if self.hold { Some(self.now) } else { self.heap.peek().map(|e| e.0 .0) }
    }

    /// Set the clock and run all timers that are due.
    pub fn advance(&mut self, now: Ms) {
        self.now = self.now.max(now);
        while let Some(Reverse((t, k))) = self.heap.peek().copied() {
            if t > self.now || self.hold {
                break;
            }
            // The same can be in it more than once.
            while self.heap.peek() == Some(&Reverse((t, k))) {
                self.heap.pop();
            }
            match k {
                Key::Hello(v) => self.hello_timer(v),
                Key::Neighbors(v) => self.neighbor_timer(v),
                Key::Star(g) => self.star_timer(g),
                Key::Sg(s, g) => self.sg_timer(s, g),
                Key::GmIf(v) => self.gm_if_timer(v),
                Key::Gm(v, g) => self.gm_timer(v, g),
                Key::Bsr => self.bsr_timer(),
                Key::AutoRp => self.autorp_timer(),
                Key::Msdp => self.msdp_timer(),
                Key::Vxlan => self.vxlan_timer(),
                Key::Paths => self.path_timer(),
            }
        }
        self.settle();
    }

    // ---- Interfaces ----

    pub fn link(&mut self, mut l: Link) {
        let i = l.ifindex;
        // We use the first address. That the others come in another order is no reason for
        // another choice.
        if let Some(o) = self.links.get(&i).filter(|o| o.addrs.len() == l.addrs.len() && o.addrs.iter().all(|a| l.addrs.contains(a))) {
            l.addrs.clone_from(&o.addrs);
        }
        if self.links.get(&i) != Some(&l) {
            let addrs = self.links.insert(i, l).map(|o| (o.up, o.addrs)) != self.links.get(&i).map(|l| (l.up, l.addrs.clone()));
            self.sync_vif(i);
            if addrs {
                if self.conf.cand_bsr.is_some() || self.conf.cand_rp.is_some() {
                    self.candidates_changed();
                }
                if self.mapping_agent() != self.autorp.agent {
                    self.autorp_changed();
                }
                self.settle();
            }
        }
    }
    pub fn link_gone(&mut self, ifindex: u32) {
        self.links.remove(&ifindex);
        self.sync_vif(ifindex);
    }

    /// Change the configuration of an interface.
    pub fn configure_if(&mut self, name: &str, f: impl FnOnce(&mut IfConfig)) {
        let v6 = self.v6;
        f(self.if_conf.entry(name.into()).or_insert_with(|| IfConfig::new(v6)));
        let idx: Vec<u32> = self.links.values().filter(|l| l.name == name).map(|l| l.ifindex).collect();
        idx.into_iter().for_each(|i| self.sync_vif(i));
    }

    /// Replace the configuration that belongs to no interface.
    pub fn configure(&mut self, new: Config) {
        let old = std::mem::replace(&mut self.conf, new);
        let c = &self.conf;
        let candidates = (&c.cand_bsr, &c.cand_rp, &c.cand_rp_groups) != (&old.cand_bsr, &old.cand_rp, &old.cand_rp_groups);
        let (autorp, msdp) = (c.autorp != old.autorp, c.msdp != old.msdp);
        self.rps_changed = true;
        self.all_changed = true;
        self.mrib_configured();
        if candidates {
            self.candidates_changed();
        }
        if autorp {
            self.autorp_changed();
        }
        if msdp {
            self.msdp_changed();
        }
        self.settle();
    }

    /// Prefix lists, access lists or route maps are others now.
    pub fn filters_changed(&mut self) {
        self.rps_changed = true;
        self.all_changed = true;
        for v in vifs(self.active().fold(0, |s, v| s | bit(v.vif))) {
            let Some(x) = self.vif(v) else { continue };
            if let Some(l) = &x.conf.allowed_neighbors {
                let gone: Vec<IpAddr> = x.neighbors.keys().copied().filter(|n| !self.permits(l, *n)).collect();
                gone.into_iter().for_each(|n| self.neighbor_gone(v, n));
            }
            self.gm_recheck(v);
        }
        self.settle();
    }

    /// The address to speak from on an interface.
    fn pick_addr(&self, l: &Link, c: &IfConfig) -> Option<IpAddr> {
        let own = |l: &Link| {
            let a = l.addrs.iter().map(|a| a.0).filter(|a| a.is_ipv6() == self.v6);
            a.clone().find(|a| !a.is_loopback()).or(a.clone().next())
        };
        if self.v6 {
            let local = l.addrs.iter().map(|a| a.0).filter(is_link_local).max();
            return local.or_else(|| if l.loopback { own(l) } else { None });
        }
        // An interface that has only IPv6 addresses borrows from the loopback.
        let unnumbered = || self.links.values().filter(|x| x.loopback && !l.addrs.is_empty()).find_map(own);
        c.use_source.filter(|s| l.addrs.iter().any(|a| a.0 == *s)).or_else(|| own(l)).or_else(unnumbered)
    }

    /// Make the running interface agree with the system and the configuration.
    fn sync_vif(&mut self, ifindex: u32) {
        let old = self.vif_by_index(ifindex).map(|v| v.vif);
        let new = self.links.get(&ifindex).and_then(|l| {
            let c = self.if_conf.get(&l.name).filter(|c| c.pim || c.gm).cloned().or_else(|| self.implied_conf(&l.name)).filter(|_| l.up)?;
            Some((l.clone(), c.clone(), self.pick_addr(l, &c)?))
        });
        match (old, new) {
            (None, None) => {}
            (Some(v), None) => self.vif_down(v),
            (None, Some((l, c, a))) => self.vif_up(l, c, a),
            (Some(v), Some((link, conf, addr))) => {
                let x = self.vif_mut(v).expect("exists");
                if x.addr != addr || (x.conf.pim, x.conf.passive) != (conf.pim, conf.passive) {
                    self.vif_down(v);
                    self.vif_up(link, conf, addr);
                } else {
                    let hello = (x.conf.hello, x.conf.hold, x.conf.dr_priority) != (conf.hello, conf.hold, conf.dr_priority)
                        || x.link.addrs != link.addrs;
                    let bfd = x.conf.bfd != conf.bfd;
                    x.link = link;
                    x.conf = conf;
                    self.set_mode(v);
                    if hello {
                        self.hello_now(v);
                        self.elect_dr(v);
                    }
                    if bfd {
                        self.bfd_all(v);
                    }
                    self.gm_configured(v);
                    if let Some(l) = self.vif(v).and_then(|x| x.conf.allowed_neighbors.clone()) {
                        let x = self.vif(v).expect("exists");
                        let gone: Vec<IpAddr> = x.neighbors.keys().copied().filter(|n| !self.permits(&l, *n)).collect();
                        gone.into_iter().for_each(|n| self.neighbor_gone(v, n));
                    }
                    self.all_changed = true;
                    self.rps_changed = true;
                    self.settle();
                }
            }
        }
    }

    fn vif_up(&mut self, link: Link, conf: IfConfig, addr: IpAddr) {
        let Some(n) = (1..MAX_VIFS).find(|n| self.vifs[*n].is_none()) else {
            self.last_error = Some(format!("{}: the kernel supports only {} multicast interfaces", link.name, MAX_VIFS - 1));
            return;
        };
        let vif = n as u8;
        if let Err(e) = self.io.vif_add(vif, link.ifindex) {
            self.last_error = Some(format!("{}: {e}", link.name));
            return;
        }
        let gen_id = self.random(1 << 32) as u32;
        let pim = conf.pim;
        self.vifs[n] = Some(Box::new(Vif {
            vif, link, conf, addr, gen_id,
            neighbors: BTreeMap::new(),
            dr: addr,
            dr_since: self.now,
            dr_changes: 0,
            since: self.now,
            hello_at: 0,
            stats: IfStats::default(),
            gm: None,
            statics: BTreeSet::new(),
        }));
        self.set_mode(vif);
        if pim {
            self.pim_set |= bit(vif);
            // RFC 7761, 4.3.1: wait up to 5 seconds before the first Hello.
            let wait = self.random(5000);
            self.vif_mut(vif).expect("new").hello_at = self.now + wait;
            self.at(self.now + wait, Key::Hello(vif));
        }
        self.dr_set |= bit(vif);
        self.gm_start(vif);
        self.all_changed = true;
        self.rps_changed = true;
        self.settle();
    }

    /// Say goodbye to all neighbors.
    pub fn shutdown(&mut self) {
        for v in vifs(self.active().fold(0, |s, v| s | bit(v.vif))) {
            self.vif_down(v);
        }
    }

    fn set_mode(&mut self, v: u8) {
        let c = &self.vif(v).expect("exists").conf;
        if c.pim && matches!(c.mode, Mode::Dense | Mode::SparseDense) {
            self.dense_set |= bit(v);
        } else {
            self.dense_set &= !bit(v);
        }
    }

    fn vif_down(&mut self, v: u8) {
        self.send_hello(v, Some(0));
        self.bfd_off(v);
        self.gm_stop(v);
        let x = self.vifs[v as usize].take().expect("exists");
        self.io.vif_del(v, x.link.ifindex);
        self.dr_set &= !bit(v);
        self.pim_set &= !bit(v);
        self.dense_set &= !bit(v);
        self.forget_vif(v);
        self.all_changed = true;
        self.rps_changed = true;
        self.settle();
    }

    // ---- Packets ----

    /// A PIM message. `dst` tells a multicast from a unicast one.
    pub fn pim_packet(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, data: &[u8]) {
        let Some(v) = self.vif_by_index(ifindex).map(|v| v.vif) else { return };
        let pim_on = self.pim_set & bit(v) != 0;
        let x = self.vif_mut(v).expect("exists");
        if x.is_mine(src) {
            return;
        }
        let Some((ty, flags, body)) = pim::open(src, dst, data) else {
            x.stats.errors += 1;
            return;
        };
        // Registers travel hop by hop as unicast: they may come in anywhere.
        match ty {
            pim::REGISTER => return self.register_received(v, src, dst, body),
            pim::REGISTER_STOP => return self.register_stop_received(v, src, body),
            // Unicast, from anywhere.
            pim::CANDIDATE_RP => {
                if let Some(m) = pim::CandidateRp::decode(body) {
                    self.candidate_received(m);
                    self.settle();
                }
                return;
            }
            _ if !pim_on || x.conf.passive => return,
            pim::HELLO => return self.hello_received(v, src, body),
            _ => {}
        }
        if !x.neighbors.contains_key(&src) {
            x.stats.errors += 1;
            return;
        }
        match ty {
            pim::JOIN_PRUNE => match pim::JoinPrune::decode(body) {
                Some(m) => self.jp_received(v, src, m),
                None => x.stats.errors += 1,
            },
            pim::ASSERT => match pim::Assert::decode(body) {
                Some(m) => self.assert_received(v, src, m),
                None => x.stats.errors += 1,
            },
            pim::GRAFT => self.graft_received(v, src, body),
            pim::GRAFT_ACK => self.graft_ack_received(v, src, body),
            pim::STATE_REFRESH => match pim::StateRefresh::decode(body) {
                Some(m) => self.state_refresh_received(v, src, m),
                None => x.stats.errors += 1,
            },
            pim::BOOTSTRAP => match pim::Bootstrap::decode(body) {
                Some(m) => self.bsm_received(v, src, dst, flags, m),
                None => x.stats.errors += 1,
            },
            _ => {}
        }
        self.settle();
    }

    /// Send a PIM message to the routers on a link.
    fn send_pim(&mut self, v: u8, ty: u8, f: impl FnOnce(&mut Vec<u8>)) {
        let dst = self.all_routers();
        let Some(x) = self.vif(v) else { return };
        let to = SendTo { ifindex: x.link.ifindex, src: x.addr, dst, proto: pim::PROTO, ttl: 1 };
        let m = pim::message(ty, 0, to.src, dst, f);
        self.io.send(to, &m);
    }
}

pub fn is_link_local(a: &IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Groups that never leave a link.
pub fn is_link_scope(g: &IpAddr) -> bool {
    match g {
        IpAddr::V4(g) => g.octets()[..3] == [224, 0, 0],
        IpAddr::V6(g) => matches!(g.segments()[0] & 0xf, 0..=2),
    }
}

