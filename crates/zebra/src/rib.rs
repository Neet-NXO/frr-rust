//! The routing table: route selection, next hop resolution, and the stream of
//! kernel changes that follows from them. Does no I/O itself.
//!
//! Memory: a route is one `u32` in a [`PrefixTable`], made of flags and the id of
//! a `Path`, and the time of its last change. Paths (protocol, distance, metric, tag, next hop group) are shared
//! by all routes with the same values. Only prefixes known from several sources
//! have a separate candidate list.
//!
//! In the kernel, routes refer to a next hop *group object*. When a gateway moves
//! to another interface or disappears, one message for the group changes all
//! routes that use it. Older kernels have no such objects; see [`crate::inline`].

use crate::dplane::{Batch, Done, Key};
use crate::inline::{self, Caps, Hop, Placed};
use crate::nl::{self, MsgBuf};
use crate::table::{FastMap, PrefixTable};
use filter::Filters;
use rib_api::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value as Json};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::fmt::Write as _;
use std::net::IpAddr;
use std::rc::Rc;
use std::time::{Duration, Instant};

mod groups;
pub mod handover;
mod source;
pub use groups::Wanted;
pub use source::{SourceRoute, SOURCES};

/// The metric of our routes in the kernel. As in FRR, so that a route added by
/// the administrator without a metric wins.
pub const KERNEL_METRIC: u32 = 20;
/// Messages per batch.
const BATCH: usize = 1024;

const QUEUED: u32 = 1 << 31;
/// The kernel has, or may have, a route of ours for this prefix.
const INSTALLED: u32 = 1 << 30;
const FAILED: u32 = 1 << 29;
/// The id is of a candidate list, not of a path.
const MULTI: u32 = 1 << 28;
const ID: u32 = MULTI - 1;
const NONE: u32 = ID;
const FLAGS: u32 = QUEUED | INSTALLED | FAILED;

pub fn rtprot(p: Proto) -> u8 {
    match p {
        Proto::Kernel | Proto::Connected => 2,
        Proto::Static => 196,
        Proto::Bgp => 186,
        Proto::Ospf => 188,
        Proto::Ospf6 => 188,
        Proto::Isis => 187,
        Proto::OpenFabric => 197,
        Proto::Rip => 189,
        Proto::Ripng => 190,
        Proto::Eigrp => 192,
        Proto::Babel => 42,
        Proto::Nhrp => 191,
        Proto::Ldp => 193,
        Proto::SrTe => 198,
        // Without routes.
        Proto::Table | Proto::Vrrp | Proto::Bfd | Proto::Mlag | Proto::Pim | Proto::Pim6 => RTPROT_ZEBRA,
    }
}
/// Next hop objects and helper routes of our own.
pub const RTPROT_ZEBRA: u8 = 11;

pub fn is_our_rtprot(p: u8) -> bool {
    p == RTPROT_ZEBRA || matches!(p, 42 | 186..=193 | 196..=198)
}

struct Slab<T> {
    v: Vec<Option<T>>,
    free: Vec<u32>,
}

impl<T> Slab<T> {
    fn new() -> Slab<T> {
        Slab { v: vec![], free: vec![] }
    }
    fn insert(&mut self, t: T) -> u32 {
        match self.free.pop() {
            Some(i) => {
                self.v[i as usize] = Some(t);
                i
            }
            None => {
                assert!(self.v.len() < NONE as usize);
                self.v.push(Some(t));
                self.v.len() as u32 - 1
            }
        }
    }
    fn remove(&mut self, i: u32) -> T {
        self.free.push(i);
        self.v[i as usize].take().expect("live entry")
    }
    fn len(&self) -> usize {
        self.v.len() - self.free.len()
    }
    fn iter(&self) -> impl Iterator<Item = (u32, &T)> {
        self.v.iter().enumerate().filter_map(|(i, t)| t.as_ref().map(|t| (i as u32, t)))
    }
}
impl<T> std::ops::Index<u32> for Slab<T> {
    type Output = T;
    #[inline]
    fn index(&self, i: u32) -> &T {
        self.v[i as usize].as_ref().expect("live entry")
    }
}
impl<T> std::ops::IndexMut<u32> for Slab<T> {
    #[inline]
    fn index_mut(&mut self, i: u32) -> &mut T {
        self.v[i as usize].as_mut().expect("live entry")
    }
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
struct PathKey {
    group: u32,
    metric: u32,
    tag: u32,
    proto: Proto,
    distance: u8,
    src: Option<IpAddr>,
    /// Source address from a route map, used instead.
    map_src: Option<IpAddr>,
    /// Which connection of the protocol it is from, see `Rib::new_generation`.
    generation: bool,
    learned: Option<Learned>,
}

impl PathKey {
    /// Tells apart the routes one protocol may have for the same prefix.
    fn sub(&self) -> u32 {
        match self.proto {
            Proto::Kernel => self.metric,
            Proto::Static => static_sub(self.distance, self.metric),
            Proto::Connected => self.group,
            _ => 0,
        }
    }
    fn rank(&self) -> (u8, bool, u32, Proto) {
        (self.distance, self.proto != Proto::Connected, self.metric, self.proto)
    }
    /// What the kernel sees of the route. `None`: it is not ours to install.
    fn kernel(&self) -> Option<(u32, Proto, Option<IpAddr>)> {
        match self.proto {
            Proto::Kernel | Proto::Connected => None,
            p => Some((self.group, p, self.map_src.or(self.src))),
        }
    }
}

/// Tells apart static routes for the same prefix.
pub fn static_sub(distance: u8, metric: u32) -> u32 {
    metric.wrapping_mul(256) ^ metric >> 24 ^ distance as u32
}

struct Path {
    key: PathKey,
    refs: u32,
}

#[derive(PartialEq, Eq, Hash)]
struct GroupKey {
    /// Where gateways are looked up.
    vrf: u32,
    /// Address family of the routes; matters for next hops without a gateway.
    v6: bool,
    nhs: NextHopGroup,
    /// Labels to add for the prefix of the route.
    fec: Option<Rc<Vec<FecLabel>>>,
    /// Of the routes. Each MTU needs a group of its own: given a route without
    /// one, the kernel takes over that of any other route with the same group.
    mtu: Option<u32>,
    /// Next hops that a route map has denied, by position.
    skip: u64,
    resilient: Option<Resilient>,
}

/// A group whose flows stay with their next hops when others come or go.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Resilient {
    pub buckets: u16,
    /// Seconds without packets after which a bucket may move.
    pub idle: u32,
    /// Seconds after which it moves anyway; 0: never.
    pub unbalanced: u32,
}

impl GroupKey {
    fn new(vrf: u32, v6: bool, nhs: NextHopGroup) -> GroupKey {
        GroupKey { vrf, v6, nhs, fec: None, mtu: None, skip: 0, resilient: None }
    }
    fn denied(&self, i: usize) -> bool {
        i < 64 && self.skip & 1 << i != 0
    }
    /// Those that may be used.
    fn hops(&self) -> impl Iterator<Item = &NextHop> {
        self.nhs.nexthops().iter().enumerate().filter(|(i, _)| !self.denied(*i)).map(|(_, n)| n)
    }
}

/// Route maps between the protocols and the kernel (`ip protocol NAME route-map`).
#[derive(Default, PartialEq)]
pub struct Maps {
    pub filters: Filters,
    /// Name by VRF, address family (true: IPv6) and protocol. `None`: any other protocol.
    pub by: HashMap<(u32, bool, Option<Proto>), String>,
    pub ifnames: HashMap<u32, String>,
    /// Pseudo VRFs that have the maps of another one.
    alias: BTreeMap<u32, u32>,
}

impl Maps {
    pub fn get(&self, vrf: u32, v6: bool, proto: Proto) -> Option<&str> {
        // Connected routes are the kernel's business alone.
        if self.by.is_empty() || proto == Proto::Connected {
            return None;
        }
        let vrf = self.alias.get(&vrf).copied().unwrap_or(vrf);
        self.by.get(&(vrf, v6, Some(proto))).or_else(|| self.by.get(&(vrf, v6, None))).map(|s| s.as_str())
    }
}

struct Group {
    key: Rc<GroupKey>,
    refs: u32,
    resolved: Vec<Rnh>,
    /// The next hops as other protocols get them, if not as they were given: see `told`.
    told: Option<NextHopGroup>,
    was_active: bool,
    /// Members of the kernel's group object, if there is one.
    kernel: Option<Vec<(u32, u8)>>,
    /// The kernel lost the object, and with it the routes.
    lost: bool,
    /// Not in use any more: kept until then, in case it is needed again.
    dies: Option<Instant>,
    /// Since when it is there.
    since: u32,
}

/// Other protocols get to know the interface behind which a neighboring gateway is: route maps
/// can ask for it. `None`: nothing to add.
fn told(given: &NextHopGroup, resolved: &[Rnh]) -> Option<NextHopGroup> {
    let behind = |n: &NextHop| {
        let mut on = resolved.iter().filter(|r| n.ifindex == 0 && n.gateway.is_some() && r.gw == n.gateway).map(|r| r.ifindex);
        let first = on.next()?;
        on.all(|i| i == first).then_some(first)
    };
    given.nexthops().iter().any(|n| behind(n).is_some()).then(|| {
        let hops = given.nexthops().iter().map(|n| NextHop { ifindex: behind(n).unwrap_or(n.ifindex), ..*n }).collect();
        let mut g = NextHopGroup::new(hops, given.recursive);
        g.underlay_weights = given.underlay_weights;
        g
    })
}

impl Group {
    fn active(&self) -> bool {
        !self.resolved.is_empty()
    }
    /// Such routes have no next hop object.
    fn rejects(&self) -> bool {
        self.resolved.first().is_some_and(|r| r.reject)
    }
}

/// A resolved next hop, as the kernel wants it.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, PartialOrd, Ord, Serialize, Deserialize)]
struct Rnh {
    v6: bool,
    gw: Option<IpAddr>,
    ifindex: u32,
    onlink: bool,
    weight: u8,
    encap: Encap,
    /// Without interface: answer with an ICMP message.
    reject: bool,
}

/// Put what an outer route wants around what an inner one wants.
fn nest(inner: Encap, outer: Encap) -> Option<Encap> {
    match (inner, outer) {
        (e, Encap::None) | (Encap::None, e) => Some(e),
        (Encap::Mpls(i), Encap::Mpls(o)) => i.under(&o).map(Encap::Mpls),
        // One kernel next hop cannot do two kinds of encapsulation.
        _ => None,
    }
}

/// Implicit null is not a label to send.
fn without_implicit_null(e: Encap) -> Encap {
    match e {
        Encap::Mpls(l) if l.as_slice().contains(&Labels::IMPLICIT_NULL) || l.is_empty() => {
            let l: Vec<u32> = l.as_slice().iter().copied().filter(|l| *l != Labels::IMPLICIT_NULL).collect();
            Labels::new(&l).filter(|l| !l.is_empty()).map_or(Encap::None, Encap::Mpls)
        }
        e => e,
    }
}

/// The MAC addresses that go with a next hop behind a VXLAN tunnel.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Overlay {
    l3: L3Vni,
    vtep: IpAddr,
    mac: Mac,
}

fn unmapped(a: IpAddr) -> IpAddr {
    match a {
        IpAddr::V6(x) => x.to_ipv4_mapped().map_or(a, IpAddr::V4),
        a => a,
    }
}

/// Routes within a link or this host are not redistributed.
fn concerns_others(p: &Prefix) -> bool {
    match p.addr() {
        IpAddr::V4(a) => !(a.is_loopback() || a.is_multicast() || a.is_link_local()),
        IpAddr::V6(a) => !(a.is_loopback() || a.segments()[0] & 0xffc0 == 0xfe80),
    }
}

/// What to do with an incoming label.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
enum Lfe {
    Pop(u32),
    Forward(u32),
}

struct Label {
    /// In order of preference.
    from: Vec<(Proto, Lfe, bool)>,
    installed: bool,
}

struct Policy {
    group: u32,
    /// As last reported.
    up: Option<bool>,
}

/// VRF ids from here on are for tables of our own, such as those of policy routing.
/// Same as [`rib_api::VrfId::table`].
pub const INTERNAL: u32 = 1 << 31;
/// The table for multicast ([`rib_api::VrfId::MULTICAST`]), which the kernel does not have.
pub const MULTICAST: u32 = VrfId::MULTICAST.0;
/// Stands for a VRF where labels are being resolved.
const LABELS: u32 = u32::MAX;

/// A next hop object in the kernel.
struct Single {
    key: Rnh,
    overlay: Option<Overlay>,
    refs: u32,
    installed: bool,
    since: u32,
}

pub struct VrfRib {
    pub id: u32,
    pub table_id: u32,
    pub table: PrefixTable,
    q4: VecDeque<(u32, u8)>,
    q6: VecDeque<Prefix>,
    /// Only for packets from here, and the VRF that it belongs to.
    source: Option<(u32, Prefix)>,
}

impl VrfRib {
    fn new(id: u32, table_id: u32) -> VrfRib {
        VrfRib { id, table_id, table: PrefixTable::new(), q4: VecDeque::new(), q6: VecDeque::new(), source: None }
    }
    fn pop(&mut self) -> Option<Prefix> {
        if let Some((a, l)) = self.q4.pop_front() {
            return Some(Prefix::v4(a, l));
        }
        let p = self.q6.pop_front();
        if p.is_none() && self.q4.capacity() + self.q6.capacity() > 4096 {
            self.q4 = VecDeque::new();
            self.q6 = VecDeque::new();
        }
        p
    }
    fn queued(&self) -> usize {
        self.q4.len() + self.q6.len()
    }
}

struct Queue<'a> {
    q4: &'a mut VecDeque<(u32, u8)>,
    q6: &'a mut VecDeque<Prefix>,
}

impl Queue<'_> {
    fn push(&mut self, p: Prefix) {
        match p.addr() {
            IpAddr::V4(a) => self.q4.push_back((a.into(), p.len())),
            IpAddr::V6(_) => self.q6.push_back(p),
        }
    }
}

/// How the network looks, as far as next hops are concerned.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Topology {
    /// Interfaces that are up and have carrier.
    pub usable: HashSet<u32>,
    pub subnets: Vec<(u32, Prefix)>,
    /// (VRF, address) of this host.
    pub local: HashSet<(u32, IpAddr)>,
    /// By VNI.
    pub l3vnis: HashMap<u32, L3Vni>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct L3Vni {
    pub vrf: u32,
    pub svi: u32,
    pub vxlan: u32,
    /// Of the bridge, if it filters by VLAN; otherwise 0.
    pub vlan: u16,
    /// If the device serves many networks; otherwise 0.
    pub vni: u32,
}

struct Tracked {
    refs: u32,
    status: Option<NextHopStatus>,
}

/// (VRF, address, color)
type TrackKey = (u32, IpAddr, u32);

/// Everything but the prefix tables, so that a table can be changed while
/// looking things up here.
struct Core {
    paths: Slab<Path>,
    path_ids: FastMap<PathKey, u32>,
    groups: Slab<Group>,
    group_ids: FastMap<Rc<GroupKey>, u32>,
    /// Paths for one prefix, each with the time since when it is so.
    multis: Slab<Vec<(u32, u32)>>,
    singles: Slab<Single>,
    single_ids: FastMap<Rnh, u32>,
    dead_groups: Vec<u32>,
    /// How long groups stay that nothing uses.
    keep: Duration,
    /// Destinations that have a route for some sources, and whether something about them changed.
    covered: HashSet<(u32, Prefix)>,
    cover_dirty: bool,
    /// Prefixes that cover an address some next hop depends on, with use counts.
    watch: FastMap<(u32, Prefix), u32>,
    nh_dirty: bool,
    /// Added to the ids of our kernel objects.
    id_base: u32,
    cur: Batch,
    sealed: VecDeque<Batch>,
    redist_mask: u32,
    redist: Vec<(VrfId, RedistributedRoute)>,
    /// Protocols that want to hear which of their routes are installed.
    report_mask: u32,
    /// Routes that they have set again, and that did not have to be written.
    there: Vec<Key>,
    /// The current connection of each protocol.
    generation: [bool; Proto::ALL.len()],
    fecs: FastMap<Prefix, Rc<Vec<FecLabel>>>,
    /// Segment routing policies by (color, endpoint).
    policies: HashMap<(u32, IpAddr), Policy>,
    /// Some next hops are given by labels only.
    by_label: bool,
    labels: BTreeMap<u32, Label>,
    /// Labels to write to the kernel.
    dirty_labels: BTreeSet<u32>,
    l3vnis: HashMap<u32, L3Vni>,
    caps: Caps,
    /// What it cannot do and has been asked for; said once.
    refused: std::cell::RefCell<BTreeSet<&'static str>>,
    /// IPv6 routes in the kernel that have no next hop objects.
    placed: Placed,
    /// Seconds of the clock that never goes back, as of the last thing that has happened.
    now: u32,
}

/// The same clock in all processes.
pub fn seconds() -> u32 {
    module_api::handover::time::to_duration(Instant::now()).as_secs() as u32
}

/// Does the label distribution protocol label routes of `p`? BGP has labels of its own.
fn takes_fec(p: Proto) -> bool {
    !matches!(p, Proto::Kernel | Proto::Connected | Proto::Bgp)
}

pub struct Rib {
    core: Core,
    vrfs: FastMap<u32, VrfRib>,
    /// Deleted VRFs whose routes are still being taken out of the kernel.
    dying: Vec<VrfRib>,
    topo: Topology,
    tracked: FastMap<TrackKey, Tracked>,
    /// Where a default route does not serve to reach next hops: (VRF, IPv6).
    no_default: HashSet<(u32, bool)>,
    maps: Maps,
    pub nh_events: Vec<NextHopStatus>,
    /// Policies that can or cannot be used any more.
    pub policy_events: Vec<(u32, IpAddr, bool)>,
    /// Labels the kernel refused, with errno.
    pub label_errors: Vec<(u32, i32)>,
    failed_labels: Vec<u32>,
    pub failed: u64,
    failed_groups: bool,
    failed_routes: bool,
    /// VRFs whose next hop groups are to be resilient.
    resilient: HashMap<u32, Resilient>,
}

#[derive(Default, Debug, Clone, PartialEq, Eq)]
pub struct Stats {
    pub routes4: usize,
    pub routes6: usize,
    pub table_bytes: usize,
    pub paths: usize,
    pub groups: usize,
    pub nexthops: usize,
    pub queued: usize,
}

const LOW: u32 = 10_000_000;
/// Ids of group objects start this much higher than those of single next hops.
const GROUP_OFFSET: u32 = 5_000_000;
/// And those for bridges, which are not managed here, this much.
const BRIDGE_OFFSET: u32 = 8_000_000;

/// Our kernel object ids lie in one of two ranges, used in turn by successive
/// runs. This tells which range (0 or 1) an id is in.
pub fn id_range(id: u32) -> Option<u32> {
    (LOW..LOW * 3).contains(&id).then(|| id / LOW - 1)
}

impl Core {
    fn msg(&mut self, key: Key, f: impl FnOnce(&mut MsgBuf, u32)) {
        let seq = self.cur.keys.len() as u32;
        f(&mut self.cur.msgs, seq);
        self.cur.keys.push(key);
        if self.cur.keys.len() >= BATCH {
            self.seal();
        }
    }
    /// About a route that may have either of two metrics.
    fn msg_inline(&mut self, key: Key, f: impl FnOnce(&mut MsgBuf, u32)) {
        self.cur.two_metrics = true;
        self.msg(key, f);
    }
    fn seal(&mut self) {
        if !self.cur.keys.is_empty() {
            self.sealed.push_back(std::mem::take(&mut self.cur));
        }
    }

    // ---- candidates ----

    fn best(&self, slot: u32, usable: impl Fn(&Group) -> bool) -> Option<PathKey> {
        let id = slot & ID;
        if slot & MULTI != 0 {
            let c = self.multis[id].iter().map(|p| self.paths[p.0].key);
            return c.filter(|k| usable(&self.groups[k.group])).min_by_key(|k| k.rank());
        }
        if id == NONE {
            return None;
        }
        let k = self.paths[id].key;
        usable(&self.groups[k.group]).then_some(k)
    }

    fn candidates(&self, slot: u32) -> Vec<u32> {
        self.candidates_at(slot, 0).into_iter().map(|c| c.0).collect()
    }

    /// The same with the times; `since` is that of the slot.
    fn candidates_at(&self, slot: u32, since: u32) -> Vec<(u32, u32)> {
        let id = slot & ID;
        let mut v = match () {
            _ if slot & MULTI != 0 => self.multis[id].clone(),
            _ if id == NONE => vec![],
            _ => vec![(id, since)],
        };
        v.sort_by_key(|p| self.paths[p.0].key.rank());
        v
    }

    /// Only another connection has said the same again.
    fn same_as(&self, a: u32, b: u32) -> bool {
        a == b || {
            let (a, b) = (self.paths[a].key, self.paths[b].key);
            a == PathKey { generation: a.generation, ..b }
        }
    }

    fn release_path(&mut self, id: u32) {
        let p = &mut self.paths[id];
        p.refs -= 1;
        if p.refs == 0 {
            let p = self.paths.remove(id);
            self.path_ids.remove(&p.key);
            self.release_group(p.key.group);
        }
    }

    fn release_group(&mut self, id: u32) {
        let g = &mut self.groups[id];
        g.refs -= 1;
        if g.refs == 0 {
            g.dies = (!self.keep.is_zero()).then(|| Instant::now() + self.keep);
            self.dead_groups.push(id);
        }
    }

    /// Put `new` in place of the candidate identified by (proto, sub). Takes over
    /// the caller's reference to `new`. Flags stay as they are. `since` is the time that is
    /// kept with the slot.
    fn replace(&mut self, slot: u32, since: &mut u32, proto: Proto, sub: u32, new: Option<u32>) -> u32 {
        let (flags, id) = (slot & FLAGS, slot & ID);
        if slot & MULTI == 0 {
            let same = id != NONE && {
                let k = &self.paths[id].key;
                k.proto == proto && k.sub() == sub
            };
            return match new {
                None if same => {
                    self.release_path(id);
                    flags | NONE
                }
                None => slot,
                Some(n) if id == NONE => {
                    *since = self.now;
                    flags | n
                }
                Some(n) if same => {
                    if !self.same_as(id, n) {
                        *since = self.now;
                    }
                    self.release_path(id);
                    flags | n
                }
                Some(n) => flags | MULTI | self.multis.insert(vec![(id, *since), (n, self.now)]),
            };
        }
        let at = self.multis[id].iter().position(|p| {
            let k = &self.paths[p.0].key;
            k.proto == proto && k.sub() == sub
        });
        let old = match (at, new) {
            (None, None) => return slot,
            (None, Some(n)) => {
                let now = self.now;
                self.multis[id].push((n, now));
                return slot;
            }
            (Some(at), Some(n)) => {
                let (old, t) = self.multis[id][at];
                let t = if self.same_as(old, n) { t } else { self.now };
                std::mem::replace(&mut self.multis[id][at], (n, t))
            }
            (Some(at), None) => self.multis[id].swap_remove(at),
        };
        self.release_path(old.0);
        if let [(last, t)] = self.multis[id][..] {
            self.multis.remove(id);
            *since = t;
            return flags | last;
        }
        slot
    }

    /// Follow up on a change of the best path.
    #[inline]
    fn changed(&mut self, vrf: u32, p: Prefix, slot: &mut u32, before: Option<PathKey>, after: Option<PathKey>, q: &mut Queue) {
        if before == after {
            return;
        }
        let (kb, ka) = (before.and_then(|k| k.kernel()), after.and_then(|k| k.kernel()));
        if kb != ka && *slot & QUEUED == 0 && (ka.is_some() || *slot & INSTALLED != 0) {
            *slot |= QUEUED;
            q.push(p);
        }
        if self.redist_mask != 0 && vrf < INTERNAL && concerns_others(&p) {
            let wanted = |k: &PathKey| self.redist_mask & 1 << k.proto as u32 != 0;
            if let Some(b) = before.filter(|b| wanted(b) && after.map(|a| a.proto) != Some(b.proto)) {
                self.redist.push((VrfId(vrf), RedistributedRoute { prefix: p, proto: b.proto, route: None }));
            }
            if let Some(a) = after.filter(wanted) {
                self.tell(vrf, p, &a);
            }
        }
        self.cover_dirty |= (SOURCES..MULTICAST).contains(&vrf) || !self.covered.is_empty() && self.covered.contains(&(vrf, p));
        if !self.nh_dirty && self.watch.contains_key(&(vrf, p)) {
            self.nh_dirty = true;
        }
    }

    fn tell(&mut self, vrf: u32, p: Prefix, a: &PathKey) {
        let r = RedistributedRoute { prefix: p, proto: a.proto, route: Some(self.told(a)) };
        self.redist.push((VrfId(vrf), r));
    }

    /// The route as other protocols get it.
    fn told(&self, k: &PathKey) -> RouteAttrs {
        let mut a = self.attrs(k);
        if let Some(g) = &self.groups[k.group].told {
            a.group.clone_from(g);
        }
        a
    }

    fn attrs(&self, k: &PathKey) -> RouteAttrs {
        let g = &self.groups[k.group].key;
        RouteAttrs { group: g.nhs.clone(), distance: k.distance, metric: k.metric, tag: k.tag, src: k.src, mtu: g.mtu, learned: k.learned }
    }

    #[allow(clippy::too_many_arguments)]
    fn set(&mut self, vrf: u32, p: &Prefix, val: &mut Option<u32>, since: &mut u32, proto: Proto, sub: u32, new: Option<u32>, q: &mut Queue) {
        if val.is_none() && new.is_none() {
            return;
        }
        let slot = val.unwrap_or(NONE);
        let before = self.best(slot, Group::active);
        let mut slot = self.replace(slot, since, proto, sub, new);
        let after = self.best(slot, Group::active);
        self.changed(vrf, *p, &mut slot, before, after, q);
        if new.is_some() && self.report_mask & 1 << proto as u32 != 0 && slot & FLAGS == INSTALLED && after.is_some_and(|a| a.proto == proto) {
            self.there.push(Key::Route { vrf, prefix: *p, installed: Some(proto) });
        }
        *val = (slot & (ID | QUEUED | INSTALLED) != NONE).then_some(slot);
    }

    // ---- kernel objects ----

    fn single(&mut self, key: Rnh) -> u32 {
        let key = Rnh { weight: 1, ..key };
        let id = match self.single_ids.get(&key) {
            Some(id) => *id,
            None => {
                let overlay = match (key.encap, key.gw) {
                    (Encap::Vxlan { vni, router_mac }, Some(vtep)) => {
                        // Through the device itself if the network is not one of ours.
                        let own = self.l3vnis.get(&vni).copied().filter(|l3| l3.svi == key.ifindex);
                        Some(Overlay { l3: own.unwrap_or(L3Vni { vrf: 0, svi: key.ifindex, vxlan: 0, vlan: 0, vni }), vtep, mac: router_mac })
                    }
                    _ => None,
                };
                let id = self.singles.insert(Single { key, overlay, refs: 0, installed: false, since: self.now });
                self.single_ids.insert(key, id);
                id
            }
        };
        if !self.singles[id].installed {
            self.singles[id].installed = true;
            if let Some(o) = self.singles[id].overlay {
                self.overlay(o, true);
            }
            if !self.caps.objects {
                return id;
            }
            let kid = self.id_base + id;
            let direct = self.singles[id].overlay.filter(|o| o.l3.vxlan == 0);
            let flags = if key.onlink { nl::RTNH_F_ONLINK } else { 0 };
            self.msg(Key::Nexthop(id), |m, seq| {
                m.begin(nl::RTM_NEWNEXTHOP, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, seq, &nl::nhmsg(nl::af(key.v6), RTPROT_ZEBRA, flags));
                m.u32(nl::NHA_ID, kid);
                if key.ifindex == 0 {
                    m.attr(nl::NHA_BLACKHOLE, &[]);
                } else {
                    m.u32(nl::NHA_OIF, key.ifindex);
                    if let Some(gw) = key.gw {
                        m.ip(nl::NHA_GATEWAY, gw);
                    }
                    match direct {
                        Some(o) => nl::put_vxlan_encap(m, nl::NHA_ENCAP_TYPE, nl::NHA_ENCAP, o.l3.vni, unmapped(o.vtep)),
                        None => nl::put_encap(m, nl::NHA_ENCAP_TYPE, nl::NHA_ENCAP, &key.encap),
                    }
                }
                m.end();
            });
        }
        id
    }

    fn release_singles(&mut self, ids: Vec<(u32, u8)>) {
        for (id, _) in ids {
            // A member the kernel reported may be unknown to us.
            let Some(Some(s)) = self.singles.v.get_mut(id as usize) else { continue };
            s.refs = s.refs.saturating_sub(1);
            if s.refs == 0 {
                let s = self.singles.remove(id);
                self.single_ids.remove(&s.key);
                if self.caps.objects {
                    self.delete_nexthop(self.id_base + id);
                }
                if let Some(o) = s.overlay {
                    self.overlay(o, false);
                }
            }
        }
    }

    /// Set up or remove the MAC addresses for a router behind a tunnel.
    fn overlay(&mut self, o: Overlay, on: bool) {
        let ip = unmapped(o.vtep);
        // Of all networks that are not ours, the neighbors are in one place.
        let dev = |x: &Overlay| if x.l3.vxlan == 0 { L3Vni { vni: 0, ..x.l3 } } else { x.l3 };
        let others: Vec<Overlay> = if on { vec![] } else { self.singles.iter().filter_map(|(_, s)| s.overlay).collect() };
        if !others.iter().any(|x| (dev(x), x.vtep) == (dev(&o), o.vtep)) {
            self.msg(if on { Key::Neighbor } else { Key::Delete }, |m, seq| nl::put_neigh(m, seq, on, o.l3.svi, o.vtep, o.mac, false));
        }
        if o.l3.vxlan != 0 && !others.iter().any(|x| (x.l3, unmapped(x.vtep), x.mac) == (o.l3, ip, o.mac)) {
            let e = nl::Fdb { port: o.l3.vxlan, mac: o.mac, vlan: o.l3.vlan, vni: o.l3.vni, sticky: false, to: nl::FdbDest::Vtep(ip) };
            self.msg(if on { Key::Neighbor } else { Key::Delete }, |m, seq| nl::put_fdb(m, seq, on, &e, nl::FdbIn::Both));
        }
    }

    pub fn delete_nexthop(&mut self, kid: u32) {
        self.msg(Key::Delete, |m, seq| {
            m.begin(nl::RTM_DELNEXTHOP, 0, seq, &nl::nhmsg(0, 0, 0));
            m.u32(nl::NHA_ID, kid);
            m.end();
        });
    }

    /// Bring the kernel's group object in line with the resolved next hops.
    fn sync_group(&mut self, g: u32) {
        let resolved = self.groups[g].resolved.clone();
        let fresh = resolved.iter().any(|r| {
            let k = Rnh { weight: 1, ..*r };
            self.single_ids.get(&k).is_none_or(|id| !self.singles[*id].installed)
        });
        let want: Vec<(u32, u8)> = resolved.iter().map(|r| (self.single(*r), r.weight)).collect();
        if !fresh && self.groups[g].kernel.as_ref() == Some(&want) {
            return;
        }
        for (id, _) in &want {
            self.singles[*id].refs += 1;
        }
        if !self.caps.objects {
            if let Some(old) = self.groups[g].kernel.replace(want) {
                self.release_singles(old);
            }
            return;
        }
        let kid = self.id_base + GROUP_OFFSET + g;
        let resilient = self.groups[g].key.resilient;
        let replaces = self.groups[g].kernel.is_some();
        // struct nexthop_grp { u32 id; u8 weight - 1; u8 weight_high; u16 }
        let members: Vec<u8> = want.iter().flat_map(|(id, w)| {
            let i = (self.id_base + id).to_ne_bytes();
            [i[0], i[1], i[2], i[3], w.max(&1) - 1, 0, 0, 0]
        }).collect();
        self.cur.replaces_group |= replaces;
        // If the group should be there but has gone with a link that went down
        // meanwhile, so have its routes. That must not go unnoticed.
        let flags = nl::NLM_F_REPLACE | if replaces { 0 } else { nl::NLM_F_CREATE };
        self.msg(Key::Group(g), |m, seq| {
            m.begin(nl::RTM_NEWNEXTHOP, flags, seq, &nl::nhmsg(0, RTPROT_ZEBRA, 0));
            m.u32(nl::NHA_ID, kid);
            m.attr(nl::NHA_GROUP, &members);
            if let Some(r) = resilient {
                nl::put_resilience(m, r.buckets, r.idle, r.unbalanced);
            }
            m.end();
        });
        if let Some(old) = self.groups[g].kernel.replace(want) {
            self.release_singles(old);
        }
    }

    /// Remove the group object; the kernel drops all routes that use it.
    fn drop_group(&mut self, g: u32) {
        if let Some(old) = self.groups[g].kernel.take() {
            if self.caps.objects {
                self.delete_nexthop(self.id_base + GROUP_OFFSET + g);
            }
            self.release_singles(old);
        }
    }

    // ---- labels ----

    /// Write the labels again whose next hops include such a one.
    fn relabel(&mut self, f: impl Fn(&Rnh) -> bool) {
        for (l, e) in &self.labels {
            let hit = |a: &Lfe| matches!(a, Lfe::Forward(g) if self.groups[*g].resolved.iter().any(&f));
            if e.from.iter().any(|(_, a, _)| hit(a)) {
                self.dirty_labels.insert(*l);
            }
        }
    }

    fn encode_label(&mut self, label: u32, vrfs: &FastMap<u32, VrfRib>) {
        let Some(e) = self.labels.get(&label) else { return };
        let was = e.installed;
        let best = e.from.iter().find_map(|(p, a, _)| {
            let to = match a {
                Lfe::Pop(v) if vrfs.contains_key(v) => {
                    // The loopback interface stands for the default VRF.
                    vec![Rnh { v6: false, gw: None, ifindex: if *v == 0 { 1 } else { *v }, onlink: false, weight: 1, encap: Encap::None, reject: false }]
                }
                Lfe::Pop(_) => vec![],
                Lfe::Forward(g) => {
                    let ok = |r: &&Rnh| r.ifindex != 0 && matches!(r.encap, Encap::None | Encap::Mpls(_));
                    self.groups[*g].resolved.iter().filter(ok).copied().collect()
                }
            };
            (!to.is_empty()).then_some((*p, to))
        });
        if e.from.is_empty() {
            self.labels.remove(&label);
        } else if let Some(e) = self.labels.get_mut(&label) {
            e.installed = best.is_some();
        }
        match best {
            Some((p, to)) => self.msg(Key::Label(label), |m, seq| {
                let one = |m: &mut MsgBuf, r: &Rnh| {
                    if let Encap::Mpls(l) = r.encap {
                        m.attr(nl::RTA_NEWDST, &nl::label_bytes(l.as_slice()));
                    }
                    if let Some(gw) = r.gw {
                        m.via(nl::RTA_VIA, gw);
                    }
                };
                nl::begin_label(m, seq, true, label, rtprot(p));
                match to.as_slice() {
                    [r] => {
                        m.u32(libc::RTA_OIF, r.ifindex);
                        one(m, r);
                    }
                    _ => m.nest(libc::RTA_MULTIPATH, |m| {
                        for r in &to {
                            // struct rtnexthop. Weights are not supported here.
                            let at = m.buf.len();
                            m.buf.extend([0; 4]);
                            m.buf.extend(r.ifindex.to_ne_bytes());
                            one(m, r);
                            let len = (m.buf.len() - at) as u16;
                            m.buf[at..at + 2].copy_from_slice(&len.to_ne_bytes());
                        }
                    }),
                }
                m.end();
            }),
            None if was => self.msg(Key::Delete, |m, seq| {
                nl::begin_label(m, seq, false, label, 0);
                m.end();
            }),
            None => {}
        }
    }

    /// The next hops of a group as a route has them that carries them itself.
    fn hops(&self, g: u32) -> Vec<Hop> {
        self.groups[g].resolved.iter().map(|r| {
            let overlay = self.single_ids.get(&Rnh { weight: 1, ..*r }).and_then(|i| self.singles[*i].overlay);
            let direct = overlay.filter(|o| o.l3.vxlan == 0).map(|o| (o.l3.vni, unmapped(o.vtep)));
            Hop { gw: r.gw, ifindex: r.ifindex, onlink: r.onlink, weight: r.weight, encap: r.encap, direct }
        }).collect()
    }

    /// What is left from the time without next hop objects, once there is another route or none.
    fn leave_inline(&mut self, place: u32, table: u32, source: Option<&Prefix>, p: &Prefix) {
        for l in self.placed.leave(place, p) {
            self.msg_inline(Key::Delete, |m, seq| inline::put_delete6(m, seq, table, source, p, l));
        }
    }

    /// Like [`Core::encode`], for a kernel without next hop objects.
    fn encode_inline(&mut self, v: &mut VrfRib, p: Prefix) {
        let (vrf, table, v6) = (v.id, v.table_id, p.is_ipv6());
        let source = v.source.map(|s| s.1);
        let place = if source.is_some() { vrf } else { table };
        v.table.update(&p, |val| {
            let Some(slot) = *val else { return };
            let mut slot = slot & !(QUEUED | FAILED);
            let want = self.best(slot, Group::active).and_then(|k| k.kernel());
            if want.is_none() && slot & INSTALLED == 0 {
                *val = (slot & (ID | INSTALLED) != NONE).then_some(slot);
                return;
            }
            let (to, before, after) = if v6 { self.placed.plan(place, &p) } else { Default::default() };
            for l in before {
                self.msg_inline(Key::Delete, |m, seq| inline::put_delete6(m, seq, table, source.as_ref(), &p, l));
            }
            let common = |m: &mut MsgBuf| {
                if !p.is_default() {
                    m.ip(libc::RTA_DST, p.addr());
                }
                if let Some(s) = source {
                    m.ip(libc::RTA_SRC, s.addr());
                }
                m.u32(libc::RTA_TABLE, table);
                m.u32(libc::RTA_PRIORITY, inline::metric(to));
            };
            let mut legs = vec![];
            if let Some((g, proto, src)) = want {
                if self.groups[g].kernel.is_none() {
                    self.sync_group(g);
                }
                slot |= INSTALLED;
                let hops = self.hops(g);
                let nowhere = hops[0].ifindex == 0;
                let ty = match () {
                    _ if self.groups[g].rejects() => libc::RTN_UNREACHABLE,
                    _ if nowhere => libc::RTN_BLACKHOLE,
                    _ => libc::RTN_UNICAST,
                };
                let mtu = self.groups[g].key.mtu;
                let flags = nl::NLM_F_CREATE | if v6 { 0 } else { nl::NLM_F_REPLACE };
                self.msg_inline(Key::Route { vrf, prefix: p, installed: Some(proto) }, |m, seq| {
                    let mut b = nl::rtmsg(v6, p.len(), table, rtprot(proto), 0, ty, inline::flags(&hops));
                    b[2] = source.map_or(0, |s| s.len());
                    m.begin(libc::RTM_NEWROUTE, flags, seq, &b);
                    common(m);
                    if let Some(a) = src {
                        m.ip(libc::RTA_PREFSRC, a);
                    }
                    if let Some(mtu) = mtu {
                        m.nest(libc::RTA_METRICS, |m| m.u32(nl::RTAX_MTU, mtu));
                    }
                    if !nowhere {
                        inline::put_hops(m, v6, &hops);
                    }
                    m.end();
                });
                legs.extend(hops.iter().map(|h| (to, h.gw, h.ifindex)));
            } else {
                slot &= !INSTALLED;
                if !v6 {
                    self.msg_inline(Key::Route { vrf, prefix: p, installed: None }, |m, seq| {
                        m.begin(libc::RTM_DELROUTE, 0, seq, &nl::rtmsg(false, p.len(), table, 0, 0, 0, 0));
                        common(m);
                        m.end();
                    });
                }
            }
            // Of a route that goes for good, one message says so.
            let mut gone = want.is_none().then_some(Key::Route { vrf, prefix: p, installed: None });
            for l in after {
                self.msg_inline(gone.take().unwrap_or(Key::Delete), |m, seq| inline::put_delete6(m, seq, table, source.as_ref(), &p, l));
            }
            if v6 {
                self.placed.set(place, &p, legs);
            }
            *val = (slot & (ID | INSTALLED) != NONE).then_some(slot);
        });
    }

    fn watch(&mut self, vrf: u32, a: IpAddr, on: bool) {
        for l in 0..=if a.is_ipv4() { 32 } else { 128 } {
            let k = (vrf, Prefix::new(a, l));
            let n = self.watch.entry(k).or_insert(0);
            if on {
                *n += 1;
            } else {
                *n -= 1;
                if *n == 0 {
                    self.watch.remove(&k);
                }
            }
        }
    }

    fn watch_group(&mut self, key: &GroupKey, on: bool) {
        for n in key.hops() {
            if let Some((vrf, a)) = dependency(key, n) {
                self.watch(vrf, a, on);
            }
        }
    }

    /// Write what the kernel should have for `p`.
    fn encode(&mut self, v: &mut VrfRib, p: Prefix) {
        let (vrf, table) = (v.id, v.table_id);
        if vrf == MULTICAST {
            return v.table.update(&p, |val| *val = val.map(|s| s & !QUEUED).filter(|s| s & ID != NONE));
        }
        if !self.caps.objects {
            return self.encode_inline(v, p);
        }
        if let Some((_, s)) = v.source {
            return self.encode_source(v, s, p);
        }
        v.table.update(&p, |val| {
            let Some(slot) = *val else { return };
            let mut slot = slot & !(QUEUED | FAILED);
            let want = self.best(slot, Group::active).and_then(|k| k.kernel());
            let reject = want.is_some_and(|w| self.groups[w.0].rejects());
            let ty = if reject { libc::RTN_UNREACHABLE } else { libc::RTN_UNICAST };
            let body = |proto| nl::rtmsg(p.is_ipv6(), p.len(), table, proto, 0, if proto == 0 { 0 } else { ty }, 0);
            let common = |m: &mut MsgBuf| {
                if !p.is_default() {
                    m.ip(libc::RTA_DST, p.addr());
                }
                m.u32(libc::RTA_TABLE, table);
                m.u32(libc::RTA_PRIORITY, KERNEL_METRIC);
            };
            if let Some((g, proto, src)) = want {
                if !reject && self.groups[g].kernel.is_none() {
                    self.sync_group(g);
                }
                slot |= INSTALLED;
                let kid = self.id_base + GROUP_OFFSET + g;
                let mtu = self.groups[g].key.mtu;
                self.msg(Key::Route { vrf, prefix: p, installed: Some(proto) }, |m, seq| {
                    m.begin(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, seq, &body(rtprot(proto)));
                    common(m);
                    if let Some(a) = src {
                        m.ip(libc::RTA_PREFSRC, a);
                    }
                    if let Some(mtu) = mtu {
                        m.nest(libc::RTA_METRICS, |m| m.u32(nl::RTAX_MTU, mtu));
                    }
                    if !reject {
                        m.u32(nl::RTA_NH_ID, kid);
                    }
                    m.end();
                });
            } else if slot & INSTALLED != 0 {
                slot &= !INSTALLED;
                self.msg(Key::Route { vrf, prefix: p, installed: None }, |m, seq| {
                    m.begin(libc::RTM_DELROUTE, 0, seq, &body(0));
                    common(m);
                    m.end();
                });
            }
            self.leave_inline(table, table, None, &p);
            *val = (slot & (ID | INSTALLED) != NONE).then_some(slot);
        });
    }
}

/// The address to look up to reach `n`, if it does not say where to go.
fn lookup_address(n: &NextHop) -> Option<IpAddr> {
    match (n.gateway, n.encap) {
        _ if n.ifindex != 0 => None,
        (Some(g), _) => Some(g),
        (None, Encap::Srv6(s)) => Some(IpAddr::V6(s.as_slice()[0])),
        _ => None,
    }
}

/// The labels of a next hop that is given by nothing else.
fn by_label(n: &NextHop) -> Option<Labels> {
    match n.encap {
        Encap::Mpls(l) if n.gateway.is_none() && n.ifindex == 0 && !n.blackhole => Some(l),
        _ => None,
    }
}

/// What `n` depends on: (VRF, address).
fn dependency(k: &GroupKey, n: &NextHop) -> Option<(u32, IpAddr)> {
    let vrf = if matches!(n.encap, Encap::Vxlan { .. }) { 0 } else { n.vrf.map_or(k.vrf, |v| v.0) };
    lookup_address(n).map(|a| (vrf, a))
}

struct Reach {
    nhs: Vec<Rnh>,
    metric: u32,
    connected: bool,
    distance: u8,
    prefix: Prefix,
    /// Of the route.
    group: Option<u32>,
    learned: Option<Learned>,
}

/// Next hop resolution. Read-only, so that the result does not depend on the
/// order in which groups are looked at.
struct Resolver<'a> {
    core: &'a Core,
    vrfs: &'a FastMap<u32, VrfRib>,
    topo: &'a Topology,
    no_default: &'a HashSet<(u32, bool)>,
}

impl Resolver<'_> {
    fn direct(&self, gw: Option<IpAddr>, ifindex: u32, v6: bool, n: &NextHop) -> Option<Rnh> {
        if !self.topo.usable.contains(&ifindex) {
            return None;
        }
        let onlink = gw.is_some_and(|a| {
            let ll = matches!(a, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80);
            !ll && (n.onlink || !self.topo.subnets.iter().any(|(i, p)| *i == ifindex && p.contains(a)))
        });
        Some(Rnh { v6: gw.map_or(v6, |a| a.is_ipv6()), gw, ifindex, onlink, weight: n.weight, encap: without_implicit_null(n.encap), reject: false })
    }

    fn group(&self, k: &GroupKey) -> Vec<Rnh> {
        if let Some(n) = k.hops().find(|n| n.blackhole) {
            return vec![Rnh { v6: k.v6, gw: None, ifindex: 0, onlink: false, weight: 1, encap: Encap::None, reject: n.reject }];
        }
        let mut v = self.members(k, &mut vec![]);
        // Better no route than one that means something else.
        v.retain(|r| {
            let why = self.core.caps.refuses(k.v6, r.gw, &r.encap);
            if let Some(w) = why.filter(|w| self.core.refused.borrow_mut().insert(w)) {
                crate::log!("this kernel does not support {w}; such routes are not installed");
            }
            why.is_none()
        });
        // The same next hop found in two ways gets both shares.
        v.sort_unstable();
        v.dedup_by(|b, a| {
            let same = Rnh { weight: 0, ..*a } == Rnh { weight: 0, ..*b };
            if same {
                a.weight = a.weight.saturating_add(b.weight);
            }
            same
        });
        v
    }

    /// A router behind a VXLAN tunnel: a neighbor on the interface that routes
    /// for the L3 VNI, whose MAC addresses are set up along with the next hop.
    fn overlay(&self, vrf: u32, vtep: IpAddr, v6: bool, n: &NextHop, stack: &mut Vec<(u32, IpAddr)>) -> Option<Rnh> {
        let Encap::Vxlan { vni, .. } = n.encap else { return None };
        let dev = match self.topo.l3vnis.get(&vni) {
            Some(l3) => l3.svi,
            // The other router expects a VNI that is not used here (downstream VNI).
            // A device that serves many networks can send to any.
            None => self.topo.l3vnis.values().find(|l| l.vrf == vrf && l.vni != 0)?.vxlan,
        };
        self.gateway(0, vtep, true, stack)?;
        // An IPv6 route cannot have an IPv4 gateway, but a mapped one will do,
        // as it only serves to find the MAC address.
        let gw = match vtep {
            IpAddr::V4(a) if v6 => IpAddr::V6(a.to_ipv6_mapped()),
            a => a,
        };
        let usable = self.topo.usable.contains(&dev);
        usable.then_some(Rnh { v6: gw.is_ipv6(), gw: Some(gw), ifindex: dev, onlink: true, weight: n.weight, encap: n.encap, reject: false })
    }

    fn members(&self, k: &GroupKey, stack: &mut Vec<(u32, IpAddr)>) -> Vec<Rnh> {
        let mut v = self.members_of(k, false, stack);
        if v.is_empty() {
            v = self.members_of(k, true, stack);
        }
        if let Some(fec) = &k.fec {
            for r in &mut v {
                let l = fec.iter().find(|f| Some(f.gateway) == r.gw && (f.ifindex == 0 || f.ifindex == r.ifindex));
                let l = l.and_then(|f| Labels::new(&[f.label])).map_or(Encap::None, Encap::Mpls);
                r.encap = nest(r.encap, without_implicit_null(l)).unwrap_or(r.encap);
            }
        }
        v
    }

    /// The path of a segment routing policy.
    fn policy(&self, color: u32, end: IpAddr, stack: &mut Vec<(u32, IpAddr)>) -> Vec<Rnh> {
        let Some(g) = self.core.policies.get(&(color, end)).filter(|_| color != 0 && stack.len() < 8) else { return vec![] };
        // Nothing the policy uses may depend on the policy.
        stack.push((0, end));
        let v = self.members(&self.core.groups[g.group].key, stack);
        stack.pop();
        v
    }

    /// Do with a packet what we do with those that arrive with the first of these labels.
    fn labeled(&self, l: &Labels, n: &NextHop, stack: &mut Vec<(u32, IpAddr)>) -> Vec<Rnh> {
        let Some((first, rest)) = l.as_slice().split_first() else { return vec![] };
        let me = (LABELS, IpAddr::V4((*first).into()));
        let Some(Lfe::Forward(g)) = self.core.labels.get(first).and_then(|e| e.from.first()).map(|f| &f.1) else { return vec![] };
        if stack.len() >= 8 || stack.contains(&me) {
            return vec![];
        }
        stack.push(me);
        let v = self.members(&self.core.groups[*g].key, stack);
        stack.pop();
        let rest = Labels::new(rest).filter(|r| !r.is_empty()).map_or(Encap::None, Encap::Mpls);
        v.into_iter().filter_map(|r| Some(Rnh { weight: n.weight, encap: nest(rest, r.encap)?, ..r })).collect()
    }

    fn members_of(&self, k: &GroupKey, backup: bool, stack: &mut Vec<(u32, IpAddr)>) -> Vec<Rnh> {
        let mut v = vec![];
        for n in k.hops().filter(|n| n.backup == backup) {
            if let (true, Some(a)) = (n.color != 0, n.gateway) {
                let own = without_implicit_null(n.encap);
                let via = self.policy(n.color, a, stack);
                let before = v.len();
                v.extend(via.iter().filter_map(|r| Some(Rnh { weight: n.weight, encap: nest(own, r.encap)?, ..*r })));
                if v.len() > before {
                    continue;
                }
            }
            if let Some(l) = by_label(n) {
                v.extend(self.labeled(&l, n, stack));
                continue;
            }
            match n.gateway {
                Some(vtep) if matches!(n.encap, Encap::Vxlan { .. }) => v.extend(self.overlay(n.vrf.map_or(k.vrf, |v| v.0), vtep, k.v6, n, stack)),
                gw => match (lookup_address(n), gw) {
                    (Some(a), _) => {
                        if let Some(r) = self.gateway(n.vrf.map_or(k.vrf, |v| v.0), a, k.nhs.recursive, stack) {
                            let own = without_implicit_null(n.encap);
                            let weight = |r: &Rnh| if k.nhs.underlay_weights { r.weight } else { n.weight };
                            v.extend(r.nhs.iter().filter_map(|r| Some(Rnh { weight: weight(r), encap: nest(own, r.encap)?, ..*r })));
                        }
                    }
                    (None, gw) => v.extend(self.direct(gw, n.ifindex, k.v6, n)),
                },
            }
        }
        v
    }

    /// `stack`: the gateways being resolved. Routes that depend on one of them
    /// are passed over, as a gateway cannot be reached through itself.
    fn gateway(&self, vrf: u32, a: IpAddr, recursive: bool, stack: &mut Vec<(u32, IpAddr)>) -> Option<Reach> {
        if stack.len() >= 8 || self.topo.local.contains(&(vrf, a)) {
            return None;
        }
        stack.push((vrf, a));
        let r = self.vrfs.get(&vrf).and_then(|v| {
            v.table.lookup(a, |p, slot| {
                if p.is_default() && self.no_default.contains(&(vrf, p.is_ipv6())) {
                    return None;
                }
                let c = self.core.candidates(slot);
                c.into_iter().find_map(|path| self.through(p, &self.core.paths[path].key, a, recursive, stack))
            })
        });
        stack.pop();
        r.flatten()
    }

    /// Reach `a` using a route. `None`: try the next one. `Some(None)`: unreachable.
    fn through(&self, prefix: Prefix, path: &PathKey, a: IpAddr, recursive: bool, stack: &mut Vec<(u32, IpAddr)>) -> Option<Option<Reach>> {
        let k = &self.core.groups[path.group].key;
        let nhs: Vec<&NextHop> = k.hops().collect();
        if nhs.iter().any(|n| n.blackhole) {
            return Some(None);
        }
        let attached = nhs.iter().all(|n| n.gateway.is_none() && n.ifindex != 0);
        let depends = |n: &&NextHop| dependency(k, n).is_some_and(|d| stack.contains(&d));
        if !recursive && !attached || nhs.iter().any(depends) {
            return None;
        }
        let via = self.members(k, stack);
        if via.is_empty() {
            return None;
        }
        let nhs = via.iter().filter_map(|r| match r.gw {
            Some(_) => Some(*r),
            // The last router on the way: `a` is a neighbor on this interface.
            None => self.direct(Some(a), r.ifindex, a.is_ipv6(), &NextHop { weight: r.weight, encap: r.encap, ..NextHop::interface(0) }),
        }).collect();
        Some(Some(Reach { nhs, metric: path.metric, connected: path.proto == Proto::Connected, distance: path.distance, prefix, group: Some(path.group), learned: path.learned }))
    }
}

impl Rib {
    /// `range`: 0 or 1, see [`id_range`].
    pub fn new(range: u32) -> Rib {
        Rib {
            core: Core {
                paths: Slab::new(),
                path_ids: Default::default(),
                groups: Slab::new(),
                group_ids: Default::default(),
                multis: Slab::new(),
                singles: Slab::new(),
                single_ids: Default::default(),
                dead_groups: vec![],
                keep: Duration::ZERO,
                covered: HashSet::new(),
                cover_dirty: false,
                watch: Default::default(),
                nh_dirty: false,
                id_base: LOW * (range + 1),
                cur: Batch::default(),
                sealed: VecDeque::new(),
                redist_mask: 0,
                redist: vec![],
                report_mask: 0,
                there: vec![],
                generation: Default::default(),
                fecs: Default::default(),
                policies: HashMap::new(),
                by_label: false,
                labels: BTreeMap::new(),
                dirty_labels: BTreeSet::new(),
                l3vnis: HashMap::new(),
                caps: Caps::ALL,
                refused: Default::default(),
                placed: Placed::default(),
                now: seconds(),
            },
            vrfs: Default::default(),
            dying: vec![],
            topo: Topology::default(),
            tracked: Default::default(),
            no_default: HashSet::new(),
            maps: Maps::default(),
            nh_events: vec![],
            policy_events: vec![],
            label_errors: vec![],
            failed_labels: vec![],
            failed: 0,
            failed_groups: false,
            failed_routes: false,
            resilient: HashMap::new(),
        }
    }

    /// To be called before there are routes.
    pub fn set_caps(&mut self, c: Caps) {
        self.core.caps = c;
    }
    pub fn caps(&self) -> Caps {
        self.core.caps
    }

    /// What the kernel really has of IPv6 routes of ours that have no next hop objects.
    pub fn read_placed(&mut self, routes: &[crate::net::KRoute]) {
        self.core.placed.read(routes);
    }

    /// From now on, write routes with next hop objects or without, and write all once more.
    /// Each takes the place of the old one, so that there is always one. Nothing may be on its
    /// way to the kernel; `have` is for `read_placed`. The objects themselves are left.
    pub fn use_objects(&mut self, on: bool, have: &[crate::net::KRoute]) {
        let core = &mut self.core;
        core.caps.objects = on;
        core.placed.read(have);
        if on {
            // None of them is there.
            let old: Vec<_> = core.groups.v.iter_mut().enumerate()
                .filter_map(|(i, g)| Some((i as u32, g.as_mut()?.kernel.take()?))).collect();
            core.singles.v.iter_mut().flatten().for_each(|s| s.installed = false);
            for (g, _) in &old {
                if !core.groups[*g].rejects() {
                    core.sync_group(*g);
                }
            }
            old.into_iter().for_each(|(_, members)| core.release_singles(members));
        }
        for v in self.vrfs.values_mut().chain(&mut self.dying) {
            let (id, source) = (v.id, v.source.is_some());
            let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
            v.table.for_each_mut(|p, slot| {
                if *slot & INSTALLED == 0 {
                    return;
                }
                if source && !on {
                    core.placed.set_whole(id, &p);
                }
                if *slot & QUEUED == 0 {
                    *slot |= QUEUED;
                    q.push(p);
                }
            });
        }
    }

    /// First of the ids for next hop objects of routes, and the end of them.
    pub fn route_nexthops(&self) -> std::ops::Range<u32> {
        self.core.id_base..self.bridge_ids()
    }

    // ---- VRFs ----

    pub fn add_vrf(&mut self, id: u32, table_id: u32) {
        self.redo_pops(id);
        self.vrfs.entry(id).or_insert_with(|| VrfRib::new(id, table_id));
        self.core.nh_dirty = true;
    }

    /// Tables that belong to no VRF.
    pub fn extra_tables(&self) -> impl Iterator<Item = u32> + '_ {
        self.vrfs.values().filter(|v| (INTERNAL..SOURCES).contains(&v.id)).map(|v| v.table_id)
    }

    pub fn has_vrf(&self, id: u32) -> bool {
        self.vrfs.contains_key(&id)
    }

    fn redo_pops(&mut self, vrf: u32) {
        let core = &mut self.core;
        let pops = core.labels.iter().filter(|(_, e)| e.from.iter().any(|f| f.1 == Lfe::Pop(vrf)));
        core.dirty_labels.extend(pops.map(|(l, _)| *l));
    }

    pub fn remove_vrf(&mut self, id: u32) {
        self.sources(id).into_iter().for_each(|s| self.remove_vrf(s.0));
        self.maps.alias.remove(&id);
        self.resilient.remove(&id);
        self.redo_pops(id);
        let Some(mut v) = self.vrfs.remove(&id) else { return };
        let core = &mut self.core;
        let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
        v.table.for_each_mut(|p, slot| {
            for c in core.candidates(*slot) {
                core.release_path(c);
            }
            if *slot & MULTI != 0 {
                core.multis.remove(*slot & ID);
            }
            *slot = *slot & (QUEUED | INSTALLED) | NONE;
            if *slot & (QUEUED | INSTALLED) == INSTALLED {
                *slot |= QUEUED;
                q.push(p);
            }
        });
        core.nh_dirty = true;
        self.dying.push(v);
    }

    /// Groups that routes in a VRF use are to be resilient, from the next route on.
    pub fn set_resilient(&mut self, vrf: u32, r: Option<Resilient>) {
        match r {
            Some(r) => self.resilient.insert(vrf, r),
            None => self.resilient.remove(&vrf),
        };
    }

    /// Keep groups in the kernel for this long after the last route that uses them.
    pub fn set_keep(&mut self, d: Duration) {
        self.core.keep = d;
        let t = Instant::now() + d;
        for g in self.core.dead_groups.clone() {
            if let Some(Some(g)) = self.core.groups.v.get_mut(g as usize) {
                g.dies = g.dies.filter(|_| !d.is_zero()).map(|o| o.min(t));
            }
        }
    }

    /// When a group that nothing uses has been kept for long enough.
    pub fn next_death(&self) -> Option<Instant> {
        self.core.dead_groups.iter().filter_map(|g| self.core.groups.v.get(*g as usize)?.as_ref()?.dies).min()
    }

    // ---- routes ----

    fn intern_group(&mut self, key: GroupKey) -> u32 {
        if let Some(g) = self.core.group_ids.get(&key) {
            return *g;
        }
        let resolved = self.resolver().group(&key);
        self.core.by_label |= key.nhs.nexthops().iter().any(|n| by_label(n).is_some());
        let key = Rc::new(key);
        let was_active = !resolved.is_empty();
        self.core.watch_group(&key, true);
        let told = told(&key.nhs, &resolved);
        let g = Group { key: key.clone(), refs: 0, resolved, told, was_active, kernel: None, lost: false, dies: None, since: self.core.now };
        let id = self.core.groups.insert(g);
        self.core.group_ids.insert(key, id);
        id
    }

    /// The caller must add a reference.
    fn intern(&mut self, vrf: u32, v6: bool, proto: Proto, generation: bool, a: &RouteAttrs, fec: Option<Rc<Vec<FecLabel>>>, (skip, map_src): (u64, Option<IpAddr>)) -> u32 {
        let group = self.intern_group(GroupKey { vrf, v6, nhs: a.group.clone(), fec, mtu: a.mtu, skip, resilient: self.resilient.get(&vrf).copied() });
        let key = PathKey { group, metric: a.metric, tag: a.tag, proto, distance: a.distance, src: a.src, map_src, generation, learned: a.learned };
        let core = &mut self.core;
        *core.path_ids.entry(key).or_insert_with(|| {
            core.groups[group].refs += 1;
            core.paths.insert(Path { key, refs: 0 })
        })
    }

    fn fec(&self, vrf: u32, p: &Prefix, proto: Proto) -> Option<Rc<Vec<FecLabel>>> {
        if vrf != 0 || self.core.fecs.is_empty() || !takes_fec(proto) {
            return None;
        }
        self.core.fecs.get(p).cloned()
    }

    /// What the route map for `proto` makes of a route: denied next hops, and a source address.
    fn mapped(&self, vrf: u32, p: &Prefix, proto: Proto, a: &RouteAttrs) -> (u64, Option<IpAddr>) {
        if proto == Proto::Table && vrf >= SOURCES {
            return (0, None); // The original has been through them.
        }
        let Some(name) = self.maps.get(vrf, p.is_ipv6(), proto) else { return (0, None) };
        let (mut skip, mut src) = (0, None);
        for (i, n) in a.group.nexthops().iter().enumerate().take(64) {
            let ifindex = match n.gateway {
                Some(g) if n.ifindex == 0 => {
                    let r = self.resolver().gateway(n.vrf.map_or(vrf, |v| v.0), g, false, &mut vec![]);
                    r.and_then(|r| r.nhs.first().map(|n| n.ifindex)).unwrap_or(0)
                }
                _ => n.ifindex,
            };
            let mut r = filter::Route {
                metric: Some(a.metric), tag: a.tag, proto: Some(proto), nexthop: n.gateway, blackhole: n.blackhole,
                instance: if proto == Proto::Table { a.tag } else { 0 },
                ifname: self.maps.ifnames.get(&ifindex).map_or("", |n| n), ..filter::Route::new(*p)
            };
            if self.maps.filters.route_map(name, &mut r) == Some(true) {
                src = r.src.filter(|s| s.is_ipv6() == p.is_ipv6()).or(src);
            } else {
                skip |= 1 << i;
            }
        }
        (skip, src)
    }

    /// Change the route maps, and pass the routes through them again that they concern.
    pub fn set_maps(&mut self, mut m: Maps) {
        m.alias.clone_from(&self.maps.alias);
        if m == self.maps {
            return;
        }
        let old = std::mem::replace(&mut self.maps, m);
        let changed = |vrf, v6, proto| match (old.get(vrf, v6, proto), self.maps.get(vrf, v6, proto)) {
            (None, None) => false,
            (Some(a), Some(b)) if a == b => old.filters != self.maps.filters || old.ifnames != self.maps.ifnames && self.maps.filters.uses_interfaces(a),
            _ => true,
        };
        let mut hit = HashSet::new();
        for (v, v6, p) in self.families() {
            if changed(v, v6, p) {
                hit.insert((v, v6, p));
            }
        }
        self.map_again(&hit);
    }

    fn families(&self) -> impl Iterator<Item = (u32, bool, Proto)> + '_ {
        self.vrfs.keys().flat_map(|v| [(*v, false), (*v, true)]).flat_map(|(v, f)| Proto::ALL.map(|p| (v, f, p)))
    }

    fn map_again(&mut self, wanted: &HashSet<(u32, bool, Proto)>) {
        if wanted.is_empty() {
            return;
        }
        let mut todo = vec![];
        for v in self.vrfs.values() {
            // By family and protocol.
            let hit: Vec<[bool; 2]> = Proto::ALL.iter().map(|p| [false, true].map(|v6| wanted.contains(&(v.id, v6, *p)))).collect();
            if !hit.iter().flatten().any(|h| *h) {
                continue;
            }
            v.table.for_each(|p, slot| {
                for c in self.core.candidates(slot) {
                    if hit[self.core.paths[c].key.proto as usize][p.is_ipv6() as usize] {
                        todo.push((v.id, p, c));
                    }
                }
            });
        }
        // The paths must not go away while the list refers to them.
        todo.iter().for_each(|t| self.core.paths[t.2].refs += 1);
        for (vrf, p, c) in todo {
            let k = self.core.paths[c].key;
            let a = self.core.attrs(&k);
            if self.mapped(vrf, &p, k.proto, &a) != (self.core.groups[k.group].key.skip, k.map_src) {
                self.set_generation(vrf, p, k.proto, k.generation, Ok(&a));
            }
            self.core.release_path(c);
        }
    }

    pub fn apply(&mut self, proto: Proto, b: &RouteBatch) -> bool {
        let vrf = b.vrf.0;
        if !self.vrfs.contains_key(&vrf) {
            return false;
        }
        self.core.now = seconds();
        // Look up each used set of attributes once and hold on to it.
        let mut ids: Vec<[Option<u32>; 2]> = vec![[None; 2]; b.all_attrs().len()];
        // Routes that get labels, by position.
        let mut labeled: Vec<(usize, u32)> = vec![];
        let generation = self.core.generation[proto as usize];
        for (i, op) in b.ops().iter().enumerate() {
            if let Some(a) = op.attrs {
                let f = op.prefix.is_ipv6() as usize;
                let fec = self.fec(vrf, &op.prefix, proto);
                if fec.is_some() || self.maps.get(vrf, f == 1, proto).is_some() {
                    let a = &b.all_attrs()[a.index()];
                    let id = self.intern(vrf, f == 1, proto, generation, a, fec, self.mapped(vrf, &op.prefix, proto, a));
                    self.core.paths[id].refs += 1;
                    labeled.push((i, id));
                    continue;
                }
                if ids[a.index()][f].is_none() {
                    let id = self.intern(vrf, f == 1, proto, generation, &b.all_attrs()[a.index()], None, (0, None));
                    self.core.paths[id].refs += 1;
                    ids[a.index()][f] = Some(id);
                }
            }
        }
        let (core, v) = (&mut self.core, self.vrfs.get_mut(&vrf).expect("checked"));
        let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
        let mut next_labeled = labeled.iter().peekable();
        for (i, op) in b.ops().iter().enumerate() {
            let new = match next_labeled.next_if(|l| l.0 == i) {
                Some((_, id)) => Some(*id),
                None => op.attrs.and_then(|a| ids[a.index()][op.prefix.is_ipv6() as usize]),
            };
            let sub = new.map_or(0, |n| core.paths[n].key.sub());
            if let Some(n) = new {
                core.paths[n].refs += 1;
            }
            v.table.update_at(&op.prefix, |val, since| core.set(vrf, &op.prefix, val, since, proto, sub, new, &mut q));
        }
        for id in ids.into_iter().flatten().flatten().chain(labeled.into_iter().map(|l| l.1)) {
            core.release_path(id);
        }
        true
    }

    /// One route. For Kernel and Static `sub` tells which one to withdraw, see
    /// `PathKey::sub`; for Connected the interface does, through [`Rib::del_connected`].
    pub fn set(&mut self, vrf: u32, p: Prefix, proto: Proto, new: Result<&RouteAttrs, u32>) {
        self.set_generation(vrf, p, proto, self.core.generation[proto as usize], new);
    }

    fn set_generation(&mut self, vrf: u32, p: Prefix, proto: Proto, generation: bool, new: Result<&RouteAttrs, u32>) {
        if !self.vrfs.contains_key(&vrf) {
            return;
        }
        self.core.now = seconds();
        let (id, sub) = match new {
            Ok(a) => {
                let fec = self.fec(vrf, &p, proto);
                let id = self.intern(vrf, p.is_ipv6(), proto, generation, a, fec, self.mapped(vrf, &p, proto, a));
                self.core.paths[id].refs += 1;
                (Some(id), self.core.paths[id].key.sub())
            }
            Err(sub) => (None, sub),
        };
        let (core, v) = (&mut self.core, self.vrfs.get_mut(&vrf).expect("checked"));
        let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
        v.table.update_at(&p, |val, since| core.set(vrf, &p, val, since, proto, sub, id, &mut q));
    }

    fn connected_attrs(ifindex: u32) -> RouteAttrs {
        RouteAttrs::new(NextHopGroup::new(vec![NextHop::interface(ifindex)], false), 0)
    }
    pub fn add_connected(&mut self, vrf: u32, p: Prefix, ifindex: u32) {
        self.set(vrf, p, Proto::Connected, Ok(&Self::connected_attrs(ifindex)));
    }
    pub fn del_connected(&mut self, vrf: u32, p: Prefix, ifindex: u32) {
        let key = GroupKey::new(vrf, p.is_ipv6(), Self::connected_attrs(ifindex).group);
        if let Some(g) = self.core.group_ids.get(&key).copied() {
            self.set(vrf, p, Proto::Connected, Err(g));
        }
    }

    /// Next hops of a route that is in the table.
    pub fn attrs_of(&self, vrf: u32, p: &Prefix, proto: Proto, sub: u32) -> Option<RouteAttrs> {
        let slot = self.vrfs.get(&vrf)?.table.get(p)?;
        let c = self.core.candidates(slot);
        let k = c.into_iter().map(|c| self.core.paths[c].key).find(|k| k.proto == proto && k.sub() == sub)?;
        Some(self.core.attrs(&k))
    }

    /// Tells apart what the current connection of `proto` has installed.
    pub fn generation(&self, proto: Proto) -> bool {
        self.core.generation[proto as usize]
    }

    /// From now on routes and labels of `proto` are told apart from those it has now.
    pub fn new_generation(&mut self, proto: Proto) {
        let g = &mut self.core.generation[proto as usize];
        *g = !*g;
    }

    /// Withdraw the routes from before `new_generation`.
    pub fn flush_old(&mut self, proto: Proto) {
        let g = !self.core.generation[proto as usize];
        self.flush_where(None, |k| k.proto == proto && k.generation == g);
        self.flush_labels(proto, false);
    }

    /// Withdraw all routes of `proto`.
    pub fn flush(&mut self, vrf: Option<u32>, proto: Proto) {
        self.flush_where(vrf, |k| k.proto == proto);
    }

    fn flush_where(&mut self, vrf: Option<u32>, doomed: impl Fn(&PathKey) -> bool) {
        let core = &mut self.core;
        // Deleting a group makes the kernel drop its routes, which is much
        // faster than deleting them. Possible where no other protocol uses it.
        let mut dying: Vec<bool> = core.groups.v.iter()
            .map(|g| g.as_ref().is_some_and(|g| core.caps.objects && g.kernel.is_some() && (vrf.is_none() || vrf == Some(g.key.vrf))))
            .collect();
        for (_, p) in core.paths.iter().filter(|(_, p)| !doomed(&p.key)) {
            dying[p.key.group as usize] = false;
        }
        for v in self.vrfs.values_mut().filter(|v| vrf.is_none() || vrf == Some(v.id)) {
            let id = v.id;
            let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
            v.table.for_each_mut_at(|p, slot, since| {
                let subs = core.candidates(*slot).into_iter().map(|c| core.paths[c].key).filter(|k| doomed(k));
                let subs: Vec<(Proto, u32)> = subs.map(|k| (k.proto, k.sub())).collect();
                if subs.is_empty() {
                    return;
                }
                let before = core.best(*slot, Group::active);
                for (proto, s) in subs {
                    *slot = core.replace(*slot, since, proto, s, None);
                }
                if before.is_some_and(|b| dying[b.group as usize]) && *slot & (QUEUED | FAILED) == 0 {
                    *slot &= !INSTALLED;
                }
                let after = core.best(*slot, Group::active);
                core.changed(id, p, slot, before, after, &mut q);
                if *slot & (ID | QUEUED) == NONE {
                    // Cannot be removed here; encode() does it.
                    *slot |= QUEUED;
                    q.push(p);
                }
            });
        }
        for g in (0..dying.len()).filter(|g| dying[*g]) {
            core.drop_group(g as u32);
        }
    }

    // ---- next hops ----

    fn resolver(&self) -> Resolver<'_> {
        Resolver { core: &self.core, vrfs: &self.vrfs, topo: &self.topo, no_default: &self.no_default }
    }

    pub fn set_topology(&mut self, t: Topology) {
        if t != self.topo {
            self.core.l3vnis = t.l3vnis.clone();
            self.topo = t;
            self.core.nh_dirty = true;
            let by_link = |n: &str| self.maps.filters.uses_interfaces(n);
            if !self.maps.by.is_empty() {
                let hit = self.families().filter(|(v, f, p)| self.maps.get(*v, *f, *p).is_some_and(by_link)).collect();
                self.map_again(&hit);
            }
        }
    }

    /// `v`: where a default route does not serve to reach next hops, by VRF and family (true: IPv6).
    pub fn set_no_default(&mut self, v: HashSet<(u32, bool)>) {
        self.core.nh_dirty |= v != self.no_default;
        self.no_default = v;
    }

    /// Report all tracked next hops, or those of one VRF, again.
    pub fn report_all(&mut self) {
        self.nh_events.extend(self.tracked.values().filter_map(|t| t.status.clone()));
    }

    /// Everything that clients track.
    pub fn all_tracked(&self) -> impl Iterator<Item = &NextHopStatus> {
        self.tracked.values().filter_map(|t| t.status.as_ref())
    }

    /// Protocol of the route that is used for `p`.
    pub fn best_proto(&self, vrf: u32, p: &Prefix) -> Option<Proto> {
        self.core.best(self.vrfs.get(&vrf)?.table.get(p)?, Group::active).map(|k| k.proto)
    }

    pub fn track(&mut self, vrf: u32, a: IpAddr, color: u32) {
        let key = (vrf, a, color);
        let t = self.tracked.entry(key).or_insert(Tracked { refs: 0, status: None });
        t.refs += 1;
        if t.refs == 1 {
            self.core.watch(vrf, a, true);
        }
        // Report it even if it is known already: the client is new.
        let s = self.status(vrf, a, color);
        self.nh_events.push(s.clone());
        self.tracked.get_mut(&key).expect("just added").status = Some(s);
    }

    pub fn untrack(&mut self, vrf: u32, a: IpAddr, color: u32) {
        if let Some(t) = self.tracked.get_mut(&(vrf, a, color)) {
            t.refs -= 1;
            if t.refs == 0 {
                self.tracked.remove(&(vrf, a, color));
                self.core.watch(vrf, a, false);
            }
        }
    }

    // ---- labels and policies ----

    /// Labels to push on the route for `p`; none if empty.
    pub fn set_fec(&mut self, p: Prefix, labels: Vec<FecLabel>) {
        if labels.is_empty() {
            if self.core.fecs.remove(&p).is_none() {
                return;
            }
        } else {
            self.core.fecs.insert(p, Rc::new(labels));
        }
        let Some(slot) = self.vrfs.get(&0).and_then(|v| v.table.get(&p)) else { return };
        let old: Vec<PathKey> = self.core.candidates(slot).into_iter().map(|c| self.core.paths[c].key).collect();
        for k in old.into_iter().filter(|k| takes_fec(k.proto)) {
            let a = self.core.attrs(&k);
            self.set_generation(0, p, k.proto, k.generation, Ok(&a));
        }
    }

    pub fn set_policy(&mut self, color: u32, end: IpAddr, path: Option<NextHopGroup>) {
        let new = path.map(|nhs| {
            let g = self.intern_group(GroupKey::new(0, end.is_ipv6(), nhs));
            self.core.groups[g].refs += 1;
            g
        });
        let old = match new {
            Some(group) => self.core.policies.insert((color, end), Policy { group, up: None }),
            None => self.core.policies.remove(&(color, end)),
        };
        if let Some(p) = old {
            self.core.release_group(p.group);
        }
        self.core.nh_dirty = true;
    }

    pub fn set_label(&mut self, proto: Proto, label: u32, action: Option<LabelAction>) {
        let new = action.map(|a| match a {
            LabelAction::PopToVrf(v) => Lfe::Pop(v.0),
            LabelAction::Forward(nhs) => {
                let g = self.intern_group(GroupKey::new(0, false, nhs));
                self.core.groups[g].refs += 1;
                Lfe::Forward(g)
            }
        });
        if new.is_none() && !self.core.labels.contains_key(&label) {
            return;
        }
        let generation = self.core.generation[proto as usize];
        let e = self.core.labels.entry(label).or_insert(Label { from: vec![], installed: false });
        let old = e.from.iter().position(|f| f.0 == proto).map(|i| e.from.remove(i).1);
        if let Some(n) = new {
            e.from.push((proto, n, generation));
            e.from.sort_by_key(|f| f.0);
        }
        self.core.dirty_labels.insert(label);
        self.core.nh_dirty |= self.core.by_label;
        if let Some(Lfe::Forward(g)) = old {
            self.core.release_group(g);
        }
    }

    /// Write all labels again, in case the kernel lost some.
    pub fn rewrite_labels(&mut self) {
        self.core.dirty_labels.extend(self.core.labels.keys());
    }

    pub fn has_label(&self, label: u32) -> bool {
        self.core.labels.contains_key(&label)
    }

    pub fn label_owners(&self, label: u32) -> Vec<Proto> {
        self.core.labels.get(&label).map_or(vec![], |e| e.from.iter().map(|f| f.0).collect())
    }

    /// Remove labels from before `new_generation`, or all.
    pub fn flush_labels(&mut self, proto: Proto, all: bool) {
        let g = !self.core.generation[proto as usize];
        let old = self.core.labels.iter().filter(|(_, e)| e.from.iter().any(|f| f.0 == proto && (all || f.2 == g)));
        for l in old.map(|(l, _)| *l).collect::<Vec<u32>>() {
            self.set_label(proto, l, None);
        }
    }

    /// What a client that asks for this gets to know.
    pub fn status(&self, vrf: u32, addr: IpAddr, color: u32) -> NextHopStatus {
        let mut r = self.resolver().gateway(vrf, addr, true, &mut vec![]);
        let policy = self.resolver().policy(color, addr, &mut vec![]);
        if !policy.is_empty() {
            let base = r.take();
            r = Some(Reach {
                nhs: policy,
                metric: base.as_ref().map_or(0, |b| b.metric),
                // About the address, not about the way there.
                connected: base.as_ref().is_some_and(|b| b.connected),
                distance: base.as_ref().map_or(0, |b| b.distance),
                prefix: base.map_or(Prefix::host(addr), |b| b.prefix),
                group: None,
                learned: None,
            });
        }
        let mut ifindexes: Vec<u32> = r.iter().flat_map(|r| r.nhs.iter().map(|n| n.ifindex)).collect();
        ifindexes.sort_unstable();
        ifindexes.dedup();
        NextHopStatus {
            vrf: VrfId(vrf),
            addr,
            color,
            reachable: r.is_some(),
            connected: r.as_ref().is_some_and(|r| r.connected),
            metric: r.as_ref().map_or(0, |r| r.metric),
            ifindexes,
            labels: match r.as_ref().and_then(|r| r.nhs.first()).map(|n| n.encap) {
                Some(Encap::Mpls(l)) => l,
                _ => Labels::default(),
            },
            nexthops: r.iter().flat_map(|r| &r.nhs).map(|n| NextHop {
                gateway: n.gw.filter(|g| *g != addr),
                weight: n.weight,
                onlink: n.onlink,
                encap: n.encap,
                ..NextHop::interface(n.ifindex)
            }).collect(),
            distance: r.as_ref().map_or(0, |r| r.distance),
            gateways: r.as_ref().and_then(|r| r.group).map_or(vec![], |g| self.core.groups[g].key.nhs.nexthops().iter().filter_map(|n| n.gateway).collect()),
            learned: r.as_ref().and_then(|r| r.learned),
            prefix: r.map(|r| r.prefix),
        }
    }

    /// The kernel, or someone else, deleted one of our objects.
    pub fn kernel_deleted_nexthop(&mut self, kid: u32) {
        if !self.core.caps.objects {
            return;
        }
        let id = kid.wrapping_sub(self.core.id_base);
        if id < GROUP_OFFSET {
            if let Some(Some(s)) = self.core.singles.v.get_mut(id as usize) {
                s.installed = false;
                self.core.nh_dirty = true;
            }
        } else if let Some(Some(g)) = self.core.groups.v.get_mut((id - GROUP_OFFSET) as usize) {
            if g.kernel.is_some() {
                g.lost = true;
                self.core.nh_dirty = true;
            }
        }
    }

    /// When a link goes down the kernel deletes the next hops on it, takes them
    /// out of groups, and deletes groups that become empty: all without notice.
    /// Assuming too much here does no harm, as objects are written with REPLACE.
    pub fn link_down(&mut self, ifindex: u32) {
        let core = &mut self.core;
        core.relabel(|r| r.ifindex == ifindex);
        if !self.maps.alias.is_empty() {
            self.rewrite_sources(|_, g| g.resolved.iter().any(|r| r.ifindex == ifindex));
        }
        let core = &mut self.core;
        let mut hit = false;
        for s in core.singles.v.iter_mut().flatten().filter(|s| s.installed && (s.key.ifindex == ifindex || s.overlay.is_some_and(|o| o.l3.vxlan == ifindex))) {
            s.installed = false;
            hit = true;
        }
        if !hit {
            return;
        }
        core.nh_dirty = true;
        for g in 0..core.groups.v.len() as u32 {
            let Some(Some(group)) = core.groups.v.get(g as usize) else { continue };
            let Some(k) = &group.kernel else { continue };
            if !core.caps.objects {
                // The kernel has removed routes, or next hops from them.
                if group.resolved.iter().any(|r| r.ifindex == ifindex) {
                    core.groups[g].lost = true;
                }
                continue;
            }
            let gone = |id: u32| matches!(core.singles.v.get(id as usize), Some(Some(s)) if !s.installed);
            let (dead, left): (Vec<_>, Vec<_>) = k.iter().copied().partition(|m| gone(m.0));
            if dead.is_empty() {
                continue;
            }
            if left.is_empty() {
                core.groups[g].lost = true;
            } else {
                core.groups[g].kernel = Some(left);
                core.release_singles(dead);
            }
        }
    }

    /// Is there a route of ours for `p` in the kernel?
    pub fn owns(&self, vrf: u32, p: &Prefix) -> bool {
        self.vrfs.get(&vrf).and_then(|v| v.table.get(p)).is_some_and(|s| s & INSTALLED != 0)
    }

    /// The route for `p` in the kernel is no longer ours.
    pub fn disown(&mut self, vrf: u32, p: Prefix) {
        if let Some(v) = self.vrfs.get_mut(&vrf) {
            v.table.update(&p, |s| s.iter_mut().for_each(|s| *s &= !INSTALLED));
        }
    }

    /// Is there a route of ours for `p` that is not in the kernel?
    pub fn gave_up(&self, vrf: u32, p: &Prefix) -> bool {
        let slot = self.vrfs.get(&vrf).and_then(|v| v.table.get(p)).filter(|s| s & INSTALLED == 0);
        slot.is_some_and(|s| self.core.candidates(s).into_iter().any(|c| self.core.paths[c].key.kernel().is_some()))
    }

    /// The kernel, or someone else, changed the members of a group of ours.
    pub fn kernel_changed_group(&mut self, kid: u32, members: &[(u32, u8)]) {
        let core = &mut self.core;
        let id = kid.wrapping_sub(core.id_base);
        if !core.caps.objects || !(GROUP_OFFSET..BRIDGE_OFFSET).contains(&id) {
            return;
        }
        let g = id - GROUP_OFFSET;
        if !matches!(core.groups.v.get(g as usize), Some(Some(_))) {
            return;
        }
        let now: Vec<(u32, u8)> = members.iter().map(|(id, w)| (id.wrapping_sub(core.id_base), *w)).collect();
        let Some(old) = core.groups[g].kernel.take() else { return };
        if old != now {
            core.nh_dirty = true;
        }
        for (id, _) in &now {
            if let Some(Some(s)) = core.singles.v.get_mut(*id as usize) {
                s.refs += 1;
            }
        }
        core.groups[g].kernel = Some(now);
        core.release_singles(old);
    }

    /// Our objects as they should be in the kernel, to compare with a dump.
    pub fn kernel_nexthops(&self) -> Vec<u32> {
        let c = &self.core;
        if !c.caps.objects {
            return vec![];
        }
        let s = c.singles.iter().filter(|(_, s)| s.installed).map(|(i, _)| c.id_base + i);
        let g = c.groups.iter().filter(|(_, g)| g.kernel.is_some()).map(|(i, _)| c.id_base + GROUP_OFFSET + i);
        s.chain(g).collect()
    }

    /// First of the ids for next hop objects of bridges.
    pub fn bridge_ids(&self) -> u32 {
        self.core.id_base + BRIDGE_OFFSET
    }

    /// Send another message to the kernel in order with those of the RIB.
    /// Errors are reported unless it is a deletion.
    pub fn send(&mut self, add: bool, f: impl FnOnce(&mut MsgBuf, u32)) {
        self.core.msg(if add { Key::Neighbor } else { Key::Delete }, f);
    }

    /// MAC addresses of the routers behind tunnels: (interface, address).
    pub fn router_macs(&self) -> HashSet<(u32, Mac, u16, u32)> {
        self.core.singles.iter().filter_map(|(_, s)| s.overlay)
            .flat_map(|o| [(o.l3.vxlan, o.mac, o.l3.vlan, 0), (o.l3.vxlan, o.mac, 0, o.l3.vni), (o.l3.svi, o.mac, 0, 0)]).collect()
    }

    pub fn delete_kernel_nexthop(&mut self, kid: u32) {
        self.core.delete_nexthop(kid);
    }

    /// Re-resolve next hops if something they depend on has changed.
    pub fn settle(&mut self) {
        // Routes that become usable can make further next hops resolvable.
        for _ in 0..16 {
            if std::mem::take(&mut self.core.cover_dirty) {
                self.cover_sources();
                // Which has marked them once more.
                self.core.cover_dirty = false;
            }
            if !std::mem::take(&mut self.core.nh_dirty) {
                return;
            }
            self.resolve_all();
        }
        crate::log!("next hops keep changing; continuing later");
    }

    fn resolve_all(&mut self) {
        let r = self.resolver();
        let new: Vec<(u32, Vec<Rnh>)> = self.core.groups.iter().map(|(i, g)| (i, r.group(&g.key))).collect();
        let core = &mut self.core;
        let mut scan = false;
        let moved: HashSet<u32> = if core.labels.is_empty() && self.maps.alias.is_empty() {
            HashSet::new()
        } else {
            new.iter().filter(|(i, r)| core.groups[*i].resolved != *r).map(|(i, _)| *i).collect()
        };
        // Groups with a gateway that is behind another interface now.
        let mut elsewhere = HashSet::new();
        for (i, resolved) in new {
            let g = &mut core.groups[i];
            g.was_active = g.active();
            if g.resolved != resolved {
                let told = told(&g.key.nhs, &resolved);
                if g.told != told {
                    g.told = told;
                    // Whoever becomes active is told anyway.
                    if core.redist_mask != 0 && g.active() && !resolved.is_empty() {
                        elsewhere.insert(i);
                    }
                }
            }
            // Routes with the next hops in them have to be written again.
            g.lost |= !core.caps.objects && g.kernel.is_some() && g.was_active && g.resolved != resolved;
            g.resolved = resolved;
            let (active, had) = (g.active(), g.kernel.is_some());
            scan |= g.lost || active != g.was_active;
            if g.lost {
                // Messages still on their way may have brought it back, with
                // routes; so delete it, to be sure that they are gone.
                // encode() creates it again, ahead of the routes.
                core.drop_group(i);
            } else if had && active {
                core.sync_group(i);
            } else if had {
                core.drop_group(i);
            }
        }
        for (l, e) in &core.labels {
            if e.from.iter().any(|(_, a, _)| matches!(a, Lfe::Forward(g) if moved.contains(g))) {
                core.dirty_labels.insert(*l);
            }
        }
        if scan || !elsewhere.is_empty() {
            for v in self.vrfs.values_mut() {
                let id = v.id;
                let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
                v.table.for_each_mut(|p, slot| {
                    let hit = |c: u32| {
                        let i = core.paths[c].key.group;
                        let g = &core.groups[i];
                        g.lost || g.active() != g.was_active || elsewhere.contains(&i)
                    };
                    let hit = match *slot & ID {
                        i if *slot & MULTI != 0 => core.multis[i].iter().any(|c| hit(c.0)),
                        NONE => false,
                        i => hit(i),
                    };
                    if !hit {
                        return;
                    }
                    let before = core.best(*slot, |g| g.was_active);
                    let after = core.best(*slot, Group::active);
                    let gone = before.is_some_and(|b| {
                        let g = &core.groups[b.group];
                        b.kernel().is_some() && (g.lost || !g.active())
                    });
                    // A refused route may have left an older one, with another group.
                    if !core.caps.objects {
                        // The routes are all still there.
                        if gone && before == after && *slot & QUEUED == 0 {
                            *slot |= QUEUED;
                            q.push(p);
                        }
                    } else if gone && v.source.is_none() && *slot & (QUEUED | FAILED) == 0 {
                        *slot &= !INSTALLED;
                        if before == after {
                            *slot |= QUEUED;
                            q.push(p);
                        }
                    }
                    core.changed(id, p, slot, before, after, &mut q);
                    if let Some(a) = after.filter(|a| before == after && elsewhere.contains(&a.group)) {
                        if core.redist_mask & 1 << a.proto as u32 != 0 && id < INTERNAL && concerns_others(&p) {
                            core.tell(id, p, &a);
                        }
                    }
                });
            }
            for g in core.groups.v.iter_mut().flatten() {
                g.was_active = g.active();
                g.lost = false;
            }
        }
        if self.has_sources() {
            self.rewrite_sources(|i, _| moved.contains(&i));
        }
        let core = &mut self.core;
        for ((color, end), p) in &mut core.policies {
            let up = core.groups[p.group].active();
            if p.up != Some(up) {
                p.up = Some(up);
                self.policy_events.push((*color, *end, up));
            }
        }
        for ((vrf, a, color), old) in self.tracked.iter().map(|(k, t)| (*k, t.status.clone())).collect::<Vec<_>>() {
            let s = self.status(vrf, a, color);
            if old.as_ref() != Some(&s) {
                self.nh_events.push(s.clone());
                self.tracked.get_mut(&(vrf, a, color)).expect("tracked").status = Some(s);
            }
        }
    }

    // ---- kernel ----

    /// Are there routes in these VRFs that the kernel does not have yet?
    pub fn queued_in(&self, vrfs: impl IntoIterator<Item = u32>) -> bool {
        vrfs.into_iter().any(|v| self.vrfs.get(&v).is_some_and(|v| v.queued() > 0))
    }

    /// Like `next_batch`, but only for these VRFs.
    pub fn next_batch_in(&mut self, vrfs: impl IntoIterator<Item = u32>) -> Option<Batch> {
        let core = &mut self.core;
        for v in vrfs {
            let Some(v) = self.vrfs.get_mut(&v) else { continue };
            while core.sealed.is_empty() {
                let Some(p) = v.pop() else { break };
                core.encode(v, p);
            }
        }
        if core.sealed.is_empty() {
            core.seal();
        }
        core.sealed.pop_front()
    }

    /// The next batch for the kernel, if there is anything to write.
    pub fn next_batch(&mut self) -> Option<Batch> {
        if let Some(b) = self.core.sealed.pop_front() {
            return Some(b);
        }
        let core = &mut self.core;
        while core.sealed.is_empty() {
            let Some(l) = core.dirty_labels.pop_first() else { break };
            core.encode_label(l, &self.vrfs);
        }
        for v in self.dying.iter_mut().chain(self.vrfs.values_mut()) {
            while core.sealed.is_empty() {
                let Some(p) = v.pop() else { break };
                core.encode(v, p);
            }
        }
        self.dying.retain(|v| v.queued() > 0);
        if core.sealed.is_empty() {
            // No queued route can need these any more.
            let t = (!core.keep.is_zero()).then(Instant::now);
            for g in std::mem::take(&mut core.dead_groups) {
                let used = |g: &Group| g.refs != 0;
                if t.is_some_and(|t| core.groups.v[g as usize].as_ref().is_some_and(|g| !used(g) && g.dies.is_some_and(|d| d > t))) {
                    core.dead_groups.push(g);
                    continue;
                }
                if core.groups.v[g as usize].as_ref().is_some_and(|g| g.refs == 0) {
                    core.drop_group(g);
                    let g = core.groups.remove(g);
                    core.group_ids.remove(&g.key);
                    core.watch_group(&g.key, false);
                }
            }
            core.seal();
        }
        core.sealed.pop_front()
    }

    /// Take note of what the kernel said about a batch.
    pub fn done(&mut self, d: &Done) {
        for (i, errno) in &d.errors {
            match d.keys.get(*i as usize) {
                Some(Key::Route { vrf, prefix, installed: Some(_) }) => {
                    self.failed += 1;
                    self.failed_routes = true;
                    if self.failed <= 10 || self.failed % 10_000 == 0 {
                        let e = std::io::Error::from_raw_os_error(*errno);
                        let hint = if (SOURCES..MULTICAST).contains(vrf) { source::refusal(*errno) } else { "" };
                        crate::log!("installing {prefix}: {e}{hint} ({} failures so far)", self.failed);
                    }
                    let core = &self.core;
                    if let Some(v) = self.vrfs.get_mut(vrf) {
                        let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
                        v.table.update(prefix, |val| {
                            // An older route may still be there, whatever has
                            // become of this one in the meantime.
                            let s = val.get_or_insert(NONE);
                            *s |= FAILED | INSTALLED;
                            if *s & QUEUED == 0 && core.best(*s, Group::active).and_then(|k| k.kernel()).is_none() {
                                *s |= QUEUED;
                                q.push(*prefix);
                            }
                        });
                    }
                }
                Some(Key::Nexthop(id)) => {
                    let e = std::io::Error::from_raw_os_error(*errno);
                    crate::log!("creating next hop {id}: {e}");
                    if let Some(Some(s)) = self.core.singles.v.get_mut(*id as usize) {
                        s.installed = false;
                    }
                    self.failed_groups = true;
                }
                Some(Key::Group(id)) => {
                    if let Some(Some(g)) = self.core.groups.v.get_mut(*id as usize) {
                        g.lost = g.kernel.is_some();
                    }
                    // Went with its link, and nothing speaks against another try.
                    if *errno == libc::ENOENT {
                        self.core.nh_dirty = true;
                    } else {
                        self.failed_groups = true;
                    }
                }
                // Already gone is as good as deleted.
                Some(Key::Label(l)) => {
                    self.label_errors.push((*l, *errno));
                    self.failed_labels.push(*l);
                }
                Some(Key::Neighbor) => {
                    let e = std::io::Error::from_raw_os_error(*errno);
                    crate::log!("setting up a MAC address or neighbor: {e}");
                }
                Some(Key::Delete) | Some(Key::Route { installed: None, .. }) | None => {}
            }
        }
    }

    pub fn has_failures(&self) -> bool {
        self.failed_groups || self.failed_routes || !self.failed_labels.is_empty()
    }

    /// Try failed changes again.
    pub fn retry(&mut self) {
        self.core.dirty_labels.extend(std::mem::take(&mut self.failed_labels));
        if std::mem::take(&mut self.failed_groups) {
            self.core.nh_dirty = true;
        }
        if std::mem::take(&mut self.failed_routes) {
            for v in self.vrfs.values_mut() {
                let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
                v.table.for_each_mut(|p, slot| {
                    if *slot & (FAILED | QUEUED) == FAILED {
                        *slot |= QUEUED;
                        q.push(p);
                    }
                });
            }
        }
    }

    /// Someone deleted or replaced a route of ours: write it again.
    pub fn reassert(&mut self, vrf: u32, p: Prefix) {
        if let Some(v) = self.vrfs.get_mut(&vrf) {
            let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
            v.table.update(&p, |s| {
                if let Some(s) = s.as_mut().filter(|s| **s & (INSTALLED | QUEUED) == INSTALLED) {
                    *s |= QUEUED;
                    q.push(p);
                }
            });
        }
    }

    /// Compare with the routes of ours that the kernel really has, given per VRF
    /// as prefix -> kernel next hop id, or -> [`inline::digest`]. Returns the number of differences, which
    /// are queued to be fixed.
    pub fn audit(&mut self, kernel: &FastMap<u32, PrefixTable>) -> usize {
        let empty = PrefixTable::new();
        let mut n = 0;
        let core = &self.core;
        for v in self.vrfs.values_mut().filter(|v| v.source.is_none()) {
            let have = kernel.get(&v.id).unwrap_or(&empty);
            let mut q = Queue { q4: &mut v.q4, q6: &mut v.q6 };
            v.table.for_each_mut(|p, slot| {
                if *slot & (INSTALLED | QUEUED) != INSTALLED {
                    return;
                }
                let want = core.best(*slot, Group::active).and_then(|k| k.kernel());
                if !core.caps.objects {
                    let want = want.map(|k| {
                        let h = &core.groups[k.0].resolved;
                        let w = |r: &Rnh| if h.len() == 1 { 1 } else { r.weight };
                        inline::digest(p.is_ipv6(), h[0].ifindex == 0, h.iter().map(|r| (r.gw, r.ifindex, w(r))))
                    });
                    if have.get(&p) != want {
                        *slot |= QUEUED;
                        q.push(p);
                        n += 1;
                    }
                    return;
                }
                let want = want.map(|k| if core.groups[k.0].rejects() { 0 } else { core.id_base + GROUP_OFFSET + k.0 });
                if have.get(&p) != want {
                    *slot |= QUEUED;
                    q.push(p);
                    n += 1;
                }
            });
            let mut extra = vec![];
            have.for_each(|p, _| {
                if v.table.get(&p).is_none_or(|s| s & (INSTALLED | QUEUED) == 0) {
                    extra.push(p);
                }
            });
            n += extra.len();
            for p in extra {
                let mut q = v.queue_parts();
                q.0.update(&p, |s| *s = Some(s.unwrap_or(NONE) | INSTALLED | QUEUED));
                q.1.push(p);
            }
        }
        n
    }

    // ---- clients ----

    pub fn set_redistribution(&mut self, protos: impl Iterator<Item = Proto>) {
        self.core.redist_mask = protos.fold(0, |m, p| m | 1 << p as u32);
    }

    pub fn set_reports(&mut self, protos: impl Iterator<Item = Proto>) {
        self.core.report_mask = protos.fold(0, |m, p| m | 1 << p as u32);
    }

    /// What is as it should be already, see `Core::there`.
    pub fn take_there(&mut self) -> Vec<Key> {
        std::mem::take(&mut self.core.there)
    }

    pub fn take_redistributed(&mut self) -> Vec<(VrfId, RedistributedRoute)> {
        std::mem::take(&mut self.core.redist)
    }

    /// All selected routes of the given protocols.
    pub fn selected(&self, protos: &[Proto]) -> Vec<(VrfId, RedistributedRoute)> {
        let mut out = vec![];
        for v in self.vrfs.values().filter(|v| v.id < INTERNAL) {
            v.table.for_each(|p, slot| {
                if let Some(k) = self.core.best(slot, Group::active).filter(|k| protos.contains(&k.proto) && concerns_others(&p)) {
                    let r = RedistributedRoute { prefix: p, proto: k.proto, route: Some(self.core.told(&k)) };
                    out.push((VrfId(v.id), r));
                }
            });
        }
        out
    }

    pub fn stats(&self) -> Stats {
        let mut s = Stats {
            paths: self.core.paths.len(),
            groups: self.core.groups.len(),
            nexthops: self.core.singles.len(),
            ..Default::default()
        };
        for v in self.vrfs.values() {
            let (a, b) = v.table.len();
            s.routes4 += a;
            s.routes6 += b;
            s.table_bytes += v.table.memory();
            s.queued += v.queued();
        }
        s
    }

    /// Nothing left to write or re-resolve.
    pub fn is_idle(&self) -> bool {
        !self.core.nh_dirty
            && self.core.sealed.is_empty()
            && self.core.cur.keys.is_empty()
            && self.core.dead_groups.iter().all(|g| self.core.groups.v[*g as usize].as_ref().is_some_and(|g| g.dies.is_some()))
            && self.core.dirty_labels.is_empty()
            && self.dying.is_empty()
            && self.vrfs.values().all(|v| v.queued() == 0)
    }

    // ---- show ----

    /// Rows for `show ip route`; formatting and sorting are left to the caller's thread.
    pub fn view(&self, vrf: u32, want: impl Fn(&Prefix, Proto, u32) -> bool, ifname: &dyn Fn(u32) -> String, json: bool) -> RouteView {
        let mut out = RouteView::default();
        let Some(v) = self.vrfs.get(&vrf) else { return out };
        v.table.for_each_at(|p, slot, since| {
            let best = self.core.best(slot, Group::active);
            for (c, since) in self.core.candidates_at(slot, since) {
                let k = self.core.paths[c].key;
                if !want(&p, k.proto, k.tag) {
                    continue;
                }
                let selected = best == Some(k);
                let mark = match k.kernel() {
                    _ if !selected => ' ',
                    None => '*',
                    _ if slot & FAILED != 0 => 'r',
                    _ if slot & QUEUED != 0 => 'q',
                    _ => '*',
                };
                out.rows.push(RouteRow { prefix: p, from: v.source.map(|s| s.1), path: c, selected, mark, since });
                out.paths.entry(c).or_insert_with(|| {
                    let group = self.core.groups[k.group].kernel.is_some().then_some(self.core.id_base + GROUP_OFFSET + k.group);
                    let text = if json { self.describe_json(&k, ifname) } else { self.describe(&k, ifname) };
                    let g = &self.core.groups[k.group];
                    Shown { proto: k.proto, distance: k.distance, metric: k.metric, tag: k.tag, group, hops: (g.key.nhs.nexthops().len(), g.resolved.len()), text }
                });
            }
        });
        out
    }

    /// Neighbors to send to for `a`; empty if it cannot be reached.
    pub fn reach(&self, vrf: u32, a: IpAddr) -> Vec<NextHop> {
        self.status(vrf, a, 0).nexthops
    }

    /// Single next hops in the kernel: id, interface, gateway.
    pub fn singles(&self) -> Vec<(u32, u32, Option<IpAddr>)> {
        self.core.singles.iter().map(|(i, s)| (self.core.id_base + i, s.key.ifindex, s.key.gw)).collect()
    }

    /// VRF, table, and the number of IPv4 and IPv6 prefixes.
    pub fn table_sizes(&self) -> Vec<(u32, u32, (usize, usize))> {
        let mut v: Vec<_> = self.vrfs.values().filter(|v| v.id < SOURCES).map(|v| (v.id, v.table_id, v.table.len())).collect();
        v.sort();
        v
    }

    /// Number of IPv4 and IPv6 routes.
    pub fn routes_by_proto(&self) -> BTreeMap<Proto, (usize, usize)> {
        let mut n: BTreeMap<Proto, (usize, usize)> = BTreeMap::new();
        for v in self.vrfs.values() {
            v.table.for_each(|p, slot| {
                let copy = |p: Proto| v.source.is_some() && p == Proto::Table;
                for c in self.core.candidates(slot).into_iter().filter(|c| !copy(self.core.paths[*c].key.proto)) {
                    let e = n.entry(self.core.paths[c].key.proto).or_default();
                    if p.is_ipv6() { e.1 += 1 } else { e.0 += 1 }
                }
            });
        }
        n
    }

    /// Routers behind VXLANs that routes lead to: VNI, address, MAC address.
    pub fn vxlan_hops(&self) -> BTreeSet<(u32, IpAddr, Mac)> {
        let of = |r: &Rnh| match r.encap {
            Encap::Vxlan { vni, router_mac } => Some((vni, r.gw?, router_mac)),
            _ => None,
        };
        self.core.groups.iter().flat_map(|(_, g)| g.resolved.iter().filter_map(of)).collect()
    }

    /// Prefixes with a router behind a VXLAN as a next hop, and with how many paths.
    pub fn vxlan_prefixes(&self, vni: u32, a: IpAddr) -> BTreeMap<Prefix, usize> {
        let to = |r: &Rnh| r.gw == Some(a) && matches!(r.encap, Encap::Vxlan { vni: v, .. } if v == vni);
        let groups: HashSet<u32> = self.core.groups.iter().filter(|(_, g)| g.resolved.iter().any(to)).map(|g| g.0).collect();
        let mut v = BTreeMap::new();
        for t in self.vrfs.values().filter(|_| !groups.is_empty()) {
            t.table.for_each(|p, slot| {
                let n = self.core.candidates(slot).into_iter().filter(|c| groups.contains(&self.core.paths[*c].key.group)).count();
                if n > 0 {
                    *v.entry(p).or_default() += n;
                }
            });
        }
        v
    }

    /// Prefixes that contain `a`, longest first.
    pub fn covering(&self, vrf: u32, a: IpAddr) -> Option<Prefix> {
        let v = self.vrfs.get(&vrf)?;
        v.table.lookup(a, |p, s| self.core.best(s, Group::active).map(|_| p))
    }

    /// MTU and next hops.
    fn describe(&self, k: &PathKey, ifname: &dyn Fn(u32) -> String) -> String {
        let g = &self.core.groups[k.group];
        let mut s = String::new();
        if let Some(m) = g.key.mtu {
            let _ = write!(s, " mtu {m}");
        }
        let one = |s: &mut String, gw: Option<IpAddr>, i: u32| match (gw, i) {
            (Some(a), 0) => write!(s, " via {a}"),
            (Some(a), i) => write!(s, " via {a}, {}", ifname(i)),
            (None, 0) => write!(s, " unreachable (blackhole)"),
            (None, i) => write!(s, " is directly connected, {}", ifname(i)),
        };
        for (n, h) in g.key.nhs.nexthops().iter().enumerate() {
            if n > 0 {
                s.push_str("\n       ");
            }
            if h.reject {
                s.push_str(" unreachable (ICMP unreachable)");
                continue;
            }
            let _ = one(&mut s, h.gateway, h.ifindex);
            s.push_str(&fmt_encap(&h.encap));
            if g.key.denied(n) {
                s.push_str(" inactive (denied by route map)");
                continue;
            }
            if h.gateway.is_some() && h.ifindex == 0 {
                let r = NextHopGroup::new(vec![*h], g.key.nhs.recursive);
                let r = self.resolver().group(&GroupKey { fec: g.key.fec.clone(), ..GroupKey::new(g.key.vrf, g.key.v6, r) });
                match r.as_slice() {
                    [] => s.push_str(" inactive"),
                    [r] if r.gw == h.gateway && r.encap == without_implicit_null(h.encap) => {
                        let _ = write!(s, ", {}", ifname(r.ifindex));
                    }
                    r => {
                        s.push_str(" (recursive)");
                        for r in r {
                            s.push_str("\n         *");
                            let _ = one(&mut s, r.gw, r.ifindex);
                            s.push_str(&fmt_encap(&r.encap));
                        }
                    }
                }
            } else if !h.blackhole && !self.topo.usable.contains(&h.ifindex) {
                s.push_str(" inactive");
            }
            if h.weight != 1 {
                let _ = write!(s, ", weight {}", h.weight);
            }
            if h.color != 0 {
                let _ = write!(s, ", color {}", h.color);
            }
            if h.backup {
                s.push_str(", backup");
            }
        }
        s
    }

    /// The part of a route's object that is the same for all with this path.
    /// `FIB` stands where installed next hops are marked.
    fn describe_json(&self, k: &PathKey, ifname: &dyn Fn(u32) -> String) -> String {
        let g = &self.core.groups[k.group];
        let mut all = vec![];
        let one = |gw: Option<IpAddr>, i: u32, encap: &Encap| {
            let mut j = json!({});
            if let Some(a) = gw {
                j["ip"] = json!(a.to_string());
                j["afi"] = json!(if a.is_ipv4() { "ipv4" } else { "ipv6" });
            }
            if i != 0 {
                j["directlyConnected"] = json!(gw.is_none());
                j["interfaceIndex"] = json!(i);
                j["interfaceName"] = json!(ifname(i));
            }
            encap_json(encap, &mut j);
            j
        };
        for (i, h) in g.key.nhs.nexthops().iter().enumerate() {
            let mut j = one(h.gateway, h.ifindex, &h.encap);
            j["weight"] = json!(h.weight as u32);
            if h.backup {
                j["backup"] = json!(true);
            }
            if h.color != 0 {
                j["srteColor"] = json!(h.color);
            }
            if h.blackhole {
                j["unreachable"] = json!(true);
                j[if h.reject { "reject" } else { "blackhole" }] = json!(true);
            }
            if g.key.denied(i) {
                j["deniedByRouteMap"] = json!(true);
                all.push(j);
                continue;
            }
            if h.gateway.is_some() && h.ifindex == 0 {
                let nhs = NextHopGroup::new(vec![*h], g.key.nhs.recursive);
                let r = self.resolver().group(&GroupKey { fec: g.key.fec.clone(), ..GroupKey::new(g.key.vrf, g.key.v6, nhs) });
                let r = r.as_slice();
                j["recursive"] = json!(r.first().is_some_and(|f| r.len() > 1 || f.gw != h.gateway));
                if !r.is_empty() {
                    j["active"] = json!(true);
                }
                all.push(j);
                all.extend(r.iter().map(|r| {
                    let mut j = one(r.gw, r.ifindex, &r.encap);
                    j["resolver"] = json!(true);
                    j["active"] = json!(true);
                    j[FIB] = json!(true);
                    j
                }));
                continue;
            }
            if h.blackhole || self.topo.usable.contains(&h.ifindex) {
                j["active"] = json!(true);
                j[FIB] = json!(true);
            }
            all.push(j);
        }
        let mut j = json!({ "protocol": k.proto.name(), "distance": k.distance, "metric": k.metric, "nexthops": all });
        if let Some(m) = g.key.mtu {
            j["mtu"] = json!(m);
        }
        if k.tag != 0 {
            j["tag"] = json!(k.tag);
        }
        let j = j.to_string();
        // Without the braces.
        j[1..j.len() - 1].into()
    }

    pub fn json_labels(&self, ifname: &dyn Fn(u32) -> String) -> Json {
        Json::from_iter(self.core.labels.iter().map(|(l, e)| {
            let mut all = vec![];
            for (i, (p, a, _)) in e.from.iter().enumerate() {
                let base = || json!({ "type": p.name(), "installed": i == 0 && e.installed });
                match a {
                    Lfe::Pop(v) => {
                        let mut j = base();
                        j["vrf"] = json!(if *v == 0 { "default".into() } else { ifname(*v) });
                        all.push(j);
                    }
                    Lfe::Forward(g) if !self.core.groups[*g].active() => {
                        let mut j = base();
                        j["installed"] = json!(false);
                        all.push(j);
                    }
                    Lfe::Forward(g) => all.extend(self.core.groups[*g].resolved.iter().map(|r| {
                        let mut j = base();
                        // Without a label for the next router: implicit null.
                        let labels = if let Encap::Mpls(l) = &r.encap { l.as_slice() } else { &[3] };
                        j["outLabel"] = json!(labels[0]);
                        j["outLabelStack"] = json!(labels);
                        if let Some(a) = r.gw {
                            j["nexthop"] = json!(a.to_string());
                        }
                        j["interface"] = json!(ifname(r.ifindex));
                        j
                    })),
                }
            }
            (l.to_string(), json!({ "inLabel": *l, "installed": e.installed, "nexthops": all }))
        }))
    }

    pub fn show_labels(&self, ifname: &dyn Fn(u32) -> String) -> Vec<(u32, Proto, bool, String)> {
        let mut out = vec![];
        for (l, e) in &self.core.labels {
            for (i, (p, a, _)) in e.from.iter().enumerate() {
                let to = match a {
                    Lfe::Pop(v) => format!("pop, VRF {}", if *v == 0 { "default".into() } else { ifname(*v) }),
                    Lfe::Forward(g) => {
                        let r = &self.core.groups[*g].resolved;
                        let one = |r: &Rnh| {
                            let gw = r.gw.map_or(String::new(), |g| format!(" via {g}"));
                            let how = match r.encap {
                                Encap::Mpls(l) => format!("swap {}", fmt_labels(&l)),
                                _ => "pop".into(),
                            };
                            format!("{how}{gw} {}", ifname(r.ifindex))
                        };
                        if r.is_empty() { "inactive".into() } else { r.iter().map(one).collect::<Vec<_>>().join(", ") }
                    }
                };
                out.push((*l, *p, i == 0 && e.installed, to));
            }
        }
        out
    }
}

impl VrfRib {
    fn queue_parts(&mut self) -> (&mut PrefixTable, Queue<'_>) {
        (&mut self.table, Queue { q4: &mut self.q4, q6: &mut self.q6 })
    }
}

pub fn fmt_labels(l: &Labels) -> String {
    l.as_slice().iter().map(|l| l.to_string()).collect::<Vec<_>>().join("/")
}

fn fmt_encap(e: &Encap) -> String {
    match e {
        Encap::None => String::new(),
        Encap::Mpls(l) => format!(", label {}", fmt_labels(l)),
        Encap::Srv6(s) => format!(", seg6 {}", s.as_slice().iter().map(|s| s.to_string()).collect::<Vec<_>>().join(",")),
        Encap::Vxlan { vni, router_mac } => format!(", vni {vni} router-mac {}", crate::config::fmt_mac(router_mac)),
    }
}

fn encap_json(encap: &Encap, j: &mut Json) {
    match encap {
        Encap::None => {}
        Encap::Mpls(l) => j["labels"] = json!(l.as_slice()),
        Encap::Srv6(l) => j["seg6"] = json!(l.as_slice().iter().map(ToString::to_string).collect::<Vec<_>>()),
        Encap::Vxlan { vni, router_mac } => {
            j["vni"] = json!(*vni);
            j["rmac"] = json!(crate::config::fmt_mac(router_mac));
        }
    }
}

/// Name of a member that is only true for installed routes.
pub const FIB: &str = "\u{1}fib";
/// How it looks when written.
pub const FIB_WRITTEN: &str = ",\"\\u0001fib\":true";

#[derive(Clone, Debug)]
pub struct RouteRow {
    pub prefix: Prefix,
    /// Only for packets from here.
    pub from: Option<Prefix>,
    pub path: u32,
    pub selected: bool,
    /// '*' installed, 'q' queued, 'r' refused by the kernel, ' ' not selected
    pub mark: char,
    /// See [`seconds`].
    pub since: u32,
}

/// What routes have in common.
pub struct Shown {
    pub proto: Proto,
    pub distance: u8,
    pub metric: u32,
    pub tag: u32,
    /// The id of the group that the kernel has.
    pub group: Option<u32>,
    /// How many next hops the protocol has given, and how many there are in the end.
    pub hops: (usize, usize),
    /// The rest, as text or as members of an object.
    pub text: String,
}

#[derive(Default)]
pub struct RouteView {
    pub rows: Vec<RouteRow>,
    pub paths: FastMap<u32, Shown>,
    /// Id, name and table of the VRF.
    pub vrf: (u32, String, u32),
    pub json: bool,
    /// One of several: say of which VRF.
    pub titled: bool,
    /// Routes that others have made and that were not asked for.
    pub hidden: usize,
    /// All that there is to say about each route.
    pub detail: bool,
    /// With the ids of the next hop groups.
    pub ids: bool,
    /// Only how many next hops there are.
    pub counts: bool,
    /// These are addresses of this router.
    pub local: bool,
    /// Without next hops and prefixes, for programs.
    pub brief: bool,
}
