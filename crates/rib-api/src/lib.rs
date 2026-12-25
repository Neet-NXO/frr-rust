//! The contract between a routing protocol and the RIB.
//!
//! A protocol can be built and tested against a mock [`RibClient`] without
//! touching the kernel. The RIB may be in the same process or, with [`ipc`], in
//! another one.
//!
//! Typical use by BGP:
//!
//! ```ignore
//! let rib: Box<dyn RibClient> = zebra.connect(Proto::Bgp, Box::new(move |ev| tx.send(ev).unwrap()));
//! rib.subscribe(Subscription { interfaces: true, ..Default::default() })?;
//! rib.track_nexthop(VrfId::DEFAULT, peer_nexthop)?;            // -> RibEvent::NextHop
//!
//! let mut b = RouteBatch::new(VrfId::DEFAULT);
//! let a = b.attrs(RouteAttrs::new(NextHopGroup::gateway(nh), 20).metric(med));
//! for p in prefixes { b.add(p, a); }                           // one attrs, many prefixes
//! b.withdraw(old);
//! rib.submit(b)?;
//! ```
//!
//! Only the best path (or ECMP set) goes into the RIB. Gateways are resolved
//! by the RIB, recursively if asked, and re-resolved whenever the network
//! changes: BGP must not re-submit routes because an IGP path moved.

pub mod ipc;
mod mlag;
pub mod wire;

pub use mlag::*;

use serde::{Deserialize, Serialize};
use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// A VRF. The value is the ifindex of the kernel VRF device, 0 for the default VRF.
/// A VRF that is deleted and created again gets a new id.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct VrfId(pub u32);

impl VrfId {
    pub const DEFAULT: VrfId = VrfId(0);
    const TABLE: u32 = 1 << 31;

    /// For [`RibClient::submit`]: the kernel's routing table `t`, whether or not
    /// it belongs to a VRF. Next hops there must name the VRF they are in.
    pub fn table(t: u32) -> VrfId {
        VrfId(Self::TABLE | t)
    }
    /// For [`RibClient::track_nexthop`]: the routes that only serve to find where multicast
    /// packets come from, see [`RibEvent::MulticastTable`]. Belongs to the default VRF.
    pub const MULTICAST: VrfId = VrfId(u32::MAX - 1);
    /// The number that [`VrfId::table`] was given.
    pub fn as_table(self) -> Option<u32> {
        (self.0 & Self::TABLE != 0).then_some(self.0 & !Self::TABLE)
    }
}

/// An IP prefix. Host bits are always zero.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(into = "(IpAddr, u8)", try_from = "(IpAddr, u8)")]
pub struct Prefix {
    addr: IpAddr,
    len: u8,
}

pub fn mask4(a: u32, len: u8) -> u32 {
    if len == 0 { 0 } else { a & (u32::MAX << (32 - len as u32)) }
}

pub fn mask6(a: u128, len: u8) -> u128 {
    if len == 0 { 0 } else { a & (u128::MAX << (128 - len as u32)) }
}

impl Prefix {
    /// Host bits are cleared. `len` is clamped to the address size.
    #[inline]
    pub fn new(addr: IpAddr, len: u8) -> Prefix {
        match addr {
            IpAddr::V4(a) => Prefix::v4(u32::from(a), len),
            IpAddr::V6(a) => Prefix::v6(u128::from(a), len),
        }
    }
    #[inline]
    pub fn v4(a: u32, len: u8) -> Prefix {
        let len = len.min(32);
        Prefix { addr: IpAddr::V4(Ipv4Addr::from(mask4(a, len))), len }
    }
    #[inline]
    pub fn v6(a: u128, len: u8) -> Prefix {
        let len = len.min(128);
        Prefix { addr: IpAddr::V6(Ipv6Addr::from(mask6(a, len))), len }
    }
    pub fn host(addr: IpAddr) -> Prefix {
        Prefix { addr, len: if addr.is_ipv4() { 32 } else { 128 } }
    }
    #[inline]
    pub fn addr(&self) -> IpAddr {
        self.addr
    }
    #[inline]
    pub fn len(&self) -> u8 {
        self.len
    }
    /// True for 0.0.0.0/0 and ::/0.
    pub fn is_default(&self) -> bool {
        self.len == 0
    }
    pub fn is_empty(&self) -> bool {
        false
    }
    #[inline]
    pub fn is_ipv6(&self) -> bool {
        self.addr.is_ipv6()
    }
    pub fn contains(&self, a: IpAddr) -> bool {
        a.is_ipv4() == self.addr.is_ipv4() && Prefix::new(a, self.len) == *self
    }
}

// What comes from another process is checked. It is written in the same form, not as a
// structure: with the names of its fields it could not be read again.

impl From<Prefix> for (IpAddr, u8) {
    fn from(p: Prefix) -> (IpAddr, u8) {
        (p.addr, p.len)
    }
}

impl TryFrom<(IpAddr, u8)> for Prefix {
    type Error = &'static str;
    fn try_from((addr, len): (IpAddr, u8)) -> Result<Prefix, &'static str> {
        let p = Prefix::new(addr, len);
        if p.len == len && p.addr == addr { Ok(p) } else { Err("not a prefix") }
    }
}
impl From<Prefix> for (IpAddr, u8) {
    fn from(p: Prefix) -> (IpAddr, u8) {
        (p.addr, p.len)
    }
}

impl TryFrom<Vec<u32>> for Labels {
    type Error = &'static str;
    fn try_from(l: Vec<u32>) -> Result<Labels, &'static str> {
        Labels::new(&l).ok_or("not a label stack")
    }
}
impl From<Labels> for Vec<u32> {
    fn from(l: Labels) -> Vec<u32> {
        l.as_slice().into()
    }
}

impl TryFrom<(bool, Vec<Ipv6Addr>)> for Segments {
    type Error = &'static str;
    fn try_from((reduced, s): (bool, Vec<Ipv6Addr>)) -> Result<Segments, &'static str> {
        Segments::new(&s).map(|s| s.reduced(reduced)).ok_or("not a segment list")
    }
}
impl From<Segments> for (bool, Vec<Ipv6Addr>) {
    fn from(s: Segments) -> (bool, Vec<Ipv6Addr>) {
        (s.reduced, s.as_slice().into())
    }
}

impl TryFrom<(VrfId, Vec<RouteAttrs>, Vec<RouteOp>)> for RouteBatch {
    type Error = &'static str;
    fn try_from((vrf, attrs, ops): (VrfId, Vec<RouteAttrs>, Vec<RouteOp>)) -> Result<RouteBatch, &'static str> {
        let known = |o: &RouteOp| o.attrs.is_none_or(|a| a.index() < attrs.len());
        if ops.iter().all(known) { Ok(RouteBatch { vrf, attrs, ops }) } else { Err("a route with unknown attributes") }
    }
}

impl fmt::Display for Prefix {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}

impl FromStr for Prefix {
    type Err = String;
    fn from_str(s: &str) -> Result<Prefix, String> {
        let bad = || format!("invalid prefix '{s}'");
        let (a, l) = s.split_once('/').ok_or_else(bad)?;
        let a: IpAddr = a.parse().map_err(|_| bad())?;
        let l: u8 = l.parse().map_err(|_| bad())?;
        if l > if a.is_ipv4() { 32 } else { 128 } {
            return Err(bad());
        }
        Ok(Prefix::new(a, l))
    }
}

/// Who a route comes from.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[repr(u8)]
pub enum Proto {
    /// Put in the kernel by something else (`ip route add`, DHCP client, ...).
    Kernel = 0,
    Connected,
    Static,
    Bgp,
    Ospf,
    Ospf6,
    Isis,
    OpenFabric,
    Rip,
    Ripng,
    Eigrp,
    Babel,
    Nhrp,
    Ldp,
    /// Segment routing policies.
    SrTe,
    /// These two have no routes.
    Vrrp,
    Bfd,
    /// Taken over from another table of the kernel (`ip import-table`).
    Table,
    /// Has no routes either.
    Mlag,
    /// Multicast routing, for either family. They only ask.
    Pim,
    Pim6,
}

impl Proto {
    pub const ALL: [Proto; 21] = [
        Proto::Kernel, Proto::Connected, Proto::Static, Proto::Bgp, Proto::Ospf, Proto::Ospf6,
        Proto::Isis, Proto::OpenFabric, Proto::Rip, Proto::Ripng, Proto::Eigrp, Proto::Babel,
        Proto::Nhrp, Proto::Ldp, Proto::SrTe, Proto::Vrrp, Proto::Bfd, Proto::Table,
        Proto::Mlag, Proto::Pim, Proto::Pim6,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Proto::Kernel => "kernel",
            Proto::Connected => "connected",
            Proto::Static => "static",
            Proto::Bgp => "bgp",
            Proto::Ospf => "ospf",
            Proto::Ospf6 => "ospf6",
            Proto::Isis => "isis",
            Proto::OpenFabric => "openfabric",
            Proto::Rip => "rip",
            Proto::Ripng => "ripng",
            Proto::Eigrp => "eigrp",
            Proto::Babel => "babel",
            Proto::Nhrp => "nhrp",
            Proto::Ldp => "ldp",
            Proto::SrTe => "srte",
            Proto::Vrrp => "vrrp",
            Proto::Bfd => "bfd",
            Proto::Table => "table",
            Proto::Mlag => "mlag",
            Proto::Pim => "pim",
            Proto::Pim6 => "pim6",
        }
    }
}

/// An MPLS label stack, outermost label first.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
#[serde(into = "Vec<u32>", try_from = "Vec<u32>")]
pub struct Labels {
    len: u8,
    v: [u32; Labels::MAX],
}

impl Labels {
    pub const MAX: usize = 8;
    /// Implicit null: tells the neighbor to pop; never sent in a packet.
    pub const IMPLICIT_NULL: u32 = 3;
    /// Labels a router may assign itself.
    pub const DYNAMIC: std::ops::RangeInclusive<u32> = 16..=0xf_ffff;

    /// `None` if there are too many or one exceeds 20 bits.
    pub fn new(l: &[u32]) -> Option<Labels> {
        if l.len() > Labels::MAX || l.iter().any(|l| *l > 0xf_ffff) {
            return None;
        }
        let mut v = [0; Labels::MAX];
        v[..l.len()].copy_from_slice(l);
        Some(Labels { len: l.len() as u8, v })
    }
    pub fn as_slice(&self) -> &[u32] {
        &self.v[..self.len as usize]
    }
    pub fn is_empty(&self) -> bool {
        self.len == 0
    }
    /// `outer` on top of `self`.
    pub fn under(&self, outer: &Labels) -> Option<Labels> {
        Labels::new(&[outer.as_slice(), self.as_slice()].concat())
    }
}

/// An SRv6 segment list in travel order, the first segment first.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[serde(into = "(bool, Vec<Ipv6Addr>)", try_from = "(bool, Vec<Ipv6Addr>)")]
pub struct Segments {
    len: u8,
    reduced: bool,
    v: [Ipv6Addr; Segments::MAX],
}

impl Segments {
    pub const MAX: usize = 4;
    /// `None` if empty or too long.
    pub fn new(s: &[Ipv6Addr]) -> Option<Segments> {
        if s.is_empty() || s.len() > Segments::MAX {
            return None;
        }
        let mut v = [Ipv6Addr::UNSPECIFIED; Segments::MAX];
        v[..s.len()].copy_from_slice(s);
        Some(Segments { len: s.len() as u8, reduced: false, v })
    }
    pub fn as_slice(&self) -> &[Ipv6Addr] {
        &self.v[..self.len as usize]
    }
    /// Leave the first segment out of the routing header (H.Encaps.Red), so
    /// that there is none with a single segment.
    pub fn reduced(self, reduced: bool) -> Segments {
        Segments { reduced, ..self }
    }
    pub fn is_reduced(&self) -> bool {
        self.reduced
    }
}

pub type Mac = [u8; 6];

/// What to wrap a packet in before sending it to a next hop.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub enum Encap {
    #[default]
    None,
    /// The labels the protocol wants. Those needed to reach the gateway itself
    /// (from a labeled route that resolves it) are put on top by the RIB.
    Mpls(Labels),
    /// The gateway may be left out: the first segment is then what is resolved.
    Srv6(Segments),
    /// EVPN symmetric routing. The gateway is the remote VTEP; it is resolved in
    /// the default VRF. `vni` is the L3 VNI of the route's VRF.
    Vxlan { vni: u32, router_mac: Mac },
}

/// One next hop as a protocol knows it.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct NextHop {
    /// `None`: directly attached to `ifindex`.
    pub gateway: Option<IpAddr>,
    /// 0: let the RIB find it. Required for an IPv6 link-local gateway.
    pub ifindex: u32,
    /// Resolve the gateway in this VRF rather than in the route's (route leaking).
    pub vrf: Option<VrfId>,
    /// Relative share in an ECMP group, 1..=255.
    pub weight: u8,
    /// Do not check that the gateway is on a connected subnet.
    pub onlink: bool,
    pub blackhole: bool,
    /// With `blackhole`: tell the sender, with an ICMP message.
    pub reject: bool,
    pub encap: Encap,
    /// Used only while no next hop without this flag works. The RIB switches as
    /// soon as it learns that an interface is down.
    pub backup: bool,
    /// Prefer the segment routing policy for (color, gateway), if there is one. 0: none.
    pub color: u32,
}

impl NextHop {
    pub fn gateway(a: IpAddr) -> NextHop {
        NextHop { gateway: Some(a), ifindex: 0, vrf: None, weight: 1, onlink: false, blackhole: false, reject: false, encap: Encap::None, backup: false, color: 0 }
    }
    pub fn interface(ifindex: u32) -> NextHop {
        NextHop { gateway: None, ifindex, vrf: None, weight: 1, onlink: false, blackhole: false, reject: false, encap: Encap::None, backup: false, color: 0 }
    }
    /// Whatever this router does with packets that arrive with the first label; the rest of
    /// the stack stays below. For paths given by segments, in [`RibClient::set_policy`] and
    /// [`LabelAction::Forward`].
    pub fn labels(l: Labels) -> NextHop {
        NextHop::interface(0).with_encap(Encap::Mpls(l))
    }
    pub fn blackhole() -> NextHop {
        NextHop { gateway: None, ifindex: 0, vrf: None, weight: 1, onlink: false, blackhole: true, reject: false, encap: Encap::None, backup: false, color: 0 }
    }
}

impl NextHop {
    pub fn with_encap(mut self, e: Encap) -> NextHop {
        self.encap = e;
        self
    }
}

/// A set of next hops used together. Groups with the same content are shared by
/// the RIB, in memory and in the kernel.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct NextHopGroup {
    nexthops: Vec<NextHop>,
    /// May the gateway be reached through a non-connected route? True for iBGP
    /// and multihop eBGP, false for single-hop eBGP.
    pub recursive: bool,
    /// Where a gateway is resolved to several next hops, use the weights of those instead
    /// of that of the gateway.
    pub underlay_weights: bool,
}

impl NextHopGroup {
    pub fn new(mut nexthops: Vec<NextHop>, recursive: bool) -> NextHopGroup {
        nexthops.sort_unstable();
        nexthops.dedup();
        NextHopGroup { nexthops, recursive, underlay_weights: false }
    }
    /// A single, recursively resolved gateway.
    pub fn gateway(a: IpAddr) -> NextHopGroup {
        NextHopGroup::new(vec![NextHop::gateway(a)], true)
    }
    pub fn nexthops(&self) -> &[NextHop] {
        &self.nexthops
    }
}

/// Everything about a route but its prefix.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, Hash)]
pub struct RouteAttrs {
    pub group: NextHopGroup,
    /// Administrative distance: eBGP 20, iBGP 200, OSPF 110, static 1.
    pub distance: u8,
    pub metric: u32,
    pub tag: u32,
    /// Source address for packets this host sends over the route.
    pub src: Option<IpAddr>,
    /// Largest packet to send over the route, if not that of the interface.
    pub mtu: Option<u32>,
    /// Who announced it, if BGP did.
    pub learned: Option<Learned>,
}

/// Where a route of BGP is from.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Learned {
    pub from: IpAddr,
    /// The closest AS on the way, 0 if it is ours.
    pub asn: u32,
}

impl RouteAttrs {
    pub fn new(group: NextHopGroup, distance: u8) -> RouteAttrs {
        RouteAttrs { group, distance, metric: 0, tag: 0, src: None, mtu: None, learned: None }
    }
    pub fn metric(mut self, m: u32) -> RouteAttrs {
        self.metric = m;
        self
    }
    pub fn mtu(mut self, m: u32) -> RouteAttrs {
        self.mtu = Some(m);
        self
    }
}

/// Handle of a [`RouteAttrs`] inside one [`RouteBatch`].
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrsRef(u32);

/// `attrs == None` withdraws the prefix.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouteOp {
    pub prefix: Prefix,
    pub attrs: Option<AttrsRef>,
}

/// A self-contained list of route changes in one VRF, applied in order.
/// 1 000 to 10 000 changes per batch is a good size.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
#[serde(try_from = "(VrfId, Vec<RouteAttrs>, Vec<RouteOp>)")]
pub struct RouteBatch {
    pub vrf: VrfId,
    attrs: Vec<RouteAttrs>,
    ops: Vec<RouteOp>,
}

impl RouteBatch {
    pub fn new(vrf: VrfId) -> RouteBatch {
        RouteBatch { vrf, attrs: Vec::new(), ops: Vec::new() }
    }
    pub fn with_capacity(vrf: VrfId, n: usize) -> RouteBatch {
        RouteBatch { vrf, attrs: Vec::new(), ops: Vec::with_capacity(n) }
    }
    /// Add attributes. The previous entry is reused if it is equal; for other
    /// repeats the caller should keep the handle.
    pub fn attrs(&mut self, a: RouteAttrs) -> AttrsRef {
        if self.attrs.last() != Some(&a) {
            self.attrs.push(a);
        }
        AttrsRef(self.attrs.len() as u32 - 1)
    }
    /// Install or replace this protocol's route for `prefix`.
    /// `a` must come from this batch.
    #[inline]
    pub fn add(&mut self, prefix: Prefix, a: AttrsRef) {
        assert!((a.0 as usize) < self.attrs.len(), "attributes of another batch");
        self.ops.push(RouteOp { prefix, attrs: Some(a) });
    }
    #[inline]
    pub fn withdraw(&mut self, prefix: Prefix) {
        self.ops.push(RouteOp { prefix, attrs: None });
    }
    pub fn len(&self) -> usize {
        self.ops.len()
    }
    pub fn is_empty(&self) -> bool {
        self.ops.is_empty()
    }
    pub fn all_attrs(&self) -> &[RouteAttrs] {
        &self.attrs
    }
    pub fn ops(&self) -> &[RouteOp] {
        &self.ops
    }
}

impl AttrsRef {
    pub fn index(self) -> usize {
        self.0 as usize
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct InterfaceInfo {
    pub ifindex: u32,
    pub name: String,
    pub vrf: VrfId,
    pub mtu: u32,
    pub mac: Vec<u8>,
    /// Administratively up.
    pub admin_up: bool,
    /// Up and has carrier: traffic can flow.
    pub oper_up: bool,
    /// Kind of virtual interface, such as "macvlan" or "vlan". Empty for hardware.
    pub kind: String,
    /// The interface this one is on top of (VLAN, macvlan). 0: none.
    pub parent: u32,
    /// Mbit/s, if known.
    pub speed: Option<u32>,
    pub loopback: bool,
    pub broadcast: bool,
    pub pointopoint: bool,
    pub multicast: bool,
    pub addrs: Vec<InterfaceAddr>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceAddr {
    /// With host bits.
    pub addr: IpAddr,
    pub len: u8,
    /// Remote end of a point-to-point address.
    pub peer: Option<IpAddr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VrfInfo {
    pub id: VrfId,
    /// Use with SO_BINDTODEVICE to open a socket in this VRF. "default" for the default VRF.
    pub name: String,
    pub table: u32,
    /// Highest loopback IPv4 address, or else highest IPv4 address.
    pub router_id: Option<Ipv4Addr>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct NextHopStatus {
    pub vrf: VrfId,
    pub addr: IpAddr,
    /// As given to [`RibClient::track_colored`], otherwise 0.
    pub color: u32,
    pub reachable: bool,
    /// On a connected subnet.
    pub connected: bool,
    /// IGP metric of the resolving route.
    pub metric: u32,
    /// Outgoing interfaces.
    pub ifindexes: Vec<u32>,
    /// Labels needed to get there, if the resolving route is labeled.
    pub labels: Labels,
    /// The neighbors to send to, fully resolved. `gateway` is `None` if `addr` itself
    /// is on a connected subnet.
    pub nexthops: Vec<NextHop>,
    /// Administrative distance of the resolving route.
    pub distance: u8,
    /// The resolving route: the longest match that is usable.
    pub prefix: Option<Prefix>,
    /// Its gateways as they were given to the RIB, not resolved.
    pub gateways: Vec<IpAddr>,
    /// Who announced it, if BGP did.
    pub learned: Option<Learned>,
}

/// What to do with a packet that arrives with a label of ours on top.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum LabelAction {
    /// Remove the label and look the packet up in this VRF.
    PopToVrf(VrfId),
    /// Send it to these next hops. The label is replaced by those in
    /// [`Encap::Mpls`], or just removed without (penultimate hop popping).
    Forward(NextHopGroup),
}

/// The label a neighbor wants on packets for some prefix.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct FecLabel {
    pub gateway: IpAddr,
    /// 0: any.
    pub ifindex: u32,
    pub label: u32,
}

/// A VXLAN network on this host.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct VniInfo {
    pub vni: u32,
    /// Connects a VRF rather than a broadcast domain. Set by configuration
    /// (`vrf X` / `vni N`).
    pub l3: bool,
    /// Ready for use: device and bridge are up, and for L3 the VRF as well.
    pub up: bool,
    /// The tenant VRF: the one the SVI is in.
    pub vrf: VrfId,
    pub local_vtep: Option<IpAddr>,
    /// The bridge, or VLAN interface on it, that routes for this network. 0: none.
    pub svi: u32,
    /// Of the SVI. For L3 VNIs, to be sent with routes.
    pub router_mac: Option<Mac>,
    /// An L3 VNI for routes to prefixes only, not to hosts (`vni N prefix-routes-only`).
    pub prefixes_only: bool,
}

/// EVPN Ethernet segment identifier.
pub type Esi = [u8; 10];

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub struct MacFlags {
    /// Must not move (statically configured).
    pub sticky: bool,
    /// Belongs to the default gateway.
    pub gateway: bool,
    /// The IPv6 neighbor is a router.
    pub router: bool,
    /// Not heard by the router that announces it, but by another one on the same Ethernet
    /// segment, or so it was not long ago.
    pub proxy: bool,
}

/// A host on a local port. The MAC alone and each MAC/IP pair are separate entries.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct LocalMac {
    pub vni: u32,
    pub mac: Mac,
    pub ip: Option<IpAddr>,
    pub flags: MacFlags,
    /// MAC mobility sequence number to advertise.
    pub seq: u32,
    /// Of the port the host is behind.
    pub esi: Option<Esi>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum MacDest {
    Vtep(IpAddr),
    /// Balanced over the segment's VTEPs, see [`RibClient::set_es_vteps`].
    Segment(Esi),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct RemoteMac {
    pub dest: MacDest,
    pub flags: MacFlags,
    pub seq: u32,
}

/// An Ethernet segment (multihomed bond) on this host.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct SegmentInfo {
    pub esi: Esi,
    pub ifindex: u32,
    pub up: bool,
    pub df_preference: u16,
    /// Networks that the bond carries.
    pub vnis: Vec<u32>,
    /// For now an ordinary port, with hosts that no other router can reach. The others are
    /// not told that this router is attached to the segment.
    pub bypass: bool,
}

/// An SRv6 locator from the configuration.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct Locator {
    pub name: String,
    pub prefix: Prefix,
    pub block_len: u8,
    pub node_len: u8,
    pub func_len: u8,
    /// Micro-segments (behavior uSID).
    pub usid: bool,
    /// The last router but one removes the routing header (flavor PSP).
    pub psp: bool,
}

/// What a local SRv6 segment does.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SidAction {
    End,
    /// Forward to this neighbor.
    EndX { gateway: IpAddr, ifindex: u32 },
    /// Decapsulate and look up in the VRF.
    EndDt4(VrfId),
    EndDt6(VrfId),
    EndDt46(VrfId),
}

/// An SRv6 segment from the configuration, as it is in the kernel.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct StaticSid {
    pub sid: Ipv6Addr,
    pub action: SidAction,
    /// The one that it lies in, if any.
    pub locator: Option<Locator>,
}

/// Inclusive ranges; a value matches if it is in one of them.
pub type Ranges = Vec<(u16, u16)>;

/// One condition of a Flowspec rule.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum FlowMatch {
    Destination(Prefix),
    Source(Prefix),
    /// IP protocol, or the last next header of IPv6.
    Protocol(Ranges),
    /// Source or destination port.
    Port(Ranges),
    DestinationPort(Ranges),
    SourcePort(Ranges),
    IcmpType(Ranges),
    IcmpCode(Ranges),
    /// One of (mask, value): matches if flags & mask == value.
    TcpFlags(Vec<(u8, u8)>),
    /// Length of the IP packet.
    Length(Ranges),
    Dscp(Ranges),
    Fragment(Vec<FragmentKind>),
    /// IPv6: the address and `mask` must be `value`.
    DestinationBits { mask: Ipv6Addr, value: Ipv6Addr },
    SourceBits { mask: Ipv6Addr, value: Ipv6Addr },
    /// Of IPv6.
    FlowLabel(Vec<(u32, u32)>),
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragmentKind {
    DontFragment,
    /// Any but the first.
    IsFragment,
    First,
    Last,
    NotFragment,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct FlowActions {
    /// Bytes per second; 0 drops everything.
    pub rate_bytes: Option<u64>,
    /// Packets per second; 0 drops everything.
    pub rate_packets: Option<u64>,
    pub redirect_vrf: Option<VrfId>,
    pub redirect_to: Option<IpAddr>,
    pub set_dscp: Option<u8>,
    /// Go on with the next matching rule after this one.
    pub continue_: bool,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct FlowRule {
    pub ipv6: bool,
    /// All must match.
    pub matches: Vec<FlowMatch>,
    pub actions: FlowActions,
    /// Only for packets that come in there; none: anywhere in the VRF.
    pub interfaces: Vec<String>,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub struct RedistributedRoute {
    pub prefix: Prefix,
    pub proto: Proto,
    /// `None`: the route is gone.
    pub route: Option<RouteAttrs>,
}

/// Sent to a client. After `subscribe` or `track_nexthop` the current state
/// comes first, then the changes.
#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq)]
pub enum RibEvent {
    /// New, or anything about it (state, addresses, VRF) changed.
    Interface(InterfaceInfo),
    InterfaceGone { ifindex: u32, name: String },
    /// New VRF or changed router id. Comes before the VRF's interfaces and routes.
    Vrf(VrfInfo),
    /// All routes in this VRF are gone. Submit them again if it returns under a new id.
    VrfGone { id: VrfId, name: String },
    NextHop(NextHopStatus),
    Redistribute { vrf: VrfId, routes: Vec<RedistributedRoute> },
    /// What the kernel said about this client's routes.
    FibResult { vrf: VrfId, installed: Vec<Prefix>, failed: Vec<Prefix> },
    /// Answer to [`RibClient::allocate_labels`].
    Labels { start: u32, size: u32 },
    /// The kernel refused a label or segment; the text says why.
    LabelFailed { label: u32, error: String },
    SidFailed { sid: Ipv6Addr, error: String },
    Vni(VniInfo),
    VniGone { vni: u32 },
    LocalMac(LocalMac),
    LocalMacGone { vni: u32, mac: Mac, ip: Option<IpAddr> },
    Segment(SegmentInfo),
    SegmentGone { esi: Esi },
    Locator(Locator),
    LocatorGone { name: String },
    StaticSid(StaticSid),
    StaticSidGone { sid: Ipv6Addr },
    /// Multicast groups that carry the broadcast traffic of VXLAN devices: the local
    /// tunnel endpoint and the group. Always all of them.
    VxlanGroups(Vec<(IpAddr, IpAddr)>),
    /// Whether there are routes in [`VrfId::MULTICAST`] (`ip import-table N mrib`), for IPv4
    /// and IPv6.
    MulticastTable([bool; 2]),
    /// The labels that the configuration gives to prefixes (`mpls label bind`). Always all
    /// of them.
    LabelBindings(Vec<(Prefix, u32)>),
    /// Another router on a link where advertisements are enabled.
    RouterNeighbor { ifindex: u32, addr: Ipv6Addr, mac: Option<Mac>, up: bool },
    /// Whether the path given to [`RibClient::set_policy`] can be used: first for each new
    /// path, then when it changes.
    Policy { color: u32, endpoint: IpAddr, up: bool },
    /// The ports of [`RibClient::set_mlag`].
    MlagPorts(MlagPorts),
    /// This setup is in effect; the text says what of it is not.
    MlagApplied { generation: u64, error: Option<String> },
    /// About hosts here, for the other router of the pair.
    MlagNews(Vec<MlagNews>),
    /// The RIB has ended or cannot be reached any more. Always the last event.
    Closed,
    /// Answer to [`RibClient::sync`].
    Synced(u64),
}

#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq, Eq)]
pub struct Subscription {
    pub interfaces: bool,
    pub vrfs: bool,
    /// Selected routes of these protocols, in all VRFs.
    pub redistribute: Vec<Proto>,
    /// `FibResult` for this client's routes (suppress-fib-pending).
    pub fib_results: bool,
    /// VNIs, local MACs and Ethernet segments.
    pub evpn: bool,
    /// SRv6 locators.
    pub locators: bool,
    /// SRv6 segments from the configuration.
    pub static_sids: bool,
    /// [`RibEvent::VxlanGroups`].
    pub vxlan_groups: bool,
    /// [`RibEvent::MulticastTable`].
    pub multicast_table: bool,
    /// [`RibEvent::LabelBindings`].
    pub label_bindings: bool,
    /// [`RibEvent::MlagPorts`], [`RibEvent::MlagApplied`] and [`RibEvent::MlagNews`].
    pub mlag: bool,
}

/// Runs on the RIB thread: it must hand the event over and return at once, and
/// must not call [`RibClient`] methods (they can wait for the RIB thread).
pub type EventSink = Box<dyn FnMut(RibEvent) + Send>;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RibClosed;

impl fmt::Display for RibClosed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("the RIB has shut down")
    }
}
impl std::error::Error for RibClosed {}

/// Something that gives access to the RIB.
pub trait RibService: Send + Sync {
    fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed>;
    /// It is about to be served to other processes. Returns the connections that the RIB has
    /// taken over from a process before this one, which are served first.
    fn served(&self, _by: ipc::Front) -> Vec<ipc::Connection> {
        vec![]
    }
    /// Go on with a client that has been taken over: [`RibClient::number`].
    fn attach(&self, _number: u64, _proto: Proto, _sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        Err(RibClosed)
    }
}

/// A protocol's connection to the RIB. Calls are applied in order.
/// Dropping it withdraws the protocol's routes.
pub trait RibClient: Send + Sync {
    /// How the RIB calls it.
    fn number(&self) -> Option<u64> {
        None
    }
    /// Blocks while the RIB's input queue is full.
    fn submit(&self, batch: RouteBatch) -> Result<(), RibClosed>;
    /// Replaces the previous subscription.
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed>;
    fn track_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed>;
    fn untrack_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed>;
    /// Withdraw all routes of this protocol, in one VRF or in all.
    fn flush(&self, vrf: Option<VrfId>) -> Result<(), RibClosed>;

    // What follows belongs to the connection: it is undone when the client is
    // dropped. The defaults do nothing, for clients made for tests.

    /// Reserve consecutive MPLS labels. The answer is [`RibEvent::Labels`],
    /// with `size` 0 if there are not enough.
    fn allocate_labels(&self, _size: u32) -> Result<(), RibClosed> {
        Ok(())
    }
    /// Reserve this very range, such as an SRGB. Same answer.
    fn reserve_labels(&self, _start: u32, _size: u32) -> Result<(), RibClosed> {
        Ok(())
    }
    fn release_labels(&self, _start: u32, _size: u32) -> Result<(), RibClosed> {
        Ok(())
    }
    /// Install, replace or (`None`) remove the handling of incoming labels.
    fn set_labels(&self, _labels: Vec<(u32, Option<LabelAction>)>) -> Result<(), RibClosed> {
        Ok(())
    }
    fn set_label(&self, label: u32, action: Option<LabelAction>) -> Result<(), RibClosed> {
        self.set_labels(vec![(label, action)])
    }
    /// Labels to push on the existing IGP or static route for a prefix of the
    /// default VRF, for those of its next hops that are listed. They stay when the
    /// route changes. An empty list removes them.
    fn set_fec(&self, _prefix: Prefix, _labels: Vec<FecLabel>) -> Result<(), RibClosed> {
        Ok(())
    }
    /// The path of the segment routing policy (color, endpoint): next hops with
    /// their label stacks or segments. [`RibEvent::Policy`] says if it is usable.
    fn set_policy(&self, _color: u32, _endpoint: IpAddr, _path: Option<NextHopGroup>) -> Result<(), RibClosed> {
        Ok(())
    }
    /// Like `track_nexthop`, but through the policy for `color` if there is one.
    fn track_colored(&self, vrf: VrfId, addr: IpAddr, _color: u32) -> Result<(), RibClosed> {
        self.track_nexthop(vrf, addr)
    }
    fn untrack_colored(&self, vrf: VrfId, addr: IpAddr, _color: u32) -> Result<(), RibClosed> {
        self.untrack_nexthop(vrf, addr)
    }

    /// The protocol is about to restart: do not withdraw what it has installed
    /// when this client is dropped. A new client of the same protocol takes it
    /// over; what it has not submitted again after `time` is withdrawn, as is
    /// everything if no new client has come by then.
    fn hold_routes(&self, _time: std::time::Duration) -> Result<(), RibClosed> {
        Ok(())
    }
    /// The restart is complete: withdraw what has not been submitted again.
    fn sweep(&self) -> Result<(), RibClosed> {
        Ok(())
    }
    /// Once after each start of this protocol or of the RIB there will be a `sweep`. Until
    /// then the RIB keeps what an earlier run of the whole program has left in the kernel,
    /// for at most `limit` after its start; `None`: as long as it does for the others.
    fn will_sweep(&self, _limit: Option<std::time::Duration>) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Answered with [`RibEvent::Synced`] and the same number, after all that has been asked for
    /// before is done and what there was to say about it has been said: for example every
    /// interface after `subscribe`.
    fn sync(&self, _n: u64) -> Result<(), RibClosed> {
        Ok(())
    }

    /// This client goes on with the work of another one of the same protocol, which ends
    /// ([`module_api::handover`](../module_api/handover/index.html)). All that the protocol has
    /// installed stays. What this one has not submitted again by its `sweep`, or after `limit`,
    /// is withdrawn. Not needed by one that knows exactly what there is.
    fn renew(&self, _limit: std::time::Duration) -> Result<(), RibClosed> {
        Ok(())
    }

    /// The rules given with `set_flows` are complete: they replace those that an earlier
    /// run of this protocol or of the whole program has left. To be called once after each
    /// start of this protocol or of the RIB, before the first routes.
    fn flows_complete(&self) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Hold an interface down (`protodown`), as VRRP does with its virtual ones.
    ///
    /// Unlike the rest, this stays when the client or the RIB ends, until it is
    /// called with `false`: the address of a backup router must not answer just
    /// because nobody watches over it any more. A new client may release what its
    /// predecessor has set.
    fn set_protodown(&self, _ifindex: u32, _down: bool) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Send broadcast, unknown and multicast frames of `vni` to `vtep` as well.
    fn set_flood(&self, _vni: u32, _vtep: IpAddr, _on: bool) -> Result<(), RibClosed> {
        Ok(())
    }
    /// A host behind another VTEP; `None` removes it. As with [`LocalMac`], the
    /// MAC alone and each MAC/IP pair are separate entries.
    fn set_remote_mac(&self, _vni: u32, _mac: Mac, _ip: Option<IpAddr>, _r: Option<RemoteMac>) -> Result<(), RibClosed> {
        Ok(())
    }
    /// The other VTEPs attached to a segment.
    fn set_es_vteps(&self, _esi: Esi, _vteps: Vec<IpAddr>) -> Result<(), RibClosed> {
        Ok(())
    }
    /// Is this host the designated forwarder of a local segment? If not, flooded
    /// frames from the overlay are not sent into it.
    fn set_es_df(&self, _esi: Esi, _df: bool) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Install, replace or remove a local SRv6 segment.
    fn set_sid(&self, _sid: Ipv6Addr, _action: Option<SidAction>) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Replace all Flowspec rules for packets arriving in `vrf`. The first
    /// matching rule applies.
    fn set_flows(&self, _vrf: VrfId, _rules: Vec<FlowRule>) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Send router advertisements on an interface and report the routers on it,
    /// for sessions with unnumbered neighbors.
    fn set_advertise(&self, _ifindex: u32, _on: bool) -> Result<(), RibClosed> {
        Ok(())
    }

    /// Share the hosts of a bridge with another router. `None` undoes it. When the client is
    /// dropped it is undone as well, but members that are held down stay so, as with
    /// [`RibClient::set_protodown`].
    fn set_mlag(&self, _s: Option<MlagSetup>) -> Result<(), RibClosed> {
        Ok(())
    }
    /// What the other router says about its hosts.
    fn mlag_peer(&self, _p: MlagPeer) -> Result<(), RibClosed> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefix() {
        let p: Prefix = "10.1.2.3/8".parse().unwrap();
        assert_eq!(p.to_string(), "10.0.0.0/8");
        assert!(p.contains("10.9.9.9".parse().unwrap()));
        assert!(!p.contains("11.0.0.0".parse().unwrap()));
        assert!("10.0.0.0/33".parse::<Prefix>().is_err());
        let d: Prefix = "::/0".parse().unwrap();
        assert!(d.contains("2001:db8::1".parse().unwrap()));
        assert!(!d.contains("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn label_stacks() {
        let a = Labels::new(&[100, 200]).unwrap();
        assert_eq!(a.under(&Labels::new(&[5]).unwrap()).unwrap().as_slice(), [5, 100, 200]);
        assert!(Labels::new(&[1 << 20]).is_none());
        assert!(Labels::new(&[16; 9]).is_none());
        assert!(a.under(&Labels::new(&[16; 7]).unwrap()).is_none());
    }

    #[test]
    fn ops_are_small() {
        assert!(std::mem::size_of::<RouteOp>() <= 28);
    }
}
