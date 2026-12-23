//! The contract between a routing protocol and the RIB.
//!
//! This crate has no dependencies, so a protocol can be built and tested
//! against a mock [`RibClient`] without touching the kernel.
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

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

/// A VRF. The value is the ifindex of the kernel VRF device, 0 for the default VRF.
/// A VRF that is deleted and created again gets a new id.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Default)]
pub struct VrfId(pub u32);

impl VrfId {
    pub const DEFAULT: VrfId = VrfId(0);
}

/// An IP prefix. Host bits are always zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
    Rip,
    Ripng,
    Eigrp,
    Babel,
}

impl Proto {
    pub const ALL: [Proto; 11] = [
        Proto::Kernel, Proto::Connected, Proto::Static, Proto::Bgp, Proto::Ospf, Proto::Ospf6,
        Proto::Isis, Proto::Rip, Proto::Ripng, Proto::Eigrp, Proto::Babel,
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
            Proto::Rip => "rip",
            Proto::Ripng => "ripng",
            Proto::Eigrp => "eigrp",
            Proto::Babel => "babel",
        }
    }
}

/// One next hop as a protocol knows it.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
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
}

impl NextHop {
    pub fn gateway(a: IpAddr) -> NextHop {
        NextHop { gateway: Some(a), ifindex: 0, vrf: None, weight: 1, onlink: false, blackhole: false }
    }
    pub fn interface(ifindex: u32) -> NextHop {
        NextHop { gateway: None, ifindex, vrf: None, weight: 1, onlink: false, blackhole: false }
    }
    pub fn blackhole() -> NextHop {
        NextHop { gateway: None, ifindex: 0, vrf: None, weight: 1, onlink: false, blackhole: true }
    }
}

/// A set of next hops used together. Groups with the same content are shared by
/// the RIB, in memory and in the kernel.
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct NextHopGroup {
    nexthops: Vec<NextHop>,
    /// May the gateway be reached through a non-connected route? True for iBGP
    /// and multihop eBGP, false for single-hop eBGP.
    pub recursive: bool,
}

impl NextHopGroup {
    pub fn new(mut nexthops: Vec<NextHop>, recursive: bool) -> NextHopGroup {
        nexthops.sort_unstable();
        nexthops.dedup();
        NextHopGroup { nexthops, recursive }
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
#[derive(Clone, Debug, PartialEq, Eq, Hash)]
pub struct RouteAttrs {
    pub group: NextHopGroup,
    /// Administrative distance: eBGP 20, iBGP 200, OSPF 110, static 1.
    pub distance: u8,
    pub metric: u32,
    pub tag: u32,
}

impl RouteAttrs {
    pub fn new(group: NextHopGroup, distance: u8) -> RouteAttrs {
        RouteAttrs { group, distance, metric: 0, tag: 0 }
    }
    pub fn metric(mut self, m: u32) -> RouteAttrs {
        self.metric = m;
        self
    }
}

/// Handle of a [`RouteAttrs`] inside one [`RouteBatch`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AttrsRef(u32);

/// `attrs == None` withdraws the prefix.
#[derive(Clone, Copy, Debug)]
pub struct RouteOp {
    pub prefix: Prefix,
    pub attrs: Option<AttrsRef>,
}

/// A self-contained list of route changes in one VRF, applied in order.
/// 1 000 to 10 000 changes per batch is a good size.
#[derive(Clone, Debug, Default)]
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

#[derive(Clone, Debug, PartialEq, Eq)]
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
    pub loopback: bool,
    pub addrs: Vec<InterfaceAddr>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct InterfaceAddr {
    /// With host bits.
    pub addr: IpAddr,
    pub len: u8,
    /// Remote end of a point-to-point address.
    pub peer: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VrfInfo {
    pub id: VrfId,
    /// Use with SO_BINDTODEVICE to open a socket in this VRF. "default" for the default VRF.
    pub name: String,
    pub table: u32,
    /// Highest loopback IPv4 address, or else highest IPv4 address.
    pub router_id: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NextHopStatus {
    pub vrf: VrfId,
    pub addr: IpAddr,
    pub reachable: bool,
    /// On a connected subnet.
    pub connected: bool,
    /// IGP metric of the resolving route.
    pub metric: u32,
    /// Outgoing interfaces.
    pub ifindexes: Vec<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RedistributedRoute {
    pub prefix: Prefix,
    pub proto: Proto,
    /// `None`: the route is gone.
    pub route: Option<RouteAttrs>,
}

/// Sent to a client. After `subscribe` or `track_nexthop` the current state
/// comes first, then the changes.
#[derive(Clone, Debug, PartialEq, Eq)]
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
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Subscription {
    pub interfaces: bool,
    pub vrfs: bool,
    /// Selected routes of these protocols, in all VRFs.
    pub redistribute: Vec<Proto>,
    /// `FibResult` for this client's routes (suppress-fib-pending).
    pub fib_results: bool,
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

/// A protocol's connection to the RIB. Calls are applied in order.
/// Dropping it withdraws the protocol's routes.
pub trait RibClient: Send + Sync {
    /// Blocks while the RIB's input queue is full.
    fn submit(&self, batch: RouteBatch) -> Result<(), RibClosed>;
    /// Replaces the previous subscription.
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed>;
    fn track_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed>;
    fn untrack_nexthop(&self, vrf: VrfId, addr: IpAddr) -> Result<(), RibClosed>;
    /// Withdraw all routes of this protocol, in one VRF or in all.
    fn flush(&self, vrf: Option<VrfId>) -> Result<(), RibClosed>;
    /// Called by the host when the protocol is about to restart: do not withdraw
    /// its routes when this client is dropped. A new client of the same protocol
    /// takes them over; those that it has not submitted again after `time` are
    /// withdrawn, as is everything if no new client has come by then.
    fn hold_routes(&self, _time: std::time::Duration) -> Result<(), RibClosed> {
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
    fn ops_are_small() {
        assert!(std::mem::size_of::<RouteOp>() <= 28);
    }
}
