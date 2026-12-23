//! What there is to know.

use rib_api::wire::{Reader, Wire};
use rib_api::{wire_enum, wire_struct, Prefix, VrfId};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Protocol {
    Ospf = 0,
    Ospf6 = 1,
    Isis = 2,
    Fabric = 3,
}

impl Protocol {
    pub const ALL: [Protocol; 4] = [Protocol::Ospf, Protocol::Ospf6, Protocol::Isis, Protocol::Fabric];
    pub fn name(self) -> &'static str {
        ["ospfv2", "ospfv3", "isis", "openfabric"][self as usize]
    }
}

/// Where records are from: one link state database.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Origin {
    pub protocol: Protocol,
    /// Number or name of the instance; empty if it has none.
    pub instance: String,
    pub vrf: VrfId,
    /// OSPF's area, or the level of IS-IS (1 or 2).
    pub area: u32,
}

/// A router, or a network with several routers (pseudonode).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NodeId {
    /// `circuit` is 0 for routers.
    Isis { system: [u8; 6], circuit: u8 },
    /// `network`: the address of the designated router there.
    Ospf { router: Ipv4Addr, network: Option<Ipv4Addr> },
    /// `network`: the interface ID of the designated router there.
    Ospf6 { router: Ipv4Addr, network: Option<u32> },
}

impl NodeId {
    pub fn is_network(&self) -> bool {
        !matches!(self, NodeId::Isis { circuit: 0, .. } | NodeId::Ospf { network: None, .. } | NodeId::Ospf6 { network: None, .. })
    }
}

impl std::fmt::Display for NodeId {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            NodeId::Isis { system: [a, b, c, d, e, g], circuit } => write!(f, "{a:02x}{b:02x}.{c:02x}{d:02x}.{e:02x}{g:02x}.{circuit:02x}"),
            NodeId::Ospf { router, network: None } | NodeId::Ospf6 { router, network: None } => write!(f, "{router}"),
            NodeId::Ospf { router, network: Some(n) } => write!(f, "{router}/{n}"),
            NodeId::Ospf6 { router, network: Some(n) } => write!(f, "{router}/{n}"),
        }
    }
}

/// `size` labels from `start` on.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LabelRange {
    pub start: u32,
    pub size: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    /// This is the router we are on.
    pub local: bool,
    pub name: Option<String>,
    /// Addresses for traffic engineering.
    pub router_v4: Option<Ipv4Addr>,
    pub router_v6: Option<Ipv6Addr>,
    /// No transit traffic, please.
    pub overload: bool,
    /// Has a way to other areas (IS-IS, level 1).
    pub attached: bool,
    /// Borders of areas and of the whole system (OSPF).
    pub abr: bool,
    pub asbr: bool,
    /// Area addresses of IS-IS.
    pub areas: Vec<Vec<u8>>,
    /// Labels for segments with an index, in the order in which they are counted.
    pub srgb: Vec<LabelRange>,
    pub srlb: Vec<LabelRange>,
    pub algorithms: Vec<u8>,
    /// Type (RFC 8491) and number.
    pub msd: Vec<(u8, u8)>,
    /// Flags of its capabilities for SRv6, if it has any.
    pub srv6: Option<u16>,
    /// Multi topology routing: all that it takes part in.
    pub topologies: Vec<u16>,
}

impl Node {
    /// The label that this node has for an index.
    pub fn label(&self, mut index: u32) -> Option<u32> {
        for r in &self.srgb {
            if index < r.size {
                return r.start.checked_add(index);
            }
            index -= r.size;
        }
        None
    }
    /// The index that a label of this node stands for.
    pub fn index(&self, label: u32) -> Option<u32> {
        let mut before = 0;
        for r in &self.srgb {
            if let Some(n) = label.checked_sub(r.start).filter(|n| *n < r.size) {
                return Some(before + n);
            }
            before += r.size;
        }
        None
    }
}

/// One direction of a link. A network with several routers has links to and from each.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct LinkKey {
    pub from: NodeId,
    pub to: NodeId,
    /// Numbers of the interface on both sides, or 0; needed where there are no addresses.
    pub local_id: u32,
    pub remote_id: u32,
    /// The first address on both sides, if there are any, to tell parallel links apart.
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
}

/// Bytes per second, as the bits of an IEEE float. This is what protocols send.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Bandwidth(pub u32);

impl Bandwidth {
    pub fn bytes(self) -> f32 {
        f32::from_bits(self.0)
    }
}

/// What is not yet reserved, for the priorities 0 to 7.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Unreserved(pub [Bandwidth; 8]);

/// Microseconds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Delay {
    pub average: u32,
    pub range: Option<(u32, u32)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct AdjSid {
    pub label: u32,
    /// For load balancing.
    pub weight: u8,
    /// For IPv6.
    pub v6: bool,
    /// It has a backup.
    pub backup: bool,
    /// Several links may have the same.
    pub set: bool,
    /// The same after a restart.
    pub persistent: bool,
    /// The router that it leads to, if the link is to a network with several.
    pub to: Option<NodeId>,
}

/// How many bits of an SRv6 segment are for what.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Structure {
    pub block: u8,
    pub node: u8,
    pub function: u8,
    pub argument: u8,
}

/// An SRv6 segment for a router.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct End {
    pub sid: Ipv6Addr,
    /// RFC 8986.
    pub behavior: u16,
    pub structure: Option<Structure>,
}

/// An SRv6 segment for a link.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EndX {
    pub sid: Ipv6Addr,
    /// RFC 8986.
    pub behavior: u16,
    pub algorithm: u8,
    pub weight: u8,
    pub backup: bool,
    pub set: bool,
    pub persistent: bool,
    pub to: Option<NodeId>,
    pub structure: Option<Structure>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub metric: u32,
    pub name: Option<String>,
    /// The neighbor is in another AS: its number, and the address of the router.
    pub remote_as: Option<(u32, Ipv4Addr)>,
    /// All addresses, also those in the key.
    pub local: Vec<IpAddr>,
    pub remote: Vec<IpAddr>,
    pub te_metric: Option<u32>,
    pub admin_group: Option<u32>,
    /// Bit 0 is the lowest one of the first word.
    pub ext_admin_group: Vec<u32>,
    pub max_bandwidth: Option<Bandwidth>,
    pub reservable: Option<Bandwidth>,
    pub unreserved: Option<Unreserved>,
    pub delay: Option<Delay>,
    /// Microseconds.
    pub delay_variation: Option<u32>,
    /// In units of 0.000003 %.
    pub loss: Option<u32>,
    pub residual: Option<Bandwidth>,
    pub available: Option<Bandwidth>,
    pub used: Option<Bandwidth>,
    /// Shared risk groups.
    pub srlg: Vec<u32>,
    pub msd: Vec<(u8, u8)>,
    pub adj_sids: Vec<AdjSid>,
    pub end_x: Vec<EndX>,
    /// Multi topology routing: where it is used; empty for the standard one alone.
    pub topologies: Vec<u16>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PrefixKey {
    pub node: NodeId,
    pub prefix: Prefix,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Sid {
    /// To be looked up in the SRGB of the router that sees the label.
    Index(u32),
    Label(u32),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PrefixSid {
    pub algorithm: u8,
    pub sid: Sid,
    /// The router before the last one does not take the label off.
    pub no_php: bool,
    pub explicit_null: bool,
    /// It has come from another area, level or protocol.
    pub readvertised: bool,
}

/// An SRv6 locator.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Locator {
    pub algorithm: u8,
    pub metric: u32,
    pub ends: Vec<End>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Reach {
    pub metric: u32,
    /// From another protocol.
    pub external: bool,
    /// OSPF: external of type 2, from an NSSA, and the address to send packets to.
    pub type2: bool,
    pub nssa: bool,
    pub forward: Option<IpAddr>,
    /// From another area or level.
    pub inter_area: bool,
    /// An address of this node alone (N flag).
    pub node: bool,
    pub tag: Option<u32>,
    pub sids: Vec<PrefixSid>,
    pub locator: Option<Locator>,
    /// 0 for the standard one.
    pub topology: u16,
}

// They do not live long.
#[allow(clippy::large_enum_variant)]
#[derive(Clone, Debug, PartialEq)]
pub enum Change {
    Node(NodeId, Option<Node>),
    Link(LinkKey, Option<Link>),
    Prefix(PrefixKey, Option<Reach>),
}

/// All that one link state database has.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Topology {
    pub nodes: BTreeMap<NodeId, Node>,
    pub links: BTreeMap<LinkKey, Link>,
    pub prefixes: BTreeMap<PrefixKey, Reach>,
}

fn differences<K: Ord + Clone, V: PartialEq + Clone>(old: &BTreeMap<K, V>, new: &BTreeMap<K, V>, out: &mut Vec<Change>, f: impl Fn(K, Option<V>) -> Change) {
    out.extend(old.keys().filter(|k| !new.contains_key(k)).map(|k| f(k.clone(), None)));
    out.extend(new.iter().filter(|(k, v)| old.get(k) != Some(v)).map(|(k, v)| f(k.clone(), Some(v.clone()))));
}

fn set<K: Ord, V>(m: &mut BTreeMap<K, V>, k: K, v: Option<V>) {
    match v {
        Some(v) => drop(m.insert(k, v)),
        None => drop(m.remove(&k)),
    }
}

impl Topology {
    /// What has to be applied to the old one to get this one.
    pub fn changes_since(&self, old: &Topology) -> Vec<Change> {
        let mut out = vec![];
        differences(&old.nodes, &self.nodes, &mut out, Change::Node);
        differences(&old.links, &self.links, &mut out, Change::Link);
        differences(&old.prefixes, &self.prefixes, &mut out, Change::Prefix);
        out
    }

    pub fn apply(&mut self, changes: Vec<Change>) {
        for c in changes {
            match c {
                Change::Node(k, v) => set(&mut self.nodes, k, v),
                Change::Link(k, v) => set(&mut self.links, k, v),
                Change::Prefix(k, v) => set(&mut self.prefixes, k, v),
            }
        }
    }

    /// The router we are on.
    pub fn local(&self) -> Option<NodeId> {
        self.nodes.iter().find(|n| n.1.local).map(|n| *n.0)
    }

    pub fn links_from(&self, n: NodeId) -> impl Iterator<Item = (&LinkKey, &Link)> {
        let first = LinkKey { from: n, to: NodeId::Isis { system: [0; 6], circuit: 0 }, local_id: 0, remote_id: 0, local: None, remote: None };
        self.links.range(first..).take_while(move |l| l.0.from == n)
    }
}

impl Wire for Bandwidth {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.to_le_bytes().put(out)
    }
    fn get(r: &mut Reader) -> Option<Bandwidth> {
        <[u8; 4]>::get(r).map(|b| Bandwidth(u32::from_le_bytes(b)))
    }
}
impl Wire for Unreserved {
    fn put(&self, out: &mut Vec<u8>) {
        self.0.iter().for_each(|b| b.put(out))
    }
    fn get(r: &mut Reader) -> Option<Unreserved> {
        let mut b = Unreserved::default();
        for x in &mut b.0 {
            *x = Wire::get(r)?;
        }
        Some(b)
    }
}

wire_enum! {
    Protocol { 0 => Ospf, 1 => Ospf6, 2 => Isis, 3 => Fabric }
    NodeId { 0 => Isis { system, circuit }, 1 => Ospf { router, network }, 2 => Ospf6 { router, network } }
    Sid { 0 => Index(n), 1 => Label(n) }
    Change { 0 => Node(k, v), 1 => Link(k, v), 2 => Prefix(k, v) }
}
wire_struct! {
    Origin { protocol, instance, vrf, area }
    LabelRange { start, size }
    Node { local, name, router_v4, router_v6, overload, attached, abr, asbr, areas, srgb, srlb, algorithms, msd, srv6, topologies }
    LinkKey { from, to, local_id, remote_id, local, remote }
    Delay { average, range }
    AdjSid { label, weight, v6, backup, set, persistent, to }
    Structure { block, node, function, argument }
    End { sid, behavior, structure }
    EndX { sid, behavior, algorithm, weight, backup, set, persistent, to, structure }
    Link {
        metric, name, remote_as, local, remote, te_metric, admin_group, ext_admin_group, max_bandwidth, reservable, unreserved, delay,
        delay_variation, loss, residual, available, used, srlg, msd, adj_sids, end_x, topologies,
    }
    PrefixKey { node, prefix }
    PrefixSid { algorithm, sid, no_php, explicit_null, readvertised }
    Locator { algorithm, metric, ends }
    Reach { metric, external, type2, nssa, forward, inter_area, node, tag, sids, locator, topology }
}
