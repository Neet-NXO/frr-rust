//! BGP link state (RFC 9552, 9085, 9514 and 9086): what the routes name, and the
//! attribute that tells more about it.
//!
//! In tables and on the wire both stay as they came. Only for display, and for
//! routes of our own, they are taken apart or put together here.

use super::{nlri::Prefix, Rd};
use serde_json::{json, Map, Value};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ISIS_L1: u8 = 1;
pub const ISIS_L2: u8 = 2;
pub const OSPF: u8 = 3;
pub const DIRECT: u8 = 4;
pub const STATIC: u8 = 5;
pub const OSPF6: u8 = 6;
pub const BGP: u8 = 7;

/// Kinds of BGP routes, for [`Part::Prefix`].
pub const LOCAL: u8 = 1;
pub const ATTACHED: u8 = 2;
pub const EXTERNAL: u8 = 3;
pub const INTERNAL: u8 = 4;
pub const REDISTRIBUTED: u8 = 5;

// Attributes.
pub const NODE_MSD: u16 = 266;
pub const LINK_MSD: u16 = 267;
pub const TOPOLOGIES: u16 = 263;
pub const NODE_FLAGS: u16 = 1024;
pub const NODE_NAME: u16 = 1026;
pub const AREA: u16 = 1027;
pub const LOCAL_ID: u16 = 1028;
pub const LOCAL_ID6: u16 = 1029;
pub const REMOTE_ID: u16 = 1030;
pub const REMOTE_ID6: u16 = 1031;
pub const SR_CAPABILITIES: u16 = 1034;
pub const SR_ALGORITHMS: u16 = 1035;
pub const SR_LOCAL_BLOCK: u16 = 1036;
pub const SRV6_CAPABILITIES: u16 = 1038;
pub const ADMIN_GROUP: u16 = 1088;
pub const MAX_BANDWIDTH: u16 = 1089;
pub const RESERVABLE: u16 = 1090;
pub const UNRESERVED: u16 = 1091;
pub const TE_METRIC: u16 = 1092;
pub const PROTECTION: u16 = 1093;
pub const MPLS_PROTOCOLS: u16 = 1094;
pub const IGP_METRIC: u16 = 1095;
pub const SRLG: u16 = 1096;
pub const LINK_NAME: u16 = 1098;
pub const ADJ_SID: u16 = 1099;
pub const LAN_ADJ_SID: u16 = 1100;
pub const END_X: u16 = 1106;
pub const LAN_END_X: u16 = 1107;
pub const LAN_END_X_OSPF: u16 = 1108;
pub const DELAY: u16 = 1114;
pub const DELAY_RANGE: u16 = 1115;
pub const DELAY_VARIATION: u16 = 1116;
pub const LOSS: u16 = 1117;
pub const RESIDUAL: u16 = 1118;
pub const AVAILABLE: u16 = 1119;
pub const UTILIZED: u16 = 1120;
pub const IGP_FLAGS: u16 = 1152;
pub const TAG: u16 = 1153;
pub const EXT_TAG: u16 = 1154;
pub const PREFIX_METRIC: u16 = 1155;
pub const FORWARDING: u16 = 1156;
pub const PREFIX_SID: u16 = 1158;
pub const SID: u16 = 1161;
pub const LOCATOR: u16 = 1162;
pub const PREFIX_FLAGS: u16 = 1170;
pub const EXT_ADMIN_GROUP: u16 = 1173;
pub const BEHAVIOR: u16 = 1250;
pub const STRUCTURE: u16 = 1252;

/// Append one element.
pub fn put(o: &mut Vec<u8>, t: u16, v: &[u8]) {
    // Longer ones do not exist: a message has at most 65535 octets.
    let v = &v[..v.len().min(u16::MAX as usize)];
    o.extend(t.to_be_bytes());
    o.extend((v.len() as u16).to_be_bytes());
    o.extend(v);
}

/// Type and value of each element, up to a broken one.
struct Tlvs<'a>(Rd<'a>);

fn tlvs(v: &[u8]) -> Tlvs<'_> {
    Tlvs(Rd(v))
}

impl<'a> Iterator for Tlvs<'a> {
    type Item = (u16, &'a [u8]);
    fn next(&mut self) -> Option<Self::Item> {
        let t = self.0.u16()?;
        let n = self.0.u16()?;
        Some((t, self.0.take(n as usize)?))
    }
}

/// Are the lengths of all elements right? Otherwise the attribute is to be ignored
/// (RFC 9552, 8.2.2).
pub fn well_formed(v: &[u8]) -> bool {
    let mut t = tlvs(v);
    while t.next().is_some() {}
    t.0.is_empty()
}

/// Which router, or network with several.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Node {
    pub asn: Option<u32>,
    /// BGP-LS identifier; not used any more.
    pub domain: Option<u32>,
    pub area: Option<u32>,
    pub igp: Option<Vec<u8>>,
    pub bgp: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Link {
    pub ids: Option<(u32, u32)>,
    pub local4: Option<Ipv4Addr>,
    pub remote4: Option<Ipv4Addr>,
    pub local6: Option<Ipv6Addr>,
    pub remote6: Option<Ipv6Addr>,
    pub topology: Option<u16>,
    pub remote_as: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Part {
    Node,
    Link { to: Node, link: Link },
    Prefix { prefix: Prefix, topology: Option<u16>, ospf: Option<u8>, bgp: Option<u8> },
    Segment { sid: Ipv6Addr, topology: Option<u16> },
}

/// What a route is about.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Nlri {
    pub protocol: u8,
    pub instance: u64,
    pub node: Node,
    pub part: Part,
}

fn u32_of(v: &[u8]) -> Option<u32> {
    v.try_into().ok().map(u32::from_be_bytes)
}
fn u16_of(v: &[u8]) -> Option<u16> {
    v.try_into().ok().map(u16::from_be_bytes)
}
fn v4_of(v: &[u8]) -> Option<Ipv4Addr> {
    u32_of(v).map(Into::into)
}
fn v6_of(v: &[u8]) -> Option<Ipv6Addr> {
    <[u8; 16]>::try_from(v).ok().map(Into::into)
}
/// One, two or three octets.
fn short(v: &[u8]) -> Option<u32> {
    (1..=4).contains(&v.len()).then(|| v.iter().fold(0, |n, b| n << 8 | *b as u32))
}

impl Node {
    fn parse(v: &[u8]) -> Option<Node> {
        let mut n = Node::default();
        for (t, v) in tlvs(v) {
            match t {
                512 => n.asn = Some(u32_of(v)?),
                513 => n.domain = Some(u32_of(v)?),
                514 => n.area = Some(u32_of(v)?),
                515 if (4..=16).contains(&v.len()) => n.igp = Some(v.into()),
                515 => return None,
                516 => n.bgp = Some(v4_of(v)?),
                _ => {}
            }
        }
        Some(n)
    }

    fn encode(&self) -> Vec<u8> {
        let mut o = vec![];
        let mut num = |t, n: Option<u32>| {
            if let Some(n) = n {
                put(&mut o, t, &n.to_be_bytes());
            }
        };
        num(512, self.asn);
        num(513, self.domain);
        num(514, self.area);
        if let Some(n) = &self.igp {
            put(&mut o, 515, n);
        }
        if let Some(n) = self.bgp {
            put(&mut o, 516, &n.octets());
        }
        o
    }

    /// The router id of the protocol.
    fn id(&self, protocol: u8) -> Option<String> {
        let v = self.igp.as_deref()?;
        let ip = |v: &[u8]| v4_of(v).unwrap_or(Ipv4Addr::UNSPECIFIED);
        Some(match (protocol, v.len()) {
            (ISIS_L1 | ISIS_L2, 6) => format!("{}.00", system(v)),
            (ISIS_L1 | ISIS_L2, 7) => format!("{}.{:02x}", system(v), v[6]),
            (OSPF | OSPF6, 4) | (DIRECT | STATIC, 4) => ip(v).to_string(),
            (OSPF | OSPF6, 8) => format!("{}:{}", ip(&v[..4]), ip(&v[4..])),
            (DIRECT | STATIC, 16) => v6_of(v)?.to_string(),
            _ => "<unknown>".into(),
        })
    }

    fn name(&self, protocol: u8, head: &str) -> String {
        let mut o = format!("[{head}");
        if let Some(n) = self.asn {
            let _ = write!(o, "[c{n}]");
        }
        if let Some(n) = self.domain {
            let _ = write!(o, "[b{}]", Ipv4Addr::from(n));
        }
        if let Some(id) = self.id(protocol) {
            let iso = matches!(protocol, ISIS_L1 | ISIS_L2) || id.starts_with('<');
            let _ = write!(o, "[{}{id}]", if iso { 's' } else { 'r' });
        }
        if let Some(n) = self.bgp {
            let _ = write!(o, "[q{n}]");
        }
        o + "]"
    }

    fn json(&self, protocol: u8) -> Value {
        let mut m = Map::new();
        let mut set = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        };
        set("asn", self.asn.map(Into::into));
        set("bgplsId", self.domain.map(Into::into));
        set("ospfAreaId", self.area.map(|a| Ipv4Addr::from(a).to_string().into()));
        set("igpRouterId", self.id(protocol).map(Into::into));
        set("bgpRouterId", self.bgp.map(|a| a.to_string().into()));
        m.into()
    }

    fn text(&self, o: &mut String) {
        if let Some(n) = self.asn {
            let _ = writeln!(o, "\tAS Number: {n}");
        }
        if let Some(n) = self.area {
            let _ = writeln!(o, "\tArea ID: {}", Ipv4Addr::from(n));
        }
        if let Some(n) = self.domain {
            let _ = writeln!(o, "\tBGP Identifier: {n}");
        }
        if let Some(v) = &self.igp {
            let _ = match v.len() {
                4 => writeln!(o, "\tRouter ID IPv4: {}", v4_of(v).unwrap()),
                6 => writeln!(o, "\tISO Node ID: {}.00", system(v)),
                7 => writeln!(o, "\tISO Node ID: {}.{:02x}", system(v), v[6]),
                8 => writeln!(o, "\tRouter ID IPv4: {} network {}", v4_of(&v[..4]).unwrap(), v4_of(&v[4..]).unwrap()),
                16 => writeln!(o, "\tRouter ID IPv6: {}", v6_of(v).unwrap()),
                _ => Ok(()),
            };
        }
        if let Some(n) = self.bgp {
            let _ = writeln!(o, "\tBGP Router Identifier: {n}");
        }
    }
}

/// System id of IS-IS.
fn system(v: &[u8]) -> String {
    format!("{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}", v[0], v[1], v[2], v[3], v[4], v[5])
}

/// An address of an area, `49.0001`.
fn area(v: &[u8]) -> String {
    let mut o = String::new();
    for (i, b) in v.iter().enumerate() {
        if i % 2 == 1 {
            o.push('.');
        }
        let _ = write!(o, "{b:02x}");
    }
    o
}

fn ospf_route(n: u8, js: bool) -> &'static str {
    let (a, b) = match n {
        1 => ("Intra-Area", "intraArea"),
        2 => ("Inter-Area", "interArea"),
        3 => ("External Type 1", "externalType1"),
        4 => ("External Type 2", "externalType2"),
        5 => ("NSSA Type 1", "nssaType1"),
        6 => ("NSSA Type 2", "nssaType2"),
        _ => ("Unknown", "Unknown"),
    };
    if js { b } else { a }
}

fn bgp_route(n: u8, js: bool) -> &'static str {
    let (a, b) = match n {
        LOCAL => ("Local", "local"),
        ATTACHED => ("Attached", "attached"),
        EXTERNAL => ("External BGP", "externalBgp"),
        INTERNAL => ("Internal BGP", "internalBgp"),
        REDISTRIBUTED => ("Redistributed", "redistributed"),
        _ => ("Unknown", "unknown"),
    };
    if js { b } else { a }
}

impl Nlri {
    /// `raw` begins with type and length. Nothing for types that are not known.
    pub fn parse(raw: &[u8]) -> Option<Nlri> {
        let mut r = Rd(raw);
        let kind = r.u16()?;
        let n = r.u16()?;
        let mut r = Rd(r.take(n as usize)?);
        let protocol = r.u8()?;
        let instance = (r.u32()? as u64) << 32 | r.u32()? as u64;
        if !well_formed(r.0) {
            return None;
        }
        let (mut node, mut to, mut link) = (None, None, Link::default());
        let (mut ospf, mut bgp, mut prefix, mut sid) = (None, None, None, None);
        for (t, v) in tlvs(r.0) {
            match t {
                256 => node = Some(Node::parse(v)?),
                257 => to = Some(Node::parse(v)?),
                258 if v.len() == 8 => link.ids = Some((u32_of(&v[..4])?, u32_of(&v[4..])?)),
                259 => link.local4 = Some(v4_of(v)?),
                260 => link.remote4 = Some(v4_of(v)?),
                261 => link.local6 = Some(v6_of(v)?),
                262 => link.remote6 = Some(v6_of(v)?),
                263 => link.topology = Some(u16_of(v.get(..2)?)? & 0xfff),
                264 => ospf = Some(*v.first()?),
                265 => {
                    let (len, v) = v.split_first()?;
                    let (most, v4) = if kind == 3 { (32, true) } else { (128, false) };
                    if *len > most || v.len() < (*len as usize).div_ceil(8) || v.len() > 16 {
                        return None;
                    }
                    let mut a = [0; 16];
                    a[..v.len()].copy_from_slice(v);
                    let addr = if v4 { v4_of(&a[..4])?.into() } else { IpAddr::V6(a.into()) };
                    prefix = Prefix::new(addr, *len);
                }
                270 => link.remote_as = Some(u32_of(v)?),
                518 => sid = Some(v6_of(v)?),
                535 => bgp = Some(*v.first()?),
                _ => {}
            }
        }
        let topology = link.topology;
        let part = match kind {
            1 => Part::Node,
            2 => Part::Link { to: to?, link },
            3 | 4 => Part::Prefix { prefix: prefix?, topology, ospf, bgp },
            6 => Part::Segment { sid: sid?, topology },
            _ => return None,
        };
        Some(Nlri { protocol, instance, node: node?, part })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![self.protocol];
        o.extend(self.instance.to_be_bytes());
        put(&mut o, 256, &self.node.encode());
        // Types go upwards (RFC 9552, 5.1).
        let kind = match &self.part {
            Part::Node => 1,
            Part::Link { to, link } => {
                put(&mut o, 257, &to.encode());
                if let Some((a, b)) = link.ids {
                    put(&mut o, 258, &[a.to_be_bytes(), b.to_be_bytes()].concat());
                }
                for (t, a) in [(259, link.local4), (260, link.remote4)] {
                    if let Some(a) = a {
                        put(&mut o, t, &a.octets());
                    }
                }
                for (t, a) in [(261, link.local6), (262, link.remote6)] {
                    if let Some(a) = a {
                        put(&mut o, t, &a.octets());
                    }
                }
                put_topology(&mut o, link.topology);
                if let Some(n) = link.remote_as {
                    put(&mut o, 270, &n.to_be_bytes());
                }
                2
            }
            Part::Prefix { prefix, topology, ospf, bgp } => {
                put_topology(&mut o, *topology);
                if let Some(n) = ospf {
                    put(&mut o, 264, &[*n]);
                }
                let (kind, a) = match prefix.addr {
                    IpAddr::V4(a) => (3, a.octets().to_vec()),
                    IpAddr::V6(a) => (4, a.octets().to_vec()),
                };
                put(&mut o, 265, &[&[prefix.len], &a[..(prefix.len as usize).div_ceil(8)]].concat());
                if let Some(n) = bgp {
                    put(&mut o, 535, &[*n]);
                }
                kind
            }
            Part::Segment { sid, topology } => {
                put_topology(&mut o, *topology);
                put(&mut o, 518, &sid.octets());
                6
            }
        };
        let mut all = vec![];
        put(&mut all, kind, &o);
        all
    }

    pub fn json(&self) -> Value {
        let kind = match &self.part {
            Part::Node => "node",
            Part::Link { .. } => "link",
            Part::Prefix { prefix, .. } if prefix.addr.is_ipv4() => "ipv4Prefix",
            Part::Prefix { .. } => "ipv6Prefix",
            Part::Segment { .. } => "srv6Sid",
        };
        let mut v = json!({ "nlriType": kind, "protocolId": self.protocol, "identifier": self.instance, "localNodeDescriptors": self.node.json(self.protocol) });
        let mut m = Map::new();
        let mut set = |k: &str, v: Option<Value>| {
            if let Some(v) = v {
                m.insert(k.into(), v);
            }
        };
        let ip = |a: Option<IpAddr>| a.map(|a| a.to_string().into());
        match &self.part {
            Part::Node => {}
            Part::Link { to, link: l } => {
                set("linkLocalId", l.ids.map(|i| i.0.into()));
                set("linkRemoteId", l.ids.map(|i| i.1.into()));
                set("ipv4InterfaceAddress", ip(l.local4.map(Into::into)));
                set("ipv4NeighborAddress", ip(l.remote4.map(Into::into)));
                set("ipv6InterfaceAddress", ip(l.local6.map(Into::into)));
                set("ipv6NeighborAddress", ip(l.remote6.map(Into::into)));
                set("multiTopologyId", l.topology.map(Into::into));
                set("remoteAsn", l.remote_as.map(Into::into));
                v["remoteNodeDescriptors"] = to.json(self.protocol);
                v["linkDescriptors"] = m.into();
            }
            Part::Prefix { prefix, topology, ospf, bgp } => {
                set("ipReachabilityInformation", Some(prefix.to_string().into()));
                set("ospfRouteType", ospf.map(|n| ospf_route(n, true).into()));
                set("bgpRouteType", bgp.map(|n| bgp_route(n, true).into()));
                set("multiTopologyId", topology.map(Into::into));
                v["prefixDescriptors"] = m.into();
            }
            Part::Segment { sid, topology } => {
                set("multiTopologyId", topology.map(|t| json!([t])));
                set("srv6SidValue", Some(sid.to_string().into()));
                v["srv6SidDescriptors"] = m.into();
            }
        }
        v
    }

    /// All of it, in lines.
    pub fn text(&self) -> String {
        let kind = match self.part {
            Part::Node => "Node",
            Part::Link { .. } => "Link",
            Part::Prefix { .. } => "Prefix",
            Part::Segment { .. } => "SRv6 SID",
        };
        let protocol = match self.protocol {
            ISIS_L1 => "ISIS L1",
            ISIS_L2 => "ISIS L2",
            OSPF => "OSPFv2",
            OSPF6 => "OSPFv3",
            BGP => "BGP",
            DIRECT => "Direct",
            STATIC => "Static",
            _ => "Unknown",
        };
        let mut o = format!("NLRI Type: {kind}\nProtocol: {protocol}\nIdentifier: {:#x}\nLocal Node Descriptor:\n", self.instance);
        self.node.text(&mut o);
        let topology = |o: &mut String, t: &Option<u16>| {
            if let Some(t) = t {
                let _ = writeln!(o, "\tMulti-Topology: 0x{t:04x}");
            }
        };
        match &self.part {
            Part::Node => {}
            Part::Link { to, link: l } => {
                o += "Remote Node Descriptor:\n";
                to.text(&mut o);
                o += "Link Descriptor:\n";
                if let Some((a, b)) = l.ids {
                    let _ = writeln!(o, "\tLink ID: {a}.{b}");
                }
                let mut line = |what: &str, a: Option<IpAddr>| {
                    if let Some(a) = a {
                        let _ = writeln!(o, "\t{what} Interface Address IPv{}: {a}", if a.is_ipv4() { 4 } else { 6 });
                    }
                };
                line("Local", l.local4.map(Into::into));
                line("Neighbor", l.remote4.map(Into::into));
                line("Local", l.local6.map(Into::into));
                line("Neighbor", l.remote6.map(Into::into));
                topology(&mut o, &l.topology);
                if let Some(n) = l.remote_as {
                    let _ = writeln!(o, "\tRemote AS Number: {n}");
                }
            }
            Part::Prefix { prefix, topology: t, ospf, bgp } => {
                let _ = writeln!(o, "Prefix Descriptor:\n\tPrefix: {prefix}");
                if let Some(n) = ospf {
                    let _ = writeln!(o, "\tOSPF Route Type: {}", ospf_route(*n, false));
                }
                if let Some(n) = bgp {
                    let _ = writeln!(o, "\tBGP Route Type: {}", bgp_route(*n, false));
                }
                topology(&mut o, t);
            }
            Part::Segment { sid, topology: t } => {
                o += "SRv6 SID Descriptor:\n";
                topology(&mut o, t);
                let _ = writeln!(o, "\tSID: {sid}");
            }
        }
        o
    }
}

fn put_topology(o: &mut Vec<u8>, t: Option<u16>) {
    if let Some(t) = t {
        put(o, TOPOLOGIES, &t.to_be_bytes());
    }
}

impl std::fmt::Display for Nlri {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let kind = match self.part {
            Part::Node => 'V',
            Part::Link { .. } => 'E',
            Part::Prefix { .. } => 'T',
            Part::Segment { .. } => 'S',
        };
        let p = self.protocol;
        let protocol = ["U", "L1", "L2", "O", "D", "ST", "O3", "B"].get(p as usize).unwrap_or(&"U");
        write!(f, "[{kind}][{protocol}][I0x{:x}]{}", self.instance, self.node.name(p, "N"))?;
        let topology = |f: &mut std::fmt::Formatter<'_>, t: &Option<u16>| t.map_or(Ok(()), |t| write!(f, "[t0x{t:04x}]"));
        match &self.part {
            Part::Node => Ok(()),
            Part::Link { to, link: l } => {
                write!(f, "{}[L", to.name(p, "R"))?;
                if let Some((a, b)) = l.ids {
                    write!(f, "[l{a}/{b}]")?;
                }
                let v4 = [('i', l.local4), ('n', l.remote4)].map(|(c, a)| (c, a.map(IpAddr::V4)));
                let v6 = [('i', l.local6), ('n', l.remote6)].map(|(c, a)| (c, a.map(IpAddr::V6)));
                for (c, a) in v4.into_iter().chain(v6).filter_map(|(c, a)| Some((c, a?))) {
                    write!(f, "[{c}{a}]")?;
                }
                topology(f, &l.topology)?;
                f.write_str("]")
            }
            Part::Prefix { prefix, topology: t, bgp, .. } => {
                f.write_str("[P")?;
                topology(f, t)?;
                write!(f, "[p{prefix}]]")?;
                bgp.map_or(Ok(()), |n| write!(f, "[br0x{n:02x}]"))
            }
            Part::Segment { sid, topology: t } => {
                f.write_str("[S")?;
                topology(f, t)?;
                write!(f, "[sd{sid}]]")
            }
        }
    }
}

/// The name of a route in tables.
pub fn name(raw: &[u8]) -> String {
    if let Some(n) = Nlri::parse(raw) {
        return n.to_string();
    }
    raw.iter().fold("[U]".into(), |mut o, b| {
        let _ = write!(o, "{b:02x}");
        o
    })
}

// ---- the attribute ----

/// Text in pieces, and the same for programs.
#[derive(Default)]
struct Shown(Vec<String>, Map<String, Value>);

impl Shown {
    fn set(&mut self, k: &str, v: impl Into<Value>, text: String) {
        self.0.push(text);
        self.1.insert(k.into(), v.into());
    }
    /// One of possibly several.
    fn add(&mut self, k: &str, v: Value, text: String) {
        self.0.push(text);
        if let Value::Array(a) = self.1.entry(k).or_insert_with(|| json!([])) {
            a.push(v);
        }
    }

    fn structure(&mut self, v: &[u8]) -> Option<Value> {
        let &[a, b, c, d] = v else { return None };
        self.0.push(format!("SRv6 SID Structure: LBL: {a} LNL: {b} FL: {c} AL: {d}"));
        Some(json!({ "lbLen": a, "lnLen": b, "funLen": c, "argLen": d }))
    }

    /// Segments for links, with the neighbour's id of this length.
    fn end_x(&mut self, v: &[u8], id: usize) -> Option<()> {
        let mut r = Rd(v);
        let (behavior, flags, algo, weight) = (r.u16()?, r.u8()?, r.u8()?, r.u8()?);
        r.u8()?;
        let to = r.take(id)?;
        let sid = v6_of(r.take(16)?)?;
        let mut j = json!({ "sid": sid.to_string(), "behavior": format!("{behavior:#x}"), "flags": format!("{flags:#x}"), "algo": algo, "weight": weight });
        let tail = format!("Flags: {flags:#x} Algo: {algo} Weight: {weight}");
        let key = match id {
            0 => {
                self.0.push(format!("SRv6 End.X SID: {sid} Behavior: {behavior:#x} {tail}"));
                "srv6EndxSids"
            }
            _ => {
                let (k, to) = if id == 6 { ("neighborSysId", system(to)) } else { ("neighborRouterId", v4_of(to)?.to_string()) };
                self.0.push(format!("SRv6 LAN End.X SID: {sid} Behavior {behavior:#x} Nbr {to} {tail}"));
                j[k] = to.into();
                "srv6LanEndxSids"
            }
        };
        if let Some(s) = tlvs(r.0).find(|t| t.0 == STRUCTURE).and_then(|t| self.structure(t.1)) {
            j["srv6SidStructure"] = s;
        }
        if let Value::Array(a) = self.1.entry(key).or_insert_with(|| json!([])) {
            a.push(j);
        }
        Some(())
    }

    fn one(&mut self, t: u16, v: &[u8]) -> Option<()> {
        let num = || u32_of(v);
        let bw = || num().map(f32::from_bits);
        let kbit = |b: f32| format!("{:.0}", b as f64 / 1000.0);
        match t {
            NODE_NAME => {
                let s = String::from_utf8_lossy(v).into_owned();
                self.set("nodeName", &s[..], format!("Node Name: {s}"));
            }
            NODE_FLAGS => {
                let f = v.first()?;
                self.set("nodeFlags", format!("{f:#x}"), format!("Node flags: 0x{f:02x}"));
            }
            AREA => self.set("isisAreaId", area(v), format!("IS-IS Area ID: {}", area(v))),
            LOCAL_ID | REMOTE_ID => {
                let a = v4_of(v)?.to_string();
                let (k, w) = if t == LOCAL_ID { ("routerIdLocal", "Local") } else { ("routerIdRemote", "Remote") };
                self.set(k, &a[..], format!("{w} TE Router-ID: {a}"));
            }
            LOCAL_ID6 | REMOTE_ID6 => {
                let a = v6_of(v)?.to_string();
                let (k, w) = if t == LOCAL_ID6 { ("routerIdLocalV6", "Local") } else { ("routerIdRemoteV6", "Remote") };
                self.set(k, &a[..], format!("{w} TE Router-ID: {a}"));
            }
            MAX_BANDWIDTH => self.set("maxLinkBandwidth", bw()?, format!("Maximum Link BW (kbits/sec): {}", kbit(bw()?))),
            RESERVABLE => self.set("maxResvLinkBandwidth", bw()?, format!("Maximum Reserv Link BW (kbits/sec): {}", kbit(bw()?))),
            UNRESERVED if v.len() == 32 => {
                let l: Vec<f32> = v.chunks_exact(4).filter_map(u32_of).map(f32::from_bits).collect();
                let j: Vec<Value> = l.iter().enumerate().map(|(i, b)| json!({ format!("classType{i}"): b })).collect();
                self.set("unreservedBandwidth", j, l.iter().fold("Maximum Unreserv Link BW (kbits/sec):".into(), |o, b| o + " " + &kbit(*b)));
            }
            IGP_METRIC => self.set("igpMetric", short(v)?, format!("metric: {}", short(v)?)),
            TE_METRIC => self.set("teMetric", short(v)?, format!("TE Default Metric: {}", short(v)?)),
            ADMIN_GROUP => self.set("adminGroup", num()?, format!("Administrative Group: 0x{:08x}", num()?)),
            EXT_ADMIN_GROUP => {
                let l: Vec<String> = v.chunks_exact(4).filter_map(u32_of).map(|n| format!("0x{n:08x}")).collect();
                self.set("extendedAdminGroup", l.clone(), format!("Extended Administrative Group: {}", l.join(" ")));
            }
            PROTECTION => {
                // Two octets; the second one is reserved.
                let n = u16_of(v)?;
                self.set("linkProtection", n, format!("Link Protection Type: 0x{n:04x}"));
            }
            MPLS_PROTOCOLS => self.set("mplsProtocolMask", *v.first()?, format!("MPLS Protocol Mask: 0x{:02x}", v[0])),
            SR_CAPABILITIES | SR_LOCAL_BLOCK => {
                let mut r = Rd(v);
                let flags = r.u8()?;
                r.u8()?;
                while !r.is_empty() {
                    let size = short(r.take(3)?)?;
                    r.u16().filter(|t| *t == SID)?;
                    let n = r.u16()?;
                    let first = short(r.take(n as usize)?)?;
                    let last = first.saturating_add(size).saturating_sub(1);
                    let j = json!({ "flags": format!("{flags:#x}"), "lowerBound": first, "rangeSize": size });
                    if t == SR_LOCAL_BLOCK {
                        self.add("srLocalBlock", j, format!("SR Local Block: flags {flags:#x} range {first}-{last}"));
                    } else if self.1.contains_key("srCapabilities") {
                        self.add("srCapabilitiesMore", j, format!("range {first}-{last}"));
                    } else {
                        self.set("srCapabilities", j, format!("SR Capabilities: flags {flags:#x} range {first}-{last}"));
                    }
                }
            }
            SR_ALGORITHMS => self.set("srAlgorithms", v, v.iter().fold("SR Algorithms:".into(), |o, a| format!("{o} {a}"))),
            NODE_MSD | LINK_MSD => {
                for m in v.chunks_exact(2) {
                    self.add("msd", json!({ "type": m[0], "value": m[1] }), format!("MSD: Type {} Value {}", m[0], m[1]));
                }
            }
            SRLG => {
                let l: Vec<u32> = v.chunks_exact(4).filter_map(u32_of).collect();
                self.set("srlgs", l.iter().map(|n| json!({ "srlg": n })).collect::<Vec<_>>(), l.iter().fold("SRLG:".into(), |o, n| format!("{o} {n}")));
            }
            LINK_NAME => {
                let s = String::from_utf8_lossy(v).into_owned();
                self.set("linkName", &s[..], format!("Link Name: {s}"));
            }
            ADJ_SID | LAN_ADJ_SID => {
                let mut r = Rd(v);
                let (flags, weight) = (r.u8()?, r.u8()?);
                r.u16()?;
                let mut j = json!({ "flags": format!("{flags:#x}"), "weight": weight });
                let mut to = String::new();
                if t == LAN_ADJ_SID {
                    // Label with three octets, or index with four.
                    let n = r.0.len().checked_sub(if matches!(r.0.len(), 9 | 7) { 3 } else { 4 })?;
                    let id = r.take(n)?;
                    let (k, s) = if n == 6 { ("neighborSysId", system(id)) } else { ("neighborRouterId", v4_of(id)?.to_string()) };
                    to = format!(" Nbr {s}");
                    j[k] = s.into();
                }
                let sid = short(r.0)?;
                j["sid"] = sid.into();
                let what = if t == ADJ_SID { "Adj-SID" } else { "LAN Adj-SID" };
                self.add(if t == ADJ_SID { "adjSids" } else { "lanAdjSids" }, j, format!("{what}: {sid}{to} Flags {flags:#x} Weight {weight}"));
            }
            DELAY => self.set("delay", num()? & 0xff_ffff, format!("Link Delay: {} us", num()? & 0xff_ffff)),
            DELAY_RANGE if v.len() == 8 => {
                let (a, b) = (u32_of(&v[..4])? & 0xff_ffff, u32_of(&v[4..])? & 0xff_ffff);
                self.set("minDelay", a, format!("Min Delay: {a} us Max Delay: {b} us"));
                self.1.insert("maxDelay".into(), b.into());
            }
            DELAY_VARIATION => self.set("jitter", num()? & 0xff_ffff, format!("Delay Variation: {} us", num()? & 0xff_ffff)),
            LOSS => {
                let l = (num()? & 0xff_ffff) as f64 * 0.000003;
                self.set("loss", l, format!("Packet Loss: {} (%)", l as f32));
            }
            RESIDUAL => self.set("residualBandwidth", bw()?, format!("Residual BW (kbits/sec): {}", kbit(bw()?))),
            AVAILABLE => self.set("availableBandwidth", bw()?, format!("Available BW (kbits/sec): {}", kbit(bw()?))),
            UTILIZED => self.set("utilizedBandwidth", bw()?, format!("Utilized BW (kbits/sec): {}", kbit(bw()?))),
            IGP_FLAGS => self.set("flags", format!("{:#x}", v.first()?), format!("IGP flags: 0x{:02x}", v[0])),
            PREFIX_FLAGS => self.set("prefixAttributeFlags", format!("{:#x}", v.first()?), format!("Prefix flags: 0x{:02x}", v[0])),
            TAG => {
                let l: Vec<u32> = v.chunks_exact(4).filter_map(u32_of).collect();
                self.set("tags", l.iter().map(|n| json!({ "tag": n })).collect::<Vec<_>>(), l.iter().fold("Route tag:".into(), |o, n| format!("{o} {n}")));
            }
            EXT_TAG => {
                let l: Vec<u64> = v.chunks_exact(8).map(|c| u64::from_be_bytes(c.try_into().unwrap())).collect();
                self.set("extendedTags", l.iter().map(|n| json!({ "tag": n })).collect::<Vec<_>>(), l.iter().fold("Extended tag:".into(), |o, n| format!("{o} {n}")));
            }
            PREFIX_METRIC => self.set("prefixMetric", num()?, format!("Metric: {}", num()?)),
            FORWARDING => {
                let (k, a) = match v.len() {
                    4 => ("forwardingAddr", v4_of(v)?.to_string()),
                    _ => ("forwardingAddrV6", v6_of(v)?.to_string()),
                };
                self.set(k, &a[..], format!("Forwarding addr: {a}"));
            }
            TOPOLOGIES => {
                let l: Vec<u16> = v.chunks_exact(2).filter_map(u16_of).map(|n| n & 0xfff).collect();
                self.set("multiTopologyIds", l.clone(), l.iter().fold("MT-ID:".into(), |o, n| format!("{o} {n}")));
            }
            PREFIX_SID => {
                let mut r = Rd(v);
                let (f, algo) = (r.u8()?, r.u8()?);
                r.u16()?;
                let sid = short(r.0)?;
                let (j, s) = (json!({ "sid": sid, "flags": format!("{f:#x}"), "algo": algo }), format!("Prefix-SID: {sid} Flags {f:#x} algo {algo}"));
                // One for each algorithm.
                if self.1.contains_key("prefixSid") { self.add("prefixSidMore", j, s) } else { self.set("prefixSid", j, s) }
            }
            SRV6_CAPABILITIES => {
                let f = u16_of(v.get(..2)?)?;
                self.set("srv6Capabilities", json!({ "flags": format!("{f:#x}") }), format!("SRv6 Capabilities: {f:#x}"));
            }
            END_X => self.end_x(v, 0)?,
            LAN_END_X => self.end_x(v, 6)?,
            LAN_END_X_OSPF => self.end_x(v, 4)?,
            LOCATOR if v.len() >= 8 => {
                let (f, algo, metric) = (v[0], v[1], u32_of(&v[4..8])?);
                self.set("srv6Locator", json!({ "flags": format!("{f:#x}"), "algo": algo, "metric": metric }), format!("SRv6 Locator Metric: {metric} Flags: {f:#x} Algo: {algo}"));
            }
            BEHAVIOR if v.len() >= 4 => {
                let (b, f, algo) = (u16_of(&v[..2])?, v[2], v[3]);
                self.set("srv6EndpointBehavior", json!({ "behavior": format!("{b:#x}"), "flags": format!("{f:#x}"), "algo": algo }), format!("SRv6 Endpoint Behavior: {b:#x} Flags: {f:#x} Algo: {algo}"));
            }
            STRUCTURE => {
                let j = self.structure(v)?;
                self.1.insert("srv6SidStructure".into(), j);
            }
            _ => {}
        }
        Some(())
    }
}

/// The order in which FRR shows them. After these come others.
const ORDER: [u16; 38] = [
    NODE_NAME, AREA, LOCAL_ID, LOCAL_ID6, MAX_BANDWIDTH, RESERVABLE, UNRESERVED, IGP_METRIC, TE_METRIC, ADMIN_GROUP, PROTECTION, MPLS_PROTOCOLS, SR_CAPABILITIES, NODE_MSD, SRLG,
    LINK_NAME, DELAY, DELAY_RANGE, DELAY_VARIATION, LOSS, RESIDUAL, AVAILABLE, UTILIZED, IGP_FLAGS, TAG, EXT_TAG, PREFIX_METRIC, FORWARDING, TOPOLOGIES, PREFIX_SID, SRV6_CAPABILITIES,
    END_X, LAN_END_X, LAN_END_X_OSPF, LOCATOR, BEHAVIOR, STRUCTURE, NODE_FLAGS,
];

fn shown(v: &[u8]) -> Shown {
    let mut all: Vec<_> = tlvs(v).collect();
    all.sort_by_key(|(t, _)| ORDER.iter().position(|x| x == t).unwrap_or(ORDER.len()));
    let mut s = Shown::default();
    for (t, v) in all {
        let _ = s.one(t, v);
    }
    s
}

pub fn attr_json(v: &[u8]) -> Value {
    shown(v).1.into()
}

/// Lines with the attribute.
pub fn attr_text(v: &[u8]) -> String {
    const HEAD: &str = "      Link-state: ";
    const MORE: &str = "                   ";
    let mut o = String::from(HEAD);
    let mut col = HEAD.len();
    for (i, s) in shown(v).0.iter().enumerate() {
        if col > 50 {
            let _ = write!(o, "\n{MORE}");
            col = MORE.len();
        } else if i > 0 {
            o += ", ";
            col += 2;
        }
        o += s;
        col += s.len();
    }
    o.push('\n');
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    fn isis(n: u8) -> Node {
        Node { igp: Some(vec![0, 0, 0, 0, 0, n]), ..Default::default() }
    }

    #[test]
    fn names() {
        let all = [
            (Nlri { protocol: ISIS_L2, instance: 0, node: isis(1), part: Part::Node }, "[V][L2][I0x0][N[s0000.0000.0001.00]]"),
            (
                Nlri {
                    protocol: OSPF,
                    instance: 16,
                    node: Node { asn: Some(65001), area: Some(1), igp: Some(vec![1, 1, 1, 1]), ..Default::default() },
                    part: Part::Link {
                        to: Node { igp: Some(vec![2, 2, 2, 2, 10, 0, 0, 2]), ..Default::default() },
                        link: Link { ids: Some((3, 0)), local4: Some([10, 0, 0, 1].into()), remote6: Some("fe80::1".parse().unwrap()), topology: Some(2), ..Default::default() },
                    },
                },
                "[E][O][I0x10][N[c65001][r1.1.1.1]][R[r2.2.2.2:10.0.0.2]][L[l3/0][i10.0.0.1][nfe80::1][t0x0002]]",
            ),
            (
                Nlri {
                    protocol: BGP,
                    instance: u64::MAX,
                    node: Node { asn: Some(1), bgp: Some([9, 9, 9, 9].into()), ..Default::default() },
                    part: Part::Prefix { prefix: "2001:db8::/33".parse().unwrap(), topology: None, ospf: None, bgp: Some(EXTERNAL) },
                },
                "[T][B][I0xffffffffffffffff][N[c1][q9.9.9.9]][P[p2001:db8::/33]][br0x03]",
            ),
            (
                Nlri { protocol: STATIC, instance: 1, node: Node { bgp: Some([1, 0, 0, 1].into()), ..Default::default() }, part: Part::Segment { sid: "fc00::1".parse().unwrap(), topology: Some(2) } },
                "[S][ST][I0x1][N[q1.0.0.1]][S[t0x0002][sdfc00::1]]",
            ),
        ];
        for (n, want) in all {
            let raw = n.encode();
            assert_eq!(Nlri::parse(&raw).as_ref(), Some(&n));
            assert_eq!(name(&raw), want);
            assert!(!n.text().is_empty() && n.json().is_object());
        }
        assert_eq!(name(&[0, 9, 0, 1, 7]), "[U]0009000107");
    }

    /// The example is put together by hand from the RFCs.
    #[test]
    fn attribute() {
        let mut v = vec![];
        put(&mut v, NODE_NAME, b"r1");
        put(&mut v, AREA, &[0x49, 0, 1]);
        put(&mut v, SR_CAPABILITIES, &[0x80, 0, 0, 0x1f, 0x40, 4, 137, 0, 3, 0, 0x3e, 0x80]);
        put(&mut v, IGP_METRIC, &[1, 0]);
        put(&mut v, ADJ_SID, &[0x30, 0, 0, 0, 0, 0x3a, 0x98]);
        put(&mut v, LAN_ADJ_SID, &[0x30, 0, 0, 0, 0, 0, 0, 0, 0, 3, 0, 0x3a, 0x99]);
        assert!(well_formed(&v));
        assert_eq!(
            attr_json(&v),
            json!({
                "nodeName": "r1", "isisAreaId": "49.0001", "srCapabilities": { "flags": "0x80", "lowerBound": 16000, "rangeSize": 8000 }, "igpMetric": 256,
                "adjSids": [{ "flags": "0x30", "weight": 0, "sid": 15000 }],
                "lanAdjSids": [{ "flags": "0x30", "weight": 0, "sid": 15001, "neighborSysId": "0000.0000.0003" }],
            })
        );
        assert!(attr_text(&v).starts_with("      Link-state: Node Name: r1, IS-IS Area ID: 49.0001\n                   metric: 256, SR Cap"));
        v.pop();
        assert!(!well_formed(&v));
    }

    #[test]
    fn garbage_is_no_danger() {
        let mut x = 1u64;
        let mut r = move || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x as usize
        };
        for _ in 0..200_000 {
            let mut v = vec![];
            for _ in 0..r() % 4 {
                let t = if r() % 3 == 0 { [256, 257, 258, 259, 265, 512, 515, 518][r() % 8] } else { ORDER[r() % ORDER.len()] };
                let n = r() % 40;
                let b: Vec<u8> = (0..n).map(|_| if r() % 2 == 0 { r() as u8 } else { 0 }).collect();
                put(&mut v, t, &b);
            }
            attr_text(&v);
            let mut raw = vec![];
            let body = [&[r() as u8 % 9; 9], &v[..]].concat();
            put(&mut raw, r() as u16 % 8, &body);
            if let Some(n) = Nlri::parse(&raw) {
                (n.to_string(), n.text(), n.json());
            }
        }
    }
}
