//! What the kernel has: links, addresses and foreign routes, and the requests
//! that change them.

use crate::nl::{self, Attrs, MsgBuf, NlError, NlSock};
use crate::server::pbr::Rule;
use crate::config::AddrOptions;
use rib_api::{Mac, NextHop, Prefix};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};
use std::str::FromStr;

const IFLA_ADDRESS: u16 = 1;
const IFLA_IFNAME: u16 = 3;
const IFLA_MTU: u16 = 4;
const IFLA_LINK: u16 = 5;
const IFLA_MASTER: u16 = 10;
const IFLA_TXQLEN: u16 = 13;
const IFLA_LINKINFO: u16 = 18;
const IFLA_IFALIAS: u16 = 20;
const IFLA_CARRIER_CHANGES: u16 = 35;
const IFLA_LINK_NETNSID: u16 = 37;
const IFLA_PROTO_DOWN: u16 = 39;
const IFLA_PROTO_DOWN_REASON: u16 = 55;
const IFLA_PROTO_DOWN_REASON_VALUE: u16 = 2;
const IFLA_INFO_KIND: u16 = 1;
const IFLA_INFO_DATA: u16 = 2;
const IFLA_INFO_SLAVE_KIND: u16 = 4;
const IFLA_INFO_SLAVE_DATA: u16 = 5;
const IFLA_PROTINFO: u16 = 12;
const IFLA_AF_SPEC: u16 = 26;
const IFLA_EXT_MASK: u16 = 29;
const IFLA_BR_VLAN_FILTERING: u16 = 7;
const IFLA_BR_MCAST_SNOOPING: u16 = 23;
const IFLA_BR_AGEING_TIME: u16 = 4;
const IFLA_BRPORT_LEARNING: u16 = 8;
const IFLA_BRPORT_NEIGH_SUPPRESS: u16 = 32;
const IFLA_BRPORT_BACKUP_PORT: u16 = 34;
const IFLA_BRPORT_BACKUP_NHID: u16 = 44;
const IFLA_BOND_MODE: u16 = 1;
const IFLA_BOND_AD_INFO: u16 = 23;
const IFLA_BOND_AD_INFO_PARTNER_MAC: u16 = 5;
const IFLA_BOND_AD_ACTOR_SYS_PRIO: u16 = 24;
const IFLA_BOND_AD_USER_PORT_KEY: u16 = 25;
const IFLA_BOND_AD_ACTOR_SYSTEM: u16 = 26;
const IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE: u16 = 8;
const IFLA_VXLAN_LEARNING: u16 = 7;
const IFLA_VXLAN_GROUP: u16 = 2;
const IFLA_VXLAN_LINK: u16 = 3;
const IFLA_VXLAN_GROUP6: u16 = 16;
const IFLA_VXLAN_LOCAL: u16 = 4;
const IFLA_VXLAN_COLLECT_METADATA: u16 = 25;
const IFLA_VXLAN_PORT: u16 = 15;
const IFLA_GRE_LINK: u16 = 1;
const IFLA_GRE_LOCAL: u16 = 6;
const IFLA_GRE_REMOTE: u16 = 7;
const IFLA_MACVLAN_MODE: u16 = 1;
const IFLA_VXLAN_LOCAL6: u16 = 17;
const IFA_F_NODAD: u32 = 0x02;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_NOPREFIXROUTE: u32 = 0x200;
const IFA_F_PERMANENT: u32 = 0x80;

/// The metric of the route that ends lookups in a VRF, as the kernel's VRF
/// documentation recommends it.
const VRF_UNREACHABLE_METRIC: u32 = 4278198272;

/// An address with its prefix length, host bits kept.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Cidr {
    pub addr: IpAddr,
    pub len: u8,
}

impl Cidr {
    pub fn prefix(&self) -> Prefix {
        Prefix::new(self.addr, self.len)
    }
    pub fn is_link_local6(&self) -> bool {
        matches!(self.addr, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80)
    }
}
impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.len)
    }
}
impl FromStr for Cidr {
    type Err = String;
    fn from_str(s: &str) -> Result<Cidr, String> {
        let p: Prefix = s.parse()?;
        let addr = s.split('/').next().unwrap_or("").parse().map_err(|_| format!("invalid address '{s}'"))?;
        Ok(Cidr { addr, len: p.len() })
    }
}

/// A kind of interface that can be created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Kind {
    Dummy,
    Bridge,
    Bond { mode: u8 },
    Vlan { parent: String, id: u16 },
    Macvlan { parent: String },
    Vxlan { vni: u32, local: Option<IpAddr>, port: u16 },
    Veth { peer: String },
}

impl Kind {
    pub fn parent(&self) -> Option<&str> {
        match self {
            Kind::Vlan { parent, .. } | Kind::Macvlan { parent } => Some(parent),
            _ => None,
        }
    }
}

pub const BOND_MODES: [&str; 7] = ["balance-rr", "active-backup", "balance-xor", "broadcast", "802.3ad", "balance-tlb", "balance-alb"];

impl fmt::Display for Kind {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Kind::Dummy => write!(f, "dummy"),
            Kind::Bridge => write!(f, "bridge"),
            Kind::Bond { mode } => write!(f, "bond {}", BOND_MODES[*mode as usize]),
            Kind::Vlan { parent, id } => write!(f, "vlan {id} parent {parent}"),
            Kind::Macvlan { parent } => write!(f, "macvlan parent {parent}"),
            Kind::Vxlan { vni, local, port } => {
                write!(f, "vxlan {vni}")?;
                if let Some(l) = local {
                    write!(f, " local {l}")?;
                }
                write!(f, " port {port}")
            }
            Kind::Veth { peer } => write!(f, "veth peer {peer}"),
        }
    }
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Link {
    pub index: u32,
    pub name: String,
    pub flags: u32,
    pub mtu: u32,
    pub mac: Vec<u8>,
    /// 0: none.
    pub master: u32,
    pub kind: String,
    /// Kind "vrf" only.
    pub table: u32,
    pub alias: String,
    pub parent: u32,
    pub vxlan: Option<Vxlan>,
    /// Kind "vlan" only.
    pub vlan: u16,
    /// Bridge that treats VLANs separately.
    pub vlan_filtering: bool,
    /// Bridge that sends multicast only to where somebody has asked for it.
    pub snooping: bool,
    /// How long a bridge remembers a silent host, in hundredths of a second.
    pub ageing: u32,
    /// For a bridge port: addresses are learned from its traffic; ARP and
    /// neighbor discovery are answered on behalf of hosts behind it.
    pub learning: bool,
    pub suppress: bool,
    /// Held down for some reason, of ours or of others.
    pub protodown: bool,
    /// The kernel gives it a link-local address that nobody can guess, whenever it comes up.
    pub random: bool,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Vxlan {
    /// 0 for a device that serves many networks.
    pub vni: u32,
    pub local: Option<IpAddr>,
    /// Where broadcasts go: a multicast group, or the only other endpoint.
    pub remote: Option<IpAddr>,
    pub learning: bool,
    /// Serves many networks (`external`).
    pub shared: bool,
}

impl Link {
    /// Would the kernel make this link-local address itself?
    pub fn makes(&self, a: Ipv6Addr) -> bool {
        let [x, b, c, d, e, f] = self.mac[..] else { return self.random };
        self.random || a.octets()[8..] == [x ^ 2, b, c, 0xff, 0xfe, d, e, f]
    }
    pub fn up(&self) -> bool {
        self.flags & libc::IFF_UP as u32 != 0
    }
    /// Up with carrier: the kernel accepts next hops on it.
    pub fn usable(&self) -> bool {
        self.up() && self.flags & libc::IFF_LOWER_UP as u32 != 0
    }
    pub fn is_vrf(&self) -> bool {
        self.kind == "vrf"
    }
    pub fn loopback(&self) -> bool {
        self.flags & libc::IFF_LOOPBACK as u32 != 0
    }
}

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Addr {
    pub cidr: Cidr,
    pub peer: Option<IpAddr>,
    pub flags: u32,
}

impl Addr {
    /// The subnet reachable through this address.
    pub fn connected(&self) -> Option<Prefix> {
        let host = self.cidr.len == if self.cidr.addr.is_ipv4() { 32 } else { 128 };
        if self.flags & IFA_F_DADFAILED != 0 || self.flags & IFA_F_NOPREFIXROUTE != 0 && !host {
            return None;
        }
        Some(Prefix::new(self.peer.unwrap_or(self.cidr.addr), self.cidr.len))
    }
    pub fn no_route(&self) -> bool {
        self.flags & IFA_F_NOPREFIXROUTE != 0
    }
    /// Another IPv4 address in the same subnet came first.
    pub fn secondary(&self) -> bool {
        self.cidr.addr.is_ipv4() && self.flags & libc::IFA_F_SECONDARY != 0
    }
    /// Has a lifetime, so it comes from DHCP or router advertisements.
    pub fn dynamic(&self) -> bool {
        self.flags & IFA_F_PERMANENT == 0
    }
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Net {
    pub links: BTreeMap<u32, Link>,
    pub addrs: BTreeMap<u32, Vec<Addr>>,
}

impl Net {
    pub fn by_name(&self, name: &str) -> Option<&Link> {
        self.links.values().find(|l| l.name == name)
    }
    pub fn name(&self, index: u32) -> String {
        self.links.get(&index).map_or_else(|| format!("if{index}"), |l| l.name.clone())
    }
    /// The VRF an interface is in. A VRF device is in its own VRF.
    pub fn vrf_of(&self, l: &Link) -> u32 {
        if l.is_vrf() {
            return l.index;
        }
        self.links.get(&l.master).filter(|m| m.is_vrf()).map_or(0, |m| m.index)
    }
    pub fn vrf_name(&self, id: u32) -> String {
        if id == 0 { "default".into() } else { self.name(id) }
    }
    pub fn addrs(&self, index: u32) -> &[Addr] {
        self.addrs.get(&index).map_or(&[], |v| v)
    }
}

/// RTM_NEWLINK, RTM_DELLINK. `None` for messages about something else, such as bridge ports.
pub fn parse_link(b: &[u8]) -> Option<Link> {
    if b.len() < 16 || b[0] != libc::AF_UNSPEC as u8 {
        return None;
    }
    let mut l = Link { index: nl::rd32(b, 4), flags: nl::rd32(b, 8), ..Default::default() };
    for (t, d) in Attrs::after(b, 16) {
        match t {
            IFLA_ADDRESS => l.mac = d.to_vec(),
            IFLA_IFNAME => l.name = nl::get_str(d),
            IFLA_MTU => l.mtu = nl::rd32(d, 0),
            IFLA_LINK => l.parent = nl::rd32(d, 0),
            IFLA_MASTER => l.master = nl::rd32(d, 0),
            IFLA_IFALIAS => l.alias = nl::get_str(d),
            // struct: AF_INET6 { IFLA_INET6_ADDR_GEN_MODE }: 2 and 3 are not derived from the MAC address.
            IFLA_AF_SPEC => {
                let v6 = Attrs::new(d).find(|a| a.0 == libc::AF_INET6 as u16).map_or(&[][..], |a| a.1);
                l.random = Attrs::new(v6).any(|a| a.0 == 8 && matches!(a.1, [2 | 3]));
            }
            IFLA_PROTO_DOWN => l.protodown = d.first() == Some(&1),
            IFLA_LINKINFO => {
                let get = |t: u16| Attrs::new(d).find(|a| a.0 == t).map(|a| a.1);
                l.kind = get(IFLA_INFO_KIND).map_or(String::new(), nl::get_str);
                let data = get(IFLA_INFO_DATA).unwrap_or(&[]);
                let value = |t: u16| Attrs::new(data).find(|a| a.0 == t).map(|a| a.1);
                match l.kind.as_str() {
                    "vrf" => l.table = value(1).map_or(0, |a| nl::rd32(a, 0)),
                    "vlan" => l.vlan = value(1).map_or(0, |a| nl::rd16(a, 0)),
                    "bridge" => {
                        let on = |t: u16| value(t).is_some_and(|a| a.first() == Some(&1));
                        (l.vlan_filtering, l.snooping) = (on(IFLA_BR_VLAN_FILTERING), on(IFLA_BR_MCAST_SNOOPING));
                        l.ageing = value(IFLA_BR_AGEING_TIME).map_or(30_000, |a| nl::rd32(a, 0));
                    }
                    "vxlan" => {
                        l.vxlan = Some(Vxlan {
                            vni: value(1).map_or(0, |a| nl::rd32(a, 0)),
                            local: value(IFLA_VXLAN_LOCAL).or(value(IFLA_VXLAN_LOCAL6)).and_then(nl::get_ip).filter(|a| !a.is_unspecified()),
                            remote: value(IFLA_VXLAN_GROUP).or(value(IFLA_VXLAN_GROUP6)).and_then(nl::get_ip),
                            learning: value(IFLA_VXLAN_LEARNING).is_some_and(|a| a.first() == Some(&1)),
                            shared: value(IFLA_VXLAN_COLLECT_METADATA).is_some_and(|a| a.first() == Some(&1)),
                        })
                    }
                    _ => {}
                }
                if get(IFLA_INFO_SLAVE_KIND).map(nl::get_str).as_deref() == Some("bridge") {
                    let port = get(IFLA_INFO_SLAVE_DATA).unwrap_or(&[]);
                    let on = |t: u16| Attrs::new(port).any(|a| a.0 == t && a.1.first() == Some(&1));
                    (l.learning, l.suppress) = (on(IFLA_BRPORT_LEARNING), on(IFLA_BRPORT_NEIGH_SUPPRESS));
                }
            }
            _ => {}
        }
    }
    Some(l)
}

/// What there is to say about an interface when somebody looks at it. Nothing depends on it, so
/// it is read only then.
#[derive(Default)]
pub struct LinkDetails {
    /// ARPHRD_...
    pub hardware: u16,
    pub queue: u32,
    /// How often the kernel has seen the carrier come or go.
    pub carrier_changes: u32,
    /// The interface that it is on, or the other end, is in another network namespace.
    pub parent_elsewhere: bool,
    /// Kind of what it is a port of.
    pub port_of: String,
    pub protodown_reason: u32,
    /// Ends of a GRE tunnel.
    pub tunnel: Option<(Option<IpAddr>, Option<IpAddr>)>,
    /// The interface that a tunnel is bound to.
    pub bound: u32,
    pub macvlan: Option<&'static str>,
}

fn parse_details(b: &[u8]) -> LinkDetails {
    let mut l = LinkDetails { hardware: nl::rd16(b, 2), ..Default::default() };
    for (t, d) in Attrs::after(b, 16) {
        match t {
            IFLA_TXQLEN => l.queue = nl::rd32(d, 0),
            IFLA_CARRIER_CHANGES => l.carrier_changes = nl::rd32(d, 0),
            IFLA_LINK_NETNSID => l.parent_elsewhere = true,
            IFLA_PROTO_DOWN_REASON => l.protodown_reason = Attrs::new(d).find(|a| a.0 == IFLA_PROTO_DOWN_REASON_VALUE).map_or(0, |a| nl::rd32(a.1, 0)),
            IFLA_LINKINFO => {
                let get = |t: u16| Attrs::new(d).find(|a| a.0 == t).map(|a| a.1);
                l.port_of = get(IFLA_INFO_SLAVE_KIND).map_or(String::new(), nl::get_str);
                let data = get(IFLA_INFO_DATA).unwrap_or(&[]);
                let value = |t: u16| Attrs::new(data).find(|a| a.0 == t).map(|a| a.1);
                match get(IFLA_INFO_KIND).map(nl::get_str).as_deref() {
                    Some("gre" | "gretap" | "ip6gre" | "ip6gretap") => {
                        let end = |t| value(t).and_then(nl::get_ip).filter(|a| !a.is_unspecified());
                        l.tunnel = Some((end(IFLA_GRE_LOCAL), end(IFLA_GRE_REMOTE)));
                        l.bound = value(IFLA_GRE_LINK).map_or(0, |a| nl::rd32(a, 0));
                    }
                    Some("vxlan") => l.bound = value(IFLA_VXLAN_LINK).map_or(0, |a| nl::rd32(a, 0)),
                    Some("macvlan") => l.macvlan = value(IFLA_MACVLAN_MODE).and_then(|a| match nl::rd32(a, 0) {
                        1 => Some("private"),
                        2 => Some("vepa"),
                        4 => Some("bridge"),
                        8 => Some("passthru"),
                        16 => Some("source"),
                        _ => None,
                    }),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    l
}

/// Of all interfaces, by index.
pub fn link_details(s: &mut NlSock) -> std::io::Result<BTreeMap<u32, LinkDetails>> {
    let mut v = BTreeMap::new();
    s.dump(libc::RTM_GETLINK, &nl::ifinfomsg(0, 0, 0), |_| {}, |m| {
        if m.body.len() >= 16 {
            v.insert(nl::rd32(m.body, 4), parse_details(m.body));
        }
    })?;
    Ok(v)
}

/// RTM_NEWADDR, RTM_DELADDR
pub fn parse_addr(b: &[u8]) -> Option<(u32, Addr)> {
    if b.len() < 8 {
        return None;
    }
    let (mut local, mut address, mut flags) = (None, None, b[2] as u32);
    for (t, d) in Attrs::after(b, 8) {
        match t {
            libc::IFA_LOCAL => local = nl::get_ip(d),
            libc::IFA_ADDRESS => address = nl::get_ip(d),
            libc::IFA_FLAGS => flags = nl::rd32(d, 0),
            _ => {}
        }
    }
    let addr = local.or(address)?;
    let a = Addr { cidr: Cidr { addr, len: b[1] }, peer: address.filter(|a| *a != addr), flags };
    Some((nl::rd32(b, 4), a))
}

/// A route in the kernel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KRoute {
    pub table: u32,
    pub prefix: Prefix,
    pub proto: u8,
    pub ty: u8,
    pub metric: u32,
    pub nhid: u32,
    pub nhs: Vec<NextHop>,
}

/// RTM_NEWROUTE, RTM_DELROUTE
pub fn parse_route(b: &[u8]) -> Option<KRoute> {
    if b.len() < 12 || !matches!(b[0] as i32, libc::AF_INET | libc::AF_INET6) {
        return None;
    }
    let (src_len, flags) = (b[2], nl::rd32(b, 8));
    if src_len != 0 || flags & nl::RTM_F_CLONED != 0 {
        return None;
    }
    let any = if b[0] == libc::AF_INET as u8 { IpAddr::from([0; 4]) } else { IpAddr::from([0; 16]) };
    let mut r = KRoute { table: b[4] as u32, prefix: Prefix::new(any, 0), proto: b[5], ty: b[7], metric: 0, nhid: 0, nhs: vec![] };
    let (mut gw, mut oif) = (None, 0);
    let via = |d: &[u8]| nl::get_ip(d.get(2..).unwrap_or(&[]));
    for (t, d) in Attrs::after(b, 12) {
        match t {
            libc::RTA_DST => r.prefix = Prefix::new(nl::get_ip(d)?, b[1]),
            libc::RTA_GATEWAY => gw = nl::get_ip(d),
            nl::RTA_VIA => gw = via(d),
            libc::RTA_OIF => oif = nl::rd32(d, 0),
            libc::RTA_PRIORITY => r.metric = nl::rd32(d, 0),
            libc::RTA_TABLE => r.table = nl::rd32(d, 0),
            nl::RTA_NH_ID => r.nhid = nl::rd32(d, 0),
            libc::RTA_MULTIPATH => {
                // struct rtnexthop { u16 len; u8 flags; u8 hops; int ifindex }
                let mut d = d;
                while d.len() >= 8 {
                    let len = nl::rd16(d, 0) as usize;
                    if len < 8 || len > d.len() {
                        break;
                    }
                    let mut n = NextHop::interface(nl::rd32(d, 4));
                    n.weight = d[3].saturating_add(1);
                    n.onlink = d[2] as u32 & nl::RTNH_F_ONLINK != 0;
                    for (t, v) in Attrs::new(&d[8..len]) {
                        match t {
                            libc::RTA_GATEWAY => n.gateway = nl::get_ip(v),
                            nl::RTA_VIA => n.gateway = via(v),
                            _ => {}
                        }
                    }
                    r.nhs.push(n);
                    d = &d[((len + 3) & !3).min(d.len())..];
                }
            }
            _ => {}
        }
    }
    if r.ty != libc::RTN_UNICAST {
        r.nhs = vec![NextHop::blackhole()];
    } else if r.nhs.is_empty() && oif != 0 {
        r.nhs = vec![NextHop { gateway: gw, onlink: flags & nl::RTNH_F_ONLINK != 0, ..NextHop::interface(oif) }];
    }
    Some(r)
}

/// A route of ours that is for packets from certain sources: table, source, destination.
pub fn parse_source_route(b: &[u8]) -> Option<crate::rib::SourceRoute> {
    // Copies of a route for single hosts have a source as well.
    if b.len() < 12 || b[0] != libc::AF_INET6 as u8 || b[2] == 0 || nl::rd32(b, 8) & nl::RTM_F_CLONED != 0 || !crate::rib::is_our_rtprot(b[5]) {
        return None;
    }
    let of = |what: u16| Attrs::after(b, 12).find(|a| a.0 == what).map(|a| a.1);
    let table = of(libc::RTA_TABLE).map_or(b[4] as u32, |d| nl::rd32(d, 0));
    let dst = of(libc::RTA_DST).map_or(Some(IpAddr::from([0; 16])), nl::get_ip)?;
    let ours = of(libc::RTA_PRIORITY).is_some_and(|d| crate::inline::either(nl::rd32(d, 0)));
    ours.then_some((table, Prefix::new(nl::get_ip(of(libc::RTA_SRC)?)?, b[2]), Prefix::new(dst, b[1])))
}

/// A MAC address of a bridge port, or an IP neighbor.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KNeigh {
    pub ifindex: u32,
    pub state: u16,
    pub flags: u8,
    pub mac: Option<Mac>,
    /// `None` for bridge entries.
    pub ip: Option<IpAddr>,
    pub bridge: bool,
    /// The bridge, for entries of the bridge itself rather than of the port.
    pub master: u32,
    pub vlan: u16,
    /// For entries of a tunnel device that serves many networks; otherwise 0.
    pub vni: u32,
    /// The kernel reports activity: an entry that we have set up.
    pub notify: bool,
    /// There has been none.
    pub inactive: bool,
    /// Since something was heard or set, in hundredths of a second.
    pub idle: u32,
    /// Written by our own thread for the kernel.
    pub ours: bool,
}

/// RTM_NEWNEIGH, RTM_DELNEIGH
pub fn parse_neigh(b: &[u8]) -> Option<KNeigh> {
    if b.len() < 12 {
        return None;
    }
    let bridge = b[0] == libc::AF_BRIDGE as u8;
    if !bridge && !matches!(b[0] as i32, libc::AF_INET | libc::AF_INET6) {
        return None;
    }
    let mut n = KNeigh { ifindex: nl::rd32(b, 4), state: nl::rd16(b, 8), flags: b[10], mac: None, ip: None, bridge, master: 0, vlan: 0, vni: 0, notify: false, inactive: false, idle: 0, ours: false };
    for (t, d) in Attrs::after(b, 12) {
        match t {
            libc::NDA_LLADDR => n.mac = d.try_into().ok(),
            libc::NDA_DST if !bridge => n.ip = nl::get_ip(d),
            nl::NDA_MASTER => n.master = nl::rd32(d, 0),
            libc::NDA_VLAN => n.vlan = nl::rd16(d, 0),
            // struct nda_cacheinfo { u32 confirmed, used, updated, refcnt }
            libc::NDA_CACHEINFO => n.idle = nl::rd32(d, 8),
            nl::NDA_SRC_VNI => n.vni = nl::rd32(d, 0),
            nl::NDA_FDB_EXT_ATTRS => {
                let f = Attrs::new(d).find(|a| a.0 == nl::NFEA_ACTIVITY_NOTIFY).map_or(0, |a| a.1.first().copied().unwrap_or(0));
                (n.notify, n.inactive) = (f & 1 != 0, f & 2 != 0);
            }
            _ => {}
        }
    }
    Some(n)
}

pub fn dump_neighbors(s: &mut NlSock, bridge: bool, mut each: impl FnMut(KNeigh)) -> std::io::Result<()> {
    let families: &[i32] = if bridge { &[libc::AF_BRIDGE] } else { &[libc::AF_INET, libc::AF_INET6] };
    for f in families {
        s.dump(libc::RTM_GETNEIGH, &nl::ndmsg(*f as u8, 0, 0, 0), |_| {}, |m| parse_neigh(m.body).into_iter().for_each(&mut each))?;
    }
    Ok(())
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct PortVlans {
    /// With a mark for the one of untagged frames.
    pub vlans: Vec<(u16, bool)>,
    /// VLAN and the VNI that its frames get in a tunnel device that serves many networks.
    pub tunnels: Vec<(u16, u32)>,
}

/// The VLANs of all bridge ports.
pub fn dump_port_vlans(s: &mut NlSock) -> std::io::Result<BTreeMap<u32, PortVlans>> {
    let mut v: BTreeMap<u32, PortVlans> = BTreeMap::new();
    let mut b = nl::ifinfomsg(0, 0, 0);
    b[0] = libc::AF_BRIDGE as u8;
    s.dump(libc::RTM_GETLINK, &b, |m| m.u32(IFLA_EXT_MASK, 2), |m| {
        if m.body.len() < 16 {
            return;
        }
        let e = v.entry(nl::rd32(m.body, 4)).or_default();
        let (mut from, mut tunnel) = (0, (0, 0));
        for (t, d) in Attrs::after(m.body, 16).filter(|a| a.0 == IFLA_AF_SPEC).flat_map(|a| Attrs::new(a.1)) {
            if t == 3 {
                // IFLA_BRIDGE_VLAN_TUNNEL_INFO: id, VLAN and flags as below
                let get = |t: u16| Attrs::new(d).find(|a| a.0 == t).map(|a| a.1);
                let (Some(id), Some(vid)) = (get(1).map(|a| nl::rd32(a, 0)), get(2).map(|a| nl::rd16(a, 0))) else { continue };
                let flags = get(3).map_or(0, |a| nl::rd16(a, 0));
                if flags & 8 != 0 {
                    tunnel = (vid, id);
                    continue;
                }
                let (v0, id0) = if flags & 16 != 0 { tunnel } else { (vid, id) };
                e.tunnels.extend((v0..=vid).map(|i| (i, id0 + (i - v0) as u32)));
                continue;
            }
            if t != 2 {
                continue;
            }
            // struct bridge_vlan_info { u16 flags; u16 vid }
            let (flags, vid) = (nl::rd16(d, 0), nl::rd16(d, 2));
            if flags & 8 != 0 {
                from = vid;
                continue;
            }
            e.vlans.extend((if flags & 16 != 0 { from } else { vid }..=vid).map(|i| (i, flags & 2 != 0)));
        }
    })?;
    Ok(v)
}

/// Leave a VXLAN device to the control plane: no learning from traffic.
pub fn set_vxlan_learning(s: &mut NlSock, index: u32, on: bool) -> R {
    set(s, index, |m| {
        m.nest(IFLA_LINKINFO, |m| {
            m.str(IFLA_INFO_KIND, "vxlan");
            m.nest(IFLA_INFO_DATA, |m| m.attr(IFLA_VXLAN_LEARNING, &[on as u8]));
        })
    })
}
/// Tunnels of the device start at this address.
pub fn set_vxlan_local(s: &mut NlSock, index: u32, local: IpAddr) -> R {
    set(s, index, |m| {
        m.nest(IFLA_LINKINFO, |m| {
            m.str(IFLA_INFO_KIND, "vxlan");
            m.nest(IFLA_INFO_DATA, |m| m.ip(if local.is_ipv4() { IFLA_VXLAN_LOCAL } else { IFLA_VXLAN_LOCAL6 }, local));
        })
    })
}
pub fn set_snooping(s: &mut NlSock, index: u32, on: bool) -> R {
    set(s, index, |m| {
        m.nest(IFLA_LINKINFO, |m| {
            m.str(IFLA_INFO_KIND, "bridge");
            m.nest(IFLA_INFO_DATA, |m| m.attr(IFLA_BR_MCAST_SNOOPING, &[on as u8]));
        })
    })
}

/// What a bond says about itself with LACP.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Bond {
    /// Mode 802.3ad.
    pub lacp: bool,
    /// Instead of its own address.
    pub system: Option<Mac>,
    pub priority: u16,
    pub key: u16,
    /// At the other end.
    pub partner: Option<Mac>,
}

pub fn bond_of(s: &mut NlSock, index: u32) -> Option<Bond> {
    let mut found = None;
    let mac = |d: &[u8]| Mac::try_from(d).ok().filter(|m| *m != [0; 6]);
    s.get(libc::RTM_GETLINK, &nl::ifinfomsg(index, 0, 0), |m| {
        let info = Attrs::after(m.body, 16).find(|a| a.0 == IFLA_LINKINFO).map_or(&[][..], |a| a.1);
        let get = |t: u16| Attrs::new(info).find(|a| a.0 == t).map(|a| a.1);
        let data = get(IFLA_INFO_DATA).unwrap_or(&[]);
        if get(IFLA_INFO_KIND).map(nl::get_str).as_deref() != Some("bond") {
            return;
        }
        let mut b = Bond::default();
        for (t, d) in Attrs::new(data) {
            match t {
                IFLA_BOND_MODE => b.lacp = d.first() == Some(&4),
                IFLA_BOND_AD_INFO => b.partner = Attrs::new(d).find(|a| a.0 == IFLA_BOND_AD_INFO_PARTNER_MAC).and_then(|a| mac(a.1)),
                IFLA_BOND_AD_ACTOR_SYS_PRIO => b.priority = nl::rd16(d, 0),
                IFLA_BOND_AD_USER_PORT_KEY => b.key = nl::rd16(d, 0),
                IFLA_BOND_AD_ACTOR_SYSTEM => b.system = mac(d),
                _ => {}
            }
        }
        found = Some(b);
    }).ok()?;
    found
}

/// The other end of a member of a bond takes frames: synchronized and collecting. The latter
/// alone may be left from before the link was down.
const READY: u16 = 0x18;

/// The same as [`member_collecting`] for all members, for kernels before 5.5, which tell it
/// to people only.
pub fn members_collecting(bond: &str) -> Vec<bool> {
    collecting(&std::fs::read_to_string(format!("/proc/thread-self/net/bonding/{bond}")).unwrap_or_default())
}

fn collecting(text: &str) -> Vec<bool> {
    let mut partner = false;
    text.lines().map(str::trim).filter_map(|l| {
        if l.starts_with("details ") {
            partner = l.starts_with("details partner");
        }
        let n: u16 = l.strip_prefix("port state: ").filter(|_| partner)?.parse().ok()?;
        Some(n & READY == READY)
    }).collect()
}

/// Whether the other end of a member says with LACP that it takes frames. `None`: it cannot be
/// told.
pub fn member_collecting(s: &mut NlSock, index: u32) -> Option<bool> {
    let mut found = None;
    s.get(libc::RTM_GETLINK, &nl::ifinfomsg(index, 0, 0), |m| {
        let info = Attrs::after(m.body, 16).find(|a| a.0 == IFLA_LINKINFO).map_or(&[][..], |a| a.1);
        let data = Attrs::new(info).find(|a| a.0 == IFLA_INFO_SLAVE_DATA).map_or(&[][..], |a| a.1);
        found = Attrs::new(data).find(|a| a.0 == IFLA_BOND_SLAVE_AD_PARTNER_OPER_PORT_STATE).map(|a| nl::rd16(a.1, 0) & READY == READY);
    }).ok()?;
    found
}

/// `key`: change the key as well, for which the bond has to be down.
pub fn set_bond(s: &mut NlSock, index: u32, b: &Bond, key: bool) -> R {
    set(s, index, |m| {
        m.nest(IFLA_LINKINFO, |m| {
            m.str(IFLA_INFO_KIND, "bond");
            m.nest(IFLA_INFO_DATA, |m| {
                m.attr(IFLA_BOND_AD_ACTOR_SYS_PRIO, &b.priority.to_ne_bytes());
                m.attr(IFLA_BOND_AD_ACTOR_SYSTEM, &b.system.unwrap_or_default());
                if key {
                    m.attr(IFLA_BOND_AD_USER_PORT_KEY, &b.key.to_ne_bytes());
                }
            });
        })
    })
}

pub fn set_port_learning(s: &mut NlSock, index: u32, learning: bool, suppress: bool) -> R {
    let mut b = nl::ifinfomsg(index, 0, 0);
    b[0] = libc::AF_BRIDGE as u8;
    s.request(libc::RTM_SETLINK, 0, &b, |m| {
        m.nest(IFLA_PROTINFO | nl::NLA_F_NESTED, |m| {
            m.attr(IFLA_BRPORT_LEARNING, &[learning as u8]);
            m.attr(IFLA_BRPORT_NEIGH_SUPPRESS, &[suppress as u8]);
        })
    })
}

/// While a bridge port has no carrier, send its frames through a tunnel device to a group
/// of next hops. (0, 0): no longer.
pub fn set_backup(s: &mut NlSock, index: u32, tunnel: u32, group: u32) -> R {
    let mut b = nl::ifinfomsg(index, 0, 0);
    b[0] = libc::AF_BRIDGE as u8;
    s.request(libc::RTM_SETLINK, 0, &b, |m| {
        m.nest(IFLA_PROTINFO | nl::NLA_F_NESTED, |m| {
            m.u32(IFLA_BRPORT_BACKUP_PORT, tunnel);
            m.u32(IFLA_BRPORT_BACKUP_NHID, group);
        })
    })
}

const FRA_DST: u16 = 1;
const FRA_SRC: u16 = 2;
const FRA_IIFNAME: u16 = 3;
const FRA_PRIORITY: u16 = 6;
const FRA_FWMARK: u16 = 10;
const FRA_TABLE: u16 = 15;
const FRA_FWMASK: u16 = 16;
const FRA_PROTOCOL: u16 = 21;
const FRA_IP_PROTO: u16 = 22;
const FRA_SPORT_RANGE: u16 = 23;
const FRA_DPORT_RANGE: u16 = 24;
const FRA_DSCP: u16 = 25;

/// Add or delete a policy routing rule.
pub fn rule(s: &mut NlSock, add: bool, r: &Rule) -> R {
    let ports = r.proto != 0 || r.sport.is_some() || r.dport.is_some();
    if !add || !ports && r.dscp.is_none() {
        return put_rule(s, add, r, true);
    }
    // Kernels ignore what they do not know without a word, and the rule would catch all
    // packets. So try it first for an interface that cannot exist.
    let trial = Rule { iif: "frr/probe".into(), ..r.clone() };
    put_rule(s, true, &trial, true)?;
    let known = dump_rules(s).contains(&trial);
    put_rule(s, false, &trial, true)?;
    if known {
        return put_rule(s, true, r, true);
    }
    let Some(d) = r.dscp.filter(|_| !ports) else {
        let text = if r.dscp.is_none() { "protocols and ports (Linux 4.17 can)" } else { "all of this" };
        return Err(NlError { errno: libc::EOPNOTSUPP, text: format!("this kernel cannot match {text}") });
    };
    // Before 6.14 they only know the old type of service field, for IPv4 without its upper bits.
    if d >= 8 && !r.v6 {
        return Err(NlError { errno: libc::EOPNOTSUPP, text: "this kernel cannot match a DSCP above 7 (Linux 6.14 can)".into() });
    }
    put_rule(s, true, r, false)
}

fn put_rule(s: &mut NlSock, add: bool, r: &Rule, new_dscp: bool) -> R {
    let len = |p: &Option<Prefix>| p.map_or(0, |p| p.len());
    let tos = r.dscp.filter(|_| !new_dscp).map_or(0, |d| d << 2);
    let t = if r.table < 256 { r.table as u8 } else { libc::RT_TABLE_COMPAT };
    // struct fib_rule_hdr, with action FR_ACT_TO_TBL
    let b = [nl::af(r.v6), len(&r.dst), len(&r.src), tos, t, 0, 0, 1, 0, 0, 0, 0];
    let (ty, flags) = if add { (libc::RTM_NEWRULE, nl::NLM_F_CREATE | nl::NLM_F_EXCL) } else { (libc::RTM_DELRULE, 0) };
    s.request(ty, flags, &b, |m| {
        m.u32(FRA_PRIORITY, r.priority);
        m.u32(FRA_TABLE, r.table);
        m.attr(FRA_PROTOCOL, &[crate::rib::RTPROT_ZEBRA]);
        for (t, p) in [(FRA_DST, r.dst), (FRA_SRC, r.src)] {
            if let Some(p) = p.filter(|p| !p.is_default()) {
                m.ip(t, p.addr());
            }
        }
        if !r.iif.is_empty() {
            m.str(FRA_IIFNAME, &r.iif);
        }
        if r.proto != 0 {
            m.attr(FRA_IP_PROTO, &[r.proto]);
        }
        for (t, p) in [(FRA_SPORT_RANGE, r.sport), (FRA_DPORT_RANGE, r.dport)] {
            if let Some((a, b)) = p {
                m.attr(t, &[a.to_ne_bytes(), b.to_ne_bytes()].concat());
            }
        }
        if let Some((v, mask)) = r.mark {
            m.u32(FRA_FWMARK, v);
            m.u32(FRA_FWMASK, mask);
        }
        if let (Some(d), true) = (r.dscp, new_dscp) {
            m.attr(FRA_DSCP, &[d]);
        }
    })
}

/// All policy routing rules of ours.
pub fn dump_rules(s: &mut NlSock) -> Vec<Rule> {
    let mut v = vec![];
    for f in [libc::AF_INET, libc::AF_INET6] {
        let _ = s.dump(libc::RTM_GETRULE, &[f as u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], |_| {}, |m| v.extend(parse_rule(m.body)));
    }
    v
}

/// A rule of ours.
pub fn parse_rule(b: &[u8]) -> Option<Rule> {
    if b.len() < 12 {
        return None;
    }
    let mut r = Rule { v6: b[0] == libc::AF_INET6 as u8, table: b[4] as u32, dscp: (b[3] != 0).then_some(b[3] >> 2), ..Default::default() };
    let (mut proto, mut mark, mut mask) = (None, None, u32::MAX);
    let range = |d: &[u8]| Some((nl::rd16(d, 0), nl::rd16(d, 2)));
    for (t, d) in Attrs::after(b, 12) {
        match t {
            FRA_DST => r.dst = Some(Prefix::new(nl::get_ip(d)?, b[1])),
            FRA_SRC => r.src = Some(Prefix::new(nl::get_ip(d)?, b[2])),
            FRA_IIFNAME => r.iif = nl::get_str(d),
            FRA_PRIORITY => r.priority = nl::rd32(d, 0),
            FRA_FWMARK => mark = Some(nl::rd32(d, 0)),
            FRA_FWMASK => mask = nl::rd32(d, 0),
            FRA_TABLE => r.table = nl::rd32(d, 0),
            FRA_PROTOCOL => proto = d.first().copied(),
            FRA_IP_PROTO => r.proto = *d.first()?,
            FRA_SPORT_RANGE => r.sport = range(d),
            FRA_DPORT_RANGE => r.dport = range(d),
            FRA_DSCP => r.dscp = d.first().copied(),
            _ => {}
        }
    }
    r.mark = mark.filter(|m| *m != 0).map(|m| (m, mask));
    // Before Linux 4.17 they do not say whose they are. The priorities are FRR's.
    let looks_so = || r.priority == 200 && r.mark.is_some() || (301..=1000).contains(&r.priority) && !r.iif.is_empty();
    proto.map_or_else(looks_so, |p| p == crate::rib::RTPROT_ZEBRA).then_some(r)
}

/// Label and protocol of an MPLS route.
pub fn parse_label_route(b: &[u8]) -> Option<(u32, u8)> {
    if b.len() < 12 || b[0] != nl::AF_MPLS {
        return None;
    }
    let l = Attrs::after(b, 12).find(|a| a.0 == libc::RTA_DST)?.1;
    Some((u32::from_be_bytes(l.try_into().ok()?) >> 12, b[5]))
}

/// A next hop object in the kernel.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct KNexthop {
    pub id: u32,
    pub proto: u8,
    /// (id, weight)
    pub group: Vec<(u32, u8)>,
    pub nh: NextHop,
}

pub fn parse_nexthop(b: &[u8]) -> Option<KNexthop> {
    if b.len() < 8 {
        return None;
    }
    let mut k = KNexthop { id: 0, proto: b[2], group: vec![], nh: NextHop::interface(0) };
    for (t, d) in Attrs::after(b, 8) {
        match t {
            nl::NHA_ID => k.id = nl::rd32(d, 0),
            nl::NHA_GROUP => k.group = d.chunks_exact(8).map(|c| (nl::rd32(c, 0), c[4].saturating_add(1))).collect(),
            nl::NHA_OIF => k.nh.ifindex = nl::rd32(d, 0),
            nl::NHA_GATEWAY => k.nh.gateway = nl::get_ip(d),
            nl::NHA_BLACKHOLE => k.nh.blackhole = true,
            _ => {}
        }
    }
    Some(k)
}

/// Link speed in Mbit/s, from the driver.
pub fn speed(name: &str) -> Option<u32> {
    let s = socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::DGRAM, None).ok()?;
    sys::link_speed(&s, name)
}

// ---- requests ----

type R = Result<(), NlError>;

fn create(s: &mut NlSock, name: &str, link: u32, kind: &str, data: impl FnOnce(&mut MsgBuf)) -> R {
    let flags = nl::NLM_F_CREATE | nl::NLM_F_EXCL;
    s.request(libc::RTM_NEWLINK, flags, &nl::ifinfomsg(0, 0, 0), |m| {
        m.str(IFLA_IFNAME, name);
        if link != 0 {
            m.u32(IFLA_LINK, link);
        }
        m.nest(IFLA_LINKINFO, |m| {
            m.str(IFLA_INFO_KIND, kind);
            m.nest(IFLA_INFO_DATA, data);
        });
    })
}

pub fn up_by_name(s: &mut NlSock, name: &str) -> R {
    let up = libc::IFF_UP as u32;
    s.request(libc::RTM_NEWLINK, 0, &nl::ifinfomsg(0, up, up), |m| m.str(IFLA_IFNAME, name))
}

/// The interface is down at first. `parent`: ifindex of [`Kind::parent`].
pub fn create_link(s: &mut NlSock, name: &str, k: &Kind, parent: u32) -> R {
    match k {
        Kind::Dummy => create(s, name, 0, "dummy", |_| {}),
        Kind::Bridge => create(s, name, 0, "bridge", |_| {}),
        Kind::Bond { mode } => create(s, name, 0, "bond", |m| {
            m.attr(1, &[*mode]);
            // Without this a bond does not notice that a member has lost its link.
            m.u32(3, 100); // IFLA_BOND_MIIMON
        }),
        Kind::Vlan { id, .. } => create(s, name, parent, "vlan", |m| m.attr(1, &id.to_ne_bytes())),
        Kind::Macvlan { .. } => create(s, name, parent, "macvlan", |m| m.u32(1, 4)), // bridge mode
        Kind::Vxlan { vni, local, port } => create(s, name, 0, "vxlan", |m| {
            m.u32(1, *vni);
            if let Some(l) = local {
                m.ip(if l.is_ipv4() { IFLA_VXLAN_LOCAL } else { IFLA_VXLAN_LOCAL6 }, *l);
            }
            m.attr(IFLA_VXLAN_PORT, &port.to_be_bytes());
        }),
        Kind::Veth { peer } => create(s, name, 0, "veth", |m| {
            m.nest(1, |m| {
                m.buf.extend_from_slice(&nl::ifinfomsg(0, 0, 0));
                m.str(IFLA_IFNAME, peer);
            })
        })
        .and_then(|_| up_by_name(s, peer)),
    }
}

pub fn create_vrf(s: &mut NlSock, name: &str, table: u32) -> R {
    create(s, name, 0, "vrf", |m| m.u32(1, table))?;
    up_by_name(s, name)?;
    // Without this, a lookup that finds nothing in the VRF goes on to the main table.
    for v6 in [false, true] {
        let b = nl::rtmsg(v6, 0, table, crate::rib::RTPROT_ZEBRA, 0, libc::RTN_UNREACHABLE, 0);
        let r = s.request(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
            m.u32(libc::RTA_TABLE, table);
            m.u32(libc::RTA_PRIORITY, VRF_UNREACHABLE_METRIC);
        });
        if let Err(e) = r {
            crate::log!("VRF {name}: adding the unreachable default route: {e}");
        }
    }
    Ok(())
}

pub fn is_vrf_guard(r: &KRoute) -> bool {
    r.metric == VRF_UNREACHABLE_METRIC && r.prefix.is_default()
}

pub fn delete_link(s: &mut NlSock, index: u32) -> R {
    s.request(libc::RTM_DELLINK, 0, &nl::ifinfomsg(index, 0, 0), |_| {})
}

fn set(s: &mut NlSock, index: u32, f: impl FnOnce(&mut MsgBuf)) -> R {
    s.request(libc::RTM_NEWLINK, 0, &nl::ifinfomsg(index, 0, 0), f)
}
pub fn set_up(s: &mut NlSock, index: u32, up: bool) -> R {
    set_flag(s, index, libc::IFF_UP as u32, up)
}
pub fn set_flag(s: &mut NlSock, index: u32, f: u32, on: bool) -> R {
    s.request(libc::RTM_NEWLINK, 0, &nl::ifinfomsg(index, if on { f } else { 0 }, f), |_| {})
}
pub fn set_mtu(s: &mut NlSock, index: u32, mtu: u32) -> R {
    set(s, index, |m| m.u32(IFLA_MTU, mtu))
}
pub fn set_mac(s: &mut NlSock, index: u32, mac: &[u8]) -> R {
    set(s, index, |m| m.attr(IFLA_ADDRESS, mac))
}
pub fn set_master(s: &mut NlSock, index: u32, master: u32) -> R {
    set(s, index, |m| m.u32(IFLA_MASTER, master))
}
/// Reason bit 0 is ours; the interface stays down while any reason is left.
/// `bit`: which of the reasons is ours.
pub fn set_protodown(s: &mut NlSock, index: u32, down: bool, bit: u8) -> R {
    let on = [down as u8];
    if down {
        set(s, index, |m| m.attr(IFLA_PROTO_DOWN, &on))?;
    }
    // Before Linux 4.1 the kernel ignores it.
    let mut known = false;
    s.dump(libc::RTM_GETLINK, &nl::ifinfomsg(0, 0, 0), |_| {}, |m| {
        known |= nl::rd32(m.body, 4) == index && Attrs::after(m.body, 16).any(|a| a.0 == IFLA_PROTO_DOWN);
    })?;
    if !known {
        return Err(std::io::Error::from_raw_os_error(libc::EOPNOTSUPP).into());
    }
    let reason = set(s, index, |m| {
        m.nest(IFLA_PROTO_DOWN_REASON, |m| {
            m.u32(1, 1 << bit);
            m.u32(2, (down as u32) << bit);
        })
    });
    if down { reason } else { set(s, index, |m| m.attr(IFLA_PROTO_DOWN, &on)) }
}
pub fn set_alias(s: &mut NlSock, index: u32, alias: &str) -> R {
    // An empty string removes it.
    set(s, index, |m| m.attr(IFLA_IFALIAS, alias.as_bytes()))
}

pub fn add_addr(s: &mut NlSock, index: u32, c: Cidr, o: &AddrOptions) -> R {
    let b = nl::ifaddrmsg(c.addr.is_ipv6(), c.len, index);
    s.request(libc::RTM_NEWADDR, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
        m.ip(libc::IFA_LOCAL, c.addr);
        m.ip(libc::IFA_ADDRESS, o.peer.map_or(c.addr, IpAddr::V4));
        if let Some(l) = &o.label {
            m.attr(libc::IFA_LABEL, &[l.as_bytes(), &[0]].concat());
        }
        if let (IpAddr::V4(a), true, None) = (c.addr, c.len < 31, o.peer) {
            m.ip(libc::IFA_BROADCAST, IpAddr::V4((u32::from(a) | u32::MAX >> c.len).into()));
        }
    })
}
/// Give an interface back an address that it has lost.
pub fn restore_addr(s: &mut NlSock, index: u32, a: &Addr) -> R {
    let flags = a.flags & (IFA_F_NODAD | IFA_F_NOPREFIXROUTE);
    let mut b = nl::ifaddrmsg(a.cidr.addr.is_ipv6(), a.cidr.len, index);
    b[2] = flags as u8;
    s.request(libc::RTM_NEWADDR, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
        m.ip(libc::IFA_LOCAL, a.cidr.addr);
        m.ip(libc::IFA_ADDRESS, a.peer.unwrap_or(a.cidr.addr));
        m.u32(libc::IFA_FLAGS as u16, flags);
    })
}
pub fn del_addr(s: &mut NlSock, index: u32, c: Cidr) -> R {
    let b = nl::ifaddrmsg(c.addr.is_ipv6(), c.len, index);
    s.request(libc::RTM_DELADDR, 0, &b, |m| m.ip(libc::IFA_LOCAL, c.addr))
}

pub fn dump_links(s: &mut NlSock) -> std::io::Result<BTreeMap<u32, Link>> {
    let mut v = BTreeMap::new();
    // A change during the dump is also announced, so an inconsistent dump is fine.
    s.dump(libc::RTM_GETLINK, &nl::ifinfomsg(0, 0, 0), |_| {}, |m| {
        if let Some(l) = parse_link(m.body) {
            v.insert(l.index, l);
        }
    })?;
    Ok(v)
}
pub fn dump_addrs(s: &mut NlSock) -> std::io::Result<BTreeMap<u32, Vec<Addr>>> {
    let mut v: BTreeMap<u32, Vec<Addr>> = BTreeMap::new();
    s.dump(libc::RTM_GETADDR, &nl::ifaddrmsg(false, 0, 0).map(|_| 0), |_| {}, |m| {
        if let Some((i, a)) = parse_addr(m.body) {
            v.entry(i).or_default().push(a);
        }
    })?;
    Ok(v)
}
/// Does the kernel have resilient next hop groups? If so, their buckets can be listed.
pub fn has_resilient_groups(s: &mut NlSock) -> bool {
    s.dump(nl::RTM_GETNEXTHOPBUCKET, &nl::nhmsg(0, 0, 0), |_| {}, |_| {}).is_ok()
}

pub fn dump_nexthops(s: &mut NlSock) -> std::io::Result<Vec<KNexthop>> {
    let mut v = vec![];
    s.dump(nl::RTM_GETNEXTHOP, &nl::nhmsg(0, 0, 0), |_| {}, |m| v.extend(parse_nexthop(m.body)))?;
    Ok(v)
}
/// `proto` 0: all.
pub fn dump_routes(s: &mut NlSock, proto: u8, mut each: impl FnMut(KRoute)) -> std::io::Result<bool> {
    let mut ok = true;
    for v6 in [false, true] {
        let b = nl::rtmsg(v6, 0, 0, proto, 0, 0, 0);
        ok &= s.dump(libc::RTM_GETROUTE, &b, |_| {}, |m| {
            if m.ty == libc::RTM_NEWROUTE {
                // Without IPv6 the kernel gives IPv4 routes once more.
                parse_route(m.body).filter(|r| r.prefix.is_ipv6() == v6).into_iter().for_each(&mut each);
            }
        })?;
    }
    Ok(ok)
}

#[cfg(test)]
mod tests {
    #[test]
    fn what_partners_say() {
        let member = |actor: u16, partner: u16| format!("Slave Interface: e1\nMII Status: up\ndetails actor lacp pdu:\n    port key: 9\n    port state: {actor}\ndetails partner lacp pdu:\n    system priority: 65535\n    port state: {partner}\n\n");
        let bond = format!("Ethernet Channel Bonding Driver: v3.7.1\n\n{}{}", member(61, 61), member(61, 5));
        assert_eq!(super::collecting(&bond), [true, false]);
        assert!(super::collecting("").is_empty());
    }
}
