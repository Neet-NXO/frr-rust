//! The configuration, in the style of frr.conf.

use crate::net::{Cidr, Kind, BOND_MODES};
use rib_api::{Encap, Esi, Labels, Mac, Prefix, Proto, Segments};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfConf {
    /// Create the interface if it does not exist.
    pub kind: Option<Kind>,
    /// `None`: leave alone. The same goes for the other options.
    pub up: Option<bool>,
    pub mtu: Option<u32>,
    pub mac: Option<[u8; 6]>,
    pub descr: Option<String>,
    /// VRF, bridge or bond.
    pub master: Option<String>,
    pub addrs: BTreeSet<Cidr>,
    pub addr_options: BTreeMap<Cidr, AddrOptions>,
    /// In Mbit/s, told to the protocols instead of what the driver says.
    pub bandwidth: Option<u32>,
    pub multicast: Option<bool>,
    /// Accept labeled packets.
    pub mpls: Option<bool>,
    /// EVPN multihoming: the segment, either complete or as a number that
    /// goes with the system MAC address.
    pub es_id: Option<EsId>,
    pub es_sys_mac: Option<Mac>,
    pub df_pref: Option<u16>,
    /// Leads to the other VTEPs.
    pub uplink: bool,
    /// Treat the segment as if there was none.
    pub es_bypass: bool,
    pub nd: RaConf,
    /// Policy routing map for packets that arrive here.
    pub pbr_policy: Option<String>,
}

/// What goes with an IPv4 address.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AddrOptions {
    /// Other end of the link; the prefix length belongs to it.
    pub peer: Option<Ipv4Addr>,
    pub label: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Preference {
    High,
    Medium,
    Low,
}

/// A prefix in router advertisements; lifetimes in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RaPrefix {
    pub valid: u32,
    pub preferred: u32,
    pub off_link: bool,
    pub no_autoconfig: bool,
    pub router_address: bool,
}

impl Default for RaPrefix {
    fn default() -> RaPrefix {
        RaPrefix { valid: 2_592_000, preferred: 604_800, off_link: false, no_autoconfig: false, router_address: false }
    }
}

/// `ipv6 nd ...`: router advertisements.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RaConf {
    /// `None`: only if a protocol needs them.
    pub suppress: Option<bool>,
    /// In milliseconds.
    pub interval: Option<u32>,
    pub lifetime: Option<u16>,
    pub reachable: u32,
    pub retransmit: u32,
    pub hop_limit: Option<u8>,
    pub managed: bool,
    pub other: bool,
    pub home_agent: bool,
    pub home_agent_preference: u16,
    pub home_agent_lifetime: Option<u16>,
    pub interval_option: bool,
    pub no_fast: bool,
    pub preference: Option<Preference>,
    pub mtu: Option<u16>,
    pub prefixes: BTreeMap<Prefix, RaPrefix>,
    pub rdnss: Vec<(Ipv6Addr, Option<u32>)>,
    pub dnssl: Vec<(String, Option<u32>)>,
    pub nat64: BTreeMap<Prefix, Option<u16>>,
}

fn seconds(s: &str) -> Result<u32, String> {
    if s == "infinite" { Ok(u32::MAX) } else { s.parse().map_err(|_| format!("invalid time '{s}'")) }
}

fn fmt_seconds(s: u32) -> String {
    if s == u32::MAX { "infinite".into() } else { s.to_string() }
}

impl RaConf {
    /// The words after `ipv6 nd`. `None`: no such command.
    pub fn configure(&mut self, on: bool, w: &[&str]) -> Option<Result<(), String>> {
        fn set<T: std::str::FromStr + PartialOrd>(to: &mut Option<T>, on: bool, v: Option<&&str>, min: T, max: T) -> Result<(), String> {
            *to = match v {
                _ if !on => None,
                Some(v) => Some(v.parse().ok().filter(|v| (min..=max).contains(v)).ok_or(format!("invalid value '{v}'"))?),
                None => return Err("value missing".into()),
            };
            Ok(())
        }
        let v = w.get(1);
        let mut number = None;
        Some(match *w.first()? {
            "suppress-ra" => {
                self.suppress = Some(on);
                Ok(())
            }
            "ra-interval" if v == Some(&"msec") => set(&mut self.interval, on, w.get(2), 70, 1_800_000),
            "ra-interval" => set(&mut number, on, v, 1, 1800).map(|_| self.interval = number.map(|s: u32| s * 1000)),
            "ra-lifetime" => set(&mut self.lifetime, on, v, 0, 9000),
            "ra-hop-limit" => set(&mut self.hop_limit, on, v, 0, 255),
            "ra-retrans-interval" => set(&mut number, on, v, 0, u32::MAX).map(|_| self.retransmit = number.unwrap_or(0)),
            "reachable-time" => set(&mut number, on, v, 1, 3_600_000).map(|_| self.reachable = number.unwrap_or(0)),
            "home-agent-preference" => set(&mut number, on, v, 0, 65535).map(|_| self.home_agent_preference = number.unwrap_or(0) as u16),
            "home-agent-lifetime" => set(&mut self.home_agent_lifetime, on, v, 1, 65520),
            "mtu" => set(&mut self.mtu, on, v, 1, u16::MAX),
            flag @ ("managed-config-flag" | "other-config-flag" | "home-agent-config-flag" | "adv-interval-option" | "ra-fast-retrans") => {
                match flag {
                    "managed-config-flag" => self.managed = on,
                    "other-config-flag" => self.other = on,
                    "home-agent-config-flag" => self.home_agent = on,
                    "adv-interval-option" => self.interval_option = on,
                    _ => self.no_fast = !on,
                }
                Ok(())
            }
            "router-preference" => {
                self.preference = match v {
                    _ if !on => None,
                    Some(&"high") => Some(Preference::High),
                    Some(&"medium") => Some(Preference::Medium),
                    Some(&"low") => Some(Preference::Low),
                    _ => return Some(Err("expected: high, medium or low".into())),
                };
                Ok(())
            }
            "prefix" | "rdnss" | "dnssl" | "nat64" => self.list(on, w[0], w.get(1..).unwrap_or(&[])),
            _ => return None,
        })
    }

    fn list(&mut self, on: bool, what: &str, w: &[&str]) -> Result<(), String> {
        let first = *w.first().ok_or("value missing")?;
        let v6 = |s: &str| s.parse::<Prefix>().and_then(|p| if p.is_ipv6() { Ok(p) } else { Err(format!("{p} is not an IPv6 prefix")) });
        match what {
            "prefix" => {
                let p = v6(first)?;
                self.prefixes.remove(&p);
                if on {
                    let mut r = RaPrefix::default();
                    let mut rest = &w[1..];
                    if let [a, b, more @ ..] = rest {
                        if let (Ok(v), Ok(q)) = (seconds(a), seconds(b)) {
                            (r.valid, r.preferred, rest) = (v, q, more);
                        }
                    }
                    for x in rest {
                        match *x {
                            "off-link" => r.off_link = true,
                            "no-autoconfig" => r.no_autoconfig = true,
                            "router-address" => r.router_address = true,
                            _ => return Err(format!("unknown word '{x}'")),
                        }
                    }
                    self.prefixes.insert(p, r);
                }
            }
            "rdnss" => {
                let a: Ipv6Addr = first.parse().map_err(|_| format!("invalid address '{first}'"))?;
                self.rdnss.retain(|r| r.0 != a);
                if on {
                    self.rdnss.push((a, w.get(1).map(|s| seconds(s)).transpose()?));
                }
            }
            "dnssl" => {
                let good = |l: &str| (1..=63).contains(&l.len()) && l.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-');
                if first.len() > 253 || !first.trim_end_matches('.').split('.').all(good) {
                    return Err(format!("invalid domain '{first}'"));
                }
                self.dnssl.retain(|r| r.0 != first);
                if on {
                    self.dnssl.push((first.into(), w.get(1).map(|s| seconds(s)).transpose()?));
                }
            }
            _ => {
                let p = v6(first)?;
                if ![96, 64, 56, 48, 40, 32].contains(&p.len()) {
                    return Err("the length must be 32, 40, 48, 56, 64 or 96".into());
                }
                let life = match &w[1..] {
                    [] | ["lifetime", "auto"] => None,
                    ["lifetime", l] | [l] => Some(l.parse().map_err(|_| "invalid lifetime")?),
                    _ => return Err("too many words".into()),
                };
                self.nat64.remove(&p);
                if on {
                    self.nat64.insert(p, life);
                }
            }
        }
        Ok(())
    }

    fn render(&self, s: &mut String) {
        let mut line = |t: String| {
            let _ = writeln!(s, " {t}");
        };
        if let Some(b) = self.suppress {
            line(format!("{}ipv6 nd suppress-ra", if b { "" } else { "no " }));
        }
        let nd = |t: &str, v: String| format!("ipv6 nd {t} {v}");
        match self.interval {
            Some(i) if i % 1000 == 0 => line(nd("ra-interval", (i / 1000).to_string())),
            Some(i) => line(nd("ra-interval msec", i.to_string())),
            None => {}
        }
        let numbers = [
            ("ra-lifetime", self.lifetime.map(|v| v as u32)), ("ra-hop-limit", self.hop_limit.map(|v| v as u32)),
            ("ra-retrans-interval", Some(self.retransmit).filter(|v| *v != 0)), ("reachable-time", Some(self.reachable).filter(|v| *v != 0)),
            ("home-agent-preference", Some(self.home_agent_preference as u32).filter(|v| *v != 0)),
            ("home-agent-lifetime", self.home_agent_lifetime.map(|v| v as u32)), ("mtu", self.mtu.map(|v| v as u32)),
        ];
        for (t, v) in numbers {
            if let Some(v) = v {
                line(nd(t, v.to_string()));
            }
        }
        let flags = [
            (self.managed, "managed-config-flag"), (self.other, "other-config-flag"),
            (self.home_agent, "home-agent-config-flag"), (self.interval_option, "adv-interval-option"),
        ];
        for (_, t) in flags.iter().filter(|f| f.0) {
            line(format!("ipv6 nd {t}"));
        }
        if self.no_fast {
            line("no ipv6 nd ra-fast-retrans".into());
        }
        if let Some(p) = self.preference {
            line(nd("router-preference", format!("{p:?}").to_lowercase()));
        }
        for (p, r) in &self.prefixes {
            let mut t = p.to_string();
            if (r.valid, r.preferred) != (2_592_000, 604_800) {
                t += &format!(" {} {}", fmt_seconds(r.valid), fmt_seconds(r.preferred));
            }
            for (on, w) in [(r.off_link, " off-link"), (r.no_autoconfig, " no-autoconfig"), (r.router_address, " router-address")] {
                t += if on { w } else { "" };
            }
            line(nd("prefix", t));
        }
        let life = |l: &Option<u32>| l.map_or(String::new(), |l| format!(" {}", fmt_seconds(l)));
        self.rdnss.iter().for_each(|(a, l)| line(nd("rdnss", format!("{a}{}", life(l)))));
        self.dnssl.iter().for_each(|(d, l)| line(nd("dnssl", format!("{d}{}", life(l)))));
        for (p, l) in &self.nat64 {
            line(nd("nat64", format!("{p}{}", l.map_or(String::new(), |l| format!(" lifetime {l}")))));
        }
    }
}

/// Settings for EVPN multihoming, times in seconds.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Multihoming {
    /// How long a host stays that no other router of the segment announces any more.
    pub mac_hold: u32,
    pub neigh_hold: u32,
    /// How long segments stay down after the start, and after all uplinks were down.
    pub startup_delay: u32,
    /// Do not let the kernel switch to the other routers when a port fails.
    pub redirect_off: bool,
}

impl Default for Multihoming {
    fn default() -> Self {
        Multihoming { mac_hold: 1080, neigh_hold: 1080, startup_delay: 180, redirect_off: false }
    }
}

impl Multihoming {
    fn render(&self, s: &mut String) {
        let d = Multihoming::default();
        let times = [("mac-holdtime", self.mac_hold, d.mac_hold), ("neigh-holdtime", self.neigh_hold, d.neigh_hold), ("startup-delay", self.startup_delay, d.startup_delay)];
        for (what, v, _) in times.iter().filter(|t| t.1 != t.2) {
            let _ = writeln!(s, "evpn mh {what} {v}");
        }
        if self.redirect_off {
            s.push_str("evpn mh redirect-off\n");
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EsId {
    Esi(Esi),
    Local(u32),
}

impl IfConf {
    pub fn esi(&self) -> Option<Esi> {
        match (self.es_id?, self.es_sys_mac) {
            (EsId::Esi(e), _) => Some(e),
            (EsId::Local(n), Some(m)) => {
                // Type 3: system MAC address and local discriminator.
                let n = n.to_be_bytes();
                Some([3, m[0], m[1], m[2], m[3], m[4], m[5], n[1], n[2], n[3]])
            }
            _ => None,
        }
    }
    /// Kernel switches of the interface: description, path under /proc/sys, state.
    pub fn switches(&self, name: &str) -> Vec<(&'static str, String, bool)> {
        self.mpls.iter().map(|on| ("set MPLS input", format!("net/mpls/conf/{name}/input"), *on)).collect()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticRoute {
    pub vrf: String,
    pub prefix: Prefix,
    /// Only for packets with a source address in here.
    pub from: Option<Prefix>,
    pub gateway: Option<IpAddr>,
    pub ifname: Option<String>,
    pub blackhole: bool,
    pub distance: u8,
    pub tag: u32,
    /// Resolve the gateway in this VRF.
    pub nexthop_vrf: Option<String>,
    pub encap: Encap,
    /// Segment routing policy to use.
    pub color: u32,
    pub onlink: bool,
    /// With `blackhole`: tell the sender.
    pub reject: bool,
    pub metric: u32,
    /// Put it in this table instead of that of the VRF.
    pub table: Option<u32>,
    /// 0: as all others.
    pub weight: u16,
    /// Use the route only while BFD reaches the gateway.
    pub bfd: Option<StaticBfd>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StaticBfd {
    pub multihop: bool,
    pub source: Option<IpAddr>,
    pub profile: Option<String>,
}

/// `ip import-table`
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Import {
    pub distance: u8,
    pub map: Option<String>,
}

/// What can be followed in the log.
pub const DEBUG: &[&str] = &["events", "kernel", "rib", "nht", "pbr", "static"];

/// Family (true: IPv6) after the name of the VRF.
type ByVrf<T> = BTreeMap<(String, bool), T>;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// Name to table.
    pub vrfs: BTreeMap<String, u32>,
    pub ifs: BTreeMap<String, IfConf>,
    pub statics: Vec<StaticRoute>,
    pub forward4: Option<bool>,
    pub forward6: Option<bool>,
    /// Where a default route does not serve to reach next hops.
    pub no_default: BTreeSet<(String, bool)>,
    /// Where they do although `frr defaults datacenter` says no.
    pub via_default: BTreeSet<(String, bool)>,
    /// `frr defaults datacenter`. The host keeps the statement.
    pub datacenter: bool,
    pub router_ids: ByVrf<IpAddr>,
    /// Route maps between protocols and kernel. `None`: any protocol.
    pub proto_maps: ByVrf<BTreeMap<Option<Proto>, String>>,
    /// Route maps for the next hops that protocols follow.
    pub nht_maps: ByVrf<BTreeMap<Option<Proto>, String>>,
    /// Routes of other programs in these tables count for the default VRF, by family, table,
    /// and whether they are for multicast only.
    pub imports: BTreeMap<(bool, u32, bool), Import>,
    /// Let others replace our routes in the kernel.
    pub external_updates: bool,
    pub protodown_bit: Option<u8>,
    pub debug: BTreeSet<String>,
    /// Static label switched paths: outgoing by incoming label and gateway.
    pub lsps: BTreeMap<(u32, IpAddr), u32>,
    pub label_block: Option<(u32, u32)>,
    /// Where to export the forwarding table to.
    pub fpm: Option<std::net::SocketAddr>,
    /// VNI by VRF, for routing between EVPN subnets.
    pub l3vnis: BTreeMap<String, u32>,
    /// VRFs whose VNI is not for routes to hosts.
    pub prefixes_only: BTreeSet<String>,
    pub multihoming: Multihoming,
    /// `no evpn accept-bgp-seq`
    pub keep_newer_macs: bool,
    pub locators: BTreeMap<String, LocatorConf>,
    /// Source address of packets with a segment list.
    pub srv6_source: Option<Ipv6Addr>,
    pub sids: BTreeMap<Prefix, StaticSid>,
    /// As written by the user; the segments' addresses decide.
    pub sid_locators: BTreeMap<Prefix, String>,
    /// By name and sequence number.
    pub pbr_maps: BTreeMap<(String, u32), PbrRule>,
    pub nexthop_groups: BTreeMap<String, HopGroup>,
    /// First table for policy routing.
    pub pbr_table: Option<u32>,
    /// Tables for the redirections of Flowspec, first and last.
    pub table_range: Option<(u32, u32)>,
    /// `mpls label bind`
    pub bindings: BTreeMap<Prefix, u32>,
    /// Seconds from a change of a route map to its effect.
    pub map_delay: Option<u16>,
    /// Seconds that next hop groups stay in the kernel without a route.
    pub group_keep: Option<u16>,
    /// `no zebra nexthop kernel enable`: routes in the kernel carry their next hops themselves.
    pub no_objects: bool,
    /// `zebra nexthop proto only`. FRR uses next hop objects only for groups that a protocol
    /// manages then. No protocol does that here.
    pub proto_objects: bool,
    /// What to leave out of the export of the forwarding table.
    pub fpm_without: crate::fpm::Without,
    /// Statements that ask for what is always so here, with the VRF.
    pub always: BTreeSet<(String, &'static str)>,
}

/// `nexthop-group NAME`
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct HopGroup {
    pub hops: Vec<Hop>,
    /// The group whose next hops serve while none of these can be used.
    pub backup: Option<String>,
    pub resilient: Option<crate::rib::Resilient>,
}

/// Statements for what is always so here, whether or not they are given.
pub const ALWAYS: [&str; 2] = ["mpls fec nexthop-resolution", "zebra nexthop resolve-via-backup"];

/// A next hop of policy routing.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hop {
    pub gateway: Option<IpAddr>,
    pub ifname: Option<String>,
    pub vrf: Option<String>,
    pub weight: u8,
    pub encap: Encap,
    pub onlink: bool,
    pub blackhole: bool,
    /// Which of the backup group replace this one. All of them replace all of these.
    pub backup: Option<String>,
}

impl Hop {
    /// `[ADDRESS] [INTERFACE] [nexthop-vrf NAME] [label A/B] [weight N] [onlink]
    /// [backup-idx N,N]`
    pub fn parse(w: &[&str]) -> Result<Hop, String> {
        let mut h = Hop { gateway: None, ifname: None, vrf: None, weight: 1, encap: Encap::None, onlink: false, blackhole: false, backup: None };
        let mut i = 0;
        while i < w.len() {
            let arg = || w.get(i + 1).copied().ok_or(format!("'{}' needs a value", w[i]));
            match w[i] {
                "nexthop-vrf" => h.vrf = Some(check_name(arg()?)?),
                "label" => h.encap = Encap::Mpls(parse_labels(arg()?)?),
                "backup-idx" => {
                    let n = arg()?;
                    if n.split(',').any(|n| n.parse::<u8>().is_err()) {
                        return Err(format!("invalid index '{n}'"));
                    }
                    h.backup = Some(n.into());
                }
                "weight" => h.weight = arg()?.parse().ok().filter(|w| *w != 0).ok_or("invalid weight")?,
                x => {
                    match (x, x.parse::<IpAddr>()) {
                        ("onlink", _) => h.onlink = true,
                        ("blackhole" | "drop", _) if h.gateway.is_none() && h.ifname.is_none() => h.blackhole = true,
                        (_, Ok(a)) if h.gateway.is_none() => h.gateway = Some(a),
                        _ if h.ifname.is_none() => h.ifname = Some(check_name(x)?),
                        _ => return Err(format!("unknown word '{x}'")),
                    }
                    i += 1;
                    continue;
                }
            }
            i += 2;
        }
        if h.gateway.is_none() && h.ifname.is_none() && !h.blackhole {
            return Err("gateway or interface missing".into());
        }
        Ok(h)
    }
}

impl std::fmt::Display for Hop {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut v: Vec<String> = vec![];
        v.extend(self.blackhole.then(|| "blackhole".into()));
        v.extend(self.gateway.map(|g| g.to_string()));
        v.extend(self.ifname.clone());
        v.extend(self.vrf.as_ref().map(|n| format!("nexthop-vrf {n}")));
        if let Encap::Mpls(l) = &self.encap {
            v.push(format!("label {}", crate::rib::fmt_labels(l)));
        }
        v.extend((self.weight != 1).then(|| format!("weight {}", self.weight)));
        v.extend(self.onlink.then(|| "onlink".into()));
        v.extend(self.backup.as_ref().map(|n| format!("backup-idx {n}")));
        f.write_str(&v.join(" "))
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PbrSet {
    Nexthop(Hop),
    Group(String),
    Vrf(String),
    /// Route as usual, in the VRF of the interface.
    Unchanged,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct PbrRule {
    pub src: Option<Prefix>,
    pub dst: Option<Prefix>,
    pub proto: Option<u8>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub dscp: Option<u8>,
    pub mark: Option<u32>,
    pub ecn: Option<u8>,
    pub set: Option<PbrSet>,
    pub rewrite: Rewrite,
}

/// What a policy routing rule changes in the packets.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Rewrite {
    pub src: Option<IpAddr>,
    pub dst: Option<IpAddr>,
    pub sport: Option<u16>,
    pub dport: Option<u16>,
    pub dscp: Option<u8>,
    pub ecn: Option<u8>,
}

impl PbrRule {
    pub fn render(&self) -> String {
        let mut s = String::new();
        let mut line = |what: &str, v: Option<String>| {
            if let Some(v) = v {
                let _ = writeln!(s, " {what} {v}");
            }
        };
        line("match src-ip", self.src.map(|p| p.to_string()));
        line("match dst-ip", self.dst.map(|p| p.to_string()));
        line("match ip-protocol", self.proto.map(|p| p.to_string()));
        line("match src-port", self.sport.map(|p| p.to_string()));
        line("match dst-port", self.dport.map(|p| p.to_string()));
        line("match dscp", self.dscp.map(|p| p.to_string()));
        line("match ecn", self.ecn.map(|p| p.to_string()));
        line("match mark", self.mark.map(|p| p.to_string()));
        match &self.set {
            Some(PbrSet::Nexthop(h)) => line("set nexthop", Some(h.to_string())),
            Some(PbrSet::Group(g)) => line("set nexthop-group", Some(g.clone())),
            Some(PbrSet::Vrf(v)) => line("set vrf", Some(v.clone())),
            Some(PbrSet::Unchanged) => line("set vrf", Some("unchanged".into())),
            None => {}
        }
        let r = &self.rewrite;
        line("set src-ip", r.src.map(|a| a.to_string()));
        line("set dst-ip", r.dst.map(|a| a.to_string()));
        line("set src-port", r.sport.map(|p| p.to_string()));
        line("set dst-port", r.dport.map(|p| p.to_string()));
        line("set dscp", r.dscp.map(|p| p.to_string()));
        line("set ecn", r.ecn.map(|p| p.to_string()));
        s
    }
}

pub fn parse_protocol(s: &str) -> Result<u8, String> {
    let known = [("icmp", 1), ("igmp", 2), ("tcp", 6), ("udp", 17), ("gre", 47), ("esp", 50), ("ah", 51), ("ipv6-icmp", 58), ("ospf", 89), ("pim", 103), ("vrrp", 112), ("sctp", 132)];
    known.iter().find(|k| k.0 == s).map(|k| k.1).or_else(|| s.parse().ok()).filter(|p| *p != 0).ok_or(format!("unknown protocol '{s}'"))
}

pub fn parse_dscp(s: &str) -> Result<u8, String> {
    let class = |s: &str| s.parse::<u8>().ok().filter(|n| *n < 8);
    let v = match s.to_ascii_lowercase().as_str() {
        "ef" => Some(46),
        "voice-admit" => Some(44),
        "lb" => Some(1),
        x if x.starts_with("cs") => class(&x[2..]).map(|c| c * 8),
        x if x.starts_with("af") && x.len() == 4 => match (class(&x[2..3]), class(&x[3..])) {
            (Some(c @ 1..=4), Some(d @ 1..=3)) => Some(c * 8 + d * 2),
            _ => None,
        },
        x => x.parse().ok().filter(|n| *n < 64),
    };
    v.ok_or(format!("invalid DSCP '{s}'"))
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LocatorConf {
    pub prefix: Option<Prefix>,
    pub block: Option<u8>,
    pub node: Option<u8>,
    pub func: Option<u8>,
    pub usid: bool,
    /// Remove the segment list before the last router.
    pub psp: bool,
    pub format: Option<String>,
}

/// A segment from the configuration, with names of interfaces and VRFs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StaticSid {
    End,
    Adjacency { ifname: String, gateway: Option<Ipv6Addr> },
    Dt4(String),
    Dt6(String),
    Dt46(String),
}

impl StaticRoute {
    /// Destination, and source if it matters.
    pub fn dest(&self) -> String {
        self.from.map_or(self.prefix.to_string(), |s| format!("{} from {s}", self.prefix))
    }

    /// Everything after that.
    pub fn target(&self) -> String {
        let mut s = String::new();
        if self.blackhole {
            s.push_str(if self.reject { " reject" } else { " blackhole" });
        }
        if let Some(g) = &self.gateway {
            let _ = write!(s, " {g}");
        }
        if let Some(i) = &self.ifname {
            let _ = write!(s, " {i}");
        }
        if self.tag != 0 {
            let _ = write!(s, " tag {}", self.tag);
        }
        if self.distance != 1 {
            let _ = write!(s, " {}", self.distance);
        }
        if self.metric != 0 {
            let _ = write!(s, " metric {}", self.metric);
        }
        if self.weight != 0 {
            let _ = write!(s, " weight {}", self.weight);
        }
        if let Some(t) = self.table {
            let _ = write!(s, " table {t}");
        }
        if let Some(v) = &self.nexthop_vrf {
            let _ = write!(s, " nexthop-vrf {v}");
        }
        match &self.encap {
            Encap::Mpls(l) => {
                let _ = write!(s, " label {}", crate::rib::fmt_labels(l));
            }
            Encap::Srv6(segments) => {
                let l: Vec<String> = segments.as_slice().iter().map(|a| a.to_string()).collect();
                let _ = write!(s, " segments {}", l.join("/"));
                if segments.is_reduced() {
                    s.push_str(" encap-behavior H_Encaps_Red");
                }
            }
            _ => {}
        }
        if self.onlink {
            s.push_str(" onlink");
        }
        if self.color != 0 {
            let _ = write!(s, " color {}", self.color);
        }
        if let Some(b) = &self.bfd {
            s.push_str(if b.multihop { " bfd multi-hop" } else { " bfd" });
            for (what, v) in [("source", b.source.map(|a| a.to_string())), ("profile", b.profile.clone())] {
                if let Some(v) = v {
                    let _ = write!(s, " {what} {v}");
                }
            }
        }
        s
    }

    /// `w`: the words after `ip route` or `ipv6 route`.
    pub fn parse(v6: bool, w: &[&str]) -> Result<StaticRoute, String> {
        let first = *w.first().ok_or("prefix missing")?;
        let mask = |m: &str| m.parse::<Ipv4Addr>().ok().map(u32::from).filter(|m| m.leading_ones() == m.count_ones()).map(|m| m.leading_ones());
        // An address with a mask, as routers have always understood it.
        let long = match (v6 || first.contains('/'), w.get(1).and_then(|m| mask(m))) {
            (false, Some(n)) => Some(format!("{first}/{n}")),
            _ => None,
        };
        let prefix: Prefix = long.as_deref().unwrap_or(first).parse()?;
        if prefix.is_ipv6() != v6 {
            return Err(format!("{prefix} is of the wrong address family"));
        }
        let mut r = StaticRoute {
            vrf: "default".into(), prefix, from: None, gateway: None, ifname: None, blackhole: false, distance: 1, tag: 0, nexthop_vrf: None,
            encap: Encap::None, color: 0, onlink: false, reject: false, metric: 0, table: None, weight: 0, bfd: None,
        };
        let mut reduced = None;
        let mut i = 1 + long.is_some() as usize;
        while i < w.len() {
            let arg = |what: &str| w.get(i + 1).copied().ok_or(format!("{what} missing"));
            match w[i] {
                "vrf" => r.vrf = arg("VRF name")?.into(),
                "nexthop-vrf" => r.nexthop_vrf = Some(arg("VRF name")?.into()),
                "label" => r.encap = Encap::Mpls(parse_labels(arg("label")?)?),
                "segments" => {
                    let l: Result<Vec<_>, _> = arg("segments")?.split('/').map(|a| a.parse()).collect();
                    r.encap = Encap::Srv6(l.ok().and_then(|l| Segments::new(&l)).ok_or(format!("invalid segments; at most {}", Segments::MAX))?);
                }
                "encap-behavior" => reduced = Some(match arg("behavior")? {
                    "H_Encaps" => false,
                    "H_Encaps_Red" => true,
                    b => return Err(format!("unknown behavior '{b}'")),
                }),
                "metric" => r.metric = arg("metric")?.parse().map_err(|_| "invalid metric")?,
                "weight" => r.weight = arg("weight")?.parse().ok().filter(|w| *w != 0).ok_or("invalid weight")?,
                "table" => r.table = Some(arg("table")?.parse().ok().filter(|t| !matches!(t, 0 | 255)).ok_or("invalid table")?),
                "from" if v6 => {
                    let s: Prefix = arg("source prefix")?.parse()?;
                    if !s.is_ipv6() {
                        return Err(format!("{s} is of the wrong address family"));
                    }
                    // All packets: a route like others.
                    r.from = Some(s).filter(|s| !s.is_default());
                }
                "bfd" | "multi-hop" | "source" | "profile" if w[i] == "bfd" || r.bfd.is_some() => {
                    let b = r.bfd.get_or_insert_default();
                    match w[i] {
                        "source" => b.source = Some(arg("address")?.parse().map_err(|_| "invalid source address")?),
                        "profile" => b.profile = Some(arg("profile")?.into()),
                        what => {
                            b.multihop |= what == "multi-hop";
                            i += 1;
                            continue;
                        }
                    }
                }
                "color" => r.color = arg("color")?.parse().map_err(|_| "invalid color")?,
                "onlink" => {
                    r.onlink = true;
                    i += 1;
                    continue;
                }
                "tag" => r.tag = arg("tag")?.parse().map_err(|_| "invalid tag")?,
                other => {
                    if let Ok(a) = other.parse::<IpAddr>() {
                        if r.gateway.replace(a).is_some() {
                            return Err("more than one gateway".into());
                        }
                    } else if let Ok(d) = other.parse::<u8>() {
                        if d == 0 {
                            return Err("invalid distance".into());
                        }
                        r.distance = d;
                    } else if matches!(other, "blackhole" | "Null0" | "null0" | "reject") {
                        (r.blackhole, r.reject) = (true, other == "reject");
                    } else if r.ifname.replace(check_name(other)?).is_some() {
                        return Err(format!("unknown word '{other}'"));
                    }
                    i += 1;
                    continue;
                }
            }
            i += 2;
        }
        match (reduced, &mut r.encap) {
            (None, _) => {}
            (Some(on), Encap::Srv6(s)) => *s = s.reduced(on),
            _ => return Err("encap-behavior needs segments".into()),
        }
        if r.table.is_some() && r.vrf != "default" {
            return Err("a table is possible only in the default VRF".into());
        }
        if r.bfd.is_some() && r.gateway.is_none() {
            return Err("BFD needs a gateway".into());
        }
        Ok(r)
    }

    pub fn is_complete(&self) -> Result<(), String> {
        match (self.blackhole, self.gateway.is_some() || self.ifname.is_some()) {
            (true, true) => Err("blackhole excludes other next hops".into()),
            (false, false) => Err("gateway or interface missing".into()),
            _ if self.gateway.is_some_and(|g| g.is_ipv4()) && self.prefix.is_ipv6() => Err("an IPv6 route needs an IPv6 gateway".into()),
            _ => Ok(()),
        }
    }
}

/// Labels separated by '/', outermost first.
pub fn parse_labels(s: &str) -> Result<Labels, String> {
    let l: Result<Vec<u32>, _> = s.split('/').map(|l| match l {
        "implicit-null" => Ok(Labels::IMPLICIT_NULL),
        "explicit-null" => Ok(0),
        l => l.parse(),
    }).collect();
    l.ok().and_then(|l| Labels::new(&l)).ok_or(format!("invalid labels '{s}'"))
}

pub fn check_name(s: &str) -> Result<String, String> {
    if s.is_empty() || s.len() > 15 || matches!(s, "." | "..") || s.contains(|c: char| c == '/' || c == ':' || c.is_whitespace() || c.is_control()) {
        return Err(format!("invalid interface name '{s}'"));
    }
    Ok(s.into())
}

pub fn parse_mac(s: &str) -> Result<[u8; 6], String> {
    let v: Vec<u8> = s.split(':').map(|h| u8::from_str_radix(h, 16)).collect::<Result<_, _>>().map_err(|_| format!("invalid MAC address '{s}'"))?;
    v.try_into().map_err(|_| format!("invalid MAC address '{s}'"))
}

pub fn fmt_mac(m: &[u8]) -> String {
    m.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(":")
}

pub fn parse_kind(w: &[&str]) -> Result<Kind, String> {
    let num = |s: &str, max: u32| s.parse::<u32>().ok().filter(|n| (1..=max).contains(n)).ok_or(format!("invalid number '{s}'"));
    Ok(match w {
        ["dummy"] => Kind::Dummy,
        ["bridge"] => Kind::Bridge,
        ["bond", mode] => Kind::Bond { mode: BOND_MODES.iter().position(|m| m == mode).ok_or(format!("unknown bond mode '{mode}'"))? as u8 },
        ["vlan", id, "parent", p] => Kind::Vlan { parent: check_name(p)?, id: num(id, 4094)? as u16 },
        ["macvlan", "parent", p] => Kind::Macvlan { parent: check_name(p)? },
        ["veth", "peer", p] => Kind::Veth { peer: check_name(p)? },
        ["vxlan", vni, rest @ ..] => {
            let (mut local, mut port) = (None, 4789);
            for c in rest.chunks(2) {
                match c {
                    ["local", a] => local = Some(a.parse().map_err(|_| format!("invalid address '{a}'"))?),
                    ["port", p] => port = num(p, 65535)? as u16,
                    _ => return Err(format!("unknown word '{}'", c[0])),
                }
            }
            Kind::Vxlan { vni: num(vni, 0xff_ffff)?, local, port }
        }
        _ => return Err("expected: dummy | bridge | bond MODE | vlan ID parent IF | macvlan parent IF | veth peer IF | vxlan VNI [local ADDR] [port N]".into()),
    })
}

impl Config {
    pub fn render(&self) -> String {
        let mut s = String::from("!\n");
        for (on, what) in [(self.forward4, "ip forwarding"), (self.forward6, "ipv6 forwarding")] {
            if let Some(on) = on {
                let _ = writeln!(s, "{}{what}", if on { "" } else { "no " });
            }
        }
        for d in &self.debug {
            let _ = writeln!(s, "debug {}", if matches!(d.as_str(), "pbr" | "static") { d.clone() } else { format!("zebra {d}") });
        }
        if self.external_updates {
            s.push_str("allow-external-route-update\n");
        }
        if let Some(b) = self.protodown_bit {
            let _ = writeln!(s, "zebra protodown reason-bit {b}");
        }
        if let Some(b) = self.map_delay {
            let _ = writeln!(s, "zebra route-map delay-timer {b}");
        }
        if let Some(b) = self.group_keep {
            let _ = writeln!(s, "zebra nexthop-group keep {b}");
        }
        if let Some((a, b)) = self.table_range {
            let _ = writeln!(s, "ip table range {a} {b}");
        }
        for ((v6, table, multicast), i) in &self.imports {
            let distance = if i.distance == DISTANCE_IMPORT { String::new() } else { format!(" distance {}", i.distance) };
            let map = i.map.as_ref().map_or(String::new(), |m| format!(" route-map {m}"));
            let _ = writeln!(s, "{} import-table {table}{}{distance}{map}", ip(*v6), if *multicast { " mrib" } else { "" });
        }
        self.multihoming.render(&mut s);
        if self.keep_newer_macs {
            s.push_str("no evpn accept-bgp-seq\n");
        }
        if self.no_objects {
            s.push_str("no zebra nexthop kernel enable\n");
        }
        if self.proto_objects {
            s.push_str("zebra nexthop proto only\n");
        }
        self.render_vni(&mut s, "default", "");
        self.render_vrf(&mut s, "default", "");
        if let Some(a) = self.fpm {
            let port = if a.port() == crate::fpm::PORT { String::new() } else { format!(" port {}", a.port()) };
            let _ = writeln!(s, "fpm address {}{port}", a.ip());
        }
        for (_, t) in [(self.fpm_without.groups, "next-hop-groups"), (self.fpm_without.replace, "route-replace")].iter().filter(|x| x.0) {
            let _ = writeln!(s, "no fpm use-{t}");
        }
        if let Some((a, b)) = self.label_block {
            let _ = writeln!(s, "mpls label dynamic-block {a} {b}");
        }
        for ((l, gw), out) in &self.lsps {
            let out = fmt_label(*out);
            let _ = writeln!(s, "mpls lsp {l} {gw} {out}");
        }
        for (p, l) in &self.bindings {
            let _ = writeln!(s, "mpls label bind {p} {}", fmt_label(*l));
        }
        for (name, table) in &self.vrfs {
            let _ = writeln!(s, "!\nvrf {name}\n table {table}");
            self.render_vni(&mut s, name, " ");
            self.render_vrf(&mut s, name, " ");
            self.render_statics(&mut s, name, " ");
            s.push_str("exit-vrf\n");
        }
        for (name, c) in &self.ifs {
            let _ = writeln!(s, "!\ninterface {name}");
            if let Some(k) = &c.kind {
                let _ = writeln!(s, " type {k}");
            }
            if let Some(d) = &c.descr {
                let _ = writeln!(s, " description {d}");
            }
            if let Some(m) = &c.master {
                let _ = writeln!(s, " master {m}");
            }
            if let Some(m) = &c.mac {
                let _ = writeln!(s, " mac-address {}", fmt_mac(m));
            }
            if let Some(m) = c.mtu {
                let _ = writeln!(s, " mtu {m}");
            }
            for a in &c.addrs {
                let o = c.addr_options.get(a).cloned().unwrap_or_default();
                let label = o.label.map_or(String::new(), |l| format!(" label {l}"));
                let a = o.peer.map_or(a.to_string(), |p| format!("{} peer {p}/{}", a.addr, a.len));
                let _ = writeln!(s, " {} address {a}{label}", ip(a.contains(':')));
            }
            if let Some(b) = c.bandwidth {
                let _ = writeln!(s, " bandwidth {b}");
            }
            if let Some(on) = c.multicast {
                let _ = writeln!(s, " multicast {}", if on { "enable" } else { "disable" });
            }
            if let Some(on) = c.mpls {
                let _ = writeln!(s, " mpls {}", if on { "enable" } else { "disable" });
            }
            match c.es_id {
                Some(EsId::Esi(e)) => drop(writeln!(s, " evpn mh es-id {}", fmt_mac(&e))),
                Some(EsId::Local(n)) => drop(writeln!(s, " evpn mh es-id {n}")),
                None => {}
            }
            if let Some(m) = &c.es_sys_mac {
                let _ = writeln!(s, " evpn mh es-sys-mac {}", fmt_mac(m));
            }
            if let Some(p) = c.df_pref {
                let _ = writeln!(s, " evpn mh es-df-pref {p}");
            }
            c.nd.render(&mut s);
            if let Some(p) = &c.pbr_policy {
                let _ = writeln!(s, " pbr-policy {p}");
            }
            if c.uplink {
                s.push_str(" evpn mh uplink\n");
            }
            if c.es_bypass {
                s.push_str(" evpn mh bypass\n");
            }
            match c.up {
                Some(true) => s.push_str(" no shutdown\n"),
                Some(false) => s.push_str(" shutdown\n"),
                None => {}
            }
            s.push_str("exit\n");
        }
        s.push_str("!\n");
        self.render_srv6(&mut s);
        for (name, g) in &self.nexthop_groups {
            let _ = writeln!(s, "nexthop-group {name}");
            if let Some(r) = g.resilient {
                let _ = writeln!(s, " resilient buckets {} idle-timer {} unbalanced-timer {}", r.buckets, r.idle, r.unbalanced);
            }
            if let Some(b) = &g.backup {
                let _ = writeln!(s, " backup-group {b}");
            }
            for h in &g.hops {
                let _ = writeln!(s, " nexthop {h}");
            }
            s.push_str("exit\n!\n");
        }
        if let Some(t) = self.pbr_table {
            let _ = writeln!(s, "pbr table range {t} 4294966272\n!");
        }
        for ((name, seq), r) in &self.pbr_maps {
            let _ = writeln!(s, "pbr-map {name} seq {seq}\n{}exit\n!", r.render());
        }
        // VRFs that are not ours to create.
        let named = [&self.router_ids.keys().map(|k| &k.0).collect::<BTreeSet<_>>(), &self.proto_maps.keys().map(|k| &k.0).collect(),
            &self.nht_maps.keys().map(|k| &k.0).collect(), &self.no_default.iter().chain(&self.via_default).map(|k| &k.0).collect(), &self.l3vnis.keys().collect(), &self.always.iter().map(|k| &k.0).collect()];
        let named: BTreeSet<&String> = named.into_iter().flatten().copied().filter(|v| *v != "default" && !self.vrfs.contains_key(*v)).collect();
        for vrf in named {
            let _ = writeln!(s, "vrf {vrf}");
            self.render_vni(&mut s, vrf, " ");
            self.render_vrf(&mut s, vrf, " ");
            s.push_str("exit-vrf\n!\n");
        }
        self.render_statics(&mut s, "default", "");
        // Routes of VRFs that are not ours to create.
        let mut other: Vec<&String> = self.statics.iter().map(|r| &r.vrf).filter(|v| *v != "default" && !self.vrfs.contains_key(*v)).collect();
        other.sort();
        other.dedup();
        for r in self.statics.iter().filter(|r| other.contains(&&r.vrf)) {
            let _ = writeln!(s, "{} route {}{} vrf {}", if r.prefix.is_ipv6() { "ipv6" } else { "ip" }, r.dest(), r.target(), r.vrf);
        }
        s
    }

    fn render_srv6(&self, s: &mut String) {
        if self.locators.is_empty() && self.srv6_source.is_none() && self.sids.is_empty() {
            return;
        }
        s.push_str("segment-routing\n srv6\n");
        if let Some(a) = self.srv6_source {
            let _ = writeln!(s, "  encapsulation\n   source-address {a}\n  exit");
        }
        if !self.sids.is_empty() {
            s.push_str("  static-sids\n");
            for (p, a) in &self.sids {
                let what = match a {
                    StaticSid::End => "uN".into(),
                    StaticSid::Adjacency { ifname, gateway: None } => format!("uA interface {ifname}"),
                    StaticSid::Adjacency { ifname, gateway: Some(g) } => format!("uA interface {ifname} nexthop {g}"),
                    StaticSid::Dt4(v) => format!("uDT4 vrf {v}"),
                    StaticSid::Dt6(v) => format!("uDT6 vrf {v}"),
                    StaticSid::Dt46(v) => format!("uDT46 vrf {v}"),
                };
                let _ = writeln!(s, "   sid {p} locator {} behavior {what}", self.sid_locators.get(p).map_or("-", |l| l));
            }
            s.push_str("  exit\n");
        }
        if !self.locators.is_empty() {
            s.push_str("  locators\n");
            for (n, c) in &self.locators {
                let _ = writeln!(s, "   locator {n}");
                if let Some(p) = c.prefix {
                    let _ = write!(s, "    prefix {p}");
                    for (what, v) in [("block-len", c.block), ("node-len", c.node), ("func-bits", c.func)] {
                        if let Some(v) = v {
                            let _ = write!(s, " {what} {v}");
                        }
                    }
                    s.push('\n');
                }
                if c.usid {
                    s.push_str("    behavior usid\n");
                }
                if c.psp {
                    s.push_str("    flavor psp\n");
                }
                if let Some(f) = &c.format {
                    let _ = writeln!(s, "    format {f}");
                }
                s.push_str("   exit\n");
            }
            s.push_str("  exit\n");
        }
        s.push_str(" exit\nexit\n!\n");
    }

    /// May next hops in a VRF be reached through the default route?
    pub fn resolves_via_default(&self, vrf: &str, v6: bool) -> bool {
        let k = (vrf.to_string(), v6);
        !self.no_default.contains(&k) && (!self.datacenter || self.via_default.contains(&k))
    }

    /// What there can be once per VRF.
    fn render_vrf(&self, s: &mut String, vrf: &str, indent: &str) {
        for v6 in [false, true] {
            let (k, ip) = ((vrf.to_string(), v6), ip(v6));
            if let Some(a) = self.router_ids.get(&k) {
                let _ = writeln!(s, "{indent}{ip} router-id {a}");
            }
            if self.no_default.contains(&k) {
                let _ = writeln!(s, "{indent}no {ip} nht resolve-via-default");
            }
            if self.via_default.contains(&k) && self.datacenter {
                let _ = writeln!(s, "{indent}{ip} nht resolve-via-default");
            }
            for (_, t) in self.always.iter().filter(|a| !v6 && a.0 == vrf) {
                let _ = writeln!(s, "{indent}{t}");
            }
            for (what, maps) in [("protocol", &self.proto_maps), ("nht", &self.nht_maps)] {
                for (p, m) in maps.get(&k).into_iter().flatten() {
                    let _ = writeln!(s, "{indent}{ip} {what} {} route-map {m}", p.map_or("any", |p| p.name()));
                }
            }
        }
    }

    fn render_vni(&self, s: &mut String, vrf: &str, indent: &str) {
        if let Some(v) = self.l3vnis.get(vrf) {
            let _ = writeln!(s, "{indent}vni {v}{}", if self.prefixes_only.contains(vrf) { " prefix-routes-only" } else { "" });
        }
    }

    fn render_statics(&self, s: &mut String, vrf: &str, indent: &str) {
        for r in self.statics.iter().filter(|r| r.vrf == vrf) {
            let _ = writeln!(s, "{indent}{} route {}{}", if r.prefix.is_ipv6() { "ipv6" } else { "ip" }, r.dest(), r.target());
        }
    }
}

pub const DISTANCE_IMPORT: u8 = 15;

pub fn fmt_label(l: u32) -> String {
    match l {
        0 | 2 => "explicit-null".into(),
        3 => "implicit-null".into(),
        l => l.to_string(),
    }
}

fn ip(v6: bool) -> &'static str {
    if v6 { "ipv6" } else { "ip" }
}

/// A section of the configuration that is being entered.
#[derive(Clone, Copy, PartialEq)]
enum Node {
    Interface,
    Vrf,
    PbrMap,
    NexthopGroup,
    SegmentRouting,
    Srv6,
    Locators,
    Locator,
    Encapsulation,
    StaticSids,
}

impl Node {
    /// Does this section have such a command? `w` is without a leading `no`.
    fn accepts(self, w: &[&str]) -> bool {
        match (self, w) {
            (Node::Interface, ["ip" | "ipv6", "route" | "forwarding" | "nht" | "protocol" | "router-id" | "import-table" | "table", ..] | ["mpls", "lsp" | "label" | "fec", ..]) => false,
            (Node::Interface, ["evpn", "mh", x, ..]) => matches!(*x, "es-id" | "es-sys-mac" | "es-df-pref" | "uplink" | "bypass"),
            (Node::Interface, [x, ..]) => !matches!(*x, "pbr-map" | "nexthop-group" | "segment-routing" | "fpm" | "pbr" | "zebra" | "debug" | "router-id"),
            (Node::Vrf, [x, y, ..]) => matches!((*x, *y), ("ip" | "ipv6", "route" | "router-id" | "protocol" | "nht") | ("table" | "vni" | "router-id", _) | ("mpls", "fec")),
            (Node::PbrMap, [x, ..]) => matches!(*x, "match" | "set" | "strip"),
            (Node::NexthopGroup, [x, ..]) => matches!(*x, "nexthop" | "backup-group" | "resilient"),
            (Node::SegmentRouting, [x, ..]) => *x == "srv6",
            (Node::Srv6, [x, ..]) => matches!(*x, "locators" | "encapsulation" | "static-sids"),
            (Node::Locators, [x, ..]) => *x == "locator",
            (Node::Locator, [x, ..]) => matches!(*x, "prefix" | "behavior" | "format" | "flavor"),
            (Node::Encapsulation, [x, ..]) => *x == "source-address",
            (Node::StaticSids, [x, ..]) => *x == "sid",
            _ => false,
        }
    }
    /// The section that `w` opens inside `parent`.
    fn opened_by(parent: Option<Node>, w: &[&str]) -> Option<Node> {
        Some(match (parent, w) {
            (None, ["interface", _] | ["interface", _, "vrf", _]) => Node::Interface,
            (None, ["vrf", _]) => Node::Vrf,
            (None, ["pbr-map", _, "seq", _]) => Node::PbrMap,
            (None, ["nexthop-group", _]) => Node::NexthopGroup,
            (None, ["segment-routing"]) => Node::SegmentRouting,
            (Some(Node::SegmentRouting), ["srv6"]) => Node::Srv6,
            (Some(Node::Srv6), ["locators"]) => Node::Locators,
            (Some(Node::Srv6), ["encapsulation"]) => Node::Encapsulation,
            (Some(Node::Srv6), ["static-sids"]) => Node::StaticSids,
            (Some(Node::Locators), ["locator", _]) => Node::Locator,
            _ => return None,
        })
    }
}

/// Turns lines of a configuration, with its `interface`, `vrf` and other
/// sections, into complete commands.
#[derive(Default)]
pub struct Sections {
    open: Vec<(Node, String)>,
}

impl Sections {
    /// `None`: nothing to execute.
    pub fn command(&mut self, line: &str) -> Option<String> {
        let line = line.trim();
        if line.is_empty() || line.starts_with(['!', '#']) {
            return None;
        }
        let w: Vec<&str> = line.split_whitespace().collect();
        match w.as_slice() {
            ["exit" | "quit" | "exit-vrf"] => {
                self.open.pop();
                return None;
            }
            ["end"] => {
                self.open.clear();
                return None;
            }
            ["configure", ..] => return None,
            // These start a new section wherever they appear.
            ["interface" | "vrf" | "show" | "write" | "resync", ..] | ["no", "interface", ..] | ["no", "vrf", _] => self.open.clear(),
            _ => {}
        }
        let (no, rest) = match w.as_slice() {
            ["no", rest @ ..] => ("no ", rest),
            w => ("", w),
        };
        while self.open.last().is_some_and(|o| !o.0.accepts(rest)) {
            self.open.pop();
        }
        let parent = self.open.last().map(|o| o.0);
        let full = match parent {
            Some(Node::Vrf) if rest[0] != "table" && rest[0] != "vni" => format!("{line} vrf {}", self.open[0].1),
            // Keeps the spacing of descriptions.
            Some(_) => {
                let path: Vec<&str> = self.open.iter().map(|o| o.1.as_str()).collect();
                format!("{} {line}", path.join(" "))
            }
            None => line.into(),
        };
        if let (Some(n), "") = (Node::opened_by(parent, rest), no) {
            // `interface X vrf Y` and `vrf X`: the name alone counts later on.
            let text = match n {
                Node::Interface => format!("interface {}", rest[1]),
                Node::Vrf => rest[1].into(),
                _ => line.into(),
            };
            self.open.push((n, text));
        }
        Some(match parent {
            Some(Node::Vrf) if !full.ends_with(&format!(" vrf {}", self.open[0].1)) => format!("vrf {full}"),
            _ => full,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sections() {
        let mut s = Sections::default();
        let t = "interface eth0\n ip address 10.0.0.1/24\n!\n no shutdown\nexit\nvrf RED\n table 5\n ip route 0.0.0.0/0 10.0.0.2\nexit-vrf\nip route 1.0.0.0/8 blackhole";
        let v: Vec<String> = t.lines().filter_map(|l| s.command(l)).collect();
        assert_eq!(v, [
            "interface eth0", "interface eth0 ip address 10.0.0.1/24", "interface eth0 no shutdown",
            "vrf RED", "vrf RED table 5", "ip route 0.0.0.0/0 10.0.0.2 vrf RED", "ip route 1.0.0.0/8 blackhole",
        ]);

        let t = "interface e0\n no mpls enable\nmpls lsp 16 1.1.1.1 17\nsegment-routing\n srv6\n  encapsulation\n   source-address fc00::1\n  exit\n  \
                 locators\n   locator A\n    prefix fc00:0:1::/48\n    behavior usid\n   exit\n   locator B\n    prefix fc00:0:2::/48\npbr-map M seq 5\n \
                 match dst-ip 1.0.0.0/8\n no set nexthop\nvrf X\n vni 5\nexit-vrf\nnexthop-group G\n nexthop 1.1.1.1";
        let mut s = Sections::default();
        let v: Vec<String> = t.lines().filter_map(|l| s.command(l)).collect();
        let l = "segment-routing srv6 locators";
        assert_eq!(v, [
            "interface e0", "interface e0 no mpls enable", "mpls lsp 16 1.1.1.1 17",
            "segment-routing", "segment-routing srv6", "segment-routing srv6 encapsulation", "segment-routing srv6 encapsulation source-address fc00::1",
            l, &format!("{l} locator A"), &format!("{l} locator A prefix fc00:0:1::/48"), &format!("{l} locator A behavior usid"),
            &format!("{l} locator B"), &format!("{l} locator B prefix fc00:0:2::/48"),
            "pbr-map M seq 5", "pbr-map M seq 5 match dst-ip 1.0.0.0/8", "pbr-map M seq 5 no set nexthop",
            "vrf X", "vrf X vni 5", "nexthop-group G", "nexthop-group G nexthop 1.1.1.1",
        ]);
    }

    #[test]
    fn statics() {
        let p = |s: &str| StaticRoute::parse(false, &s.split(' ').collect::<Vec<_>>());
        let r = p("10.0.0.0/8 192.0.2.1 eth0 tag 7 250 nexthop-vrf B vrf A").unwrap();
        assert_eq!((r.distance, r.tag, r.vrf.as_str(), r.ifname.as_deref()), (250, 7, "A", Some("eth0")));
        assert_eq!(r.target(), " 192.0.2.1 eth0 tag 7 250 nexthop-vrf B");
        for t in [
            " reject", " 1.1.1.1 metric 50 weight 5", " 1.1.1.1 table 77", " e1 segments fc00::1/fc00::2 encap-behavior H_Encaps_Red",
            " 1.1.1.1 bfd multi-hop source 1.1.1.2 profile fast", " 1.1.1.1 e1 bfd",
        ] {
            assert_eq!(p(&format!("10.0.0.0/8{t}")).unwrap().target(), t);
        }
        assert_eq!(p("10.0.0.0 255.128.0.0 1.1.1.1").unwrap().prefix.to_string(), "10.0.0.0/9");
        assert!(p("10.0.0.0/8 e1 bfd").is_err());
        assert!(p("10.0.0.0/8 1.1.1.1 vrf RED table 5").is_err());
        assert!(p("10.0.0.0/8 1.1.1.1 2.2.2.2").is_err());
        assert!(p("2001:db8::/32 ::1").is_err());
        assert!(p("10.0.0.0/8").unwrap().is_complete().is_err());
        let p = |s: &str| StaticRoute::parse(true, &s.split(' ').collect::<Vec<_>>());
        let r = p("2001:db8::/32 from 2001:db8:1::/48 fe80::1 e1 5").unwrap();
        assert_eq!((r.dest() + &r.target()).as_str(), "2001:db8::/32 from 2001:db8:1::/48 fe80::1 e1 5");
        assert_eq!(p("2001:db8::/32 from ::/0 e1").unwrap().from, None);
        assert!(p("2001:db8::/32 from 10.0.0.0/8 e1").is_err());
        assert!(StaticRoute::parse(false, &["10.0.0.0/8", "from", "10.0.0.0/8", "e1"]).is_err());
    }

    #[test]
    fn advertisements() {
        let lines = [
            "no ipv6 nd suppress-ra", "ipv6 nd ra-interval msec 1500", "ipv6 nd ra-lifetime 0", "ipv6 nd mtu 1400", "ipv6 nd managed-config-flag",
            "no ipv6 nd ra-fast-retrans", "ipv6 nd router-preference high", "ipv6 nd prefix 2001:db8::/64 infinite 100 off-link no-autoconfig",
            "ipv6 nd prefix 2001:db8:1::/64", "ipv6 nd rdnss 2001:db8::1 infinite", "ipv6 nd dnssl example.com", "ipv6 nd nat64 64:ff9b::/96 lifetime 600",
        ];
        let mut c = RaConf::default();
        for l in lines {
            let w: Vec<&str> = l.split(' ').filter(|w| *w != "no").collect();
            c.configure(!l.starts_with("no "), &w[2..]).unwrap().unwrap();
        }
        let mut s = String::new();
        c.render(&mut s);
        assert_eq!(s.lines().map(str::trim).collect::<Vec<_>>(), lines);
        assert!(c.configure(true, &["ra-interval", "1801"]).unwrap().is_err());
        assert!(c.configure(true, &["dnssl", "a..b"]).unwrap().is_err());
        assert!(c.configure(true, &["nonsense"]).is_none());
    }

    #[test]
    fn kinds() {
        for s in ["dummy", "bond 802.3ad", "vlan 10 parent eth0", "vxlan 100 local 10.0.0.1 port 4789", "veth peer x"] {
            assert_eq!(parse_kind(&s.split(' ').collect::<Vec<_>>()).unwrap().to_string(), s);
        }
        assert!(parse_kind(&["vlan", "4095", "parent", "eth0"]).is_err());
    }
}
