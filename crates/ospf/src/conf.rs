//! Typed configuration of OSPF instances, compiled from FRR's syntax.

use igp::auth::{Algo, KeyChain};
use igp::cfg::{after, dotted, num, Node, Schema, Tree};
use igp::policy::{key_chains, parse_proto, Policy};
use igp::throttle::ThrottleConf;
use rib_api::{Prefix, Proto};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum NetType {
    #[default]
    Broadcast,
    Nbma,
    P2p,
    P2mp,
    Loopback,
    Virtual,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum AuthKind {
    Null,
    Simple,
    Digest,
    KeyChain(String),
}

/// Settings of an interface; `None` where nothing is configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfParams {
    pub area: Option<u32>,
    pub cost: Option<u32>,
    pub priority: Option<u8>,
    pub hello: Option<u16>,
    /// Milliseconds.
    pub dead: Option<u32>,
    pub hello_multiplier: Option<u8>,
    pub retransmit: Option<u16>,
    pub transmit_delay: Option<u16>,
    pub kind: Option<NetType>,
    /// Point-to-multipoint without multicast hellos.
    pub no_multicast: Option<bool>,
    pub delay_reflood: Option<bool>,
    pub mtu_ignore: Option<bool>,
    pub ifmtu: Option<u32>,
    pub passive: Option<bool>,
    pub prefix_suppression: Option<bool>,
    pub auth: Option<AuthKind>,
    pub auth_key: Option<String>,
    /// `message-digest-key`, by id.
    pub md5: BTreeMap<u8, String>,
    /// Version 3: key id, algorithm, key.
    pub manual_key: Option<(u16, Algo, String)>,
    pub instance_id: Option<u8>,
    pub bfd: Option<BfdConf>,
    pub neighbor_filter: Option<String>,
    pub advertise_list: Option<String>,
    pub no_opaque: Option<bool>,
    pub hello_delay: Option<u16>,
    pub only_configured: Option<bool>,
    pub exclude_connected: Option<bool>,
    pub reset_any: Option<bool>,
    pub ldp_sync: Option<LdpSyncConf>,
    pub ti_lfa: Option<bool>,
    /// Version 3 point-to-multipoint: address, cost, poll interval.
    pub neighbors: BTreeMap<Ipv6Addr, NbrConf>,
    pub link: LinkParams,
}

/// `link-params` of an interface, for traffic engineering.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LinkParams {
    pub enable: bool,
    pub metric: Option<u32>,
    /// Bits/s as FRR takes them: bytes/s, IEEE float bits.
    pub max_bw: Option<u32>,
    pub max_rsv_bw: Option<u32>,
    pub unrsv_bw: BTreeMap<u8, u32>,
    pub admin_group: Option<u32>,
    pub neighbor: Option<(Ipv4Addr, u32)>,
    pub delay: Option<(u32, Option<(u32, u32)>)>,
    pub delay_variation: Option<u32>,
    pub loss: Option<u32>,
    pub res_bw: Option<u32>,
    pub ava_bw: Option<u32>,
    pub use_bw: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct LdpSyncConf {
    pub enable: Option<bool>,
    pub holddown: Option<u16>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct BfdConf {
    pub profile: Option<String>,
    /// Detection multiplier, receive and transmit interval.
    pub timers: Option<(u8, u32, u32)>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct NbrConf {
    pub priority: Option<u8>,
    pub poll: Option<u16>,
    pub cost: Option<u32>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Translate {
    #[default]
    Candidate,
    Never,
    Always,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DefaultRoute {
    pub metric: u32,
    pub type2: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AreaKind {
    #[default]
    Normal,
    Stub,
    Nssa,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Range {
    pub not_advertise: bool,
    pub cost: Option<u32>,
    pub substitute: Option<Prefix>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AreaConf {
    pub kind: AreaKind,
    pub no_summary: bool,
    pub default_cost: Option<u32>,
    pub translate: Translate,
    pub suppress_fa: bool,
    pub nssa_default: Option<DefaultRoute>,
    pub ranges: BTreeMap<Prefix, Range>,
    pub nssa_ranges: BTreeMap<Prefix, Range>,
    pub import_list: Option<String>,
    pub export_list: Option<String>,
    pub filter_in: Option<String>,
    pub filter_out: Option<String>,
    pub auth: Option<AuthKind>,
    pub shortcut: Option<bool>,
    /// By router id of the other end.
    pub vlinks: BTreeMap<u32, IfParams>,
    pub flood_reduction: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AbrType {
    #[default]
    Cisco,
    Ibm,
    Shortcut,
    Standard,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redist {
    pub metric: Option<u32>,
    pub type1: bool,
    pub map: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DefaultInfo {
    pub always: bool,
    pub redist: Redist,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Aggregate {
    pub tag: u32,
    pub no_advertise: bool,
    pub metric: Option<u32>,
    pub type1: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Distance {
    pub all: Option<u8>,
    pub intra: Option<u8>,
    pub inter: Option<u8>,
    pub external: Option<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GrConf {
    /// Restarter: grace period in seconds.
    pub restart: Option<u32>,
    pub helper: bool,
    pub helper_only: BTreeSet<u32>,
    pub strict: bool,
    pub planned_only: bool,
    pub max_grace: u32,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SrPrefix {
    pub index: u32,
    pub no_php: bool,
    pub explicit_null: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SrConf {
    pub on: bool,
    /// Lowest and highest label.
    pub srgb: (u32, u32),
    pub srlb: (u32, u32),
    pub msd: Option<u8>,
    pub prefixes: BTreeMap<Prefix, SrPrefix>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct TeConf {
    pub on: bool,
    pub router_addr: Option<Ipv4Addr>,
    /// Flood inter-AS links in this area (`Some(Some(area))`) or in the AS.
    pub inter_as: Option<Option<u32>>,
    pub export: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct RouterInfoConf {
    /// `Some(true)`: AS scope.
    pub on: Option<bool>,
    pub pce_addr: Option<Ipv4Addr>,
    pub pce_scope: u32,
    pub pce_flags: u32,
    pub pce_domains: BTreeSet<u32>,
    pub pce_neighbors: BTreeSet<u32>,
}

/// Everything one instance needs to know.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    pub v3: bool,
    pub instance: u16,
    pub vrf: String,
    pub router_id: Option<u32>,
    /// Mbit/s.
    pub ref_bw: u32,
    pub abr: AbrType,
    pub rfc1583: bool,
    pub networks: BTreeMap<Prefix, u32>,
    pub areas: BTreeMap<u32, AreaConf>,
    pub redist: BTreeMap<Proto, Redist>,
    pub default_info: Option<DefaultInfo>,
    pub default_metric: Option<u32>,
    pub distance: Distance,
    /// `distance N PREFIX [LIST]`
    pub distance_for: BTreeMap<Prefix, (u8, Option<String>)>,
    pub passive_default: bool,
    pub passive: BTreeSet<String>,
    pub not_passive: BTreeSet<String>,
    pub spf: ThrottleConf,
    pub min_interval: u64,
    pub min_arrival: u64,
    pub refresh: u64,
    pub max_metric: bool,
    /// Seconds.
    pub max_metric_startup: Option<u32>,
    pub max_metric_shutdown: Option<u32>,
    pub log_adj: bool,
    pub log_adj_detail: bool,
    pub aggregates: BTreeMap<Prefix, Aggregate>,
    pub aggregation_delay: u64,
    pub dist_out: BTreeMap<Proto, String>,
    pub max_paths: usize,
    /// NBMA.
    pub neighbors: BTreeMap<IpAddr, NbrConf>,
    pub opaque: bool,
    pub flood_reduction: bool,
    pub gr: GrConf,
    pub sr: SrConf,
    pub te: TeConf,
    pub ri: RouterInfoConf,
    /// Node protection too.
    pub ti_lfa: Option<bool>,
    pub ldp_sync: Option<LdpSyncConf>,
    pub fa_self: bool,
    /// By interface name; the address selects one of several networks.
    pub ifs: BTreeMap<String, BTreeMap<Option<Ipv4Addr>, IfParams>>,
    pub policy: Arc<Policy>,
    pub keys: Arc<BTreeMap<String, KeyChain>>,
}

impl Conf {
    pub fn new(v3: bool) -> Conf {
        Conf {
            v3,
            instance: 0,
            vrf: "default".into(),
            router_id: None,
            ref_bw: 100,
            abr: AbrType::Cisco,
            rfc1583: false,
            networks: BTreeMap::new(),
            areas: BTreeMap::new(),
            redist: BTreeMap::new(),
            default_info: None,
            default_metric: None,
            distance: Distance::default(),
            distance_for: BTreeMap::new(),
            passive_default: false,
            passive: BTreeSet::new(),
            not_passive: BTreeSet::new(),
            spf: ThrottleConf { delay: 0, initial: 50, max: 5000 },
            min_interval: 5000,
            min_arrival: 1000,
            refresh: crate::lsa::REFRESH,
            max_metric: false,
            max_metric_startup: None,
            max_metric_shutdown: None,
            log_adj: false,
            log_adj_detail: false,
            aggregates: BTreeMap::new(),
            aggregation_delay: 5000,
            dist_out: BTreeMap::new(),
            max_paths: 64,
            neighbors: BTreeMap::new(),
            opaque: false,
            flood_reduction: false,
            gr: GrConf {
                restart: None, helper: false, helper_only: BTreeSet::new(), strict: true, planned_only: false, max_grace: 1800,
            },
            sr: SrConf { on: false, srgb: (16000, 23999), srlb: (15000, 15999), msd: None, prefixes: BTreeMap::new() },
            te: TeConf::default(),
            ri: RouterInfoConf::default(),
            ti_lfa: None,
            ldp_sync: None,
            fa_self: false,
            ifs: BTreeMap::new(),
            policy: Arc::default(),
            keys: Arc::default(),
        }
    }

    pub fn area(&self, id: u32) -> AreaConf {
        self.areas.get(&id).cloned().unwrap_or_default()
    }

    /// Settings for an interface, those for `addr` going first.
    pub fn if_params(&self, name: &str, addr: Option<Ipv4Addr>) -> IfParams {
        let Some(m) = self.ifs.get(name) else { return IfParams::default() };
        let base = m.get(&None).cloned().unwrap_or_default();
        match addr.and_then(|a| m.get(&Some(a))) {
            Some(o) => o.over(&base),
            None => base,
        }
    }

    pub fn is_passive(&self, name: &str, addr: Option<Ipv4Addr>) -> bool {
        self.if_params(name, addr).passive.unwrap_or_else(|| {
            self.passive.contains(name) || self.passive_default && !self.not_passive.contains(name)
        })
    }
}

impl IfParams {
    fn over(&self, b: &IfParams) -> IfParams {
        macro_rules! pick {
            ($($f:ident),*) => {
                IfParams { $($f: self.$f.clone().or(b.$f.clone()),)*
                    md5: if self.md5.is_empty() { b.md5.clone() } else { self.md5.clone() },
                    neighbors: b.neighbors.clone(), link: b.link.clone() }
            };
        }
        pick!(area, cost, priority, hello, dead, hello_multiplier, retransmit, transmit_delay, kind, no_multicast,
            delay_reflood, mtu_ignore, ifmtu, passive, prefix_suppression, auth, auth_key, manual_key, bfd,
            neighbor_filter, advertise_list, no_opaque, hello_delay, only_configured, exclude_connected,
            reset_any, ldp_sync, ti_lfa, instance_id)
    }
}

pub const SCHEMA: Schema = Schema {
    single: &[
        "ospf router-id", "ospf6 router-id", "router-id", "ospf abr-type", "timers throttle spf", "timers throttle lsa all", "timers lsa min-arrival",
        "refresh timer", "max-metric router-lsa on-startup", "max-metric router-lsa on-shutdown",
        "auto-cost reference-bandwidth", "neighbor %", "network % area", "maximum-paths", "write-multiplier",
        "area % range %", "area % nssa range %", "area % nssa", "area % stub", "area % default-cost",
        "area % export-list", "area % import-list", "area % filter-list prefix % in", "area % filter-list prefix % out",
        "area % authentication", "area % shortcut",
        "area % virtual-link % hello-interval", "area % virtual-link % dead-interval",
        "area % virtual-link % retransmit-interval", "area % virtual-link % transmit-delay",
        "area % virtual-link % authentication-key", "area % virtual-link % message-digest-key %",
        "area % virtual-link % authentication",
        "redistribute", "redistribute %", "default-information originate", "distribute-list % out %", "default-metric",
        "distance ospf", "distance ospf6", "graceful-restart grace-period", "graceful-restart",
        "graceful-restart helper supported-grace-time", "graceful-restart helper enable", "graceful-restart helper enable %",
        "graceful-restart helper strict-lsa-checking", "graceful-restart helper planned-only",
        "mpls-te router-address", "mpls-te inter-as", "router-info", "pce address", "pce scope", "pce flag",
        "segment-routing global-block", "segment-routing node-msd", "segment-routing prefix %",
        "summary-address %", "aggregation timer", "fast-reroute ti-lfa", "mpls ldp-sync holddown",
        "ip ospf area", "ip ospf % area", "ip ospf cost", "ip ospf priority", "ip ospf hello-interval", "ip ospf dead-interval",
        "ip ospf retransmit-interval", "ip ospf retransmit-window", "ip ospf transmit-delay", "ip ospf network",
        "ip ospf authentication", "ip ospf authentication-key", "ip ospf message-digest-key %",
        "ip ospf neighbor-filter", "ip ospf bfd profile", "ip ospf bfd", "ip ospf dscp %",
        "ip ospf graceful-restart hello-delay", "ip ospf mpls ldp-sync holddown",
        "ipv6 ospf6 area", "ipv6 ospf6 cost", "ipv6 ospf6 priority", "ipv6 ospf6 hello-interval", "ipv6 ospf6 dead-interval",
        "ipv6 ospf6 retransmit-interval", "ipv6 ospf6 transmit-delay", "ipv6 ospf6 network", "ipv6 ospf6 ifmtu",
        "ipv6 ospf6 instance-id", "ipv6 ospf6 advertise prefix-list", "ipv6 ospf6 authentication", "ipv6 ospf6 bfd profile",
        "ipv6 ospf6 bfd", "ipv6 ospf6 graceful-restart hello-delay", "ipv6 ospf6 neighbor % poll-interval",
        "ipv6 ospf6 neighbor % cost", "ipv6 ospf6 p2p-p2mp connected-prefixes",
        "metric", "max-bw", "max-rsv-bw", "unrsv-bw %", "admin-grp", "neighbor % as", "delay", "delay-variation",
        "packet-loss", "res-bw", "ava-bw", "use-bw",
        "key-string", "cryptographic-algorithm", "accept-lifetime", "send-lifetime",
        "ip prefix-list % seq %", "ipv6 prefix-list % seq %", "ip prefix-list % description", "ipv6 prefix-list % description",
        "access-list % seq %", "ipv6 access-list % seq %",
        "set metric", "set metric-type", "set tag", "set forwarding-address", "set src", "match metric", "match tag",
        "match interface", "match source-protocol", "match ip address prefix-list", "match ip address",
        "match ipv6 address prefix-list", "match ipv6 address", "match ip next-hop", "call", "on-match",
    ],
    negative: &["passive-interface %", "graceful-restart helper strict-lsa-checking", "ip ospf capability opaque",
        "ip ospf passive", "ip ospf mpls ldp-sync"],
};

type R = Result<(), String>;

const INCOMPLETE: &str = "incomplete command";
const UNKNOWN: &str = "unknown command";

fn addr_tail<'a>(w: &'a [&'a str]) -> (&'a [&'a str], Option<Ipv4Addr>) {
    match w {
        [r @ .., a] if w.len() > 1 => match a.parse() {
            Ok(a) => (r, Some(a)),
            Err(_) => (w, None),
        },
        _ => (w, None),
    }
}

/// All instances of one version. What is wrong goes to `bad`, as text.
pub fn compile(v3: bool, t: &Tree, bad: &mut Vec<String>) -> Vec<Conf> {
    let policy = Arc::new(Policy::compile(t, bad));
    let keys = Arc::new(key_chains(t, bad));
    let mut out: Vec<Conf> = vec![];
    for n in &t.0 {
        let w: Vec<&str> = n.line.split(' ').collect();
        let r = match w.as_slice() {
            ["router", "ospf", r @ ..] if !v3 => r,
            ["router", "ospf6", r @ ..] if v3 => r,
            _ => continue,
        };
        let mut c = Conf::new(v3);
        match r {
            [] => {}
            ["vrf", v] => c.vrf = v.to_string(),
            [i] if !v3 && i.parse::<u16>().is_ok_and(|i| i > 0) => c.instance = i.parse().unwrap_or(0),
            _ => {
                bad.push(format!("{}: {UNKNOWN}", n.line));
                continue;
            }
        }
        for k in &n.kids {
            if let Err(e) = router_line(&mut c, &k.line.split(' ').collect::<Vec<_>>()) {
                bad.push(format!("{}: {}: {e}", n.line, k.line));
            }
        }
        c.policy = policy.clone();
        c.keys = keys.clone();
        out.push(c);
    }
    for n in &t.0 {
        let Some(name) = n.line.strip_prefix("interface ") else { continue };
        let name = name.split(' ').next().unwrap_or(name);
        let numbered: Vec<u16> = out.iter().map(|c| c.instance).filter(|i| *i != 0).collect();
        for i in [0].into_iter().chain(numbered) {
            let mut m: BTreeMap<Option<Ipv4Addr>, IfParams> = BTreeMap::new();
            for k in &n.kids {
                if let Err(e) = if_line(v3, i, &mut m, k) {
                    if i == 0 {
                        bad.push(format!("{}: {}: {e}", n.line, k.line));
                    }
                }
            }
            for c in out.iter_mut().filter(|c| c.instance == i) {
                if !m.is_empty() {
                    c.ifs.insert(name.to_string(), m.clone());
                }
            }
        }
    }
    out
}

fn redist(w: &[&str]) -> Result<Redist, String> {
    let mut r = Redist::default();
    let mut i = 0;
    while i < w.len() {
        let v = w.get(i + 1);
        match w[i] {
            "metric" => r.metric = Some(num(v, 0, 16777214)?),
            "metric-type" => r.type1 = num::<u8>(v, 1, 2)? == 1,
            "route-map" => r.map = Some(v.ok_or(INCOMPLETE)?.to_string()),
            _ => return Err(UNKNOWN.into()),
        }
        i += 2;
    }
    Ok(r)
}

fn default_route(w: &[&str], metric: u32) -> Result<DefaultRoute, String> {
    let m = match after(w, "metric") {
        Some(m) => num(Some(&m), 0, 16777214)?,
        None => metric,
    };
    let t: u8 = match after(w, "metric-type") {
        Some(t) => num(Some(&t), 1, 2)?,
        None => 2,
    };
    Ok(DefaultRoute { metric: m, type2: t == 2 })
}

fn router_line(c: &mut Conf, w: &[&str]) -> R {
    let pfx = |s: &str| -> Result<Prefix, String> {
        let p: Prefix = s.parse()?;
        if p.is_ipv6() == c.v3 { Ok(p) } else { Err(format!("'{s}' is of the wrong address family")) }
    };
    let proto = |s: &str| match s {
        "openfabric" => Ok(Proto::Isis),
        _ => parse_proto(s).ok_or_else(|| format!("unknown protocol '{s}'")),
    };
    match w {
        ["ospf" | "ospf6", "router-id", a] | ["router-id", a] => {
            c.router_id = Some(a.parse::<Ipv4Addr>().map_err(|_| "expected A.B.C.D")?.into())
        }
        ["ospf", "abr-type", t] => {
            c.abr = match *t {
                "cisco" => AbrType::Cisco,
                "ibm" => AbrType::Ibm,
                "shortcut" => AbrType::Shortcut,
                "standard" => AbrType::Standard,
                _ => return Err(UNKNOWN.into()),
            }
        }
        ["ospf", "rfc1583compatibility"] | ["compatible", "rfc1583"] => c.rfc1583 = true,
        ["log-adjacency-changes"] => c.log_adj = true,
        ["log-adjacency-changes", "detail"] => (c.log_adj, c.log_adj_detail) = (true, true),
        ["passive-interface", "default"] => c.passive_default = true,
        ["passive-interface", i, ..] => {
            c.passive.insert(i.to_string());
        }
        ["no", "passive-interface", i, ..] => {
            c.not_passive.insert(i.to_string());
        }
        ["timers", "throttle", "spf", a, b, m] => {
            c.spf = ThrottleConf { delay: num(Some(a), 0, 600_000)?, initial: num(Some(b), 0, 600_000)?, max: num(Some(m), 0, 600_000)? }
        }
        ["timers", "throttle", "lsa", "all", n] => c.min_interval = num(Some(n), 0, 5000)?,
        ["timers", "lsa", "min-arrival", n] => c.min_arrival = num(Some(n), 0, 600_000)?,
        ["refresh", "timer", n] => {
            num(Some(n), 10, 1800)?;
        }
        ["max-metric", "router-lsa", "administrative"] | ["stub-router", "administrative"] => c.max_metric = true,
        ["max-metric", "router-lsa", "on-startup", n] => c.max_metric_startup = Some(num(Some(n), 5, 86400)?),
        ["max-metric", "router-lsa", "on-shutdown", n] => c.max_metric_shutdown = Some(num(Some(n), 5, 100)?),
        ["auto-cost", "reference-bandwidth", n] => c.ref_bw = num(Some(n), 1, 4_294_967)?,
        ["neighbor", a, r @ ..] if !c.v3 => {
            let a: Ipv4Addr = a.parse().map_err(|_| "expected A.B.C.D")?;
            let mut n = NbrConf::default();
            if after(r, "priority").is_some() {
                n.priority = Some(num(after(r, "priority").as_ref(), 0, 255)?);
            }
            if after(r, "poll-interval").is_some() {
                n.poll = Some(num(after(r, "poll-interval").as_ref(), 1, 65535)?);
            }
            c.neighbors.insert(a.into(), n);
        }
        ["network", p, "area", a] if !c.v3 => {
            let (p, a) = (pfx(p)?, dotted(a)?);
            c.networks.insert(p, a);
            c.areas.entry(a).or_default();
        }
        ["maximum-paths", n] => c.max_paths = num(Some(n), 1, 256)?,
        // How FRR reads its sockets; there is nothing to set here.
        ["write-multiplier", _] | ["socket", "buffer", ..] | ["socket-per-interface"] | ["no", "socket-per-interface"]
        | ["proactive-arp"] | ["ospf6" | "ospf", "send-extra-data", "zebra"] => {}
        ["forwarding-address-self"] => c.fa_self = true,
        ["area", a, r @ ..] => {
            let v3 = c.v3;
            area_line(v3, c.areas.entry(dotted(a)?).or_default(), r)?
        }
        ["redistribute", p, r @ ..] => {
            // An instance or table number behind the name.
            let r = match r {
                [n, r @ ..] if n.parse::<u32>().is_ok() => r,
                r => r,
            };
            c.redist.insert(proto(p)?, redist(r)?);
        }
        ["default-information", "originate", r @ ..] => {
            let always = r.contains(&"always");
            let r: Vec<&str> = r.iter().filter(|x| **x != "always").copied().collect();
            c.default_info = Some(DefaultInfo { always, redist: redist(&r)? });
        }
        ["distribute-list", l, "out", p] => {
            c.dist_out.insert(proto(p)?, l.to_string());
        }
        ["default-metric", n] => c.default_metric = Some(num(Some(n), 0, 16777214)?),
        ["distance", "ospf" | "ospf6", r @ ..] => {
            for p in r.chunks(2) {
                let v = Some(num(p.get(1), 1, 255)?);
                match p[0] {
                    "intra-area" => c.distance.intra = v,
                    "inter-area" => c.distance.inter = v,
                    "external" => c.distance.external = v,
                    _ => return Err(UNKNOWN.into()),
                }
            }
        }
        ["distance", n] => c.distance.all = Some(num(Some(n), 1, 255)?),
        ["distance", n, p, r @ ..] => {
            c.distance_for.insert(pfx(p)?, (num(Some(n), 1, 255)?, r.first().map(|s| s.to_string())));
        }
        ["graceful-restart"] => c.gr.restart = Some(120),
        ["graceful-restart", "grace-period", n] => c.gr.restart = Some(num(Some(n), 1, 1800)?),
        ["graceful-restart", "helper", "enable"] => c.gr.helper = true,
        ["graceful-restart", "helper", "enable", a] => {
            c.gr.helper_only.insert(dotted(a)?);
        }
        ["graceful-restart", "helper", "strict-lsa-checking"] => c.gr.strict = true,
        ["no", "graceful-restart", "helper", "strict-lsa-checking"] => c.gr.strict = false,
        ["graceful-restart", "helper", "supported-grace-time", n] => c.gr.max_grace = num(Some(n), 10, 1800)?,
        ["graceful-restart", "helper", "planned-only"] => c.gr.planned_only = true,
        ["ospf", "opaque-lsa"] | ["capability", "opaque"] => c.opaque = true,
        ["mpls-te", "on"] => c.te.on = true,
        ["mpls-te", "export"] => c.te.export = true,
        ["mpls-te", "router-address", a] => c.te.router_addr = Some(a.parse().map_err(|_| "expected A.B.C.D")?),
        ["mpls-te", "inter-as", "as"] => c.te.inter_as = Some(None),
        ["mpls-te", "inter-as", "area", a] => c.te.inter_as = Some(Some(dotted(a)?)),
        ["router-info", "as"] => c.ri.on = Some(true),
        ["router-info"] | ["router-info", "area", ..] => c.ri.on = Some(false),
        ["pce", "address", a] => c.ri.pce_addr = Some(a.parse().map_err(|_| "expected A.B.C.D")?),
        ["pce", "domain", "as", n] => {
            c.ri.pce_domains.insert(num(Some(n), 0, u32::MAX)?);
        }
        ["pce", "neighbor", "as", n] => {
            c.ri.pce_neighbors.insert(num(Some(n), 0, u32::MAX)?);
        }
        ["pce", k @ ("flag" | "scope"), n] => {
            let v = n.strip_prefix("0x").map_or_else(|| n.parse(), |h| u32::from_str_radix(h, 16)).map_err(|_| "bad number")?;
            if *k == "flag" { c.ri.pce_flags = v } else { c.ri.pce_scope = v }
        }
        ["segment-routing", "on"] => c.sr.on = true,
        ["segment-routing", "global-block", a, b, r @ ..] => {
            let block = |a: &str, b: &str| -> Result<(u32, u32), String> {
                let (a, b) = (num(Some(&a), 16, 1_048_575)?, num(Some(&b), 16, 1_048_575)?);
                if a >= b { Err("the end of the label block is not after its start".into()) } else { Ok((a, b)) }
            };
            c.sr.srgb = block(a, b)?;
            if let ["local-block", a, b] = r {
                c.sr.srlb = block(a, b)?;
            }
        }
        ["segment-routing", "node-msd", n] => c.sr.msd = Some(num(Some(n), 1, 16)?),
        ["segment-routing", "prefix", p, "index", n, r @ ..] => {
            let s = SrPrefix {
                index: num(Some(n), 0, 65535)?,
                no_php: r.contains(&"no-php-flag") || r.contains(&"explicit-null"),
                explicit_null: r.contains(&"explicit-null"),
            };
            c.sr.prefixes.insert(pfx(p)?, s);
        }
        ["summary-address", p, r @ ..] => {
            let mut a = Aggregate { no_advertise: r.contains(&"no-advertise"), ..Default::default() };
            if after(r, "tag").is_some() {
                a.tag = num(after(r, "tag").as_ref(), 1, u32::MAX)?;
            }
            if after(r, "metric").is_some() {
                a.metric = Some(num(after(r, "metric").as_ref(), 0, 16777215)?);
            }
            a.type1 = after(r, "metric-type") == Some("1");
            c.aggregates.insert(pfx(p)?, a);
        }
        ["aggregation", "timer", n] => c.aggregation_delay = num::<u64>(Some(n), 5, 1800)? * 1000,
        ["fast-reroute", "ti-lfa"] => c.ti_lfa = Some(false),
        ["fast-reroute", "ti-lfa", "node-protection"] => c.ti_lfa = Some(true),
        ["mpls", "ldp-sync"] => c.ldp_sync = Some(c.ldp_sync.unwrap_or_default()),
        ["mpls", "ldp-sync", "holddown", n] => {
            c.ldp_sync = Some(LdpSyncConf { enable: None, holddown: Some(num(Some(n), 0, 10000)?) })
        }
        ["flood-reduction"] => c.flood_reduction = true,
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn area_line(v3: bool, a: &mut AreaConf, w: &[&str]) -> R {
    let range = |r: &[&str]| -> Result<Range, String> {
        let mut o = Range { not_advertise: r.contains(&"not-advertise"), ..Default::default() };
        if after(r, "cost").is_some() {
            o.cost = Some(num(after(r, "cost").as_ref(), 0, 16777215)?);
        }
        if let Some(s) = after(r, "substitute") {
            o.substitute = Some(s.parse()?);
        }
        Ok(o)
    };
    match w {
        ["range", p, r @ ..] => {
            a.ranges.insert(p.parse()?, range(r)?);
        }
        ["nssa", "range", p, r @ ..] => {
            a.kind = AreaKind::Nssa;
            a.nssa_ranges.insert(p.parse()?, range(r)?);
        }
        ["stub", r @ ..] => {
            a.kind = AreaKind::Stub;
            a.no_summary |= r.contains(&"no-summary");
        }
        ["nssa", r @ ..] => {
            a.kind = AreaKind::Nssa;
            a.no_summary |= r.contains(&"no-summary");
            a.suppress_fa |= r.contains(&"suppress-fa");
            if r.contains(&"translate-never") {
                a.translate = Translate::Never;
            } else if r.contains(&"translate-always") {
                a.translate = Translate::Always;
            }
            if r.contains(&"default-information-originate") {
                a.nssa_default = Some(default_route(r, 1)?);
            }
        }
        ["default-cost", n] => a.default_cost = Some(num(Some(n), 0, 16777215)?),
        ["export-list", n] => a.export_list = Some(n.to_string()),
        ["import-list", n] => a.import_list = Some(n.to_string()),
        ["filter-list", "prefix", n, "in"] => a.filter_in = Some(n.to_string()),
        ["filter-list", "prefix", n, "out"] => a.filter_out = Some(n.to_string()),
        ["authentication"] if !v3 => a.auth = Some(AuthKind::Simple),
        ["authentication", "message-digest"] if !v3 => a.auth = Some(AuthKind::Digest),
        ["shortcut", s] => a.shortcut = Some(*s == "enable"),
        ["shortcut"] => a.shortcut = Some(true),
        ["flood-reduction"] => a.flood_reduction = true,
        ["virtual-link", id, r @ ..] if !v3 => {
            let v = a.vlinks.entry(dotted(id)?).or_default();
            let mut r = r;
            while let [k, rest @ ..] = r {
                let n = rest.first();
                r = rest.get(1..).unwrap_or(&[]);
                match *k {
                    "hello-interval" => v.hello = Some(num(n, 1, 65535)?),
                    "dead-interval" => v.dead = Some(num::<u32>(n, 1, 65535)? * 1000),
                    "retransmit-interval" => v.retransmit = Some(num(n, 1, 65535)?),
                    "transmit-delay" => v.transmit_delay = Some(num(n, 1, 65535)?),
                    "authentication-key" => v.auth_key = Some(n.ok_or(INCOMPLETE)?.to_string()),
                    "message-digest-key" => {
                        let [id, "md5", key, more @ ..] = rest else { return Err(INCOMPLETE.into()) };
                        v.md5.insert(num(Some(id), 1, 255)?, key.to_string());
                        r = more;
                    }
                    "authentication" => match n {
                        Some(&"message-digest") => v.auth = Some(AuthKind::Digest),
                        Some(&"null") => v.auth = Some(AuthKind::Null),
                        Some(&"key-chain") => {
                            v.auth = Some(AuthKind::KeyChain(rest.get(1).ok_or(INCOMPLETE)?.to_string()));
                            r = &rest[2..];
                        }
                        _ => {
                            v.auth = Some(AuthKind::Simple);
                            r = rest;
                        }
                    },
                    _ => return Err(UNKNOWN.into()),
                }
            }
        }
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn if_line(v3: bool, inst: u16, m: &mut BTreeMap<Option<Ipv4Addr>, IfParams>, node: &Node) -> R {
    let w: Vec<&str> = node.line.split(' ').collect();
    if node.line == "link-params" {
        let l = &mut m.entry(None).or_default().link;
        for k in &node.kids {
            link_line(l, &k.line.split(' ').collect::<Vec<_>>()).map_err(|e| format!("{}: {e}", k.line))?;
        }
        return Ok(());
    }
    let (no, w) = match w.as_slice() {
        ["no", r @ ..] => (true, r),
        r => (false, r),
    };
    let w = match w {
        ["ipv6", "ospf6", r @ ..] if v3 => return if6_line(m.entry(None).or_default(), r),
        ["ip", "ospf", r @ ..] if !v3 => r,
        ["ospf", r @ ..] if !v3 => r,
        // For somebody else.
        _ => return Ok(()),
    };
    let (w, addr) = match w {
        ["area", _, x] => (&w[..2], Some(x.parse::<Ipv4Addr>().map_err(|_| "expected A.B.C.D")?)),
        ["area", _] => (w, None),
        [i, "area", ..] => {
            if num::<u16>(Some(i), 1, 65535)? != inst {
                return Ok(());
            }
            (&w[1..], None)
        }
        _ => addr_tail(w),
    };
    if w.first() == Some(&"area") && inst != 0 && node.line.starts_with("ip ospf area") {
        return Ok(());
    }
    let p = m.entry(addr).or_default();
    let secs = |v| num::<u16>(v, 1, 65535);
    match w {
        ["area", a] => p.area = Some(dotted(a)?),
        ["cost", n] => p.cost = Some(num(Some(n), 1, 65535)?),
        ["priority", n] => p.priority = Some(num(Some(n), 0, 255)?),
        ["hello-interval", n] => p.hello = Some(secs(Some(n))?),
        ["dead-interval", "minimal", "hello-multiplier", n] => {
            p.hello_multiplier = Some(num(Some(n), 1, 20)?);
            p.dead = Some(1000);
        }
        ["dead-interval", n] => p.dead = Some(secs(Some(n))? as u32 * 1000),
        ["retransmit-interval", n] => p.retransmit = Some(secs(Some(n))?),
        ["retransmit-window", n] => {
            num(Some(n), 20, 1000)?;
        }
        ["transmit-delay", n] => p.transmit_delay = Some(secs(Some(n))?),
        ["network", k, r @ ..] => {
            p.kind = Some(match *k {
                "broadcast" => NetType::Broadcast,
                "non-broadcast" => NetType::Nbma,
                "point-to-point" => NetType::P2p,
                "point-to-multipoint" => NetType::P2mp,
                _ => return Err(UNKNOWN.into()),
            });
            p.no_multicast = Some(r.contains(&"non-broadcast"));
            p.delay_reflood = Some(r.contains(&"delay-reflood"));
        }
        ["mtu-ignore"] => p.mtu_ignore = Some(true),
        ["passive"] => p.passive = Some(!no),
        ["prefix-suppression"] => p.prefix_suppression = Some(true),
        ["authentication-key", k] => p.auth_key = Some(k.to_string()),
        ["authentication"] => p.auth = Some(AuthKind::Simple),
        ["authentication", "message-digest"] => p.auth = Some(AuthKind::Digest),
        ["authentication", "null"] => p.auth = Some(AuthKind::Null),
        ["authentication", "key-chain", n] => p.auth = Some(AuthKind::KeyChain(n.to_string())),
        ["message-digest-key", id, "md5", k] => {
            p.md5.insert(num(Some(id), 1, 255)?, k.to_string());
        }
        ["neighbor-filter", n] => p.neighbor_filter = Some(n.to_string()),
        ["capability", "opaque"] => p.no_opaque = Some(no),
        ["dead-timer-reset", "any-control"] => p.reset_any = Some(true),
        ["dscp", ..] => {}
        ["graceful-restart", "hello-delay", n] => p.hello_delay = Some(num(Some(n), 1, 1800)?),
        ["mpls", "ldp-sync"] => p.ldp_sync.get_or_insert_default().enable = Some(!no),
        ["mpls", "ldp-sync", "holddown", n] => p.ldp_sync.get_or_insert_default().holddown = Some(num(Some(n), 0, 10000)?),
        ["bfd", r @ ..] => bfd(p, r)?,
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn bfd(p: &mut IfParams, w: &[&str]) -> R {
    let b = p.bfd.get_or_insert_default();
    match w {
        [] => {}
        ["profile", n] => b.profile = Some(n.to_string()),
        [m, r, t] => b.timers = Some((num(Some(m), 2, 255)?, num(Some(r), 50, 60000)?, num(Some(t), 50, 60000)?)),
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn if6_line(p: &mut IfParams, w: &[&str]) -> R {
    let secs = |v| num::<u16>(v, 1, 65535);
    match w {
        ["area", a] => p.area = Some(dotted(a)?),
        ["cost", n] => p.cost = Some(num(Some(n), 1, 65535)?),
        ["priority", n] => p.priority = Some(num(Some(n), 0, 255)?),
        ["hello-interval", n] => p.hello = Some(secs(Some(n))?),
        ["dead-interval", n] => p.dead = Some(secs(Some(n))? as u32 * 1000),
        ["retransmit-interval", n] => p.retransmit = Some(secs(Some(n))?),
        ["transmit-delay", n] => p.transmit_delay = Some(num(Some(n), 1, 3600)?),
        ["network", k] => {
            p.kind = Some(match *k {
                "broadcast" => NetType::Broadcast,
                "point-to-point" => NetType::P2p,
                "point-to-multipoint" => NetType::P2mp,
                _ => return Err(UNKNOWN.into()),
            })
        }
        ["ifmtu", n] => p.ifmtu = Some(num(Some(n), 1, 65535)?),
        ["instance-id", n] => p.instance_id = Some(num(Some(n), 0, 255)?),
        ["passive"] => p.passive = Some(true),
        ["mtu-ignore"] => p.mtu_ignore = Some(true),
        ["advertise", "prefix-list", n] => p.advertise_list = Some(n.to_string()),
        ["authentication", "keychain", n] => p.auth = Some(AuthKind::KeyChain(n.to_string())),
        ["authentication", "key-id", id, "hash-algo", a, "key", k] => {
            p.manual_key = Some((num(Some(id), 1, 65535)?, Algo::parse(a).ok_or("unknown algorithm")?, k.to_string()))
        }
        ["p2p-p2mp", "disable-multicast-hello"] => p.no_multicast = Some(true),
        ["p2p-p2mp", "config-neighbors-only"] => p.only_configured = Some(true),
        ["p2p-p2mp", "connected-prefixes", x] => p.exclude_connected = Some(*x == "exclude"),
        ["neighbor", a, r @ ..] => {
            let n = p.neighbors.entry(a.parse().map_err(|_| "expected X:X::X:X")?).or_default();
            match r {
                [] => {}
                ["poll-interval", v] => n.poll = Some(secs(Some(v))?),
                ["cost", v] => n.cost = Some(num(Some(v), 1, 65535)?),
                _ => return Err(UNKNOWN.into()),
            }
        }
        ["graceful-restart", "hello-delay", n] => p.hello_delay = Some(num(Some(n), 1, 1800)?),
        ["bfd", r @ ..] => bfd(p, r)?,
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn link_line(l: &mut LinkParams, w: &[&str]) -> R {
    let bw = |s: &str| s.parse::<f32>().map(f32::to_bits).map_err(|_| "expected a bandwidth".to_string());
    match w {
        ["enable"] => l.enable = true,
        ["metric", n] => l.metric = Some(num(Some(n), 0, u32::MAX)?),
        ["max-bw", b] => l.max_bw = Some(bw(b)?),
        ["max-rsv-bw", b] => l.max_rsv_bw = Some(bw(b)?),
        ["unrsv-bw", c, b] => {
            l.unrsv_bw.insert(num(Some(c), 0, 7)?, bw(b)?);
        }
        ["admin-grp", g] => {
            l.admin_group = Some(
                g.strip_prefix("0x").map_or_else(|| g.parse(), |h| u32::from_str_radix(h, 16)).map_err(|_| "bad number")?,
            )
        }
        ["neighbor", a, "as", n] => {
            l.neighbor = Some((a.parse().map_err(|_| "expected A.B.C.D")?, num(Some(n), 1, u32::MAX)?))
        }
        ["delay", d] => l.delay = Some((num(Some(d), 0, 0xff_ffff)?, None)),
        ["delay", d, "min", a, "max", b] => {
            l.delay = Some((num(Some(d), 0, 0xff_ffff)?, Some((num(Some(a), 0, 0xff_ffff)?, num(Some(b), 0, 0xff_ffff)?))))
        }
        ["delay-variation", d] => l.delay_variation = Some(num(Some(d), 0, 0xff_ffff)?),
        ["packet-loss", p] => l.loss = Some((p.parse::<f64>().map_err(|_| "expected a percentage")? / 0.000003) as u32),
        ["res-bw", b] => l.res_bw = Some(bw(b)?),
        ["ava-bw", b] => l.ava_bw = Some(bw(b)?),
        ["use-bw", b] => l.use_bw = Some(bw(b)?),
        ["affinity", ..] | ["extended-admin-group", ..] => {}
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compile_v2() {
        let t = SCHEMA.parse(
            "interface eth0\n ip ospf cost 5\n ip ospf cost 9 10.0.0.1\n ip ospf area 1\n ip ospf bfd profile X\n\
             \u{20}ip ospf 2 area 3\n ip address 1.1.1.1/8\n\
             router ospf\n ospf router-id 1.1.1.1\n network 10.0.0.0/8 area 0\n area 1 stub no-summary\n\
             \u{20}area 0 range 10.0.0.0/8 cost 5\n passive-interface default\n no passive-interface eth0\n\
             \u{20}area 1 virtual-link 2.2.2.2 hello-interval 3 dead-interval 9\n bogus\n\
             \u{20}redistribute static metric 5 metric-type 1 route-map M\nrouter ospf 2\n",
        );
        let mut bad = vec![];
        let c = compile(false, &t, &mut bad);
        assert_eq!(bad, ["router ospf: bogus: unknown command"]);
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].if_params("eth0", Some("10.0.0.1".parse().unwrap())).cost, Some(9));
        assert_eq!(c[0].if_params("eth0", Some("10.0.0.2".parse().unwrap())).cost, Some(5));
        assert_eq!(c[0].if_params("eth0", None).area, Some(1));
        assert_eq!(c[1].if_params("eth0", None).area, Some(3));
        assert!(c[0].is_passive("eth1", None) && !c[0].is_passive("eth0", None));
        assert!(c[0].areas[&1].no_summary);
        assert_eq!(c[0].areas[&1].vlinks[&0x02020202].hello, Some(3));
        assert_eq!(c[0].redist[&Proto::Static], Redist { metric: Some(5), type1: true, map: Some("M".into()) });
    }
}
