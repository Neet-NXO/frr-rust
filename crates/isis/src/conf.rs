//! Typed configuration of IS-IS and OpenFabric areas, compiled from FRR's syntax.

use crate::tlv::{Password, SysId, MT_STD};
use filter::{parse_proto, Filters};
use igp::cfg::{after, num, Node, Schema, Tree};
use igp::te::{affinity_map, AffinityMap, LinkParams};
use igp::throttle::IetfConf;
use rib_api::{Prefix, Proto};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub const L1: u8 = 1;
pub const L2: u8 = 2;
pub const L12: u8 = 3;

/// A value for each level.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PerLevel<T>(pub [T; 2]);

impl<T: Copy> PerLevel<T> {
    pub fn both(v: T) -> Self {
        PerLevel([v, v])
    }
    pub fn at(&self, level: u8) -> T {
        self.0[level as usize - 1]
    }
    pub fn set(&mut self, levels: u8, v: T) {
        for l in [L1, L2] {
            if levels & l != 0 {
                self.0[l as usize - 1] = v;
            }
        }
    }
}

/// Which SNPs carry the area's or domain's password.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SnpAuth {
    #[default]
    None,
    Send,
    Validate,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LevelAuth {
    pub password: Password,
    pub snp: SnpAuth,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Source {
    Proto(Proto),
    Table(u32),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redist {
    pub metric: u32,
    pub map: Option<String>,
    /// For the default route.
    pub always: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Padding {
    #[default]
    Always,
    Forming,
    Never,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sid {
    pub value: u32,
    pub absolute: bool,
    pub no_php: bool,
    pub explicit_null: bool,
    pub not_node: bool,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct SrConf {
    pub on: bool,
    pub srgb: (u32, u32),
    pub srlb: (u32, u32),
    pub msd: Option<u8>,
    /// By prefix and algorithm.
    pub sids: BTreeMap<(Prefix, u8), Sid>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Srv6Conf {
    pub locator: Option<String>,
    pub interface: Option<String>,
    pub segs_left: u8,
    pub end_pop: u8,
    pub h_encaps: u8,
    pub end_d: u8,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
pub enum MetricType {
    #[default]
    Igp,
    Delay,
    Te,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FlexAlgoConf {
    pub advertise: bool,
    pub priority: u8,
    pub metric: MetricType,
    pub prefix_metric: bool,
    pub exclude_any: BTreeSet<String>,
    pub include_any: BTreeSet<String>,
    pub include_all: BTreeSet<String>,
    pub mpls: bool,
    pub srv6: bool,
    pub ip: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Tiebreak {
    Downstream,
    LowestMetric,
    NodeProtecting,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct LfaConf {
    /// No more alternates for prefixes of lower priority: 0 critical, 1 high, 2 medium.
    pub limit: Option<u8>,
    pub no_sharing: bool,
    pub tiebreak: Vec<(u8, Tiebreak)>,
    pub remote_list: Option<String>,
}

/// Fast reroute on one interface and level.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct FrrConf {
    pub lfa: bool,
    pub exclude: BTreeSet<String>,
    pub remote: bool,
    pub remote_max: Option<u32>,
    pub ti: bool,
    pub node: bool,
    pub link_fallback: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfConf {
    pub v4: bool,
    pub v6: bool,
    pub circuit: u8,
    pub p2p: bool,
    pub passive: bool,
    pub metric: PerLevel<u32>,
    pub hello: PerLevel<u16>,
    pub multiplier: PerLevel<u16>,
    pub csnp: PerLevel<u16>,
    pub psnp: PerLevel<u16>,
    pub priority: PerLevel<u8>,
    pub password: Password,
    pub padding: Padding,
    pub no_threeway: bool,
    pub bfd: bool,
    pub bfd_profile: Option<String>,
    /// Topologies turned off here.
    pub no_mt: BTreeSet<u16>,
    pub ldp_sync: Option<bool>,
    pub ldp_holddown: Option<u16>,
    pub frr: [FrrConf; 2],
    pub link: Option<LinkParams>,
}

impl Default for IfConf {
    fn default() -> Self {
        IfConf {
            v4: false, v6: false, circuit: L12, p2p: false, passive: false, metric: PerLevel::both(10), hello: PerLevel::both(3),
            multiplier: PerLevel::both(10), csnp: PerLevel::both(10), psnp: PerLevel::both(2), priority: PerLevel::both(64),
            password: Password::None, padding: Padding::Always, no_threeway: false, bfd: false, bfd_profile: None, no_mt: BTreeSet::new(),
            ldp_sync: None, ldp_holddown: None, frr: Default::default(), link: None,
        }
    }
}

/// `router isis TAG` or `router openfabric TAG`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Conf {
    pub fabric: bool,
    pub tag: String,
    pub vrf: String,
    pub areas: Vec<Vec<u8>>,
    pub sys: SysId,
    pub is_type: u8,
    pub narrow: bool,
    pub wide: bool,
    pub hostname: bool,
    pub overload: bool,
    pub overload_startup: u32,
    pub high_metrics: bool,
    pub no_att_send: bool,
    pub att_ignore: bool,
    pub lsp_mtu: u16,
    /// `None`: quickly after a first change, then less often.
    pub gen_interval: PerLevel<Option<u16>>,
    pub refresh: PerLevel<u16>,
    pub lifetime: PerLevel<u16>,
    pub spf_interval: PerLevel<u16>,
    pub ietf: Option<IetfConf>,
    pub auth: [LevelAuth; 2],
    pub passive_only: bool,
    pub purge_originator: bool,
    pub zero_groups: bool,
    pub asla_legacy: bool,
    pub log_adj: bool,
    pub log_drops: bool,
    /// By address family (IPv6?), source and level.
    pub redist: BTreeMap<(bool, Source, u8), Redist>,
    pub default_info: BTreeMap<(bool, u8), Redist>,
    /// Other topologies than the standard one, with their overload bit.
    pub topologies: BTreeMap<u16, bool>,
    pub te: bool,
    pub te_router: Option<Ipv4Addr>,
    pub te_router6: Option<Ipv6Addr>,
    pub te_export: bool,
    /// Announce links to other systems at these levels. 0: at the highest one we have.
    pub te_inter_as: Option<u8>,
    /// `distribute link-state`
    pub te_give: bool,
    pub sr: SrConf,
    pub srv6: Option<Srv6Conf>,
    pub flex: BTreeMap<u8, FlexAlgoConf>,
    pub lfa: [LfaConf; 2],
    /// Access lists for critical, high and medium priority.
    pub spf_priority: [Option<String>; 3],
    pub ldp_sync: bool,
    pub ldp_holddown: u16,
    /// OpenFabric: our tier, if configured, and when to send CSNPs after changes.
    pub tier: Option<u8>,
    pub csnp_delay: Option<(u16, bool)>,
    pub ifs: BTreeMap<String, IfConf>,
    pub filters: Arc<Filters>,
    pub affinity: AffinityMap,
}

impl Conf {
    /// Whose routes ours are.
    pub fn proto(&self) -> Proto {
        if self.fabric { Proto::OpenFabric } else { Proto::Isis }
    }

    /// Protocols whose routes are needed.
    pub fn redist_protos(&self) -> BTreeSet<Proto> {
        let mut s: BTreeSet<Proto> = self.redist.keys().filter_map(|k| if let Source::Proto(p) = k.1 { Some(p) } else { None }).collect();
        if self.default_info.values().any(|d| !d.always) {
            s.extend(Proto::ALL.iter().copied().filter(|p| *p != self.proto()));
        }
        s
    }

    pub fn new(fabric: bool, tag: &str) -> Conf {
        Conf {
            fabric, tag: tag.into(), vrf: "default".into(), areas: vec![], sys: [0; 6], is_type: if fabric { L2 } else { L12 }, narrow: false, wide: true,
            hostname: true, overload: false, overload_startup: 0, high_metrics: false, no_att_send: false, att_ignore: false, lsp_mtu: 1497,
            gen_interval: PerLevel::both(None), refresh: PerLevel::both(900), lifetime: PerLevel::both(1200), spf_interval: PerLevel::both(1),
            ietf: None, auth: Default::default(), passive_only: false, purge_originator: false, zero_groups: false, asla_legacy: false,
            log_adj: false, log_drops: false, redist: BTreeMap::new(), default_info: BTreeMap::new(), topologies: BTreeMap::new(), te: false,
            te_router: None, te_router6: None, te_export: false, te_inter_as: None, te_give: false,
            sr: SrConf { srgb: (16000, 23999), srlb: (15000, 15999), ..Default::default() },
            srv6: None, flex: BTreeMap::new(), lfa: Default::default(), spf_priority: Default::default(), ldp_sync: false, ldp_holddown: 0,
            tier: None, csnp_delay: None, ifs: BTreeMap::new(), filters: Arc::default(), affinity: BTreeMap::new(),
        }
    }
    /// The topology for IPv6.
    pub fn v6_mt(&self) -> u16 {
        if self.topologies.contains_key(&crate::tlv::MT_V6) { crate::tlv::MT_V6 } else { MT_STD }
    }
    pub fn filter_list(&self, name: &str, p: &Prefix) -> bool {
        self.filters.access_list(name, p) == Some(true)
    }
}

pub static SCHEMA: Schema = Schema {
    single: &[
        "ip router isis", "ipv6 router isis", "ip router openfabric", "ipv6 router openfabric", "is-type", "metric-style", "lsp-mtu",
        "area-password", "domain-password", "lsp-gen-interval", "lsp-refresh-interval", "max-lsp-lifetime", "lsp-timers", "spf-interval",
        "spf-delay-ietf", "spf prefix-priority %", "set-overload-bit on-startup", "mpls-te router-address", "mpls-te router-address ipv6", "mpls-te inter-as",
        "mpls ldp-sync holddown", "segment-routing global-block", "segment-routing node-msd", "segment-routing prefix %",
        "segment-routing prefix % algorithm %", "fast-reroute priority-limit", "fast-reroute lfa tiebreaker % index %",
        "fast-reroute remote-lfa prefix-list", "topology %", "fabric-tier", "triggered-csnp-delay", "locator", "interface",
        "max-segs-left", "max-end-pop", "max-h-encaps", "max-end-d", "priority", "metric-type", "affinity-map %",
        "metric", "max-bw", "max-rsv-bw", "unrsv-bw %", "admin-grp", "neighbor % as", "delay", "delay-variation", "packet-loss", "res-bw",
        "ava-bw", "use-bw", "affinity-mode",
        "isis circuit-type", "isis metric", "isis hello-interval", "isis hello-multiplier", "isis csnp-interval", "isis psnp-interval",
        "isis priority", "isis password", "isis bfd profile", "isis hello padding", "isis mpls ldp-sync holddown",
        "isis fast-reroute remote-lfa maximum-metric", "isis fast-reroute remote-lfa tunnel", "isis fast-reroute ti-lfa",
        "openfabric hello-interval", "openfabric hello-multiplier", "openfabric csnp-interval", "openfabric psnp-interval",
        "openfabric metric", "openfabric password",
        "redistribute % % level-1", "redistribute % % level-2", "redistribute % table % level-1", "redistribute % table % level-2",
        "redistribute ipv4 %", "redistribute ipv6 %",
        "default-information originate % level-1", "default-information originate % level-2", "default-information originate %",
    ],
    negative: &["hostname dynamic", "attached-bit send", "isis hello padding", "isis three-way-handshake", "isis topology %", "isis mpls ldp-sync"],
    levels: &[
        "isis metric", "isis hello-interval", "isis hello-multiplier", "isis csnp-interval", "isis psnp-interval", "isis priority",
        "lsp-gen-interval", "lsp-refresh-interval", "max-lsp-lifetime", "lsp-timers", "spf-interval", "fast-reroute priority-limit",
        "fast-reroute load-sharing disable", "fast-reroute remote-lfa prefix-list", "isis fast-reroute remote-lfa maximum-metric",
        "isis fast-reroute remote-lfa tunnel", "isis fast-reroute ti-lfa",
    ],
};

type R = Result<(), String>;

const INCOMPLETE: &str = "incomplete command";
const UNKNOWN: &str = "unknown command";

pub fn mt_id(s: &str) -> Option<u16> {
    Some(match s {
        "standard" | "ipv4-unicast" => 0,
        "ipv4-mgmt" => 1,
        "ipv6-unicast" => 2,
        "ipv4-multicast" => 3,
        "ipv6-multicast" => 4,
        "ipv6-mgmt" => 5,
        "ipv6-dstsrc" => 3996,
        _ => return None,
    })
}

pub fn mt_name(mt: u16) -> String {
    match mt {
        0 => "ipv4-unicast".into(),
        1 => "ipv4-mgmt".into(),
        2 => "ipv6-unicast".into(),
        3 => "ipv4-multicast".into(),
        4 => "ipv6-multicast".into(),
        5 => "ipv6-mgmt".into(),
        3996 => "ipv6-dstsrc".into(),
        _ => mt.to_string(),
    }
}

/// `49.0001.1111.2222.3333.00`: area and system id.
pub fn parse_net(s: &str) -> Result<(Vec<u8>, SysId), String> {
    let bad = || format!("'{s}' is not a valid NET");
    let hex: String = s.chars().filter(|c| *c != '.').collect();
    if hex.len() % 2 != 0 || !hex.is_ascii() {
        return Err(bad());
    }
    let b: Vec<u8> = (0..hex.len() / 2).map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16)).collect::<Result<_, _>>().map_err(|_| bad())?;
    if b.len() < 8 || b.len() > 20 {
        return Err(bad());
    }
    if b[b.len() - 1] != 0 {
        return Err("the last byte of a NET must be 00".into());
    }
    let n = b.len() - 7;
    Ok((b[..n].to_vec(), b[n..n + 6].try_into().unwrap_or_default()))
}

/// The words without `level-1` and `level-2`, and the levels.
fn split_level<'a>(w: &[&'a str]) -> (Vec<&'a str>, u8) {
    let l = if w.contains(&"level-1") {
        L1
    } else if w.contains(&"level-2") {
        L2
    } else {
        L12
    };
    (w.iter().copied().filter(|x| !matches!(*x, "level-1" | "level-2")).collect(), l)
}

fn password(kind: &str, p: &str) -> Result<Password, String> {
    if p.len() > 254 {
        return Err("the password is too long".into());
    }
    match kind {
        "clear" => Ok(Password::Clear(p.into())),
        "md5" => Ok(Password::Md5(p.into())),
        _ => Err(UNKNOWN.into()),
    }
}

/// All areas of one protocol. What is wrong goes to `bad`, as text.
pub fn compile(fabric: bool, t: &Tree, filters: &Arc<Filters>, bad: &mut Vec<String>) -> Vec<Conf> {
    let me = if fabric { "openfabric" } else { "isis" };
    let mut out: Vec<Conf> = vec![];
    let affinity: AffinityMap = t.0.iter().filter_map(|n| affinity_map(&n.line.split(' ').collect::<Vec<_>>())).collect();
    for n in &t.0 {
        let w: Vec<&str> = n.line.split(' ').collect();
        let (tag, vrf) = match w.as_slice() {
            ["router", x, tag] if *x == me => (tag, "default"),
            ["router", x, tag, "vrf", v] if *x == me => (tag, *v),
            ["router", x, ..] if *x == me => {
                bad.push(format!("{}: {UNKNOWN}", n.line));
                continue;
            }
            _ => continue,
        };
        let mut c = Conf::new(fabric, tag);
        c.vrf = vrf.into();
        for k in &n.kids {
            if let Err(e) = router_line(&mut c, k) {
                bad.push(format!("{}: {}: {e}", n.line, k.line));
            }
        }
        c.filters = filters.clone();
        c.affinity = affinity.clone();
        out.push(c);
    }
    for n in &t.0 {
        let Some(name) = n.line.strip_prefix("interface ") else { continue };
        let name = name.split(' ').next().unwrap_or(name);
        let mut f = IfConf::default();
        if fabric {
            f.p2p = true;
            f.circuit = L2;
        }
        let mut tags = [None, None];
        for k in &n.kids {
            let w: Vec<&str> = k.line.split(' ').collect();
            let r = match w.as_slice() {
                [v @ ("ip" | "ipv6"), "router", x, tag, ..] if *x == me => {
                    tags[(*v == "ipv6") as usize] = Some(tag.to_string());
                    Ok(())
                }
                [x, r @ ..] if *x == me => if_line(&mut f, r),
                ["link-params"] => LinkParams::parse(k).map(|l| f.link = Some(l)),
                ["no", x, r @ ..] if *x == me => no_if_line(&mut f, r),
                _ => continue,
            };
            if let Err(e) = r {
                bad.push(format!("{}: {}: {e}", n.line, k.line));
            }
        }
        for c in &mut out {
            let on = |t: &Option<String>| t.as_ref() == Some(&c.tag);
            (f.v4, f.v6) = (on(&tags[0]), on(&tags[1]));
            if f.v4 || f.v6 {
                c.ifs.insert(name.to_string(), f.clone());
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
            "always" => {
                r.always = true;
                i += 1;
                continue;
            }
            "metric" => r.metric = num(v, 0, 16777215)?,
            "route-map" => r.map = Some(v.ok_or(INCOMPLETE)?.to_string()),
            _ => return Err(UNKNOWN.into()),
        }
        i += 2;
    }
    Ok(r)
}

fn router_line(c: &mut Conf, n: &Node) -> R {
    let all: Vec<&str> = n.line.split(' ').collect();
    let v6 = |s: &str| match s {
        "ipv4" => Ok(false),
        "ipv6" => Ok(true),
        _ => Err(UNKNOWN.to_string()),
    };
    match all.as_slice() {
        ["net", s] => {
            let (area, sys) = parse_net(s)?;
            if !c.areas.is_empty() && c.sys != sys {
                return Err("all NETs of an area must have the same system id".into());
            }
            if c.areas.len() >= 3 {
                return Err("no more than 3 area addresses are possible".into());
            }
            c.sys = sys;
            if !c.areas.contains(&area) {
                c.areas.push(area);
            }
            return Ok(());
        }
        ["redistribute", af, r @ ..] => {
            let af = v6(af)?;
            let (src, r) = match r {
                ["table", t, r @ ..] => (Source::Table(num(Some(t), 1, 65535)?), r),
                [p, r @ ..] => (Source::Proto(parse_proto(p).ok_or_else(|| format!("unknown protocol '{p}'"))?), r),
                [] => return Err(INCOMPLETE.into()),
            };
            let (r, l) = split_level(r);
            if l == L12 && !c.fabric {
                return Err(INCOMPLETE.into());
            }
            c.redist.insert((af, src, l & L12 & if c.fabric { L2 } else { L12 }), redist(&r)?);
            return Ok(());
        }
        ["default-information", "originate", af, r @ ..] => {
            let (r, l) = split_level(r);
            if l == L12 && !c.fabric {
                return Err(INCOMPLETE.into());
            }
            c.default_info.insert((v6(af)?, if c.fabric { L2 } else { l }), redist(&r)?);
            return Ok(());
        }
        ["flex-algo", a] if !c.fabric => {
            let a = num(Some(a), 128, 255)?;
            let f = c.flex.entry(a).or_insert_with(|| FlexAlgoConf { priority: 128, ..Default::default() });
            for k in &n.kids {
                flex_line(f, &k.line.split(' ').collect::<Vec<_>>()).map_err(|e| format!("{}: {e}", k.line))?;
            }
            return Ok(());
        }
        ["segment-routing", "srv6"] if !c.fabric => {
            let mut s = Srv6Conf { segs_left: 3, end_pop: 3, h_encaps: 2, end_d: 5, ..Default::default() };
            for k in &n.kids {
                match k.line.split(' ').collect::<Vec<_>>()[..] {
                    ["locator", l] => s.locator = Some(l.into()),
                    ["interface", l] => s.interface = Some(l.into()),
                    ["node-msd"] => {
                        for m in &k.kids {
                            let w: Vec<&str> = m.line.split(' ').collect();
                            let to = match w[0] {
                                "max-segs-left" => &mut s.segs_left,
                                "max-end-pop" => &mut s.end_pop,
                                "max-h-encaps" => &mut s.h_encaps,
                                "max-end-d" => &mut s.end_d,
                                _ => return Err(format!("{}: {UNKNOWN}", m.line)),
                            };
                            *to = num(w.get(1), 0, 255)?;
                        }
                    }
                    _ => return Err(format!("{}: {UNKNOWN}", k.line)),
                }
            }
            c.srv6 = Some(s);
            return Ok(());
        }
        ["is-type", t] if !c.fabric => {
            c.is_type = match *t {
                "level-1" => L1,
                "level-2-only" => L2,
                "level-1-2" => L12,
                _ => return Err(UNKNOWN.into()),
            };
            return Ok(());
        }
        _ => {}
    }
    let (w, l) = split_level(&all);
    let levels = |l: u8| [L1, L2].into_iter().filter(move |x| l & x != 0).map(|x| x as usize - 1);
    match w.as_slice() {
        ["hostname", "dynamic"] => c.hostname = true,
        ["no", "hostname", "dynamic"] => c.hostname = false,
        ["set-overload-bit"] => c.overload = true,
        ["set-overload-bit", "on-startup", s] => c.overload_startup = num(Some(s), 0, 86400)?,
        ["log-adjacency-changes"] => c.log_adj = true,
        ["log-pdu-drops"] => c.log_drops = true,
        ["lsp-mtu", n] => c.lsp_mtu = num(Some(n), 128, 4352)?,
        ["lsp-gen-interval", n] => c.gen_interval.set(l, Some(num(Some(n), 1, 120)?)),
        ["lsp-refresh-interval", n] => c.refresh.set(l, num(Some(n), 1, 65235)?),
        ["max-lsp-lifetime", n] => c.lifetime.set(l, num(Some(n), 350, 65535)?),
        ["lsp-timers", "gen-interval", g, "refresh-interval", r, "max-lifetime", m] => {
            c.gen_interval.set(l, Some(num(Some(g), 1, 120)?));
            c.refresh.set(l, num(Some(r), 1, 65235)?);
            c.lifetime.set(l, num(Some(m), 350, 65535)?);
        }
        ["spf-interval", n] => c.spf_interval.set(l, num(Some(n), 1, 120)?),
        ["spf-delay-ietf", r @ ..] => {
            let v = |k: &str| num::<u64>(after(r, k).as_ref(), 0, 60000);
            c.ietf = Some(IetfConf { init: v("init-delay")?, short: v("short-delay")?, long: v("long-delay")?, holddown: v("holddown")?, learn: v("time-to-learn")? });
        }
        [k @ ("area-password" | "domain-password"), t, p, r @ ..] => {
            let snp = match r {
                [] => SnpAuth::None,
                ["authenticate", "snp", "send-only"] => SnpAuth::Send,
                ["authenticate", "snp", "validate"] => SnpAuth::Validate,
                _ => return Err(UNKNOWN.into()),
            };
            // OpenFabric is a level 2 network.
            c.auth[(*k == "domain-password") as usize] = LevelAuth { password: password(t, p)?, snp };
        }
        ["purge-originator"] => c.purge_originator = true,
        ["topology", t, r @ ..] => {
            let mt = mt_id(t).ok_or(UNKNOWN)?;
            if mt == MT_STD {
                return Err("the standard topology cannot be configured".into());
            }
            c.topologies.insert(mt, r == ["overload"]);
        }
        ["metric-style", s] => {
            (c.narrow, c.wide) = match *s {
                "narrow" => (true, false),
                "wide" => (false, true),
                "transition" => (true, true),
                _ => return Err(UNKNOWN.into()),
            }
        }
        ["advertise-high-metrics"] => c.high_metrics = true,
        ["advertise-passive-only"] => c.passive_only = true,
        ["attached-bit", "send"] => c.no_att_send = false,
        ["no", "attached-bit", "send"] => c.no_att_send = true,
        ["attached-bit", "receive", "ignore"] => c.att_ignore = true,
        ["admin-group-send-zero"] => c.zero_groups = true,
        ["asla-legacy-flag"] => c.asla_legacy = true,
        ["distribute", "link-state"] => c.te_give = true,
        ["mpls-te", "on"] => c.te = true,
        ["mpls-te", "export"] => c.te_export = true,
        ["mpls-te", "router-address", a] => c.te_router = Some(a.parse().map_err(|_| "expected A.B.C.D")?),
        ["mpls-te", "router-address", "ipv6", a] => c.te_router6 = Some(a.parse().map_err(|_| "expected X:X::X:X")?),
        ["mpls-te", "inter-as", r @ ..] => {
            c.te_inter_as = Some(match r {
                [] => 0,
                ["level-1"] => L1,
                ["level-1-2"] => L12,
                ["level-2-only"] => L2,
                _ => return Err(UNKNOWN.into()),
            });
        }
        ["mpls", "ldp-sync"] => c.ldp_sync = true,
        ["mpls", "ldp-sync", "holddown", n] => c.ldp_holddown = num(Some(n), 0, 10000)?,
        ["segment-routing", "on"] => c.sr.on = true,
        ["segment-routing", "global-block", a, b, r @ ..] => {
            let range = |a: &&str, b: &&str| -> Result<(u32, u32), String> {
                let (a, b) = (num(Some(a), 16, 1048575)?, num(Some(b), 16, 1048575)?);
                if b <= a { Err("the end of the label block is not after its start".into()) } else { Ok((a, b)) }
            };
            c.sr.srgb = range(a, b)?;
            if let ["local-block", a, b] = r {
                c.sr.srlb = range(a, b)?;
            }
            if c.sr.srgb.0 <= c.sr.srlb.1 && c.sr.srlb.0 <= c.sr.srgb.1 && r.is_empty() {
                // The default local block gives way.
                c.sr.srlb = (15000, 15999);
            }
        }
        ["segment-routing", "node-msd", n] => c.sr.msd = Some(num(Some(n), 1, 16)?),
        ["segment-routing", "prefix", p, r @ ..] => {
            let p: Prefix = p.parse()?;
            let (algo, r) = match r {
                ["algorithm", a, r @ ..] => (num(Some(a), 0, 255)?, r),
                r => (0, r),
            };
            let [kind @ ("absolute" | "index"), v, r @ ..] = r else { return Err(INCOMPLETE.into()) };
            let absolute = *kind == "absolute";
            let mut s = Sid { value: if absolute { num(Some(v), 16, 1048575)? } else { num(Some(v), 0, 65535)? }, absolute, ..Default::default() };
            for x in r {
                match *x {
                    "no-php-flag" => s.no_php = true,
                    "explicit-null" => (s.no_php, s.explicit_null) = (true, true),
                    "n-flag-clear" => s.not_node = true,
                    _ => return Err(UNKNOWN.into()),
                }
            }
            c.sr.sids.insert((p, algo), s);
        }
        ["spf", "prefix-priority", p, name] => c.spf_priority[priority(p)? as usize] = Some(name.to_string()),
        ["fast-reroute", "priority-limit", p] => {
            for i in levels(l) {
                c.lfa[i].limit = Some(priority(p)?);
            }
        }
        ["fast-reroute", "load-sharing", "disable"] => levels(l).for_each(|i| c.lfa[i].no_sharing = true),
        ["fast-reroute", "remote-lfa", "prefix-list", n] => levels(l).for_each(|i| c.lfa[i].remote_list = Some(n.to_string())),
        ["fast-reroute", "lfa", "tiebreaker", t, "index", n] => {
            let t = match *t {
                "downstream" => Tiebreak::Downstream,
                "lowest-backup-metric" => Tiebreak::LowestMetric,
                "node-protecting" => Tiebreak::NodeProtecting,
                _ => return Err(UNKNOWN.into()),
            };
            let n = num(Some(n), 1, 255)?;
            for i in levels(l) {
                c.lfa[i].tiebreak.push((n, t));
                c.lfa[i].tiebreak.sort_by_key(|x| x.0);
            }
        }
        ["fabric-tier", n] if c.fabric => c.tier = Some(num(Some(n), 0, 14)?),
        ["triggered-csnp-delay", n, r @ ..] if c.fabric => c.csnp_delay = Some((num(Some(n), 100, 10000)?, r == ["always"])),
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn priority(p: &str) -> Result<u8, String> {
    match p {
        "critical" => Ok(0),
        "high" => Ok(1),
        "medium" => Ok(2),
        _ => Err(UNKNOWN.into()),
    }
}

fn flex_line(f: &mut FlexAlgoConf, w: &[&str]) -> R {
    match w {
        ["advertise-definition"] => f.advertise = true,
        ["priority", n] => f.priority = num(Some(n), 0, 255)?,
        ["metric-type", t] => {
            f.metric = match *t {
                "igp" => MetricType::Igp,
                "te" => MetricType::Te,
                "delay" => MetricType::Delay,
                _ => return Err(UNKNOWN.into()),
            }
        }
        ["prefix-metric"] => f.prefix_metric = true,
        ["dataplane", "sr-mpls"] => f.mpls = true,
        ["dataplane", "srv6"] => f.srv6 = true,
        ["dataplane", "ip"] => f.ip = true,
        ["affinity", k, names @ ..] if !names.is_empty() => {
            let to = match *k {
                "exclude-any" => &mut f.exclude_any,
                "include-any" => &mut f.include_any,
                "include-all" => &mut f.include_all,
                _ => return Err(UNKNOWN.into()),
            };
            to.extend(names.iter().map(|n| n.to_string()));
        }
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn no_if_line(f: &mut IfConf, w: &[&str]) -> R {
    match w {
        ["hello", "padding"] => f.padding = Padding::Never,
        ["three-way-handshake"] => f.no_threeway = true,
        ["mpls", "ldp-sync"] => f.ldp_sync = Some(false),
        ["topology", t] => {
            f.no_mt.insert(mt_id(t).ok_or(UNKNOWN)?);
        }
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}

fn if_line(f: &mut IfConf, all: &[&str]) -> R {
    if let ["circuit-type", t] = all {
        f.circuit = match *t {
            "level-1" => L1,
            "level-2-only" => L2,
            "level-1-2" => L12,
            _ => return Err(UNKNOWN.into()),
        };
        return Ok(());
    }
    let (w, l) = split_level(all);
    match w.as_slice() {
        ["metric", n] => f.metric.set(l, num(Some(n), 0, 16777215)?),
        ["hello-interval", n] => f.hello.set(l, num(Some(n), 1, 600)?),
        ["hello-multiplier", n] => f.multiplier.set(l, num(Some(n), 2, 100)?),
        ["csnp-interval", n] => f.csnp.set(l, num(Some(n), 1, 600)?),
        ["psnp-interval", n] => f.psnp.set(l, num(Some(n), 1, 120)?),
        ["priority", n] => f.priority.set(l, num(Some(n), 0, 127)?),
        ["network", "point-to-point"] => f.p2p = true,
        ["passive"] => f.passive = true,
        ["password", t, p] => f.password = password(t, p)?,
        ["hello", "padding"] => f.padding = Padding::Always,
        ["hello", "padding", "during-adjacency-formation"] => f.padding = Padding::Forming,
        ["three-way-handshake"] => f.no_threeway = false,
        ["bfd"] => f.bfd = true,
        ["bfd", "profile", p] => f.bfd_profile = Some(p.to_string()),
        ["topology", t] => {
            f.no_mt.remove(&mt_id(t).ok_or(UNKNOWN)?);
        }
        ["mpls", "ldp-sync"] => f.ldp_sync = Some(true),
        ["mpls", "ldp-sync", "holddown", n] => f.ldp_holddown = Some(num(Some(n), 0, 10000)?),
        ["fast-reroute", r @ ..] => {
            for i in [L1, L2].into_iter().filter(|x| l & x != 0) {
                let q = &mut f.frr[i as usize - 1];
                match r {
                    ["lfa"] => q.lfa = true,
                    ["lfa", "exclude", "interface", n] => drop(q.exclude.insert(n.to_string())),
                    ["remote-lfa", "tunnel", "mpls-ldp"] => q.remote = true,
                    ["remote-lfa", "maximum-metric", n] => q.remote_max = Some(num(Some(n), 1, 16777215)?),
                    ["ti-lfa", r @ ..] => {
                        q.ti = true;
                        q.node = r.contains(&"node-protection");
                        q.link_fallback = r.contains(&"link-fallback");
                    }
                    _ => return Err(UNKNOWN.into()),
                }
            }
        }
        _ => return Err(UNKNOWN.into()),
    }
    Ok(())
}
