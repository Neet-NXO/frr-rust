//! The configuration: its commands, and how it is written.

use crate::debug::Debug;
use crate::engine::*;
use module_api::{CmdError, ConfigLine, Section, warn};
use proto_rt::cli::{num, parse};
use rib_api::Prefix;
use std::collections::BTreeMap;
use std::fmt::Write;
use std::net::IpAddr;

type Result = std::result::Result<(), CmdError>;

/// All that is configured, whether or not the VRF or interface exists.
#[derive(Default)]
pub struct Conf {
    /// The default VRF is `default`.
    pub vrfs: BTreeMap<String, Config>,
    pub ifs: BTreeMap<String, IfConfig>,
    pub debug: Debug,
}

fn vrf_of(l: &ConfigLine) -> &str {
    let p: Vec<&str> = l.parent(0).unwrap_or_default().split(' ').collect();
    match p[..] {
        ["vrf", v] | ["router", _, "vrf", v] => v,
        _ => "default",
    }
}

/// The words of a line if it is one for us: `no`, the section to treat it in,
/// and what follows `ip` or `router pim`.
fn ours(v6: bool, l: &ConfigLine) -> Option<(bool, Section, Vec<&str>)> {
    let (no, w) = l.words();
    let (ip, gm, router, sec) = if v6 { ("ipv6", "mld", "pim6", Section::Pim6) } else { ("ip", "igmp", "pim", Section::Pim) };
    match (l.section(), &w[..]) {
        (Section::Interface, [i, "pim" | "multicast", ..]) if *i == ip => Some((no, Section::Interface, w[1..].to_vec())),
        (Section::Interface, [i, g, ..]) if *i == ip && *g == gm => Some((no, Section::Interface, w[1..].to_vec())),
        (Section::Interface, [i, "mroute", ..]) if *i == ip => Some((no, Section::Interface, w[1..].to_vec())),
        (s, _) if s == sec => Some((no, sec, w)),
        (Section::Top, ["router", r]) if *r == router => Some((no, Section::Top, w)),
        (Section::Top, ["router", r, "vrf", _]) if *r == router => Some((no, Section::Top, w)),
        (Section::Top | Section::Vrf, [i, g, "watermark-warn", ..]) if *i == ip && *g == gm => Some((no, Section::Vrf, w[1..].to_vec())),
        (Section::Top | Section::Vrf, ["ip", "mroute", p, ..]) if !v6 && p.contains('/') => Some((no, Section::Vrf, w[1..].to_vec())),
        // Old forms of commands in `router pim`.
        (Section::Top | Section::Vrf, [i, "pim", ..]) if *i == ip => Some((no, sec, w[2..].to_vec())),
        (Section::Top | Section::Vrf, [i, "msdp" | "ssmpingd", ..]) if *i == ip && (!v6 || w[1] != "msdp") => Some((no, sec, w[1..].to_vec())),
        (Section::Top, ["debug", ..]) if Debug::default().configure(v6, no, &w[1..].join(" ")) => Some((no, Section::Top, w)),
        _ => None,
    }
}

pub fn wants(v6: bool, l: &ConfigLine) -> bool {
    // Two things can be turned off on an interface that has nothing else for us.
    ours(v6, l).is_some_and(|(no, s, w)| !no || s == Section::Interface && matches!(w[..], ["pim", "bsm" | "unicast-bsm"]))
}

/// Whether there is something to do because of it.
pub fn runs(v6: bool, l: &ConfigLine) -> bool {
    ours(v6, l).is_some_and(|(_, _, w)| !matches!(w[..], ["debug", ..] | ["igmp" | "mld", "watermark-warn", ..]))
}

fn addr(v6: bool, s: &str) -> std::result::Result<IpAddr, CmdError> {
    let a: IpAddr = parse(s, "address")?;
    if a.is_ipv6() == v6 { Ok(a) } else { Err(format!("'{s}' belongs to the other address family").into()) }
}
fn group(v6: bool, s: &str) -> std::result::Result<IpAddr, CmdError> {
    let g = addr(v6, s)?;
    if g.is_multicast() { Ok(g) } else { Err(format!("{g} is not a multicast group").into()) }
}
fn source(v6: bool, s: &[&str]) -> std::result::Result<Option<IpAddr>, CmdError> {
    Ok(match s {
        [] => None,
        [s] => Some(addr(v6, s)?).filter(|a| !a.is_unspecified()),
        _ => return Err(CmdError::Unknown),
    })
}
fn prefix(v6: bool, s: &str) -> std::result::Result<Prefix, CmdError> {
    let p: Prefix = parse(s, "prefix")?;
    if p.is_ipv6() == v6 { Ok(p) } else { Err(format!("'{s}' belongs to the other address family").into()) }
}
pub fn all_groups(v6: bool) -> Prefix {
    if v6 { "ff00::/8" } else { "224.0.0.0/4" }.parse().expect("valid")
}

/// `no` restores the default; otherwise one number is needed.
fn value<T: std::str::FromStr + PartialOrd + std::fmt::Display>(slot: &mut T, default: T, no: bool, w: &[&str], min: T, max: T) -> Result {
    match w {
        _ if no && w.len() <= 1 => *slot = default,
        [n] => *slot = num(n, min, max)?,
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}
fn optional<T: std::str::FromStr + PartialOrd + std::fmt::Display>(slot: &mut Option<T>, no: bool, w: &[&str], min: T, max: T) -> Result {
    match w {
        _ if no && w.len() <= 1 => *slot = None,
        [n] => *slot = Some(num(n, min, max)?),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}
fn name(slot: &mut Option<String>, no: bool, w: &[&str]) -> Result {
    match w {
        _ if no && w.len() <= 1 => *slot = None,
        [n] => *slot = Some(n.to_string()),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}
fn member<T: Ord>(set: &mut std::collections::BTreeSet<T>, no: bool, v: T) -> Result {
    if no {
        set.remove(&v);
    } else {
        set.insert(v);
    }
    Ok(())
}

/// `source <address A|interface IFNAME|loopback|any>`
fn select(v6: bool, w: &[&str]) -> std::result::Result<(AddrSelect, usize), CmdError> {
    Ok(match w {
        ["address", a, ..] => (AddrSelect::Address(addr(v6, a)?), 2),
        ["interface", i, ..] => (AddrSelect::Interface(i.to_string()), 2),
        ["loopback", ..] => (AddrSelect::Loopback, 1),
        ["any", ..] => (AddrSelect::Any, 1),
        _ => return Err("expected: address, interface, loopback or any".into()),
    })
}
fn select_text(s: &AddrSelect) -> String {
    match s {
        AddrSelect::Loopback => String::new(),
        AddrSelect::Any => " source any".into(),
        AddrSelect::Interface(i) => format!(" source interface {i}"),
        AddrSelect::Address(a) => format!(" source address {a}"),
    }
}

fn interface(c: &mut IfConfig, v6: bool, no: bool, w: &[&str]) -> Result {
    match w {
        ["pim"] => (c.pim, c.mode) = (!no, Mode::Sparse),
        ["pim", m @ ("sm" | "ssm" | "dm" | "sm-dm")] => {
            c.pim = !no;
            c.mode = match *m {
                _ if no => Mode::Sparse,
                "ssm" => Mode::Ssm,
                "dm" => Mode::Dense,
                "sm-dm" => Mode::SparseDense,
                _ => Mode::Sparse,
            };
        }
        ["pim", "passive"] => c.passive = !no,
        ["pim", "active-active"] => c.active_active = !no,
        ["pim", "bsm"] => c.bsm = !no,
        ["pim", "unicast-bsm"] => c.unicast_bsm = !no,
        ["pim", "drpriority", w @ ..] => return value(&mut c.dr_priority, 1, no, w, 0, u32::MAX),
        ["pim", "hello", ..] if no => (c.hello, c.hold) = (30, None),
        ["pim", "hello", h] => (c.hello, c.hold) = (num(h, 1, 65535)?, None),
        ["pim", "hello", h, t] => (c.hello, c.hold) = (num(h, 1, 65535)?, Some(num(t, 1, 65535)?)),
        ["pim", "bfd"] => c.bfd = if no { None } else { Some(c.bfd.take().unwrap_or_default()) },
        ["pim", "bfd", "profile", ..] if no => {
            if let Some(b) = &mut c.bfd {
                b.profile = None;
            }
        }
        ["pim", "bfd", "profile", p] => c.bfd.get_or_insert_default().profile = Some(p.to_string()),
        ["pim", "bfd", m, rx, tx] => {
            let t = (num(m, 2, 255)?, num(rx, 1, 65535)?, num(tx, 1, 65535)?);
            c.bfd = (!no).then(|| BfdConfig { timers: Some(t), ..Default::default() });
        }
        ["pim", "use-source", ..] if no => c.use_source = None,
        ["pim", "use-source", a] => c.use_source = Some(addr(v6, a)?),
        ["pim", "allow-rp"] => c.allow_rp = (!no).then_some(None),
        ["pim", "allow-rp", "rp-list", l] => c.allow_rp = (!no).then(|| Some(l.to_string())),
        ["pim", "allowed-neighbors", ..] if no => c.allowed_neighbors = None,
        ["pim", "allowed-neighbors", "prefix-list", l] => c.allowed_neighbors = Some(l.to_string()),
        ["pim", "assert-interval", w @ ..] => return value(&mut c.assert_interval, 180_000, no, w, 1000, 86_400_000),
        ["pim", "assert-override-interval", w @ ..] => return optional(&mut c.assert_override, no, w, 1000, 86_400_000),
        ["pim", "override-interval", w @ ..] => return value(&mut c.override_interval, 2500, no, w, 0, 65535),
        ["pim", "join-prune-interval", w @ ..] => return optional(&mut c.join_prune, no, w, 5, 600),
        ["multicast", "boundary", "oil", w @ ..] => return name(&mut c.boundary_oil, no, w),
        ["multicast", "boundary", w @ ..] => return name(&mut c.boundary, no, w),
        ["mroute", oif, g, s @ ..] => {
            let r = (oif.to_string(), group(v6, g)?, source(v6, s)?);
            return member(&mut c.mroutes, no, r);
        }
        ["igmp" | "mld", w @ ..] => return gm(c, v6, no, w),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

fn gm(c: &mut IfConfig, v6: bool, no: bool, w: &[&str]) -> Result {
    let m = &mut c.igmp;
    let join = |w: &[&str]| -> std::result::Result<_, CmdError> {
        match w {
            [g, s @ ..] => Ok((group(v6, g)?, source(v6, s)?)),
            _ => Err(CmdError::Unknown),
        }
    };
    match w {
        [] => c.gm = !no,
        ["version", ..] if no => m.version = None,
        ["version", v] => {
            let (min, max) = if v6 { (1, 2) } else { (2, 3) };
            let n: u8 = num(v, min, max)?;
            m.version = (n != max).then_some(n);
        }
        ["query-interval", w @ ..] => return value(&mut m.query_interval, 125, no, w, 1, 65535),
        // The other name is FRR's, too; both count tenths of seconds.
        ["query-max-response-time" | "query-max-response-time-dsec", w @ ..] => return value(&mut m.max_response, 100, no, w, 1, 65535),
        ["last-member-query-interval", w @ ..] => return value(&mut m.last_member_interval, 10, no, w, 1, 65535),
        ["last-member-query-count", w @ ..] => return optional(&mut m.last_member_count, no, w, 1, 255),
        ["robustness", w @ ..] => return value(&mut m.robustness, 2, no, w, 1, 255),
        ["max-sources", w @ ..] => return value(&mut m.max_sources, u32::MAX, no, w, 0, u32::MAX),
        ["max-groups", w @ ..] => return value(&mut m.max_groups, u32::MAX, no, w, 0, u32::MAX),
        ["immediate-leave"] => m.immediate_leave = !no,
        ["require-router-alert"] => m.require_router_alert = !no,
        ["access-list", w @ ..] => return name(&mut m.access_list, no, w),
        ["route-map", w @ ..] => return name(&mut m.route_map, no, w),
        ["proxy"] if !v6 => m.proxy = !no,
        ["proxy", "route-map", w @ ..] if !v6 => return name(&mut m.proxy_route_map, no, w),
        ["join-group" | "join", w @ ..] => return member(&mut m.joins, no, join(w)?),
        ["static-group", w @ ..] => return member(&mut m.statics, no, join(w)?),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

/// Commands of `router pim` that FRR has for all VRFs together.
fn is_global(w: &[&str]) -> bool {
    matches!(w, ["join-prune-interval" | "register-suppress-time" | "packets", ..])
}

fn add_rp(c: &mut Config, v6: bool, a: IpAddr, r: RpRange) -> Result {
    if a.is_unspecified() {
        return Err(format!("Bad RP address specified: {a}").into());
    }
    let list = matches!(r, RpRange::List(_));
    let other = c.rps.iter().any(|x| x.0 != a && x.1 == r);
    match &r {
        RpRange::Prefix(p) => {
            if !all_groups(v6).contains(p.addr()) || p.len() < all_groups(v6).len() {
                return Err(format!("Bad group address specified: {p}").into());
            }
            if other {
                return Err("Group range specified cannot exact match another".into());
            }
        }
        RpRange::List(_) if other => return Err("The same prefix-list cannot be applied to multiple RPs".into()),
        _ => {}
    }
    // An RP has one prefix list, or any number of ranges.
    c.rps.retain(|x| x.0 != a || !list && matches!(x.1, RpRange::Prefix(_)));
    c.rps.insert((a, r));
    Ok(())
}

fn router(c: &mut Config, v6: bool, no: bool, w: &[&str]) -> Result {
    match w {
        ["rp", "keep-alive-timer", w @ ..] => return optional(&mut c.rp_keep_alive, no, w, 1, 65535),
        ["rp", a, "prefix-list", l] => {
            let (a, r) = (addr(v6, a)?, RpRange::List(l.to_string()));
            if !no {
                return add_rp(c, v6, a, r);
            }
            c.rps.remove(&(a, r));
        }
        ["rp", a, rest @ ..] if rest.len() < 2 => {
            let g = rest.first().map_or(Ok(all_groups(v6)), |g| prefix(v6, g))?;
            let (a, r) = (addr(v6, a)?, RpRange::Prefix(g));
            if !no {
                return add_rp(c, v6, a, r);
            }
            c.rps.remove(&(a, r));
        }
        ["join-prune-interval", w @ ..] => return value(&mut c.join_prune, 60, no, w, 1, 65535),
        ["keep-alive-timer", w @ ..] => return value(&mut c.keep_alive, 210, no, w, 1, 65535),
        ["register-suppress-time", w @ ..] => return value(&mut c.register_suppress, 60, no, w, 1, 65535),
        ["packets", w @ ..] => return value(&mut c.packets, 3, no, w, 1, 255),
        ["register-accept-list", l] => c.register_accept = (!no).then(|| l.to_string()),
        ["ssm", "prefix-list", w @ ..] => return name(&mut c.ssm_list, no, w),
        ["dm", "prefix-list", w @ ..] => return name(&mut c.dm_list, no, w),
        ["join-filter", "route-map", w @ ..] => return name(&mut c.join_filter, no, w),
        ["send-v6-secondary"] => c.v6_secondary = !no,
        ["spt-switchover", "infinity-and-beyond"] => c.spt = if no { Spt::Immediate } else { Spt::Never },
        ["spt-switchover", "infinity-and-beyond", "prefix-list", l] => c.spt = if no { Spt::Immediate } else { Spt::NeverFor(l.to_string()) },
        ["ecmp"] => {
            c.ecmp = !no;
            c.ecmp_rebalance &= !no;
        }
        ["ecmp", "rebalance"] => c.ecmp_rebalance = !no,
        ["ssmpingd", w @ ..] => {
            let a = source(v6, w)?.unwrap_or(if v6 { IpAddr::from([0u16; 8]) } else { IpAddr::from([0u8; 4]) });
            return member(&mut c.ssmpingd, no, a);
        }
        ["mlag", ..] if no && !v6 => c.mlag = None,
        ["mlag", peerlink, "role", role, "state", state @ ("up" | "down"), "addr", a] if !v6 => {
            let role = match *role {
                "primary" => Role::Primary,
                "secondary" => Role::Secondary,
                _ => return Err("the role is primary or secondary".into()),
            };
            c.mlag = Some(MlagConfig { peerlink: peerlink.to_string(), role, up: *state == "up", addr: addr(false, a)? });
        }
        ["mlag", ..] if !v6 => return Err("expected: mlag INTERFACE role <primary|secondary> state <up|down> addr A.B.C.D".into()),
        ["rpf-lookup-mode", w @ ..] => {
            let (mode, w) = match w {
                ["urib-only", w @ ..] => (Some(RpfMode::UnicastOnly), w),
                ["mrib-only", w @ ..] => (Some(RpfMode::MulticastOnly), w),
                ["mrib-then-urib", w @ ..] => (Some(RpfMode::MulticastFirst), w),
                ["lower-distance", w @ ..] => (Some(RpfMode::LowerDistance), w),
                ["longer-prefix", w @ ..] => (Some(RpfMode::LongerPrefix), w),
                _ => (None, w),
            };
            let mut key = (String::new(), String::new());
            for p in w.chunks(2) {
                match p {
                    ["group-list", l] => key.0 = l.to_string(),
                    ["source-list", l] => key.1 = l.to_string(),
                    _ => return Err(CmdError::Unknown),
                }
            }
            match mode {
                _ if no => drop(c.rpf_modes.remove(&key)),
                Some(m) => drop(c.rpf_modes.insert(key, m)),
                None => return Err(CmdError::Unknown),
            }
        }
        ["bsr", w @ ..] => return bsr(c, v6, no, w),
        ["embedded-rp"] if v6 => c.embedded.on = !no,
        ["embedded-rp", "group-list", w @ ..] if v6 => return name(&mut c.embedded.list, no, w),
        ["embedded-rp", "limit", w @ ..] if v6 => return optional(&mut c.embedded.limit, no, w, 1, u32::MAX),
        ["autorp", w @ ..] if !v6 => return autorp(&mut c.autorp, no, w),
        ["msdp", w @ ..] if !v6 => return msdp(&mut c.msdp, no, w),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

fn bsr(c: &mut Config, v6: bool, no: bool, w: &[&str]) -> Result {
    let bsr = match w {
        ["candidate-rp", "group", p] => {
            let p = prefix(v6, p)?;
            if !p.addr().is_multicast() {
                return Err(format!("{p} is not a range of multicast groups").into());
            }
            return member(&mut c.cand_rp_groups, no, p);
        }
        ["candidate-bsr", ..] => true,
        ["candidate-rp", ..] => false,
        _ => return Err(CmdError::Unknown),
    };
    if no {
        if bsr {
            c.cand_bsr = None;
        } else {
            c.cand_rp = None;
        }
        return Ok(());
    }
    let (mut prio, mut interval, mut source) = (if bsr { 64 } else { 192 }, 60, AddrSelect::Loopback);
    let mut w = &w[1..];
    while !w.is_empty() {
        let n;
        match w {
            ["priority", p, ..] => (prio, n) = (num(p, 0, 255)?, 2),
            ["interval", i, ..] if !bsr => (interval, n) = (num(i, 1, u32::MAX)?, 2),
            ["source", rest @ ..] => {
                let (s, k) = select(v6, rest)?;
                (source, n) = (s, k + 1);
            }
            _ => return Err(CmdError::Unknown),
        }
        w = &w[n..];
    }
    if bsr {
        c.cand_bsr = Some(CandidateBsr { prio, source });
    } else {
        c.cand_rp = Some(CandidateRp { prio, interval, source });
    }
    Ok(())
}

fn autorp(a: &mut AutoRpConfig, no: bool, w: &[&str]) -> Result {
    let d = AutoRpConfig::default();
    match w {
        ["discovery"] => a.discovery = !no,
        ["announce", rp, rest @ ..] if rp.contains('.') => {
            let rp = addr(false, rp)?;
            let range = match rest {
                ["group-list", l] => RpRange::List(l.to_string()),
                [p] => RpRange::Prefix(prefix(false, p)?),
                [] if no => {
                    a.announce.remove(&rp);
                    return Ok(());
                }
                _ => return Err(CmdError::Unknown),
            };
            if no {
                a.announce.remove(&rp);
            } else {
                // One range or list for each address.
                a.announce.insert(rp, [range].into());
            }
        }
        [what @ ("announce" | "send-rp-discovery"), rest @ ..] if matches!(rest, ["scope" | "interval" | "holdtime", ..]) => {
            let announce = *what == "announce";
            for p in rest.chunks(2) {
                let [k, v] = p else { return Err(CmdError::Unknown) };
                match (*k, announce) {
                    ("scope", true) => a.announce_scope = if no { d.announce_scope } else { num(v, 1, 255)? },
                    ("interval", true) => a.announce_interval = if no { d.announce_interval } else { num(v, 1, 65535)? },
                    ("holdtime", true) => a.announce_holdtime = if no { None } else { Some(num(v, 0, 65535)?) },
                    ("scope", _) => a.discovery_scope = if no { d.discovery_scope } else { num(v, 0, 255)? },
                    ("interval", _) => a.discovery_interval = if no { d.discovery_interval } else { num(v, 1, 65535)? },
                    ("holdtime", _) => a.discovery_holdtime = if no { d.discovery_holdtime } else { num(v, 0, 65535)? },
                    _ => return Err(CmdError::Unknown),
                }
            }
        }
        ["send-rp-discovery", ..] if no => a.mapping = None,
        ["send-rp-discovery"] => a.mapping = Some(AddrSelect::Loopback),
        ["send-rp-discovery", "source", s @ ..] => a.mapping = Some(select(false, s)?.0),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

fn msdp(m: &mut MsdpConfig, no: bool, w: &[&str]) -> Result {
    let known = |m: &MsdpConfig, a: &IpAddr| m.peers.contains_key(a) || m.mesh.values().any(|g| g.members.contains(a));
    match w {
        ["log", "neighbor-events"] => m.log_neighbors = !no,
        ["log", "sa-events"] => m.log_sources = !no,
        ["shutdown"] => m.shutdown = !no,
        ["originator-id", ..] if no => m.originator = None,
        ["originator-id", a] => m.originator = Some(addr(false, a)?),
        ["timers", ..] if no => (m.keepalive, m.hold, m.retry) = (60, 75, 30),
        ["timers", ka, hold, r @ ..] if r.len() < 2 => {
            let retry = r.first().map_or(Ok(30), |r| num(r, 1, 65535))?;
            (m.keepalive, m.hold, m.retry) = (num(ka, 1, 65535)?, num(hold, 1, 65535)?, retry);
        }
        ["mesh-group", g] if no => drop(m.mesh.remove(*g)),
        ["mesh-group", g, "member", a] => {
            let a = addr(false, a)?;
            if no {
                if let Some(x) = m.mesh.get_mut(*g) {
                    x.members.remove(&a);
                }
            } else {
                if let Some((n, _)) = m.mesh.iter().find(|(n, x)| n != g && x.members.contains(&a)) {
                    warn!("msdp mesh-group {g}: {a} is a member of the mesh group {n} as well");
                }
                m.mesh.entry(g.to_string()).or_default().members.insert(a);
            }
        }
        ["mesh-group", g, "source", a @ ..] => {
            if no {
                if let Some(x) = m.mesh.get_mut(*g) {
                    x.source = None;
                }
            } else {
                let [a] = a else { return Err(CmdError::Unknown) };
                m.mesh.entry(g.to_string()).or_default().source = Some(addr(false, a)?);
            }
        }
        ["peer", a, rest @ ..] => {
            let a = addr(false, a)?;
            match rest {
                ["source", s, r @ ..] if !no => {
                    let asn = match r {
                        [] => None,
                        ["as", n] => Some(num(n, 1, u32::MAX)?),
                        _ => return Err(CmdError::Unknown),
                    };
                    let p = m.peers.entry(a).or_default();
                    (p.source, p.asn) = (Some(addr(false, s)?), asn);
                }
                [] | ["source", ..] if no => drop(m.peers.remove(&a)),
                ["password", p] if !no => m.peers.entry(a).or_default().password = Some(p.to_string()),
                ["password", ..] if no => {
                    if let Some(p) = m.peers.get_mut(&a) {
                        p.password = None;
                    }
                }
                ["sa-filter", l, dir @ ("in" | "out")] => {
                    if no && !known(m, &a) {
                        return Ok(());
                    }
                    let p = m.peers.entry(a).or_default();
                    let slot = if *dir == "in" { &mut p.filter_in } else { &mut p.filter_out };
                    *slot = (!no).then(|| l.to_string());
                }
                ["sa-limit", w @ ..] => return optional(&mut m.peers.entry(a).or_default().limit, no, w, 1, u32::MAX - 1),
                _ => return Err(CmdError::Unknown),
            }
        }
        _ => return Err(CmdError::Unknown),
    }
    m.mesh.retain(|_, g| g.source.is_some() || !g.members.is_empty());
    m.peers.retain(|_, p| *p != MsdpPeer::default());
    Ok(())
}

fn vrf_line(c: &mut Config, no: bool, w: &[&str]) -> Result {
    match w {
        ["igmp" | "mld", "watermark-warn", w @ ..] => optional(&mut c.watermark, no, w, 1, 65535),
        ["mroute", p, hop, rest @ ..] => {
            let p = prefix(false, p)?;
            let hop = hop.parse().map_or_else(|_| MribHop::Interface(hop.to_string()), MribHop::Gateway);
            let mut via = MribVia::default();
            let mut rest = rest;
            while !rest.is_empty() {
                rest = match (rest, &mut via.bfd) {
                    (["metric", m, r @ ..], _) => {
                        via.metric = num(m, 0, u32::MAX)?;
                        r
                    }
                    (["bfd", r @ ..], b) => {
                        b.get_or_insert_default();
                        r
                    }
                    (["multi-hop", r @ ..], Some(b)) => {
                        b.multihop = true;
                        r
                    }
                    (["source", a, r @ ..], Some(b)) => {
                        b.source = Some(addr(false, a)?);
                        r
                    }
                    (["profile", p, r @ ..], Some(b)) => {
                        b.profile = Some(p.to_string());
                        r
                    }
                    ([d, r @ ..], _) if d.bytes().all(|c| c.is_ascii_digit()) => {
                        via.distance = num(d, 1, 255)?;
                        r
                    }
                    _ => return Err(CmdError::Unknown),
                };
            }
            if via.bfd.is_some() && matches!(hop, MribHop::Interface(_)) {
                return Err("BFD needs a gateway".into());
            }
            if no {
                if let Some(e) = c.mrib.get_mut(&p) {
                    e.remove(&hop);
                    if e.is_empty() {
                        c.mrib.remove(&p);
                    }
                }
            } else {
                c.mrib.entry(p).or_default().insert(hop, via);
            }
            Ok(())
        }
        _ => Err(CmdError::Unknown),
    }
}

/// What a line has changed.
pub enum Changed {
    Vrf(String),
    AllVrfs,
    Interface(String),
    Debug,
}

impl Conf {
    pub fn configure(&mut self, v6: bool, l: &ConfigLine) -> std::result::Result<Changed, CmdError> {
        let (no, section, w) = ours(v6, l).ok_or(CmdError::Unknown)?;
        match section {
            Section::Interface => {
                let n = l.parent(0).and_then(|p| p.split(' ').nth(1)).ok_or(CmdError::Unknown)?;
                let c = self.ifs.entry(n.into()).or_insert_with(|| IfConfig::new(v6));
                let r = interface(c, v6, no, &w);
                if *c == IfConfig::new(v6) {
                    self.ifs.remove(n);
                }
                r.map(|_| Changed::Interface(n.into()))
            }
            Section::Vrf => {
                let v = vrf_of(l);
                vrf_line(self.vrfs.entry(v.into()).or_default(), no, &w).map(|_| Changed::Vrf(v.into()))
            }
            Section::Top if w[0] == "debug" => {
                self.debug.configure(v6, no, &w[1..].join(" "));
                Ok(Changed::Debug)
            }
            Section::Top => {
                let v = w.get(3).copied().unwrap_or("default");
                let c = self.vrfs.entry(v.into()).or_default();
                if no {
                    // The lines of the VRF section stay.
                    *c = Config { watermark: c.watermark, mrib: std::mem::take(&mut c.mrib), ..Config::default() };
                }
                Ok(Changed::Vrf(v.into()))
            }
            _ if is_global(&w) => router(self.vrfs.entry("default".into()).or_default(), v6, no, &w).map(|_| Changed::AllVrfs),
            _ => {
                let v = vrf_of(l);
                if w[0] == "mlag" && v != "default" {
                    return Err("VXLAN tunnels end in the default VRF only".into());
                }
                router(self.vrfs.entry(v.into()).or_default(), v6, no, &w).map(|_| Changed::Vrf(v.into()))
            }
        }
    }

    /// The configuration of a VRF with what applies to all.
    pub fn effective(&self, vrf: &str) -> Config {
        let mut c = self.vrfs.get(vrf).cloned().unwrap_or_default();
        if let Some(d) = self.vrfs.get("default") {
            (c.join_prune, c.register_suppress, c.packets) = (d.join_prune, d.register_suppress, d.packets);
        }
        c
    }

    pub fn text(&self, v6: bool) -> String {
        let mut s = self.debug.config(v6);
        for (n, c) in &self.vrfs {
            let ind = if n == "default" { "" } else { " " };
            let mut t = String::new();
            if let Some(w) = c.watermark {
                let _ = writeln!(t, "{ind}{} watermark-warn {w}", if v6 { "ipv6 mld" } else { "ip igmp" });
            }
            for (p, hops) in &c.mrib {
                for (h, via) in hops {
                    let h = match h {
                        MribHop::Gateway(a) => a.to_string(),
                        MribHop::Interface(i) => i.clone(),
                    };
                    let _ = write!(t, "{ind}ip mroute {p} {h}");
                    if via.distance != 1 {
                        let _ = write!(t, " {}", via.distance);
                    }
                    if via.metric != 0 {
                        let _ = write!(t, " metric {}", via.metric);
                    }
                    if let Some(b) = &via.bfd {
                        t.push_str(if b.multihop { " bfd multi-hop" } else { " bfd" });
                        if let Some(a) = b.source {
                            let _ = write!(t, " source {a}");
                        }
                        if let Some(p) = &b.profile {
                            let _ = write!(t, " profile {p}");
                        }
                    }
                    t.push('\n');
                }
            }
            if !t.is_empty() && n != "default" {
                let _ = write!(s, "vrf {n}\n{t}exit-vrf\n!\n");
            } else if !t.is_empty() {
                let _ = write!(s, "{t}!\n");
            }
        }
        for (n, c) in &self.ifs {
            let _ = write!(s, "interface {n}\n{}exit\n!\n", interface_text(c, v6));
        }
        for (n, c) in &self.vrfs {
            let t = router_text(c, v6);
            if !t.is_empty() {
                let vrf = if n == "default" { String::new() } else { format!(" vrf {n}") };
                let _ = write!(s, "router {}{vrf}\n{t}exit\n!\n", if v6 { "pim6" } else { "pim" });
            }
        }
        s
    }
}

fn interface_text(c: &IfConfig, v6: bool) -> String {
    let mut s = String::new();
    let (ip, gm) = if v6 { ("ipv6", "mld") } else { ("ip", "igmp") };
    let m = &c.igmp;
    macro_rules! line { ($($t:tt)*) => {{ let _ = writeln!(s, " {ip} {}", format_args!($($t)*)); }}; }
    if c.pim {
        line!("pim{}", match c.mode {
            Mode::Sparse => "",
            Mode::Ssm => " ssm",
            Mode::Dense => " dm",
            Mode::SparseDense => " sm-dm",
        });
    }
    if let Some(r) = &m.route_map {
        line!("{gm} route-map {r}");
    }
    if let Some(r) = &m.access_list {
        line!("{gm} access-list {r}");
    }
    if let Some(r) = &m.proxy_route_map {
        line!("{gm} proxy route-map {r}");
    }
    if m.proxy {
        line!("{gm} proxy");
    }
    if m.max_sources != u32::MAX {
        line!("{gm} max-sources {}", m.max_sources);
    }
    if m.max_groups != u32::MAX {
        line!("{gm} max-groups {}", m.max_groups);
    }
    if m.immediate_leave {
        line!("{gm} immediate-leave");
    }
    if let Some(l) = &c.allowed_neighbors {
        line!("pim allowed-neighbors prefix-list {l}");
    }
    if c.dr_priority != 1 {
        line!("pim drpriority {}", c.dr_priority);
    }
    if (c.hello, c.hold) != (30, None) {
        line!("pim hello {}{}", c.hello, c.hold.map(|h| format!(" {h}")).unwrap_or_default());
    }
    if c.gm {
        line!("{gm}");
    }
    if m.require_router_alert {
        line!("{gm} require-router-alert");
    }
    if let Some(v) = m.version {
        line!("{gm} version {v}");
    }
    if m.max_response != 100 {
        line!("{gm} query-max-response-time {}", m.max_response);
    }
    if m.query_interval != 125 {
        line!("{gm} query-interval {}", m.query_interval);
    }
    if m.robustness != 2 {
        line!("{gm} robustness {}", m.robustness);
    }
    if let Some(n) = m.last_member_count {
        line!("{gm} last-member-query-count {n}");
    }
    if m.last_member_interval != 10 {
        line!("{gm} last-member-query-interval {}", m.last_member_interval);
    }
    let sg = |g: &IpAddr, s: &Option<IpAddr>| s.map_or_else(|| g.to_string(), |s| format!("{g} {s}"));
    for (g, s) in &m.joins {
        line!("{gm} join-group {}", sg(g, s));
    }
    for (g, s) in &m.statics {
        line!("{gm} static-group {}", sg(g, s));
    }
    if let Some(n) = c.join_prune {
        line!("pim join-prune-interval {n}");
    }
    if c.assert_interval != 180_000 {
        line!("pim assert-interval {}", c.assert_interval);
    }
    if let Some(n) = c.assert_override {
        line!("pim assert-override-interval {n}");
    }
    if c.override_interval != 2500 {
        line!("pim override-interval {}", c.override_interval);
    }
    if let Some(a) = c.use_source {
        line!("pim use-source {a}");
    }
    if let Some(l) = &c.allow_rp {
        line!("pim allow-rp{}", l.as_ref().map(|l| format!(" rp-list {l}")).unwrap_or_default());
    }
    if c.active_active {
        line!("pim active-active");
    }
    if let Some(l) = &c.boundary_oil {
        line!("multicast boundary oil {l}");
    }
    if let Some(l) = &c.boundary {
        line!("multicast boundary {l}");
    }
    if c.passive {
        line!("pim passive");
    }
    for (oif, g, src) in &c.mroutes {
        line!("mroute {oif} {}", sg(g, src));
    }
    if !c.bsm {
        let _ = writeln!(s, " no {ip} pim bsm");
    }
    if !c.unicast_bsm {
        let _ = writeln!(s, " no {ip} pim unicast-bsm");
    }
    if let Some(b) = &c.bfd {
        match b.timers {
            Some((m, rx, tx)) => line!("pim bfd {m} {rx} {tx}"),
            None => line!("pim bfd"),
        }
        if let Some(p) = &b.profile {
            line!("pim bfd profile {p}");
        }
    }
    s
}

fn router_text(c: &Config, v6: bool) -> String {
    let mut s = String::new();
    macro_rules! line { ($($t:tt)*) => {{ let _ = writeln!(s, " {}", format_args!($($t)*)); }}; }
    if let Some(m) = &c.mlag {
        line!("mlag {} role {} state {} addr {}", m.peerlink, m.role.name().to_lowercase(), if m.up { "up" } else { "down" }, m.addr);
    }
    let m = &c.msdp;
    for (a, p) in &m.peers {
        if let Some(l) = p.source {
            line!("msdp peer {a} source {l}{}", p.asn.map(|n| format!(" as {n}")).unwrap_or_default());
        }
        if let Some(k) = &p.password {
            line!("msdp peer {a} password {k}");
        }
        if let Some(l) = &p.filter_in {
            line!("msdp peer {a} sa-filter {l} in");
        }
        if let Some(l) = &p.filter_out {
            line!("msdp peer {a} sa-filter {l} out");
        }
        if let Some(n) = p.limit {
            line!("msdp peer {a} sa-limit {n}");
        }
    }
    if let Some(a) = m.originator {
        line!("msdp originator-id {a}");
    }
    if (m.keepalive, m.hold, m.retry) != (60, 75, 30) {
        // In the order of the command. FRR writes the two the wrong way round.
        line!("msdp timers {} {}{}", m.keepalive, m.hold, if m.retry != 30 { format!(" {}", m.retry) } else { String::new() });
    }
    if m.log_neighbors {
        line!("msdp log neighbor-events");
    }
    if m.log_sources {
        line!("msdp log sa-events");
    }
    if m.shutdown {
        line!("msdp shutdown");
    }
    for (n, g) in &m.mesh {
        if let Some(a) = g.source {
            line!("msdp mesh-group {n} source {a}");
        }
        for a in &g.members {
            line!("msdp mesh-group {n} member {a}");
        }
    }
    if !c.v6_secondary {
        line!("no send-v6-secondary");
    }
    if c.embedded.on {
        line!("embedded-rp");
    }
    if let Some(n) = c.embedded.limit {
        line!("embedded-rp limit {n}");
    }
    if let Some(l) = &c.embedded.list {
        line!("embedded-rp group-list {l}");
    }
    for (a, r) in &c.rps {
        match r {
            RpRange::Prefix(p) => line!("rp {a} {p}"),
            RpRange::List(l) => line!("rp {a} prefix-list {l}"),
        }
    }
    if !v6 {
        autorp_text(&mut s, &c.autorp);
    }
    if let Some(r) = &c.cand_rp {
        let prio = if r.prio != 192 { format!(" priority {}", r.prio) } else { String::new() };
        let interval = if r.interval != 60 { format!(" interval {}", r.interval) } else { String::new() };
        line!("bsr candidate-rp{prio}{interval}{}", select_text(&r.source));
    }
    for p in &c.cand_rp_groups {
        line!("bsr candidate-rp group {p}");
    }
    if let Some(b) = &c.cand_bsr {
        let prio = if b.prio != 64 { format!(" priority {}", b.prio) } else { String::new() };
        line!("bsr candidate-bsr{prio}{}", select_text(&b.source));
    }
    if c.register_suppress != 60 {
        line!("register-suppress-time {}", c.register_suppress);
    }
    if c.join_prune != 60 {
        line!("join-prune-interval {}", c.join_prune);
    }
    if c.packets != 3 {
        line!("packets {}", c.packets);
    }
    if c.keep_alive != 210 {
        line!("keep-alive-timer {}", c.keep_alive);
    }
    if let Some(n) = c.rp_keep_alive {
        line!("rp keep-alive-timer {n}");
    }
    for (what, l) in [("ssm prefix-list", &c.ssm_list), ("dm prefix-list", &c.dm_list), ("register-accept-list", &c.register_accept)] {
        if let Some(l) = l {
            line!("{what} {l}");
        }
    }
    match &c.spt {
        Spt::Immediate => {}
        Spt::Never => line!("spt-switchover infinity-and-beyond"),
        Spt::NeverFor(l) => line!("spt-switchover infinity-and-beyond prefix-list {l}"),
    }
    if c.ecmp_rebalance {
        line!("ecmp rebalance");
    } else if c.ecmp {
        line!("ecmp");
    }
    for a in &c.ssmpingd {
        line!("ssmpingd {a}");
    }
    for ((g, src), mode) in &c.rpf_modes {
        let mode = match mode {
            RpfMode::UnicastOnly => "urib-only",
            RpfMode::MulticastOnly => "mrib-only",
            RpfMode::MulticastFirst => "mrib-then-urib",
            RpfMode::LowerDistance => "lower-distance",
            RpfMode::LongerPrefix => "longer-prefix",
        };
        let list = |k: &str, l: &String| if l.is_empty() { String::new() } else { format!(" {k} {l}") };
        line!("rpf-lookup-mode {mode}{}{}", list("group-list", g), list("source-list", src));
    }
    if let Some(r) = &c.join_filter {
        line!("join-filter route-map {r}");
    }
    s
}

fn autorp_text(s: &mut String, a: &AutoRpConfig) {
    let d = AutoRpConfig::default();
    let timers = |what: &str, i: (u16, u16), sc: (u8, u8), h: Option<u16>| {
        let mut t = String::new();
        if i.0 != i.1 {
            let _ = write!(t, " interval {}", i.0);
        }
        if sc.0 != sc.1 {
            let _ = write!(t, " scope {}", sc.0);
        }
        if let Some(h) = h {
            let _ = write!(t, " holdtime {h}");
        }
        if t.is_empty() { t } else { format!(" autorp {what}{t}\n") }
    };
    if !a.discovery {
        s.push_str(" no autorp discovery\n");
    }
    s.push_str(&timers("announce", (a.announce_interval, d.announce_interval), (a.announce_scope, d.announce_scope), a.announce_holdtime));
    for (rp, l) in &a.announce {
        for r in l {
            let _ = match r {
                RpRange::Prefix(p) => writeln!(s, " autorp announce {rp} {p}"),
                RpRange::List(l) => writeln!(s, " autorp announce {rp} group-list {l}"),
            };
        }
    }
    if let Some(m) = &a.mapping {
        let _ = writeln!(s, " autorp send-rp-discovery{}", select_text(m));
    }
    let hold = Some(a.discovery_holdtime).filter(|h| *h != d.discovery_holdtime);
    s.push_str(&timers("send-rp-discovery", (a.discovery_interval, d.discovery_interval), (a.discovery_scope, d.discovery_scope), hold));
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    fn load(v6: bool, text: &str) -> (Conf, Vec<String>) {
        let mut c = Conf::default();
        let lines = parse(text);
        let e = lines.iter().filter(|l| !l.line.starts_with("interface ") && !l.line.starts_with("vrf "));
        let e = e.filter_map(|l| c.configure(v6, l).err().map(|e| format!("{}: {e}", l.line))).collect();
        (c, e)
    }

    /// All commands, written exactly as they are entered.
    const V4: &str = "\
debug igmp packets
debug pim nht detail
ip igmp watermark-warn 60
ip mroute 10.0.0.0/8 192.0.2.1
ip mroute 10.0.0.0/8 192.0.2.3 5 metric 7 bfd multi-hop source 10.0.0.1 profile fast
ip mroute 10.0.0.0/8 eth3 5 metric 7
!
vrf red
 ip igmp watermark-warn 70
 ip mroute 11.0.0.0/8 192.0.2.2 20 bfd
exit-vrf
!
interface eth0
 ip pim sm-dm
 ip igmp route-map R
 ip igmp access-list A
 ip igmp proxy route-map P
 ip igmp proxy
 ip igmp max-sources 5
 ip igmp max-groups 6
 ip igmp immediate-leave
 ip pim allowed-neighbors prefix-list N
 ip pim drpriority 7
 ip pim hello 5 20
 ip igmp
 ip igmp require-router-alert
 ip igmp version 2
 ip igmp query-max-response-time 50
 ip igmp query-interval 60
 ip igmp robustness 3
 ip igmp last-member-query-count 4
 ip igmp last-member-query-interval 20
 ip igmp join-group 239.1.1.1
 ip igmp join-group 239.1.1.1 10.0.0.1
 ip igmp static-group 239.1.1.2
 ip pim join-prune-interval 30
 ip pim assert-interval 1000
 ip pim assert-override-interval 2000
 ip pim override-interval 100
 ip pim use-source 10.0.0.2
 ip pim allow-rp rp-list L
 ip pim active-active
 ip multicast boundary oil B
 ip multicast boundary C
 ip pim passive
 ip mroute eth1 239.2.2.2
 ip mroute eth1 239.2.2.2 10.0.0.1
 no ip pim bsm
 no ip pim unicast-bsm
 ip pim bfd
 ip pim bfd profile fast
exit
!
interface eth1
 ip pim ssm
 ip pim hello 10
exit
!
router pim
 mlag eth1 role primary state up addr 10.0.0.1
 msdp peer 10.0.0.9 source 10.0.0.1 as 65000
 msdp peer 10.0.0.9 password secret
 msdp peer 10.0.0.9 sa-filter IN in
 msdp peer 10.0.0.9 sa-filter OUT out
 msdp peer 10.0.0.9 sa-limit 100
 msdp originator-id 1.1.1.1
 msdp timers 10 30 5
 msdp log neighbor-events
 msdp log sa-events
 msdp shutdown
 msdp mesh-group M source 10.0.0.1
 msdp mesh-group M member 10.0.0.3
 no send-v6-secondary
 rp 1.1.1.1 224.0.0.0/4
 rp 1.1.1.1 239.0.0.0/8
 rp 1.1.1.2 prefix-list G
 no autorp discovery
 autorp announce interval 10 scope 5 holdtime 40
 autorp announce 1.1.1.1 239.0.0.0/8
 autorp announce 1.1.1.2 group-list G
 autorp send-rp-discovery source interface lo
 autorp send-rp-discovery interval 20 scope 6 holdtime 70
 bsr candidate-rp priority 5 interval 30 source address 1.1.1.1
 bsr candidate-rp group 239.0.0.0/8
 bsr candidate-bsr priority 9 source any
 register-suppress-time 30
 join-prune-interval 20
 packets 5
 keep-alive-timer 60
 rp keep-alive-timer 70
 ssm prefix-list S
 dm prefix-list D
 register-accept-list RA
 spt-switchover infinity-and-beyond prefix-list SPT
 ecmp rebalance
 ssmpingd 0.0.0.0
 ssmpingd 10.0.0.1
 rpf-lookup-mode urib-only
 rpf-lookup-mode mrib-only group-list G source-list S
 join-filter route-map JF
exit
!
router pim vrf red
 rp 2.2.2.2 224.0.0.0/4
exit
!
";
    const V6: &str = "\
debug mroute6
debug pimv6 packets register
ipv6 mld watermark-warn 60
!
interface eth0
 ipv6 pim
 ipv6 mld max-groups 6
 ipv6 mld
 ipv6 mld version 1
 ipv6 mld join-group ff0e::1 2001:db8::1
 ipv6 mroute eth1 ff0e::2
exit
!
router pim6
 embedded-rp
 embedded-rp limit 5
 embedded-rp group-list E
 rp 2001:db8::1 ff00::/8
 bsr candidate-bsr
 ssmpingd ::
exit
!
";

    #[test]
    fn written_as_entered() {
        for (v6, t) in [(false, V4), (true, V6)] {
            let (c, e) = load(v6, t);
            assert!(e.is_empty(), "{e:?}");
            assert_eq!(c.text(v6), t);
        }
    }

    #[test]
    fn no_removes_everything() {
        for (v6, t) in [(false, V4), (true, V6)] {
            let (mut c, _) = load(v6, t);
            // `no` before a line that itself is `no ...` turns it around.
            for mut l in parse(t).into_iter().filter(|l| !l.line.starts_with("interface ") && !l.line.starts_with("vrf ") && !l.line.starts_with("router ")) {
                l.line = l.line.strip_prefix("no ").map_or_else(|| format!("no {}", l.line), String::from);
                assert!(c.configure(v6, &l).is_ok(), "{}", l.line);
            }
            assert_eq!(c.text(v6), "");
            assert!(c.ifs.is_empty());
        }
    }

    #[test]
    fn mistakes() {
        let (_, e) = load(false, "\
router pim
 rp 1.1.1.1
 rp 1.1.1.2
 rp 1.1.1.2 10.0.0.0/8
 rp 1.1.1.3 prefix-list A
 rp 1.1.1.4 prefix-list A
 msdp mesh-group A member 1.1.1.1
 msdp mesh-group B member 1.1.1.1
 embedded-rp
interface x
 ip igmp version 1
 ip igmp join-group 10.0.0.1
 ipv6 pim
");
        assert_eq!(e, [
            "rp 1.1.1.2: Group range specified cannot exact match another",
            "rp 1.1.1.2 10.0.0.0/8: Bad group address specified: 10.0.0.0/8",
            "rp 1.1.1.4 prefix-list A: The same prefix-list cannot be applied to multiple RPs",
            "embedded-rp: Unknown command",
            "ip igmp version 1: '1' is not a number from 2 to 3",
            "ip igmp join-group 10.0.0.1: 10.0.0.1 is not a multicast group",
            "ipv6 pim: Unknown command",
        ]);
    }

    #[test]
    fn mistakes_with_bfd_and_mlag() {
        let (_, e) = load(false, "ip mroute 10.0.0.0/8 eth0 bfd\nip mroute 10.0.0.0/8 192.0.2.1 source 10.0.0.1\nip pim mlag eth0 role first state up addr 1.1.1.1\nrouter pim vrf red\n mlag eth0 role primary state up addr 1.1.1.1\n");
        assert_eq!(e, [
            "ip mroute 10.0.0.0/8 eth0 bfd: BFD needs a gateway",
            "ip mroute 10.0.0.0/8 192.0.2.1 source 10.0.0.1: Unknown command",
            "ip pim mlag eth0 role first state up addr 1.1.1.1: the role is primary or secondary",
            "mlag eth0 role primary state up addr 1.1.1.1: VXLAN tunnels end in the default VRF only",
        ]);
    }

    /// Old forms at the top level and in VRFs, and settings common to all VRFs.
    #[test]
    fn old_forms() {
        let (c, e) = load(false, "ip pim rp 1.1.1.1\nip msdp mesh-group M source 1.1.1.1\nvrf red\n ip pim ecmp\nrouter pim vrf red\n packets 7\n");
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(c.text(false), "\
router pim
 msdp mesh-group M source 1.1.1.1
 rp 1.1.1.1 224.0.0.0/4
 packets 7
exit
!
router pim vrf red
 ecmp
exit
!
");
        assert_eq!(c.effective("red").packets, 7);
    }
}
