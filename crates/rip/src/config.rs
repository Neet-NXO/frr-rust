//! `router rip`, `router ripng`, and what they have on interfaces.

use crate::packet::AuthMode;
use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use rib_api::{Prefix, Proto};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

pub const TIMERS: Times = Times {
    update: 30,
    timeout: 180,
    garbage: 120,
};
/// `allow-ecmp` without a number.
pub const MULTIPATH: u16 = 16;
pub const DISTANCE: u8 = 120;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Times {
    pub update: u32,
    pub timeout: u32,
    pub garbage: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Redistribute {
    pub metric: Option<u8>,
    pub route_map: Option<String>,
}

/// Applies to an interface, or without a name to all.
pub type Scope = Option<String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    In,
    Out,
}

/// One instance.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub ecmp: Option<u16>,
    pub originate_default: bool,
    pub default_metric: Option<u8>,
    pub log_changes: bool,
    pub distance: Option<u8>,
    /// By the address of the neighbor.
    pub distances: BTreeMap<Prefix, (u8, Option<String>)>,
    pub neighbors: BTreeSet<Ipv4Addr>,
    pub networks: BTreeSet<Prefix>,
    pub interfaces: BTreeSet<String>,
    pub offsets: BTreeMap<(Scope, Dir), (String, u8)>,
    pub passive_default: bool,
    /// Those that are not as the default says.
    pub passive_exceptions: BTreeSet<String>,
    /// The third part of the key is true for prefix lists.
    pub distribute: BTreeMap<(Scope, Dir, bool), String>,
    pub redistribute: BTreeMap<Proto, Redistribute>,
    pub route_maps: BTreeMap<(String, Dir), String>,
    pub routes: BTreeSet<Prefix>,
    pub aggregates: BTreeSet<Prefix>,
    pub times: Times,
    pub version: Option<u8>,
    pub bfd_profile: Option<String>,
}

impl Default for Instance {
    fn default() -> Instance {
        Instance {
            ecmp: None,
            originate_default: false,
            default_metric: None,
            log_changes: false,
            distance: None,
            distances: BTreeMap::new(),
            neighbors: BTreeSet::new(),
            networks: BTreeSet::new(),
            interfaces: BTreeSet::new(),
            offsets: BTreeMap::new(),
            passive_default: false,
            passive_exceptions: BTreeSet::new(),
            distribute: BTreeMap::new(),
            redistribute: BTreeMap::new(),
            route_maps: BTreeMap::new(),
            routes: BTreeSet::new(),
            aggregates: BTreeSet::new(),
            times: TIMERS,
            version: None,
            bfd_profile: None,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum SplitHorizon {
    Off,
    #[default]
    Simple,
    Poison,
}

/// A set of versions: bit 0 for version 1, bit 1 for version 2.
pub type Versions = u8;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct IfConf {
    pub split_horizon: SplitHorizon,
    pub broadcast: bool,
    pub receive: Option<Versions>,
    pub send: Option<Versions>,
    pub auth: AuthMode,
    pub password: Option<String>,
    pub key_chain: Option<String>,
    pub bfd: bool,
    pub bfd_profile: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub v6: bool,
    pub instances: BTreeMap<String, Instance>,
    /// With the statement that opens the section.
    pub ifs: BTreeMap<String, (String, IfConf)>,
}

fn versions(w: &[&str]) -> Result<Versions, CmdError> {
    match w {
        ["1"] => Ok(1),
        ["2"] => Ok(2),
        ["1", "2"] | ["2", "1"] => Ok(3),
        ["none"] => Ok(0),
        _ => Err(CmdError::Unknown),
    }
}

pub fn versions_text(v: Versions) -> &'static str {
    ["none", "1", "2", "1 2"][v as usize & 3]
}

fn direction(s: &str) -> Result<Dir, CmdError> {
    match s {
        "in" => Ok(Dir::In),
        "out" => Ok(Dir::Out),
        _ => Err(CmdError::Unknown),
    }
}

impl Dir {
    pub fn text(self) -> &'static str {
        match self {
            Dir::In => "in",
            Dir::Out => "out",
        }
    }
}

fn scope(w: &[&str]) -> Result<Scope, CmdError> {
    match w {
        [] => Ok(None),
        [i] => Ok(Some(i.to_string())),
        _ => Err(CmdError::Unknown),
    }
}

fn scope_text(s: &Scope) -> String {
    s.as_ref().map(|s| format!(" {s}")).unwrap_or_default()
}

fn flip<T: Ord>(s: &mut BTreeSet<T>, v: T, on: bool) {
    if on {
        s.insert(v);
    } else {
        s.remove(&v);
    }
}

impl Config {
    pub fn new(v6: bool) -> Config {
        Config {
            v6,
            ..Default::default()
        }
    }

    fn name(&self) -> &'static str {
        if self.v6 {
            "ripng"
        } else {
            "rip"
        }
    }

    pub fn wants(v6: bool, l: &ConfigLine) -> bool {
        let rip = if v6 { "ripng" } else { "rip" };
        // `no ip rip split-horizon` is a setting too.
        let (_, w) = l.words();
        match l.section() {
            Section::Top => w.starts_with(&["router", rip]),
            Section::Interface => w.starts_with(&[if v6 { "ipv6" } else { "ip" }, rip]),
            _ => false,
        }
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let ours = if self.v6 {
            Section::Ripng
        } else {
            Section::Rip
        };
        match l.section() {
            Section::Top => {
                let vrf = match w[..] {
                    ["router", r] if r == self.name() => "default",
                    ["router", r, "vrf", v] if r == self.name() => v,
                    _ => return Err(CmdError::Unknown),
                };
                if no {
                    self.instances.remove(vrf);
                } else {
                    self.instances.entry(vrf.into()).or_default();
                }
                Ok(())
            }
            s if s == ours => {
                let head: Vec<&str> = l.parent(0).unwrap_or("").split(' ').collect();
                let vrf = head.get(3).copied().unwrap_or("default");
                let i = self.instances.get_mut(vrf).ok_or_else(|| module_api::absent("the instance is gone"))?;
                if self.v6 {
                    i.configure_v6(no, &w)
                } else {
                    i.configure_v4(no, &w)
                }
            }
            Section::Interface => {
                let head = l.parent(0).unwrap_or("").to_string();
                let Some(name) = head.split(' ').nth(1).map(String::from) else {
                    return Err(CmdError::Unknown);
                };
                let (_, i) = self
                    .ifs
                    .entry(name.clone())
                    .or_insert_with(|| (head, IfConf::default()));
                let r = match w[..] {
                    ["ipv6", "ripng", ref w @ ..] if self.v6 => i.split(no, w),
                    ["ip", "rip", ref w @ ..] if !self.v6 => i.configure_v4(no, w),
                    _ => Err(CmdError::Unknown),
                };
                if *i == IfConf::default() {
                    self.ifs.remove(&name);
                }
                r
            }
            _ => Err(CmdError::Unknown),
        }
    }

    pub fn config(&self) -> String {
        let mut o = String::new();
        for (head, i) in self.ifs.values() {
            putln!(o, "{head}");
            i.config(self.v6, &mut o);
            o += "exit\n!\n";
        }
        for (vrf, i) in &self.instances {
            let suffix = if vrf == "default" {
                String::new()
            } else {
                format!(" vrf {vrf}")
            };
            putln!(o, "router {}{suffix}", self.name());
            i.config(self.v6, &mut o);
            o += "exit\n!\n";
        }
        o
    }
}

impl Instance {
    pub fn is_passive(&self, ifname: &str) -> bool {
        self.passive_default != self.passive_exceptions.contains(ifname)
    }

    fn configure_v4(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["log-neighbor-changes"] => self.log_changes = !no,
            ["distance"] if no => self.distance = None,
            ["distance", d] => self.distance = (!no).then_some(num(d, 1, 255)?),
            ["distance", d, p, acl @ ..] => {
                let d = num(d, 1, 255)?;
                let p = prefix(p, false)?;
                if no {
                    self.distances.remove(&p);
                } else {
                    self.distances.insert(p, (d, scope(acl)?));
                }
            }
            ["neighbor", a] => flip(&mut self.neighbors, parse(a, "IPv4 address")?, !no),
            ["passive-interface", "default"] => {
                if self.passive_default == no {
                    self.passive_default = !no;
                    self.passive_exceptions.clear();
                }
            }
            ["version", ..] if no => self.version = None,
            ["version", v] => self.version = Some(num(v, 1, 2)?),
            ["bfd", "default-profile", ..] if no => self.bfd_profile = None,
            ["bfd", "default-profile", p] => self.bfd_profile = Some(p.to_string()),
            ["distribute-list", w @ ..] => self.distribute(no, w)?,
            _ => return self.both(false, no, w),
        }
        Ok(())
    }

    fn configure_v6(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["aggregate-address", p] => flip(&mut self.aggregates, prefix(p, true)?, !no),
            ["ipv6", "distribute-list", w @ ..] | ["distribute-list", w @ ..] => {
                self.distribute(no, w)?
            }
            _ => return self.both(true, no, w),
        }
        Ok(())
    }

    fn both(&mut self, v6: bool, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["allow-ecmp", ..] if no => self.ecmp = None,
            ["allow-ecmp"] => self.ecmp = Some(MULTIPATH),
            ["allow-ecmp", n] => self.ecmp = Some(num(n, 1, 256)?),
            ["default-information", "originate"] => self.originate_default = !no,
            ["default-metric", ..] if no => self.default_metric = None,
            ["default-metric", m] => self.default_metric = Some(num(m, 1, 16)?),
            ["network", p] if p.contains('/') => flip(&mut self.networks, prefix(p, v6)?, !no),
            ["network", i] => flip(&mut self.interfaces, i.to_string(), !no),
            ["offset-list", acl, dir, m, i @ ..] => {
                let k = (scope(i)?, direction(dir)?);
                let m = num(m, 0, 16)?;
                if no {
                    self.offsets.remove(&k);
                } else {
                    self.offsets.insert(k, (acl.to_string(), m));
                }
            }
            ["passive-interface", i] => {
                let exception = no == self.passive_default;
                flip(&mut self.passive_exceptions, i.to_string(), exception);
            }
            ["redistribute", p, w @ ..] => {
                // Only routes that the system has under other names in FRR.
                let p = filter::parse_proto(p).filter(|p| {
                    use Proto::*;
                    match p {
                        Rip | Ripng | Ldp | SrTe => false,
                        Ospf => !v6,
                        Ospf6 => v6,
                        _ => true,
                    }
                });
                let p = p.ok_or("no such routes to redistribute")?;
                let mut r = Redistribute::default();
                let mut w = w;
                while let [k, v, rest @ ..] = w {
                    match *k {
                        "metric" => r.metric = Some(num(v, 0, 16)?),
                        "route-map" => r.route_map = Some(v.to_string()),
                        _ => return Err(CmdError::Unknown),
                    }
                    w = rest;
                }
                if !w.is_empty() {
                    return Err(CmdError::Unknown);
                }
                if no {
                    self.redistribute.remove(&p);
                } else {
                    self.redistribute.insert(p, r);
                }
            }
            ["route-map", n, dir, i] => {
                let k = (i.to_string(), direction(dir)?);
                if no {
                    self.route_maps.remove(&k);
                } else {
                    self.route_maps.insert(k, n.to_string());
                }
            }
            ["route", p] => flip(&mut self.routes, prefix(p, v6)?, !no),
            ["timers", "basic", ..] if no => self.times = TIMERS,
            ["timers", "basic", u, t, g] => {
                let n = |s: &str| num(s, 1, if v6 { 65535 } else { 32767 });
                self.times = Times {
                    update: n(u)?,
                    timeout: n(t)?,
                    garbage: n(g)?,
                };
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn distribute(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let (is_prefix, w) = match w {
            ["prefix", w @ ..] if !matches!(w, ["in" | "out"]) || no => (true, w),
            w => (false, w),
        };
        // `no distribute-list in` is enough.
        let (name, dir, i) = match w {
            [dir @ ("in" | "out"), i @ ..] if no => (None, dir, i),
            [n, dir, i @ ..] => (Some(n), dir, i),
            _ => return Err(CmdError::Unknown),
        };
        let k = (scope(i)?, direction(dir)?, is_prefix);
        match name {
            Some(n) if !no => drop(self.distribute.insert(k, n.to_string())),
            _ => drop(self.distribute.remove(&k)),
        }
        Ok(())
    }

    fn config(&self, v6: bool, o: &mut String) {
        if let Some(n) = self.ecmp {
            putln!(o, " allow-ecmp {n}");
        }
        if self.originate_default {
            *o += " default-information originate\n";
        }
        if let Some(m) = self.default_metric {
            putln!(o, " default-metric {m}");
        }
        if self.log_changes {
            *o += " log-neighbor-changes\n";
        }
        if let Some(d) = self.distance {
            putln!(o, " distance {d}");
        }
        for (p, (d, a)) in &self.distances {
            putln!(o, " distance {d} {p}{}", scope_text(a));
        }
        for n in &self.neighbors {
            putln!(o, " neighbor {n}");
        }
        for n in &self.networks {
            putln!(o, " network {n}");
        }
        for n in &self.interfaces {
            putln!(o, " network {n}");
        }
        for ((i, d), (a, m)) in &self.offsets {
            putln!(o, " offset-list {a} {} {m}{}", d.text(), scope_text(i));
        }
        if self.passive_default {
            *o += " passive-interface default\n";
        }
        for i in &self.passive_exceptions {
            putln!(
                o,
                " {}passive-interface {i}",
                if self.passive_default { "no " } else { "" }
            );
        }
        for ((i, d, p), n) in &self.distribute {
            let (family, prefix) = (
                if v6 { "ipv6 " } else { "" },
                if *p { "prefix " } else { "" },
            );
            putln!(
                o,
                " {family}distribute-list {prefix}{n} {}{}",
                d.text(),
                scope_text(i)
            );
        }
        for (p, r) in &self.redistribute {
            let m = r.metric.map(|m| format!(" metric {m}")).unwrap_or_default();
            let n = r
                .route_map
                .as_ref()
                .map(|m| format!(" route-map {m}"))
                .unwrap_or_default();
            putln!(o, " redistribute {}{m}{n}", p.name());
        }
        for ((i, d), n) in &self.route_maps {
            putln!(o, " route-map {n} {} {i}", d.text());
        }
        for p in &self.routes {
            putln!(o, " route {p}");
        }
        for p in &self.aggregates {
            putln!(o, " aggregate-address {p}");
        }
        if self.times != TIMERS {
            putln!(
                o,
                " timers basic {} {} {}",
                self.times.update,
                self.times.timeout,
                self.times.garbage
            );
        }
        if let Some(v) = self.version {
            putln!(o, " version {v}");
        }
        if let Some(p) = &self.bfd_profile {
            putln!(o, " bfd default-profile {p}");
        }
    }
}

fn prefix(s: &str, v6: bool) -> Result<Prefix, CmdError> {
    let p: Prefix = parse(s, "prefix")?;
    if p.is_ipv6() == v6 {
        Ok(p)
    } else {
        Err(format!("'{s}' is of the other address family").into())
    }
}

impl IfConf {
    fn split(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        self.split_horizon = match (w, no) {
            (["split-horizon"], false) => SplitHorizon::Simple,
            (["split-horizon", "poisoned-reverse"], false) => SplitHorizon::Poison,
            (["split-horizon"], true) => SplitHorizon::Off,
            (["split-horizon", "poisoned-reverse"], true) => SplitHorizon::Simple,
            _ => return Err(CmdError::Unknown),
        };
        Ok(())
    }

    fn configure_v4(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["split-horizon", ..] => return self.split(no, w),
            ["v2-broadcast"] => self.broadcast = !no,
            ["receive", "version", ..] if no => self.receive = None,
            ["receive", "version", v @ ..] => self.receive = Some(versions(v)?),
            ["send", "version", ..] if no => self.send = None,
            ["send", "version", v @ ..] => self.send = Some(versions(v)?),
            ["authentication", "mode", ..] if no => self.auth = AuthMode::None,
            ["authentication", "mode", "text"] => self.auth = AuthMode::Text,
            ["authentication", "mode", "md5"]
            | ["authentication", "mode", "md5", "auth-length", "old-ripd"] => {
                self.auth = AuthMode::Md5 { rfc: false }
            }
            ["authentication", "mode", "md5", "auth-length", "rfc"] => {
                self.auth = AuthMode::Md5 { rfc: true }
            }
            ["authentication", "string", ..] if no => self.password = None,
            ["authentication", "string", s @ ..] if !s.is_empty() => {
                let s = s.join(" ");
                if s.len() > 16 {
                    return Err("RIPv2 authentication string must be shorter than 16".into());
                }
                if self.key_chain.is_some() {
                    return Err("key-chain configuration exists".into());
                }
                self.password = Some(s);
            }
            ["authentication", "key-chain", ..] if no => self.key_chain = None,
            ["authentication", "key-chain", n] => {
                if self.password.is_some() {
                    return Err("authentication string configuration exists".into());
                }
                self.key_chain = Some(n.to_string());
            }
            ["bfd"] => self.bfd = !no,
            ["bfd", "profile", ..] if no => self.bfd_profile = None,
            ["bfd", "profile", p] => self.bfd_profile = Some(p.to_string()),
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn config(&self, v6: bool, o: &mut String) {
        let ip = if v6 { "ipv6 ripng" } else { "ip rip" };
        match self.split_horizon {
            SplitHorizon::Off => putln!(o, " no {ip} split-horizon"),
            SplitHorizon::Simple => {}
            SplitHorizon::Poison => putln!(o, " {ip} split-horizon poisoned-reverse"),
        }
        if self.broadcast {
            *o += " ip rip v2-broadcast\n";
        }
        if let Some(v) = self.receive {
            putln!(o, " ip rip receive version {}", versions_text(v));
        }
        if let Some(v) = self.send {
            putln!(o, " ip rip send version {}", versions_text(v));
        }
        match self.auth {
            AuthMode::None => {}
            AuthMode::Text => *o += " ip rip authentication mode text\n",
            AuthMode::Md5 { rfc } => putln!(
                o,
                " ip rip authentication mode md5{}",
                if rfc { " auth-length rfc" } else { "" }
            ),
        }
        if let Some(p) = &self.password {
            putln!(o, " ip rip authentication string {p}");
        }
        if let Some(p) = &self.key_chain {
            putln!(o, " ip rip authentication key-chain {p}");
        }
        if self.bfd {
            *o += " ip rip bfd\n";
        }
        if let Some(p) = &self.bfd_profile {
            putln!(o, " ip rip bfd profile {p}");
        }
    }

    /// The versions to send and to accept.
    pub fn versions(&self, i: &Instance) -> (Versions, Versions) {
        let global = i.version.map(|v| 1 << (v - 1));
        (
            self.send.or(global).unwrap_or(2),
            self.receive.or(global).unwrap_or(3),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    fn load(v6: bool, t: &str) -> (Config, Vec<String>) {
        let mut c = Config::new(v6);
        // The host does not pass on what opens the section of an interface.
        let lines = parse(t);
        let ours = lines
            .iter()
            .filter(|l| !(l.path.is_empty() && l.line.starts_with("interface")));
        let e = ours
            .filter_map(|l| c.configure(l).err().map(|e| format!("{}: {e}", l.line)))
            .collect();
        (c, e)
    }

    const RIP: &str = "interface eth0
 no ip rip split-horizon
 ip rip v2-broadcast
 ip rip receive version 1 2
 ip rip send version none
 ip rip authentication mode md5 auth-length rfc
 ip rip authentication key-chain K
 ip rip bfd
 ip rip bfd profile P
exit
!
interface eth1 vrf RED
 ip rip split-horizon poisoned-reverse
 ip rip receive version 1
 ip rip send version 2
 ip rip authentication mode text
 ip rip authentication string two words
exit
!
router rip vrf RED
 passive-interface eth4
exit
!
router rip
 allow-ecmp 4
 default-information originate
 default-metric 3
 log-neighbor-changes
 distance 100
 distance 90 10.0.0.0/8
 distance 91 10.1.0.0/16 A
 neighbor 192.0.2.1
 network 10.0.0.0/8
 network eth7
 offset-list A in 2
 offset-list B out 3 eth0
 passive-interface default
 no passive-interface eth0
 distribute-list A in
 distribute-list prefix L in
 distribute-list B out eth0
 redistribute connected
 redistribute static metric 4 route-map M
 redistribute ospf route-map M
 route-map M in eth0
 route 172.16.0.0/12
 timers basic 5 15 10
 version 2
 bfd default-profile P
exit
!
";
    const RIPNG: &str = "interface eth0
 ipv6 ripng split-horizon poisoned-reverse
exit
!
router ripng
 network 2001:db8::/32
 network eth0
 offset-list A out 2
 passive-interface eth1
 ipv6 distribute-list prefix L out eth0
 redistribute ospf6 metric 2
 route 2001:db8:1::/48
 aggregate-address 2001:db8:2::/48
exit
!
";

    #[test]
    fn round_trip() {
        for (v6, t) in [(false, RIP), (true, RIPNG)] {
            let (c, e) = load(v6, t);
            assert_eq!(e, [""; 0]);
            let text = c.config();
            let mut want: Vec<&str> = t.split("!\n").collect();
            let mut have: Vec<&str> = text.split("!\n").collect();
            want.sort();
            have.sort();
            assert_eq!(have, want);
            assert_eq!(load(v6, &text).0, c);
            assert!(parse(t)
                .iter()
                .filter(|l| l.path.is_empty() && l.line.starts_with("router"))
                .all(|l| Config::wants(v6, l)));
        }
    }

    #[test]
    fn negation() {
        for (v6, t) in [(false, RIP), (true, RIPNG)] {
            let (mut c, _) = load(v6, t);
            for l in parse(t).iter().rev().filter(|l| !l.path.is_empty()) {
                let line = l
                    .line
                    .strip_prefix("no ")
                    .map_or_else(|| format!("no {}", l.line), String::from);
                c.configure(&ConfigLine { line, ..l.clone() }).unwrap();
            }
            // Taking back poisoned reverse, or its absence, leaves plain split horizon.
            assert!(c.ifs.is_empty(), "{:?}", c.ifs);
            assert!(
                c.instances.values().all(|i| *i == Instance::default()),
                "{:?}",
                c.instances
            );
            c.configure(
                &parse(if v6 {
                    "no router ripng"
                } else {
                    "no router rip"
                })[0],
            )
            .unwrap();
            assert!(!c.instances.contains_key("default"));
        }
    }

    #[test]
    fn short_negation() {
        let (c, e) = load(
            false,
            "router rip\n distribute-list prefix L in eth0\n distribute-list A out\n no distribute-list prefix in eth0\n no distribute-list out\n version 1\n no version\n timers basic 1 2 3\n no timers basic\n distance 5\n no distance\n",
        );
        assert_eq!(e, [""; 0]);
        assert_eq!(c.instances["default"], Instance::default());
    }

    #[test]
    fn mistakes() {
        let t = "router rip
 network 2001:db8::/32
 redistribute rip
 redistribute ospf6
 redistribute static metric 17
 timers basic 0 1 1
 version 3
 default-metric 0
 aggregate-address 10.0.0.0/8
interface eth0
 ip rip authentication string 12345678901234567
 ip rip authentication string a
 ip rip authentication key-chain K
 ipv6 ripng split-horizon
 ip address 10.0.0.1/8
";
        let (c, e) = load(false, t);
        assert_eq!(e.len(), 12, "{e:#?}");
        assert_eq!(c.instances["default"], Instance::default());
    }
}
