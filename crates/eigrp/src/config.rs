//! `router eigrp`, and what it has on interfaces.

use crate::packet::{AuthMode, Weights};
use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use rib_api::{Prefix, Proto};
use std::collections::{BTreeMap, BTreeSet};
use std::net::Ipv4Addr;

pub const WEIGHTS: Weights = [1, 0, 1, 0, 0, 0];
pub const BANDWIDTH: u32 = 100_000;
pub const DELAY: u32 = 10;
pub const HELLO: u16 = 5;
pub const HOLD: u16 = 15;
/// Seconds that an answer to a query may take.
pub const ACTIVE: u16 = 180;
pub const PATHS: u8 = 4;

/// Applies to an interface, or without a name to all.
pub type Scope = Option<String>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    In,
    Out,
}

impl Dir {
    fn text(self) -> &'static str {
        if self == Dir::In { "in" } else { "out" }
    }
}

/// Bandwidth, delay, reliability, load and MTU.
pub type Vector = (u32, u32, u8, u8, u16);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub router_id: Option<Ipv4Addr>,
    pub passive: BTreeSet<String>,
    /// 0: no limit.
    pub active: u16,
    pub variance: u8,
    pub paths: u8,
    pub weights: Weights,
    pub networks: BTreeSet<Prefix>,
    pub neighbors: BTreeSet<Ipv4Addr>,
    /// The third part of the key is true for prefix lists.
    pub distribute: BTreeMap<(Scope, Dir, bool), String>,
    pub redistribute: BTreeMap<Proto, Option<Vector>>,
}

impl Default for Instance {
    fn default() -> Instance {
        Instance {
            router_id: None,
            passive: BTreeSet::new(),
            active: ACTIVE,
            variance: 1,
            paths: PATHS,
            weights: WEIGHTS,
            networks: BTreeSet::new(),
            neighbors: BTreeSet::new(),
            distribute: BTreeMap::new(),
            redistribute: BTreeMap::new(),
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Auth {
    pub mode: AuthMode,
    pub chain: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfConf {
    pub bandwidth: u32,
    pub delay: u32,
    pub hello: u16,
    pub hold: u16,
    /// By AS number.
    pub summaries: BTreeSet<(u16, Prefix)>,
    pub auth: BTreeMap<u16, Auth>,
}

impl Default for IfConf {
    fn default() -> IfConf {
        IfConf { bandwidth: BANDWIDTH, delay: DELAY, hello: HELLO, hold: HOLD, summaries: BTreeSet::new(), auth: BTreeMap::new() }
    }
}

/// AS number and VRF.
pub type Id = (u16, String);

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub instances: BTreeMap<Id, Instance>,
    /// With the statement that opens the section.
    pub ifs: BTreeMap<String, (String, IfConf)>,
}

fn v4(s: &str) -> Result<Prefix, CmdError> {
    let p: Prefix = parse(s, "prefix")?;
    if p.is_ipv6() { Err(format!("'{s}' is not an IPv4 prefix").into()) } else { Ok(p) }
}

fn flip<T: Ord>(s: &mut BTreeSet<T>, v: T, on: bool) {
    if on {
        s.insert(v);
    } else {
        s.remove(&v);
    }
}

fn id(w: &[&str]) -> Result<Id, CmdError> {
    let (n, vrf) = match w {
        ["router", "eigrp", n] => (n, "default"),
        ["router", "eigrp", n, "vrf", v] => (n, *v),
        _ => return Err(CmdError::Unknown),
    };
    Ok((num(n, 1, u16::MAX)?, vrf.into()))
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        matches!(
            (l.section(), &l.words().1[..]),
            (Section::Top, ["router", "eigrp", ..])
                | (Section::Interface, ["delay", ..] | ["eigrp", ..] | ["ip", "hello-interval" | "hold-time" | "summary-address", "eigrp", ..])
                | (Section::Interface, ["ip", "authentication", "mode" | "key-chain", "eigrp", ..])
        )
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        match l.section() {
            Section::Top => {
                let id = id(&w)?;
                if no {
                    self.instances.remove(&id);
                } else {
                    self.instances.entry(id).or_default();
                }
                Ok(())
            }
            Section::Eigrp => {
                let head: Vec<&str> = l.parent(0).unwrap_or("").split(' ').collect();
                self.instances.get_mut(&id(&head)?).ok_or_else(|| module_api::absent("the instance is gone"))?.configure(no, &w)
            }
            Section::Interface if Config::wants(l) => {
                let head = l.parent(0).unwrap_or("").to_string();
                let name = head.split(' ').nth(1).map(String::from).ok_or(CmdError::Unknown)?;
                let (_, i) = self.ifs.entry(name.clone()).or_insert_with(|| (head, IfConf::default()));
                let r = i.configure(no, &w);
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
            i.config(&mut o);
            o += "exit\n!\n";
        }
        for ((n, vrf), i) in &self.instances {
            let suffix = if vrf == "default" { String::new() } else { format!(" vrf {vrf}") };
            putln!(o, "router eigrp {n}{suffix}");
            i.config(&mut o);
            o += "exit\n!\n";
        }
        o
    }
}

impl Instance {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["eigrp", "router-id", ..] if no => self.router_id = None,
            ["eigrp", "router-id", a] => self.router_id = Some(parse(a, "router ID")?),
            ["passive-interface", i] => flip(&mut self.passive, i.to_string(), !no),
            ["timers", "active-time", ..] if no => self.active = ACTIVE,
            ["timers", "active-time", "disabled"] => self.active = 0,
            ["timers", "active-time", n] => self.active = num(n, 1, u16::MAX)?,
            ["variance", ..] if no => self.variance = 1,
            ["variance", n] => self.variance = num(n, 1, 128)?,
            ["maximum-paths", ..] if no => self.paths = PATHS,
            ["maximum-paths", n] => self.paths = num(n, 1, 32)?,
            ["metric", "weights", ..] if no => self.weights = WEIGHTS,
            ["metric", "weights", k @ ..] if k.len() == 5 || k.len() == 6 => {
                let mut all = [0; 6];
                for (x, k) in all.iter_mut().zip(k) {
                    *x = num(k, 0, 255)?;
                }
                if all[..5] == [255; 5] {
                    return Err("these values say goodbye to neighbors".into());
                }
                self.weights = all;
            }
            ["network", p] => flip(&mut self.networks, v4(p)?, !no),
            ["neighbor", a] => flip(&mut self.neighbors, parse(a, "IPv4 address")?, !no),
            ["distribute-list", w @ ..] => self.distribute(no, w)?,
            ["redistribute", p, m @ ..] => {
                let p = filter::parse_proto(p).filter(|p| !matches!(p, Proto::Eigrp | Proto::Ripng | Proto::Ospf6 | Proto::Ldp | Proto::SrTe));
                let p = p.ok_or("no such routes to redistribute")?;
                if no {
                    self.redistribute.remove(&p);
                    return Ok(());
                }
                let m = match m {
                    [] => None,
                    ["metric", b, d, r, l, m] => Some((num(b, 1, u32::MAX)?, num(d, 0, u32::MAX)?, num(r, 0, 255)?, num(l, 1, 255)?, num(m, 1, u16::MAX)?)),
                    _ => return Err(CmdError::Unknown),
                };
                self.redistribute.insert(p, m);
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn distribute(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        // "prefix" can also be the name of an access list.
        let (prefix, w) = match w {
            ["prefix", w @ ..] if !matches!(w, ["in" | "out"] | ["in" | "out", _]) || no => (true, w),
            w => (false, w),
        };
        let (name, dir, i) = match w {
            [dir @ ("in" | "out"), i @ ..] if no => (None, dir, i),
            [n, dir @ ("in" | "out"), i @ ..] => (Some(n), dir, i),
            _ => return Err(CmdError::Unknown),
        };
        let scope = match i {
            [] => None,
            [i] => Some(i.to_string()),
            _ => return Err(CmdError::Unknown),
        };
        let k = (scope, if *dir == "in" { Dir::In } else { Dir::Out }, prefix);
        match name {
            Some(n) if !no => drop(self.distribute.insert(k, n.to_string())),
            _ => drop(self.distribute.remove(&k)),
        }
        Ok(())
    }

    fn config(&self, o: &mut String) {
        if let Some(r) = self.router_id {
            putln!(o, " eigrp router-id {r}");
        }
        self.passive.iter().for_each(|i| putln!(o, " passive-interface {i}"));
        match self.active {
            ACTIVE => {}
            0 => *o += " timers active-time disabled\n",
            n => putln!(o, " timers active-time {n}"),
        }
        if self.variance != 1 {
            putln!(o, " variance {}", self.variance);
        }
        if self.paths != PATHS {
            putln!(o, " maximum-paths {}", self.paths);
        }
        if self.weights != WEIGHTS {
            putln!(o, " metric weights {}", self.weights.map(|k| k.to_string()).join(" "));
        }
        self.networks.iter().for_each(|p| putln!(o, " network {p}"));
        self.neighbors.iter().for_each(|a| putln!(o, " neighbor {a}"));
        for ((i, d, p), n) in &self.distribute {
            let i = i.as_ref().map_or(String::new(), |i| format!(" {i}"));
            putln!(o, " distribute-list {}{n} {}{i}", if *p { "prefix " } else { "" }, d.text());
        }
        for (p, m) in &self.redistribute {
            let m = m.map_or(String::new(), |(b, d, r, l, m)| format!(" metric {b} {d} {r} {l} {m}"));
            putln!(o, " redistribute {}{m}", p.name());
        }
    }
}

impl IfConf {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let asn = |n: &str| num(n, 1, u16::MAX);
        match w {
            ["delay", ..] if no => self.delay = DELAY,
            ["delay", n] => self.delay = num(n, 1, 16_777_215)?,
            ["eigrp", "bandwidth", ..] if no => self.bandwidth = BANDWIDTH,
            ["eigrp", "bandwidth", n] => self.bandwidth = num(n, 1, 10_000_000)?,
            ["ip", "hello-interval", "eigrp", ..] if no => self.hello = HELLO,
            ["ip", "hello-interval", "eigrp", n] => self.hello = num(n, 1, u16::MAX)?,
            ["ip", "hold-time", "eigrp", ..] if no => self.hold = HOLD,
            ["ip", "hold-time", "eigrp", n] => self.hold = num(n, 1, u16::MAX)?,
            ["ip", "summary-address", "eigrp", n, p] => flip(&mut self.summaries, (asn(n)?, v4(p)?), !no),
            ["ip", "authentication", what, "eigrp", n, v @ ..] => {
                let n = asn(n)?;
                let a = self.auth.entry(n).or_default();
                let mut known = true;
                match (*what, v) {
                    ("mode", _) if no => a.mode = AuthMode::None,
                    ("mode", ["md5"]) => a.mode = AuthMode::Md5,
                    ("mode", ["hmac-sha-256"]) => a.mode = AuthMode::Sha256,
                    ("key-chain", _) if no => a.chain = None,
                    ("key-chain", [c]) => a.chain = Some(c.to_string()),
                    _ => known = false,
                }
                if *a == Auth::default() {
                    self.auth.remove(&n);
                }
                return if known { Ok(()) } else { Err(CmdError::Unknown) };
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn config(&self, o: &mut String) {
        if self.bandwidth != BANDWIDTH {
            putln!(o, " eigrp bandwidth {}", self.bandwidth);
        }
        if self.delay != DELAY {
            putln!(o, " delay {}", self.delay);
        }
        if self.hello != HELLO {
            putln!(o, " ip hello-interval eigrp {}", self.hello);
        }
        if self.hold != HOLD {
            putln!(o, " ip hold-time eigrp {}", self.hold);
        }
        self.summaries.iter().for_each(|(n, p)| putln!(o, " ip summary-address eigrp {n} {p}"));
        for (n, a) in &self.auth {
            match a.mode {
                AuthMode::None => {}
                AuthMode::Md5 => putln!(o, " ip authentication mode eigrp {n} md5"),
                AuthMode::Sha256 => putln!(o, " ip authentication mode eigrp {n} hmac-sha-256"),
            }
            if let Some(c) = &a.chain {
                putln!(o, " ip authentication key-chain eigrp {n} {c}");
            }
        }
    }
}

#[cfg(test)]
pub fn load(t: &str) -> (Config, Vec<String>) {
    let mut c = Config::default();
    // The host does not pass on what opens the section of an interface.
    let lines = module_api::config::parse(t);
    let ours = lines.iter().filter(|l| !(l.path.is_empty() && l.line.starts_with("interface")));
    let e = ours.filter_map(|l| c.configure(l).err().map(|e| format!("{}: {e}", l.line))).collect();
    (c, e)
}

#[cfg(test)]
mod tests {
    use super::*;

    const ALL: &str = "interface eth0
 eigrp bandwidth 1000
 delay 20
 ip hello-interval eigrp 1
 ip hold-time eigrp 3
 ip summary-address eigrp 1 10.0.0.0/8
 ip authentication mode eigrp 1 md5
 ip authentication key-chain eigrp 1 K
 ip authentication mode eigrp 2 hmac-sha-256
exit
!
router eigrp 1 vrf RED
 timers active-time 60
exit
!
router eigrp 1
 eigrp router-id 1.1.1.1
 passive-interface eth3
 timers active-time disabled
 variance 2
 maximum-paths 8
 metric weights 1 2 3 4 5 6
 network 10.0.0.0/8
 neighbor 10.0.0.2
 distribute-list A in
 distribute-list prefix L in
 distribute-list prefix L out eth0
 redistribute connected
 redistribute static metric 1000 1 255 1 1500
exit
!
";

    #[test]
    fn round_trip() {
        let (c, e) = load(ALL);
        assert_eq!(e, [""; 0]);
        assert_eq!(c.config(), ALL);
        assert_eq!(c.instances[&(1, "default".into())].distribute.len(), 3);
        let lines = module_api::config::parse(ALL);
        assert!(lines.iter().filter(|l| l.section() == Section::Interface || l.line.starts_with("router")).all(Config::wants));
    }

    #[test]
    fn negation() {
        let (mut c, _) = load(ALL);
        for l in module_api::config::parse(ALL).iter().rev().filter(|l| !l.path.is_empty()) {
            c.configure(&ConfigLine { line: format!("no {}", l.line), ..l.clone() }).unwrap();
        }
        assert!(c.ifs.is_empty(), "{:?}", c.ifs);
        assert!(c.instances.values().all(|i| *i == Instance::default()), "{:?}", c.instances);
        c.configure(&module_api::config::parse("no router eigrp 1 vrf RED")[0]).unwrap();
        assert_eq!(c.instances.len(), 1);
    }

    #[test]
    fn mistakes() {
        let t = "router eigrp 0
router eigrp 1
 network 2001:db8::/32
 redistribute eigrp
 redistribute static metric 1 2 3
 metric weights 1 2
 metric weights 255 255 255 255 255
 maximum-paths 33
 distribute-list A sideways
interface eth0
 delay 0
 ip authentication mode eigrp 1 sha1
 ip summary-address eigrp 1
 ip address 10.0.0.1/8
";
        let (c, e) = load(t);
        assert_eq!(e.len(), 12, "{e:#?}");
        assert_eq!((c.instances[&(1, "default".into())].clone(), c.ifs.len()), (Instance::default(), 0));
    }
}
