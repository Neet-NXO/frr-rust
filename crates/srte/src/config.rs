//! `segment-routing` / `traffic-eng`.

use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::{put, putln};
use rib_api::Prefix;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::IpAddr;

/// Codes of PCEP metrics, starting with 1.
pub const METRICS: [&str; 21] = [
    "igp", "te", "hc", "abc", "lmll", "cigp", "cte", "pigp", "pte", "phc", "msd", "pd", "pdv", "pl", "ppd", "ppdv", "ppl", "nap",
    "nlp", "dc", "bnc",
];
/// Codes of PCEP objective functions, starting with 1.
pub const FUNCTIONS: [&str; 17] = [
    "mcp", "mlp", "mbp", "mbc", "mll", "mcc", "spt", "mct", "mplp", "mup", "mrup", "mtd", "mbn", "mctd", "msl", "mss", "msn",
];
pub const AFFINITIES: [&str; 3] = ["exclude-any", "include-any", "include-all"];

pub const PORT: u16 = 4189;
pub const MSD: u8 = 4;
/// Of the PCC's peers; the lowest one is used.
pub const PRECEDENCE: u8 = 255;

/// Name, bounds and default of each timer, in seconds.
pub const TIMERS: [(&str, u8, u8, u8); 9] = [
    ("keep-alive", 1, 63, 30),
    ("min-peer-keep-alive", 1, 255, 1),
    ("max-peer-keep-alive", 1, 255, 255),
    ("dead-timer", 4, 255, 120),
    ("min-peer-dead-timer", 4, 255, 4),
    ("max-peer-dead-timer", 4, 255, 255),
    ("pcep-request", 1, 120, 30),
    ("session-timeout-interval", 1, 120, 30),
    ("delegation-timeout", 1, 60, 10),
];
pub const KEEPALIVE: usize = 0;
pub const MIN_KEEPALIVE: usize = 1;
pub const MAX_KEEPALIVE: usize = 2;
pub const DEAD: usize = 3;
pub const MIN_DEAD: usize = 4;
pub const MAX_DEAD: usize = 5;
pub const REQUEST: usize = 6;
pub const SESSION_TIMEOUT: usize = 7;
pub const DELEGATION: usize = 8;

/// What names a policy.
#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct PolicyKey {
    pub endpoint: IpAddr,
    pub color: u32,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Segment {
    Label(u32),
    /// To be looked up in the database of the links and nodes: a prefix with
    /// its algorithm or interface.
    Prefix { prefix: Prefix, algorithm: Option<u8>, iface: Option<u32> },
    Adjacency(IpAddr, IpAddr),
}

pub type SegmentList = BTreeMap<u32, Segment>;

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq)]
pub struct Metric {
    pub value: f32,
    pub required: bool,
    /// The value is an upper bound.
    pub bound: bool,
    /// The server is to tell the value.
    pub computed: bool,
}

/// What a computed path has to satisfy.
#[derive(Serialize, Deserialize, Clone, Debug, Default, PartialEq)]
pub struct Constraints {
    /// Bytes per second, and whether it is required.
    pub bandwidth: Option<(f32, bool)>,
    /// As in [`AFFINITIES`].
    pub affinity: [Option<u32>; 3],
    #[serde(with = "crate::handover::pairs")]
    pub metrics: BTreeMap<u8, Metric>,
    pub function: Option<(u16, bool)>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Path {
    /// The name of a segment list.
    Explicit(String),
    Dynamic(Constraints),
}

#[derive(Clone, Debug, PartialEq)]
pub struct Candidate {
    pub name: String,
    pub path: Path,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Policy {
    pub name: Option<String>,
    pub binding_sid: Option<u32>,
    /// By preference. The highest usable one is used.
    pub candidates: BTreeMap<u32, Candidate>,
}

/// Settings of a session, as far as given.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Options {
    pub source: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub timers: [Option<u8>; TIMERS.len()],
    pub md5: Option<String>,
    pub draft07: bool,
    pub initiated: bool,
}

impl Options {
    pub fn defaults() -> Options {
        Options { timers: TIMERS.map(|t| Some(t.3)), ..Default::default() }
    }
    /// These settings, and `other` ones for what is not set here.
    pub fn or(&self, other: &Options) -> Options {
        Options {
            source: self.source.or(other.source),
            source_port: self.source_port.or(other.source_port),
            timers: std::array::from_fn(|i| self.timers[i].or(other.timers[i])),
            md5: self.md5.clone().or(other.md5.clone()),
            draft07: self.draft07 || other.draft07,
            initiated: self.initiated || other.initiated,
        }
    }
    pub fn timer(&self, which: usize) -> u8 {
        self.timers[which].unwrap_or(TIMERS[which].3)
    }

    pub fn write(&self, o: &mut String) {
        if self.source.is_some() || self.source_port.is_some() {
            put!(o, "    source-address");
            if let Some(a) = self.source {
                put!(o, " {} {a}", family(a));
            }
            if let Some(p) = self.source_port {
                put!(o, " port {p}");
            }
            putln!(o);
        }
        for group in [&[KEEPALIVE, MIN_KEEPALIVE, MAX_KEEPALIVE][..], &[DEAD, MIN_DEAD, MAX_DEAD], &[REQUEST], &[DELEGATION], &[SESSION_TIMEOUT]] {
            if group.iter().any(|i| self.timers[*i].is_some()) {
                put!(o, "    timer");
                for (i, v) in group.iter().filter_map(|i| Some((*i, self.timers[*i]?))) {
                    put!(o, " {} {v}", TIMERS[i].0);
                }
                putln!(o);
            }
        }
        if let Some(k) = &self.md5 {
            putln!(o, "    tcp-md5-auth {k}");
        }
        if self.draft07 {
            putln!(o, "    sr-draft07");
        }
        if self.initiated {
            putln!(o, "    pce-initiated");
        }
    }

    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["sr-draft07"] => self.draft07 = !no,
            ["pce-initiated"] => self.initiated = !no,
            ["tcp-md5-auth", key] if !no => {
                if key.len() > 80 {
                    return Err("the password is longer than 80 characters".to_string().into());
                }
                self.md5 = Some(key.to_string());
            }
            ["tcp-md5-auth", ..] if no && w.len() <= 2 => self.md5 = None,
            ["source-address", ..] if no => (self.source, self.source_port) = (None, None),
            ["source-address", rest @ ..] if !rest.is_empty() => {
                let (a, p) = address(rest)?;
                self.source = a.or(self.source);
                self.source_port = p.or(self.source_port);
            }
            ["timer", rest @ ..] if !rest.is_empty() => {
                let mut new = self.timers;
                let mut rest = rest;
                while let [name, more @ ..] = rest {
                    let i = TIMERS.iter().position(|t| t.0 == *name).ok_or(CmdError::Unknown)?;
                    let (_, min, max, _) = TIMERS[i];
                    let (value, more) = match more {
                        [v, more @ ..] if v.starts_with(|c: char| c.is_ascii_digit()) => (Some(num(v, min, max)?), more),
                        _ if no => (None, more),
                        _ => return Err(CmdError::Unknown),
                    };
                    new[i] = value.filter(|_| !no);
                    rest = more;
                }
                for (min, max) in [(MIN_KEEPALIVE, MAX_KEEPALIVE), (MIN_DEAD, MAX_DEAD)] {
                    if let (Some(a), Some(b)) = (new[min], new[max]) {
                        if a >= b {
                            return Err(format!("{} must be less than {}", TIMERS[min].0, TIMERS[max].0).into());
                        }
                    }
                }
                self.timers = new;
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }
}

pub fn family(a: IpAddr) -> &'static str {
    if a.is_ipv4() {
        "ip"
    } else {
        "ipv6"
    }
}

/// `[ip A|ipv6 A] [port N]`
fn address(w: &[&str]) -> Result<(Option<IpAddr>, Option<u16>), CmdError> {
    let (a, w) = match w {
        ["ip", a, w @ ..] => (Some(IpAddr::V4(parse(a, "IPv4 address")?)), w),
        ["ipv6", a, w @ ..] => (Some(IpAddr::V6(parse(a, "IPv6 address")?)), w),
        w => (None, w),
    };
    match w {
        [] => Ok((a, None)),
        ["port", p] => Ok((a, Some(num(p, 1024, 65535)?))),
        _ => Err(CmdError::Unknown),
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pce {
    pub address: Option<IpAddr>,
    pub port: u16,
    /// Name of shared settings.
    pub config: Option<String>,
    pub options: Options,
}

impl Default for Pce {
    fn default() -> Pce {
        Pce { address: None, port: PORT, config: None, options: Options::default() }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Pcep {
    pub groups: BTreeMap<String, Options>,
    pub servers: BTreeMap<String, Pce>,
    pub msd: Option<u8>,
    /// Names of servers to connect to, with their precedence.
    pub peers: BTreeMap<String, u8>,
}

impl Pcep {
    /// The settings of a server, complete.
    pub fn options(&self, p: &Pce) -> Options {
        let group = p.config.as_ref().and_then(|c| self.groups.get(c)).cloned().unwrap_or_default();
        p.options.or(&group).or(&Options::defaults())
    }
    pub fn msd(&self) -> u8 {
        self.msd.unwrap_or(MSD)
    }
}

pub const IMPORTS: [&str; 3] = ["ospfv2", "ospfv3", "isis"];

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Config {
    /// `mpls-te on`: keep a database of links and nodes.
    pub database: bool,
    pub import: Option<&'static str>,
    pub lists: BTreeMap<String, SegmentList>,
    pub policies: BTreeMap<PolicyKey, Policy>,
    pub pcep: Pcep,
}

/// Exactly like FRR: whole numbers without a point, others with six digits.
fn float(v: f32) -> String {
    if v.fract() == 0.0 {
        format!("{v:.0}")
    } else {
        format!("{v:.6}")
    }
}

fn positive(s: &str, what: &str) -> Result<f32, CmdError> {
    let v: f32 = parse(s, what)?;
    if v.is_finite() && v >= 0.0 {
        Ok(v)
    } else {
        Err(format!("'{s}' is not a valid {what}").into())
    }
}

fn code(names: &[&str], w: &str) -> Result<u8, CmdError> {
    names.iter().position(|n| *n == w).map(|i| i as u8 + 1).ok_or(CmdError::Unknown)
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        l.path.first().is_some_and(|p| p.0 == Section::SegmentRouting) && (l.path.len() > 1 || l.line == "traffic-eng") && l.path.get(1).is_none_or(|p| p.0 == Section::TrafficEng)
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        if l.path.is_empty() {
            if w != ["segment-routing"] {
                return Err(CmdError::Unknown);
            }
            if no {
                *self = Config::default();
            }
            return Ok(());
        }
        if l.section() == Section::SegmentRouting && w == ["traffic-eng"] {
            if no {
                *self = Config::default();
            }
            return Ok(());
        }
        if l.path.len() < 2 || l.path[1].0 != Section::TrafficEng {
            return Err(CmdError::Unknown);
        }
        // The section's own name, as opened. It exists unless it has been removed meanwhile.
        let head: Vec<Vec<&str>> = l.path.iter().map(|p| p.1.split(' ').collect()).collect();
        let last = head.last().unwrap();
        match l.section() {
            Section::TrafficEng => self.traffic_eng(no, &w),
            Section::SegmentList => segment(self.lists.entry(last[1].to_string()).or_default(), no, &w),
            Section::SrPolicy => policy(self.policies.entry(policy_key(&last[1..])?).or_default(), no, &w),
            Section::CandidatePath => {
                let p = self.policies.entry(policy_key(&head[2][1..])?).or_default();
                let preference: u32 = parse(last.get(2).ok_or(CmdError::Unknown)?, "preference")?;
                match p.candidates.get_mut(&preference) {
                    Some(Candidate { path: Path::Dynamic(c), .. }) => constrain(c, no, &w),
                    _ => Err(module_api::absent("this candidate path does not exist any more")),
                }
            }
            Section::Pcep => self.pcep(no, &w),
            Section::PceConfig => self.pcep.groups.entry(last[1].to_string()).or_default().configure(no, &w),
            Section::Pce => {
                let groups = &self.pcep.groups;
                let p = self.pcep.servers.entry(last[1].to_string()).or_default();
                match w[..] {
                    ["address", ..] if no => (p.address, p.port) = (None, PORT),
                    ["address", ref rest @ ..] => {
                        let (Some(a), port) = address(rest)? else { return Err(CmdError::Unknown) };
                        (p.address, p.port) = (Some(a), port.unwrap_or(PORT));
                    }
                    ["config", ..] if no && w.len() <= 2 => p.config = None,
                    ["config", name] if groups.contains_key(name) => p.config = Some(name.into()),
                    ["config", name] => return Err(format!("pce-config [{name}] does not exist.").into()),
                    _ => return p.options.configure(no, &w),
                }
                Ok(())
            }
            Section::Pcc => self.pcc(no, &w),
            _ => Err(CmdError::Unknown),
        }
    }

    fn traffic_eng(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["mpls-te", "on"] | ["mpls-te"] if no => (self.database, self.import) = (false, None),
            ["mpls-te", "on"] => self.database = true,
            ["mpls-te", "import", ..] if no && w.len() <= 3 => self.import = None,
            ["mpls-te", "import", from] => self.import = Some(IMPORTS.into_iter().find(|i| i == from).ok_or(CmdError::Unknown)?),
            ["segment-list", name] if no => drop(self.lists.remove(*name)),
            ["segment-list", name] => drop(self.lists.entry(name.to_string()).or_default()),
            ["policy", rest @ ..] => {
                let k = policy_key(rest)?;
                if no {
                    self.policies.remove(&k);
                } else {
                    self.policies.entry(k).or_default();
                }
            }
            ["pcep"] => {
                if no {
                    self.pcep = Pcep::default();
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn pcep(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let p = &mut self.pcep;
        match w {
            // FRR takes this for a name everywhere but in `show`.
            ["pce-config", "default"] => return Err("this name stands for the default values".to_string().into()),
            ["pce-config", name] if no => {
                if p.servers.values().any(|s| s.config.as_deref() == Some(name)) {
                    return Err("Cannot delete pce-config, since it is in use by a peer.".to_string().into());
                }
                p.groups.remove(*name);
            }
            ["pce-config", name] => drop(p.groups.entry(name.to_string()).or_default()),
            ["pce", name] if no => {
                p.servers.remove(*name);
                p.peers.remove(*name);
            }
            ["pce", name] => drop(p.servers.entry(name.to_string()).or_default()),
            ["pcc"] => {
                if no {
                    p.msd = None;
                    p.peers.clear();
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn pcc(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let p = &mut self.pcep;
        match w {
            ["msd", ..] if no && w.len() <= 2 => p.msd = None,
            ["msd", n] => p.msd = Some(num(n, 1, 32)?),
            ["peer", name] | ["peer", name, "precedence", _] if no => drop(p.peers.remove(*name)),
            ["peer", name] | ["peer", name, "precedence", _] => {
                let precedence = w.get(3).map_or(Ok(PRECEDENCE), |n| num(n, 1, 255))?;
                if !p.servers.contains_key(*name) {
                    return Err(format!("PCE [{name}] does not exist.").into());
                }
                p.peers.insert(name.to_string(), precedence);
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn write(&self) -> String {
        if *self == Config::default() {
            return String::new();
        }
        let mut o = String::from("segment-routing\n traffic-eng\n");
        let o = &mut o;
        if self.database {
            putln!(o, "  mpls-te on");
        }
        if let Some(i) = self.import {
            putln!(o, "  mpls-te import {i}");
        }
        for (name, list) in &self.lists {
            putln!(o, "  segment-list {name}");
            for (i, s) in list {
                put!(o, "   index {i} ");
                match s {
                    Segment::Label(l) => putln!(o, "mpls label {l}"),
                    Segment::Adjacency(a, b) => putln!(o, "nai adjacency {a} {b}"),
                    Segment::Prefix { prefix, algorithm, iface } => {
                        put!(o, "nai prefix {prefix}");
                        if let Some(i) = iface {
                            put!(o, " iface {i}");
                        }
                        if let Some(a) = algorithm {
                            put!(o, " algorithm {a}");
                        }
                        putln!(o);
                    }
                }
            }
            putln!(o, "  exit");
        }
        for (k, p) in &self.policies {
            putln!(o, "  policy color {} endpoint {}", k.color, k.endpoint);
            if let Some(n) = &p.name {
                putln!(o, "   name {n}");
            }
            if let Some(b) = p.binding_sid {
                putln!(o, "   binding-sid {b}");
            }
            for (preference, c) in &p.candidates {
                put!(o, "   candidate-path preference {preference} name {} ", c.name);
                match &c.path {
                    Path::Explicit(l) => putln!(o, "explicit segment-list {l}"),
                    Path::Dynamic(c) => {
                        putln!(o, "dynamic");
                        c.write(o);
                        putln!(o, "   exit");
                    }
                }
            }
            putln!(o, "  exit");
        }
        if self.pcep != Pcep::default() {
            self.pcep.write(o);
        }
        putln!(o, " exit\nexit");
        std::mem::take(o)
    }
}

impl Pcep {
    fn write(&self, o: &mut String) {
        putln!(o, "  pcep");
        for (name, g) in &self.groups {
            putln!(o, "   pce-config {name}");
            g.write(o);
            putln!(o, "   exit");
        }
        for (name, p) in &self.servers {
            putln!(o, "   pce {name}");
            if let Some(a) = p.address {
                put!(o, "    address {} {a}", family(a));
                if p.port != PORT {
                    put!(o, " port {}", p.port);
                }
                putln!(o);
            }
            if let Some(c) = &p.config {
                putln!(o, "    config {c}");
            }
            p.options.write(o);
            putln!(o, "   exit");
        }
        if self.msd.is_some() || !self.peers.is_empty() {
            putln!(o, "   pcc");
            if let Some(m) = self.msd {
                putln!(o, "    msd {m}");
            }
            for (name, precedence) in &self.peers {
                put!(o, "    peer {name}");
                if *precedence != PRECEDENCE {
                    put!(o, " precedence {precedence}");
                }
                putln!(o);
            }
            putln!(o, "   exit");
        }
        putln!(o, "  exit");
    }
}

impl Constraints {
    fn write(&self, o: &mut String) {
        let required = |r| if r { " required" } else { "" };
        if let Some((v, r)) = self.bandwidth {
            putln!(o, "    bandwidth {}{}", float(v), required(r));
        }
        for (name, v) in AFFINITIES.iter().zip(self.affinity).filter_map(|(n, v)| Some((n, v?))) {
            putln!(o, "    affinity {name} {v:#010x}");
        }
        for (k, m) in &self.metrics {
            let bound = if m.bound { "bound " } else { "" };
            let computed = if m.computed { " computed" } else { "" };
            putln!(o, "    metric {bound}{} {}{}{computed}", METRICS[*k as usize - 1], float(m.value), required(m.required));
        }
        if let Some((f, r)) = self.function {
            putln!(o, "    objective-function {}{}", FUNCTIONS[f as usize - 1], required(r));
        }
    }
}

/// `color N endpoint A`
fn policy_key(w: &[&str]) -> Result<PolicyKey, CmdError> {
    let ["color", color, "endpoint", endpoint] = w else { return Err(CmdError::Unknown) };
    Ok(PolicyKey { endpoint: parse(endpoint, "address")?, color: parse(color, "color")? })
}

fn segment(list: &mut SegmentList, no: bool, w: &[&str]) -> Result<(), CmdError> {
    let ["index", index, rest @ ..] = w else { return Err(CmdError::Unknown) };
    let index: u32 = parse(index, "index")?;
    if no {
        list.remove(&index);
        return Ok(());
    }
    let s = match rest {
        ["mpls", "label", l] => Segment::Label(num(l, 16, 1_048_575)?),
        ["nai", "adjacency", a, b] => {
            let (a, b): (IpAddr, IpAddr) = (parse(a, "address")?, parse(b, "address")?);
            if a.is_ipv4() != b.is_ipv4() {
                return Err("the addresses are of different families".to_string().into());
            }
            Segment::Adjacency(a, b)
        }
        ["nai", "prefix", p, kind, n] => {
            let prefix = parse(p, "prefix")?;
            match *kind {
                "algorithm" => Segment::Prefix { prefix, algorithm: Some(num(n, 0, 1)?), iface: None },
                "iface" => Segment::Prefix { prefix, algorithm: None, iface: Some(parse(n, "interface")?) },
                _ => return Err(CmdError::Unknown),
            }
        }
        _ => return Err(CmdError::Unknown),
    };
    list.insert(index, s);
    Ok(())
}

fn policy(p: &mut Policy, no: bool, w: &[&str]) -> Result<(), CmdError> {
    match w {
        ["name", ..] if no && w.len() <= 2 => p.name = None,
        ["name", n] => p.name = Some(n.to_string()),
        ["binding-sid", ..] if no && w.len() <= 2 => p.binding_sid = None,
        ["binding-sid", n] => p.binding_sid = Some(num(n, 16, 1_048_575)?),
        ["candidate-path", "preference", n, ..] if no => drop(p.candidates.remove(&parse(n, "preference")?)),
        ["candidate-path", "preference", n, "name", name, how @ ..] => {
            let old = p.candidates.get(&parse(n, "preference")?);
            let path = match (how, old) {
                (["explicit", "segment-list", l], _) => Path::Explicit(l.to_string()),
                (["dynamic"], Some(Candidate { path: Path::Dynamic(c), .. })) => Path::Dynamic(c.clone()),
                (["dynamic"], _) => Path::Dynamic(Constraints::default()),
                _ => return Err(CmdError::Unknown),
            };
            p.candidates.insert(parse(n, "preference")?, Candidate { name: name.to_string(), path });
        }
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

fn constrain(c: &mut Constraints, no: bool, w: &[&str]) -> Result<(), CmdError> {
    let (w, computed) = proto_rt::cli::strip(w, "computed");
    let (w, required) = proto_rt::cli::strip(w, "required");
    match w {
        ["bandwidth", ..] if no && w.len() <= 2 => c.bandwidth = None,
        ["bandwidth", v] => c.bandwidth = Some((positive(v, "bandwidth")?, required)),
        ["affinity", kind, ..] if no && w.len() <= 3 => c.affinity[code(&AFFINITIES, kind)? as usize - 1] = None,
        ["affinity", kind, v] => {
            let hex = v.strip_prefix("0x").and_then(|v| u32::from_str_radix(v, 16).ok());
            let v = hex.ok_or_else(|| CmdError::Failed(format!("'{v}' is not a number like 0x0000ffff")))?;
            c.affinity[code(&AFFINITIES, kind)? as usize - 1] = Some(v);
        }
        ["metric", rest @ ..] => {
            let (bound, rest) = match rest {
                ["bound", rest @ ..] => (true, rest),
                rest => (false, rest),
            };
            match rest {
                [kind, ..] if no && rest.len() <= 2 => drop(c.metrics.remove(&code(&METRICS, kind)?)),
                [kind, v] => drop(c.metrics.insert(code(&METRICS, kind)?, Metric { value: positive(v, "metric")?, required, bound, computed })),
                _ => return Err(CmdError::Unknown),
            }
        }
        ["objective-function", ..] if no && w.len() <= 2 => c.function = None,
        ["objective-function", f] => c.function = Some((code(&FUNCTIONS, f)?.into(), required)),
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use module_api::config::Cursor;

    /// Everything there is, as FRR 10.7.1 writes it.
    pub const FULL: &str = "segment-routing
 traffic-eng
  mpls-te on
  mpls-te import isis
  segment-list A
   index 10 mpls label 16010
   index 20 nai prefix 10.0.0.1/32 algorithm 0
   index 30 nai prefix 10.0.0.1/32 iface 3
   index 40 nai adjacency 10.0.0.1 10.0.0.2
   index 50 nai prefix 2001:db8::/64 algorithm 1
   index 60 nai adjacency 2001:db8::1 2001:db8::2
  exit
  policy color 1 endpoint 1.1.1.1
   name one
   binding-sid 1111
   candidate-path preference 100 name first explicit segment-list A
   candidate-path preference 200 name second dynamic
    bandwidth 1000 required
    affinity exclude-any 0x0000000f
    affinity include-any 0x000000f0
    affinity include-all 0xff000000
    metric igp 10
    metric bound te 1.500000 required
    metric bound msd 16 required computed
    objective-function mcp required
   exit
  exit
  policy color 2 endpoint 2001:db8::9
  exit
  pcep
   pce-config G
    source-address ip 10.0.0.9 port 4999
    timer keep-alive 10 min-peer-keep-alive 5 max-peer-keep-alive 100
    timer dead-timer 40 min-peer-dead-timer 20 max-peer-dead-timer 200
    timer pcep-request 15
    timer delegation-timeout 5
    timer session-timeout-interval 50
    tcp-md5-auth secret
    sr-draft07
    pce-initiated
   exit
   pce P
    address ip 10.0.0.5 port 4190
    config G
    source-address ipv6 2001:db8::3
    timer keep-alive 20
   exit
   pce Q
    address ipv6 2001:db8::5
   exit
   pcc
    msd 8
    peer P precedence 10
    peer Q
   exit
  exit
 exit
exit
";

    pub fn read(text: &str) -> Config {
        let mut c = Config::default();
        change(&mut c, text);
        c
    }
    pub fn change(c: &mut Config, text: &str) {
        let mut at = Cursor::default();
        for l in text.lines() {
            if let Some(l) = at.feed(l) {
                c.configure(&l).unwrap_or_else(|e| panic!("{}: {e}", l.line));
            }
        }
    }
    /// The answers to lines in a section.
    fn refused(open: &str, line: &str) {
        let mut c = read(FULL);
        let mut at = Cursor::default();
        open.lines().for_each(|l| { at.feed(l).map(|l| c.configure(&l).unwrap()); });
        let l = at.feed(line).unwrap();
        assert!(c.configure(&l).is_err(), "{line}");
        assert_eq!(c, read(FULL), "{line}");
    }

    #[test]
    fn everything_there_and_back() {
        let c = read(FULL);
        assert_eq!(c.write(), FULL);
        assert_eq!(read(&c.write()), c);
        assert_eq!(Config::default().write(), "");
        assert_eq!(read("segment-routing\n traffic-eng\n").write(), "");
    }

    #[test]
    fn everything_can_be_removed() {
        let mut c = read(FULL);
        change(&mut c, "segment-routing\ntraffic-eng\nno mpls-te on\nsegment-list A\nno index 20\nno index 30 nai prefix 10.0.0.1/32 iface 3\nindex 40 mpls label 99\nexit");
        assert!(!c.database && c.import.is_none());
        assert_eq!(c.lists["A"].len(), 4);
        assert_eq!(c.lists["A"][&40], Segment::Label(99));
        let k = PolicyKey { endpoint: "1.1.1.1".parse().unwrap(), color: 1 };
        change(
            &mut c,
            "segment-routing\ntraffic-eng\npolicy color 1 endpoint 1.1.1.1\nno name\nno binding-sid 1111\nno candidate-path preference 100 name first explicit segment-list A
candidate-path preference 200 name renamed dynamic\nno bandwidth\nno affinity exclude-any\nno affinity include-any 0x1\nno affinity include-all\nno metric igp
no metric bound te 1.5 required\nno metric msd\nno objective-function mcp required",
        );
        let p = &c.policies[&k];
        assert_eq!((&p.name, p.binding_sid, p.candidates.len()), (&None, None, 1));
        assert_eq!(p.candidates[&200], Candidate { name: "renamed".into(), path: Path::Dynamic(Constraints::default()) });
        change(&mut c, "segment-routing\ntraffic-eng\npcep\npce-config G\nno source-address\nno timer keep-alive 10 min-peer-keep-alive\nno tcp-md5-auth\nno sr-draft07\nno pce-initiated");
        let g = &c.pcep.groups["G"];
        assert_eq!((g.source, g.source_port, g.timers[KEEPALIVE], g.timers[MAX_KEEPALIVE]), (None, None, None, Some(100)));
        assert!(g.md5.is_none() && !g.draft07 && !g.initiated);
        change(&mut c, "segment-routing\ntraffic-eng\npcep\npce P\nno address\nno config\nexit\npcc\nno msd\nno peer Q");
        assert_eq!((c.pcep.msd, c.pcep.peers.len(), c.pcep.servers["P"].address), (None, 1, None));
        change(&mut c, "segment-routing\ntraffic-eng\npcep\nno pce P\nno pce-config G");
        assert!(c.pcep.peers.is_empty() && c.pcep.groups.is_empty());
        for all in ["no segment-routing", "segment-routing\nno traffic-eng"] {
            let mut c = read(FULL);
            change(&mut c, all);
            assert_eq!(c, Config::default());
        }
        let mut c = read(FULL);
        change(&mut c, "segment-routing\ntraffic-eng\nno pcep\nno segment-list A\nno policy color 1 endpoint 1.1.1.1\nno policy color 2 endpoint 2001:db8::9\nno mpls-te");
        assert_eq!(c, Config::default());
    }

    #[test]
    fn options_from_three_places() {
        let c = read(FULL);
        let o = c.pcep.options(&c.pcep.servers["P"]);
        assert_eq!((o.timer(KEEPALIVE), o.timer(DEAD), o.source_port), (20, 40, Some(4999)));
        assert_eq!(o.source, Some("2001:db8::3".parse().unwrap()));
        assert!(o.draft07 && o.initiated && o.md5.as_deref() == Some("secret"));
        assert_eq!(c.pcep.options(&c.pcep.servers["Q"]), Options::defaults());
        assert_eq!((c.pcep.msd(), Pcep::default().msd()), (8, 4));
    }

    #[test]
    fn nonsense_is_refused() {
        for l in ["mpls-te import bgp", "mpls-te", "policy color x endpoint 1.1.1.1", "policy color 1 endpoint x", "foo"] {
            refused("segment-routing\ntraffic-eng", l);
        }
        for l in ["index 1", "index 1 mpls label 15", "index x mpls label 16", "index 1 nai adjacency 1.1.1.1 ::1", "index 1 nai prefix 1.1.1.1/32", "index 1 nai prefix 1.1.1.1/32 algorithm 2"] {
            refused("segment-routing\ntraffic-eng\nsegment-list A", l);
        }
        for l in ["binding-sid 3", "name", "candidate-path preference 1 name x", "candidate-path preference x name x dynamic"] {
            refused("segment-routing\ntraffic-eng\npolicy color 1 endpoint 1.1.1.1", l);
        }
        for l in ["bandwidth -1", "bandwidth NaN", "affinity exclude-any 7", "affinity some 0x7", "metric foo 1", "metric igp", "objective-function foo"] {
            refused("segment-routing\ntraffic-eng\npolicy color 1 endpoint 1.1.1.1\ncandidate-path preference 200 name second dynamic", l);
        }
        for l in ["address ip 10.0.0.5 port 80", "address", "config nobody", "timer", "timer keep-alive", "timer keep-alive 64", "timer foo 1", "timer min-peer-dead-timer 90 max-peer-dead-timer 90", "source-address"] {
            refused("segment-routing\ntraffic-eng\npcep\npce P", l);
        }
        for l in ["no pce-config G", "pce-config default"] {
            refused("segment-routing\ntraffic-eng\npcep", l);
        }
        for l in ["msd 33", "peer nobody", "peer P precedence 0"] {
            refused("segment-routing\ntraffic-eng\npcep\npcc", l);
        }
    }

    #[test]
    fn only_its_own_lines_start_it() {
        let wants = |t: &str| {
            let mut at = Cursor::default();
            t.lines().filter_map(|l| at.feed(l)).last().is_some_and(|l| Config::wants(&l))
        };
        assert!(wants("segment-routing\ntraffic-eng"));
        assert!(wants("segment-routing\ntraffic-eng\npcep"));
        for t in ["segment-routing", "segment-routing\nsrv6", "segment-routing\nsrv6\nlocators", "router bgp 1"] {
            assert!(!wants(t), "{t}");
        }
    }
}
