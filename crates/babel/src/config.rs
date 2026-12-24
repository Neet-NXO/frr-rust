//! `router babel`, and what it has on interfaces.

use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::num;
use proto_rt::putln;
use rib_api::Proto;
use std::collections::{BTreeMap, BTreeSet};

/// Milliseconds.
pub const HELLO: u32 = 4000;
pub const UPDATE: u32 = 16_000;
pub const RESEND: u32 = 2000;
/// Seconds after which half of a change of a metric counts.
pub const HALF_LIFE: u16 = 4;
/// Of 256: how much of the cost counts for routes that do not disturb each other.
pub const FACTOR: u16 = 256;
pub const RTT_DECAY: u16 = 42;
pub const RTT_MIN: u32 = 10;
pub const RTT_MAX: u32 = 120;
pub const RTT_PENALTY: u16 = 150;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Dir {
    In,
    Out,
}

/// Family (true: IPv6), interface (`None`: all), direction, and whether it is a prefix list.
pub type ListKey = (bool, Option<String>, Dir, bool);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Instance {
    pub diversity: bool,
    pub factor: u16,
    pub resend: u32,
    pub half_life: u16,
    pub interfaces: BTreeSet<String>,
    pub redistribute: BTreeSet<(bool, Proto)>,
    pub lists: BTreeMap<ListKey, String>,
}

impl Default for Instance {
    fn default() -> Instance {
        Instance { diversity: false, factor: FACTOR, resend: RESEND, half_life: HALF_LIFE, interfaces: BTreeSet::new(), redistribute: BTreeSet::new(), lists: BTreeMap::new() }
    }
}

/// Of radio links. Different ones do not disturb each other.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Channel {
    Number(u8),
    /// Disturbs all.
    Interfering,
    /// Disturbs none, not even itself.
    Noninterfering,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IfConf {
    pub wired: bool,
    /// Unless given, the next three depend on whether it is wired.
    pub split_horizon: Option<bool>,
    pub rxcost: Option<u16>,
    pub channel: Option<Channel>,
    pub hello: u32,
    pub update: u32,
    pub timestamps: bool,
    pub rtt_decay: u16,
    pub rtt_min: u32,
    pub rtt_max: u32,
    pub rtt_penalty: u16,
}

impl Default for IfConf {
    fn default() -> IfConf {
        IfConf {
            wired: false,
            split_horizon: None,
            rxcost: None,
            channel: None,
            hello: HELLO,
            update: UPDATE,
            timestamps: false,
            rtt_decay: RTT_DECAY,
            rtt_min: RTT_MIN,
            rtt_max: RTT_MAX,
            rtt_penalty: RTT_PENALTY,
        }
    }
}

impl IfConf {
    pub fn splits(&self) -> bool {
        self.split_horizon.unwrap_or(self.wired)
    }
    pub fn cost(&self) -> u16 {
        self.rxcost.unwrap_or(if self.wired { 96 } else { 256 })
    }
    pub fn radio(&self) -> Channel {
        self.channel.unwrap_or(if self.wired { Channel::Noninterfering } else { Channel::Interfering })
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub instance: Option<Instance>,
    /// With the statement that opens the section.
    pub ifs: BTreeMap<String, (String, IfConf)>,
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        matches!((l.section(), &l.words().1[..]), (Section::Top, ["router", "babel"]) | (Section::Interface, ["babel", ..]))
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        match l.section() {
            Section::Top if w == ["router", "babel"] => {
                self.instance = if no { None } else { Some(self.instance.take().unwrap_or_default()) };
                Ok(())
            }
            Section::Babel => self.instance.as_mut().ok_or_else(|| module_api::absent("the instance is gone"))?.configure(no, &w),
            Section::Interface if Config::wants(l) => {
                let head = l.parent(0).unwrap_or("").to_string();
                let name = head.split(' ').nth(1).map(String::from).ok_or(CmdError::Unknown)?;
                let (_, i) = self.ifs.entry(name.clone()).or_insert_with(|| (head, IfConf::default()));
                let r = i.configure(no, &w[1..]);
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
        if let Some(i) = &self.instance {
            o += "router babel\n";
            i.config(&mut o);
            o += "exit\n!\n";
        }
        o
    }
}

fn flip<T: Ord>(s: &mut BTreeSet<T>, v: T, on: bool) {
    if on {
        s.insert(v);
    } else {
        s.remove(&v);
    }
}

impl Instance {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["babel", "diversity"] => self.diversity = !no,
            ["babel", "diversity-factor", ..] if no => self.factor = FACTOR,
            ["babel", "diversity-factor", n] => self.factor = num(n, 1, 256)?,
            ["babel", "resend-delay", ..] if no => self.resend = RESEND,
            ["babel", "resend-delay", n] => self.resend = num(n, 20, 655_340)?,
            ["babel", "smoothing-half-life", ..] if no => self.half_life = HALF_LIFE,
            ["babel", "smoothing-half-life", n] => self.half_life = num(n, 0, 65534)?,
            ["network", i] if i.contains('/') => return Err("only names of interfaces are possible here".into()),
            ["network", i] => flip(&mut self.interfaces, i.to_string(), !no),
            ["redistribute", f @ ("ipv4" | "ipv6"), p] => {
                let v6 = *f == "ipv6";
                let p = filter::parse_proto(p).filter(|p| match p {
                    Proto::Babel | Proto::Ldp | Proto::SrTe => false,
                    Proto::Rip | Proto::Ospf | Proto::Eigrp => !v6,
                    Proto::Ripng | Proto::Ospf6 => v6,
                    _ => true,
                });
                flip(&mut self.redistribute, (v6, p.ok_or("no such routes to redistribute")?), !no);
            }
            ["distribute-list", w @ ..] => self.list(false, no, w)?,
            ["ipv6", "distribute-list", w @ ..] => self.list(true, no, w)?,
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn list(&mut self, v6: bool, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let dir = |d: &str| match d {
            "in" => Ok(Dir::In),
            "out" => Ok(Dir::Out),
            _ => Err(CmdError::Unknown),
        };
        // "prefix" can also be the name of an access list.
        let (prefix, w) = match w {
            ["prefix", n, d @ ("in" | "out"), i @ ..] if i.len() < 2 => (true, [&[*n, *d], i].concat()),
            w => (false, w.to_vec()),
        };
        let (name, d, i) = match w[..] {
            [n, d] => (n, dir(d)?, None),
            [n, d, i] => (n, dir(d)?, Some(i.to_string())),
            _ => return Err(CmdError::Unknown),
        };
        let k = (v6, i, d, prefix);
        if no {
            self.lists.remove(&k);
        } else {
            self.lists.insert(k, name.into());
        }
        Ok(())
    }

    fn config(&self, o: &mut String) {
        if self.diversity {
            *o += " babel diversity\n";
        }
        if self.factor != FACTOR {
            putln!(o, " babel diversity-factor {}", self.factor);
        }
        if self.resend != RESEND {
            putln!(o, " babel resend-delay {}", self.resend);
        }
        if self.half_life != HALF_LIFE {
            putln!(o, " babel smoothing-half-life {}", self.half_life);
        }
        self.interfaces.iter().for_each(|i| putln!(o, " network {i}"));
        for (v6, p) in &self.redistribute {
            putln!(o, " redistribute {} {}", if *v6 { "ipv6" } else { "ipv4" }, p.name());
        }
        self.show_lists(o);
    }

    pub fn show_lists(&self, o: &mut String) {
        for ((v6, i, d, prefix), n) in &self.lists {
            let i = i.as_ref().map_or(String::new(), |i| format!(" {i}"));
            let (v6, prefix) = (if *v6 { "ipv6 " } else { "" }, if *prefix { "prefix " } else { "" });
            putln!(o, " {v6}distribute-list {prefix}{n} {}{i}", if *d == Dir::In { "in" } else { "out" });
        }
    }
}

impl IfConf {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let d = IfConf::default();
        match w {
            ["wired"] => self.wired = !no,
            ["wireless"] => self.wired = no,
            ["split-horizon"] => self.split_horizon = Some(!no),
            ["hello-interval", ..] if no => self.hello = HELLO,
            ["hello-interval", n] => self.hello = num(n, 20, 655_340)?,
            ["update-interval", ..] if no => self.update = UPDATE,
            ["update-interval", n] => self.update = num(n, 20, 655_340)?,
            ["rxcost", ..] if no => self.rxcost = None,
            ["rxcost", n] => self.rxcost = Some(num(n, 1, 65534)?),
            ["rtt-decay", ..] if no => self.rtt_decay = d.rtt_decay,
            ["rtt-decay", n] => self.rtt_decay = num(n, 1, 256)?,
            ["rtt-min", ..] if no => self.rtt_min = d.rtt_min,
            ["rtt-min", n] => self.rtt_min = num(n, 1, 65535)?,
            ["rtt-max", ..] if no => self.rtt_max = d.rtt_max,
            ["rtt-max", n] => self.rtt_max = num(n, 1, 65535)?,
            ["max-rtt-penalty", ..] if no => self.rtt_penalty = d.rtt_penalty,
            ["max-rtt-penalty", n] => self.rtt_penalty = num(n, 0, 65535)?,
            ["enable-timestamps"] => self.timestamps = !no,
            ["channel", ..] if no => self.channel = None,
            ["channel", "interfering"] => self.channel = Some(Channel::Interfering),
            ["channel", "noninterfering"] => self.channel = Some(Channel::Noninterfering),
            ["channel", n] => self.channel = Some(Channel::Number(num(n, 1, 254)?)),
            _ => return Err(CmdError::Unknown),
        }
        // What is as usual needs no mention.
        self.split_horizon = self.split_horizon.filter(|s| *s != self.wired);
        Ok(())
    }

    fn config(&self, o: &mut String) {
        let d = IfConf::default();
        if self.wired {
            *o += " babel wired\n";
        }
        if self.hello != d.hello {
            putln!(o, " babel hello-interval {}", self.hello);
        }
        if self.update != d.update {
            putln!(o, " babel update-interval {}", self.update);
        }
        if self.timestamps {
            *o += " babel enable-timestamps\n";
        }
        if self.rtt_penalty != d.rtt_penalty {
            putln!(o, " babel max-rtt-penalty {}", self.rtt_penalty);
        }
        if self.rtt_decay != d.rtt_decay {
            putln!(o, " babel rtt-decay {}", self.rtt_decay);
        }
        if self.rtt_min != d.rtt_min {
            putln!(o, " babel rtt-min {}", self.rtt_min);
        }
        if self.rtt_max != d.rtt_max {
            putln!(o, " babel rtt-max {}", self.rtt_max);
        }
        match self.split_horizon {
            Some(true) => *o += " babel split-horizon\n",
            Some(false) => *o += " no babel split-horizon\n",
            None => {}
        }
        if let Some(c) = self.rxcost {
            putln!(o, " babel rxcost {c}");
        }
        match self.channel {
            None => {}
            Some(Channel::Interfering) => *o += " babel channel interfering\n",
            Some(Channel::Noninterfering) => *o += " babel channel noninterfering\n",
            Some(Channel::Number(n)) => putln!(o, " babel channel {n}"),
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
 babel wired
 babel hello-interval 1000
 babel update-interval 50
 babel enable-timestamps
 babel max-rtt-penalty 7
 babel rtt-decay 8
 babel rtt-min 9
 babel rtt-max 10
 no babel split-horizon
 babel rxcost 11
 babel channel 12
exit
!
interface wlan0
 babel split-horizon
 babel channel noninterfering
exit
!
router babel
 babel diversity
 babel diversity-factor 128
 babel resend-delay 100
 babel smoothing-half-life 0
 network eth0
 network wlan0
 redistribute ipv4 connected
 redistribute ipv6 connected
 distribute-list prefix P in
 distribute-list A in eth0
 ipv6 distribute-list prefix Q out
exit
!
";

    #[test]
    fn round_trip() {
        let (c, e) = load(ALL);
        assert_eq!(e, [""; 0]);
        assert_eq!(c.config(), ALL);
        let i = &c.ifs["eth0"].1;
        assert_eq!((i.splits(), i.cost(), IfConf::default().cost(), IfConf::default().splits()), (false, 11, 256, false));
        assert_eq!(IfConf { wired: true, ..IfConf::default() }.cost(), 96);
        let lines = module_api::config::parse(ALL);
        assert!(lines.iter().filter(|l| l.section() == Section::Interface).all(Config::wants));
    }

    #[test]
    fn negation() {
        let (mut c, _) = load(ALL);
        for l in module_api::config::parse(ALL).iter().rev().filter(|l| !l.path.is_empty()) {
            let line = l.line.strip_prefix("no ").map_or(format!("no {}", l.line), String::from);
            c.configure(&ConfigLine { line, ..l.clone() }).unwrap();
        }
        assert_eq!(c, Config { instance: Some(Instance::default()), ..Config::default() });
        c.configure(&module_api::config::parse("no router babel")[0]).unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn mistakes() {
        let (c, e) = load("router babel
 network 10.0.0.0/8
 redistribute ipv4 babel
 redistribute ipv6 ospf
 babel diversity-factor 0
 distribute-list A sideways
interface eth0
 babel channel 255
 babel rxcost 0
 babel hello-interval 10
 babel nonsense
");
        assert_eq!(e.len(), 9, "{e:#?}");
        assert_eq!(c, Config { instance: Some(Instance::default()), ..Config::default() });
    }
}
