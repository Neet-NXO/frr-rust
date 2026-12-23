//! The configuration, in the style of frr.conf.

use crate::net::{Cidr, Kind, BOND_MODES};
use rib_api::Prefix;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::net::IpAddr;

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
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StaticRoute {
    pub vrf: String,
    pub prefix: Prefix,
    pub gateway: Option<IpAddr>,
    pub ifname: Option<String>,
    pub blackhole: bool,
    pub distance: u8,
    pub tag: u32,
    /// Resolve the gateway in this VRF.
    pub nexthop_vrf: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Config {
    /// Name to table.
    pub vrfs: BTreeMap<String, u32>,
    pub ifs: BTreeMap<String, IfConf>,
    pub statics: Vec<StaticRoute>,
    pub forward4: Option<bool>,
    pub forward6: Option<bool>,
    pub via_default: bool,
}

impl Default for Config {
    fn default() -> Config {
        Config { vrfs: BTreeMap::new(), ifs: BTreeMap::new(), statics: vec![], forward4: None, forward6: None, via_default: true }
    }
}

impl StaticRoute {
    /// Everything after the prefix.
    fn target(&self) -> String {
        let mut s = String::new();
        if self.blackhole {
            s.push_str(" blackhole");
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
        if let Some(v) = &self.nexthop_vrf {
            let _ = write!(s, " nexthop-vrf {v}");
        }
        s
    }

    /// `w`: the words after `ip route` or `ipv6 route`.
    pub fn parse(v6: bool, w: &[&str]) -> Result<StaticRoute, String> {
        let prefix: Prefix = w.first().ok_or("prefix missing")?.parse()?;
        if prefix.is_ipv6() != v6 {
            return Err(format!("{prefix} is of the wrong address family"));
        }
        let mut r = StaticRoute {
            vrf: "default".into(), prefix, gateway: None, ifname: None, blackhole: false, distance: 1, tag: 0, nexthop_vrf: None,
        };
        let mut i = 1;
        while i < w.len() {
            let arg = |what: &str| w.get(i + 1).copied().ok_or(format!("{what} missing"));
            match w[i] {
                "vrf" => r.vrf = arg("VRF name")?.into(),
                "nexthop-vrf" => r.nexthop_vrf = Some(arg("VRF name")?.into()),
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
                    } else if matches!(other, "blackhole" | "Null0" | "null0") {
                        r.blackhole = true;
                    } else if r.ifname.replace(check_name(other)?).is_some() {
                        return Err(format!("unknown word '{other}'"));
                    }
                    i += 1;
                    continue;
                }
            }
            i += 2;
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
        if !self.via_default {
            s.push_str("no ip nht resolve-via-default\n");
        }
        for (name, table) in &self.vrfs {
            let _ = writeln!(s, "!\nvrf {name}\n table {table}");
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
                let _ = writeln!(s, " {} address {a}", if a.addr.is_ipv4() { "ip" } else { "ipv6" });
            }
            match c.up {
                Some(true) => s.push_str(" no shutdown\n"),
                Some(false) => s.push_str(" shutdown\n"),
                None => {}
            }
            s.push_str("exit\n");
        }
        s.push_str("!\n");
        self.render_statics(&mut s, "default", "");
        // Routes of VRFs that are not ours to create.
        let mut other: Vec<&String> = self.statics.iter().map(|r| &r.vrf).filter(|v| *v != "default" && !self.vrfs.contains_key(*v)).collect();
        other.sort();
        other.dedup();
        for r in self.statics.iter().filter(|r| other.contains(&&r.vrf)) {
            let _ = writeln!(s, "{} route {}{} vrf {}", if r.prefix.is_ipv6() { "ipv6" } else { "ip" }, r.prefix, r.target(), r.vrf);
        }
        s
    }

    fn render_statics(&self, s: &mut String, vrf: &str, indent: &str) {
        for r in self.statics.iter().filter(|r| r.vrf == vrf) {
            let _ = writeln!(s, "{indent}{} route {}{}", if r.prefix.is_ipv6() { "ipv6" } else { "ip" }, r.prefix, r.target());
        }
    }
}

/// Turns lines of a configuration, with its `interface` and `vrf` sections, into
/// complete commands.
#[derive(Default)]
pub struct Sections {
    section: Option<(bool, String)>,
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
            ["exit" | "end" | "quit" | "exit-vrf"] => {
                self.section = None;
                return None;
            }
            ["configure", ..] => return None,
            ["interface", name] | ["interface", name, "vrf", _] => {
                self.section = Some((true, name.to_string()));
                return Some(line.into());
            }
            ["vrf", name] => {
                self.section = Some((false, name.to_string()));
                return Some(line.into());
            }
            ["interface" | "vrf" | "show" | "write" | "resync", ..] | ["no", "interface", ..] | ["no", "vrf", _] => {
                self.section = None;
                return Some(line.into());
            }
            _ => {}
        }
        let route = matches!(w.as_slice(), ["ip" | "ipv6", "route", ..] | ["no", "ip" | "ipv6", "route", ..]);
        let global = matches!(w.as_slice(), ["ip" | "ipv6", "forwarding" | "nht", ..] | ["no", "ip" | "ipv6", "forwarding" | "nht", ..]);
        match &self.section {
            Some((true, _)) if route || global => {
                self.section = None;
                Some(line.into())
            }
            Some((true, name)) => Some(format!("interface {name} {line}")),
            Some((false, name)) if route => Some(format!("{line} vrf {name}")),
            Some((false, name)) if !global => Some(format!("vrf {name} {line}")),
            _ => Some(line.into()),
        }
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
    }

    #[test]
    fn statics() {
        let p = |s: &str| StaticRoute::parse(false, &s.split(' ').collect::<Vec<_>>());
        let r = p("10.0.0.0/8 192.0.2.1 eth0 tag 7 250 nexthop-vrf B vrf A").unwrap();
        assert_eq!((r.distance, r.tag, r.vrf.as_str(), r.ifname.as_deref()), (250, 7, "A", Some("eth0")));
        assert_eq!(r.target(), " 192.0.2.1 eth0 tag 7 250 nexthop-vrf B");
        assert!(p("10.0.0.0/8 1.1.1.1 2.2.2.2").is_err());
        assert!(p("2001:db8::/32 ::1").is_err());
        assert!(p("10.0.0.0/8").unwrap().is_complete().is_err());
    }

    #[test]
    fn kinds() {
        for s in ["dummy", "bond 802.3ad", "vlan 10 parent eth0", "vxlan 100 local 10.0.0.1 port 4789", "veth peer x"] {
            assert_eq!(parse_kind(&s.split(' ').collect::<Vec<_>>()).unwrap().to_string(), s);
        }
        assert!(parse_kind(&["vlan", "4095", "parent", "eth0"]).is_err());
    }
}
