//! `vrrp ...` below interfaces and `vrrp default`, `vrrp autoconfigure`.

use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// One virtual router on an interface, for both address families. Handed over: see `handover.rs`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Group {
    pub version: u8,
    pub priority: u8,
    /// Hundredths of a second.
    pub interval: u16,
    pub preempt: bool,
    /// Version 3 checksums include the addresses in the IPv4 header.
    pub pseudo: bool,
    pub shutdown: bool,
    /// In the order of the configuration.
    pub addrs: Vec<IpAddr>,
}

impl Default for Group {
    fn default() -> Group {
        Group { version: 3, priority: 100, interval: 100, preempt: true, pseudo: true, shutdown: false, addrs: vec![] }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    /// What new groups start with.
    pub defaults: Group,
    /// The version for groups made after the interfaces of the system.
    pub auto: Option<u8>,
    /// By interface, with the statement that opens its section.
    pub ifs: BTreeMap<String, (String, BTreeMap<u8, Group>)>,
}

fn interval(ms: &str) -> Result<u16, CmdError> {
    let ms: u16 = num(ms, 10, 40950)?;
    if ms % 10 != 0 {
        return Err("Value must be a multiple of 10".into());
    }
    Ok(ms / 10)
}

impl Group {
    /// `None`: not one of the settings that also have a default.
    fn set(&mut self, no: bool, w: &[&str], d: &Group) -> Option<Result<(), CmdError>> {
        match w {
            ["priority", ..] if no => self.priority = d.priority,
            ["priority", p] => return Some(num(p, 1, 254).map(|p| self.priority = p)),
            ["advertisement-interval", ..] if no => self.interval = d.interval,
            ["advertisement-interval", i] => return Some(interval(i).map(|i| self.interval = i)),
            ["preempt"] => self.preempt = !no,
            ["checksum-with-ipv4-pseudoheader"] => self.pseudo = !no,
            ["shutdown"] => self.shutdown = !no,
            _ => return None,
        }
        Some(Ok(()))
    }

    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let a: IpAddr = match w {
            ["ip", a] => parse::<Ipv4Addr>(a, "IPv4 address")?.into(),
            ["ipv6", a] => parse::<Ipv6Addr>(a, "IPv6 address")?.into(),
            // The addresses are ours, which cannot be so for all groups.
            ["priority", p] if !no => {
                self.priority = num(p, 1, 255)?;
                return Ok(());
            }
            _ => return self.set(no, w, &Group::default()).unwrap_or(Err(CmdError::Unknown)),
        };
        if a.is_ipv6() && self.version == 2 && !no {
            return Err("VRRPv2 does not support IPv6".into());
        }
        let at = self.addrs.iter().position(|x| *x == a);
        match at {
            Some(i) if no => drop(self.addrs.remove(i)),
            None if !no => {
                if self.addrs.iter().filter(|x| x.is_ipv6() == a.is_ipv6()).count() == 255 {
                    return Err("too many addresses".into());
                }
                self.addrs.push(a)
            }
            _ => {}
        }
        Ok(())
    }

    /// The settings that are not as usual, or would not come back because the
    /// defaults have been changed.
    fn settings(&self, prefix: &str, d: &Group, o: &mut String) {
        let usual = Group::default();
        let other = |f: fn(&Group) -> u32| f(self) != f(&usual) || f(self) != f(d);
        let no = |on: bool| if on { "" } else { "no " };
        if other(|g| g.priority as u32) {
            putln!(o, "{prefix} priority {}", self.priority);
        }
        if other(|g| g.preempt as u32) {
            putln!(o, "{}{prefix} preempt", no(self.preempt));
        }
        if other(|g| g.pseudo as u32) {
            putln!(o, "{}{prefix} checksum-with-ipv4-pseudoheader", no(self.pseudo));
        }
        if other(|g| g.interval as u32) {
            putln!(o, "{prefix} advertisement-interval {}", self.interval as u32 * 10);
        }
        if other(|g| g.shutdown as u32) {
            putln!(o, "{}{prefix} shutdown", no(self.shutdown));
        }
    }
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        l.line.starts_with("vrrp ") && matches!(l.section(), Section::Top | Section::Interface)
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let ["vrrp", ref w @ ..] = w[..] else { return Err(CmdError::Unknown) };
        match l.section() {
            Section::Top => match w {
                ["autoconfigure", ..] if no => self.auto = None,
                ["autoconfigure"] => self.auto = Some(3),
                ["autoconfigure", "version", v] => self.auto = Some(num(v, 2, 3)?),
                ["default", w @ ..] => return self.defaults.set(no, w, &Group::default()).unwrap_or(Err(CmdError::Unknown)),
                _ => return Err(CmdError::Unknown),
            },
            Section::Interface => {
                let head = l.parent(0).unwrap_or("");
                let name = head.split(' ').nth(1).unwrap_or("").to_string();
                let Some((vrid, w)) = w.split_first() else { return Err(CmdError::Unknown) };
                let vrid = num(vrid, 1, 255)?;
                let known = self.ifs.get(&name).is_some_and(|i| i.1.contains_key(&vrid));
                if no && !known {
                    return Err(module_api::absent("no such virtual router"));
                }
                let (_, groups) = self.ifs.entry(name.clone()).or_insert_with(|| (head.into(), BTreeMap::new()));
                if no && matches!(w, [] | ["version", _]) {
                    groups.remove(&vrid);
                    if groups.is_empty() {
                        self.ifs.remove(&name);
                    }
                    return Ok(());
                }
                let mut g = groups.get(&vrid).unwrap_or(&self.defaults).clone();
                match w {
                    // Without a version it is 3, also for a group that exists (as in FRR).
                    [] => g.version = Group::default().version,
                    ["version", v] => {
                        let v = num(v, 2, 3)?;
                        if v == 2 && g.addrs.iter().any(|a| a.is_ipv6()) {
                            return Err("VRRPv2 does not support IPv6".into());
                        }
                        g.version = v;
                    }
                    w => g.configure(no, w)?,
                }
                groups.insert(vrid, g);
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn config(&self) -> String {
        let mut o = String::new();
        // First, because groups are made with these.
        match self.auto {
            Some(2) => o += "vrrp autoconfigure version 2\n",
            Some(_) => o += "vrrp autoconfigure\n",
            None => {}
        }
        self.defaults.settings("vrrp default", &Group::default(), &mut o);
        if !o.is_empty() {
            o += "!\n";
        }
        for (head, groups) in self.ifs.values() {
            putln!(o, "{head}");
            for (vrid, g) in groups {
                putln!(o, " vrrp {vrid} version {}", g.version);
                let mut s = String::new();
                g.settings(&format!("vrrp {vrid}"), &self.defaults, &mut s);
                s.lines().for_each(|l| putln!(o, " {l}"));
                for a in &g.addrs {
                    putln!(o, " vrrp {vrid} {} {a}", if a.is_ipv6() { "ipv6" } else { "ip" });
                }
            }
            o += "exit\n!\n";
        }
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::config::parse;

    fn load(t: &str) -> (Config, Vec<String>) {
        let mut c = Config::default();
        let lines = parse(t);
        let ours = lines.iter().filter(|l| !l.line.starts_with("interface"));
        let e = ours.filter_map(|l| c.configure(l).err().map(|e| format!("{}: {e}", l.line))).collect();
        (c, e)
    }

    const ALL: &str = "vrrp autoconfigure version 2
vrrp default priority 150
no vrrp default preempt
!
interface eth0
 vrrp 5 version 3
 vrrp 5 priority 100
 vrrp 5 preempt
 no vrrp 5 checksum-with-ipv4-pseudoheader
 vrrp 5 advertisement-interval 1500
 vrrp 5 shutdown
 vrrp 5 ip 10.0.2.16
 vrrp 5 ipv6 2001:db8::1
 vrrp 5 ip 10.0.2.15
 vrrp 7 version 2
 vrrp 7 priority 150
 no vrrp 7 preempt
exit
!
interface eth1 vrf RED
 vrrp 255 version 3
 vrrp 255 priority 150
 no vrrp 255 preempt
exit
!
";

    #[test]
    fn round_trip() {
        let (c, e) = load(ALL);
        assert_eq!(e, [""; 0]);
        assert_eq!(c.config(), ALL);
        let g = &c.ifs["eth0"].1[&5];
        assert_eq!((g.priority, g.preempt, g.interval, g.addrs.len()), (100, true, 150, 3));
        assert!(!c.ifs["eth1"].1[&255].preempt);
        // The defaults must not change what exists.
        let (mut c, _) = load("interface eth0\n vrrp 1\n");
        c.configure(&parse("vrrp default priority 7")[0]).unwrap();
        assert_eq!(c.ifs["eth0"].1[&1].priority, 100);
        assert_eq!(load(&c.config()).0, c);
    }

    #[test]
    fn negation() {
        let (mut c, _) = load(ALL);
        for l in ["no vrrp autoconfigure", "vrrp default preempt", "no vrrp default priority"] {
            c.configure(&parse(l)[0]).unwrap();
        }
        let below = |l: &str| parse(&format!("interface eth0\n {l}")).remove(1);
        for l in ["no vrrp 5 shutdown", "no vrrp 5 priority", "no vrrp 5 advertisement-interval 1500", "vrrp 5 checksum-with-ipv4-pseudoheader", "no vrrp 5 ip 10.0.2.16", "no vrrp 5 ipv6 2001:db8::1", "no vrrp 5 ip 10.0.2.15", "no vrrp 5 ip 10.0.2.15"] {
            c.configure(&below(l)).unwrap();
        }
        assert_eq!(c.ifs["eth0"].1[&5], Group::default());
        assert!(c.configure(&below("no vrrp 9")).is_err());
        assert_eq!(c.ifs["eth0"].1[&7].version, 2);
        c.configure(&below("vrrp 7")).unwrap();
        assert_eq!(c.ifs["eth0"].1[&7].version, 3);
        c.configure(&below("no vrrp 5")).unwrap();
        c.configure(&below("no vrrp 7 version 2")).unwrap();
        c.configure(&parse("interface eth1\n no vrrp 255")[1]).unwrap();
        assert_eq!(c, Config::default());
    }

    #[test]
    fn mistakes() {
        let (c, e) = load("vrrp default ip 10.0.0.1\nvrrp autoconfigure version 4\nvrrp\ninterface eth0\n vrrp 0\n vrrp 256\n vrrp 1 priority 256\n vrrp 1 advertisement-interval 15\n vrrp 1 advertisement-interval 9\n vrrp 1 ip 2001:db8::1\n vrrp 1 foo\n vrrp 2 version 2\n vrrp 2 ipv6 2001:db8::1\n vrrp 3 ipv6 2001:db8::1\n vrrp 3 version 2\n ip address 10.0.0.1/8\n");
        assert_eq!(e.len(), 13, "{e:#?}");
        assert_eq!(c.ifs["eth0"].1.keys().collect::<Vec<_>>(), [&2, &3]);
    }
}
