//! `ip nhrp ...`, `ipv6 nhrp ...` and `tunnel ...` below interfaces, and `nhrp ...`.

use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr};

pub const HOLD: u16 = 7200;
const PASSWORD: usize = 8;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Mtu {
    #[default]
    None,
    Value(u16),
    /// That of the interface below, as OpenNHRP does.
    Interface,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    /// `None`: learned from its answer.
    pub proto: Option<IpAddr>,
    /// Address or name.
    pub nbma: String,
}

/// For IPv4 or IPv6 inside the tunnel.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Family {
    /// 0: NHRP is off.
    pub network: u32,
    pub hold: u16,
    pub mtu: Mtu,
    pub shortcut: bool,
    pub redirect: bool,
    pub no_unique: bool,
    /// `None`: local.
    pub maps: BTreeMap<IpAddr, Option<IpAddr>>,
    pub servers: Vec<Server>,
    /// `None`: to all that have registered.
    pub multicast: Vec<Option<IpAddr>>,
}

impl Default for Family {
    fn default() -> Family {
        Family { network: 0, hold: HOLD, mtu: Mtu::None, shortcut: false, redirect: false, no_unique: false, maps: BTreeMap::new(), servers: vec![], multicast: vec![] }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Interface {
    /// IPsec profile and the one to try if it does not work.
    pub protection: Option<(String, Option<String>)>,
    pub source: Option<String>,
    /// And whether it was given for IPv6; it holds for both.
    pub password: Option<(String, bool)>,
    pub family: [Family; 2],
}

impl Interface {
    /// The authentication in packets.
    pub fn token(&self) -> Option<Vec<u8>> {
        self.password.as_ref().map(|p| [&[0, 0, 0, 1], p.0.as_bytes()].concat())
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub event_socket: Option<String>,
    pub nflog: Option<u16>,
    pub multicast_nflog: Option<u16>,
    /// By name, with the statement that opens the section.
    pub ifs: BTreeMap<String, (String, Interface)>,
}

const MISMATCH: &str = "Protocol address family does not match command (ip/ipv6 mismatch)";
const EXISTS: &str = "Entry exists already";
const MISSING: &str = "Entry not found";

fn proto(a: &str, v6: bool) -> Result<IpAddr, CmdError> {
    let a: IpAddr = parse(a, "address")?;
    if a.is_ipv6() == v6 { Ok(a) } else { Err(MISMATCH.into()) }
}

impl Family {
    fn configure(&mut self, no: bool, v6: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["network-id", ..] if no => self.network = 0,
            ["network-id", n] => self.network = num(n, 1, u32::MAX)?,
            ["holdtime", ..] if no => self.hold = HOLD,
            ["holdtime", n] => self.hold = num(n, 1, 65000)?,
            ["mtu", ..] if v6 => return Err(CmdError::Unknown),
            ["mtu", ..] if no => self.mtu = Mtu::None,
            ["mtu", "opennhrp"] => self.mtu = Mtu::Interface,
            ["mtu", n] => self.mtu = Mtu::Value(num(n, 576, 1500)?),
            ["shortcut"] => self.shortcut = !no,
            ["redirect"] => self.redirect = !no,
            ["registration", "no-unique"] => self.no_unique = !no,
            ["map", "multicast", a] => {
                let a = if *a == "dynamic" { None } else { Some(parse(a, "address")?) };
                match self.multicast.iter().position(|x| *x == a) {
                    Some(i) if no => drop(self.multicast.remove(i)),
                    None if !no => self.multicast.push(a),
                    Some(_) => return Err(EXISTS.into()),
                    None => return Err(MISSING.into()),
                }
            }
            ["map", a] | ["map", a, _] if no => {
                self.maps.remove(&proto(a, v6)?).ok_or("Command failed")?;
            }
            ["map", a, "local"] => drop(self.maps.insert(proto(a, v6)?, None)),
            ["map", a, n] => {
                let a = proto(a, v6)?;
                self.maps.insert(a, Some(parse::<Ipv4Addr>(n, "IPv4 address")?.into()));
            }
            ["nhs", p, "nbma", nbma] => {
                let p = if *p == "dynamic" { None } else { Some(proto(p, v6)?) };
                if no {
                    let i = self.servers.iter().position(|s| s.proto == p && s.nbma == *nbma).ok_or(MISSING)?;
                    self.servers.remove(i);
                } else if self.servers.iter().any(|s| s.nbma == *nbma || p.is_some() && s.proto == p) {
                    return Err(EXISTS.into());
                } else {
                    self.servers.push(Server { proto: p, nbma: nbma.to_string() });
                }
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn config(&self, ip: &str, o: &mut String) {
        if self.network != 0 {
            putln!(o, " {ip} nhrp network-id {}", self.network);
        }
        if self.hold != HOLD {
            putln!(o, " {ip} nhrp holdtime {}", self.hold);
        }
        match self.mtu {
            Mtu::None => {}
            Mtu::Value(n) => putln!(o, " {ip} nhrp mtu {n}"),
            Mtu::Interface => putln!(o, " {ip} nhrp mtu opennhrp"),
        }
        for (on, name) in [(self.shortcut, "shortcut"), (self.redirect, "redirect"), (self.no_unique, "registration no-unique")] {
            if on {
                putln!(o, " {ip} nhrp {name}");
            }
        }
        let or = |a: &Option<IpAddr>, s: &str| a.map_or(s.to_string(), |a| a.to_string());
        self.maps.iter().for_each(|(p, n)| putln!(o, " {ip} nhrp map {p} {}", or(n, "local")));
        self.servers.iter().for_each(|s| putln!(o, " {ip} nhrp nhs {} nbma {}", or(&s.proto, "dynamic"), s.nbma));
        self.multicast.iter().for_each(|m| putln!(o, " {ip} nhrp map multicast {}", or(m, "dynamic")));
    }
}

impl Interface {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["tunnel", "protection", ..] if no => self.protection = None,
            ["tunnel", "protection", "vici", "profile", p] => self.protection = Some((p.to_string(), None)),
            ["tunnel", "protection", "vici", "profile", p, "fallback-profile", f] => self.protection = Some((p.to_string(), Some(f.to_string()))),
            ["tunnel", "source", ..] if no => self.source = None,
            ["tunnel", "source", i] => self.source = Some(i.to_string()),
            ["ip" | "ipv6", "nhrp", "authentication", ..] if no => self.password = None,
            [ip @ ("ip" | "ipv6"), "nhrp", "authentication", p] => {
                if p.len() > PASSWORD {
                    return Err(format!("Password size limit exceeded ({}>{PASSWORD})", p.len()).into());
                }
                self.password = Some((p.to_string(), *ip == "ipv6"));
            }
            [ip @ ("ip" | "ipv6"), "nhrp", w @ ..] => {
                let v6 = *ip == "ipv6";
                self.family[v6 as usize].configure(no, v6, w)?
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        matches!(
            (l.section(), &l.words().1[..]),
            (Section::Top, ["nhrp", ..]) | (Section::Interface, ["ip" | "ipv6", "nhrp", ..] | ["tunnel", "protection" | "source", ..])
        )
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        if !Config::wants(l) {
            return Err(CmdError::Unknown);
        }
        let (no, w) = l.words();
        if l.section() == Section::Interface {
            let head = l.parent(0).unwrap_or("");
            let name = head.split(' ').nth(1).unwrap_or("");
            let i = self.ifs.entry(name.into()).or_insert_with(|| (head.into(), Interface::default()));
            let r = i.1.configure(no, &w);
            if i.1 == Interface::default() {
                self.ifs.remove(name);
            }
            return r;
        }
        match w[..] {
            ["nhrp", "event", "socket", ..] if no => self.event_socket = None,
            ["nhrp", "event", "socket", p] => self.event_socket = Some(p.into()),
            ["nhrp", "nflog-group", ..] if no => self.nflog = None,
            ["nhrp", "nflog-group", n] => self.nflog = Some(num(n, 1, 65535)?),
            ["nhrp", "multicast-nflog-group", ..] if no => self.multicast_nflog = None,
            ["nhrp", "multicast-nflog-group", n] => self.multicast_nflog = Some(num(n, 1, 65535)?),
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn config(&self) -> String {
        let mut o = String::new();
        self.event_socket.iter().for_each(|p| putln!(o, "nhrp event socket {p}"));
        self.nflog.iter().for_each(|n| putln!(o, "nhrp nflog-group {n}"));
        self.multicast_nflog.iter().for_each(|n| putln!(o, "nhrp multicast-nflog-group {n}"));
        for (head, i) in self.ifs.values() {
            putln!(o, "{head}");
            if let Some((p, f)) = &i.protection {
                let f = f.as_ref().map_or(String::new(), |f| format!(" fallback-profile {f}"));
                putln!(o, " tunnel protection vici profile {p}{f}");
            }
            i.source.iter().for_each(|s| putln!(o, " tunnel source {s}"));
            if let Some((p, v6)) = &i.password {
                putln!(o, " {} nhrp authentication {p}", if *v6 { "ipv6" } else { "ip" });
            }
            i.family[0].config("ip", &mut o);
            i.family[1].config("ipv6", &mut o);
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

    const ALL: &str = "nhrp event socket /run/ev
nhrp nflog-group 1
nhrp multicast-nflog-group 2
interface gre1
 tunnel protection vici profile dmvpn fallback-profile old
 tunnel source eth0
 ip nhrp authentication secret
 ip nhrp network-id 42
 ip nhrp holdtime 10
 ip nhrp mtu 1400
 ip nhrp shortcut
 ip nhrp redirect
 ip nhrp registration no-unique
 ip nhrp map 10.0.0.7 local
 ip nhrp map 10.0.0.9 192.0.2.9
 ip nhrp nhs dynamic nbma hub.example.com
 ip nhrp nhs 10.0.0.254 nbma 192.0.2.1
 ip nhrp map multicast dynamic
 ip nhrp map multicast 192.0.2.1
 ipv6 nhrp network-id 43
 ipv6 nhrp map 2001:db8::9 192.0.2.9
exit
!
interface gre2
 tunnel protection vici profile other
 ip nhrp mtu opennhrp
exit
!
";

    #[test]
    fn round_trip() {
        let (c, e) = load(ALL);
        assert_eq!(e, [""; 0]);
        assert_eq!(c.config(), ALL);
        assert_eq!(load(&c.config()).0, c);
    }

    #[test]
    fn negation() {
        let mut off = String::new();
        for l in ALL.lines().filter(|l| *l != "!" && *l != "exit") {
            putln!(off, "{}", if l.starts_with("interface") { l.into() } else { format!("{}no {}", if l.starts_with(' ') { " " } else { "" }, l.trim()) });
        }
        let (c, e) = load(&format!("{ALL}{off}"));
        assert_eq!(e, [""; 0]);
        assert_eq!(c, Config::default());
        // Without the values where they do not matter.
        let short = "interface gre1\n no tunnel protection\n no ip nhrp authentication\n no ip nhrp network-id\n no ip nhrp holdtime\n no ip nhrp mtu\n no ip nhrp map 10.0.0.7\n";
        assert_eq!(load(&format!("{ALL}{short}")).1, [""; 0]);
    }

    #[test]
    fn refused() {
        let (_, e) = load("nhrp\nnhrp nflog-group 0\ninterface g\n ip nhrp map ::1 1.1.1.1\n ipv6 nhrp nhs 1.1.1.1 nbma x\n ip nhrp nhs dynamic nbma x\n ip nhrp nhs 1.1.1.1 nbma x\n ip nhrp authentication 123456789\n ipv6 nhrp mtu 1400\n no ip nhrp nhs 1.1.1.1 nbma x\n no ip nhrp map 9.9.9.9\n ip nhrp map multicast dynamic\n ip nhrp map multicast dynamic\n no ip nhrp map multicast 1.1.1.1\n ip nhrp holdtime 65001\n ip address 1.1.1.1/8\n");
        let e: Vec<&str> = e.iter().map(|e| e.split(": ").next().unwrap()).collect();
        let want = ["nhrp", "nhrp nflog-group 0", "ip nhrp map ::1 1.1.1.1", "ipv6 nhrp nhs 1.1.1.1 nbma x", "ip nhrp nhs 1.1.1.1 nbma x", "ip nhrp authentication 123456789", "ipv6 nhrp mtu 1400", "no ip nhrp nhs 1.1.1.1 nbma x", "no ip nhrp map 9.9.9.9", "ip nhrp map multicast dynamic", "no ip nhrp map multicast 1.1.1.1", "ip nhrp holdtime 65001", "ip address 1.1.1.1/8"];
        assert_eq!(e, want);
        // A refused statement leaves no section behind.
        assert_eq!(load("interface g\n ip nhrp foo\n").0, Config::default());
    }
}
