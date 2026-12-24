//! The section `mlag`, and `mlag id N` below interfaces.

use module_api::{absent, CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use rib_api::Mac;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Duration;

/// The kernel has 10 bits for it in LACP.
pub const MAX_ID: u16 = 1023;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Backup {
    pub addr: IpAddr,
    /// Empty: the default one.
    pub vrf: String,
    pub source: Option<IpAddr>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pair {
    /// The bridge port.
    pub peer_link: Option<String>,
    /// Where the two talk to each other.
    pub peer_interface: Option<String>,
    pub peer_address: Option<IpAddr>,
    pub backup: Option<Backup>,
    /// The lower one is the primary.
    pub priority: u16,
    pub system_mac: Option<Mac>,
    /// In LACP.
    pub system_priority: u16,
    pub startup_delay: Duration,
    pub keepalive: Duration,
    pub hold: Duration,
    pub anycast: Option<IpAddr>,
    pub password: Option<String>,
    pub shutdown: bool,
}

impl Default for Pair {
    fn default() -> Pair {
        Pair {
            peer_link: None, peer_interface: None, peer_address: None, backup: None, priority: 32768, system_mac: None, system_priority: 32768,
            startup_delay: Duration::from_secs(180), keepalive: Duration::from_secs(1), hold: Duration::from_secs(5), anycast: None, password: None, shutdown: false,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub pair: Option<Pair>,
    /// By interface: the statement that opens its section, and the number.
    pub bonds: BTreeMap<String, (String, u16)>,
}

fn mac(s: &str) -> Result<Mac, CmdError> {
    let bytes: Option<Vec<u8>> = s.split(':').map(|b| u8::from_str_radix(b, 16).ok().filter(|_| b.len() <= 2)).collect();
    let m: Option<Mac> = bytes.and_then(|b| b.try_into().ok());
    m.filter(|m| m[0] & 1 == 0 && *m != [0; 6]).ok_or_else(|| format!("'{s}' is not the MAC address of a host").into())
}

pub fn show_mac(m: &Mac) -> String {
    m.map(|b| format!("{b:02x}")).join(":")
}

fn interface(s: &str) -> Result<String, CmdError> {
    if s.is_empty() || s.len() > 15 || s.contains(['/', '"', '%', '\\']) {
        return Err(format!("'{s}' is not the name of an interface").into());
    }
    Ok(s.into())
}

fn host(s: &str) -> Result<IpAddr, CmdError> {
    let a: IpAddr = parse(s, "address")?;
    if a.is_multicast() || a.is_unspecified() || a.is_loopback() || a == IpAddr::from([255; 4]) {
        return Err(format!("{a} is not the address of a router").into());
    }
    Ok(a)
}

fn link_local(a: IpAddr) -> bool {
    matches!(a, IpAddr::V6(a) if proto_rt::ifaces::is_link_local(a))
}

impl Pair {
    fn set(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let d = Pair::default();
        match w {
            ["peer-link", ..] if no => self.peer_link = None,
            ["peer-link", i] => self.peer_link = Some(interface(i)?),
            ["peer-interface", ..] if no => self.peer_interface = None,
            ["peer-interface", i] => self.peer_interface = Some(interface(i)?),
            ["peer-address", ..] if no => self.peer_address = None,
            ["peer-address", a] => self.peer_address = Some(host(a)?),
            ["backup-address", ..] if no => self.backup = None,
            ["backup-address", a, rest @ ..] => {
                let mut b = Backup { addr: host(a)?, vrf: String::new(), source: None };
                let mut rest = rest;
                while let [k, v, more @ ..] = rest {
                    match *k {
                        "vrf" => b.vrf = if *v == "default" { String::new() } else { interface(v)? },
                        "source" => b.source = Some(host(v)?),
                        _ => return Err(CmdError::Unknown),
                    }
                    rest = more;
                }
                if !rest.is_empty() {
                    return Err(CmdError::Unknown);
                }
                if link_local(b.addr) || b.source.is_some_and(link_local) {
                    return Err("the backup goes over the network, not over a link".into());
                }
                if b.source.is_some_and(|s| s.is_ipv4() != b.addr.is_ipv4()) {
                    return Err("the source is of another address family".into());
                }
                self.backup = Some(b);
            }
            ["priority", ..] if no => self.priority = d.priority,
            ["priority", p] => self.priority = num(p, 0, u16::MAX)?,
            ["system-mac", ..] if no => self.system_mac = None,
            ["system-mac", m] => self.system_mac = Some(mac(m)?),
            ["system-priority", ..] if no => self.system_priority = d.system_priority,
            ["system-priority", p] => self.system_priority = num(p, 1, u16::MAX)?,
            ["startup-delay", ..] if no => self.startup_delay = d.startup_delay,
            ["startup-delay", s] => self.startup_delay = Duration::from_secs(num(s, 0, 3600)?),
            ["timers", ..] if no => (self.keepalive, self.hold) = (d.keepalive, d.hold),
            ["timers", k, h] => {
                let (k, h): (u64, u64) = (num(k, 100, 60_000)?, num(h, 300, 300_000)?);
                if h < 3 * k {
                    return Err("the hold time has to be at least three times the interval of keepalives".into());
                }
                (self.keepalive, self.hold) = (Duration::from_millis(k), Duration::from_millis(h));
            }
            ["vxlan", "anycast-address", ..] if no => self.anycast = None,
            ["vxlan", "anycast-address", a] => {
                let a = host(a)?;
                if link_local(a) {
                    return Err("tunnels cannot end at a link-local address".into());
                }
                self.anycast = Some(a);
            }
            ["password", ..] if no => self.password = None,
            ["password", p] => self.password = Some(p.to_string()),
            ["shutdown"] => self.shutdown = !no,
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn text(&self) -> String {
        let mut o = String::from("mlag\n");
        let d = Pair::default();
        for (k, v) in [("peer-link", &self.peer_link), ("peer-interface", &self.peer_interface)] {
            v.iter().for_each(|v| putln!(o, " {k} {v}"));
        }
        self.peer_address.iter().for_each(|a| putln!(o, " peer-address {a}"));
        if let Some(b) = &self.backup {
            let vrf = if b.vrf.is_empty() { String::new() } else { format!(" vrf {}", b.vrf) };
            putln!(o, " backup-address {}{vrf}{}", b.addr, b.source.map_or(String::new(), |s| format!(" source {s}")));
        }
        self.system_mac.iter().for_each(|m| putln!(o, " system-mac {}", show_mac(m)));
        if self.system_priority != d.system_priority {
            putln!(o, " system-priority {}", self.system_priority);
        }
        if self.priority != d.priority {
            putln!(o, " priority {}", self.priority);
        }
        if self.startup_delay != d.startup_delay {
            putln!(o, " startup-delay {}", self.startup_delay.as_secs());
        }
        if (self.keepalive, self.hold) != (d.keepalive, d.hold) {
            putln!(o, " timers {} {}", self.keepalive.as_millis(), self.hold.as_millis());
        }
        self.anycast.iter().for_each(|a| putln!(o, " vxlan anycast-address {a}"));
        self.password.iter().for_each(|p| putln!(o, " password {p}"));
        if self.shutdown {
            o += " shutdown\n";
        }
        o + "exit\n!\n"
    }

    /// The interface to talk over: that of the configuration, or else the VLAN on top of the
    /// peer link.
    pub fn talk_over<'a>(&'a self, ifaces: &'a proto_rt::Ifaces) -> Option<&'a rib_api::InterfaceInfo> {
        if let Some(i) = &self.peer_interface {
            return ifaces.by_name(i);
        }
        let link = ifaces.by_name(self.peer_link.as_ref()?)?;
        ifaces.ifs.values().find(|i| i.kind == "vlan" && i.parent == link.ifindex)
    }
}

/// Is the peer's address one that only makes sense together with an interface?
pub fn scoped(a: Ipv6Addr) -> bool {
    link_local(a.into())
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        match l.section() {
            Section::Mlag => true,
            Section::Top => l.line == "mlag",
            Section::Interface => l.line.starts_with("mlag "),
            _ => false,
        }
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        match (l.section(), &w[..]) {
            (Section::Top, ["mlag"]) if no => drop(self.pair.take().ok_or(absent("there is no MLAG"))?),
            (Section::Top, ["mlag"]) => drop(self.pair.get_or_insert_default()),
            (Section::Mlag, w) => match &mut self.pair {
                Some(p) => p.set(no, w)?,
                None if no => return Err(absent("there is no MLAG")),
                None => {
                    let mut p = Pair::default();
                    p.set(no, w)?;
                    self.pair = Some(p);
                }
            },
            (Section::Interface, ["mlag", "id", id @ ..]) => {
                let head = l.parent(0).unwrap_or("");
                let name = interface(head.split(' ').nth(1).unwrap_or(""))?;
                if no {
                    return self.bonds.remove(&name).map(drop).ok_or(absent("this interface has no MLAG number"));
                }
                let [id] = id else { return Err(CmdError::Unknown) };
                let id = num(id, 1, MAX_ID)?;
                if let Some((other, _)) = self.bonds.iter().find(|b| b.1 .1 == id && *b.0 != name) {
                    return Err(format!("this is the number of {other}").into());
                }
                self.bonds.insert(name, (head.into(), id));
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn text(&self) -> String {
        let mut o = self.pair.as_ref().map_or(String::new(), Pair::text);
        for (head, id) in self.bonds.values() {
            putln!(o, "{head}\n mlag id {id}\nexit\n!");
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

    const ALL: &str = "mlag
 peer-link peerlink
 peer-interface peerlink.4094
 peer-address fe80::1
 backup-address 192.0.2.2 vrf mgmt source 192.0.2.1
 system-mac 44:38:39:ff:00:01
 system-priority 1000
 priority 100
 startup-delay 10
 timers 300 1500
 vxlan anycast-address 2001:db8::9
 password secret
 shutdown
exit
!
interface bond1
 mlag id 1
exit
!
interface bond2 vrf RED
 mlag id 1023
exit
!
";

    #[test]
    fn round_trip() {
        let (c, e) = load(ALL);
        assert_eq!(e, [""; 0]);
        assert_eq!(c.text(), ALL);
        assert_eq!(load("mlag\n").0.text(), "mlag\nexit\n!\n");
        // Taken back one by one, in any order, and more than once.
        let mut c = c;
        let lines: Vec<ConfigLine> = parse(ALL).into_iter().filter(|l| !l.path.is_empty()).collect();
        for l in lines.iter().rev() {
            c.configure(&ConfigLine { line: format!("no {}", l.line), ..l.clone() }).unwrap();
        }
        assert_eq!(c.text(), "mlag\nexit\n!\n");
        let no = &parse("no mlag")[0];
        c.configure(no).unwrap();
        assert_eq!(c, Config::default());
        assert!(matches!(c.configure(no), Err(CmdError::Absent(_))));
        for l in lines.iter().rev() {
            assert!(matches!(c.configure(&ConfigLine { line: format!("no {}", l.line), ..l.clone() }), Err(CmdError::Absent(_))));
        }
        assert_eq!(c, Config::default());
    }

    #[test]
    fn mistakes() {
        let (c, e) = load("mlag\n peer-link a/b\n peer-address 224.0.0.1\n backup-address fe80::1\n backup-address 10.0.0.1 source ::9\n backup-address 10.0.0.1 vrf\n system-mac 01:00:00:00:00:01\n system-mac 1:2:3\n \
            priority 65536\n timers 1000 2000\n vxlan anycast-address fe80::1\n foo\n startup-delay 3601\nexit\ninterface a\n mlag id 0\n mlag id 1024\n mlag id\n mlag id 5\ninterface b\n mlag id 5\n");
        assert_eq!(e.len(), 16, "{e:#?}");
        assert_eq!((c.pair, c.bonds.len()), (Some(Pair::default()), 1));
    }
}
