//! The `mpls ldp` and `l2vpn` sections.

use crate::packet::{PW_ETHERNET, PW_ETHERNET_TAGGED};
use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

pub const LINK_HOLD: u16 = 15;
pub const TARGET_HOLD: u16 = 45;
pub const HELLO_INTERVAL: u16 = 5;
pub const KEEPALIVE: u16 = 180;
pub const SYNC_WAIT: u16 = 10;
pub const PW_MTU: u16 = 1500;

/// Hello timers; whatever is not set here comes from the level above.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Times {
    pub hold: Option<u16>,
    pub interval: Option<u16>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct IfConf {
    pub times: Times,
    pub no_establish_hello: bool,
}

/// An optional restriction to an access list.
pub type Acl = Option<String>;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Allocate {
    HostRoutes,
    For(String),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct AfConf {
    pub enabled: bool,
    pub transport: Option<IpAddr>,
    pub link: Times,
    pub targeted: Times,
    pub accept_targeted: Option<Acl>,
    pub no_gtsm: bool,
    pub keepalive: Option<u16>,
    pub allocate: Option<Allocate>,
    pub advertise_to: Acl,
    pub advertise_for: Acl,
    pub explicit_null: Option<Acl>,
    pub accept_from: Acl,
    pub accept_for: Acl,
    pub targets: BTreeSet<IpAddr>,
    pub ifs: BTreeMap<String, IfConf>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Gtsm {
    Disable,
    Hops(u8),
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NbrConf {
    pub password: Option<String>,
    pub keepalive: Option<u16>,
    pub gtsm: Option<Gtsm>,
}

/// Handed over with the state of a pseudowire, see [`crate::engine::Ldp`].
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PwConf {
    pub lsr: Option<Ipv4Addr>,
    pub addr: Option<IpAddr>,
    pub id: Option<u32>,
    pub control_word: bool,
    pub status: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct L2vpn {
    pub ty: u16,
    pub mtu: u16,
    pub bridge: Option<String>,
    pub ifs: BTreeSet<String>,
    pub pws: BTreeMap<String, PwConf>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Config {
    pub enabled: bool,
    pub router_id: Option<Ipv4Addr>,
    pub link: Times,
    pub targeted: Times,
    pub prefer_ipv4: bool,
    pub cisco: bool,
    pub ordered: bool,
    pub sync_wait: Option<u16>,
    pub allow_broken: bool,
    pub nbrs: BTreeMap<Ipv4Addr, NbrConf>,
    /// IPv4 and IPv6.
    pub af: [AfConf; 2],
    pub l2vpns: BTreeMap<String, L2vpn>,
}

fn times(t: &mut Times, no: bool, w: &[&str]) -> Result<(), CmdError> {
    let (f, v) = match w {
        ["holdtime", v @ ..] => (&mut t.hold, v),
        ["interval", v @ ..] => (&mut t.interval, v),
        _ => return Err(CmdError::Unknown),
    };
    *f = match v {
        _ if no => None,
        [v] => Some(num(v, 1, 65535)?),
        _ => return Err(CmdError::Unknown),
    };
    Ok(())
}

fn times_config(o: &mut String, pad: &str, what: &str, t: &Times) {
    for (v, n) in [(t.hold, "holdtime"), (t.interval, "interval")] {
        if let Some(v) = v {
            putln!(o, "{pad}discovery {what} {n} {v}");
        }
    }
}

fn acl_suffix(word: &str, a: &Acl) -> String {
    a.as_ref().map_or(String::new(), |a| format!(" {word} {a}"))
}

impl Config {
    pub fn wants(l: &ConfigLine) -> bool {
        l.line == "mpls ldp" || matches!(l.words(), (false, w) if matches!(w[..], ["l2vpn", ..]))
    }

    pub fn dual_stack(&self) -> bool {
        self.af[0].enabled && self.af[1].enabled
    }
    /// Hold time and interval of link hellos.
    pub fn link_times(&self, v6: bool, i: &IfConf) -> (u16, u16) {
        let l = [&i.times, &self.af[v6 as usize].link, &self.link];
        (
            l.iter().find_map(|t| t.hold).unwrap_or(LINK_HOLD),
            l.iter().find_map(|t| t.interval).unwrap_or(HELLO_INTERVAL),
        )
    }
    pub fn target_times(&self, v6: bool) -> (u16, u16) {
        let l = [&self.af[v6 as usize].targeted, &self.targeted];
        (
            l.iter().find_map(|t| t.hold).unwrap_or(TARGET_HOLD),
            l.iter().find_map(|t| t.interval).unwrap_or(HELLO_INTERVAL),
        )
    }

    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let name = |depth| {
            let w = l.parent(depth).unwrap_or_default().split(' ');
            w.collect::<Vec<_>>()
        };
        match (l.section(), &w[..]) {
            (Section::Top, ["mpls", "ldp"]) => {
                if no {
                    let l2vpns = std::mem::take(&mut self.l2vpns);
                    *self = Config {
                        l2vpns,
                        ..Config::default()
                    };
                } else {
                    self.enabled = true;
                }
                Ok(())
            }
            (Section::Top, ["l2vpn", n, "type", "vpls"]) => {
                if no {
                    self.l2vpns.remove(*n);
                } else {
                    self.l2vpns.entry(n.to_string()).or_insert(L2vpn {
                        ty: PW_ETHERNET,
                        mtu: PW_MTU,
                        bridge: None,
                        ifs: BTreeSet::new(),
                        pws: BTreeMap::new(),
                    });
                }
                Ok(())
            }
            (Section::Ldp, w) => self.global(no, w),
            (Section::LdpAf, w) => {
                let v6 = name(1).last() == Some(&"ipv6");
                self.af[v6 as usize].configure(v6, no, w)
            }
            (Section::LdpInterface, w) => {
                let v6 = name(1).last() == Some(&"ipv6");
                let ifname = name(2).last().unwrap_or(&"").to_string();
                let i = self.af[v6 as usize].ifs.get_mut(&ifname);
                let i = i.ok_or_else(|| module_api::absent("the interface is gone"))?;
                match w {
                    ["discovery", "hello", w @ ..] => times(&mut i.times, no, w),
                    ["disable-establish-hello"] => {
                        i.no_establish_hello = !no;
                        Ok(())
                    }
                    _ => Err(CmdError::Unknown),
                }
            }
            (Section::L2vpn | Section::L2vpnPw, w) => {
                let n = name(0)[1].to_string();
                let v = self.l2vpns.get_mut(&n).ok_or_else(|| module_api::absent("the L2VPN is gone"))?;
                if l.section() == Section::L2vpn {
                    v.configure(no, w)
                } else {
                    let n = name(1).last().unwrap_or(&"").to_string();
                    pw(v.pws.get_mut(&n).ok_or_else(|| module_api::absent("the pseudowire is gone"))?, no, w)
                }
            }
            _ => Err(CmdError::Unknown),
        }
    }

    fn global(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["router-id", ..] if no => self.router_id = None,
            ["router-id", a] => {
                let a: Ipv4Addr = parse(a, "IPv4 address")?;
                if a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast() {
                    return Err("the router id must be a unicast address".into());
                }
                self.router_id = Some(a);
            }
            ["address-family", f @ ("ipv4" | "ipv6")] => {
                let af = &mut self.af[(*f == "ipv6") as usize];
                if no {
                    *af = AfConf::default();
                } else {
                    af.enabled = true;
                }
            }
            ["discovery", "hello", w @ ..] => times(&mut self.link, no, w)?,
            ["discovery", "targeted-hello", w @ ..] => times(&mut self.targeted, no, w)?,
            ["dual-stack", "transport-connection", "prefer", "ipv4"] => self.prefer_ipv4 = !no,
            ["dual-stack", "cisco-interop"] => self.cisco = !no,
            ["ordered-control"] => self.ordered = !no,
            ["wait-for-sync", ..] if no => self.sync_wait = None,
            ["wait-for-sync", s] => self.sync_wait = Some(num(s, 1, 10000)?),
            ["install", "allow-broken-lsps" | "allow-broken-lsp"] => self.allow_broken = !no,
            ["neighbor", id, w @ ..] => {
                let id: Ipv4Addr = parse(id, "LSR id")?;
                let n = self.nbrs.entry(id).or_default();
                let r = match w {
                    ["password", ..] if no => {
                        n.password = None;
                        Ok(())
                    }
                    ["password", p] if p.len() > 80 => {
                        Err("the password is longer than 80 characters".into())
                    }
                    ["password", p] => {
                        n.password = Some(p.to_string());
                        Ok(())
                    }
                    ["session", "holdtime", ..] if no => {
                        n.keepalive = None;
                        Ok(())
                    }
                    ["session", "holdtime", s] => num(s, 15, 65535).map(|s| n.keepalive = Some(s)),
                    ["ttl-security", ..] if no => {
                        n.gtsm = None;
                        Ok(())
                    }
                    ["ttl-security", "disable"] => {
                        n.gtsm = Some(Gtsm::Disable);
                        Ok(())
                    }
                    ["ttl-security", "hops", h] => {
                        num(h, 1, 254).map(|h| n.gtsm = Some(Gtsm::Hops(h)))
                    }
                    _ => Err(CmdError::Unknown),
                };
                if *n == NbrConf::default() {
                    self.nbrs.remove(&id);
                }
                return r;
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn config(&self) -> String {
        let mut o = String::new();
        if self.enabled {
            self.ldp_config(&mut o);
        }
        for (n, v) in &self.l2vpns {
            putln!(o, "l2vpn {n} type vpls");
            if v.ty == PW_ETHERNET_TAGGED {
                o += " vc type ethernet-tagged\n";
            }
            if v.mtu != PW_MTU {
                putln!(o, " mtu {}", v.mtu);
            }
            if let Some(b) = &v.bridge {
                putln!(o, " bridge {b}");
            }
            for i in &v.ifs {
                putln!(o, " member interface {i}");
            }
            for (n, p) in &v.pws {
                putln!(o, " !\n member pseudowire {n}");
                if let Some(a) = p.lsr {
                    putln!(o, "  neighbor lsr-id {a}");
                }
                if let Some(a) = p.addr {
                    putln!(o, "  neighbor address {a}");
                }
                if let Some(i) = p.id {
                    putln!(o, "  pw-id {i}");
                }
                if !p.control_word {
                    o += "  control-word exclude\n";
                }
                if !p.status {
                    o += "  pw-status disable\n";
                }
                o += " exit\n";
            }
            o += "exit\n!\n";
        }
        o
    }

    fn ldp_config(&self, o: &mut String) {
        *o += "mpls ldp\n";
        if let Some(i) = self.router_id {
            putln!(o, " router-id {i}");
        }
        times_config(o, " ", "hello", &self.link);
        times_config(o, " ", "targeted-hello", &self.targeted);
        if self.prefer_ipv4 {
            *o += " dual-stack transport-connection prefer ipv4\n";
        }
        if self.cisco {
            *o += " dual-stack cisco-interop\n";
        }
        if self.ordered {
            *o += " ordered-control\n";
        }
        if let Some(s) = self.sync_wait {
            putln!(o, " wait-for-sync {s}");
        }
        if self.allow_broken {
            *o += " install allow-broken-lsps\n";
        }
        for (id, n) in &self.nbrs {
            if let Some(s) = n.keepalive {
                putln!(o, " neighbor {id} session holdtime {s}");
            }
            match n.gtsm {
                Some(Gtsm::Disable) => putln!(o, " neighbor {id} ttl-security disable"),
                Some(Gtsm::Hops(h)) => putln!(o, " neighbor {id} ttl-security hops {h}"),
                None => {}
            }
            if let Some(p) = &n.password {
                putln!(o, " neighbor {id} password {p}");
            }
        }
        for (a, af) in self.af.iter().zip(["ipv4", "ipv6"]) {
            if a.enabled {
                putln!(o, " !\n address-family {af}");
                a.config(o);
                *o += " exit-address-family\n";
            }
        }
        *o += "exit\n!\n";
    }
}

impl AfConf {
    fn configure(&mut self, v6: bool, no: bool, w: &[&str]) -> Result<(), CmdError> {
        let addr = |s: &str| -> Result<IpAddr, CmdError> {
            let what = if v6 { "IPv6 address" } else { "IPv4 address" };
            let a: IpAddr = parse(s, what)?;
            let ll = matches!(a, IpAddr::V6(a) if proto_rt::ifaces::is_link_local(a));
            if a.is_ipv6() != v6 || a.is_unspecified() || a.is_multicast() || a.is_loopback() || ll
            {
                return Err(format!("'{s}' is not a usable {what}").into());
            }
            Ok(a)
        };
        match w {
            ["discovery", "transport-address", ..] if no => self.transport = None,
            ["discovery", "transport-address", a] => self.transport = Some(addr(a)?),
            ["discovery", "hello", w @ ..] => times(&mut self.link, no, w)?,
            ["discovery", "targeted-hello", "accept", ..] if no => self.accept_targeted = None,
            ["discovery", "targeted-hello", "accept"] => self.accept_targeted = Some(None),
            ["discovery", "targeted-hello", "accept", "from", a] => {
                self.accept_targeted = Some(Some(a.to_string()))
            }
            ["discovery", "targeted-hello", w @ ..] => times(&mut self.targeted, no, w)?,
            ["interface", i] => {
                if no {
                    self.ifs.remove(*i);
                } else {
                    self.ifs.entry(i.to_string()).or_default();
                }
            }
            ["neighbor", a, "targeted"] => {
                let a = addr(a)?;
                if no {
                    self.targets.remove(&a);
                } else {
                    self.targets.insert(a);
                }
            }
            ["ttl-security", "disable"] => self.no_gtsm = !no,
            ["session", "holdtime", ..] if no => self.keepalive = None,
            ["session", "holdtime", s] => self.keepalive = Some(num(s, 15, 65535)?),
            ["label", "local", "allocate", ..] if no => self.allocate = None,
            ["label", "local", "allocate", "host-routes"] => {
                self.allocate = Some(Allocate::HostRoutes)
            }
            ["label", "local", "allocate", "for", a] => {
                self.allocate = Some(Allocate::For(a.to_string()))
            }
            ["label", "local", "advertise", "explicit-null", ..] if no => self.explicit_null = None,
            ["label", "local", "advertise", "explicit-null"] => self.explicit_null = Some(None),
            ["label", "local", "advertise", "explicit-null", "for", a] => {
                self.explicit_null = Some(Some(a.to_string()))
            }
            ["label", "local", "advertise", w @ ..] => {
                (self.advertise_to, self.advertise_for) = pair(no, w, "to")?;
            }
            ["label", "remote", "accept", w @ ..] => {
                (self.accept_from, self.accept_for) = pair(no, w, "from")?;
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn config(&self, o: &mut String) {
        times_config(o, "  ", "hello", &self.link);
        times_config(o, "  ", "targeted-hello", &self.targeted);
        if let Some(a) = &self.accept_targeted {
            putln!(
                o,
                "  discovery targeted-hello accept{}",
                acl_suffix("from", a)
            );
        }
        match self.transport {
            Some(a) => putln!(o, "  discovery transport-address {a}"),
            None => *o += "  ! Incomplete config, specify a discovery transport-address\n",
        }
        match &self.allocate {
            Some(Allocate::HostRoutes) => *o += "  label local allocate host-routes\n",
            Some(Allocate::For(a)) => putln!(o, "  label local allocate for {a}"),
            None => {}
        }
        let (to, for_) = (&self.advertise_to, &self.advertise_for);
        if to.is_some() || for_.is_some() {
            putln!(
                o,
                "  label local advertise{}{}",
                acl_suffix("to", to),
                acl_suffix("for", for_)
            );
        }
        if let Some(a) = &self.explicit_null {
            putln!(
                o,
                "  label local advertise explicit-null{}",
                acl_suffix("for", a)
            );
        }
        let (from, for_) = (&self.accept_from, &self.accept_for);
        if from.is_some() || for_.is_some() {
            putln!(
                o,
                "  label remote accept{}{}",
                acl_suffix("from", from),
                acl_suffix("for", for_)
            );
        }
        if self.no_gtsm {
            *o += "  ttl-security disable\n";
        }
        if let Some(s) = self.keepalive {
            putln!(o, "  session holdtime {s}");
        }
        for t in &self.targets {
            putln!(o, "  neighbor {t} targeted");
        }
        for (n, i) in &self.ifs {
            putln!(o, "  !\n  interface {n}");
            times_config(o, "   ", "hello", &i.times);
            if i.no_establish_hello {
                *o += "   disable-establish-hello\n";
            }
            *o += "  exit\n";
        }
    }
}

/// `{to|from ACL | for ACL}`, in any order.
fn pair(no: bool, w: &[&str], first: &str) -> Result<(Acl, Acl), CmdError> {
    let mut r = (None, None);
    if no {
        return Ok(r);
    }
    for p in w.chunks(2) {
        match p {
            [k, a] if *k == first => r.0 = Some(a.to_string()),
            ["for", a] => r.1 = Some(a.to_string()),
            _ => return Err(CmdError::Unknown),
        }
    }
    Ok(r)
}

impl L2vpn {
    fn configure(&mut self, no: bool, w: &[&str]) -> Result<(), CmdError> {
        match w {
            ["bridge", ..] if no => self.bridge = None,
            ["bridge", b] => self.bridge = Some(b.to_string()),
            ["mtu", ..] if no => self.mtu = PW_MTU,
            ["mtu", m] => self.mtu = num(m, 1500, 9180)?,
            ["vc", "type", ..] if no => self.ty = PW_ETHERNET,
            ["vc", "type", "ethernet"] => self.ty = PW_ETHERNET,
            ["vc", "type", "ethernet-tagged"] => self.ty = PW_ETHERNET_TAGGED,
            ["member", "interface", i] if no => drop(self.ifs.remove(*i)),
            ["member", "interface", i] => drop(self.ifs.insert(i.to_string())),
            ["member", "pseudowire", p] if no => drop(self.pws.remove(*p)),
            ["member", "pseudowire", p] => {
                self.pws.entry(p.to_string()).or_insert(PwConf {
                    lsr: None,
                    addr: None,
                    id: None,
                    control_word: true,
                    status: true,
                });
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }
}

fn pw(p: &mut PwConf, no: bool, w: &[&str]) -> Result<(), CmdError> {
    match w {
        ["neighbor", "lsr-id", ..] if no => p.lsr = None,
        ["neighbor", "lsr-id", a] => p.lsr = Some(parse(a, "LSR id")?),
        ["neighbor", "address", ..] if no => p.addr = None,
        ["neighbor", "address", a] => p.addr = Some(parse(a, "address")?),
        ["pw-id", ..] if no => p.id = None,
        ["pw-id", i] => p.id = Some(num(i, 1, u32::MAX)?),
        ["control-word", ..] if no => p.control_word = true,
        ["control-word", c @ ("include" | "exclude")] => p.control_word = *c == "include",
        ["pw-status", "disable"] => p.status = no,
        _ => return Err(CmdError::Unknown),
    }
    Ok(())
}

#[test]
fn round_trip() {
    let text = "mpls ldp
 router-id 1.1.1.1
 discovery hello holdtime 30
 discovery targeted-hello interval 7
 dual-stack transport-connection prefer ipv4
 dual-stack cisco-interop
 ordered-control
 wait-for-sync 20
 install allow-broken-lsps
 neighbor 2.2.2.2 session holdtime 60
 neighbor 2.2.2.2 ttl-security hops 3
 neighbor 2.2.2.2 password secret
 neighbor 3.3.3.3 ttl-security disable
 !
 address-family ipv4
  discovery hello interval 2
  discovery targeted-hello accept from A
  discovery transport-address 1.1.1.1
  label local allocate host-routes
  label local advertise to A for B
  label local advertise explicit-null for C
  label remote accept from D for E
  ttl-security disable
  session holdtime 45
  neighbor 4.4.4.4 targeted
  !
  interface eth0
   discovery hello holdtime 9
   disable-establish-hello
  exit
  !
  interface eth1
  exit
 exit-address-family
 !
 address-family ipv6
  discovery transport-address 2001:db8::1
  label local allocate for F
  !
  interface eth0
  exit
 exit-address-family
exit
!
l2vpn V type vpls
 vc type ethernet-tagged
 mtu 1600
 bridge br0
 member interface eth5
 !
 member pseudowire mpw0
  neighbor lsr-id 2.2.2.2
  neighbor address 2001:db8::2
  pw-id 100
  control-word exclude
  pw-status disable
 exit
exit
!
";
    let mut c = Config::default();
    let load = |c: &mut Config, t: &str| {
        for l in module_api::config::parse(t) {
            assert_eq!(c.configure(&l), Ok(()), "{}", l.line);
        }
    };
    load(&mut c, text);
    assert_eq!(c.config(), text);
    assert_eq!(c.link_times(false, &c.af[0].ifs["eth0"]), (9, 2));
    assert_eq!(c.link_times(true, &c.af[1].ifs["eth0"]), (30, 5));
    // Taking everything away again.
    load(&mut c, "mpls ldp\n no neighbor 3.3.3.3 ttl-security disable\n address-family ipv4\n  no interface eth0\n  no label remote accept from D for E");
    assert!(c.nbrs.len() == 1 && c.af[0].ifs.len() == 1 && c.af[0].accept_from.is_none());
    load(&mut c, "no l2vpn V type vpls\nno mpls ldp");
    assert_eq!(c, Config::default());
}
