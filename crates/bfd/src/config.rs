//! The `bfd` section of the configuration.

use crate::session::Params;
use bfd_api::SessionParams;
use module_api::{CmdError, ConfigLine, Section};
use proto_rt::cli::{num, parse};
use proto_rt::putln;
use std::collections::BTreeMap;
use std::fmt;
use std::net::{IpAddr, Ipv6Addr};

/// Settings of a peer or profile. `None`: not configured.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Settings {
    pub mult: Option<u8>,
    /// Milliseconds.
    pub rx: Option<u32>,
    pub tx: Option<u32>,
    pub echo: Option<bool>,
    /// 0: disabled.
    pub echo_rx: Option<u32>,
    pub echo_tx: Option<u32>,
    pub shutdown: Option<bool>,
    pub passive: Option<bool>,
    pub min_ttl: Option<u8>,
    pub log: Option<bool>,
    pub key_chain: Option<String>,
    pub meticulous: bool,
    /// Peers only.
    pub profile: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum PeerMode {
    Bfd,
    SbfdEcho,
    /// The reflector's discriminator.
    SbfdInit(u32),
}

/// A `peer` line.
#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct PeerKey {
    pub peer: IpAddr,
    pub mode: PeerMode,
    /// Only and always for S-BFD.
    pub name: Option<String>,
    pub multihop: bool,
    pub local: Option<IpAddr>,
    pub interface: Option<String>,
    pub vrf: String,
    /// Tunnel source and segments, for S-BFD.
    pub srv6: Option<(Ipv6Addr, Vec<Ipv6Addr>)>,
}

impl PeerKey {
    /// `w`: the words after `peer`.
    pub fn parse(w: &[&str]) -> Result<PeerKey, CmdError> {
        let mut k = PeerKey {
            peer: parse(w.first().ok_or("address missing")?, "address")?,
            mode: PeerMode::Bfd,
            name: None,
            multihop: false,
            local: None,
            interface: None,
            vrf: "default".into(),
            srv6: None,
        };
        let (mut mode, mut discr, mut source) = ("", None, None);
        let mut segs = vec![];
        let mut i = 1;
        while i < w.len() {
            if w[i] == "multihop" {
                k.multihop = true;
                i += 1;
                continue;
            }
            let v = *w
                .get(i + 1)
                .ok_or_else(|| CmdError::Failed(format!("value missing after '{}'", w[i])))?;
            match w[i] {
                "local-address" => k.local = Some(parse(v, "address")?),
                "interface" => k.interface = Some(v.into()),
                "vrf" => k.vrf = v.into(),
                "bfd-mode" => mode = v,
                "bfd-name" => k.name = Some(v.into()),
                "remote-discr" => discr = Some(num(v, 1u32, u32::MAX)?),
                "srv6-source-ipv6" => source = Some(parse::<Ipv6Addr>(v, "IPv6 address")?),
                "srv6-encap-data" => {
                    segs = w[i + 1..]
                        .iter()
                        .map_while(|s| s.parse().ok())
                        .collect::<Vec<Ipv6Addr>>();
                    if segs.is_empty() || segs.len() > 5 {
                        return Err("expected 1 to 5 IPv6 addresses after srv6-encap-data".into());
                    }
                    i += segs.len() + 1;
                    continue;
                }
                x => return Err(format!("unknown word '{x}'").into()),
            }
            i += 2;
        }
        if k.local.is_some_and(|l| l.is_ipv4() != k.peer.is_ipv4()) {
            return Err("peer and local address are of different address families".into());
        }
        if k.multihop && k.interface.is_some() {
            return Err("multihop excludes an interface".into());
        }
        k.mode = match (mode, discr) {
            ("" | "bfd", None) => PeerMode::Bfd,
            ("sbfd-echo", None) => PeerMode::SbfdEcho,
            ("sbfd-init", Some(d)) => PeerMode::SbfdInit(d),
            ("sbfd-init", None) => return Err("remote-discr missing".into()),
            _ => return Err("invalid bfd-mode or needless remote-discr".into()),
        };
        k.srv6 = match (source, segs.is_empty()) {
            (Some(s), false) => Some((s, segs)),
            (None, true) => None,
            _ => return Err("srv6-source-ipv6 and srv6-encap-data belong together".into()),
        };
        if k.mode == PeerMode::Bfd {
            if k.name.is_some() || k.srv6.is_some() {
                return Err("bfd-name and srv6 settings are for S-BFD only".into());
            }
            if k.multihop && k.local.is_none() {
                return Err("multihop peers need a local-address".into());
            }
        } else if k.name.is_none() || k.local.is_none() {
            return Err("S-BFD needs a bfd-name and a local-address".into());
        } else if k.srv6.is_some() && k.peer.is_ipv4() {
            return Err("SRv6 needs IPv6 addresses".into());
        }
        Ok(k)
    }

    /// Of the line in the configuration, which does not change from one version to the next.
    pub fn number(&self) -> u64 {
        let d = proto_rt::auth::md5(&[self.to_string().as_bytes()]);
        u64::from_be_bytes(*d.first_chunk().expect("16 bytes"))
    }
}

impl fmt::Display for PeerKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "peer {}", self.peer)?;
        match self.mode {
            PeerMode::Bfd => {}
            PeerMode::SbfdEcho => f.write_str(" bfd-mode sbfd-echo")?,
            PeerMode::SbfdInit(_) => f.write_str(" bfd-mode sbfd-init")?,
        }
        if let Some(n) = &self.name {
            write!(f, " bfd-name {n}")?;
        }
        if self.multihop {
            f.write_str(" multihop")?;
        }
        if let Some(l) = self.local {
            write!(f, " local-address {l}")?;
        }
        if self.vrf != "default" {
            write!(f, " vrf {}", self.vrf)?;
        }
        if let Some(i) = &self.interface {
            write!(f, " interface {i}")?;
        }
        if let PeerMode::SbfdInit(d) = self.mode {
            write!(f, " remote-discr {d}")?;
        }
        if let Some((s, l)) = &self.srv6 {
            write!(f, " srv6-source-ipv6 {s} srv6-encap-data")?;
            l.iter().try_for_each(|a| write!(f, " {a}"))?;
        }
        Ok(())
    }
}

impl Settings {
    fn set(&mut self, no: bool, w: &[&str], peer: Option<&PeerKey>) -> Result<(), CmdError> {
        fn ms(no: bool, w: &[&str]) -> Result<Option<u32>, CmdError> {
            match w {
                _ if no => Ok(None),
                [v] => num(v, 10, 4294967).map(Some),
                _ => Err("expected a time in milliseconds".into()),
            }
        }
        let multihop = peer.is_some_and(|p| p.multihop && p.mode == PeerMode::Bfd);
        match w {
            ["shutdown"] => self.shutdown = Some(!no),
            ["passive-mode"] => self.passive = Some(!no),
            ["log-session-changes"] => self.log = Some(!no),
            ["detect-multiplier", ..] if no => self.mult = None,
            ["detect-multiplier", v] => self.mult = Some(num(v, 1, 255)?),
            ["receive-interval", v @ ..] => self.rx = ms(no, v)?,
            ["transmit-interval", v @ ..] => self.tx = ms(no, v)?,
            ["echo-mode" | "echo-interval" | "echo", ..] if multihop => {
                return Err("Echo mode is only available for single hop sessions.".into());
            }
            ["echo-mode"] => self.echo = Some(!no),
            ["echo-interval", v @ ..] => {
                let v = ms(no, v)?;
                (self.echo_rx, self.echo_tx) = (v, v);
            }
            ["echo", "transmit-interval", v @ ..] => self.echo_tx = ms(no, v)?,
            ["echo", "receive-interval", "disabled"] if !no => self.echo_rx = Some(0),
            ["echo", "receive-interval", v @ ..] => self.echo_rx = ms(no, v)?,
            ["minimum-ttl", ..] if peer.is_some_and(|p| !p.multihop && p.mode == PeerMode::Bfd) => {
                return Err("Minimum TTL is only available for multi hop sessions.".into());
            }
            ["minimum-ttl", ..] if no => self.min_ttl = None,
            ["minimum-ttl", v] => self.min_ttl = Some(num(v, 1, 254)?),
            ["authentication", "key-chain", ..] if no => self.key_chain = None,
            ["authentication", "key-chain", c] => self.key_chain = Some(c.to_string()),
            ["authentication", "algorithm", "meticulous"] => self.meticulous = !no,
            ["profile", ..] if peer.is_some() && no => self.profile = None,
            ["profile", p] if peer.is_some() => self.profile = Some(p.to_string()),
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    fn render(&self, o: &mut String) {
        let mut l = |s: String| putln!(o, "  {s}");
        let flag = |on: bool| if on { "" } else { "no " };
        if let Some(p) = &self.profile {
            l(format!("profile {p}"));
        }
        if let Some(v) = self.mult {
            l(format!("detect-multiplier {v}"));
        }
        if let Some(v) = self.tx {
            l(format!("transmit-interval {v}"));
        }
        if let Some(v) = self.rx {
            l(format!("receive-interval {v}"));
        }
        // A `no` matters only over a profile; without one it is the default.
        let shown = |v: Option<bool>| v.filter(|v| *v || self.profile.is_some());
        if let Some(v) = shown(self.shutdown) {
            l(format!("{}shutdown", flag(v)));
        }
        if let Some(v) = shown(self.passive) {
            l(format!("{}passive-mode", flag(v)));
        }
        if let Some(v) = shown(self.log) {
            l(format!("{}log-session-changes", flag(v)));
        }
        if let Some(v) = self.min_ttl {
            l(format!("minimum-ttl {v}"));
        }
        if let Some(v) = shown(self.echo) {
            l(format!("{}echo-mode", flag(v)));
        }
        if let Some(v) = self.echo_tx {
            l(format!("echo transmit-interval {v}"));
        }
        match self.echo_rx {
            Some(0) => l("echo receive-interval disabled".into()),
            Some(v) => l(format!("echo receive-interval {v}")),
            None => {}
        }
        if let Some(c) = &self.key_chain {
            l(format!("authentication key-chain {c}"));
        }
        if self.meticulous {
            l("authentication algorithm meticulous".into());
        }
    }

    /// Own settings over those of the profile over the defaults.
    pub fn resolve(&self, profile: Option<&Settings>) -> Params {
        let none = Settings::default();
        let p = profile.unwrap_or(&none);
        let d = Params::default();
        let us = |a: Option<u32>, b: Option<u32>, d: u32| a.or(b).map_or(d, |ms| ms * 1000);
        Params {
            mult: self.mult.or(p.mult).unwrap_or(d.mult),
            min_tx: us(self.tx, p.tx, d.min_tx),
            min_rx: us(self.rx, p.rx, d.min_rx),
            echo: self.echo.or(p.echo).unwrap_or(false),
            echo_tx: us(self.echo_tx, p.echo_tx, d.echo_tx),
            echo_rx: us(self.echo_rx, p.echo_rx, d.echo_rx),
            shutdown: self.shutdown.or(p.shutdown).unwrap_or(false),
            passive: self.passive.or(p.passive).unwrap_or(false),
            min_ttl: self.min_ttl.or(p.min_ttl).unwrap_or(d.min_ttl),
            cpi: false,
            log: self.log.or(p.log).unwrap_or(false),
            key_chain: self.key_chain.clone().or_else(|| p.key_chain.clone()),
            meticulous: self.meticulous || p.meticulous,
        }
    }

    /// What a protocol asked for.
    pub fn of_client(p: &SessionParams) -> Settings {
        Settings {
            mult: p.detect_mult.filter(|m| *m > 0),
            rx: p.min_rx_ms.map(|v| v.clamp(10, 4294967)),
            tx: p.min_tx_ms.map(|v| v.clamp(10, 4294967)),
            min_ttl: p.min_ttl,
            profile: p.profile.clone(),
            ..Default::default()
        }
    }
}

#[derive(Default)]
pub struct Config {
    pub profiles: BTreeMap<String, Settings>,
    pub peers: BTreeMap<PeerKey, Settings>,
    /// S-BFD discriminators we answer to, and the address they belong to.
    pub reflectors: BTreeMap<u32, IpAddr>,
    pub debug: std::collections::BTreeSet<&'static str>,
}

/// `100`, `100-300`
fn discriminators(s: &str) -> Result<std::ops::RangeInclusive<u32>, CmdError> {
    let (a, b) = s.split_once('-').unwrap_or((s, s));
    let r = num(a, 1, u32::MAX)?..=num(b, 1, u32::MAX)?;
    if r.is_empty() || r.end() - r.start() >= 65536 {
        return Err(format!("illegal discriminator range '{s}'").into());
    }
    Ok(r)
}

impl Config {
    pub fn configure(&mut self, l: &ConfigLine) -> Result<(), CmdError> {
        let (no, w) = l.words();
        match (l.section(), &w[..]) {
            (Section::Top, ["bfd"]) => {
                if no {
                    *self = Config {
                        debug: std::mem::take(&mut self.debug),
                        ..Default::default()
                    };
                }
            }
            (Section::Top, ["debug", "bfd", what]) => {
                let what = ["distributed", "peer", "zebra", "network"]
                    .into_iter()
                    .find(|x| x == what)
                    .ok_or(CmdError::Unknown)?;
                if no {
                    self.debug.remove(what)
                } else {
                    self.debug.insert(what)
                };
            }
            (Section::Bfd, ["peer", rest @ ..]) => {
                let k = PeerKey::parse(rest)?;
                if no {
                    self.peers.remove(&k).ok_or_else(|| module_api::absent("no such peer"))?;
                } else {
                    if k.name.is_some() && self.peers.keys().any(|p| p.name == k.name && *p != k) {
                        return Err("the bfd-name is already used".into());
                    }
                    self.peers.entry(k).or_default();
                }
            }
            (Section::Bfd, ["profile", p]) => {
                if no {
                    self.profiles.remove(*p);
                } else {
                    self.profiles.entry(p.to_string()).or_default();
                }
            }
            (Section::Bfd, ["sbfd", "reflector", "source-address", a, "discriminator", d @ ..])
                if !no && !d.is_empty() =>
            {
                let a: IpAddr = parse(a, "address")?;
                for x in d
                    .iter()
                    .map(|d| discriminators(d))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .flatten()
                {
                    self.reflectors.insert(x, a);
                }
            }
            (Section::Bfd, ["sbfd", "reflector"] | ["sbfd", "reflector", "all"]) if no => {
                self.reflectors.clear()
            }
            (Section::Bfd, ["sbfd", "reflector", "source-address", _, "discriminator", d @ ..])
                if no =>
            {
                for x in d
                    .iter()
                    .map(|d| discriminators(d))
                    .collect::<Result<Vec<_>, _>>()?
                    .into_iter()
                    .flatten()
                {
                    self.reflectors.remove(&x);
                }
            }
            (Section::Bfd, ["sbfd", "reflector", d @ ..]) if no && d.len() <= 2 => {
                let from = num(d[0], 0, u32::MAX)?;
                let to = num(d[d.len() - 1], from, u32::MAX)?;
                self.reflectors.retain(|x, _| !(from..=to).contains(x));
            }
            (Section::BfdPeer, _) => {
                let line: Vec<&str> = l.parent(1).unwrap_or_default().split(' ').skip(1).collect();
                let k = PeerKey::parse(&line)?;
                self.peers
                    .get_mut(&k)
                    .ok_or_else(|| module_api::absent("no such peer"))?
                    .set(no, &w, Some(&k))?;
            }
            (Section::BfdProfile, _) => {
                let name = l
                    .parent(1)
                    .and_then(|p| p.split(' ').nth(1))
                    .unwrap_or_default();
                self.profiles
                    .get_mut(name)
                    .ok_or_else(|| module_api::absent("no such profile"))?
                    .set(no, &w, None)?;
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub fn render(&self) -> String {
        let mut o = String::new();
        for d in &self.debug {
            putln!(o, "debug bfd {d}");
        }
        if self.profiles.is_empty() && self.peers.is_empty() && self.reflectors.is_empty() {
            return o;
        }
        o += "!\nbfd\n";
        for (n, s) in &self.profiles {
            putln!(o, " profile {n}");
            s.render(&mut o);
            o += " exit\n !\n";
        }
        for (k, s) in &self.peers {
            putln!(o, " {k}");
            s.render(&mut o);
            o += " exit\n !\n";
        }
        for (d, a) in &self.reflectors {
            putln!(o, " sbfd reflector source-address {a} discriminator {d}");
        }
        o += "exit\n!\n";
        o
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(t: &str) -> (Config, Vec<String>) {
        let mut c = Config::default();
        let e = module_api::config::parse(t)
            .iter()
            .filter_map(|l| c.configure(l).err().map(|e| format!("{}: {e}", l.line)))
            .collect();
        (c, e)
    }

    #[test]
    fn round_trip() {
        let t = "debug bfd peer
!
bfd
 profile fast
  detect-multiplier 5
  transmit-interval 20
  receive-interval 30
  shutdown
  echo-mode
  echo receive-interval disabled
 exit
 !
 peer 192.0.2.1
 exit
 !
 peer 192.0.2.1 vrf RED interface eth0
  profile fast
  no shutdown
  authentication key-chain k
  authentication algorithm meticulous
 exit
 !
 peer 192.0.2.9 multihop local-address 10.0.0.1
  minimum-ttl 250
 exit
 !
 peer 200::d bfd-mode sbfd-init bfd-name a-b-d multihop local-address 200::a remote-discr 456 srv6-source-ipv6 200::a srv6-encap-data 100::b 100::d
 exit
 !
 sbfd reflector source-address 200::d discriminator 456
exit
!
";
        let (c, e) = load(t);
        assert!(e.is_empty(), "{e:?}");
        assert_eq!(c.render(), t);
        let vrf = c.peers.iter().find(|p| p.0.vrf == "RED").unwrap().1;
        let p = vrf.resolve(c.profiles.get("fast"));
        assert_eq!(
            (
                p.mult,
                p.min_tx,
                p.shutdown,
                p.echo,
                p.echo_rx,
                p.meticulous
            ),
            (5, 20_000, false, true, 0, true)
        );
    }

    #[test]
    fn mistakes() {
        for l in [
            "peer 1.1.1.1 multihop",
            "peer 1.1.1.1 local-address ::1",
            "peer x",
            "peer 1.1.1.1 interface",
            "peer 1.1.1.1 foo bar",
            "peer ::1 bfd-mode sbfd-init bfd-name a local-address ::2",
            "peer 1.1.1.1\n  minimum-ttl 5",
            "peer 1.1.1.1 multihop local-address 2.2.2.2\n  echo-mode",
            "peer 1.1.1.1\n  detect-multiplier 0",
            "sbfd reflector source-address ::1 discriminator 5-4",
        ] {
            assert_eq!(load(&format!("bfd\n {l}")).1.len(), 1, "{l}");
        }
        let (c, _) = load(
            "bfd\n sbfd reflector source-address ::1 discriminator 5 7-9\n no sbfd reflector 8 9",
        );
        assert_eq!(c.reflectors.keys().copied().collect::<Vec<_>>(), [5, 7]);
        let (c, _) = load("bfd\n peer 1.1.1.1\nend\nno bfd");
        assert_eq!(c.render(), "");
    }
}
