//! SRv6: locators from the configuration, and local segments (SIDs), which are
//! routes with a special action in the main table.

use super::*;
use crate::config::StaticSid;
use std::fmt::Write;
use std::net::Ipv6Addr;

/// Told apart by this from the routes of the RIB, which have metric 20.
pub const SID_METRIC: u32 = 10;
/// Segments that do not belong to a VRF need some interface. As in FRR.
const DEVICE: &str = "sr0";

/// How a segment is to be in the kernel.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
struct Sid {
    dst: Prefix,
    dev: u32,
    action: nl::Seg6Action,
    /// Length of the locator's block and of what is shifted out, for micro-segments.
    next_csid: Option<(u8, u8)>,
    psp: bool,
    proto: u8,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Srv6 {
    sent: BTreeMap<String, Locator>,
    installed: BTreeMap<Ipv6Addr, (Sid, bool)>,
    /// `sr0` is our creation.
    device: bool,
    source: Option<Ipv6Addr>,
    /// What went wrong, to report it only once.
    failed: BTreeMap<Ipv6Addr, String>,
    /// Told to clients.
    sent_sids: BTreeMap<Ipv6Addr, rib_api::StaticSid>,
}

impl LocatorConf {
    pub fn locator(&self, name: &str) -> Option<Locator> {
        let prefix = self.prefix?;
        let (mut node, mut func, mut usid) = (if self.usid { 16 } else { 24 }, 16, self.usid);
        let mut block = None;
        match self.format.as_deref() {
            Some("usid-f3216") => (block, node, func, usid) = (Some(32), 16, 16, true),
            Some("usid-f4816") => (block, node, func, usid) = (Some(48), 16, 16, true),
            Some("uncompressed-f4024") => (block, node, func) = (Some(40), 24, 16),
            _ => {}
        }
        let node = self.node.or(self.block.map(|b| prefix.len().saturating_sub(b))).unwrap_or(node);
        let block = self.block.or(block).unwrap_or(prefix.len().saturating_sub(node));
        (block + node == prefix.len() && block + node + self.func.unwrap_or(func) <= 128).then(|| Locator {
            name: name.into(), prefix, block_len: block, node_len: node, func_len: self.func.unwrap_or(func), usid, psp: self.psp,
        })
    }
}

impl Server {
    pub(super) fn locators(&self) -> BTreeMap<String, Locator> {
        self.conf.locators.iter().filter_map(|(n, c)| Some((n.clone(), c.locator(n)?))).collect()
    }

    fn tell_locators(&mut self) {
        let new = self.locators();
        let old = std::mem::replace(&mut self.srv6.sent, new.clone());
        for c in self.clients.values_mut().filter(|c| c.sub.locators) {
            old.keys().filter(|n| !new.contains_key(*n)).for_each(|n| (c.sink)(RibEvent::LocatorGone { name: n.clone() }));
            new.values().filter(|l| old.get(&l.name) != Some(l)).for_each(|l| (c.sink)(RibEvent::Locator(l.clone())));
        }
    }

    pub(super) fn locators_subscribe(&mut self, id: u64) {
        if let Some(c) = self.clients.get_mut(&id) {
            self.srv6.sent.values().for_each(|l| (c.sink)(RibEvent::Locator(l.clone())));
        }
    }

    pub(super) fn static_sids_subscribe(&mut self, id: u64) {
        if let Some(c) = self.clients.get_mut(&id) {
            self.srv6.sent_sids.values().for_each(|s| (c.sink)(RibEvent::StaticSid(s.clone())));
        }
    }

    /// Tell clients which segments of the configuration are installed.
    fn tell_static_sids(&mut self) {
        let mut new = BTreeMap::new();
        for (p, s) in &self.conf.sids {
            let (Some(action), IpAddr::V6(sid)) = (self.static_sid(s), p.addr()) else { continue };
            // Protocols can have the same one, and go first.
            if self.own.sids.get(&sid).is_none() && self.srv6.installed.get(&sid).is_some_and(|i| i.1) {
                new.insert(sid, rib_api::StaticSid { sid, action, locator: self.locator_of(sid).cloned() });
            }
        }
        let old = std::mem::replace(&mut self.srv6.sent_sids, new.clone());
        for c in self.clients.values_mut().filter(|c| c.sub.static_sids) {
            old.keys().filter(|s| !new.contains_key(s)).for_each(|s| (c.sink)(RibEvent::StaticSidGone { sid: *s }));
            new.values().filter(|s| old.get(&s.sid) != Some(s)).for_each(|s| (c.sink)(RibEvent::StaticSid(s.clone())));
        }
    }

    fn locator_of(&self, sid: Ipv6Addr) -> Option<&Locator> {
        self.srv6.sent.values().filter(|l| l.prefix.contains(sid.into())).max_by_key(|l| l.prefix.len())
    }

    fn wanted_sid(&self, sid: Ipv6Addr, a: &SidAction, dev: u32, proto: Proto) -> Result<Sid, String> {
        let loc = self.locator_of(sid);
        let (block, node, func, usid) = loc.map_or((0, 0, 0, false), |l| (l.block_len, l.node_len, l.func_len, l.usid));
        // A micro-segment is a prefix: what follows are the next segments.
        let len = match a {
            _ if !usid => 128,
            SidAction::End => block + node,
            _ => block + node + func,
        };
        let vrf = |v: VrfId| -> Result<(u32, u32), String> {
            if v.0 == 0 {
                return Ok((dev, libc::RT_TABLE_MAIN as u32));
            }
            let l = self.net.links.get(&v.0).filter(|l| l.is_vrf()).ok_or("the VRF does not exist")?;
            Ok((l.index, l.table))
        };
        use nl::Seg6Action as A;
        let (dev, action) = match *a {
            SidAction::End => (dev, A::End),
            SidAction::EndX { gateway: IpAddr::V6(g), ifindex } => (ifindex, A::EndX(g, ifindex)),
            SidAction::EndX { .. } => return Err("an IPv4 neighbor is not possible".into()),
            SidAction::EndDt6(v) => vrf(v).map(|(d, t)| (d, A::EndDt6(t, v.0 != 0)))?,
            SidAction::EndDt4(v) | SidAction::EndDt46(v) if v.0 == 0 => return Err("the kernel can do this only for a VRF other than the default".into()),
            SidAction::EndDt4(v) => vrf(v).map(|(d, t)| (d, A::EndDt4(t)))?,
            SidAction::EndDt46(v) => vrf(v).map(|(d, t)| (d, A::EndDt46(t)))?,
        };
        let next_csid = match a {
            SidAction::End if usid => Some((block, node)),
            SidAction::EndX { .. } if usid => Some((block, node + func)),
            _ => None,
        };
        let psp = loc.is_some_and(|l| l.psp) && *a == SidAction::End;
        Ok(Sid { dst: Prefix::new(sid.into(), len), dev, action, next_csid, psp, proto: rib::rtprot(proto) })
    }

    /// Bring locators and segments in line with configuration and interfaces.
    pub(super) fn sync_srv6(&mut self) {
        self.tell_locators();
        self.sync_sids();
        self.tell_static_sids();
    }

    fn sync_sids(&mut self) {
        if self.conf.srv6_source != self.srv6.source {
            match nl::set_seg6_source(self.conf.srv6_source.unwrap_or(Ipv6Addr::UNSPECIFIED)) {
                Ok(()) => {}
                Err(e) => crate::log!("SRv6 source address: {e}"),
            }
            self.srv6.source = self.conf.srv6_source;
        }
        let mut want: BTreeMap<Ipv6Addr, (SidAction, Proto)> = self.own.sids.iter().map(|(s, a)| (*s, (a.1, a.0))).collect();
        for (p, s) in &self.conf.sids {
            if let (Some(a), IpAddr::V6(sid)) = (self.static_sid(s), p.addr()) {
                want.entry(sid).or_insert((a, Proto::Static));
            }
        }
        if want.is_empty() && self.srv6.installed.is_empty() {
            return;
        }
        let gone: Vec<Ipv6Addr> = self.srv6.installed.keys().filter(|s| !want.contains_key(s)).copied().collect();
        for s in gone {
            if let Some((old, true)) = self.srv6.installed.remove(&s) {
                self.delete_sid(&old);
            }
        }
        self.srv6.failed.retain(|s, _| want.contains_key(s));
        if want.is_empty() {
            return self.drop_seg6_device();
        }
        let dev = match self.net.by_name(DEVICE) {
            Some(l) => l.index,
            None if self.srv6.device => 0,
            None => {
                self.srv6.device = true;
                let r = net::create_link(&mut self.ctl, DEVICE, &Kind::Dummy, 0).and_then(|_| net::up_by_name(&mut self.ctl, DEVICE));
                if let Err(e) = r {
                    crate::log!("creating {DEVICE} for SRv6 segments: {e}");
                }
                0 // Goes on when the kernel announces it.
            }
        };
        for (sid, (a, proto)) in want {
            let new = self.wanted_sid(sid, &a, dev, proto);
            let old = self.srv6.installed.get(&sid).copied();
            let new = match new {
                Ok(n) => n,
                Err(e) => {
                    if let Some((o, true)) = old {
                        self.delete_sid(&o);
                    }
                    self.srv6.installed.remove(&sid);
                    self.sid_failed(sid, proto, &e);
                    continue;
                }
            };
            if !self.net.links.get(&new.dev).is_some_and(|l| l.usable()) {
                // The kernel has deleted it along with the interface's other routes.
                if let Some((o, true)) = old {
                    self.delete_sid(&o);
                }
                self.srv6.installed.remove(&sid);
                continue;
            }
            if old.is_some_and(|o| o.0 == new) {
                continue;
            }
            if let Some((o, true)) = old.filter(|o| o.0.dst != new.dst) {
                self.delete_sid(&o);
            }
            if matches!(new.action, nl::Seg6Action::EndDt4(_) | nl::Seg6Action::EndDt46(_) | nl::Seg6Action::EndDt6(_, true)) {
                // The kernel demands a guarantee that a table belongs to one VRF.
                let _ = sysctl("net/vrf/strict_mode", true);
            }
            let mut r = self.write_sid(&new);
            if r.is_err() {
                // Older kernels cannot be told the interface (before 4.20), find the VRF by its
                // table (5.11), and leave taking the segment list off to the last router (6.3).
                let action = match new.action {
                    nl::Seg6Action::EndX(g, _) => nl::Seg6Action::EndX(g, 0),
                    nl::Seg6Action::EndDt6(t, _) => nl::Seg6Action::EndDt6(t, false),
                    a => a,
                };
                let simple = Sid { action, psp: false, ..new };
                if simple != new && self.write_sid(&simple).is_ok() {
                    r = Ok(());
                }
            }
            self.srv6.installed.insert(sid, (new, r.is_ok()));
            match r {
                Ok(()) => drop(self.srv6.failed.remove(&sid)),
                Err(e) => self.sid_failed(sid, proto, &e.to_string()),
            }
        }
    }

    fn sid_failed(&mut self, sid: Ipv6Addr, proto: Proto, error: &str) {
        if self.srv6.failed.insert(sid, error.into()).is_some_and(|e| e == error) {
            return;
        }
        crate::log!("segment {sid}: {error}");
        self.tell(proto, RibEvent::SidFailed { sid, error: error.into() });
    }

    fn write_sid(&mut self, s: &Sid) -> Result<(), NlError> {
        let b = nl::rtmsg(true, s.dst.len(), libc::RT_TABLE_MAIN as u32, s.proto, 0, libc::RTN_UNICAST, 0);
        self.ctl.request(libc::RTM_NEWROUTE, nl::NLM_F_CREATE | nl::NLM_F_REPLACE, &b, |m| {
            m.ip(libc::RTA_DST, s.dst.addr());
            m.u32(libc::RTA_PRIORITY, SID_METRIC);
            m.u32(libc::RTA_OIF, s.dev);
            nl::put_seg6_local(m, &s.action, s.next_csid, s.psp);
        })
    }

    fn delete_sid(&mut self, s: &Sid) {
        delete_sid_route(&mut self.ctl, s.dst);
    }

    fn drop_seg6_device(&mut self) {
        if std::mem::take(&mut self.srv6.device) {
            if let Some(l) = self.net.by_name(DEVICE) {
                let _ = net::delete_link(&mut self.ctl, l.index);
            }
        }
    }

    fn static_sid(&self, s: &StaticSid) -> Option<SidAction> {
        let index = |n: &str| if n == "default" { Some(0) } else { self.net.by_name(n).map(|l| l.index) };
        Some(match s {
            StaticSid::End => SidAction::End,
            StaticSid::Adjacency { ifname, gateway } => {
                let i = index(ifname)?;
                // On a point-to-point link the neighbor may be left out.
                let gw = gateway.map(IpAddr::V6).or_else(|| self.router_on(i))?;
                SidAction::EndX { gateway: gw, ifindex: i }
            }
            StaticSid::Dt4(v) => SidAction::EndDt4(VrfId(index(v)?)),
            StaticSid::Dt6(v) => SidAction::EndDt6(VrfId(index(v)?)),
            StaticSid::Dt46(v) => SidAction::EndDt46(VrfId(index(v)?)),
        })
    }

    /// A route with the metric of segments is gone or has changed hands.
    pub(super) fn sid_touched(&mut self, p: Prefix) {
        let hit: Vec<Ipv6Addr> = self.srv6.installed.iter().filter(|s| s.1 .1 && s.1 .0.dst == p).map(|s| *s.0).collect();
        for s in hit {
            self.srv6.installed.remove(&s);
            self.net_dirty = true;
        }
    }

    /// Write all segments again.
    pub(super) fn resync_srv6(&mut self) {
        self.srv6.installed.clear();
        self.sync_srv6();
    }

    /// Remove segments of a previous run (`all`: ours as well).
    pub(super) fn sweep_srv6(&mut self, all: bool) {
        let mut have = vec![];
        let _ = dump_routes(&mut self.ctl, 0, |r| {
            if r.metric == SID_METRIC && r.prefix.is_ipv6() && r.table == libc::RT_TABLE_MAIN as u32 && rib::is_our_rtprot(r.proto) {
                have.push(r.prefix);
            }
        });
        let ours: HashSet<Prefix> = self.srv6.installed.values().map(|s| s.0.dst).collect();
        have.into_iter().filter(|p| all || !ours.contains(p)).for_each(|p| delete_sid_route(&mut self.ctl, p));
        if all {
            self.drop_seg6_device();
        }
    }

    /// Commands below `segment-routing srv6`.
    pub(super) fn configure_srv6(&mut self, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let addr = |a: &str| a.parse::<Ipv6Addr>().map_err(|_| format!("invalid address '{a}'"));
        match (on, w) {
            (true, [] | ["locators"] | ["encapsulation"] | ["static-sids"]) => {}
            (false, []) => {
                self.conf.locators.clear();
                self.conf.sids.clear();
                self.conf.srv6_source = None;
            }
            (true, ["encapsulation", "source-address", a]) => self.conf.srv6_source = Some(addr(a)?),
            (false, ["encapsulation"] | ["encapsulation", "source-address", ..]) => self.conf.srv6_source = None,
            (true, ["locators", "locator", n]) => drop(self.conf.locators.entry(n.to_string()).or_default()),
            (false, ["locators", "locator", n]) => {
                self.conf.locators.remove(*n).ok_or(CmdError::Absent("no such locator"))?;
            }
            (false, ["locators"]) => self.conf.locators.clear(),
            (false, ["locators", "locator", n, ..]) if !self.conf.locators.contains_key(*n) => return Err(CmdError::Absent("no such locator")),
            (_, ["locators", "locator", n, rest @ ..]) => {
                let mut c = self.conf.locators.get(*n).cloned().unwrap_or_default();
                match (on, rest) {
                    (true, ["prefix", p, rest @ ..]) => {
                        let p: Prefix = p.parse()?;
                        if !p.is_ipv6() || p.is_default() {
                            return Err("an IPv6 prefix is needed".into());
                        }
                        (c.prefix, c.block, c.node, c.func) = (Some(p), None, None, None);
                        for o in rest.chunks(2) {
                            let v = o.get(1).and_then(|v| v.parse::<u8>().ok()).filter(|v| *v <= 64).ok_or("invalid length")?;
                            match o[0] {
                                "block-len" => c.block = Some(v),
                                "node-len" => c.node = Some(v),
                                "func-bits" => c.func = Some(v),
                                x => return Err(format!("unknown word '{x}'").into()),
                            }
                        }
                    }
                    (false, ["prefix", ..]) => c.prefix = None,
                    (_, ["behavior", "usid"]) => c.usid = on,
                    (_, ["flavor", "psp"]) => c.psp = on,
                    (true, ["format", f @ ("usid-f3216" | "usid-f4816" | "uncompressed-f4024")]) => c.format = Some(f.to_string()),
                    (false, ["format", ..]) => c.format = None,
                    _ => return Err(CmdError::Unknown),
                }
                if c.prefix.is_some() && c.locator(n).is_none() && !matches!(rest, ["behavior" | "format", ..]) {
                    return Err("the lengths of block and node do not add up to that of the prefix".into());
                }
                self.conf.locators.insert(n.to_string(), c);
            }
            (true, ["static-sids", "sid", p, "locator", l, "behavior", what @ ..]) => {
                let p: Prefix = p.parse()?;
                let s = match what {
                    ["uN" | "End"] => StaticSid::End,
                    ["uA" | "End.X", "interface", i] => StaticSid::Adjacency { ifname: check_name(i)?, gateway: None },
                    ["uA" | "End.X", "interface", i, "nexthop", g] => StaticSid::Adjacency { ifname: check_name(i)?, gateway: Some(addr(g)?) },
                    ["uDT4" | "End.DT4", "vrf", v] => StaticSid::Dt4(check_name(v)?),
                    ["uDT6" | "End.DT6", "vrf", v] => StaticSid::Dt6(check_name(v)?),
                    ["uDT46" | "End.DT46", "vrf", v] => StaticSid::Dt46(check_name(v)?),
                    _ => return Err(CmdError::Unknown),
                };
                self.conf.sid_locators.insert(p, l.to_string());
                self.conf.sids.insert(p, s);
            }
            (false, ["static-sids"]) => self.conf.sids.clear(),
            (false, ["static-sids", "sid", p, ..]) => {
                self.conf.sids.remove(&p.parse::<Prefix>()?).ok_or(CmdError::Absent("no such segment"))?;
            }
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    /// Who has a segment, and where it lies.
    fn sid_shown(&self, sid: Ipv6Addr, s: &Sid) -> ShownSid {
        let owners = self.own.sids.owners(&sid);
        let action = self.own.sids.get(&sid).map(|a| a.1).or(self.srv6.sent_sids.get(&sid).map(|s| s.action));
        let context = match action {
            Some(SidAction::EndDt4(v) | SidAction::EndDt6(v) | SidAction::EndDt46(v)) => format!("VRF {}", self.net.vrf_name(v.0)),
            Some(SidAction::EndX { gateway, ifindex }) => format!("{} {gateway}", self.net.name(ifindex)),
            _ => self.net.name(s.dev),
        };
        ShownSid {
            owners: if owners.is_empty() { vec!["static"] } else { owners.into_iter().map(Proto::name).collect() },
            locator: self.locator_of(sid).map_or(String::new(), |l| l.name.clone()),
            action, context,
        }
    }

    /// `[locator NAME] sid [X:X::X:X]`
    fn sids_wanted(&self, w: &[&str]) -> Result<Vec<(Ipv6Addr, Sid, bool, ShownSid)>, CmdError> {
        let (locator, one) = match w {
            ["locator", n, "sid", a @ ..] => (Some(*n), a),
            [_, a @ ..] => (None, a),
            [] => (None, &[][..]),
        };
        if let Some(n) = locator.filter(|n| !self.conf.locators.contains_key(*n)) {
            return Err(format!("no locator {n}").into());
        }
        let one: Option<Ipv6Addr> = one.first().map(|a| a.parse().map_err(|_| CmdError::from("invalid address"))).transpose()?;
        let all = self.srv6.installed.iter().map(|(a, (s, ok))| (*a, *s, *ok, self.sid_shown(*a, s)));
        Ok(all.filter(|x| one.is_none_or(|o| o == x.0) && locator.is_none_or(|l| l == x.3.locator)).collect())
    }

    /// `locator [NAME [detail]]`: the ones that are asked for.
    fn locators_wanted(&self, w: &[&str]) -> Result<Vec<(&String, &LocatorConf)>, CmdError> {
        let one = w.get(1).copied();
        let v: Vec<_> = self.conf.locators.iter().filter(|l| one.is_none_or(|o| o == l.0)).collect();
        if let (Some(n), true) = (one, v.is_empty()) { Err(format!("no locator {n}").into()) } else { Ok(v) }
    }

    pub(super) fn show_srv6(&self, w: &[&str]) -> Result<String, CmdError> {
        let mut s = String::new();
        match w {
            ["locator", _, "detail"] => {
                for (n, c) in self.locators_wanted(w)? {
                    let l = self.srv6.sent.get(n).cloned().or(c.locator(n));
                    let _ = writeln!(s, "Name: {n}\nPrefix: {}\nStatus: {}", c.prefix.map_or("-".into(), |p| p.to_string()), if self.srv6.sent.contains_key(n) { "Up" } else { "Down" });
                    if let Some(f) = &c.format {
                        let _ = writeln!(s, "Format: {f}");
                    }
                    if let Some(l) = l {
                        let _ = writeln!(s, "Block-Bit-Len: {}\nNode-Bit-Len: {}\nFunction-Bit-Len: {}", l.block_len, l.node_len, l.func_len);
                        s += if l.usid { "Behavior: uSID\n" } else { "" };
                        s += if l.psp { "Flavor: PSP\n" } else { "" };
                    }
                    let sids = self.sids_wanted(&["locator", n, "sid"])?;
                    let _ = writeln!(s, "SIDs: {}", sids.len());
                    sids.iter().for_each(|x| s += &format!("- {}, owner: {}\n", x.1.dst, x.3.owners.join(" ")));
                }
            }
            ["locator"] | ["locator", _] => {
                let _ = writeln!(s, "{:<20}{:<28}{:<8}{:<6}{:<6}{:<6}Status", "Name", "Prefix", "Type", "Block", "Node", "Func");
                for (n, c) in self.locators_wanted(w)? {
                    match self.srv6.sent.get(n) {
                        Some(l) => {
                            let kind = if l.usid { "uSID" } else { "SRv6" };
                            let _ = writeln!(s, "{n:<20}{:<28}{kind:<8}{:<6}{:<6}{:<6}Up", l.prefix.to_string(), l.block_len, l.node_len, l.func_len);
                        }
                        None => drop(writeln!(s, "{n:<20}{:<28}{:<8}{:<6}{:<6}{:<6}Down", c.prefix.map_or("-".into(), |p| p.to_string()), "", "", "", "")),
                    }
                }
            }
            ["sid", ..] | ["locator", _, "sid", ..] => {
                let _ = writeln!(s, "{:<40}{:<32}{:<32}{:<16}{:<16}Status", "SID", "Behavior", "Context", "Owner", "Locator");
                for (_, sid, ok, x) in self.sids_wanted(w)? {
                    let _ = writeln!(s, "{:<40}{:<32}{:<32}{:<16}{:<16}{}", sid.dst.to_string(), sid.action.to_string(), x.context, x.owners.join(" "), if x.locator.is_empty() { "-" } else { &x.locator },
                        if ok { "installed" } else { "failed" });
                }
            }
            ["manager"] => {
                let _ = writeln!(s, "Parameters:\n  Encapsulation:\n    Source Address:\n      Configured: {}", self.conf.srv6_source.unwrap_or(Ipv6Addr::UNSPECIFIED));
            }
            _ => return Err("expected: show segment-routing srv6 (locator [NAME [detail]] | [locator NAME] sid [X:X::X:X] | manager)".into()),
        }
        Ok(s)
    }

    pub(super) fn json_srv6(&self, w: &[&str]) -> Result<Json, CmdError> {
        Ok(match w {
            ["locator", ..] if !w.contains(&"sid") => {
                let all: Vec<Json> = self.locators_wanted(w)?.into_iter().map(|(n, c)| {
                    let mut j = json!({ "name": n.as_str(), "statusUp": self.srv6.sent.contains_key(n) });
                    if let Some(p) = c.prefix {
                        j["prefix"] = json!(p.to_string());
                    }
                    if let Some(l) = self.srv6.sent.get(n).cloned().or(c.locator(n)) {
                        j["blockBitsLength"] = json!(l.block_len);
                        j["nodeBitsLength"] = json!(l.node_len);
                        j["functionBitsLength"] = json!(l.func_len);
                        j["argumentBitsLength"] = json!(0);
                        j["usid"] = json!(l.usid);
                        j["psp"] = json!(l.psp);
                    }
                    if let Some(f) = &c.format {
                        j["format"] = json!(f);
                    }
                    let sids = self.sids_wanted(&["locator", n, "sid"]).unwrap_or_default();
                    j["sids"] = sids.iter().map(|x| json!({ "sid": x.1.dst.to_string(), "clients": x.3.owners })).collect();
                    j
                }).collect();
                if w.len() > 1 { all.into_iter().next().unwrap_or(json!({})) } else { json!({ "locators": all }) }
            }
            ["sid", ..] | ["locator", _, "sid", ..] => Json::from_iter(self.sids_wanted(w)?.into_iter().map(|(a, sid, ok, x)| {
                let mut c = json!({});
                match x.action {
                    Some(SidAction::EndDt4(v) | SidAction::EndDt6(v) | SidAction::EndDt46(v)) => {
                        c = json!({ "vrfId": v.0, "vrfName": self.net.vrf_name(v.0) });
                        if let Some(l) = self.net.links.get(&v.0).filter(|l| l.is_vrf()) {
                            c["table"] = json!(l.table);
                        }
                    }
                    Some(SidAction::EndX { gateway, ifindex }) => c = json!({ "interfaceIndex": ifindex, "interfaceName": self.net.name(ifindex), "nexthopIpv6Address": gateway.to_string() }),
                    _ => {}
                }
                (sid.dst.to_string(), json!({
                    "sid": a.to_string(), "behavior": sid.action.to_string(), "context": c, "locator": x.locator, "interface": self.net.name(sid.dev), "installed": ok,
                    "clients": x.owners.iter().map(|o| json!({ "protocol": o })).collect::<Vec<_>>(),
                }))
            })),
            ["manager"] => json!({ "parameters": { "encapsulation": { "sourceAddress": { "configured": self.conf.srv6_source.unwrap_or(Ipv6Addr::UNSPECIFIED).to_string() } } } }),
            _ => return Err("expected: show segment-routing srv6 (locator [NAME] | [locator NAME] sid [X:X::X:X] | manager) json".into()),
        })
    }
}

struct ShownSid {
    owners: Vec<&'static str>,
    locator: String,
    /// `None`: not wanted any more.
    action: Option<SidAction>,
    context: String,
}

fn delete_sid_route(ctl: &mut NlSock, p: Prefix) {
    let b = nl::rtmsg(true, p.len(), libc::RT_TABLE_MAIN as u32, 0, 0, 0, 0);
    let _ = ctl.request(libc::RTM_DELROUTE, 0, &b, |m| {
        m.ip(libc::RTA_DST, p.addr());
        m.u32(libc::RTA_PRIORITY, SID_METRIC);
    });
}
