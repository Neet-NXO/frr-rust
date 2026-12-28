//! Ethernet segments of this host: what goes on when several routers share a port.
//!
//! A host on such a segment is often heard by one of the routers only. The others have it
//! on their own port nevertheless, and announce it on behalf of that one (a proxy
//! advertisement), so that nothing changes for the rest of the network if it fails. When
//! the last one that has heard the host stops announcing it, the others wait for a while:
//! the host may well be heard here instead.

use super::*;
use rib_api::MacDest::Segment;

/// Keeps hosts that BGP has withdrawn. Nobody else with this name sets hosts.
const HOLD: Owner = (Proto::Static, false);

/// What another router of a segment of ours has heard.
// Another process can get it as it is: see `server::handover`.
#[derive(Serialize, Deserialize)]
struct Synced {
    r: RemoteMac,
    /// It no longer says so.
    #[serde(default, with = "maybe_time")]
    until: Option<Instant>,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Shared {
    synced: BTreeMap<HostKey, Synced>,
    /// The same by time, for those that have one.
    #[serde(skip)]
    holds: BTreeSet<(Instant, HostKey)>,
    /// Announced for others.
    pub proxies: BTreeMap<HostKey, LocalMac>,
    /// Segments are held down since then, for `evpn mh startup-delay`.
    #[serde(with = "maybe_time")]
    delay_from: Option<Instant>,
    isolated: bool,
    /// By port: tunnel device and group that the kernel switches to when it fails, and
    /// the bridge.
    backups: BTreeMap<u32, (u32, u32, u32)>,
    backup_failed: bool,
}

impl Shared {
    /// What has not been handed over.
    pub fn adopted(&mut self) {
        self.holds = self.synced.iter().filter_map(|(k, s)| Some((s.until?, *k))).collect();
    }
}

pub(super) fn segment_of(s: &BTreeMap<Esi, SegmentInfo>, port: u32) -> Option<Esi> {
    s.values().find(|s| s.ifindex == port && !s.bypass).map(|s| s.esi)
}

fn hms(d: Option<Duration>) -> String {
    d.map_or("--:--:--".into(), |d| format!("{:02}:{:02}:{:02}", d.as_secs() / 3600, d.as_secs() / 60 % 60, d.as_secs() % 60))
}

impl Server {
    // ---- hosts ----

    /// Is the host heard here?
    fn heard(&self, k: &HostKey) -> bool {
        self.evpn.hosts.get(&(k.0, k.1)).is_some_and(|h| k.2.is_none_or(|ip| h.ips.contains_key(&ip)))
    }

    /// Follow what the other routers of our segments have heard.
    pub(super) fn track(&mut self, k: HostKey) {
        self.own.macs.set(HOLD, &k, None);
        let r = self.own.macs.get(&k).copied();
        let ev = &mut self.evpn;
        let segments = &ev.segments;
        let ours = |r: &RemoteMac| matches!(r.dest, Segment(e) if segments.get(&e).is_some_and(|s| !s.bypass)) && !r.flags.gateway;
        let sh = &mut ev.shared;
        if let Some(r) = r.filter(|r| ours(r) && !r.flags.proxy) {
            if let Some(Synced { until: Some(t), .. }) = sh.synced.insert(k, Synced { r, until: None }) {
                sh.holds.remove(&(t, k));
            }
            return;
        }
        let Some(s) = sh.synced.get_mut(&k) else { return };
        let hold = if k.2.is_some() { self.conf.multihoming.neigh_hold } else { self.conf.multihoming.mac_hold };
        // It has moved, or there is nothing to wait for.
        if hold == 0 || !ours(&s.r) || r.is_some_and(|r| r.dest != s.r.dest) {
            if let Some(Synced { until: Some(t), .. }) = sh.synced.remove(&k) {
                sh.holds.remove(&(t, k));
            }
            return;
        }
        let held = s.r;
        let first = s.until.is_none();
        if first {
            let t = now() + Duration::from_secs(hold as u64);
            s.until = Some(t);
            sh.holds.insert((t, k));
        }
        if r.is_none() {
            self.own.macs.set(HOLD, &k, Some(held));
        }
        // Let the kernel ask the host. If it answers, it is one of ours.
        if let (true, (vni, mac, Some(ip))) = (first && !self.heard(&k), k) {
            if let Some((svi, ..)) = self.evpn.neigh_set.get(&(vni, ip)).copied().filter(|n| n.1 == mac) {
                self.rib.send(true, |m, seq| nl::hand_over_neigh(m, seq, svi, ip, mac, true));
            }
        }
    }

    /// Is this neighbor only being asked whether it is still there?
    pub(super) fn is_probe(&self, n: &KNeigh, ip: IpAddr, mac: Mac) -> bool {
        n.state & libc::NUD_PROBE != 0 && n.flags & nl::NTF_EXT_LEARNED == 0 && !self.evpn.neigh.contains_key(&(n.ifindex, ip))
            && self.evpn.by_svi.get(&n.ifindex).is_some_and(|v| self.evpn.shared.synced.contains_key(&(*v, mac, Some(ip))))
    }

    /// Announce what only others have heard. False if there is nothing to announce.
    pub(super) fn sync_proxy(&mut self, k: HostKey) -> bool {
        let heard = self.heard(&k);
        let ev = &self.evpn;
        let s = ev.shared.synced.get(&k).filter(|_| !heard && ev.vnis.get(&k.0).is_some_and(|v| !v.info.l3));
        let want = s.and_then(|s| match s.r.dest {
            Segment(e) => Some(LocalMac { vni: k.0, mac: k.1, ip: k.2, flags: MacFlags { proxy: true, ..s.r.flags }, seq: s.r.seq, esi: Some(e) }),
            _ => None,
        });
        if ev.shared.proxies.get(&k) == want.as_ref() {
            return want.is_some();
        }
        match want {
            Some(w) => {
                self.evpn.shared.proxies.insert(k, w);
                self.evpn_tell(RibEvent::LocalMac(w));
            }
            None => {
                self.evpn.shared.proxies.remove(&k);
                if !heard {
                    self.evpn_tell(RibEvent::LocalMacGone { vni: k.0, mac: k.1, ip: k.2 });
                }
            }
        }
        want.is_some()
    }

    /// A host is no longer heard here, but perhaps elsewhere on the segment.
    pub(super) fn unheard(&mut self, k: HostKey) {
        self.evpn.since.remove(&(false, k));
        if !self.sync_proxy(k) {
            self.evpn_tell(RibEvent::LocalMacGone { vni: k.0, mac: k.1, ip: k.2 });
        }
    }

    /// BGP has ended, and with it what others said.
    pub(in crate::server) fn forget_segment_hosts(&mut self) {
        let sh = &mut self.evpn.shared;
        sh.synced.clear();
        sh.holds.clear();
        sh.proxies.clear();
        self.own.macs.purge(|o| o == HOLD).into_iter().for_each(|k| self.apply_mac(k));
    }

    // ---- segments ----

    pub(super) fn sync_segments(&mut self) {
        let mut new = BTreeMap::new();
        for (name, c) in &self.conf.ifs {
            let (Some(esi), Some(l)) = (c.esi(), self.net.by_name(name)) else { continue };
            let carried = |v: &&Vni| v.bridge == l.master && l.master != 0 && !v.info.l3
                && (v.vlan == 0 || self.evpn.port_vlans.get(&l.index).is_some_and(|p| p.vlans.iter().any(|p| p.0 == v.vlan)));
            let vnis = self.evpn.vnis.values().filter(carried).map(|v| v.info.vni).collect();
            new.insert(esi, SegmentInfo { esi, ifindex: l.index, up: l.usable(), df_preference: c.df_pref.unwrap_or(32767), vnis, bypass: c.es_bypass });
        }
        let old = std::mem::replace(&mut self.evpn.segments, new.clone());
        self.hold_segments(&old);
        self.sync_backups();
        if old == new {
            return;
        }
        for esi in old.keys().filter(|e| !new.contains_key(*e)) {
            self.evpn_tell(RibEvent::SegmentGone { esi: *esi });
        }
        for (_, s) in new.iter().filter(|(e, s)| old.get(*e) != Some(s)) {
            self.evpn_tell(RibEvent::Segment(s.clone()));
        }
        // Hosts behind a segment are reached through it while it is up.
        let place = |m: &BTreeMap<Esi, SegmentInfo>, e: &Esi| m.get(e).map(|s| (s.ifindex, s.up, s.bypass));
        let moved: BTreeSet<Esi> = old.keys().chain(new.keys()).filter(|e| place(&old, e) != place(&new, e)).copied().collect();
        let theirs: Vec<HostKey> = self.own.macs.iter().filter(|(_, r)| matches!(r.dest, Segment(e) if moved.contains(&e))).map(|h| *h.0).collect();
        theirs.into_iter().for_each(|k| self.apply_mac(k));
        let ports: HashSet<u32> = old.values().chain(new.values()).filter(|s| moved.contains(&s.esi)).map(|s| s.ifindex).collect();
        let hosts: Vec<(u32, Mac)> = self.evpn.hosts.iter().filter(|(_, h)| ports.contains(&h.port)).map(|h| *h.0).collect();
        hosts.into_iter().for_each(|(v, m)| self.announce_host(v, m, None));
        self.filters_dirty = true;
    }

    /// Hold segments down for some time: the network has to find its way here first.
    pub(in crate::server) fn delay_segments(&mut self) {
        self.evpn.shared.delay_from = Some(now());
    }

    fn delay_end(&self) -> Option<Instant> {
        Some(self.evpn.shared.delay_from? + Duration::from_secs(self.conf.multihoming.startup_delay as u64)).filter(|t| *t > now())
    }

    fn uplinks(&self) -> Vec<bool> {
        self.conf.ifs.iter().filter(|c| c.1.uplink).map(|c| self.net.by_name(c.0).is_some_and(|l| l.usable())).collect()
    }

    /// Without a way into the network, hosts are better off with the other
    /// routers of their segment.
    fn hold_segments(&mut self, old: &BTreeMap<Esi, SegmentInfo>) {
        let up = self.uplinks();
        let isolated = !up.is_empty() && !up.contains(&true);
        if std::mem::replace(&mut self.evpn.shared.isolated, isolated) && up.contains(&true) {
            self.delay_segments();
        }
        let hold = isolated || self.delay_end().is_some();
        let ports: BTreeSet<u32> = self.evpn.segments.values().map(|s| s.ifindex).collect();
        for s in old.values().filter(|s| !ports.contains(&s.ifindex)) {
            self.set(Proto::Static, Set::Protodown(s.ifindex, None));
        }
        for i in ports {
            self.set(Proto::Static, Set::Protodown(i, hold.then_some(())));
            // Of a previous process that has not come to release it.
            let new = !old.values().any(|s| s.ifindex == i);
            if new && !hold && self.net.links.get(&i).is_some_and(|l| l.protodown) {
                self.apply_protodown(i);
            }
        }
    }

    pub(in crate::server) fn evpn_next(&self) -> Option<Instant> {
        self.evpn.shared.holds.first().map(|h| h.0).into_iter().chain(self.delay_end()).min()
    }

    pub(in crate::server) fn evpn_timers(&mut self, t: Instant) {
        while let Some((at, k)) = self.evpn.shared.holds.first().copied().filter(|h| h.0 <= t) {
            self.evpn.shared.holds.remove(&(at, k));
            self.evpn.shared.synced.remove(&k);
            self.apply_mac(k);
        }
        if self.evpn.shared.delay_from.is_some() && self.delay_end().is_none() {
            self.evpn.shared.delay_from = None;
            self.net_dirty = true;
        }
    }

    /// If the port of a segment fails, the kernel can send frames for its hosts to the other
    /// routers by itself, until their entries have been changed. It needs a tunnel device
    /// that serves many networks for that.
    pub(super) fn sync_backups(&mut self) {
        let ev = &self.evpn;
        let of = |s: &SegmentInfo| {
            let v = s.vnis.iter().filter_map(|v| ev.vnis.get(v)).find(|v| v.shared)?;
            Some((s.ifindex, (v.vxlan, ev.groups.get(&s.esi)?.id, v.bridge)))
        };
        let want: BTreeMap<u32, (u32, u32, u32)> = if self.conf.multihoming.redirect_off { BTreeMap::new() } else { ev.segments.values().filter(|s| !s.bypass).filter_map(of).collect() };
        let old = std::mem::replace(&mut self.evpn.shared.backups, want.clone());
        for (port, (.., bridge)) in old.iter().filter(|o| !want.contains_key(o.0)) {
            if self.net.links.get(port).is_some_and(|l| l.master == *bridge) {
                let _ = net::set_backup(&mut self.ctl, *port, 0, 0);
            }
        }
        for (port, (vxlan, group, _)) in want.iter().filter(|w| old.get(w.0) != Some(w.1)) {
            if let Err(e) = net::set_backup(&mut self.ctl, *port, *vxlan, *group) {
                if !std::mem::replace(&mut self.evpn.shared.backup_failed, true) {
                    crate::log!("the kernel cannot redirect frames for {} by itself: {e}", self.net.name(*port));
                }
            }
        }
    }

    pub(super) fn drop_backups(&mut self) {
        for port in std::mem::take(&mut self.evpn.shared.backups).into_keys() {
            let _ = net::set_backup(&mut self.ctl, port, 0, 0);
        }
    }

    // ---- configuration ----

    pub(in crate::server) fn configure_multihoming(&mut self, on: bool, w: &[&str]) -> Result<(), CmdError> {
        let d = crate::config::Multihoming::default();
        let seconds = |w: &[&str], max: u32, d: u32| match w {
            _ if !on => Ok(d),
            [v] => v.parse().ok().filter(|v| *v <= max).ok_or(CmdError::from(format!("expected: seconds, up to {max}"))),
            _ => Err(CmdError::Unknown),
        };
        let m = &mut self.conf.multihoming;
        match w {
            ["mac-holdtime", v @ ..] => m.mac_hold = seconds(v, 86400, d.mac_hold)?,
            ["neigh-holdtime", v @ ..] => m.neigh_hold = seconds(v, 86400, d.neigh_hold)?,
            ["startup-delay", v @ ..] => {
                let v = seconds(v, 3600, d.startup_delay)?;
                let runs = self.delay_end().is_some();
                self.conf.multihoming.startup_delay = v;
                if runs {
                    self.delay_segments();
                }
            }
            ["redirect-off"] => m.redirect_off = on,
            _ => return Err(CmdError::Unknown),
        }
        Ok(())
    }

    pub(in crate::server) fn set_vni(&mut self, vrf: &str, n: &str, o: &[&str]) -> Result<(), CmdError> {
        let n: u32 = n.parse().ok().filter(|n| (1..1 << 24).contains(n)).ok_or("invalid VNI")?;
        let prefixes_only = match o {
            [] => false,
            ["prefix-routes-only"] => true,
            _ => return Err(CmdError::Unknown),
        };
        if self.conf.l3vnis.iter().any(|(v, o)| *o == n && v != vrf) {
            return Err("this VNI belongs to another VRF".into());
        }
        let vrf = check_name(vrf)?;
        if prefixes_only { self.conf.prefixes_only.insert(vrf.clone()) } else { self.conf.prefixes_only.remove(&vrf) };
        self.conf.l3vnis.insert(vrf, n);
        Ok(())
    }

    pub(in crate::server) fn no_vni(&mut self, vrf: &str) -> Result<(), CmdError> {
        self.conf.l3vnis.remove(vrf);
        self.conf.prefixes_only.remove(vrf);
        Ok(())
    }

    // ---- show ----

    /// What others on the segment say about a host, and how long it is kept without.
    pub(super) fn sync_info(&self, k: &HostKey) -> (Vec<&'static str>, Option<String>) {
        let s = self.evpn.shared.synced.get(k);
        let proxy = self.own.macs.get(k).is_some_and(|r| r.flags.proxy && matches!(r.dest, Segment(e) if self.evpn.segments.contains_key(&e)));
        let known = s.is_some() || proxy;
        let marks = [(known && !self.heard(k), "local-inactive"), (proxy, "peer-proxy"), (s.is_some(), "peer-active")];
        let left = s.and_then(|s| s.until).map(|t| hms(Some(t.saturating_duration_since(now()))));
        (marks.iter().filter(|m| m.0).map(|m| m.1).collect(), left)
    }

    pub(super) fn show_multihoming(&self) -> String {
        let m = &self.conf.multihoming;
        let up = self.uplinks();
        let left = self.delay_end().map(|t| t.saturating_duration_since(now()));
        let mut s = format!(
            "EVPN MH:\n  mac-holdtime: {}s, neigh-holdtime: {}s\n  startup-delay: {}s, start-delay-timer: {}\n  uplink-cfg-cnt: {}, uplink-active-cnt: {}\n",
            m.mac_hold, m.neigh_hold, m.startup_delay, hms(left), up.len(), up.iter().filter(|u| **u).count(),
        );
        let why = self.why_down();
        if !why.is_empty() {
            let _ = writeln!(s, "  protodown reasons: {}", why.iter().map(|w| w.0).collect::<Vec<_>>().join(","));
        }
        s
    }

    fn why_down(&self) -> Vec<(&'static str, &'static str)> {
        let v = [(self.delay_end().is_some(), ("startup-delay", "startupDelay")), (self.evpn.shared.isolated, ("uplinks-down", "uplinkDown"))];
        v.into_iter().filter(|w| w.0).map(|w| w.1).collect()
    }

    pub(super) fn json_multihoming(&self, j: &mut Json) {
        let m = &self.conf.multihoming;
        let up = self.uplinks();
        j["macHoldtime"] = json!(m.mac_hold);
        j["neighHoldtime"] = json!(m.neigh_hold);
        j["startupDelay"] = json!(m.startup_delay);
        j["startupDelayTimer"] = json!(hms(self.delay_end().map(|t| t.saturating_duration_since(now()))));
        j["uplinkConfigCount"] = json!(up.len());
        j["uplinkActiveCount"] = json!(up.iter().filter(|u| **u).count());
        let why = self.why_down();
        if !why.is_empty() {
            j["protodownReasons"] = json!(why.iter().map(|w| w.1).collect::<Vec<_>>());
        }
    }
}
