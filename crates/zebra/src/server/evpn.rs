//! The host side of EVPN: which VXLAN networks there are, which hosts are
//! behind local ports, and forwarding entries for those behind other VTEPs.
//!
//! A MAC address is either local or remote in a network. A host that is heard on
//! a local port has moved here, so it is announced with a higher sequence number
//! than the remote entry it replaces. A remote entry replaces a local one unless
//! its sequence number is lower.

use super::*;
use module_api::kernel::{lacks, Feature};
use crate::nl::{Fdb, FdbDest, FdbIn};
use segments::{segment_of, Shared};
use std::fmt::Write;

mod segments;
mod show;

/// Neighbor states with a usable MAC address.
const VALID: u16 = libc::NUD_REACHABLE | libc::NUD_STALE | libc::NUD_DELAY | libc::NUD_PROBE | libc::NUD_PERMANENT | libc::NUD_NOARP;

/// VNI, MAC address, and IP address if it is about that as well.
pub(super) type HostKey = (u32, Mac, Option<IpAddr>);

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct Vni {
    info: VniInfo,
    vxlan: u32,
    bridge: u32,
    /// 0 if the bridge does not separate VLANs.
    vlan: u16,
    /// The device serves other networks as well.
    shared: bool,
}

impl Vni {
    /// To tell its entries from others in the device; 0 if there are none.
    fn tag(&self) -> u32 {
        if self.shared { self.info.vni } else { 0 }
    }
}

/// A host behind a local port, as announced.
// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
struct Host {
    port: u32,
    sticky: bool,
    seq: u32,
    /// With their router flag.
    ips: BTreeMap<IpAddr, bool>,
}

/// Next hop object for a remote Ethernet segment.
// Another process can get it as it is: see `server::handover`.
#[derive(Serialize, Deserialize)]
struct EsGroup {
    id: u32,
    members: Vec<IpAddr>,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Evpn {
    /// Somebody wants to know about hosts.
    on: bool,
    vnis: BTreeMap<u32, Vni>,
    by_domain: HashMap<(u32, u16), u32>,
    by_svi: HashMap<u32, u32>,

    /// What the kernel has: (bridge, VLAN, MAC) to port and stickiness.
    fdb: BTreeMap<(u32, u16, Mac), (u32, bool)>,
    /// (interface, IP) to MAC and router flag.
    neigh: BTreeMap<(u32, IpAddr), (Mac, bool)>,
    neigh_by_mac: BTreeSet<(u32, Mac, IpAddr)>,

    hosts: BTreeMap<(u32, Mac), Host>,
    /// Remote entries in the kernel.
    fdb_set: BTreeMap<(u32, Mac), Fdb>,
    neigh_set: BTreeMap<(u32, IpAddr), (u32, Mac, bool)>,
    /// (VNI, endpoint, device, tag)
    flood_set: BTreeSet<(u32, IpAddr, u32, u32)>,
    /// Tunnel endpoints and multicast groups, as last told.
    pub(super) vxlan_groups: Vec<(IpAddr, IpAddr)>,
    /// (VNI, IP, MAC) of remote entries.
    remote_ips: BTreeSet<(u32, IpAddr, Mac)>,

    /// Since when a host has been known, here (`false`) or at others, see [`crate::rib::seconds`].
    since: BTreeMap<(bool, HostKey), u32>,

    pub port_vlans: BTreeMap<u32, net::PortVlans>,
    pub vlans_dirty: bool,
    segments: BTreeMap<Esi, SegmentInfo>,
    groups: HashMap<Esi, EsGroup>,
    vtep_ids: HashMap<IpAddr, (u32, u32)>,
    next_id: u32,
    shared: Shared,
}

impl Evpn {
    /// Is the control plane in charge of VXLAN devices?
    pub fn wanted(&self) -> bool {
        self.on
    }
    /// What has not been handed over.
    pub fn adopted(&mut self) {
        self.shared.adopted();
    }
    /// VLANs of a bridge and their networks.
    pub fn vnis_of(&self, bridge: u32) -> Vec<(u16, u32)> {
        let mut v: Vec<(u16, u32)> = self.vnis.values().filter(|v| v.bridge == bridge).map(|v| (v.vlan, v.info.vni)).collect();
        v.sort_unstable();
        v
    }
    fn svi(&self, vni: u32) -> u32 {
        self.vnis.get(&vni).map_or(0, |v| v.info.svi)
    }
}

/// Ethernet segment identifier from the configuration.
pub fn parse_esi(s: &str) -> Option<Esi> {
    let v: Vec<u8> = s.split(':').map(|h| u8::from_str_radix(h, 16)).collect::<Result<_, _>>().ok()?;
    v.try_into().ok()
}

pub fn fmt_esi(e: &Esi) -> String {
    fmt_mac(e)
}

impl Server {
    fn evpn_tell(&mut self, e: RibEvent) {
        self.clients.values_mut().filter(|c| c.sub.evpn).for_each(|c| (c.sink)(e.clone()));
    }

    /// A client wants to know about VNIs and hosts from now on.
    pub(super) fn evpn_subscribe(&mut self, id: u64) {
        if lacks(Feature::Evpn) {
            return crate::log!("EVPN: this kernel cannot take over hosts that others have announced; local hosts are not announced either");
        }
        if !self.evpn.on {
            self.evpn.on = true;
            if let Err(e) = self.mon.join(nl::RTNLGRP_NEIGH) {
                crate::log!("watching neighbors: {e}");
            }
            self.read_neighbors();
            self.evpn.vlans_dirty = true;
            self.net_dirty = true;
        }
        let ev = &self.evpn;
        let Some(c) = self.clients.get_mut(&id) else { return };
        ev.vnis.values().for_each(|v| (c.sink)(RibEvent::Vni(v.info.clone())));
        ev.segments.values().for_each(|s| (c.sink)(RibEvent::Segment(s.clone())));
        for ((vni, mac), h) in &ev.hosts {
            let esi = segment_of(&ev.segments, h.port);
            announce(&mut c.sink, *vni, *mac, h, esi, None);
        }
        ev.shared.proxies.values().for_each(|m| (c.sink)(RibEvent::LocalMac(*m)));
    }

    fn read_neighbors(&mut self) {
        let mut all = vec![];
        for bridge in [true, false] {
            if let Err(e) = net::dump_neighbors(&mut self.ctl, bridge, |n| all.push(n)) {
                crate::log!("reading neighbors: {e}");
            }
        }
        self.evpn.fdb.clear();
        self.evpn.neigh.clear();
        self.evpn.neigh_by_mac.clear();
        all.into_iter().for_each(|n| self.on_neigh(n, true));
        let gone: Vec<(u32, Mac)> = self.evpn.hosts.keys().filter(|k| self.local_port(k.0, k.1).is_none()).copied().collect();
        gone.into_iter().for_each(|(v, m)| self.host_left(v, m));
    }

    /// Compare with the kernel after events were lost.
    pub(super) fn resync_evpn(&mut self) {
        if self.evpn.on {
            self.read_neighbors();
            self.evpn.vlans_dirty = true;
        }
        self.evpn.vnis.keys().copied().collect::<Vec<_>>().into_iter().for_each(|v| self.rewrite_vni(v));
    }

    // ---- networks ----

    /// The networks of a VXLAN device, with their VLANs.
    pub(super) fn networks_of(&self, l: &Link) -> Vec<(u16, u32)> {
        let v = self.find_vnis();
        v.values().filter(|v| v.vxlan == l.index).map(|v| (v.vlan, v.info.vni)).collect()
    }

    fn find_vnis(&self) -> BTreeMap<u32, Vni> {
        let mut v = BTreeMap::new();
        for l in self.net.links.values() {
            let Some(x) = l.vxlan.filter(|x| x.vni != 0 || x.shared) else { continue };
            let bridge = self.net.links.get(&l.master).filter(|b| b.kind == "bridge");
            let filtering = bridge.is_some_and(|b| b.vlan_filtering);
            let port = self.evpn.port_vlans.get(&l.index);
            let nets: Vec<(u16, u32)> = match port {
                _ if x.shared && !filtering => continue,
                p if x.shared => p.map_or(vec![], |p| p.tunnels.iter().filter(|t| t.1 != 0).copied().collect()),
                Some(p) if filtering => vec![(p.vlans.iter().find(|v| v.1).map_or(0, |v| v.0), x.vni)],
                _ => vec![(0, x.vni)],
            };
            for (vlan, vni) in nets {
                let svi = match bridge {
                    Some(b) if filtering => self.net.links.values().find(|s| s.kind == "vlan" && s.parent == b.index && s.vlan == vlan),
                    b => b,
                };
                let conf = self.conf.l3vnis.iter().find(|c| *c.1 == vni).map(|c| c.0);
                let l3_vrf = conf.and_then(|n| if n == "default" { Some(0) } else { self.net.by_name(n).map(|l| l.index) });
                let vrf = conf.map_or(svi.map_or(0, |s| self.net.vrf_of(s)), |_| l3_vrf.unwrap_or(0));
                let up = l.usable() && bridge.is_some_and(|b| b.usable())
                    && (conf.is_none() || l3_vrf.is_some() && svi.is_some_and(|s| s.usable() && self.net.vrf_of(s) == vrf));
                let info = VniInfo {
                    vni, l3: conf.is_some(), up, vrf: VrfId(vrf), local_vtep: x.local, svi: svi.map_or(0, |s| s.index),
                    router_mac: svi.and_then(|s| s.mac.clone().try_into().ok()),
                    prefixes_only: conf.is_some_and(|n| self.conf.prefixes_only.contains(n)),
                };
                v.insert(vni, Vni { info, vxlan: l.index, bridge: l.master, vlan, shared: x.shared });
            }
        }
        v
    }

    /// Follow changes of links and configuration. Returns the VNIs of VRFs.
    pub(super) fn sync_evpn(&mut self) -> HashMap<u32, rib::L3Vni> {
        if self.evpn.vlans_dirty && self.net.links.values().any(|l| l.vlan_filtering) {
            match net::dump_port_vlans(&mut self.ctl) {
                Ok(v) => self.evpn.port_vlans = v,
                Err(e) => crate::log!("reading the VLANs of bridge ports: {e}"),
            }
        }
        self.evpn.vlans_dirty = false;
        let new = self.find_vnis();
        self.tell_vxlan_groups();
        let old = std::mem::replace(&mut self.evpn.vnis, new.clone());
        self.evpn.by_domain = new.values().filter(|v| v.bridge != 0 && !v.info.l3).map(|v| ((v.bridge, v.vlan), v.info.vni)).collect();
        self.evpn.by_svi = new.values().filter(|v| v.info.svi != 0 && !v.info.l3).map(|v| (v.info.svi, v.info.vni)).collect();
        let place = |v: &Vni| (v.vxlan, v.bridge, v.vlan, v.shared, v.info.svi, v.info.l3, v.info.up);
        for (vni, o) in &old {
            if new.get(vni).is_none_or(|n| place(n) != place(o)) {
                self.clear_vni(*vni);
            }
            if !new.contains_key(vni) {
                self.evpn_tell(RibEvent::VniGone { vni: *vni });
            }
        }
        for (vni, n) in &new {
            let o = old.get(vni);
            if o.map(|o| &o.info) != Some(&n.info) {
                self.evpn_tell(RibEvent::Vni(n.info.clone()));
            }
            if o.is_none_or(|o| place(n) != place(o)) {
                self.rewrite_vni(*vni);
            }
        }
        self.sync_segments();
        new.values().filter(|v| v.info.l3 && v.info.up)
            .map(|v| (v.info.vni, rib::L3Vni { vrf: v.info.vrf.0, svi: v.info.svi, vxlan: v.vxlan, vlan: v.vlan, vni: v.tag() })).collect()
    }

    fn tell_vxlan_groups(&mut self) {
        let of = |l: &net::Link| l.vxlan.filter(|_| l.up()).and_then(|x| Some((x.local?, x.remote.filter(|r| r.is_multicast())?)));
        let mut l: Vec<(IpAddr, IpAddr)> = self.net.links.values().filter_map(of).collect();
        l.sort();
        l.dedup();
        if l != self.evpn.vxlan_groups {
            self.evpn.vxlan_groups = l.clone();
            self.clients.values_mut().filter(|c| c.sub.vxlan_groups).for_each(|c| (c.sink)(RibEvent::VxlanGroups(l.clone())));
        }
    }

    /// Forget and remove everything that depends on where a VNI is.
    fn clear_vni(&mut self, vni: u32) {
        let hosts: Vec<Mac> = self.evpn.hosts.range((vni, [0; 6])..=(vni, [255; 6])).map(|h| h.0 .1).collect();
        for m in hosts {
            self.host_left(vni, m);
        }
        let macs: Vec<Mac> = self.evpn.fdb_set.range((vni, [0; 6])..=(vni, [255; 6])).map(|h| h.0 .1).collect();
        macs.into_iter().for_each(|m| self.write_fdb(vni, m, None));
        let ips: Vec<IpAddr> = self.evpn.neigh_set.keys().filter(|k| k.0 == vni).map(|k| k.1).collect();
        ips.into_iter().for_each(|ip| self.write_neigh(vni, ip, None));
        let flood: Vec<_> = self.evpn.flood_set.iter().filter(|f| f.0 == vni).copied().collect();
        for f in flood {
            self.evpn.flood_set.remove(&f);
            if self.net.links.contains_key(&f.2) {
                self.rib.send(false, |m, seq| nl::put_flood(m, seq, false, f.2, f.3, f.1));
            }
        }
    }

    fn rewrite_vni(&mut self, vni: u32) {
        self.evpn.fdb_set.retain(|k, _| k.0 != vni);
        self.evpn.neigh_set.retain(|k, _| k.0 != vni);
        self.evpn.flood_set.retain(|k| k.0 != vni);
        let Some(v) = self.evpn.vnis.get(&vni).cloned() else { return };
        let zero = IpAddr::from([0; 4]);
        let flood: Vec<IpAddr> = self.own.flood.range((vni, zero)..).take_while(|f| f.0 .0 == vni).map(|f| f.0 .1).collect();
        flood.into_iter().for_each(|a| self.apply_flood((vni, a)));
        if v.info.l3 {
            return;
        }
        let local: Vec<(Mac, u32, bool)> = self.evpn.fdb.range((v.bridge, v.vlan, [0; 6])..=(v.bridge, v.vlan, [255; 6])).map(|(k, p)| (k.2, p.0, p.1)).collect();
        local.into_iter().for_each(|(m, p, s)| self.host_heard(vni, m, p, s));
        let mut remote: Vec<HostKey> = self.own.macs.range((vni, [0; 6], None)..).take_while(|r| r.0 .0 == vni).map(|r| *r.0).collect();
        remote.dedup_by_key(|k| k.1);
        remote.into_iter().for_each(|k| self.sync_remote(vni, k.1));
    }

    pub(super) fn apply_flood(&mut self, k: (u32, IpAddr)) {
        let Some((dev, tag)) = self.evpn.vnis.get(&k.0).map(|v| (v.vxlan, v.tag())) else { return };
        let on = self.own.flood.get(&k).is_some();
        let e = (k.0, k.1, dev, tag);
        if if on { self.evpn.flood_set.insert(e) } else { self.evpn.flood_set.remove(&e) } {
            self.rib.send(on, |m, seq| nl::put_flood(m, seq, on, dev, tag, k.1));
        }
    }

    // ---- local hosts ----

    fn local_port(&self, vni: u32, mac: Mac) -> Option<(u32, bool)> {
        let v = self.evpn.vnis.get(&vni).filter(|v| !v.info.l3)?;
        self.evpn.fdb.get(&(v.bridge, v.vlan, mac)).copied()
    }

    pub(super) fn on_neigh(&mut self, n: KNeigh, add: bool) {
        self.mlag_neigh(&n, add);
        // A neighbor that has not answered comes without one.
        let known = |ip| {
            let ours = || self.evpn.neigh_set.get(&(*self.evpn.by_svi.get(&n.ifindex)?, ip)).map(|n| n.1);
            self.evpn.neigh.get(&(n.ifindex, ip)).map(|o| o.0).or_else(ours)
        };
        let Some(mac) = n.mac.or_else(|| known(n.ip?)) else { return };
        if !n.bridge {
            let Some(ip) = n.ip.filter(|ip| !add || !self.is_probe(&n, *ip, mac)) else { return };
            return self.on_ip_neigh(n.ifindex, ip, mac, n.flags & nl::NTF_ROUTER != 0, add && n.state & VALID != 0, n.flags & nl::NTF_EXT_LEARNED != 0);
        }
        let tunnel = self.net.links.get(&n.ifindex).is_some_and(|l| l.vxlan.is_some());
        let key = (n.master, n.vlan, mac);
        let vni = self.evpn.by_domain.get(&(n.master, n.vlan)).copied();
        if n.master == 0 {
            // The device's own table. An entry of ours is gone with the device's
            // link, or by other hands.
            if !add && tunnel {
                let lost = self.evpn.fdb_set.iter().find(|(k, e)| k.1 == mac && e.port == n.ifindex && e.vni == n.vni).map(|e| *e.0);
                if let Some(k) = lost.filter(|_| self.net.links.get(&n.ifindex).is_some_and(|l| l.usable())) {
                    self.evpn.fdb_set.remove(&k);
                    self.sync_remote(k.0, k.1);
                }
            }
            return;
        }
        // The bridge's own addresses and those set up by us are not hosts here,
        // until heard. But those of the other router of an MLAG pair are ours as well.
        let vouched = self.mlag.vouches(n.master, n.vlan, mac, n.ifindex);
        let local = add && !tunnel && n.state & libc::NUD_PERMANENT == 0 && vouched.unwrap_or(!n.inactive);
        if local {
            let sticky = n.state & libc::NUD_NOARP != 0 && !n.notify && !self.mlag.has_set(n.master, n.vlan, mac);
            self.evpn.fdb.insert(key, (n.ifindex, sticky));
            if let Some(v) = vni {
                self.host_heard(v, mac, n.ifindex, sticky);
            }
        } else if self.evpn.fdb.get(&key).is_some_and(|p| add || p.0 == n.ifindex) {
            self.evpn.fdb.remove(&key);
            if let Some(v) = vni {
                if add && n.notify && n.inactive {
                    // Once set up by us, so it does not go away by itself.
                    self.evpn.fdb_set.insert((v, mac), Fdb { port: n.ifindex, mac, vlan: n.vlan, vni: 0, sticky: false, to: FdbDest::Local });
                }
                self.host_left(v, mac);
            }
        }
    }

    fn host_heard(&mut self, vni: u32, mac: Mac, port: u32, sticky: bool) {
        // Whoever shares the segment has not lost the host.
        let here = segment_of(&self.evpn.segments, port).map(MacDest::Segment);
        let remote = self.remote_of(vni, mac).map(|r| r.seq + (Some(r.dest) != here) as u32);
        if let Some(h) = self.evpn.hosts.get_mut(&(vni, mac)) {
            if (h.port, h.sticky) != (port, sticky) {
                (h.port, h.sticky) = (port, sticky);
                self.announce_host(vni, mac, None);
            }
            return;
        }
        let svi = self.evpn.svi(vni);
        let ips: Vec<IpAddr> = self.evpn.neigh_by_mac.range((svi, mac, IpAddr::from([0; 4]))..).take_while(|n| (n.0, n.1) == (svi, mac)).map(|n| n.2).collect();
        let mut h = Host { port, sticky, seq: remote.unwrap_or(0), ips: BTreeMap::new() };
        for ip in ips {
            h.seq = h.seq.max(self.ip_seq(vni, mac, ip));
            h.ips.insert(ip, self.evpn.neigh[&(svi, ip)].1);
        }
        self.evpn.hosts.insert((vni, mac), h);
        // Its remote entries are out of date: let the kernel find out itself. One on
        // the port itself is what the kernel has just told us about.
        if self.evpn.fdb_set.get(&(vni, mac)).is_some_and(|e| e.to == FdbDest::Local && e.port == port) {
            self.evpn.fdb_set.remove(&(vni, mac));
        }
        self.write_fdb(vni, mac, None);
        let stale: Vec<IpAddr> = self.own.macs.range((vni, mac, None)..).take_while(|r| (r.0 .0, r.0 .1) == (vni, mac)).filter(|r| Some(r.1.dest) != here).filter_map(|r| r.0 .2).collect();
        for ip in stale {
            if let Some((svi, m, _)) = self.evpn.neigh_set.get(&(vni, ip)).copied().filter(|n| n.1 == mac) {
                self.evpn.neigh_set.remove(&(vni, ip));
                self.rib.send(true, |b, seq| nl::hand_over_neigh(b, seq, svi, ip, m, false));
            }
        }
        self.announce_host(vni, mac, None);
    }

    fn host_left(&mut self, vni: u32, mac: Mac) {
        let Some(h) = self.evpn.hosts.remove(&(vni, mac)) else { return };
        h.ips.into_keys().map(Some).chain([None]).for_each(|ip| self.unheard((vni, mac, ip)));
        self.sync_remote(vni, mac);
    }

    fn on_ip_neigh(&mut self, svi: u32, ip: IpAddr, mac: Mac, router: bool, valid: bool, remote: bool) {
        if ip.is_multicast() || matches!(ip, IpAddr::V6(a) if a.segments()[0] & 0xffc0 == 0xfe80) || mac == [0; 6] || mac[0] & 1 != 0 {
            return;
        }
        let local = valid && !remote;
        let vni = self.evpn.by_svi.get(&svi).copied();
        let old = self.evpn.neigh.get(&(svi, ip)).copied();
        if old == local.then_some((mac, router)) {
            // Nothing new; but one of ours may have been removed.
            if let Some(v) = vni.filter(|v| !valid && self.evpn.neigh_set.contains_key(&(*v, ip))) {
                if self.net.links.get(&svi).is_some_and(|l| l.usable()) {
                    self.evpn.neigh_set.remove(&(v, ip));
                    self.sync_neigh(v, ip);
                }
            }
            return;
        }
        if let Some((m, _)) = old {
            self.evpn.neigh.remove(&(svi, ip));
            self.evpn.neigh_by_mac.remove(&(svi, m, ip));
            if let Some(v) = vni.filter(|_| !local || m != mac) {
                if self.evpn.hosts.get_mut(&(v, m)).is_some_and(|h| h.ips.remove(&ip).is_some()) {
                    self.unheard((v, m, Some(ip)));
                }
            }
        }
        if local {
            self.evpn.neigh.insert((svi, ip), (mac, router));
            self.evpn.neigh_by_mac.insert((svi, mac, ip));
            let Some(v) = vni else { return };
            // The entry is the kernel's now.
            self.evpn.neigh_set.remove(&(v, ip));
            let seq = self.ip_seq(v, mac, ip);
            if let Some(h) = self.evpn.hosts.get_mut(&(v, mac)) {
                h.ips.insert(ip, router);
                let all = seq > h.seq;
                h.seq = h.seq.max(seq);
                self.announce_host(v, mac, (!all).then_some(ip));
            }
        } else if let Some(v) = vni {
            self.sync_neigh(v, ip);
        }
    }

    fn announce_host(&mut self, vni: u32, mac: Mac, only: Option<IpAddr>) {
        let ev = &self.evpn;
        let Some(h) = ev.hosts.get(&(vni, mac)) else { return };
        let esi = segment_of(&ev.segments, h.port);
        for c in self.clients.values_mut().filter(|c| c.sub.evpn) {
            announce(&mut c.sink, vni, mac, h, esi, only);
        }
        // From now on for ourselves.
        let ips: Vec<IpAddr> = h.ips.keys().filter(|i| only.is_none_or(|o| o == **i)).copied().collect();
        for ip in ips.into_iter().map(Some).chain([None]) {
            self.evpn.shared.proxies.remove(&(vni, mac, ip));
            self.evpn.since.entry((false, (vni, mac, ip))).or_insert_with(crate::rib::seconds);
        }
    }

    // ---- remote hosts ----

    fn remote_of(&self, vni: u32, mac: Mac) -> Option<RemoteMac> {
        self.own.macs.range((vni, mac, None)..).take_while(|r| (r.0 .0, r.0 .1) == (vni, mac)).map(|r| *r.1).reduce(|a, b| if b.seq > a.seq { b } else { a })
    }

    /// The sequence number `mac` needs if it has taken `ip` over from another host.
    fn ip_seq(&self, vni: u32, mac: Mac, ip: IpAddr) -> u32 {
        let others = self.evpn.remote_ips.range((vni, ip, [0; 6])..=(vni, ip, [255; 6])).filter(|o| o.2 != mac);
        others.filter_map(|o| self.own.macs.get(&(vni, o.2, Some(ip)))).map(|r| r.seq + 1).max().unwrap_or(0)
    }

    pub(super) fn apply_mac(&mut self, k: HostKey) {
        let (vni, mac, ip) = k;
        self.track(k);
        let r = self.own.macs.get(&k).copied();
        if r.is_some() {
            self.evpn.since.entry((true, k)).or_insert_with(crate::rib::seconds);
        } else {
            self.evpn.since.remove(&(true, k));
        }
        if let Some(ip) = ip {
            if r.is_some() { self.evpn.remote_ips.insert((vni, ip, mac)) } else { self.evpn.remote_ips.remove(&(vni, ip, mac)) };
        }
        self.sync_proxy(k);
        if let (Some(r), Some(h)) = (r, self.evpn.hosts.get_mut(&(vni, mac))) {
            let same_segment = matches!(r.dest, MacDest::Segment(e) if Some(e) == segment_of(&self.evpn.segments, h.port));
            if same_segment && !h.sticky && r.seq > h.seq {
                h.seq = r.seq;
                self.announce_host(vni, mac, None);
            } else if r.seq >= h.seq && !h.sticky && !same_segment {
                // It has moved away. Expect no more of it from the kernel.
                if let Some(v) = self.evpn.vnis.get(&vni) {
                    self.evpn.fdb.remove(&(v.bridge, v.vlan, mac));
                }
                return self.host_left(vni, mac);
            }
            // The address may only be known elsewhere on the segment.
            if let Some(ip) = ip.filter(|_| same_segment) {
                self.sync_neigh(vni, ip);
            }
            return;
        }
        if let (None, Some(ip)) = (r, ip) {
            self.sync_neigh(vni, ip);
        }
        self.sync_remote(vni, mac);
    }

    /// Bring the kernel's entries for a MAC address in line.
    fn sync_remote(&mut self, vni: u32, mac: Mac) {
        let Some(v) = self.evpn.vnis.get(&vni).filter(|v| !v.info.l3 && v.bridge != 0) else { return };
        let (vxlan, vlan, vni_tag) = (v.vxlan, v.vlan, v.tag());
        let local = self.evpn.hosts.contains_key(&(vni, mac));
        let want = self.remote_of(vni, mac).filter(|_| !local).and_then(|r| {
            let (port, to) = match r.dest {
                MacDest::Vtep(a) => (vxlan, FdbDest::Vtep(a)),
                MacDest::Segment(e) => match self.evpn.segments.get(&e).filter(|s| s.up && !s.bypass) {
                    Some(s) => (s.ifindex, FdbDest::Local),
                    // Older kernels cannot balance; one of the routers will do.
                    None if !self.rib.caps().bridge_groups => (vxlan, FdbDest::Vtep(*self.own.es_vteps.get(&e)?.iter().min()?)),
                    None => (vxlan, FdbDest::Group(self.evpn.groups.get(&e)?.id)),
                },
            };
            Some(Fdb { port, mac, vlan, vni: if port == vxlan { vni_tag } else { 0 }, sticky: r.flags.sticky, to })
        });
        self.write_fdb(vni, mac, want);
        let ips: Vec<IpAddr> = self.own.macs.range((vni, mac, None)..).take_while(|r| (r.0 .0, r.0 .1) == (vni, mac)).filter_map(|r| r.0 .2).collect();
        ips.into_iter().for_each(|ip| self.sync_neigh(vni, ip));
    }

    fn write_fdb(&mut self, vni: u32, mac: Mac, want: Option<Fdb>) {
        let old = self.evpn.fdb_set.get(&(vni, mac)).copied();
        if old == want {
            return;
        }
        let kind = |e: &Fdb| (e.port, e.vlan, matches!(e.to, FdbDest::Group(_)));
        if let Some(o) = old.filter(|o| want.is_none_or(|w| kind(&w) != kind(o)) && self.net.links.contains_key(&o.port)) {
            // The bridge itself keeps the entry if the host is now on another port,
            // so do both parts separately.
            if o.to != FdbDest::Local {
                self.rib.send(false, |m, seq| nl::put_fdb(m, seq, false, &o, FdbIn::Tunnel));
            }
            self.rib.send(false, |m, seq| nl::put_fdb(m, seq, false, &Fdb { to: FdbDest::Local, ..o }, FdbIn::Both));
        }
        match want {
            Some(w) => {
                let places = if matches!(w.to, FdbDest::Group(_)) { &[FdbIn::Tunnel, FdbIn::Bridge][..] } else { &[FdbIn::Both] };
                for p in places {
                    self.rib.send(true, |m, seq| nl::put_fdb(m, seq, true, &w, *p));
                }
                self.evpn.fdb_set.insert((vni, mac), w);
            }
            None => drop(self.evpn.fdb_set.remove(&(vni, mac))),
        }
    }

    fn sync_neigh(&mut self, vni: u32, ip: IpAddr) {
        let svi = self.evpn.svi(vni);
        let owners = self.evpn.remote_ips.range((vni, ip, [0; 6])..=(vni, ip, [255; 6]));
        // A host that is heard here has addresses of its own, unless it is on a segment
        // where others may know more of them.
        let elsewhere = |mac: Mac, r: &RemoteMac| self.evpn.hosts.get(&(vni, mac)).is_none_or(|h| segment_of(&self.evpn.segments, h.port).map(MacDest::Segment) == Some(r.dest));
        let best = owners.filter_map(|o| self.own.macs.get(&(vni, o.2, Some(ip))).filter(|r| elsewhere(o.2, r)).map(|r| (r.seq, o.2, r.flags.router))).max();
        let here = self.evpn.neigh.get(&(svi, ip)).is_some_and(|n| self.evpn.hosts.contains_key(&(vni, n.0)));
        let usable = self.net.links.get(&svi).is_some_and(|l| l.usable());
        self.write_neigh(vni, ip, best.filter(|_| usable && !here).map(|b| (svi, b.1, b.2)));
    }

    fn write_neigh(&mut self, vni: u32, ip: IpAddr, want: Option<(u32, Mac, bool)>) {
        let old = self.evpn.neigh_set.get(&(vni, ip)).copied();
        if old == want {
            return;
        }
        if let Some((svi, mac, _)) = old.filter(|o| want.is_none_or(|w| w.0 != o.0) && self.net.links.contains_key(&o.0)) {
            self.rib.send(false, |m, seq| nl::put_neigh(m, seq, false, svi, ip, mac, false));
        }
        match want {
            Some((svi, mac, router)) => {
                self.rib.send(true, |m, seq| nl::put_neigh(m, seq, true, svi, ip, mac, router));
                self.evpn.neigh_set.insert((vni, ip), (svi, mac, router));
            }
            None => drop(self.evpn.neigh_set.remove(&(vni, ip))),
        }
    }

    /// Remove remote entries of a previous run (`all`: ours as well) from the kernel.
    pub(super) fn sweep_evpn(&mut self, all: bool) {
        let mut have = vec![];
        for bridge in [true, false] {
            let _ = net::dump_neighbors(&mut self.ctl, bridge, |n| if n.flags & nl::NTF_EXT_LEARNED != 0 || n.notify { have.push(n) });
        }
        let routers = self.rib.router_macs();
        // By interface, address, and VLAN (in a bridge) or VNI (in a tunnel device).
        let ours: HashSet<(u32, Mac, u16, u32)> = self.evpn.fdb_set.values().flat_map(|e| [(e.port, e.mac, e.vlan, 0), (e.port, e.mac, 0, e.vni)])
            .chain(self.evpn.neigh_set.values().map(|n| (n.0, n.1, 0, 0))).chain(routers).collect();
        // Others use such entries as well; keep to the interfaces of VNIs.
        let places: HashSet<u32> = self.evpn.vnis.values().flat_map(|v| [v.vxlan, v.info.svi]).collect();
        for n in have.into_iter().filter(|n| n.notify || places.contains(&n.ifindex)) {
            let Some(mac) = n.mac.filter(|m| all || !ours.contains(&(n.ifindex, *m, n.vlan, n.vni))) else { continue };
            let mut m = nl::MsgBuf::new();
            match n.ip {
                Some(ip) => nl::put_neigh(&mut m, 0, false, n.ifindex, ip, mac, false),
                None => {
                    let e = Fdb { port: n.ifindex, mac, vlan: n.vlan, vni: n.vni, sticky: false, to: FdbDest::Local };
                    nl::put_fdb(&mut m, 0, false, &e, FdbIn::Both);
                    nl::put_fdb(&mut m, 0, false, &Fdb { to: FdbDest::Vtep(IpAddr::from([0; 4])), ..e }, FdbIn::Tunnel);
                }
            }
            self.ctl.send_and_forget(&m.buf);
        }
        if all {
            self.drop_backups();
            for (_, vtep, dev, tag) in std::mem::take(&mut self.evpn.flood_set) {
                let mut m = nl::MsgBuf::new();
                nl::put_flood(&mut m, 0, false, dev, tag, vtep);
                self.ctl.send_and_forget(&m.buf);
            }
        }
    }

    // ---- Ethernet segments ----

    fn sync_segment_macs(&mut self, e: Esi) {
        let macs: BTreeSet<(u32, Mac)> = self.own.macs.iter().filter(|(_, r)| r.dest == MacDest::Segment(e)).map(|(k, _)| (k.0, k.1)).collect();
        macs.into_iter().for_each(|(v, m)| self.sync_remote(v, m));
    }

    pub(super) fn apply_es_vteps(&mut self, e: Esi) {
        let mut want = self.own.es_vteps.get(&e).cloned().unwrap_or_default();
        want.sort_unstable();
        want.dedup();
        self.filters_dirty = true;
        if !self.rib.caps().bridge_groups {
            return self.sync_segment_macs(e);
        }
        let old = self.evpn.groups.get(&e).map(|g| (g.id, g.members.clone()));
        if want.is_empty() {
            if let Some((id, members)) = old {
                self.evpn.groups.remove(&e);
                // Entries that point there first.
                self.sync_segment_macs(e);
                self.sync_backups();
                self.rib.delete_kernel_nexthop(id);
                self.release_vteps(members);
            }
            return;
        }
        let ids: Vec<u32> = want.iter().map(|a| self.vtep_id(*a)).collect();
        let id = old.as_ref().map_or_else(|| self.new_bridge_id(), |o| o.0);
        self.rib.send(true, |m, seq| nl::put_bridge_group(m, seq, id, &ids));
        self.evpn.groups.insert(e, EsGroup { id, members: want });
        match old {
            Some((_, members)) => self.release_vteps(members),
            None => {
                self.sync_segment_macs(e);
                self.sync_backups();
            }
        }
    }

    fn new_bridge_id(&mut self) -> u32 {
        self.evpn.next_id += 1;
        self.rib.bridge_ids() + self.evpn.next_id
    }

    fn vtep_id(&mut self, a: IpAddr) -> u32 {
        if let Some(e) = self.evpn.vtep_ids.get_mut(&a) {
            e.1 += 1;
            return e.0;
        }
        let id = self.new_bridge_id();
        self.rib.send(true, |m, seq| nl::put_bridge_nexthop(m, seq, id, a));
        self.evpn.vtep_ids.insert(a, (id, 1));
        id
    }

    fn release_vteps(&mut self, v: Vec<IpAddr>) {
        for a in v {
            let Some(e) = self.evpn.vtep_ids.get_mut(&a) else { continue };
            e.1 -= 1;
            if e.1 == 0 {
                let id = e.0;
                self.evpn.vtep_ids.remove(&a);
                self.rib.delete_kernel_nexthop(id);
            }
        }
    }

    pub(super) fn bridge_nexthops(&self) -> Vec<u32> {
        self.evpn.groups.values().map(|g| g.id).chain(self.evpn.vtep_ids.values().map(|v| v.0)).collect()
    }

    /// Filters for multihoming: the bond of a segment gets flooded frames from the
    /// overlay only if this host is its designated forwarder and they do not
    /// come from another router of the segment.
    pub(super) fn evpn_filters(&self) -> String {
        let (mut marks, mut drops) = (String::new(), String::new());
        for (n, s) in self.evpn.segments.values().filter(|s| !s.bypass).enumerate() {
            let bond = self.net.name(s.ifindex);
            let tunnels: Vec<String> = s.vnis.iter().filter_map(|v| self.evpn.vnis.get(v)).map(|v| format!("\"{}\"", self.net.name(v.vxlan))).collect();
            if self.own.es_df.get(&s.esi) == Some(&false) && !tunnels.is_empty() {
                let tunnels = if tunnels.len() == 1 { tunnels.concat() } else { format!("{{ {} }}", tunnels.join(", ")) };
                let _ = writeln!(drops, "  iifname {tunnels} oifname \"{bond}\" ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 drop");
            }
            // One bit for each segment; there are 8.
            let peers = self.own.es_vteps.get(&s.esi).filter(|_| n < 8);
            for a in peers.into_iter().flatten() {
                let bit = 1u32 << (24 + n);
                let _ = writeln!(marks, "  {} saddr {a} udp dport 4789 meta mark set meta mark or {bit:#x}", if a.is_ipv4() { "ip" } else { "ip6" });
            }
            if peers.is_some_and(|p| !p.is_empty()) {
                let bit = 1u32 << (24 + n);
                let _ = writeln!(drops, "  oifname \"{bond}\" meta mark and {bit:#x} == {bit:#x} ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 drop");
            }
        }
        let mut t = String::new();
        if !marks.is_empty() {
            let _ = write!(t, "table inet frr_evpn {{\n chain in {{\n  type filter hook prerouting priority -150;\n{marks} }}\n}}\n");
        }
        if !drops.is_empty() {
            let _ = write!(t, "table bridge frr_evpn {{\n chain out {{\n  type filter hook forward priority 0;\n{drops} }}\n}}\n");
        }
        t
    }
}

/// `only`: just the entry for this IP address.
fn announce(sink: &mut EventSink, vni: u32, mac: Mac, h: &Host, esi: Option<Esi>, only: Option<IpAddr>) {
    let e = |ip, router| LocalMac { vni, mac, ip, flags: MacFlags { sticky: h.sticky, gateway: false, router, proxy: false }, seq: h.seq, esi };
    if only.is_none() {
        sink(RibEvent::LocalMac(e(None, false)));
    }
    for (ip, router) in h.ips.iter().filter(|i| only.is_none_or(|o| o == *i.0)) {
        sink(RibEvent::LocalMac(e(Some(*ip), *router)));
    }
}
