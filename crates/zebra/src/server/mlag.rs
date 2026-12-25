//! The bridge that this host shares with another router (MLAG), see [`rib_api::MlagSetup`].
//!
//! Both have a bond to the same host, and a link between them that is a port of the bridge
//! like the bonds. That needs some care:
//!
//! * What the other router sends over that link it has sent to its own bond already, so it
//!   must not go out through ours: a packet filter. The same goes for tunnels, which start at
//!   the same address on both.
//! * No addresses are learned from that link, or a host would seem to move whenever the
//!   other router hears it. Instead the two tell each other which hosts they hear. One
//!   behind a common bond is on our own bond while that works, others are on the link.
//! * An entry on a bond is one that the kernel watches: it says when the host is heard here as
//!   well, and when it has been silent for long. If only the other router has heard the host
//!   and its bond fails, the entry becomes an ordinary one, which ages.
//!   Kernels before 5.9 say neither; there such entries are looked at every few seconds.
//! * IP neighbors are only hints: ordinary entries, which the kernel checks itself. An answer
//!   to one router may arrive at the other, if both have the same address.

use super::*;
use crate::nl::{Fdb, FdbDest, FdbIn};
use proto_rt::{SendOpt, Sock};
use std::fmt::Write;
use std::net::{Ipv6Addr, SocketAddrV6};

/// VLAN (0 if the bridge does not separate them) and address.
type Key = (u16, Mac);

/// For the port of a host that has gone to be reported down.
const LEAVE: Duration = Duration::from_millis(200);
/// The kernel does not say when the other end of a bond is another one.
const POLL: Duration = Duration::from_secs(3);
/// How often to look, and for how long, whether the other end of a bond takes frames.
const LOOK: Duration = Duration::from_millis(100);
const WITHOUT_LACP: Duration = Duration::from_secs(5);
/// The kernel notices every tenth of a second that a member has a link again, and only then
/// forgets what its other end has said.
const FORGET: Duration = Duration::from_millis(500);
/// So long a filter of a previous process stays without anybody who wants it.
const LEFTOVER: Duration = Duration::from_secs(60);
pub(super) const TABLE: &str = "bridge frr_mlag";

// Another process can get it as it is: see `server::handover`.
#[derive(Clone, Copy, PartialEq, Serialize, Deserialize)]
struct Heard {
    port: u32,
    seq: u32,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Serialize, Deserialize)]
struct Theirs {
    place: MlagPlace,
    seq: u32,
    /// From before the other router has started to repeat everything.
    old: bool,
    /// The host has since moved behind a tunnel.
    overruled: bool,
}

/// What we have changed.
// Another process can get it as it is: see `server::handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
struct Undo {
    learning: Option<u32>,
    snooping: Option<u32>,
    lacp: BTreeMap<u32, Bond>,
    /// Kernel switches that were off.
    switches: BTreeSet<String>,
    anycast: Option<IpAddr>,
    tunnels: BTreeMap<String, IpAddr>,
}

// Another process can get it as it is: see `server::handover`.
#[derive(Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Mlag {
    #[serde(with = "time")]
    since: Instant,
    /// The filter of a previous process goes then.
    #[serde(with = "maybe_time")]
    leftover_at: Option<Instant>,
    setup: Option<MlagSetup>,
    bridge: u32,
    peer: u32,
    /// By number: interface, and whether it can be used.
    bonds: BTreeMap<u16, (u32, bool)>,
    /// Those of them with the same host as at the other router.
    common: BTreeMap<u16, (u32, bool)>,
    /// Bonds whose other end takes frames, and those where it does not yet, since when.
    ready: BTreeSet<u32>,
    #[serde(with = "times")]
    waiting: BTreeMap<u32, Instant>,
    /// Bonds that were down: what the kernel says about the other end can be from before.
    stale: BTreeSet<u32>,
    #[serde(with = "maybe_time")]
    look_at: Option<Instant>,
    svis: BTreeMap<u32, u16>,
    lacp: BTreeMap<u32, Bond>,
    #[serde(with = "maybe_time")]
    poll_at: Option<Instant>,
    undo: Undo,
    /// Addresses of this router itself, and those of them that we have told the bridge.
    own: BTreeSet<Key>,
    own_set: BTreeSet<Key>,
    heard: BTreeMap<Key, Heard>,
    theirs: BTreeMap<Key, Theirs>,
    /// Entries of ours in the bridge, with their port.
    set: BTreeMap<Key, u32>,
    #[serde(with = "times")]
    leaving: BTreeMap<Key, (Instant, u32)>,
    /// Entries for which the kernel does not say whether the host is heard, although we have
    /// asked it to. If it is after this, it is heard here.
    #[serde(with = "times")]
    mute: BTreeMap<Key, Instant>,
    /// With MAC address, router flag, and whether it has just answered.
    neigh: BTreeMap<(u32, IpAddr), (Mac, bool, bool)>,
    /// Asked for only because the other router has had no answer.
    sought: BTreeSet<(u32, IpAddr)>,
    /// Bonds whose members are to be down.
    pub hold: BTreeSet<u32>,
    /// Those that were in service since this process has started.
    served: BTreeSet<u32>,
    news: Vec<MlagNews>,
    told: Option<MlagPorts>,
    #[serde(skip)]
    pub filters: filter::Filters,
    want: String,
    /// The last filter that was written, and why it could not be.
    written: Option<(String, Option<String>)>,
    applied: u64,
    failed: BTreeSet<String>,
    /// The kernel thread has ended.
    last: bool,
}

/// Neighbor states of entries that the kernel looks after.
const ORDINARY: u16 = libc::NUD_REACHABLE | libc::NUD_STALE | libc::NUD_DELAY | libc::NUD_PROBE;

/// An entry that does not age, and that the kernel does not watch.
fn is_static(n: &KNeigh) -> bool {
    n.bridge && n.state & (libc::NUD_NOARP | libc::NUD_PERMANENT) == libc::NUD_NOARP && !n.notify && n.flags & nl::NTF_EXT_LEARNED == 0
}

impl Default for Mlag {
    fn default() -> Mlag {
        Mlag::new(filter::Filters::default())
    }
}

impl Mlag {
    pub fn new(filters: filter::Filters) -> Mlag {
        Mlag {
            since: now(), leftover_at: Some(now() + LEFTOVER), setup: None, bridge: 0, peer: 0, bonds: BTreeMap::new(), common: BTreeMap::new(), ready: BTreeSet::new(), waiting: BTreeMap::new(), stale: BTreeSet::new(), look_at: None, svis: BTreeMap::new(),
            lacp: BTreeMap::new(), poll_at: None, undo: Undo::default(), own: BTreeSet::new(), own_set: BTreeSet::new(), heard: BTreeMap::new(),
            theirs: BTreeMap::new(), set: BTreeMap::new(), leaving: BTreeMap::new(), mute: BTreeMap::new(), neigh: BTreeMap::new(), sought: BTreeSet::new(), hold: BTreeSet::new(), served: BTreeSet::new(), news: vec![], told: None,
            filters, want: String::new(), written: None, applied: 0, failed: BTreeSet::new(), last: false,
        }
    }
    pub fn next(&self) -> Option<Instant> {
        self.leaving.values().map(|l| l.0).min().into_iter().chain(self.poll_at).chain(self.look_at).chain(self.leftover_at).min()
    }
    fn on(&self) -> bool {
        self.setup.is_some() && self.bridge != 0
    }
    fn place(&self, port: u32) -> MlagPlace {
        self.common.iter().find(|b| b.1 .0 == port).map_or(MlagPlace::Port, |b| MlagPlace::Bond(*b.0))
    }
    /// Whether an entry that we have made for the other router is one for EVPN to announce as
    /// well: `None` if it is not one of ours.
    pub fn vouches(&self, bridge: u32, vlan: u16, mac: Mac, port: u32) -> Option<bool> {
        let ours = bridge == self.bridge && self.set.get(&(vlan, mac)) == Some(&port);
        ours.then(|| self.theirs.get(&(vlan, mac)).is_some_and(|t| t.place != MlagPlace::Router))
    }
    /// Is an entry static because of us?
    pub fn has_set(&self, bridge: u32, vlan: u16, mac: Mac) -> bool {
        bridge == self.bridge && self.mute.contains_key(&(vlan, mac))
    }
}

impl Server {
    // ---- requests ----

    /// `release`: bring up members that we hold down, if there is nothing to do any more.
    pub(super) fn mlag_setup(&mut self, s: Option<MlagSetup>, release: bool) {
        self.net_dirty = true;
        if s.as_ref().is_some_and(|s| s.ask) && self.mlag.setup.as_ref().is_some_and(|s| !s.ask) {
            // A new process asks, whose predecessor has left this setup. What it was told when
            // it connected may have come before its configuration.
            self.mlag.told = None;
            return;
        }
        if s.is_none() {
            self.mlag_undo(release);
        } else if s.as_ref().is_some_and(|s| s.ask) {
            self.evpn.vlans_dirty = true;
        } else if self.mlag.setup.as_ref().is_none_or(|s| s.ask) {
            self.mlag.leftover_at = None;
            if let Err(e) = self.mon.join(nl::RTNLGRP_NEIGH) {
                crate::log!("watching neighbors: {e}");
            }
            self.evpn.vlans_dirty = true;
            self.mlag.filters.replace_next();
        }
        self.mlag.setup = s;
    }

    /// A client has asked for news.
    pub(super) fn mlag_subscribe(&mut self, id: u64) {
        let others = self.clients.iter().any(|(i, c)| *i != id && c.sub.mlag);
        if others && self.mlag.told.is_some() {
            // Another process is about to take the place of the one that knows all this.
            self.mlag_flush();
            let ports = self.mlag.told.as_ref().map(|p| self.ports_event(p));
            let applied = (self.mlag.applied != 0).then(|| RibEvent::MlagApplied { generation: self.mlag.applied, error: self.mlag.written.as_ref().and_then(|w| w.1.clone()) });
            let all = ports.into_iter().chain([RibEvent::MlagNews(self.mlag_known())]).chain(applied);
            if let Some(c) = self.clients.get_mut(&id) {
                all.for_each(|e| (c.sink)(e));
            }
            return;
        }
        self.mlag.told = None;
        self.mlag.applied = 0;
        self.net_dirty = true;
        self.mlag.news = self.mlag_known();
    }

    fn ports_event(&self, p: &MlagPorts) -> RibEvent {
        RibEvent::MlagPorts(MlagPorts { age: self.mlag.since.elapsed().as_secs(), ..p.clone() })
    }

    /// All hosts.
    fn mlag_known(&self) -> Vec<MlagNews> {
        let m = &self.mlag;
        let host = |k: &Key, at| MlagNews::Host { vlan: k.0, mac: k.1, at: Some(at), failed: false };
        let mut all: Vec<MlagNews> = m.own.iter().map(|k| host(k, (MlagPlace::Router, 0))).collect();
        all.extend(m.heard.iter().map(|(k, h)| host(k, (m.place(h.port), h.seq))));
        all.extend(m.neigh.iter().filter_map(|((svi, ip), (mac, router, fresh))| Some(MlagNews::Neighbor { vlan: *m.svis.get(svi)?, ip: *ip, mac: *mac, router: *router, fresh: *fresh })));
        all
    }

    pub(super) fn mlag_peer(&mut self, p: MlagPeer) {
        match p {
            MlagPeer::Begin => self.mlag.theirs.values_mut().for_each(|t| t.old = true),
            MlagPeer::News(n) => n.into_iter().for_each(|n| self.mlag_news(n)),
            MlagPeer::Complete => {
                let gone: Vec<Key> = self.mlag.theirs.iter().filter(|t| t.1.old).map(|t| *t.0).collect();
                gone.into_iter().for_each(|k| self.mlag_gone(k, false));
            }
            MlagPeer::Lost => {
                let gone: Vec<Key> = self.mlag.theirs.keys().copied().collect();
                gone.into_iter().for_each(|k| self.mlag_gone(k, true));
            }
        }
    }

    fn mlag_news(&mut self, n: MlagNews) {
        match n {
            MlagNews::Host { vlan, mac, at: None, failed } => self.mlag_gone((vlan, mac), failed),
            MlagNews::Host { vlan, mac, at: Some((place, seq)), .. } if mac[0] & 1 == 0 && mac != [0; 6] => {
                let k = (vlan, mac);
                self.mlag.theirs.insert(k, Theirs { place, seq, old: false, overruled: false });
                let m = &mut self.mlag;
                if let Some(h) = m.heard.get_mut(&k) {
                    let same = matches!(place, MlagPlace::Bond(i) if m.common.get(&i).is_some_and(|b| b.0 == h.port));
                    if same {
                        h.seq = h.seq.max(seq);
                    } else if seq > h.seq || seq == h.seq && !m.setup.as_ref().is_some_and(|s| s.first) {
                        // It has moved there.
                        m.heard.remove(&k);
                        self.mlag_tell_gone(k, false);
                    } else {
                        let h = *h;
                        self.mlag_tell(k, h);
                    }
                }
                self.mlag_sync(k);
            }
            MlagNews::Neighbor { vlan, ip, mac, router, fresh } if mac[0] & 1 == 0 && mac != [0; 6] && !ip.is_multicast() && !ip.is_unspecified() && !ip.is_loopback() => {
                let svis: Vec<u32> = self.mlag.svis.iter().filter(|s| *s.1 == vlan).map(|s| *s.0).collect();
                for svi in svis {
                    if self.net.addrs.values().flatten().any(|a| a.cidr.addr == ip) || !self.net.links.get(&svi).is_some_and(|l| l.usable()) {
                        continue;
                    }
                    let old = self.mlag.neigh.get(&(svi, ip));
                    let known = if fresh { old.is_some_and(|o| o.0 == mac && o.2) } else { old.is_some() };
                    if !known {
                        // One that is not fresh must not replace what the kernel or BGP knows.
                        self.mlag_send(true, |m, seq| nl::put_ordinary_neigh(m, seq, svi, ip, mac, router, fresh));
                    }
                }
            }
            MlagNews::Ask { vlan, ip } => {
                let m = &mut self.mlag;
                let svis = m.svis.iter().filter(|s| *s.1 == vlan).map(|s| *s.0);
                match svis.filter_map(|s| Some((s, *m.neigh.get(&(s, ip))?))).max_by_key(|n| n.1 .2) {
                    Some((_, (mac, router, true))) => m.news.push(MlagNews::Neighbor { vlan, ip, mac, router, fresh: true }),
                    // Ask it as well.
                    Some((svi, (mac, ..))) => if !self.mlag_solicit(svi, ip, true) {
                        self.mlag_send(true, |m, seq| nl::hand_over_neigh(m, seq, svi, ip, mac, true));
                    },
                    // All answers may come to us.
                    None => {
                        let on = |s: &u32, net: &Net| net.links.get(s).is_some_and(|l| l.usable()) && net.addrs(*s).iter().any(|a| a.cidr.prefix().contains(ip));
                        if let Some(svi) = self.mlag.svis.iter().filter(|s| *s.1 == vlan).map(|s| *s.0).find(|s| on(s, &self.net)) {
                            self.mlag.sought.insert((svi, ip));
                            if !self.mlag_solicit(svi, ip, false) {
                                self.mlag_send(true, |m, seq| nl::seek_neigh(m, seq, svi, ip));
                            }
                        }
                    }
                }
            }
            MlagNews::Host { .. } | MlagNews::Neighbor { .. } => {}
        }
    }

    /// Ask an IPv6 neighbor from the address that it answers to the other router. When told to
    /// ask, the kernel does so from the link-local address. Two routers with the same MAC
    /// address have the same one, a duplicate that only one of them can use at most, and the
    /// answer to it can take another way through the bond of the host.
    ///
    /// The kernel only accepts the answer if it has an entry. For a neighbor that is not
    /// `known`, a packet to it makes one: the kernel asks from the address of that packet,
    /// which is a solicitation itself.
    fn mlag_solicit(&self, svi: u32, ip: IpAddr, known: bool) -> bool {
        let IpAddr::V6(to) = ip else { return false };
        let bad = libc::IFA_F_DADFAILED | libc::IFA_F_TENTATIVE;
        let Some(src) = self.net.addrs(svi).iter().find(|a| a.flags & bad == 0 && a.cidr.prefix().contains(ip)) else { return false };
        let Some(l) = self.net.links.get(&svi).filter(|l| l.mac.len() == 6) else { return false };
        let mut p = vec![135, 0, 0, 0, 0, 0, 0, 0];
        p.extend(to.octets());
        p.extend([1, 1]);
        p.extend(&l.mac);
        let opt = SendOpt { src: Some(src.cidr.addr), ifindex: svi, ttl: Some(255) };
        let [.., x, y, z] = to.octets();
        let all = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 1, 0xff00 | u16::from(x), u16::from_be_bytes([y, z]));
        let to = SocketAddrV6::new(if known { all } else { to }, 0, 0, 0);
        Sock::raw(true, libc::IPPROTO_ICMPV6 as u8).and_then(|s| s.device(&l.name)?.send(&p, to.into(), opt)).is_ok()
    }

    // ---- hosts ----

    fn mlag_send(&mut self, add: bool, f: impl FnOnce(&mut nl::MsgBuf, u32)) {
        if self.mlag.last {
            let mut m = nl::MsgBuf::new();
            f(&mut m, 0);
            self.ctl.send_and_forget(&m.buf);
        } else {
            self.rib.send(add, f);
        }
    }

    fn mlag_tell(&mut self, k: Key, h: Heard) {
        let at = Some((self.mlag.place(h.port), h.seq));
        self.mlag.news.push(MlagNews::Host { vlan: k.0, mac: k.1, at, failed: false });
    }
    fn mlag_tell_gone(&mut self, k: Key, failed: bool) {
        self.mlag.news.push(MlagNews::Host { vlan: k.0, mac: k.1, at: None, failed });
    }

    /// The other router no longer hears a host. `failed`: because its port is down.
    fn mlag_gone(&mut self, k: Key, failed: bool) {
        let m = &mut self.mlag;
        let Some(t) = m.theirs.remove(&k) else { return };
        let here = match t.place {
            MlagPlace::Bond(i) if failed => m.common.get(&i).filter(|b| b.1).map(|b| b.0),
            _ => None,
        };
        if let Some(port) = here.filter(|p| m.set.get(&k) == Some(p)) {
            m.set.remove(&k);
            // The kernel takes this for a host that it has heard itself, and so do we.
            return self.mlag_send(true, |m, seq| nl::put_ordinary_fdb(m, seq, port, k.1, k.0));
        }
        self.mlag_sync(k);
    }

    /// Bring the entry for a host that only the other router has heard in line.
    fn mlag_sync(&mut self, k: Key) {
        let m = &self.mlag;
        let port = m.theirs.get(&k).filter(|t| !t.overruled && !m.heard.contains_key(&k) && !m.own.contains(&k) && m.on()).map(|t| match t.place {
            MlagPlace::Bond(i) => m.common.get(&i).filter(|b| b.1).map_or(m.peer, |b| b.0),
            _ => m.peer,
        });
        let old = m.set.get(&k).copied();
        if old == port {
            return;
        }
        let e = |port, to| Fdb { port, mac: k.1, vlan: k.0, vni: 0, sticky: false, to };
        match port {
            Some(p) if p == self.mlag.peer => {
                let any = FdbDest::Vtep(IpAddr::from([0; 4]));
                self.mlag_send(true, |m, seq| nl::put_fdb(m, seq, true, &e(p, any), FdbIn::Bridge));
            }
            Some(p) => self.mlag_send(true, |m, seq| nl::put_fdb(m, seq, true, &e(p, FdbDest::Local), FdbIn::Both)),
            // One that is heard here is the kernel's.
            None if self.mlag.heard.contains_key(&k) => {}
            None => {
                let p = old.expect("there was one");
                if self.net.links.contains_key(&p) {
                    self.mlag_send(false, |m, seq| nl::put_fdb(m, seq, false, &e(p, FdbDest::Local), FdbIn::Both));
                }
            }
        }
        match port {
            Some(p) => drop(self.mlag.set.insert(k, p)),
            None => drop(self.mlag.set.remove(&k)),
        }
    }

    /// Something about a bridge entry or an IP neighbor has changed.
    pub(super) fn mlag_neigh(&mut self, n: &KNeigh, add: bool) {
        if !self.mlag.on() {
            return;
        }
        if let Some(ip) = n.ip {
            return self.mlag_ip_neigh(n, ip, add);
        }
        let Some(mac) = n.mac.filter(|m| m[0] & 1 == 0) else { return };
        let filtering = self.net.links.get(&self.mlag.bridge).is_some_and(|b| b.vlan_filtering);
        // By us, and the kernel does not know that it should report activity.
        let silent = |vlan| is_static(n) && self.mlag.set.get(&(vlan, mac)) == Some(&n.ifindex);
        if add && !filtering && n.vlan != 0 && n.master == self.mlag.bridge && (n.notify || silent(0) || n.flags & nl::NTF_EXT_LEARNED != 0) {
            // The kernel makes a copy of our entries for each VLAN of the port, although the
            // bridge does not look at VLANs. Nobody would ever remove them.
            if n.ifindex == self.mlag.peer || self.mlag.bonds.values().any(|b| b.0 == n.ifindex) {
                let e = Fdb { port: n.ifindex, mac, vlan: n.vlan, vni: 0, sticky: false, to: FdbDest::Local };
                self.mlag_send(false, |m, seq| nl::put_fdb(m, seq, false, &e, FdbIn::Both));
            }
            return;
        }
        if !n.bridge || n.master != self.mlag.bridge || filtering != (n.vlan != 0) || n.state & libc::NUD_PERMANENT != 0 {
            return;
        }
        let (k, port) = ((n.vlan, mac), n.ifindex);
        if add && silent(k.0) {
            self.mlag.mute.insert(k, now());
            if !self.mlag.heard.contains_key(&k) {
                return;
            }
        } else if !add || !n.notify && !is_static(n) {
            self.mlag.mute.remove(&k);
        }
        let tunnel = self.net.links.get(&port).is_some_and(|l| l.vxlan.is_some());
        let m = &mut self.mlag;
        if tunnel {
            if add {
                m.set.remove(&k);
                m.leaving.remove(&k);
            }
            if let Some(t) = m.theirs.get_mut(&k) {
                t.overruled = add;
            }
            if add && m.heard.remove(&k).is_some() {
                self.mlag_tell_gone(k, false);
            } else if !add {
                self.mlag_sync(k);
            }
            return;
        }
        if port == m.peer {
            // Taken away by other hands.
            if !add && m.set.get(&k) == Some(&port) {
                m.set.remove(&k);
                self.mlag_sync(k);
            }
            return;
        }
        if add && n.notify && n.inactive {
            // One of ours, and silent.
            if m.heard.remove(&k).is_some() {
                self.mlag_tell_gone(k, false);
            }
            if !self.mlag.theirs.contains_key(&k) {
                self.mlag.set.insert(k, port);
            }
            return self.mlag_sync(k);
        }
        if add {
            m.leaving.remove(&k);
            let place = m.place(port);
            // Already heard through a bond that the host does not listen on yet, by its LACP.
            let early = matches!(place, MlagPlace::Bond(i) if m.common.get(&i).is_some_and(|b| !b.1));
            if early && m.theirs.get(&k).is_some_and(|t| !t.overruled) {
                m.set.remove(&k);
                return self.mlag_sync(k);
            }
            if m.set.get(&k).is_some_and(|p| *p != port) {
                m.set.remove(&k);
            }
            let old = m.heard.get(&k).copied();
            let seq = match m.theirs.get(&k) {
                Some(t) if t.place == place && place != MlagPlace::Port => t.seq,
                Some(t) => t.seq.saturating_add(1),
                None => old.map_or(0, |h| h.seq),
            };
            let new = Heard { port, seq: old.filter(|o| o.port == port).map_or(seq, |o| o.seq.max(seq)) };
            if old != Some(new) {
                m.heard.insert(k, new);
                self.mlag_tell(k, new);
            }
            return;
        }
        if m.set.get(&k) == Some(&port) {
            m.set.remove(&k);
        }
        if m.heard.get(&k).is_some_and(|h| h.port == port) {
            m.heard.remove(&k);
            // Perhaps its link is down, which is heard of a little later.
            m.leaving.insert(k, (now() + LEAVE, port));
        }
        self.mlag_sync(k);
    }

    fn mlag_ip_neigh(&mut self, n: &KNeigh, ip: IpAddr, add: bool) {
        let m = &mut self.mlag;
        let Some(vlan) = m.svis.get(&n.ifindex).copied() else { return };
        let k = (n.ifindex, ip);
        // Not if it is only the other one that wants to know.
        if add && n.state & libc::NUD_FAILED != 0 && !m.sought.remove(&k) && !ip.is_multicast() {
            // The answer may have gone to the other router.
            m.news.push(MlagNews::Ask { vlan, ip });
        }
        let Some(mac) = n.mac.filter(|_| add && n.state & ORDINARY != 0 && n.flags & nl::NTF_EXT_LEARNED == 0 && !ip.is_multicast()) else {
            m.neigh.remove(&k);
            return;
        };
        m.sought.remove(&k);
        let (router, fresh) = (n.flags & nl::NTF_ROUTER != 0, n.state & libc::NUD_REACHABLE != 0);
        let old = m.neigh.insert(k, (mac, router, fresh));
        if n.ours {
            return;
        }
        if n.state & libc::NUD_PROBE != 0 {
            m.news.push(MlagNews::Ask { vlan, ip });
        } else if old.is_none_or(|o| o.0 != mac || fresh && !o.2) {
            m.news.push(MlagNews::Neighbor { vlan, ip, mac, router, fresh });
        }
    }

    // ---- timers ----

    pub(super) fn mlag_timers(&mut self, t: Instant) {
        let over: Vec<(Key, u32)> = self.mlag.leaving.iter().filter(|l| l.1 .0 <= t).map(|(k, l)| (*k, l.1)).collect();
        for (k, port) in over {
            self.mlag.leaving.remove(&k);
            let failed = self.mlag.place(port) != MlagPlace::Port && !self.net.links.get(&port).is_some_and(|l| l.usable());
            self.mlag_tell_gone(k, failed);
        }
        if self.mlag.poll_at.is_some_and(|p| p <= t) {
            self.mlag_read_bonds();
            self.mlag_listen();
            // Reading a large table takes time.
            self.mlag.poll_at = Some(now() + POLL.max(30 * now().saturating_duration_since(t)));
        }
        if self.mlag.look_at.is_some_and(|p| p <= t) {
            self.mlag.look_at = None;
            self.net_dirty = true;
        }
        if self.mlag.leftover_at.is_some_and(|p| p <= t) {
            self.mlag.leftover_at = None;
            self.mlag.filters.start(String::new());
        }
    }

    /// Find out what newer kernels say themselves: which hosts are heard, and which have been
    /// silent for long.
    fn mlag_listen(&mut self) {
        if self.mlag.mute.is_empty() {
            return;
        }
        let (bridge, peer, t) = (self.mlag.bridge, self.mlag.peer, now());
        let limit = self.net.links.get(&bridge).map_or(30_000, |b| b.ageing);
        let mut all = vec![];
        if let Err(e) = net::dump_neighbors(&mut self.ctl, true, |n| if n.master == bridge && n.ifindex != peer && is_static(&n) { all.push(n) }) {
            return crate::log!("reading the bridge: {e}");
        }
        for n in all {
            let Some(k) = n.mac.map(|m| (n.vlan, m)) else { continue };
            let Some(since) = self.mlag.mute.get(&k) else { continue };
            let heard = self.mlag.heard.get(&k).is_some_and(|h| h.port == n.ifindex);
            // The kernel rounds down.
            let lately = Duration::from_millis(10 * n.idle as u64 + 20) < t.saturating_duration_since(*since);
            let inactive = n.idle >= limit;
            if inactive && heard || !inactive && !heard && lately {
                self.on_neigh(KNeigh { notify: true, inactive, ..n }, true);
                if inactive && self.mlag.set.contains_key(&k) {
                    self.mlag.mute.insert(k, t);
                }
            }
        }
    }

    fn mlag_read_bonds(&mut self) {
        let bonds: Vec<u32> = self.mlag.bonds.values().map(|b| b.0).collect();
        let mut new = BTreeMap::new();
        for i in bonds {
            if let Some(b) = net::bond_of(&mut self.ctl, i) {
                new.insert(i, b);
            }
        }
        if new != self.mlag.lacp {
            self.mlag.lacp = new;
            self.net_dirty = true;
        }
    }

    /// Pass on what has collected.
    pub(super) fn mlag_flush(&mut self) {
        if self.mlag.news.is_empty() {
            return;
        }
        let news = std::mem::take(&mut self.mlag.news);
        self.mlag_event(RibEvent::MlagNews(news));
    }

    fn mlag_event(&mut self, e: RibEvent) {
        self.clients.values_mut().filter(|c| c.sub.mlag).for_each(|c| (c.sink)(e.clone()));
    }

    /// Do something unless it has failed in the same way before.
    fn mlag_attempt(&mut self, what: String, f: impl FnOnce(&mut NlSock) -> Result<(), NlError>) -> bool {
        match f(&mut self.ctl) {
            Ok(()) => {
                self.mlag.failed.remove(&what);
                true
            }
            Err(e) => {
                if self.mlag.failed.insert(what.clone()) {
                    crate::log!("MLAG: cannot {what}: {e}");
                }
                false
            }
        }
    }

    // ---- bridge and bonds ----

    /// Follow links and setup.
    pub(super) fn sync_mlag(&mut self) {
        let Some(s) = self.mlag.setup.clone() else { return };
        let peer = self.net.by_name(&s.peer_link).map(|l| (l.index, l.master));
        let bridge = peer.map(|p| p.1).filter(|b| self.net.links.get(b).is_some_and(|b| b.kind == "bridge")).unwrap_or(0);
        let peer = peer.map_or(0, |p| p.0);
        if s.ask {
            let found = s.bonds.iter().filter_map(|b| Some((b.id, (self.net.by_name(&b.name)?.index, false)))).collect();
            self.mlag.bonds = found;
            self.mlag_read_bonds();
            self.mlag.bonds.clear();
            return self.mlag_tell_ports(&s, bridge);
        }
        let moved = (bridge, peer) != (self.mlag.bridge, self.mlag.peer);
        if moved {
            self.mlag_leave_bridge();
            (self.mlag.bridge, self.mlag.peer) = (bridge, peer);
        }
        let there: Vec<(u16, u32, bool)> = s.bonds.iter().filter_map(|b| {
            let l = self.net.by_name(&b.name)?;
            Some((b.id, l.index, l.usable() && bridge != 0 && l.master == bridge))
        }).collect();
        let bonds: BTreeMap<u16, (u32, bool)> = there.into_iter().map(|(id, i, up)| (id, (i, self.mlag_bond_ready(i, up)))).collect();
        let all = std::mem::replace(&mut self.mlag.bonds, bonds.clone());
        let common: BTreeMap<u16, (u32, bool)> = bonds.iter().filter(|b| !s.bonds.iter().any(|x| x.id == *b.0 && x.alone)).map(|b| (*b.0, *b.1)).collect();
        let old = std::mem::replace(&mut self.mlag.common, common.clone());
        if all != bonds || moved {
            self.mlag_read_bonds();
            self.mlag.poll_at = Some(now() + POLL);
        }
        let bonds = common;
        let changed: Vec<u16> = old.keys().chain(bonds.keys()).filter(|i| old.get(i) != bonds.get(i)).copied().collect::<BTreeSet<_>>().into_iter().collect();
        self.mlag_lacp(&s);
        self.mlag_tunnels(&s, bridge);
        self.mlag_svis(bridge);
        if bridge != 0 {
            self.mlag_ports(bridge, peer);
        }
        if moved && bridge != 0 {
            let mut all = vec![];
            for b in [true, false] {
                if let Err(e) = net::dump_neighbors(&mut self.ctl, b, |n| all.push(n)) {
                    crate::log!("reading neighbors: {e}");
                }
            }
            for n in all {
                // Learned from the link before it was one between a pair.
                if let Some(mac) = n.mac.filter(|_| n.ifindex == peer && n.master == bridge && n.state & (libc::NUD_PERMANENT | libc::NUD_NOARP) == 0) {
                    let e = Fdb { port: peer, mac, vlan: n.vlan, vni: 0, sticky: false, to: FdbDest::Local };
                    self.mlag_send(false, |m, seq| nl::put_fdb(m, seq, false, &e, FdbIn::Both));
                }
                // Probably of a previous process, on a kernel that does not report activity.
                let left = is_static(&n) && n.master == bridge && self.mlag.bonds.values().any(|b| b.0 == n.ifindex);
                if let Some(mac) = n.mac.filter(|_| left) {
                    let limit = self.net.links.get(&bridge).map_or(0, |b| b.ageing);
                    self.mlag.mute.insert((n.vlan, mac), now());
                    self.mlag_neigh(&KNeigh { notify: true, inactive: n.idle >= limit, ..n }, true);
                    continue;
                }
                self.mlag_neigh(&n, true);
            }
        }
        // Hosts behind bonds that work again, or no longer.
        for i in changed {
            let (was, is) = (old.get(&i).copied(), bonds.get(&i).copied());
            let same = was.map(|w| w.0) == is.map(|w| w.0);
            for port in [was, is].into_iter().flatten().map(|b| b.0).collect::<BTreeSet<_>>() {
                let down = !is.is_some_and(|b| b == (port, true));
                let on: Vec<Key> = self.mlag.heard.iter().filter(|h| h.1.port == port).map(|h| *h.0).collect();
                for k in on {
                    if down && same {
                        self.mlag.heard.remove(&k);
                        self.mlag_tell_gone(k, true);
                    } else {
                        // It is one of the pair's now, or no longer.
                        let h = self.mlag.heard[&k];
                        self.mlag_tell(k, h);
                    }
                }
            }
        }
        let all: Vec<Key> = self.mlag.theirs.keys().copied().collect();
        if moved || old != bonds {
            all.into_iter().for_each(|k| self.mlag_sync(k));
        }
        self.mlag_tell_ports(&s, bridge);
        self.mlag_filter(&s);
        // Those that may come up wait until nothing can go out there twice.
        let ready = self.mlag.written.as_ref().is_some_and(|w| w.0 == self.mlag.want);
        let m = &self.mlag;
        let hold = s.bonds.iter().filter_map(|b| Some((b.hold, m.bonds.get(&b.id)?.0))).filter(|(h, i)| *h || !ready && m.hold.contains(i)).map(|b| b.1).collect();
        self.mlag.hold = hold;
        let m = &mut self.mlag;
        m.served.extend(m.bonds.values().map(|b| b.0).filter(|i| !m.hold.contains(i)));
    }

    /// A bond has a carrier as soon as one of its members has. The host may need a while longer
    /// until it takes frames there, and as long the other router has to serve it. One that
    /// does not know LACP will not say so.
    fn mlag_bond_ready(&mut self, i: u32, up: bool) -> bool {
        if !up {
            if !self.net.links.get(&i).is_some_and(|l| l.usable()) {
                self.mlag.stale.insert(i);
            }
            self.mlag.ready.remove(&i);
            self.mlag.waiting.remove(&i);
            return false;
        }
        if self.mlag.ready.contains(&i) {
            return true;
        }
        let since = *self.mlag.waiting.entry(i).or_insert_with(now);
        let members: Vec<u32> = self.net.links.values().filter(|l| l.master == i).map(|l| l.index).collect();
        let mut told: Vec<bool> = members.into_iter().filter_map(|m| net::member_collecting(&mut self.ctl, m)).collect();
        if told.is_empty() {
            told = net::members_collecting(&self.net.name(i));
        }
        let takes = told.contains(&true);
        if !told.is_empty() && (!takes || now() >= since + FORGET) {
            self.mlag.stale.remove(&i);
        }
        if !told.is_empty() && (!takes || self.mlag.stale.contains(&i)) && now() < since + WITHOUT_LACP {
            self.mlag.look_at = Some(now() + LOOK);
            return false;
        }
        self.mlag.waiting.remove(&i);
        self.mlag.stale.remove(&i);
        self.mlag.ready.insert(i);
        true
    }

    /// Bonds call themselves the same on both routers.
    fn mlag_lacp(&mut self, s: &MlagSetup) {
        for b in &s.bonds {
            let Some((i, _)) = self.mlag.bonds.get(&b.id).copied() else { continue };
            let Some(have) = self.mlag.lacp.get(&i).copied().filter(|h| h.lacp) else { continue };
            let Some((system, priority)) = s.system else { continue };
            let want = Bond { system: Some(system), priority, key: b.id, ..have };
            if want == have || self.mlag.failed.contains(&format!("set the LACP system of {}", b.name)) {
                continue;
            }
            let ours = have.system == Some(system);
            self.mlag.undo.lacp.entry(i).or_insert(if ours { Bond { system: None, priority: 65535, key: 0, ..have } } else { have });
            self.mlag_set_bond(i, &b.name, have, want);
        }
        let named: BTreeSet<u32> = self.mlag.bonds.values().map(|b| b.0).collect();
        let gone: Vec<u32> = self.mlag.undo.lacp.keys().filter(|i| !named.contains(i) || s.system.is_none()).copied().collect();
        gone.into_iter().for_each(|i| self.mlag_restore_bond(i));
    }

    fn mlag_set_bond(&mut self, i: u32, name: &str, have: Bond, want: Bond) {
        // The key can only be changed while the bond is down.
        let flap = have.key != want.key && self.net.links.get(&i).is_some_and(|l| l.up());
        let mac = self.net.links.get(&i).and_then(|l| Mac::try_from(&l.mac[..]).ok());
        self.mlag_attempt(format!("set the LACP system of {name}"), |c| {
            if flap {
                net::set_up(c, i, false)?;
            }
            let mut r = net::set_bond(c, i, &want, have.key != want.key);
            if let (Err(_), None, Some(mac)) = (&r, want.system, mac) {
                // Before 5.16 there is no way back to none; its own address has the same effect.
                r = net::set_bond(c, i, &Bond { system: Some(mac), ..want }, have.key != want.key);
            }
            if flap {
                net::set_up(c, i, true)?;
            }
            r
        });
        if let Some(b) = net::bond_of(&mut self.ctl, i) {
            self.mlag.lacp.insert(i, b);
        }
    }

    fn mlag_restore_bond(&mut self, i: u32) {
        let Some(old) = self.mlag.undo.lacp.remove(&i) else { return };
        let Some(name) = self.net.links.get(&i).map(|l| l.name.clone()) else { return };
        if let Some(have) = net::bond_of(&mut self.ctl, i) {
            self.mlag_set_bond(i, &name, have, Bond { partner: have.partner, ..old });
        }
    }

    /// Tunnels start at the address that both routers have.
    fn mlag_tunnels(&mut self, s: &MlagSetup, bridge: u32) {
        let of = |srv: &Server| -> Vec<(u32, String, IpAddr)> {
            let ports = srv.net.links.values().filter(|l| l.master == bridge && bridge != 0);
            ports.filter_map(|l| Some((l.index, l.name.clone(), l.vxlan?.local?))).collect()
        };
        let Some(lo) = self.net.links.values().find(|l| l.loopback()).map(|l| l.index) else { return };
        let has = |srv: &Server, a: IpAddr| srv.net.addrs(lo).iter().any(|h| h.cidr.addr == a);
        let host = |a: IpAddr| Cidr { addr: a, len: if a.is_ipv4() { 32 } else { 128 } };
        if let Some(old) = self.mlag.undo.anycast.filter(|o| s.anycast != Some(*o)) {
            for (i, name, _) in of(self).into_iter().filter(|t| t.2 == old) {
                if let Some(a) = self.mlag.undo.tunnels.remove(&name) {
                    self.mlag_attempt(format!("give {name} its address {a}"), |c| net::set_vxlan_local(c, i, a));
                }
            }
            self.mlag.undo.anycast = None;
            let configured = self.conf.ifs.get("lo").is_some_and(|c| c.addrs.iter().any(|c| c.addr == old));
            if has(self, old) && !configured {
                self.mlag_attempt(format!("remove address {old}"), |c| net::del_addr(c, lo, host(old)));
            }
        }
        let Some(any) = s.anycast else { return };
        if !has(self, any) && !self.mlag_attempt(format!("add address {any}"), |c| net::add_addr(c, lo, host(any), &AddrOptions::default())) {
            return;
        }
        self.mlag.undo.anycast = Some(any);
        for (i, name, local) in of(self).into_iter().filter(|t| t.2.is_ipv4() == any.is_ipv4()) {
            if local != any {
                self.mlag.undo.tunnels.insert(name.clone(), local);
                self.mlag_attempt(format!("give {name} the address {any}"), |c| net::set_vxlan_local(c, i, any));
            } else if !self.mlag.undo.tunnels.contains_key(&name) {
                // Of a previous process.
                let known = s.own.iter().find(|o| o.0 == name).map(|o| o.1);
                self.mlag.undo.tunnels.extend(known.map(|a| (name, a)));
            }
        }
    }

    /// Interfaces of this router in the VLANs of the bridge.
    fn mlag_svis(&mut self, bridge: u32) {
        let links = &self.net.links;
        let filtering = links.get(&bridge).is_some_and(|b| b.vlan_filtering);
        let untagged = self.evpn.port_vlans.get(&bridge).and_then(|p| p.vlans.iter().find(|v| v.1)).map(|v| v.0);
        let mut svis = BTreeMap::new();
        let mut own = BTreeSet::new();
        for l in links.values().filter(|_| bridge != 0) {
            let vlan = match l.kind.as_str() {
                _ if !filtering && (l.index == bridge || l.kind == "vlan" && l.parent == bridge) => 0,
                _ if l.index == bridge => match untagged {
                    Some(v) => v,
                    None => continue,
                },
                "vlan" if l.parent == bridge => l.vlan,
                _ => continue,
            };
            svis.insert(l.index, vlan);
        }
        for l in links.values().filter(|l| l.usable()) {
            let vlan = svis.get(&l.index).or_else(|| svis.get(&l.parent).filter(|_| l.kind == "macvlan"));
            if let (Some(v), Ok(mac)) = (vlan, Mac::try_from(&l.mac[..])) {
                own.insert((*v, mac));
            }
        }
        // Hosts answer to one router, although the other one has asked.
        let mut want = BTreeSet::new();
        for i in svis.keys() {
            let name = &links[i].name;
            want.extend([format!("net/ipv4/conf/{name}/arp_accept"), format!("net/ipv6/conf/{name}/accept_untracked_na")]);
        }
        let old = std::mem::take(&mut self.mlag.undo.switches);
        for p in old.difference(&want) {
            let _ = sysctl(p, false);
        }
        for p in want {
            if old.contains(&p) || sysctl_is(&p) == Some(false) && sysctl(&p, true).is_ok() {
                self.mlag.undo.switches.insert(p);
            }
        }
        self.mlag.svis = svis;
        // Otherwise frames for these addresses would be flooded, and with an address that both
        // routers have, both would take them.
        let base = Mac::try_from(self.net.links.get(&bridge).map_or(&[][..], |b| &b.mac)).unwrap_or_default();
        let set: BTreeSet<Key> = own.iter().filter(|k| k.1 != base).copied().collect();
        let had = std::mem::replace(&mut self.mlag.own_set, set.clone());
        let known = self.net.links.contains_key(&bridge);
        for (on, k) in had.difference(&set).map(|k| (false, *k)).chain(set.difference(&had).map(|k| (true, *k))).filter(|_| known) {
            self.mlag_send(on, |m, seq| nl::put_own_fdb(m, seq, on, bridge, k.1, k.0));
        }
        let had = std::mem::replace(&mut self.mlag.own, own.clone());
        for k in had.symmetric_difference(&own) {
            if own.contains(k) {
                self.mlag.news.push(MlagNews::Host { vlan: k.0, mac: k.1, at: Some((MlagPlace::Router, 0)), failed: false });
            } else {
                self.mlag_tell_gone(*k, false);
            }
            self.mlag_sync(*k);
        }
    }

    fn mlag_ports(&mut self, bridge: u32, peer: u32) {
        if self.net.links.get(&peer).is_some_and(|l| l.learning) {
            let (name, suppress) = (self.net.name(peer), self.net.links[&peer].suppress);
            if self.mlag_attempt(format!("turn off learning on {name}"), |c| net::set_port_learning(c, peer, false, suppress)) {
                self.mlag.undo.learning = Some(peer);
                // The kernel only tells about this in the terms of bridges.
                self.net.links.entry(peer).and_modify(|l| l.learning = false);
            }
        }
        // Each router hears only some of the reports of a host.
        if self.net.links.get(&bridge).is_some_and(|l| l.snooping) {
            let name = self.net.name(bridge);
            if self.mlag_attempt(format!("turn off multicast snooping on {name}"), |c| net::set_snooping(c, bridge, false)) {
                self.mlag.undo.snooping = Some(bridge);
            }
        }
    }

    fn mlag_tell_ports(&mut self, s: &MlagSetup, bridge: u32) {
        let m = &self.mlag;
        let vlans = |i: u32| {
            let mut v: Vec<(u16, u16)> = vec![];
            let mut all: Vec<u16> = self.evpn.port_vlans.get(&i).map_or(vec![], |p| p.vlans.iter().map(|v| v.0).collect());
            all.sort_unstable();
            for n in all {
                match v.last_mut() {
                    Some(l) if l.1 + 1 >= n => l.1 = n,
                    _ => v.push((n, n)),
                }
            }
            v
        };
        let filtering = self.net.links.get(&bridge).is_some_and(|b| b.vlan_filtering);
        let port = |name: &str| {
            let l = self.net.by_name(name)?;
            let bond = (l.kind == "bond").then(|| {
                let b = m.lacp.get(&l.index).copied().unwrap_or_default();
                let enabled = self.net.links.values().any(|x| x.master == l.index && x.up());
                MlagLacp { lacp: b.lacp, system: b.system, partner: b.partner, enabled }
            });
            let segment = self.conf.ifs.get(name).is_some_and(|c| c.esi().is_some());
            let bridged = bridge != 0 && l.master == bridge;
            Some(MlagPort { name: l.name.clone(), ifindex: l.index, up: l.usable() && !m.waiting.contains_key(&l.index), bridged, mtu: l.mtu, vlans: if bridged && filtering { vlans(l.index) } else { vec![] }, segment, bond })
        };
        let bridge = self.net.links.get(&bridge).map(|b| {
            let ports: Vec<&Link> = self.net.links.values().filter(|l| l.master == b.index && l.vxlan.is_some()).collect();
            let vnis = self.evpn.vnis_of(b.index);
            let own = |l: &Link| {
                let now = l.vxlan?.local?;
                let a = if s.anycast == Some(now) { *m.undo.tunnels.get(&l.name)? } else { now };
                Some((l.name.clone(), a))
            };
            MlagBridge { name: b.name.clone(), filtering, vnis, tunnels: ports.into_iter().filter_map(own).collect() }
        });
        let new = MlagPorts { age: 0, bridge, peer_link: port(&s.peer_link), bonds: s.bonds.iter().filter_map(|b| port(&b.name)).collect() };
        if self.mlag.told.as_ref() != Some(&new) {
            self.mlag_event(self.ports_event(&new));
            self.mlag.told = Some(new);
        }
    }

    // ---- filter ----

    fn mlag_filter(&mut self, s: &MlagSetup) {
        let quoted = |names: Vec<&String>| names.iter().filter(|n| !n.contains('"')).map(|n| format!("\"{n}\"")).collect::<Vec<_>>().join(", ");
        let bridge = self.mlag.bridge;
        let there: Vec<&MlagBond> = s.bonds.iter().filter(|b| self.net.by_name(&b.name).is_some()).collect();
        let tunnels = self.net.links.values().filter(|l| l.master == bridge && bridge != 0 && l.vxlan.is_some()).map(|l| &l.name);
        let closed = quoted(there.iter().filter(|b| b.shared).map(|b| &b.name).chain(tunnels).collect());
        let quiet = quoted(there.iter().filter(|b| b.quiet).map(|b| &b.name).collect());
        let mut t = String::new();
        if !closed.is_empty() || !quiet.is_empty() {
            let _ = write!(t, "table {TABLE} {{\n chain out {{\n  type filter hook forward priority 0;\n");
            if !closed.is_empty() {
                let _ = writeln!(t, "  iifname \"{}\" oifname {{ {closed} }} drop", s.peer_link);
            }
            let rule = format!("oifname {{ {quiet} }} ether daddr & 01:00:00:00:00:00 == 01:00:00:00:00:00 drop\n");
            if quiet.is_empty() {
                t += " }\n}\n";
            } else {
                // What the other router sends has not gone out there.
                let _ = write!(t, "  iifname != \"{}\" {rule} }}\n chain own {{\n  type filter hook output priority 0;\n  {rule} }}\n}}\n", s.peer_link);
            }
        }
        self.mlag.want = t.clone();
        self.mlag.filters.set(t);
        self.mlag_applied();
    }

    /// `nft` has done its work.
    /// The kernel, or we ourselves, do not know yet what has become of the last filter.
    pub(super) fn mlag_filters_pending(&self) -> bool {
        let f = &self.mlag.filters;
        f.pending() || f.is_asked() && self.mlag.written.as_ref().is_none_or(|w| w.0 != f.last())
    }

    pub(super) fn mlag_filtered(&mut self, text: String, error: Option<String>) {
        self.mlag.written = Some((text, error));
        self.mlag_applied();
        // Bonds may have waited for it.
        self.net_dirty = true;
    }

    fn mlag_applied(&mut self) {
        let m = &mut self.mlag;
        let Some(g) = m.setup.as_ref().map(|s| s.generation).filter(|g| *g != m.applied) else { return };
        let Some((_, error)) = m.written.clone().filter(|w| w.0 == m.want) else { return };
        m.applied = g;
        // Hosts first: with this, all have been told.
        self.mlag_flush();
        self.mlag_event(RibEvent::MlagApplied { generation: g, error });
    }

    // ---- the end ----

    /// Take all entries for the other router's hosts away, and forget all hosts.
    fn mlag_leave_bridge(&mut self) {
        let all: Vec<Key> = self.mlag.theirs.keys().copied().collect();
        // Those who are told about hosts start anew.
        let heard: Vec<Key> = std::mem::take(&mut self.mlag.heard).into_keys().chain(std::mem::take(&mut self.mlag.leaving).into_keys()).collect();
        heard.into_iter().for_each(|k| self.mlag_tell_gone(k, false));
        let theirs = std::mem::take(&mut self.mlag.theirs);
        all.into_iter().for_each(|k| self.mlag_sync(k));
        self.mlag.theirs = theirs;
        self.mlag.mute.clear();
        self.mlag.neigh.clear();
        self.mlag.sought.clear();
        let bridge = self.mlag.bridge;
        for k in std::mem::take(&mut self.mlag.own_set) {
            if self.net.links.contains_key(&bridge) {
                self.mlag_send(false, |m, seq| nl::put_own_fdb(m, seq, false, bridge, k.1, k.0));
            }
        }
        for k in std::mem::take(&mut self.mlag.own) {
            self.mlag_tell_gone(k, false);
        }
        if let Some(i) = self.mlag.undo.learning.take() {
            if let Some(l) = self.net.links.get(&i).filter(|l| l.master == bridge) {
                let _ = net::set_port_learning(&mut self.ctl, i, true, l.suppress);
            }
        }
        if let Some(i) = self.mlag.undo.snooping.take().filter(|i| self.net.links.contains_key(i)) {
            let _ = net::set_snooping(&mut self.ctl, i, true);
        }
    }

    fn mlag_undo(&mut self, release: bool) {
        if self.mlag.setup.is_none() {
            return;
        }
        if !release {
            // As last asked for.
            let held: Vec<&str> = self.mlag.setup.iter().flat_map(|s| &s.bonds).filter(|b| b.hold).map(|b| &b.name[..]).collect();
            self.mlag.hold = held.iter().filter_map(|n| self.net.by_name(n)).map(|l| l.index).collect();
        }
        let gone = MlagSetup::default();
        let bridge = self.mlag.bridge;
        self.mlag_tunnels(&gone, bridge);
        self.mlag_svis(0);
        self.mlag_leave_bridge();
        let bonds: Vec<u32> = self.mlag.undo.lacp.keys().copied().collect();
        bonds.into_iter().for_each(|i| self.mlag_restore_bond(i));
        self.mlag.filters.set(String::new());
        let m = &mut self.mlag;
        m.theirs.clear();
        m.bonds.clear();
        m.common.clear();
        m.ready.clear();
        m.waiting.clear();
        m.stale.clear();
        m.look_at = None;
        m.lacp.clear();
        (m.bridge, m.peer, m.poll_at, m.told, m.applied) = (0, 0, None, None, 0);
        m.want.clear();
        if release {
            m.hold.clear();
        }
        self.sync_held_bonds();
        self.net_dirty = true;
    }

    /// This process ends for good.
    pub(super) fn mlag_stop(&mut self) {
        self.mlag.last = true;
        self.mlag_undo(false);
        self.mlag.filters.stop();
    }

    // ---- bonds that are held down ----

    /// The other end only notices if the members of a bond are down. Follow the members of all
    /// bonds that anybody wants to be down.
    pub(super) fn sync_held_bonds(&mut self) {
        let links = &self.net.links;
        let want: BTreeSet<u32> = links.values().filter(|l| links.get(&l.master).is_some_and(|b| b.kind == "bond" && (self.mlag.hold.contains(&b.index) || self.own.protodown.get(&b.index).is_some()))).map(|l| l.index).collect();
        let old = std::mem::replace(&mut self.held_members, want.clone());
        for i in old.difference(&want) {
            self.hold_down(*i, false);
        }
        for i in want.difference(&old) {
            // One that somebody else has shut down is not ours to bring up again. At first it
            // may have been a previous process.
            let l = &self.net.links[i];
            if l.up() || !self.mlag.served.contains(&l.master) {
                self.hold_down(*i, true);
            }
        }
    }
}
