//! The protocol without input and output: what to send and to change in the system is
//! put in [`Engine::out`].
//!
//! A *peer* is another router as seen from one tunnel interface, named by its NBMA
//! address (the one outside of the tunnel). The *cache* knows at which peer an address
//! inside the tunnel is. A *shortcut* is a route to a prefix behind another client,
//! past the hub.

use crate::config::{Config, Family, Mtu};
use crate::packet::{bits, cies, code, error, ext, flag, ip_addresses, Cie, Kind as Pk, Packet, IPV4, IPV6};
use crate::routes::{Route, Routes};
use module_api::debug;
use proto_rt::{putln, Ifaces, Rng, Timers};
use module_api::handover::{bytes, maybe_time};
use rib_api::{InterfaceInfo, Prefix, Proto, RedistributedRoute, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::net::{IpAddr, Ipv4Addr};
use std::time::{Duration, Instant};

const fn s(n: u64) -> Duration {
    Duration::from_secs(n)
}
const SOON: Duration = Duration::from_millis(10);
/// After IPsec is up: time for the other side, too.
const SETTLE: Duration = Duration::from_millis(50);
/// For somebody to say whether a binding is all right.
const AUTHORIZE: Duration = s(10);
const AUTHORIZE_ONLINE: Duration = s(60);
/// How long an unanswered shortcut stays.
const PURGE: u64 = 30;
const SOFT_PURGE: Duration = s(3);

/// Interface and address inside the tunnel.
pub type Key = (u32, IpAddr);
/// Interface and address outside.
type PeerKey = (u32, IpAddr);

/// In the order of preference: a better kind is not replaced by a worse one.
/// The names are a format: see `handover.rs`. The same holds for `Binding`, `Vc` and `To`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Kind {
    #[default]
    Invalid,
    Incomplete,
    Negative,
    Dynamic,
    Nhs,
    Static,
    Local,
}

impl Kind {
    pub fn name(self) -> &'static str {
        match self {
            Kind::Invalid => "invalid",
            Kind::Incomplete => "incomplete",
            Kind::Negative => "negative",
            Kind::Dynamic => "dynamic",
            Kind::Nhs => "nhs",
            Kind::Static => "static",
            Kind::Local => "local",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Binding {
    pub kind: Kind,
    pub peer: Option<IpAddr>,
    /// 0: not limited.
    pub mtu: u16,
    /// The address from outside of its NAT.
    pub nat: Option<IpAddr>,
    /// What it thinks its address is.
    pub claimed: Option<IpAddr>,
    #[serde(with = "maybe_time")]
    pub expires: Option<Instant>,
}

#[derive(Default, Debug)]
pub struct Entry {
    /// Configured.
    pub map: bool,
    /// There is traffic.
    pub used: bool,
    /// Its peer can be reached, and the system knows about it.
    pub up: bool,
    pub cur: Binding,
    pub new: Option<Binding>,
    pub(crate) event: Option<u32>,
    pub(crate) shortcuts: BTreeSet<Prefix>,
}

#[derive(Default, Debug)]
pub struct Peer {
    pub online: bool,
    /// We have asked for IPsec.
    pub(crate) requested: bool,
    pub(crate) fallback: bool,
    pub(crate) prio: bool,
    pub(crate) cur: BTreeSet<IpAddr>,
    pub(crate) new: BTreeSet<IpAddr>,
    pub(crate) regs: BTreeSet<u32>,
}

/// An IPsec connection between two addresses.
#[derive(Clone, Default, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct Vc {
    pub sas: BTreeSet<u32>,
    pub ike: u32,
    pub id: String,
    #[serde(with = "bytes")]
    pub cert: Vec<u8>,
    #[serde(with = "bytes")]
    pub local_cert: Vec<u8>,
}

#[derive(Debug, Default)]
pub struct Registration {
    /// The server's address, once it has answered.
    pub proto: Option<IpAddr>,
    /// Seconds.
    pub(crate) timeout: u64,
    pub(crate) request: Option<u32>,
}

#[derive(Debug)]
pub struct Server {
    pub(crate) id: u32,
    pub proto: Option<IpAddr>,
    pub name: String,
    /// We are one of its addresses.
    pub(crate) hub: bool,
    pub regs: BTreeMap<IpAddr, Registration>,
}

#[derive(Debug, Default)]
pub struct Side {
    pub conf: Family,
    pub on: bool,
    pub addr: Option<IpAddr>,
    pub(crate) mtu: u16,
    pub servers: Vec<Server>,
}

#[derive(Debug, Default)]
pub struct Iface {
    pub name: String,
    pub nbma: Option<IpAddr>,
    /// Our address as the server sees it, if that is another one.
    pub nat: Option<IpAddr>,
    pub(crate) enabled: bool,
    pub(crate) protection: Option<(String, Option<String>)>,
    pub(crate) auth: Option<Vec<u8>>,
    pub side: [Side; 2],
}

#[derive(Debug, Default)]
pub struct Shortcut {
    /// What has been asked for.
    pub(crate) addr: Option<IpAddr>,
    pub kind: Kind,
    pub cache: Option<Key>,
    pub(crate) hold: u64,
    pub(crate) retry: u64,
    pub(crate) expiring: bool,
    pub(crate) request: Option<u32>,
}

/// Parameters of a GRE interface.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Gre {
    /// The interface that it is bound to. 0: none.
    pub link: u32,
    pub local: Option<Ipv4Addr>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum To {
    Interface { ifindex: u32, mtu: u16 },
    Via { gateway: IpAddr, ifindex: u32 },
    Reject,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Out {
    /// `ethertype` other than NHRP for multicast packets.
    Send { ifindex: u32, to: IpAddr, ethertype: u16, data: Vec<u8> },
    Neighbor { ifindex: u32, addr: IpAddr, nbma: Option<IpAddr> },
    /// Say with `idle` how long it has not been used.
    Usage(Key),
    Route { prefix: Prefix, to: Option<To> },
    Resolve { ifindex: u32, id: u32, name: String },
    /// NHRP is on for IPv4 or IPv6.
    Prepare { ifindex: u32, name: String, v6: bool },
    /// Bind the tunnel to another interface.
    Link { ifindex: u32, link: u32 },
    Initiate { profile: String, local: IpAddr, remote: IpAddr, prio: bool },
    Terminate { profile: String },
    TerminateIke(u32),
    Event(String),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum T {
    Resolve(u32, u32),
    Register(u32, u32, IpAddr),
    Unanswered(u32, u32, IpAddr),
    Expire(Key),
    Authorize(Key),
    Up(PeerKey),
    Initiate(PeerKey),
    NoIpsec(PeerKey),
    Expiring(Prefix),
    Purge(Prefix),
    Retry(Prefix),
}

/// Where an address is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Place {
    Nowhere,
    Here,
    Peer(PeerKey),
    /// Behind us, or in another NHRP network.
    Outside,
}

#[derive(Clone, Copy, Debug)]
pub(crate) enum Request {
    Register(u32, u32, IpAddr),
    Shortcut(Prefix),
}

/// A child SA as strongSwan describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Sa {
    pub local: Option<IpAddr>,
    pub remote: Option<IpAddr>,
    pub id: String,
    pub cert: Vec<u8>,
    pub local_cert: Vec<u8>,
    pub ike: u32,
    pub child: u32,
}

#[derive(Default)]
pub struct Engine {
    pub out: Vec<Out>,
    pub ifs: BTreeMap<u32, Iface>,
    pub cache: BTreeMap<Key, Entry>,
    pub peers: BTreeMap<PeerKey, Peer>,
    pub vcs: BTreeMap<(IpAddr, IpAddr), Vc>,
    pub(crate) sas: HashMap<u32, (IpAddr, IpAddr)>,
    pub shortcuts: BTreeMap<Prefix, Shortcut>,
    pub(crate) routes: Routes,
    /// Addresses with a cache entry that is up.
    pub(crate) hosts: HashMap<IpAddr, u32>,
    pub(crate) installed: BTreeMap<Prefix, To>,
    pub(crate) timers: Timers<T>,
    pub(crate) requests: HashMap<u32, Request>,
    pub(crate) events: HashMap<u32, Key>,
    pub(crate) last: u32,
    rng: Option<Rng>,
    pub(crate) linked: BTreeMap<u32, u32>,
    /// Ask before new bindings are used.
    pub ask: bool,
    pub debug: BTreeSet<String>,
}

fn side(a: IpAddr) -> usize {
    a.is_ipv6() as usize
}

/// The address to speak from: a host address if possible.
fn own_address(i: &InterfaceInfo, v6: bool, nhrp: bool) -> Option<IpAddr> {
    let a = i.addrs.iter().filter(|a| a.addr.is_ipv6() == v6 && (!v6 || !nhrp || a.len == 128));
    // The first of equals.
    a.min_by_key(|a| a.len).map(|a| a.addr)
}

impl Engine {
    pub fn seed(&mut self, n: u64) {
        self.rng = Some(Rng::new(n));
    }
    fn number(&mut self) -> u32 {
        self.last = self.last.wrapping_add(1).max(1);
        self.last
    }
    fn trace(&self, what: &str, f: impl FnOnce() -> String) {
        if self.debug.contains(what) {
            debug!("{}", f());
        }
    }
    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }
    pub fn expires(&self, k: &Key) -> bool {
        self.timers.get(&T::Expire(*k)).is_some()
    }
    pub fn authorizing(&self, k: &Key) -> bool {
        self.timers.get(&T::Authorize(*k)).is_some()
    }

    // ---- configuration and interfaces ----

    pub fn refresh(&mut self, conf: &Config, ifaces: &Ifaces, gre: &BTreeMap<u32, Gre>, now: Instant) {
        let mut there = BTreeSet::new();
        for (name, (_, c)) in &conf.ifs {
            let Some(i) = ifaces.by_name(name).filter(|i| i.vrf == VrfId::DEFAULT) else { continue };
            there.insert(i.ifindex);
            let g = gre.get(&i.ifindex).copied();
            let below = match &c.source {
                Some(s) => ifaces.by_name(s),
                None => g.and_then(|g| ifaces.get(g.link)),
            };
            if let (Some(g), Some(_), Some(b)) = (g, &c.source, below) {
                if g.link != b.ifindex && self.linked.insert(i.ifindex, b.ifindex) != Some(b.ifindex) {
                    self.out.push(Out::Link { ifindex: i.ifindex, link: b.ifindex });
                }
            }
            let nbma = g.and_then(|g| g.local.map(IpAddr::V4).or_else(|| own_address(below?, false, false)));
            self.interface(i, c, nbma, below.map_or(0, |b| b.mtu), now);
        }
        let gone: Vec<u32> = self.ifs.keys().filter(|i| !there.contains(i)).copied().collect();
        for ix in gone {
            self.leave(ix, now);
        }
    }

    fn interface(&mut self, i: &InterfaceInfo, c: &crate::config::Interface, nbma: Option<IpAddr>, mtu: u32, now: Instant) {
        let ix = i.ifindex;
        let f = self.ifs.entry(ix).or_default();
        f.name.clone_from(&i.name);
        f.auth = c.token();
        let mut moved = f.nbma != nbma;
        let mut again = false;
        f.nbma = nbma;
        if moved {
            f.nat = None;
        }
        if f.protection != c.protection {
            if let Some((a, b)) = std::mem::replace(&mut f.protection, c.protection.clone()) {
                self.out.extend([Some(a), b].into_iter().flatten().map(|profile| Out::Terminate { profile }));
            }
            moved = true;
        }
        let (mut locals, mut old_locals, mut gone) = (vec![], vec![], vec![]);
        for v in [false, true] {
            let (d, c) = (&mut f.side[v as usize], &c.family[v as usize]);
            let on = nbma.is_some() && i.oper_up && c.network != 0;
            let addr = if on { own_address(i, v, true) } else { None };
            if on && !d.on {
                self.out.push(Out::Prepare { ifindex: ix, name: i.name.clone(), v6: v });
            }
            if addr != d.addr {
                old_locals.extend(d.addr);
                moved = true;
            }
            let m = match c.mtu {
                Mtu::Value(n) if n < 1500 => n,
                Mtu::Interface if mtu < 1500 => mtu as u16,
                _ => 0,
            };
            again |= m != d.mtu;
            old_locals.extend(d.conf.maps.iter().filter(|(a, n)| !on || c.maps.get(a) != Some(n)).map(|(a, _)| *a));
            (d.on, d.addr, d.mtu, d.conf) = (on, addr, m, c.clone());
            if on {
                locals.extend(addr.map(|a| (a, None, false)));
                locals.extend(c.maps.iter().map(|(a, n)| (*a, *n, true)));
            }
            d.servers.retain(|s| {
                let keep = c.servers.iter().any(|x| x.proto == s.proto && x.nbma == s.name);
                if !keep {
                    gone.extend(s.regs.iter().map(|(n, r)| (s.id, *n, r.request)));
                    self.timers.cancel(&T::Resolve(ix, s.id));
                }
                keep
            });
            for x in &c.servers {
                if !d.servers.iter().any(|s| s.proto == x.proto && s.name == x.nbma) {
                    self.last = self.last.wrapping_add(1).max(1);
                    d.servers.push(Server { id: self.last, proto: x.proto, name: x.nbma.clone(), hub: false, regs: BTreeMap::new() });
                    self.out.push(Out::Resolve { ifindex: ix, id: self.last, name: x.nbma.clone() });
                }
            }
        }
        f.enabled = f.side.iter().any(|d| d.on);
        for (id, n, request) in gone {
            request.map(|r| self.requests.remove(&r));
            self.unregister(ix, id, n);
        }
        old_locals.into_iter().for_each(|a| self.forget(&(ix, a), now));
        if moved {
            // What was learned is about our old address.
            let all: Vec<Key> = self.of_interface(ix).filter(|k| matches!(self.cache[k].cur.kind, Kind::Dynamic | Kind::Nhs) || self.cache[k].new.is_some()).collect();
            all.iter().for_each(|k| self.forget(k, now));
        }
        for (a, n, map) in locals {
            let e = self.cache.entry((ix, a)).or_default();
            e.map |= map;
            let b = Binding { kind: if n.is_some() { Kind::Static } else { Kind::Local }, peer: n, ..Default::default() };
            if e.cur != b {
                self.bind((ix, a), b, 0, now);
            }
        }
        let peers: Vec<PeerKey> = self.peers.range((ix, IpAddr::V4(Ipv4Addr::UNSPECIFIED))..).take_while(|p| p.0 .0 == ix).map(|p| *p.0).collect();
        for p in peers {
            self.check_peer(p, now);
            if moved || again {
                self.register_soon(p, now);
            }
        }
    }

    fn of_interface(&self, ix: u32) -> impl Iterator<Item = Key> + '_ {
        self.cache.range((ix, IpAddr::V4(Ipv4Addr::UNSPECIFIED))..).map(|e| *e.0).take_while(move |k| k.0 == ix)
    }

    /// The interface is gone, or not configured any more.
    fn leave(&mut self, ix: u32, now: Instant) {
        if let Some(f) = self.ifs.get_mut(&ix) {
            f.enabled = false;
            if let Some((a, b)) = f.protection.take() {
                self.out.extend([Some(a), b].into_iter().flatten().map(|profile| Out::Terminate { profile }));
            }
            f.side.iter().flat_map(|d| &d.servers).for_each(|x| self.timers.cancel(&T::Resolve(ix, x.id)));
            let regs: Vec<_> = f.side.iter().flat_map(|d| &d.servers).flat_map(|s| s.regs.keys().map(|n| (s.id, *n))).collect();
            regs.into_iter().for_each(|(id, n)| self.unregister(ix, id, n));
        }
        let all: Vec<Key> = self.of_interface(ix).collect();
        all.iter().for_each(|k| self.forget(k, now));
        self.ifs.remove(&ix);
        self.linked.remove(&ix);
    }

    // ---- peers and IPsec ----

    /// Can packets go there?
    fn reachable(&self, p: PeerKey) -> bool {
        let Some(f) = self.ifs.get(&p.0) else { return false };
        let vc = || Some(!self.vcs.get(&(f.nbma?, p.1))?.sas.is_empty());
        f.enabled && (f.protection.is_none() || vc() == Some(true))
    }
    fn online(&self, p: PeerKey) -> bool {
        self.peers.get(&p).map_or_else(|| self.reachable(p), |x| x.online)
    }

    fn peer(&mut self, p: PeerKey) -> &mut Peer {
        let online = self.reachable(p);
        self.peers.entry(p).or_insert_with(|| Peer { online, ..Default::default() })
    }

    fn drop_unused(&mut self, p: PeerKey) {
        if self.peers.get(&p).is_some_and(|x| x.cur.is_empty() && x.new.is_empty() && x.regs.is_empty()) {
            self.peers.remove(&p);
            [T::Up(p), T::Initiate(p), T::NoIpsec(p)].iter().for_each(|t| self.timers.cancel(t));
        }
    }

    /// Its interface or IPsec may have changed.
    fn check_peer(&mut self, p: PeerKey, now: Instant) {
        let want = self.reachable(p);
        let Some(x) = self.peers.get_mut(&p) else { return };
        if !want || x.online {
            self.timers.cancel(&T::Up(p));
        }
        if x.online == want {
            return;
        }
        [T::Initiate(p), T::NoIpsec(p)].iter().for_each(|t| self.timers.cancel(t));
        if want {
            return self.timers.set_if_idle(T::Up(p), now + SETTLE);
        }
        (x.online, x.requested, x.fallback) = (false, false, false);
        for a in x.new.clone() {
            self.refuse(&(p.0, a), now);
        }
        let cur: Vec<IpAddr> = self.peers.get(&p).map_or(vec![], |x| x.cur.iter().copied().collect());
        for a in cur {
            let k = (p.0, a);
            if self.cache[&k].cur.kind == Kind::Static {
                self.update(&k, now);
            } else {
                self.forget(&k, now);
            }
        }
        self.register_soon(p, now);
    }

    fn peer_up(&mut self, p: PeerKey, now: Instant) {
        if !self.reachable(p) {
            return;
        }
        let Some(x) = self.peers.get_mut(&p) else { return };
        x.online = true;
        for a in x.cur.clone() {
            self.update(&(p.0, a), now);
        }
        let new: Vec<IpAddr> = self.peers.get(&p).map_or(vec![], |x| x.new.iter().copied().collect());
        for a in new {
            self.authorize(&(p.0, a), now);
        }
        self.register_soon(p, now);
    }

    /// Is it online? If not, ask for IPsec.
    fn establish(&mut self, p: PeerKey, prio: bool, now: Instant) -> bool {
        let x = self.peer(p);
        if x.online {
            return true;
        }
        if x.requested || self.timers.get(&T::Up(p)).is_some() {
            return false;
        }
        if !self.ifs.get(&p.0).is_some_and(|f| f.enabled && f.protection.is_some()) {
            return false;
        }
        let x = self.peer(p);
        (x.requested, x.prio) = (true, prio);
        if prio {
            self.initiate(p, now);
        } else {
            // Not all at once after a failure.
            let ms = self.rng.get_or_insert_with(Rng::from_system).range(0, 999);
            self.timers.set(T::Initiate(p), now + Duration::from_millis(ms));
        }
        false
    }

    fn initiate(&mut self, p: PeerKey, now: Instant) {
        let (Some(f), Some(x)) = (self.ifs.get(&p.0), self.peers.get(&p)) else { return };
        let (Some((profile, fallback)), Some(local)) = (&f.protection, f.nbma) else { return };
        let wait = if fallback.is_some() && !x.prio { 15 } else { 30 };
        self.out.push(Out::Initiate { profile: profile.clone(), local, remote: p.1, prio: x.prio });
        self.timers.set(T::NoIpsec(p), now + s(wait));
    }

    fn no_ipsec(&mut self, p: PeerKey, now: Instant) {
        let (Some(f), Some(x)) = (self.ifs.get(&p.0), self.peers.get_mut(&p)) else { return };
        if x.online {
            return;
        }
        match (&f.protection, f.nbma) {
            (Some((_, Some(fallback))), Some(local)) if !x.prio && !x.fallback => {
                x.fallback = true;
                self.out.push(Out::Initiate { profile: fallback.clone(), local, remote: p.1, prio: false });
                self.timers.set(T::NoIpsec(p), now + s(30));
            }
            _ => (x.requested, x.fallback) = (false, false),
        }
    }

    /// A child SA is there.
    pub fn sa_up(&mut self, sa: Sa, now: Instant) {
        let (Some(l), Some(r)) = (sa.local, sa.remote) else { return };
        let vc = self.vcs.entry((l, r)).or_default();
        (vc.id, vc.cert, vc.local_cert, vc.ike) = (sa.id, sa.cert, sa.local_cert, sa.ike);
        if self.sas.get(&sa.child) == Some(&(l, r)) {
            return;
        }
        vc.sas.insert(sa.child);
        self.check_vc((l, r), now);
        if let Some(old) = self.sas.insert(sa.child, (l, r)) {
            // The other side has another address now. If we have learned something at the
            // old one, the other side has to register again, so start afresh.
            self.trace("common", || format!("IPsec NBMA change of {} to {r}", old.1));
            let learned = self.peers_at(old).any(|p| self.peers[&p].cur.iter().any(|a| self.cache[&(p.0, *a)].cur.kind == Kind::Dynamic));
            if learned {
                self.out.push(Out::TerminateIke(sa.ike));
            }
            self.sa_gone(sa.child, old, now);
        }
    }

    pub fn sa_down(&mut self, child: u32, now: Instant) {
        if let Some(vc) = self.sas.remove(&child) {
            self.sa_gone(child, vc, now);
        }
    }

    /// The connection to strongSwan is lost, so we know nothing.
    pub fn sas_lost(&mut self, now: Instant) {
        let all: Vec<u32> = self.sas.keys().copied().collect();
        all.into_iter().for_each(|c| self.sa_down(c, now));
    }

    fn sa_gone(&mut self, child: u32, at: (IpAddr, IpAddr), now: Instant) {
        if let Some(vc) = self.vcs.get_mut(&at) {
            vc.sas.remove(&child);
            if vc.sas.is_empty() {
                self.vcs.remove(&at);
            }
        }
        self.check_vc(at, now);
    }

    fn peers_at(&self, (l, r): (IpAddr, IpAddr)) -> impl Iterator<Item = PeerKey> + '_ {
        self.ifs.iter().filter(move |f| f.1.nbma == Some(l)).map(move |f| (*f.0, r)).filter(|p| self.peers.contains_key(p))
    }
    fn check_vc(&mut self, at: (IpAddr, IpAddr), now: Instant) {
        let v: Vec<PeerKey> = self.peers_at(at).collect();
        v.into_iter().for_each(|p| self.check_peer(p, now));
    }

    fn send(&mut self, p: PeerKey, packet: &Packet, auth: bool) {
        self.trace("common", || format!("Send {:?} {} -> {}", packet.kind, packet.src, packet.dst));
        if !self.online(p) {
            return;
        }
        let token = self.ifs.get(&p.0).and_then(|f| f.auth.as_deref()).filter(|_| auth);
        let data = packet.encode(token);
        self.out.push(Out::Send { ifindex: p.0, to: p.1, ethertype: crate::packet::ETHERTYPE, data });
    }

    // ---- cache ----

    /// Learn, or hear again, where an address is. False if we know better.
    fn bind(&mut self, k: Key, mut b: Binding, hold: u16, now: Instant) -> bool {
        let e = self.cache.entry(k).or_default();
        if e.cur.kind > b.kind || e.new.is_some_and(|n| n.kind > b.kind) {
            return false;
        }
        b.mtu = match b.mtu {
            _ if k.1.is_ipv6() => 0,
            // OpenNHRP tells the one outside of the tunnel.
            m @ 1421..=1499 => (m & !15) - 80,
            m @ 576..=1420 => m,
            _ => 0,
        };
        b.expires = (hold > 0).then(|| now + s(hold as u64));
        self.reset_new(&k);
        let Some(e) = self.cache.get_mut(&k) else { return false };
        let kind = b.kind;
        if (e.cur.kind, e.cur.peer, e.cur.mtu) == (b.kind, b.peer, b.mtu) {
            let nat = e.cur.nat != b.nat;
            e.cur = Binding { expires: b.expires.or(e.cur.expires), ..b };
            if nat && e.up {
                self.neighbor(&k);
            }
        } else {
            e.new = Some(b);
            if kind >= Kind::Static || e.map {
                self.accept(&k, now);
            } else {
                self.timers.set(T::Authorize(k), now + AUTHORIZE_ONLINE);
                if let Some(p) = b.peer {
                    self.peer((k.0, p)).new.insert(k.1);
                    if self.establish((k.0, p), false, now) {
                        self.authorize(&k, now);
                    }
                }
            }
        }
        self.schedule_expiry(&k);
        true
    }

    fn schedule_expiry(&mut self, k: &Key) {
        match self.cache.get(k).and_then(|e| e.cur.expires) {
            Some(t) => self.timers.set(T::Expire(*k), t),
            None => self.timers.cancel(&T::Expire(*k)),
        }
    }

    fn reset_new(&mut self, k: &Key) {
        self.timers.cancel(&T::Authorize(*k));
        let Some(e) = self.cache.get_mut(k) else { return };
        if let Some(id) = e.event.take() {
            self.events.remove(&id);
        }
        if let Some(p) = e.new.take().and_then(|b| b.peer) {
            let p = (k.0, p);
            if let Some(x) = self.peers.get_mut(&p) {
                x.new.remove(&k.1);
            }
            self.drop_unused(p);
        }
    }

    /// The peer of a new binding is online: may it be used?
    fn authorize(&mut self, k: &Key, now: Instant) {
        if !self.ask {
            return self.accept(k, now);
        }
        let id = self.number();
        let Some(e) = self.cache.get_mut(k) else { return };
        let Some(new) = e.new else { return };
        if let Some(old) = e.event.replace(id) {
            self.events.remove(&old);
        }
        let cur = e.cur.kind;
        self.events.insert(id, *k);
        self.timers.set(T::Authorize(*k), now + AUTHORIZE);
        let Some(f) = self.ifs.get(&k.0) else { return };
        let or = |a: Option<IpAddr>| a.map_or("(unspec)".into(), |a| a.to_string());
        let servers = self.cache.values().filter(|e| e.cur.kind == Kind::Nhs).count();
        let mut o = format!("eventid={id}\nevent=authorize-binding\ntype={}\nold_type={}\nnum_nhs={servers}\n", new.kind.name(), cur.name());
        putln!(o, "interface={}\nlocal_addr={}", f.name, or(f.side[side(k.1)].addr));
        if let (Some(p), Some(l)) = (new.peer, f.nbma) {
            let vc = self.vcs.get(&(l, p));
            let hex = |c: Option<&Vec<u8>>| c.map_or(String::new(), |c| c.iter().map(|b| format!("{b:02x}")).collect::<String>());
            let asked = self.peers.get(&(k.0, p)).is_some_and(|x| x.requested);
            putln!(o, "vc_initiated={}\nlocal_nbma={l}\nlocal_cert={}", if asked { "yes" } else { "no" }, hex(vc.map(|v| &v.local_cert)));
            putln!(o, "remote_addr={}\nremote_nbma={p}\nremote_cert={}", k.1, hex(vc.map(|v| &v.cert)));
        }
        self.out.push(Out::Event(o + "\n"));
    }

    /// The answer to an event.
    pub fn authorized(&mut self, id: u32, yes: bool, now: Instant) {
        let Some(k) = self.events.remove(&id) else { return };
        if yes {
            self.accept(&k, now);
        } else {
            self.refuse(&k, now);
        }
    }

    fn refuse(&mut self, k: &Key, now: Instant) {
        self.reset_new(k);
        if self.cache.get(k).is_some_and(|e| e.cur.kind == Kind::Invalid) {
            self.forget(k, now);
        }
    }

    fn accept(&mut self, k: &Key, now: Instant) {
        let Some(new) = self.cache.get(k).and_then(|e| e.new) else { return };
        if let Some(p) = new.peer {
            self.peer((k.0, p)).cur.insert(k.1);
        }
        self.reset_new(k);
        let Some(e) = self.cache.get_mut(k) else { return };
        let old = std::mem::replace(&mut e.cur, new);
        if let Some(p) = old.peer.filter(|p| Some(*p) != new.peer) {
            self.unlink(k, p);
        }
        self.schedule_expiry(k);
        self.update(k, now);
    }

    fn unlink(&mut self, k: &Key, p: IpAddr) {
        if let Some(x) = self.peers.get_mut(&(k.0, p)) {
            x.cur.remove(&k.1);
        }
        self.drop_unused((k.0, p));
    }

    fn neighbor(&mut self, k: &Key) {
        let nbma = self.cache.get(k).filter(|e| e.up).and_then(|e| e.cur.nat.or(e.cur.peer));
        self.out.push(Out::Neighbor { ifindex: k.0, addr: k.1, nbma });
    }

    /// Make the system know the entry, or not.
    fn update(&mut self, k: &Key, now: Instant) {
        let Some(p) = self.cache.get(k).map(|e| e.cur.peer) else { return };
        let up = p.is_some_and(|p| self.establish((k.0, p), false, now));
        let Some(e) = self.cache.get_mut(k) else { return };
        let was = std::mem::replace(&mut e.up, up);
        if !up && !was {
            return;
        }
        let around = e.shortcuts.clone();
        self.neighbor(k);
        if up {
            self.hosts.insert(k.1, k.0);
        } else if self.hosts.get(&k.1) == Some(&k.0) {
            self.hosts.remove(&k.1);
        }
        self.route(Prefix::host(k.1));
        around.into_iter().for_each(|p| self.route(p));
    }

    pub fn forget(&mut self, k: &Key, now: Instant) {
        if !self.cache.contains_key(k) {
            return;
        }
        self.reset_new(k);
        if let Some(e) = self.cache.get_mut(k) {
            let old = std::mem::take(&mut e.cur);
            (e.map, e.used) = (false, false);
            self.update(k, now);
            if let Some(p) = old.peer {
                self.unlink(k, p);
            }
        }
        self.timers.cancel(&T::Expire(*k));
        if let Some(e) = self.cache.remove(k) {
            e.shortcuts.iter().for_each(|p| self.delete_shortcut(*p));
        }
    }

    /// What the kernel has to say about a neighbor. `asking`: it wants to know whether
    /// the address is still right.
    pub fn neighbor_state(&mut self, k: &Key, asking: bool, reachable: bool, now: Instant) {
        let Some(e) = self.cache.get_mut(k) else { return };
        if asking && e.up {
            e.used = true;
            self.neighbor(k);
        } else {
            e.used = reachable;
        }
        let e = &self.cache[k];
        if e.used {
            for p in e.shortcuts.clone() {
                self.check_use(p, now);
            }
        }
    }

    /// The kernel says where a neighbor is. ARP packets from inside the tunnel, of a peer
    /// that lets its kernel send them, can overwrite what we have said.
    pub fn neighbor_at(&mut self, k: &Key, nbma: IpAddr) {
        let Some(e) = self.cache.get(k).filter(|e| e.up) else { return };
        if e.cur.nat.or(e.cur.peer).is_some_and(|a| a != nbma) {
            self.neighbor(k);
        }
    }

    /// How long the system has not sent anything to a neighbor. It is asked for
    /// because a neighbor is not reachable for some seconds from time to time in spite of
    /// traffic.
    pub fn idle(&mut self, k: &Key, time: Duration, now: Instant) {
        let hold = self.ifs.get(&k.0).map_or(0, |f| f.side[side(k.1)].conf.hold);
        self.neighbor_state(k, false, time <= s(hold as u64) / 3, now);
    }

    // ---- routes ----

    /// Selected routes of the RIB.
    pub fn redistributed(&mut self, routes: &[RedistributedRoute], now: Instant) {
        for (i, r) in routes.iter().enumerate() {
            let next = routes.get(i + 1).filter(|n| n.prefix == r.prefix);
            match &r.route {
                // Ours is in front of it now; it is still what we need to know.
                _ if r.proto == Proto::Nhrp && r.route.is_some() => continue,
                None if next.is_some_and(|n| n.route.is_some()) => continue,
                Some(a) => {
                    let nh = a.group.nexthops().iter().find(|n| !n.blackhole);
                    self.routes.set(r.prefix, Some(nh.map_or((None, 0), |n| (n.gateway, n.ifindex))));
                }
                None => self.routes.set(r.prefix, None),
            }
            self.changed(r.prefix, r.route.is_none(), now);
        }
    }

    fn shortcuts_in(&self, p: Prefix) -> impl Iterator<Item = Prefix> + '_ {
        self.shortcuts.range(p..).map(|x| *x.0).take_while(move |x| p.contains(x.addr())).filter(move |x| x.len() >= p.len())
    }

    /// Shortcuts below a route that has changed may lead to the wrong place.
    fn changed(&mut self, p: Prefix, gone: bool, now: Instant) {
        let v: Vec<Prefix> = self.shortcuts_in(p).collect();
        for x in v {
            let force = gone || self.shortcuts[&x].cache.is_none();
            self.purge(x, force, now);
        }
    }

    fn lookup(&self, a: IpAddr) -> Option<(Prefix, Route)> {
        if let Some(i) = self.hosts.get(&a) {
            return Some((Prefix::host(a), (None, *i)));
        }
        self.routes.lookup(a)
    }

    fn network(&self, ix: u32, a: IpAddr) -> u32 {
        self.ifs.get(&ix).map_or(0, |f| f.side[side(a)].conf.network)
    }

    /// Where is an address, seen from the network of an interface? With the route that
    /// covers it.
    fn place(&self, from: Option<u32>, a: IpAddr) -> (Place, Option<Prefix>) {
        let id = from.map_or(0, |i| self.network(i, a));
        if from.is_some_and(|i| self.cache.get(&(i, a)).is_some_and(|e| e.cur.kind == Kind::Local)) {
            return (Place::Here, None);
        }
        let (mut at, mut ix, mut first) = (a, from.unwrap_or(0), None);
        for _ in 0..4 {
            let Some((p, (via, i))) = self.lookup(at) else { return (Place::Nowhere, first) };
            first = first.or(Some(p));
            if i != 0 {
                ix = i;
                if id != 0 && self.network(i, a) != id {
                    return (Place::Outside, first);
                }
            }
            match via {
                Some(v) if v != at => at = v,
                _ => break,
            }
        }
        match self.cache.get(&(ix, at)).map(|e| e.cur) {
            Some(b) if b.kind == Kind::Local => (Place::Here, first),
            Some(Binding { peer: Some(p), .. }) => (Place::Peer((ix, p)), first),
            _ => (Place::Nowhere, first),
        }
    }

    /// Tell the RIB if our route for a prefix is not as it should be.
    fn route(&mut self, p: Prefix) {
        let host = Prefix::host(p.addr()) == p;
        let of = |k: &Key| {
            let e = self.cache.get(k).filter(|e| e.up)?;
            Some(if Prefix::host(k.1) == p { To::Interface { ifindex: k.0, mtu: e.cur.mtu } } else { To::Via { gateway: k.1, ifindex: k.0 } })
        };
        let s = self.shortcuts.get(&p);
        let direct = || of(&(*self.hosts.get(&p.addr()).filter(|_| host)?, p.addr()));
        let want = s.and_then(|s| if s.kind == Kind::Negative { Some(To::Reject) } else { of(&s.cache?) }).or_else(direct);
        if self.installed.get(&p) == want.as_ref() {
            return;
        }
        self.trace("route", || format!("route {p}: {want:?}"));
        match &want {
            Some(w) => drop(self.installed.insert(p, w.clone())),
            None => drop(self.installed.remove(&p)),
        }
        self.out.push(Out::Route { prefix: p, to: want });
    }

    // ---- shortcuts ----

    fn set_shortcut(&mut self, p: Prefix, kind: Kind, cache: Option<Key>, hold: u64, now: Instant) {
        let Some(x) = self.shortcuts.get_mut(&p) else { return };
        x.kind = kind;
        let old = std::mem::replace(&mut x.cache, cache);
        (x.expiring, x.hold) = (false, hold);
        self.timers.cancel(&T::Purge(p));
        self.timers.set(T::Expiring(p), now + s(hold) * 2 / 3);
        if old != cache {
            if let Some(e) = old.and_then(|k| self.cache.get_mut(&k)) {
                e.shortcuts.remove(&p);
            }
            if let Some(e) = cache.and_then(|k| self.cache.get_mut(&k)) {
                e.shortcuts.insert(p);
            }
        }
        self.route(p);
    }

    fn delete_shortcut(&mut self, p: Prefix) {
        let Some(x) = self.shortcuts.remove(&p) else { return };
        self.trace("route", || format!("Shortcut {p} purged"));
        [T::Expiring(p), T::Purge(p), T::Retry(p)].iter().for_each(|t| self.timers.cancel(t));
        if let Some(id) = x.request {
            self.requests.remove(&id);
        }
        if let Some(e) = x.cache.and_then(|k| self.cache.get_mut(&k)) {
            e.shortcuts.remove(&p);
        }
        self.route(p);
    }

    /// Ask for a shorter way to an address.
    pub fn initiate_shortcut(&mut self, a: IpAddr, now: Instant) {
        let p = Prefix::host(a);
        let x = self.shortcuts.entry(p).or_default();
        if x.kind == Kind::Incomplete {
            return;
        }
        x.addr = Some(a);
        self.timers.cancel(&T::Expiring(p));
        self.timers.set(T::Purge(p), now + s(PURGE));
        self.ask_way(p, false, now);
    }

    fn check_use(&mut self, p: Prefix, now: Instant) {
        let Some(x) = self.shortcuts.get(&p) else { return };
        if x.expiring && x.request.is_none() && x.cache.and_then(|k| self.cache.get(&k)).is_some_and(|e| e.used) {
            self.ask_way(p, false, now);
        }
    }

    pub fn purge(&mut self, p: Prefix, force: bool, now: Instant) {
        let Some(x) = self.shortcuts.get_mut(&p) else { return };
        [T::Expiring(p), T::Retry(p)].iter().for_each(|t| self.timers.cancel(t));
        if let Some(id) = x.request.take() {
            self.requests.remove(&id);
        }
        if force {
            return self.delete_shortcut(p);
        }
        // Most changes do not lead to another end, so ask again, and until there is an
        // answer keep what we have for a moment rather than send traffic back and forth.
        x.expiring = true;
        self.timers.set(T::Purge(p), now + SOFT_PURGE);
        self.timers.set(T::Expiring(p), now + SOFT_PURGE / 4);
        self.check_use(p, now);
    }

    fn ask_way(&mut self, p: Prefix, again: bool, now: Instant) {
        let Some(a) = self.shortcuts.get(&p).and_then(|x| x.addr) else { return };
        let (Place::Peer(to), _) = self.place(None, a) else { return };
        let id = match self.shortcuts[&p].request {
            Some(id) if again => id,
            old => {
                old.map(|id| self.requests.remove(&id));
                self.number()
            }
        };
        self.requests.insert(id, Request::Shortcut(p));
        let Some(x) = self.shortcuts.get_mut(&p) else { return };
        x.request = Some(id);
        if !again {
            x.retry = 1;
        }
        self.timers.set(T::Retry(p), now + s(x.retry));
        x.retry = (x.retry * 2).min(PURGE / 4);
        if x.kind == Kind::Invalid || x.kind == Kind::Negative {
            x.kind = Kind::Incomplete;
            self.route(p);
        }
        let Some(f) = self.ifs.get(&to.0) else { return };
        let d = &f.side[side(a)];
        let (Some(nbma), Some(own)) = (f.nbma, d.addr) else { return };
        let mut q = Packet::new(Pk::ResolutionRequest, nbma, own, a);
        q.id = id;
        q.flags = flag::SOURCE_IS_ROUTER | flag::AUTHORITATIVE | flag::SOURCE_STABLE | flag::NAT;
        q.body = Cie { prefix: d.widest(), mtu: d.mtu, hold: d.conf.hold, ..Default::default() }.bytes();
        q.exts = transit();
        let nat = f.nat.map(|n| Cie { nbma: Some(n), proto: Some(own), prefix: bits(own), mtu: d.mtu, ..Default::default() }.bytes());
        q.exts.push((ext::NAT, nat.unwrap_or_default()));
        self.send(to, &q, true);
    }

    fn way_found(&mut self, p: Prefix, from: PeerKey, q: &Packet, now: Instant) {
        let Some(x) = self.shortcuts.get_mut(&p) else { return };
        x.request = None;
        let addr = x.addr;
        let hold = self.ifs.get(&from.0).map_or(crate::config::HOLD, |f| f.side[p.is_ipv6() as usize].conf.hold);
        [T::Expiring(p), T::Retry(p)].iter().for_each(|t| self.timers.cancel(t));
        self.timers.set(T::Purge(p), now + s(1));
        if q.kind != Pk::ResolutionReply {
            if q.kind == Pk::Error && q.error_code() == error::UNREACHABLE {
                self.set_shortcut(p, Kind::Negative, None, hold as u64, now);
            }
            return;
        }
        let Some(c) = q.cies().into_iter().next().filter(|c| c.code == code::SUCCESS) else { return };
        let proto = c.proto.unwrap_or(q.dst);
        let hold = if c.hold > 0 { c.hold } else { hold };
        let mut len = if c.prefix == 0 { bits(p.addr()) } else { c.prefix.min(bits(p.addr())) };
        if len < bits(p.addr()) {
            // Not wider than the route that brings traffic to us.
            if let (Place::Peer(_), Some(r)) = self.place(None, q.dst) {
                len = len.max(r.len());
            }
        }
        // Where it really is, if there is NAT: as the hub says, or as we see.
        let nat = q.extension(ext::NAT).and_then(|e| cies(e, q.v6()).into_iter().filter(|c| c.proto == Some(proto)).find_map(|c| c.nbma));
        let nat = nat.or_else(|| (c.nbma != Some(from.1) && !self.is_server(from)).then_some(from.1));
        let Some(nbma) = nat.or(c.nbma) else { return };
        let b = Binding { kind: Kind::Dynamic, peer: Some(nbma), mtu: c.mtu, nat: Some(nbma), claimed: c.nbma, expires: None };
        self.bind((from.0, proto), b, hold, now);
        let wide = Prefix::new(p.addr(), len);
        if self.cache.contains_key(&(from.0, proto)) {
            self.shortcuts.entry(wide).or_default().addr = addr;
            self.set_shortcut(wide, Kind::Dynamic, Some((from.0, proto)), hold as u64, now);
        }
    }

    // ---- registration ----

    fn is_server(&self, p: PeerKey) -> bool {
        self.ifs.get(&p.0).is_some_and(|f| f.side.iter().flat_map(|d| &d.servers).any(|x| x.regs.contains_key(&p.1)))
    }

    fn server(&mut self, ix: u32, id: u32) -> Option<&mut Server> {
        self.ifs.get_mut(&ix)?.side.iter_mut().flat_map(|d| &mut d.servers).find(|x| x.id == id)
    }

    /// The addresses of a server's name; `None`: that failed.
    pub fn resolved(&mut self, ix: u32, id: u32, addrs: Option<Vec<IpAddr>>, now: Instant) {
        let nbma = self.ifs.get(&ix).and_then(|f| f.nbma);
        let Some(x) = self.server(ix, id) else { return };
        let Some(mut addrs) = addrs else {
            return self.timers.set(T::Resolve(ix, id), now + s(5));
        };
        x.hub = addrs.iter().any(|a| Some(*a) == nbma);
        addrs.retain(|a| Some(*a) != nbma);
        let gone: Vec<IpAddr> = x.regs.keys().filter(|a| !addrs.contains(a)).copied().collect();
        let new: Vec<IpAddr> = addrs.into_iter().filter(|a| !x.regs.contains_key(a)).collect();
        for a in &new {
            x.regs.insert(*a, Registration { timeout: 1, ..Default::default() });
        }
        self.timers.set(T::Resolve(ix, id), now + s(2 * 3600));
        gone.into_iter().for_each(|a| self.unregister(ix, id, a));
        for a in new {
            self.peer((ix, a)).regs.insert(id);
            self.timers.set(T::Register(ix, id, a), now + SETTLE);
        }
    }

    fn unregister(&mut self, ix: u32, id: u32, a: IpAddr) {
        if let Some(r) = self.server(ix, id).and_then(|x| x.regs.remove(&a)) {
            r.request.map(|r| self.requests.remove(&r));
        }
        [T::Register(ix, id, a), T::Unanswered(ix, id, a)].iter().for_each(|t| self.timers.cancel(t));
        if let Some(x) = self.peers.get_mut(&(ix, a)) {
            x.regs.remove(&id);
        }
        self.drop_unused((ix, a));
    }

    fn register_soon(&mut self, p: PeerKey, now: Instant) {
        for id in self.peers.get(&p).map_or(BTreeSet::new(), |x| x.regs.clone()) {
            self.timers.cancel(&T::Unanswered(p.0, id, p.1));
            self.timers.set(T::Register(p.0, id, p.1), now + SOON);
        }
    }

    fn register(&mut self, ix: u32, id: u32, a: IpAddr, now: Instant) {
        let Some(f) = self.ifs.get(&ix) else { return };
        let Some((v, i)) = [0, 1].into_iter().find_map(|v| Some((v, f.side[v].servers.iter().position(|x| x.id == id)?))) else { return };
        let hold = f.side[v].conf.hold as u64;
        if !self.establish((ix, a), true, now) {
            // It is sent as soon as the peer is up.
            return self.timers.set(T::Register(ix, id, a), now + s((hold / 4).max(1)));
        }
        let request = self.number();
        let Some(f) = self.ifs.get_mut(&ix) else { return };
        let d = &mut f.side[v];
        let (Some(nbma), widest) = (f.nbma, d.widest()) else { return };
        let x = &mut d.servers[i];
        let proto = x.proto;
        let Some(r) = x.regs.get_mut(&a) else { return };
        self.timers.set(T::Unanswered(ix, id, a), now + s(r.timeout));
        let Some(own) = d.addr else { return };
        if let Some(old) = r.request.replace(request) {
            self.requests.remove(&old);
        }
        self.requests.insert(request, Request::Register(ix, id, a));
        // To ourselves if we do not know the server's address: it takes that as "you".
        let mut q = Packet::new(Pk::RegistrationRequest, nbma, own, proto.unwrap_or(own));
        (q.id, q.hops) = (request, 1);
        q.flags = flag::NAT | if d.conf.no_unique { 0 } else { flag::UNIQUE };
        q.body = Cie { prefix: widest, mtu: d.mtu, hold: d.conf.hold, ..Default::default() }.bytes();
        q.exts = transit();
        // For Cisco: how we see the server, so that NAT is noticed.
        let zero = if own.is_ipv6() { IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED) } else { Ipv4Addr::UNSPECIFIED.into() };
        let server = r.proto.or(proto).unwrap_or(zero);
        q.exts.push((ext::NAT, Cie { nbma: Some(a), proto: Some(server), prefix: bits(own), mtu: d.mtu, ..Default::default() }.bytes()));
        self.send((ix, a), &q, true);
    }

    fn unanswered(&mut self, ix: u32, id: u32, a: IpAddr, now: Instant) {
        let Some(r) = self.server(ix, id).and_then(|x| x.regs.get_mut(&a)) else { return };
        let old = if r.timeout >= 16 { r.proto.take() } else { None };
        r.timeout *= 2;
        let stuck = r.timeout > 64;
        if stuck {
            r.timeout = 2;
        }
        if let Some(p) = old {
            self.forget(&(ix, p), now);
        }
        if stuck {
            // Perhaps it is IPsec that does not work.
            let l = self.ifs.get(&ix).and_then(|f| f.nbma);
            if let Some(vc) = l.and_then(|l| self.vcs.get_mut(&(l, a))).filter(|v| v.ike != 0) {
                self.out.push(Out::TerminateIke(std::mem::take(&mut vc.ike)));
            }
        }
        self.timers.set(T::Register(ix, id, a), now + SOON);
    }

    fn registered(&mut self, ix: u32, id: u32, a: IpAddr, q: &Packet, now: Instant) {
        let Some(x) = self.server(ix, id) else { return };
        let hub = x.hub;
        let Some(r) = x.regs.get_mut(&a) else { return };
        r.request = None;
        let ok = |c: &Cie| c.code == code::SUCCESS || c.code == code::PROHIBITED && hub;
        let answer = q.cies();
        if q.kind != Pk::RegistrationReply || !answer.iter().all(ok) {
            self.trace("common", || format!("registration at {a} failed: {:?} {:?}", q.kind, answer.iter().map(|c| c.code).collect::<Vec<_>>()));
            return;
        }
        (r.timeout, r.proto) = (2, Some(q.dst));
        let list = |t| q.extension(t).map_or(vec![], |e| cies(e, q.v6()));
        // The server adds a second entry if there is NAT.
        let nat = list(ext::NAT).get(1).and_then(|c| c.nbma);
        let claimed = list(ext::RESPONDER).first().and_then(|c| c.nbma);
        let mtu = answer.last().map_or(0, |c| c.mtu);
        let Some(f) = self.ifs.get_mut(&ix) else { return };
        f.nat = nat;
        let hold = f.side[side(q.dst)].conf.hold;
        self.timers.cancel(&T::Unanswered(ix, id, a));
        self.timers.set(T::Register(ix, id, a), now + s((hold as u64 / 3).max(1)));
        self.bind((ix, q.dst), Binding { kind: Kind::Nhs, peer: Some(a), mtu, nat: None, claimed, expires: None }, hold, now);
    }

    // ---- packets ----

    /// A packet from `nbma`.
    pub fn receive(&mut self, ix: u32, nbma: IpAddr, data: &[u8], now: Instant) {
        if let Err(e) = self.handle((ix, nbma), data, now) {
            debug!("From {nbma}: error: {e}");
        }
    }

    fn handle(&mut self, from: PeerKey, data: &[u8], now: Instant) -> Result<(), &'static str> {
        if !self.ifs.contains_key(&from.0) {
            return Ok(());
        }
        if !self.online(from) {
            return Err("peer not online");
        }
        let q = Packet::decode(data)?;
        let f = &self.ifs[&from.0];
        if !f.side[side(q.src)].on {
            return Err("nhrp not enabled");
        }
        self.trace("common", || format!("Recv {:?} {} -> {}", q.kind, q.src, q.dst));
        if f.auth.is_some() && f.auth.as_deref() != q.extension(ext::AUTHENTICATION) {
            if !(q.kind == Pk::Error && q.error_code() == error::AUTHENTICATION) {
                self.send_error(from, &q, error::AUTHENTICATION);
            }
            return Err("authentication failure");
        }
        let target = if q.kind.is_reply() { q.src } else { q.dst };
        let (place, route) = if q.src == q.dst { (Place::Here, None) } else { self.place(Some(from.0), target) };
        match place {
            Place::Nowhere => {}
            Place::Peer(_) if q.hops == 0 => {
                self.send_error(from, &q, error::HOP_COUNT);
                return Err("hop count exceeded");
            }
            Place::Peer(to) => self.forward(from.0, to, q),
            Place::Here | Place::Outside => match q.kind {
                Pk::ResolutionRequest => self.resolution_request(from, q, route.filter(|_| place == Place::Outside), now),
                Pk::RegistrationRequest => self.registration_request(from, q, now),
                Pk::PurgeRequest => self.purge_request(from, q, now),
                Pk::TrafficIndication => {
                    if let Some((_, dst)) = ip_addresses(&q.body).filter(|a| self.ifs[&from.0].side[side(a.1)].conf.shortcut) {
                        self.initiate_shortcut(dst, now);
                    }
                }
                Pk::Error => {
                    if let Ok((about, _)) = Packet::decode_header(&q.body) {
                        self.answer(about.id, from, &q, now);
                    }
                }
                _ if place == Place::Here => self.answer(q.id, from, &q, now),
                _ => {}
            },
        }
        Ok(())
    }

    fn answer(&mut self, id: u32, from: PeerKey, q: &Packet, now: Instant) {
        match self.requests.remove(&id) {
            Some(Request::Register(ix, id, a)) => self.registered(ix, id, a, q, now),
            Some(Request::Shortcut(p)) => self.way_found(p, from, q, now),
            None => {}
        }
    }

    fn send_error(&mut self, to: PeerKey, q: &Packet, code: u16) {
        let (src, dst) = if q.kind.is_reply() { (q.src, q.dst) } else { (q.dst, q.src) };
        let mut e = Packet::new(Pk::Error, q.src_nbma, src, dst);
        (e.hops, e.flags, e.id) = (0, q.flags, (code as u32) << 16);
        e.body = q.quote();
        self.send(to, &e, false);
    }

    /// Extensions of a reply: ours where we are asked, otherwise as they came.
    fn replies(&self, ix: u32, q: &Packet, own: IpAddr) -> Vec<(u16, Vec<u8>)> {
        let f = &self.ifs[&ix];
        let d = &f.side[side(own)];
        let one = |e: &(u16, Vec<u8>)| match e.0 & !ext::COMPULSORY {
            ext::RESPONDER => (e.0, Cie { nbma: f.nbma, proto: Some(own), mtu: d.mtu, hold: d.conf.hold, ..Default::default() }.bytes()),
            _ => e.clone(),
        };
        q.exts.iter().map(one).collect()
    }

    fn resolution_request(&mut self, from: PeerKey, q: Packet, behind: Option<Prefix>, now: Instant) {
        let f = &self.ifs[&from.0];
        let d = &f.side[side(q.src)];
        let (Some(nbma), Some(own), true) = (f.nbma, d.addr, d.conf.shortcut) else { return };
        // That would be a default route: rather not.
        if behind.is_some_and(|p| p.len() < 8) {
            return;
        }
        // The way back, before we learn a shorter one.
        let (Place::Peer(back), _) = self.place(Some(from.0), q.src) else { return };
        let (mtu, hold, nat_nbma) = (d.mtu, d.conf.hold, f.nat);
        let nat_list = q.extension(ext::NAT).map_or(vec![], |e| cies(e, q.v6()));
        for c in q.cies() {
            if c.prefix != 0 && c.prefix < bits(own) {
                continue;
            }
            let proto = c.proto.unwrap_or(q.src);
            let nat = nat_list.iter().filter(|n| n.proto == Some(proto)).find_map(|n| n.nbma);
            // It has come directly, but from another address than it says.
            let nat = nat.or_else(|| (q.src_nbma != from.1 && !self.is_server(from)).then_some(from.1));
            let claimed = c.nbma.unwrap_or(q.src_nbma);
            let at = nat.unwrap_or(claimed);
            let b = Binding { kind: Kind::Dynamic, peer: Some(at), mtu: c.mtu, nat: Some(at), claimed: Some(claimed), expires: None };
            self.bind((from.0, proto), b, if c.hold > 0 { c.hold } else { hold }, now);
        }
        let mut a = Packet::new(Pk::ResolutionReply, q.src_nbma, q.src, q.dst);
        a.id = q.id;
        a.flags = q.flags & (flag::SOURCE_IS_ROUTER | flag::SOURCE_STABLE) | flag::DESTINATION_STABLE | flag::AUTHORITATIVE;
        let prefix = behind.map_or(bits(own), |p| p.len());
        a.body = Cie { nbma: Some(nbma), proto: Some(own), prefix, mtu, hold, ..Default::default() }.bytes();
        a.exts = self.replies(from.0, &q, own);
        a.exts.retain(|e| e.0 & !ext::COMPULSORY != ext::AUTHENTICATION);
        for e in a.exts.iter_mut().filter(|e| e.0 & !ext::COMPULSORY == ext::NAT) {
            *e = (ext::NAT, nat_nbma.map_or(vec![], |n| Cie { nbma: Some(n), proto: Some(own), prefix: bits(own), mtu, ..Default::default() }.bytes()));
        }
        self.send(back, &a, true);
    }

    fn registration_request(&mut self, from: PeerKey, q: Packet, now: Instant) {
        let d = &self.ifs[&from.0].side[side(q.src)];
        let Some(own) = d.addr else { return };
        let (mtu, hold) = (d.mtu, d.conf.hold);
        let natted = q.src_nbma != from.1;
        let mut a = Packet::new(Pk::RegistrationReply, q.src_nbma, q.src, own);
        a.id = q.id;
        a.flags = q.flags & (flag::UNIQUE | flag::NAT);
        for mut c in q.cies() {
            let proto = c.proto.unwrap_or(q.src);
            let claimed = c.nbma.unwrap_or(q.src_nbma);
            let b = Binding { kind: Kind::Dynamic, peer: Some(from.1), mtu: c.mtu, nat: natted.then_some(from.1), claimed: Some(claimed), expires: None };
            c.code = if c.prefix != 0 && c.prefix < bits(own) {
                if q.flags & flag::UNIQUE == 0 { code::NOT_UNIQUE } else { code::PROHIBITED }
            } else if self.bind((from.0, proto), b, if c.hold > 0 { c.hold } else { hold }, now) {
                code::SUCCESS
            } else {
                code::PROHIBITED
            };
            c.write(&mut a.body);
        }
        a.exts = self.replies(from.0, &q, own);
        if natted {
            let real = Cie { nbma: Some(from.1), proto: Some(q.src), prefix: bits(own), mtu, ..Default::default() };
            a.exts.iter_mut().filter(|e| e.0 & !ext::COMPULSORY == ext::NAT).for_each(|e| real.write(&mut e.1));
        }
        // The authentication is that of the request.
        self.send(from, &a, false);
    }

    /// Somebody asks us to forget what it, or our server, has told us.
    fn purge_request(&mut self, from: PeerKey, q: Packet, now: Instant) {
        for c in q.cies() {
            let a = c.proto.unwrap_or(q.src);
            let k = (from.0, a);
            let its = self.cache.get(&k).is_some_and(|e| e.cur.kind == Kind::Dynamic && e.cur.peer == Some(from.1));
            if its || self.is_server(from) && self.cache.get(&k).is_some_and(|e| e.cur.kind == Kind::Dynamic) {
                self.forget(&k, now);
            }
            let p = Prefix::new(a, if c.prefix == 0 { bits(a) } else { c.prefix.min(bits(a)) });
            let there = |x: &Shortcut| x.cache.and_then(|k| self.cache.get(&k)).is_some_and(|e| e.cur.peer == Some(from.1));
            let v: Vec<Prefix> = self.shortcuts_in(p).filter(|x| self.is_server(from) || there(&self.shortcuts[x])).collect();
            v.into_iter().for_each(|x| self.purge(x, true, now));
        }
        if q.flags & flag::NO_REPLY == 0 {
            let mut a = Packet::new(Pk::PurgeReply, q.src_nbma, q.src, q.dst);
            (a.id, a.flags, a.body) = (q.id, q.flags, q.body);
            self.send(from, &a, true);
        }
    }

    /// Pass a packet on to the next server or to its end.
    fn forward(&mut self, ix: u32, to: PeerKey, mut q: Packet) {
        let Some(f) = self.ifs.get(&ix) else { return };
        let d = &f.side[side(q.src)];
        q.hops -= 1;
        let mut exts = vec![];
        for (t, mut e) in std::mem::take(&mut q.exts) {
            match t & !ext::COMPULSORY {
                // Renewed on every hop.
                ext::AUTHENTICATION => continue,
                x @ (ext::FORWARD_NHS | ext::REVERSE_NHS) => {
                    if (x == ext::REVERSE_NHS) == q.kind.is_reply() {
                        if cies(&e, q.v6()).iter().any(|c| c.nbma == Some(to.1)) {
                            return self.trace("common", || format!("loop: {:?} to {}", q.kind, to.1));
                        }
                        Cie { nbma: f.nbma, proto: d.addr, mtu: d.mtu, hold: d.conf.hold, ..Default::default() }.write(&mut e);
                    }
                }
                ext::NAT if e.is_empty() => {
                    // We may know that the one it is about is behind NAT.
                    let about = if q.kind.is_request() { Some(q.src) } else if q.kind.is_reply() { q.cies().first().and_then(|c| c.proto) } else { None };
                    let nat = about.and_then(|a| Some((a, self.cache.get(&(ix, a))?.cur.nat?)));
                    if let Some((a, n)) = nat {
                        Cie { nbma: Some(n), proto: Some(a), ..Default::default() }.write(&mut e);
                    }
                }
                ext::NAT | ext::RESPONDER => {}
                _ if t & ext::COMPULSORY != 0 => return,
                _ => {}
            }
            exts.push((t, e));
        }
        q.exts = exts;
        self.send(to, &q, true);
    }

    /// We have sent a packet out where it came in, as hashlimit and NFLOG tell.
    pub fn redirect(&mut self, ix: u32, packet: &[u8]) {
        let Some((src, _)) = ip_addresses(packet) else { return };
        let Some(f) = self.ifs.get(&ix).filter(|f| f.enabled && f.side[side(src)].conf.redirect) else { return };
        let (Some(nbma), Some(own)) = (f.nbma, f.side[side(src)].addr) else { return };
        let (Place::Peer(to), _) = self.place(Some(ix), src) else { return };
        let mut q = Packet::new(Pk::TrafficIndication, nbma, own, src);
        (q.hops, q.body) = (1, packet.to_vec());
        self.send(to, &q, true);
    }

    /// A multicast packet for a tunnel interface: to everybody who should have it.
    pub fn multicast(&mut self, ix: u32, packet: &[u8]) {
        let Some((src, _)) = ip_addresses(packet) else { return };
        let Some(f) = self.ifs.get(&ix).filter(|f| f.enabled) else { return };
        let mut to = BTreeSet::new();
        for m in f.side.iter().flat_map(|d| &d.conf.multicast) {
            match m {
                Some(a) => drop(to.insert(*a)),
                None => to.extend(self.of_interface(ix).map(|k| self.cache[&k].cur).filter(|b| b.kind == Kind::Dynamic).filter_map(|b| b.peer)),
            }
        }
        let ethertype = if src.is_ipv6() { IPV6 } else { IPV4 };
        for a in to {
            if self.online((ix, a)) {
                self.out.push(Out::Send { ifindex: ix, to: a, ethertype, data: packet.to_vec() });
            }
        }
    }

    // ---- time ----

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                T::Resolve(ix, id) => {
                    if let Some(name) = self.server(ix, id).map(|x| x.name.clone()) {
                        self.out.push(Out::Resolve { ifindex: ix, id, name });
                    }
                }
                T::Register(ix, id, a) => self.register(ix, id, a, now),
                T::Unanswered(ix, id, a) => self.unanswered(ix, id, a, now),
                T::Expire(k) => self.forget(&k, now),
                T::Authorize(k) => self.refuse(&k, now),
                T::Up(p) => self.peer_up(p, now),
                T::Initiate(p) => self.initiate(p, now),
                T::NoIpsec(p) => self.no_ipsec(p, now),
                T::Expiring(p) => {
                    if let Some(x) = self.shortcuts.get_mut(&p) {
                        if !std::mem::replace(&mut x.expiring, true) {
                            self.timers.set(T::Purge(p), now + s(x.hold) / 3);
                        }
                        // After a change there is less time.
                        let left = self.timers.get(&T::Purge(p)).map_or(SOFT_PURGE, |t| t.saturating_duration_since(now));
                        // More than once: the kernel does not note the use of a neighbor
                        // that is reachable, so when that has just ended, one with traffic
                        // looks as if it had not been used for long.
                        self.timers.set(T::Expiring(p), now + (left / 4).max(Duration::from_millis(500)));
                        let k = x.cache.filter(|_| x.request.is_none());
                        self.out.extend(k.map(Out::Usage));
                    }
                }
                T::Purge(p) => self.delete_shortcut(p),
                T::Retry(p) => self.ask_way(p, true, now),
            }
        }
    }

    /// Forget what was learned; returns how much that was.
    pub fn clear_cache(&mut self, v6: bool, now: Instant) -> usize {
        let v: Vec<Key> = self.cache.iter().filter(|e| e.0 .1.is_ipv6() == v6 && e.1.cur.kind <= Kind::Dynamic).map(|e| *e.0).collect();
        v.iter().for_each(|k| self.forget(k, now));
        v.len()
    }
    pub fn clear_shortcuts(&mut self, v6: bool, now: Instant) -> usize {
        let v: Vec<Prefix> = self.shortcuts.keys().filter(|p| p.is_ipv6() == v6).copied().collect();
        v.iter().for_each(|p| self.delete_shortcut(*p));
        // Otherwise the traffic goes on where it went.
        self.clear_cache(v6, now);
        v.len()
    }

    /// Take our neighbors out of the system. Routes go with the connection to the RIB.
    pub fn stop(&mut self) {
        let up = self.cache.iter().filter(|e| e.1.up);
        self.out.extend(up.map(|(k, _)| Out::Neighbor { ifindex: k.0, addr: k.1, nbma: None }));
    }
}

impl Side {
    /// The widest prefix that an answer may be for. 0xff: only this address, and
    /// nobody else may have it.
    fn widest(&self) -> u8 {
        if self.conf.no_unique { self.addr.map_or(32, bits) } else { 0xff }
    }
}

/// Room for the servers on the way to enter themselves.
fn transit() -> Vec<(u16, Vec<u8>)> {
    [ext::FORWARD_NHS, ext::REVERSE_NHS, ext::RESPONDER].map(|t| (t | ext::COMPULSORY, vec![])).to_vec()
}
