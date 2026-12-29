//! The engine's hands: the sockets of one VRF, and the clients of the RIB and
//! BFD that all VRFs share.

use crate::debug::Debug;
use crate::engine::{vifs, BfdConfig, Counters, Io, Path, SendTo, VifSet, REG_VIF};
use crate::kernel::{self, MRoute};
use crate::wire::{gm, pim};
use bfd_api::{BfdClient, BfdEvent, SessionInfo, SessionKey, SessionParams, SessionState, States};
use module_api::handover::{bytes, time, Out, Record};
use module_api::{debug, info, warn};
use proto_rt::{SendOpt, Sock, Watch};
use rib_api::{RibClient, VrfId};
use serde::{Deserialize, Serialize};
use std::cell::{Cell, RefCell};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::fd::AsFd;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Instant, SystemTime};

pub const AUTORP_PORT: u16 = 496;
pub const MSDP_PORT: u16 = 639;
pub const SSMPING_PORT: u16 = 4321;
/// A peer that takes nothing for so long is gone.
const MAX_UNSENT: usize = 16 << 20;

/// What is shared by the VRFs.
pub struct Shared {
    pub v6: bool,
    pub rib: Arc<dyn RibClient>,
    pub bfd: RefCell<BfdLink>,
    pub mlag: RefCell<crate::mlag::Link>,
    pub debug: Cell<Debug>,
    /// There are routes for multicast only in the RIB.
    pub multicast: Cell<bool>,
    next: Cell<u64>,
}

impl Shared {
    pub fn new(v6: bool, rib: Arc<dyn RibClient>) -> Shared {
        Shared { v6, rib, bfd: RefCell::default(), mlag: RefCell::default(), debug: Cell::default(), multicast: Cell::default(), next: Cell::new(1) }
    }
    /// Follow a route in the RIB's table for multicast, or do so no longer.
    pub fn follow_multicast(&self, a: IpAddr, on: bool) {
        // That the RIB has gone is noticed elsewhere.
        let _ = if on { self.rib.track_nexthop(VrfId::MULTICAST, a) } else { self.rib.untrack_nexthop(VrfId::MULTICAST, a) };
    }
    pub fn token(&self) -> u64 {
        self.next.replace(self.next.get() + 1)
    }
}

/// Sessions are remembered, because BFD can come and go.
#[derive(Default)]
pub struct BfdLink {
    client: Option<Box<dyn BfdClient>>,
    sessions: HashMap<SessionKey, SessionParams>,
    /// Those for gateways of static routes. A gateway can be a neighbor, too, for which
    /// there can be other parameters: they win.
    paths: HashMap<SessionKey, SessionParams>,
    /// Those that are up, as far as BFD is there to say so.
    pub up: HashSet<SessionKey>,
    /// Those that were up for the process before this one, or for the one before the present
    /// one of BFD, until we hear how they are now.
    adopted: HashSet<SessionKey>,
    states: States,
}

impl BfdLink {
    pub fn connect(&mut self, c: Option<Box<dyn BfdClient>>) {
        match (&self.client, &c) {
            // It has taken over the sessions of the last one.
            (Some(_), Some(_)) => self.adopted.clone_from(&self.up),
            (_, None) => (self.up, self.adopted, self.states) = Default::default(),
            _ => {}
        }
        let _old = std::mem::replace(&mut self.client, c);
        if let Some(c) = &self.client {
            for (k, p) in self.paths.iter().chain(&self.sessions) {
                let _ = c.register(*k, p.clone());
            }
        }
    }
    /// Go on with sessions of which another process knew that they are up. To be called before
    /// they are set.
    pub fn adopt(&mut self, up: HashSet<SessionKey>) {
        self.adopted.clone_from(&up);
        self.up = up;
    }
    /// Take note of the state of a session. True if it has failed.
    pub fn event(&mut self, e: &BfdEvent) -> bool {
        let adopted = self.adopted.remove(&e.key);
        self.states.event(e);
        if e.state == SessionState::Up { self.up.insert(e.key) } else { self.up.remove(&e.key) };
        e.failed() || adopted && e.state == SessionState::Down
    }
    fn set(&mut self, path: bool, k: SessionKey, p: Option<SessionParams>) {
        let wanted = |l: &BfdLink| l.sessions.get(&k).or(l.paths.get(&k)).cloned();
        let old = wanted(self);
        let list = if path { &mut self.paths } else { &mut self.sessions };
        match p {
            Some(p) => drop(list.insert(k, p)),
            None => drop(list.remove(&k)),
        }
        let new = wanted(self);
        if new.is_none() {
            self.up.remove(&k);
            self.adopted.remove(&k);
            self.states.remove(&k);
        }
        let Some(c) = &self.client else { return };
        let _ = match new {
            // A second user wants to hear the state, although nothing else is new.
            Some(p) => c.register(k, p),
            None if old.is_some() => c.deregister(&k),
            None => Ok(()),
        };
    }
}

struct Port {
    ifindex: u32,
    /// Holds the group memberships of the interface. One socket could have only 20.
    member: Sock,
    autorp: [bool; 2],
}

struct Conn {
    token: u64,
    sock: Sock,
    up: bool,
    unsent: Vec<u8>,
}

/// Answers `ssmping` for one of our addresses.
pub struct Ping {
    token: u64,
    sock: Sock,
    pub since: Instant,
    pub requests: u64,
}
impl Ping {
    pub fn fd(&self) -> i32 {
        self.sock.fd()
    }
}

/// What a socket is for, and what else there is to know about it, for the next process.
#[derive(Serialize, Deserialize)]
enum Use {
    MRoute,
    Pim,
    Mld,
    AutoRp,
    MsdpListener,
    /// Memberships of ours on an interface.
    Port { vif: u8, ifindex: u32, autorp: [bool; 2] },
    Join { ifindex: u32, group: IpAddr, source: Option<IpAddr>, #[serde(with = "time")] since: Instant },
    Ping { addr: IpAddr, #[serde(with = "time")] since: Instant, requests: u64 },
    Msdp { peer: IpAddr, up: bool, #[serde(with = "bytes")] unsent: Vec<u8> },
}
#[derive(Serialize, Deserialize)]
struct Passed {
    what: Use,
    /// See [`Sock::device_index`].
    device: u32,
}
/// What else belongs to the sockets of a VRF.
#[derive(Serialize, Deserialize)]
struct Tables {
    autorp_groups: [bool; 2],
    star_iif: HashMap<IpAddr, u8>,
}

/// Which socket has something for us.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    MRoute,
    Pim,
    Mld,
    AutoRp,
    MsdpListener,
    Msdp(IpAddr),
    Ping(IpAddr),
}

/// The sockets of one VRF.
pub struct Kern {
    pub shared: Rc<Shared>,
    pub vrf: VrfId,
    pub vrf_name: String,
    /// Kernel routing table, unless this is the default VRF.
    pub table: Option<u32>,
    mroute: Option<(u64, MRoute)>,
    pim: Option<(u64, Sock)>,
    mld: Option<(u64, Sock)>,
    autorp: Option<(u64, Sock)>,
    /// Listen for Auto-RP's Discoveries and Announcements?
    autorp_groups: [bool; 2],
    ports: BTreeMap<u8, Port>,
    /// Input interface of the kernel's entries, needed to remove (*,G).
    star_iif: HashMap<IpAddr, u8>,
    joins: HashMap<(u32, IpAddr, Option<IpAddr>), (Sock, Instant)>,
    pub pings: BTreeMap<IpAddr, Ping>,
    listener: Option<(u64, Sock)>,
    /// It could not be opened; that has been said.
    no_listener: bool,
    /// With password.
    msdp_peers: BTreeMap<IpAddr, String>,
    /// Peers whose password the kernel does not check: it did not take it.
    unchecked: BTreeSet<IpAddr>,
    conns: BTreeMap<IpAddr, Conn>,
    /// Connections that failed while the engine was at work.
    pub broken: Vec<(IpAddr, String)>,
}

fn group4(d: u8) -> IpAddr {
    Ipv4Addr::new(224, 0, 0, d).into()
}
fn group6(d: u16) -> IpAddr {
    Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, d).into()
}

impl Kern {
    pub fn new(shared: Rc<Shared>, vrf: VrfId, vrf_name: String, table: Option<u32>) -> Kern {
        Kern {
            shared, vrf, vrf_name, table,
            mroute: None, pim: None, mld: None, autorp: None,
            autorp_groups: [false; 2],
            ports: BTreeMap::new(),
            star_iif: HashMap::new(),
            joins: HashMap::new(),
            pings: BTreeMap::new(),
            listener: None,
            no_listener: false,
            msdp_peers: BTreeMap::new(),
            unchecked: BTreeSet::new(),
            conns: BTreeMap::new(),
            broken: vec![],
        }
    }

    /// Write down all sockets for the next process.
    pub fn export(&self, to: &mut Out) -> io::Result<()> {
        to.put("tables", &Tables { autorp_groups: self.autorp_groups, star_iif: self.star_iif.clone() })?;
        let mut put = |what: Use, s: &Sock| to.put_with("socket", &Passed { what, device: s.device_index() }, &[s.as_fd()]);
        if let Some((_, m)) = &self.mroute {
            put(Use::MRoute, m.sock())?;
        }
        for (what, s) in [(Use::Pim, &self.pim), (Use::Mld, &self.mld), (Use::AutoRp, &self.autorp), (Use::MsdpListener, &self.listener)] {
            if let Some((_, s)) = s {
                put(what, s)?;
            }
        }
        for (vif, p) in &self.ports {
            put(Use::Port { vif: *vif, ifindex: p.ifindex, autorp: p.autorp }, &p.member)?;
        }
        for ((ifindex, group, source), (s, since)) in &self.joins {
            put(Use::Join { ifindex: *ifindex, group: *group, source: *source, since: *since }, s)?;
        }
        for (a, p) in &self.pings {
            put(Use::Ping { addr: *a, since: p.since, requests: p.requests }, &p.sock)?;
        }
        for (peer, c) in &self.conns {
            put(Use::Msdp { peer: *peer, up: c.up, unsent: c.unsent.clone() }, &c.sock)?;
        }
        Ok(())
    }
    /// Take in one record of [`Kern::export`]. `false`: it is none. The other process has the
    /// same sockets still, so nothing is done to them.
    pub fn import(&mut self, r: &mut Record) -> io::Result<bool> {
        match r.kind() {
            "tables" => {
                let t: Tables = r.get()?;
                (self.autorp_groups, self.star_iif) = (t.autorp_groups, t.star_iif);
            }
            "socket" => {
                let p: Passed = r.get()?;
                let sock = Sock::from_fd(r.fd()?, self.shared.v6, p.device);
                let token = self.shared.token();
                match p.what {
                    Use::MRoute => self.mroute = Some((token, MRoute::adopt(sock)?)),
                    Use::Pim => self.pim = Some((token, sock)),
                    Use::Mld => self.mld = Some((token, sock)),
                    Use::AutoRp => self.autorp = Some((token, sock)),
                    Use::MsdpListener => self.listener = Some((token, sock)),
                    Use::Port { vif, ifindex, autorp } => drop(self.ports.insert(vif, Port { ifindex, member: sock, autorp })),
                    Use::Join { ifindex, group, source, since } => drop(self.joins.insert((ifindex, group, source), (sock, since))),
                    Use::Ping { addr, since, requests } => drop(self.pings.insert(addr, Ping { token, sock, since, requests })),
                    Use::Msdp { peer, up, unsent } => drop(self.conns.insert(peer, Conn { token, sock, up, unsent })),
                }
            }
            _ => return Ok(false),
        }
        Ok(true)
    }
    /// Peers whose connections the listener takes, with passwords. It has these already.
    pub fn msdp_peers(&mut self, l: BTreeMap<IpAddr, String>) {
        self.msdp_peers = l;
    }

    fn debug(&self, what: Debug) -> bool {
        self.shared.debug.get().has(what)
    }
    /// Restrict a socket to our VRF.
    fn device(&self, s: Sock) -> io::Result<Sock> {
        if self.table.is_some() { s.device(&self.vrf_name) } else { Ok(s) }
    }

    /// The first interface: open what all interfaces share.
    fn open(&mut self) -> io::Result<()> {
        let v6 = self.shared.v6;
        let m = MRoute::open(v6, self.table.map(|t| (self.vrf_name.as_str(), t)))?;
        m.add_vif(REG_VIF, 0)?;
        let p = self.device(Sock::raw(v6, pim::PROTO)?)?.control_traffic()?;
        kernel::receive_buffer(p.fd());
        if v6 {
            let s = self.device(Sock::raw(true, gm::ICMPV6)?)?.control_traffic()?;
            kernel::prepare_mld(s.fd())?;
            kernel::receive_buffer(s.fd());
            self.mld = Some((self.shared.token(), s));
        }
        self.mroute = Some((self.shared.token(), m));
        self.pim = Some((self.shared.token(), p));
        self.sync_autorp();
        Ok(())
    }

    fn open_port(&mut self, vif: u8, ifindex: u32) -> io::Result<()> {
        if self.mroute.is_none() {
            self.open().inspect_err(|_| self.close())?;
        }
        self.mroute.as_ref().expect("open").1.add_vif(vif, ifindex)?;
        let v6 = self.shared.v6;
        let member = Sock::udp(v6)?;
        // Routers, PIM routers, and IGMPv3 or MLDv2 reports.
        let groups = if v6 { [group6(2), group6(0xd), group6(0x16)] } else { [group4(2), group4(13), group4(22)] };
        for g in groups {
            kernel::join(member.fd(), ifindex, g, None)?;
        }
        self.ports.insert(vif, Port { ifindex, member, autorp: [false; 2] });
        self.sync_autorp();
        Ok(())
    }

    fn close(&mut self) {
        self.mroute = None;
        self.pim = None;
        self.mld = None;
        self.autorp = None;
        self.star_iif.clear();
    }

    /// Whether to listen for Auto-RP messages: Discoveries, Announcements.
    pub fn listen_autorp(&mut self, groups: [bool; 2]) {
        if self.autorp_groups != groups {
            self.autorp_groups = groups;
            self.sync_autorp();
        }
    }
    fn sync_autorp(&mut self) {
        let want = self.autorp_groups;
        if self.shared.v6 || self.mroute.is_none() {
            return;
        }
        if want == [false; 2] {
            self.autorp = None;
        } else if self.autorp.is_none() {
            match self.open_autorp() {
                Ok(s) => self.autorp = Some((self.shared.token(), s)),
                Err(e) => warn!("Auto-RP: {e}"),
            }
        }
        for p in self.ports.values_mut() {
            for (i, on) in want.into_iter().enumerate() {
                let g = IpAddr::from(Ipv4Addr::new(224, 0, 1, 40 - i as u8));
                if on != p.autorp[i] {
                    let r = if on { p.member.join(g, p.ifindex) } else { p.member.leave(g, p.ifindex) };
                    p.autorp[i] = on;
                    if let Err(e) = r {
                        warn!("Auto-RP group {g}: {e}");
                    }
                }
            }
        }
    }
    fn open_autorp(&self) -> io::Result<Sock> {
        self.device(Sock::udp(false)?.reuse()?)?.control_traffic()?.port(AUTORP_PORT)
    }

    pub fn watches(&self, out: &mut Vec<Watch>) {
        let mut add = |fd, token, write| out.push(Watch { fd, token, write });
        if let Some((t, m)) = &self.mroute {
            add(m.fd(), *t, false);
        }
        for (t, s) in [&self.pim, &self.mld, &self.autorp, &self.listener].into_iter().flatten() {
            add(s.fd(), *t, false);
        }
        self.pings.values().for_each(|p| add(p.sock.fd(), p.token, false));
        self.conns.values().for_each(|c| add(c.sock.fd(), c.token, !c.up || !c.unsent.is_empty()));
    }
    pub fn source(&self, token: u64) -> Option<Source> {
        let is = |s: &Option<(u64, Sock)>| s.as_ref().is_some_and(|s| s.0 == token);
        Some(if self.mroute.as_ref().is_some_and(|s| s.0 == token) {
            Source::MRoute
        } else if is(&self.pim) {
            Source::Pim
        } else if is(&self.mld) {
            Source::Mld
        } else if is(&self.autorp) {
            Source::AutoRp
        } else if is(&self.listener) {
            Source::MsdpListener
        } else if let Some(p) = self.pings.iter().find(|p| p.1.token == token) {
            Source::Ping(*p.0)
        } else {
            Source::Msdp(self.conns.iter().find(|c| c.1.token == token).map(|c| *c.0)?)
        })
    }
    /// The next packet of one of the raw or UDP sockets.
    pub fn recv(&self, s: Source, buf: &mut [u8]) -> Option<kernel::Meta> {
        let fd = match s {
            Source::MRoute => self.mroute.as_ref()?.1.fd(),
            Source::Pim => self.pim.as_ref()?.1.fd(),
            Source::Mld => self.mld.as_ref()?.1.fd(),
            Source::AutoRp => self.autorp.as_ref()?.1.fd(),
            _ => return None,
        };
        // Errors such as "no route to host" belong to packets sent earlier.
        kernel::recv(fd, buf).ok().flatten()
    }

    /// Answer from these addresses.
    /// The kernel gives our IGMP socket every packet with Router Alert, also those
    /// for others, and does not forward them. Pass such a one on; true if it was one.
    pub fn forward(&self, packet: &[u8], dst: Ipv4Addr) -> bool {
        let local = |a: Ipv4Addr| Sock::udp(false).and_then(|s| self.device(s)).and_then(|s| s.bind((a, 0).into())).is_ok();
        if dst.is_multicast() || local(dst) {
            return false;
        }
        const TTL: usize = 8;
        if packet[TTL] > 1 {
            let mut b = packet.to_vec();
            b[TTL] -= 1;
            // The kernel fills in the checksum of the header.
            let r = Sock::raw(false, libc::IPPROTO_RAW as u8)
                .and_then(|s| self.device(s))
                .and_then(|s| s.header_included())
                .and_then(|s| s.send(&b, (dst, 0).into(), SendOpt::default()));
            if let Err(e) = r {
                debug!("cannot forward to {dst}: {e}");
            }
        }
        true
    }
    pub fn listen_ssmping(&mut self, want: &BTreeSet<IpAddr>) {
        self.pings.retain(|a, _| want.contains(a));
        for a in want {
            if self.pings.contains_key(a) {
                continue;
            }
            let s = Sock::udp(self.shared.v6).and_then(|s| s.reuse()).and_then(|s| self.device(s)).and_then(|s| s.bind(SocketAddr::new(*a, SSMPING_PORT)));
            match s {
                Ok(sock) => drop(self.pings.insert(*a, Ping { token: self.shared.token(), sock, since: Instant::now(), requests: 0 })),
                // The address may appear later: this is called again then.
                Err(e) => debug!("ssmping responder {a}: {e}"),
            }
        }
    }
    /// Answer a request, to the sender and to the group it listens to.
    pub fn ssmping(&mut self, a: IpAddr, buf: &mut [u8]) {
        let group: IpAddr = if self.shared.v6 { Ipv6Addr::new(0xff3e, 0, 0, 0, 0, 0, 0x4321, 0x1234).into() } else { Ipv4Addr::new(232, 43, 211, 234).into() };
        let show = self.debug(Debug::SSMPINGD);
        let Some(p) = self.pings.get_mut(&a) else { return };
        for _ in 0..64 {
            let Ok(Some(m)) = p.sock.recv(buf) else { return };
            if show {
                debug!("ssmping request from {}, length {}", m.src, m.len);
            }
            if m.len == 0 || buf[0] != b'Q' {
                continue;
            }
            p.requests += 1;
            buf[0] = b'A';
            let src = m.dst.filter(|d| !d.is_multicast()).or(Some(a).filter(|a| !a.is_unspecified()));
            for to in [m.src, SocketAddr::new(group, m.src.port())] {
                if let Err(e) = p.sock.send(&buf[..m.len], to, SendOpt { src, ifindex: 0, ttl: Some(64) }) {
                    if show {
                        debug!("ssmping answer to {to}: {e}");
                    }
                }
            }
        }
    }

    // ---- For `show` ----

    /// The sockets for the kernel's messages and for PIM.
    pub fn descriptors(&self) -> (i32, i32) {
        (self.mroute.as_ref().map_or(-1, |m| m.1.fd()), self.pim.as_ref().map_or(-1, |p| p.1.fd()))
    }
    pub fn vif_count(&self, vif: u8) -> Option<[u64; 4]> {
        self.mroute.as_ref()?.1.vif_count(vif)
    }
    /// Socket and age in seconds of a membership.
    pub fn join_info(&self, ifindex: u32, group: IpAddr, source: Option<IpAddr>) -> Option<(i32, u64)> {
        self.joins.get(&(ifindex, group, source)).map(|j| (j.0.fd(), j.1.elapsed().as_secs()))
    }
    /// Our end and the other of a connection.
    pub fn msdp_addrs(&self, peer: IpAddr) -> Option<(SocketAddr, SocketAddr)> {
        let s = &self.conns.get(&peer)?.sock;
        Some((s.local_addr().ok()?, s.peer_addr().ok()?))
    }

    pub fn accept(&mut self) -> Option<(Sock, IpAddr, IpAddr)> {
        let (_, l) = self.listener.as_ref()?;
        loop {
            let (s, a) = l.accept().ok()??;
            if self.unchecked.contains(&a.ip()) {
                continue;
            }
            // The password can be newer than the connection.
            let _ = s.tcp_md5(a.ip(), self.msdp_peers.get(&a.ip()).map_or("", |k| k));
            let local = s.local_addr().ok()?.ip();
            return Some((s, a.ip(), local));
        }
    }
    pub fn adopt(&mut self, peer: IpAddr, sock: Sock) {
        let _ = sock.no_delay();
        self.conns.insert(peer, Conn { token: self.shared.token(), sock, up: true, unsent: vec![] });
    }
    /// Go on with a connection. `Ok(true)`: it is established now.
    pub fn msdp_progress(&mut self, peer: IpAddr) -> Result<bool, String> {
        let Some(c) = self.conns.get_mut(&peer) else { return Ok(false) };
        if !c.up {
            c.sock.take_error().map_err(|e| e.to_string())?;
            c.up = c.sock.peer_addr().is_ok();
            return Ok(c.up);
        }
        if !c.unsent.is_empty() {
            let n = c.sock.write(&c.unsent).map_err(|e| e.to_string())?;
            c.unsent.drain(..n);
        }
        Ok(false)
    }
    /// `None`: nothing more for now.
    pub fn msdp_read(&mut self, peer: IpAddr, buf: &mut [u8]) -> Result<Option<usize>, String> {
        let Some(c) = self.conns.get(&peer).filter(|c| c.up) else { return Ok(None) };
        match c.sock.read(buf) {
            Ok(Some(0)) => Err("the peer closed the connection".into()),
            Ok(n) => Ok(n),
            Err(e) => Err(e.to_string()),
        }
    }
    fn sync_listener(&mut self) {
        if self.msdp_peers.is_empty() {
            self.listener = None;
        } else if self.listener.is_none() {
            let r = Sock::tcp(false).and_then(|s| s.reuse()).and_then(|s| self.device(s)).and_then(|s| s.listener(MSDP_PORT));
            match r {
                Ok(s) => (self.listener, self.no_listener) = (Some((self.shared.token(), s)), false),
                Err(e) if !self.no_listener => {
                    warn!("MSDP: cannot listen on port {MSDP_PORT}: {e}; trying again until it works");
                    self.no_listener = true;
                }
                Err(_) => {}
            }
        }
    }
    fn connect(&self, peer: IpAddr, local: IpAddr, password: Option<&str>) -> io::Result<Sock> {
        let s = self.device(Sock::tcp(false)?.reuse()?)?.bind(SocketAddr::new(local, 0))?;
        if let Some(p) = password {
            s.tcp_md5(peer, p)?;
        }
        s.no_delay()?;
        s.connect(SocketAddr::new(peer, MSDP_PORT))?;
        Ok(s)
    }
}

/// Lets the engine and the event loop use the same sockets.
#[derive(Clone)]
pub struct IoRef(pub Rc<RefCell<Kern>>);

impl Io for IoRef {
    fn send(&mut self, to: SendTo, data: &[u8]) {
        let k = self.0.borrow();
        let igmp = to.proto == gm::IGMP;
        let sock = match to.proto {
            pim::PROTO => k.pim.as_ref().map(|s| &s.1),
            gm::IGMP => k.mroute.as_ref().map(|m| m.1.sock()),
            _ => k.mld.as_ref().map(|s| &s.1),
        };
        let Some(sock) = sock else { return };
        let shown = if to.proto == pim::PROTO { Debug::pim_packet(data) } else { Debug::GM_PACKETS };
        if k.debug(shown) {
            debug!("send {} from {} to {}, interface {}, length {}", crate::debug::packet_name(to.proto, data), to.src, to.dst, to.ifindex, data.len());
        }
        if k.debug(Debug::DUMP_SEND) && !igmp {
            debug!("{}", crate::debug::dump(data));
        }
        let o = SendOpt { src: Some(to.src), ifindex: to.ifindex, ttl: Some(to.ttl) };
        if let Err(e) = sock.send(data, SocketAddr::new(to.dst, 0), o) {
            if k.debug(Debug::PIM_TRACE) {
                debug!("cannot send to {}: {e}", to.dst);
            }
        }
    }

    fn vif_add(&mut self, vif: u8, ifindex: u32) -> Result<(), String> {
        let mut k = self.0.borrow_mut();
        if k.debug(Debug::MROUTE) {
            debug!("add interface {ifindex} as {vif}");
        }
        let r = k.open_port(vif, ifindex);
        if r.is_err() {
            if let Some((_, m)) = &k.mroute {
                let _ = m.del_vif(vif);
            }
            if k.ports.is_empty() {
                k.close();
            }
        }
        r.map_err(|e| e.to_string())
    }
    fn vif_del(&mut self, vif: u8, _ifindex: u32) {
        let mut k = self.0.borrow_mut();
        k.ports.remove(&vif);
        if let Some((_, m)) = &k.mroute {
            // Gone already if the interface is.
            let _ = m.del_vif(vif);
        }
        if k.ports.is_empty() {
            k.close();
        }
    }

    fn mfc_set(&mut self, source: IpAddr, group: IpAddr, iif: u8, oifs: VifSet) -> Result<(), String> {
        let mut k = self.0.borrow_mut();
        if k.debug(Debug::MROUTE) {
            debug!("mroute ({source},{group}) from {iif} to {:?}", vifs(oifs).collect::<Vec<_>>());
        }
        if source.is_unspecified() {
            // The kernel finds these by group and input interface.
            if let Some(old) = k.star_iif.insert(group, iif).filter(|o| *o != iif) {
                if let Some((_, m)) = &k.mroute {
                    let _ = m.del(source, group, old);
                }
            }
        }
        let Some((_, m)) = &k.mroute else { return Err("no multicast routing".into()) };
        m.set(source, group, iif, oifs).map_err(|e| e.to_string())
    }
    fn mfc_del(&mut self, source: IpAddr, group: IpAddr) {
        let mut k = self.0.borrow_mut();
        if k.debug(Debug::MROUTE) {
            debug!("remove mroute ({source},{group})");
        }
        let iif = if source.is_unspecified() { k.star_iif.remove(&group).unwrap_or(0) } else { 0 };
        if let Some((_, m)) = &k.mroute {
            let _ = m.del(source, group, iif);
        }
    }
    fn mfc_count(&mut self, source: IpAddr, group: IpAddr) -> Option<Counters> {
        self.0.borrow().mroute.as_ref()?.1.count(source, group)
    }

    fn track(&mut self, addr: IpAddr, on: bool) {
        let k = self.0.borrow();
        if crate::engine::is_link_local(&addr) {
            return;
        }
        if k.debug(Debug::NHT) {
            debug!("{} the route to {addr}", if on { "follow" } else { "forget" });
        }
        let r = if on { k.shared.rib.track_nexthop(k.vrf, addr) } else { k.shared.rib.untrack_nexthop(k.vrf, addr) };
        if k.vrf == VrfId::DEFAULT && k.shared.multicast.get() {
            k.shared.follow_multicast(addr, on);
        }
        if r.is_err() {
            warn!("the RIB has shut down");
        }
    }

    fn host_join(&mut self, ifindex: u32, group: IpAddr, source: Option<IpAddr>, on: bool) -> Result<(), String> {
        let mut k = self.0.borrow_mut();
        let key = (ifindex, group, source);
        if !on {
            k.joins.remove(&key);
            return Ok(());
        }
        let s = Sock::udp(k.shared.v6).and_then(|s| kernel::join(s.fd(), ifindex, group, source).map(|_| s));
        k.joins.insert(key, (s.map_err(|e| e.to_string())?, Instant::now()));
        Ok(())
    }

    fn send_autorp(&mut self, ifindex: u32, src: IpAddr, dst: IpAddr, ttl: u8, data: &[u8]) {
        let mut k = self.0.borrow_mut();
        // We may announce without listening.
        if k.autorp.is_none() {
            match k.open_autorp() {
                Ok(s) => k.autorp = Some((k.shared.token(), s)),
                Err(e) => return warn!("Auto-RP: {e}"),
            }
        }
        if k.debug(Debug::AUTORP) {
            debug!("send Auto-RP message from {src} to {dst}, interface {ifindex}, length {}", data.len());
        }
        let s = &k.autorp.as_ref().expect("open").1;
        let _ = s.send(data, SocketAddr::new(dst, AUTORP_PORT), SendOpt { src: Some(src), ifindex, ttl: Some(ttl) });
    }

    fn msdp_connect(&mut self, peer: IpAddr, local: IpAddr, password: Option<&str>) {
        let mut k = self.0.borrow_mut();
        match k.connect(peer, local, password) {
            Ok(sock) => {
                let token = k.shared.token();
                k.conns.insert(peer, Conn { token, sock, up: false, unsent: vec![] });
            }
            Err(e) => k.broken.push((peer, e.to_string())),
        }
    }
    fn msdp_listen(&mut self, peer: IpAddr, _local: IpAddr, password: Option<&str>, on: bool) -> bool {
        let mut k = self.0.borrow_mut();
        let old = if on { k.msdp_peers.insert(peer, password.unwrap_or_default().into()) } else { k.msdp_peers.remove(&peer) };
        k.sync_listener();
        let new = password.filter(|_| on).unwrap_or_default();
        k.unchecked.remove(&peer);
        if let Some(Err(e)) = k.listener.as_ref().filter(|_| !new.is_empty() || old.is_some_and(|o| !o.is_empty())).map(|(_, l)| l.tcp_md5(peer, new)) {
            warn!("MSDP peer {peer}: password: {e}{}", if new.is_empty() { "" } else { "; its connections are refused" });
            if !new.is_empty() {
                k.unchecked.insert(peer);
            }
        }
        !on || k.listener.is_some()
    }
    fn msdp_send(&mut self, peer: IpAddr, data: &[u8]) {
        let mut k = self.0.borrow_mut();
        if k.debug(Debug::MSDP_PACKETS) {
            debug!("send to MSDP peer {peer}: type {}, length {}", data[0], data.len());
        }
        let Some(c) = k.conns.get_mut(&peer) else { return };
        // Errors show when reading.
        let n = if c.unsent.is_empty() && c.up { c.sock.write(data).unwrap_or(data.len()) } else { 0 };
        c.unsent.extend_from_slice(&data[n..]);
        if c.unsent.len() > MAX_UNSENT {
            k.broken.push((peer, "the peer does not read".into()));
        }
    }
    fn msdp_close(&mut self, peer: IpAddr) {
        self.0.borrow_mut().conns.remove(&peer);
    }

    fn ntp_time(&mut self) -> u32 {
        let t = SystemTime::now().duration_since(SystemTime::UNIX_EPOCH).unwrap_or_default();
        // Seconds since 1900, 16 bits; and fractions, 16 bits.
        let s = t.as_secs().wrapping_add(2_208_988_800) as u32;
        s << 16 | ((t.subsec_nanos() as u64) << 16).div_euclid(1_000_000_000) as u32
    }
    fn log(&mut self, message: &str) {
        info!("{message}");
    }

    fn bfd(&mut self, ifindex: u32, local: IpAddr, peer: IpAddr, on: Option<&BfdConfig>) {
        let k = self.0.borrow();
        let key = SessionKey::single_hop(peer, ifindex, k.vrf).local(local);
        let params = on.map(|b| {
            let mut p = SessionParams { profile: b.profile.clone(), ..Default::default() };
            if let Some((mult, rx, tx)) = b.timers {
                p = p.intervals(mult, rx, tx);
            }
            p
        });
        k.shared.bfd.borrow_mut().set(false, key, params);
    }

    fn bfd_info(&self, ifindex: u32, local: IpAddr, peer: IpAddr) -> Option<SessionInfo> {
        let k = self.0.borrow();
        let key = SessionKey::single_hop(peer, ifindex, k.vrf).local(local);
        let b = k.shared.bfd.borrow();
        b.sessions.get(&key).map(|p| b.states.info(&key, p))
    }

    fn bfd_path(&mut self, p: &Path, profile: Option<&str>, on: bool) {
        let k = self.0.borrow();
        let multihop = p.ifindex == 0;
        let key = if multihop { SessionKey::multihop(p.gateway, p.local, k.vrf) } else { SessionKey::single_hop(p.gateway, p.ifindex, k.vrf).local(p.local) };
        let params = on.then(|| SessionParams { profile: profile.map(String::from), min_ttl: multihop.then_some(1), ..Default::default() });
        k.shared.bfd.borrow_mut().set(true, key, params);
    }

    fn mlag(&mut self, source: IpAddr, group: IpAddr, entry: Option<(u32, bool)>) {
        let k = self.0.borrow();
        if k.debug(Debug::MLAG) {
            debug!("MLAG entry ({source},{group}): {}", entry.map_or("gone".into(), |(c, df)| format!("cost {c}, {}", if df { "forwarder" } else { "not forwarder" })));
        }
        k.shared.mlag.borrow_mut().send(&k.vrf_name, source, group, entry);
    }
}

/// What the first event about a session says to somebody who has known it before.
#[test]
fn bfd_sessions_from_before() {
    use bfd_api::{mock::MockBfd, Bfd};
    let bfd = MockBfd::new();
    let events = Arc::new(std::sync::Mutex::new(vec![]));
    let connect = || {
        let e = events.clone();
        Some(bfd.connect("pim", Box::new(move |x| e.lock().unwrap().push(x))).unwrap())
    };
    let key = |n: u8| SessionKey { peer: Ipv4Addr::new(10, 0, 0, n).into(), local: None, vrf: VrfId::DEFAULT, ifindex: 1, multihop: false };
    let failed = |l: &mut BfdLink| events.lock().unwrap().drain(..).map(|e| (e.key, e.state, l.event(&e))).collect::<Vec<_>>();
    let mut old = BfdLink::default();
    old.connect(connect());
    (1..=3).for_each(|n| old.set(false, key(n), Some(SessionParams::default())));
    bfd.set(key(1).peer, SessionState::Up);
    bfd.set(key(2).peer, SessionState::Up);
    assert!(failed(&mut old).iter().all(|x| !x.2) && old.up.len() == 2);

    // The second one fails while nobody listens. The third was never up.
    let mut new = BfdLink::default();
    new.connect(connect());
    new.adopt(old.up.clone());
    bfd.set(key(2).peer, SessionState::Down);
    events.lock().unwrap().clear();
    (1..=3).for_each(|n| new.set(false, key(n), Some(SessionParams::default())));
    drop(old);
    let mut first = failed(&mut new);
    first.sort_by_key(|x| x.0.peer);
    assert_eq!(first, [(key(1), SessionState::Up, false), (key(2), SessionState::Down, true), (key(3), SessionState::Down, false)]);
    // BFD gets a successor, with the same sessions.
    new.connect(connect());
    assert!(failed(&mut new).iter().all(|x| !x.2) && new.up == [key(1)].into());
    // BFD ends, and begins anew: that says nothing about the neighbors.
    new.connect(None);
    assert!(new.up.is_empty());
    new.connect(connect());
    assert!(failed(&mut new).iter().all(|x| !x.2 && x.1 == SessionState::Down));
}

#[test]
fn formats() {
    crate::run::remains::<Tables>(r#"{"autorp_groups":[true,false],"star_iif":{"239.1.1.1":2}}"#);
    let what = [
        r#""MRoute""#, r#""Pim""#, r#""Mld""#, r#""AutoRp""#, r#""MsdpListener""#,
        r#"{"Port":{"vif":2,"ifindex":3,"autorp":[true,false]}}"#,
        r#"{"Join":{"ifindex":3,"group":"232.1.1.1","source":"10.0.0.2","since":7}}"#,
        r#"{"Ping":{"addr":"10.0.0.1","since":7,"requests":4}}"#,
        r#"{"Msdp":{"peer":"10.0.0.2","up":true,"unsent":[4,0,3]}}"#,
    ];
    what.iter().for_each(|w| crate::run::remains::<Passed>(&format!(r#"{{"what":{w},"device":5}}"#)));
}
