//! Owns the sessions, their sockets, the configuration and the client protocols.

use crate::config::{Config, PeerKey, PeerMode, Settings};
use crate::frames::*;
use crate::packet::Packet;
use crate::session::{reflect, Mode, Out, Params, Saved, Session};
use crate::store::{Record, Store};
use bfd_api::{
    Bfd, BfdClient, BfdClosed, BfdEvent, EventSink, SessionKey, SessionParams, SessionState,
};
use filter::Filters;
use module_api::{
    debug, info, warn, CmdError, Command, ConfigLine, Context, Section, Stop, Subscription,
};
use proto_rt::ifaces::{ipv4_of, ipv6_of, is_link_local, link_local_of};
use proto_rt::{cli, Handle, Ifaces, Lazy, Protocol, Rng, SendOpt, Sock, Timers, Watch};
use rib_api::{Mac, Prefix, Proto, RibClient, RibEvent, VrfId};
use std::collections::{BTreeMap, HashMap};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

pub const SBFD_PORT: u16 = 7784;
const SINGLE_HOP_PORT: u16 = 3784;
const MULTIHOP_PORT: u16 = 4784;
/// Packets read from a socket before other work gets a turn.
const BURST: usize = 256;
/// After a restart, how long the configuration, the clients and the interfaces
/// have to come back until a session of before is taken for gone.
const RETURN: Duration = Duration::from_secs(10);

pub enum Input {
    Connect(u64, String, EventSink),
    Disconnect(u64),
    Register(u64, SessionKey, SessionParams),
    Deregister(u64, SessionKey),
}

/// What other modules get to see. Starts the BFD thread when first used.
struct Service {
    me: Weak<Lazy<Manager>>,
    next: AtomicU64,
}

struct Client {
    id: u64,
    h: Handle<Input>,
}

impl Bfd for Service {
    fn connect(&self, name: &str, sink: EventSink) -> Result<Box<dyn BfdClient>, BfdClosed> {
        let h = self
            .me
            .upgrade()
            .and_then(|l| l.handle().ok())
            .ok_or(BfdClosed)?;
        let c = Client {
            id: self.next.fetch_add(1, Ordering::Relaxed),
            h,
        };
        c.send(Input::Connect(c.id, name.into(), sink))?;
        Ok(Box::new(c))
    }
}

impl Client {
    fn send(&self, i: Input) -> Result<(), BfdClosed> {
        if self.h.send(i) {
            Ok(())
        } else {
            Err(BfdClosed)
        }
    }
}

impl BfdClient for Client {
    fn register(&self, k: SessionKey, p: SessionParams) -> Result<(), BfdClosed> {
        self.send(Input::Register(self.id, k, p))
    }
    fn deregister(&self, k: &SessionKey) -> Result<(), BfdClosed> {
        self.send(Input::Deregister(self.id, *k))
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.send(Input::Disconnect(self.id));
    }
}

struct User {
    name: String,
    sink: EventSink,
    sessions: BTreeMap<SessionKey, SessionParams>,
}

/// Sends echo packets and sees them come back, past the IP stack, which would
/// not accept packets from its own address.
struct EchoIo {
    sock: Sock,
    token: u64,
    ifindex: u32,
    ours: Vec<u8>,
    local: IpAddr,
    neighbor: Option<Mac>,
}

/// A session and everything around it.
pub struct Entry {
    pub s: Session,
    pub key: SessionKey,
    pub conf: Option<PeerKey>,
    /// Clients, and the key each of them used.
    pub users: Vec<(u64, SessionKey)>,
    pub profile: Option<String>,
    /// Address the kernel uses if none is configured.
    pub source: Option<IpAddr>,
    /// Interface and VRF exist.
    bound: bool,
    sock: Option<(Sock, u64, u16)>,
    echo: Option<EchoIo>,
    told: SessionState,
    /// To go on with as soon as the interface is known.
    resume: Option<Record>,
    /// What the store has. Key and port change only in [`Manager::refresh`].
    saved: Option<Saved>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
enum Port {
    Single,
    Multi,
    Echo,
    Sbfd,
}

enum Token {
    Shared(VrfId, Port, bool),
    Session(u32),
    Echo(u32),
}

pub struct Manager {
    pub conf: Config,
    /// Only the key chains are used.
    pub keys: Filters,
    pub ifaces: Ifaces,
    pub sessions: BTreeMap<u32, Entry>,
    by_peer: HashMap<IpAddr, Vec<u32>>,
    users: BTreeMap<u64, User>,
    timers: Timers<u32>,
    shared: HashMap<(VrfId, Port, bool), (Sock, u64)>,
    tokens: HashMap<u64, Token>,
    next_token: u64,
    raw6: Option<Sock>,
    rng: Rng,
    /// Interfaces or the configuration changed.
    dirty: bool,
    start: Instant,
    /// The system's monotonic clock at `start`.
    clock: u64,
    store: Option<Store>,
    /// Sessions of the previous process that nobody has asked for yet.
    before: Vec<Record>,
    before_until: Option<Instant>,
    /// What clients asked for that belongs to a configured peer of the previous
    /// process, until the configuration is there.
    waiting: Vec<(u64, SessionKey)>,
    _rib: Arc<dyn RibClient>,
}

/// May two keys mean the same session? Unspecified parts match anything.
fn compatible(a: &SessionKey, b: &SessionKey) -> bool {
    a.peer == b.peer
        && a.vrf == b.vrf
        && a.multihop == b.multihop
        && (a.local.is_none() || b.local.is_none() || a.local == b.local)
        && (a.ifindex == 0 || b.ifindex == 0 || a.ifindex == b.ifindex)
}

/// Finds a configured peer again. The program is the same after a restart.
fn hash(p: &PeerKey) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    p.hash(&mut h);
    h.finish()
}

/// The system's monotonic clock in nanoseconds, the same for all processes.
fn clock() -> u64 {
    let t = rustix::time::clock_gettime(rustix::time::ClockId::Monotonic);
    t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64
}

/// The state as clients see it.
fn reported(s: &Session) -> SessionState {
    match s.state {
        SessionState::Up => SessionState::Up,
        SessionState::AdminDown => SessionState::AdminDown,
        _ if s.remote.heard && s.remote.state == SessionState::AdminDown => SessionState::AdminDown,
        _ => SessionState::Down,
    }
}

impl Entry {
    fn udp(&self, vrf: &str, rng: &mut Rng) -> io::Result<(Sock, u16)> {
        let any: IpAddr = if self.key.peer.is_ipv4() {
            [0u8; 4].into()
        } else {
            [0u8; 16].into()
        };
        // RFC 5881, 4: a port from this range, constant while the session lasts.
        let mut port = match &self.resume {
            Some(r) if r.port != 0 => r.port,
            _ => rng.range(49152, 65535) as u16,
        };
        for left in (0..100).rev() {
            let s = Sock::udp(self.key.peer.is_ipv6())?
                .ttl(255)?
                .control_traffic()?;
            let s = if self.key.vrf == VrfId::DEFAULT {
                s
            } else {
                s.device(vrf)?
            };
            match s.bind(SocketAddr::new(
                self.key
                    .local
                    .filter(|l| l.is_ipv4() || !matches!(l, IpAddr::V6(a) if is_link_local(*a)))
                    .unwrap_or(any),
                port,
            )) {
                Ok(s) => return Ok((s, port)),
                Err(e) if e.kind() != io::ErrorKind::AddrInUse || left == 0 => return Err(e),
                Err(_) => port = if port == 65535 { 49152 } else { port + 1 },
            }
        }
        unreachable!()
    }

    fn send_control(&self, data: &[u8], raw6: Option<&Sock>) -> io::Result<()> {
        let (sock, _, sport) = self.sock.as_ref().ok_or(io::ErrorKind::NotConnected)?;
        let port = match self.s.mode {
            Mode::Async if self.key.multihop => MULTIHOP_PORT,
            Mode::Async => SINGLE_HOP_PORT,
            Mode::SbfdInit(_) => SBFD_PORT,
            Mode::SbfdEcho => ECHO_PORT,
        };
        if let Some((outer, segs)) = self.conf.as_ref().and_then(|c| c.srv6.as_ref()) {
            let (IpAddr::V6(dst), Some(IpAddr::V6(src))) = (self.key.peer, self.key.local) else {
                return Err(io::ErrorKind::InvalidInput.into());
            };
            let (to, p) = srv6_packet(*outer, segs, src, dst, *sport, port, data);
            return raw6.ok_or(io::ErrorKind::NotConnected)?.send(
                &p,
                SocketAddr::new(to.into(), 0),
                SendOpt::default(),
            );
        }
        sock.send(
            data,
            SocketAddr::new(self.key.peer, port),
            SendOpt {
                src: self.key.local,
                ifindex: self.key.ifindex,
                ttl: None,
            },
        )
    }
}

/// Whether a configured peer, now at `new`, is no longer where its session is.
fn moved(old: &SessionKey, new: &SessionKey) -> bool {
    old.vrf != new.vrf || (new.ifindex != 0 && old.ifindex != new.ifindex)
}

impl Manager {
    fn assemble(rib: Arc<dyn RibClient>, store: Option<Store>, before: Vec<Record>) -> Manager {
        Manager {
            conf: Config::default(),
            keys: Filters::default(),
            ifaces: Ifaces::default(),
            sessions: BTreeMap::new(),
            by_peer: HashMap::new(),
            users: BTreeMap::new(),
            timers: Timers::default(),
            shared: HashMap::new(),
            tokens: HashMap::new(),
            next_token: 0,
            raw6: None,
            rng: Rng::from_system(),
            dirty: false,
            start: Instant::now(),
            clock: clock(),
            store,
            before_until: (!before.is_empty()).then(|| Instant::now() + RETURN),
            before,
            waiting: vec![],
            _rib: rib,
        }
    }

    pub fn vrf_of(&self, e: &Entry) -> String {
        e.conf
            .as_ref()
            .map_or_else(|| self.ifaces.vrf_name(e.key.vrf), |c| c.vrf.clone())
    }
    pub fn interface_of(&self, e: &Entry) -> Option<String> {
        e.conf
            .as_ref()
            .and_then(|c| c.interface.clone())
            .or_else(|| (e.key.ifindex != 0).then(|| self.ifaces.name(e.key.ifindex)))
    }
    pub fn client_name(&self, id: u64) -> Option<&str> {
        self.users.get(&id).map(|u| u.name.as_str())
    }

    fn token(&mut self, t: Token) -> u64 {
        self.next_token += 1;
        self.tokens.insert(self.next_token, t);
        self.next_token
    }

    /// The key of a configured peer, if its interface and VRF exist.
    fn resolve(&self, p: &PeerKey) -> (SessionKey, bool) {
        let vrf = self.ifaces.vrf(&p.vrf);
        let i = p.interface.as_ref().map(|n| self.ifaces.by_name(n));
        // An interface implies its VRF.
        let vrf = if p.vrf == "default" {
            i.flatten().map(|i| i.vrf).or(vrf)
        } else {
            vrf
        };
        let key = SessionKey {
            peer: p.peer,
            local: p.local,
            ifindex: i.flatten().map_or(0, |i| i.ifindex),
            vrf: vrf.unwrap_or_default(),
            multihop: p.multihop,
        };
        (key, vrf.is_some() && !matches!(i, Some(None)))
    }

    fn exists(&self, k: &SessionKey) -> bool {
        (k.vrf == VrfId::DEFAULT || self.ifaces.vrfs.contains_key(&k.vrf))
            && (k.ifindex == 0 || self.ifaces.get(k.ifindex).is_some())
    }

    /// The session of the previous process that this one goes on with.
    fn take_before(&mut self, key: &SessionKey, conf: Option<&PeerKey>) -> Option<Record> {
        let h = conf.map(hash);
        let is_bfd = conf.is_none_or(|c| c.mode == PeerMode::Bfd);
        let i = self
            .before
            .iter()
            .position(|r| h.is_some() && r.conf == h)
            .or_else(|| {
                // Those of configured peers are not for clients, see `waits`.
                let same =
                    |r: &Record| is_bfd && r.key == *key && (conf.is_some() || r.conf.is_none());
                self.before.iter().position(same)
            })
            .or_else(|| {
                let fits =
                    |r: &Record| conf.is_none() && r.conf.is_none() && compatible(&r.key, key);
                self.before.iter().position(fits)
            })?;
        Some(self.before.swap_remove(i))
    }

    /// Whether a client has to wait for the configuration, as its session is
    /// that of a configured peer.
    fn waits(&self, key: &SessionKey) -> bool {
        let mut fit = self.before.iter().filter(|r| compatible(&r.key, key));
        let first = fit.next();
        first.is_some() && first.into_iter().chain(fit).all(|r| r.conf.is_some())
    }

    fn create(&mut self, key: SessionKey, conf: Option<PeerKey>) -> u32 {
        let resume = self.take_before(&key, conf.as_ref());
        let id = loop {
            if let Some(r) = &resume {
                break r.s.discr;
            }
            let id = self.rng.u64() as u32;
            if id != 0
                && !self.before.iter().any(|r| r.s.discr == id)
                && !self.sessions.contains_key(&id)
                && !self.conf.reflectors.contains_key(&id)
            {
                break id;
            }
        };
        let mode = match conf.as_ref().map(|c| &c.mode) {
            Some(PeerMode::SbfdInit(d)) => Mode::SbfdInit(*d),
            Some(PeerMode::SbfdEcho) => Mode::SbfdEcho,
            _ => Mode::Async,
        };
        let s = Session::new(id, mode, Params::default(), Rng::new(self.rng.u64()));
        let e = Entry {
            s,
            key,
            conf,
            users: vec![],
            profile: None,
            source: None,
            bound: false,
            sock: None,
            echo: None,
            // What the clients of the previous process were told.
            told: if resume.is_some() {
                SessionState::Up
            } else {
                SessionState::Down
            },
            resume,
            saved: None,
        };
        self.sessions.insert(id, e);
        self.by_peer.entry(key.peer).or_default().push(id);
        id
    }

    fn remove(&mut self, id: u32, now: Instant) {
        let Some(e) = self.sessions.get_mut(&id) else {
            return;
        };
        // Tell the neighbor, so that it does not take this for a failure.
        if e.s.mode == Mode::Async && e.s.remote.discr != 0 {
            let mut out = vec![];
            e.s.configure(
                Params {
                    shutdown: true,
                    ..e.s.p.clone()
                },
                now,
                &mut out,
            );
            e.s.tick(now, &self.keys, &mut out);
            for o in out {
                if let Out::Control(b) = o {
                    let _ = e.send_control(&b, None);
                }
            }
        }
        self.close(id);
        self.forget(id);
        let e = self.sessions.remove(&id).unwrap();
        self.timers.cancel(&id);
        if let Some(v) = self.by_peer.get_mut(&e.key.peer) {
            v.retain(|x| *x != id);
            if v.is_empty() {
                self.by_peer.remove(&e.key.peer);
            }
        }
    }

    fn forget(&mut self, id: u32) {
        if let Some(Err(e)) = self.store.as_mut().map(|s| s.remove(id)) {
            debug!("saving sessions: {e}");
        }
    }

    /// Keep what the next process has to know if this one ends now.
    fn save(&mut self, id: u32) {
        let (Some(store), Some(e)) = (&mut self.store, self.sessions.get_mut(&id)) else {
            return;
        };
        if e.resume.is_some() {
            return;
        }
        let s = e.s.save(self.start, self.clock);
        if e.saved == s {
            return;
        }
        e.saved = s;
        match s {
            Some(s) => {
                let r = Record {
                    key: e.key,
                    conf: e.conf.as_ref().map(hash),
                    port: e.sock.as_ref().map_or(0, |s| s.2),
                    s,
                };
                if let Err(e) = store.put(&r) {
                    debug!("saving sessions: {e}");
                }
            }
            None => self.forget(id),
        }
    }

    /// Those that have not come back by now do not come back.
    fn end_return(&mut self, now: Instant) {
        self.before_until = None;
        for r in std::mem::take(&mut self.before) {
            self.forget(r.s.discr);
        }
        let waiting = |e: &&Entry| e.resume.is_some();
        let ids: Vec<u32> = self
            .sessions
            .values()
            .filter(waiting)
            .map(|e| e.s.discr)
            .collect();
        for id in ids {
            self.sessions.get_mut(&id).unwrap().resume = None;
            self.forget(id);
            self.refresh(id, now);
        }
        self.wait_no_more(now);
    }

    fn close(&mut self, id: u32) {
        let e = self.sessions.get_mut(&id).unwrap();
        for t in [e.sock.take().map(|s| s.1), e.echo.take().map(|s| s.token)]
            .into_iter()
            .flatten()
        {
            self.tokens.remove(&t);
        }
    }

    fn find(&self, key: &SessionKey) -> Option<u32> {
        let ids = self.by_peer.get(&key.peer)?;
        let ok = |id: &&u32| {
            let e = &self.sessions[id];
            // One that waits for its interface is known by its old key.
            let k = e.resume.as_ref().map_or(&e.key, |r| &r.key);
            let bound = e.bound || e.conf.is_none() || e.resume.is_some();
            e.s.mode == Mode::Async && bound && compatible(k, key)
        };
        ids.iter()
            .find(|id| self.sessions[id].key == *key)
            .or_else(|| ids.iter().find(ok))
            .copied()
    }

    /// Bring the sessions in line with the configuration, the clients and the
    /// interfaces.
    fn reconcile(&mut self, now: Instant) {
        self.dirty = false;
        // Peers that are no longer configured.
        let gone: Vec<u32> = self
            .sessions
            .iter()
            .filter(|(_, e)| {
                e.conf
                    .as_ref()
                    .is_some_and(|c| !self.conf.peers.contains_key(c))
            })
            .map(|x| *x.0)
            .collect();
        for id in gone {
            let e = self.sessions.get_mut(&id).unwrap();
            e.conf = None;
            match e.users.first() {
                Some((_, k)) => e.key = *k,
                None => self.remove(id, now),
            }
        }
        let have: HashMap<PeerKey, u32> = self
            .sessions
            .iter()
            .filter_map(|(i, e)| Some((e.conf.clone()?, *i)))
            .collect();
        for p in self.conf.peers.keys().cloned().collect::<Vec<_>>() {
            let (key, bound) = self.resolve(&p);
            // One that has not begun gives way to that of a client.
            let old = have.get(&p).filter(|id| {
                let e = &self.sessions[id];
                e.bound || e.resume.is_some() || !e.users.is_empty()
            });
            let id = match old {
                Some(id) => *id,
                None => match self
                    .find(&key)
                    .filter(|i| bound && p.mode == PeerMode::Bfd && self.sessions[i].conf.is_none())
                {
                    // A client was first.
                    Some(id) => {
                        if let Some(old) = have.get(&p) {
                            self.remove(*old, now);
                        }
                        let e = self.sessions.get_mut(&id).unwrap();
                        e.conf = Some(p.clone());
                        if key.local.is_some() && e.key.local != key.local {
                            e.key.local = key.local;
                            self.close(id);
                        }
                        id
                    }
                    None => match have.get(&p) {
                        Some(id) => *id,
                        None => self.create(key, Some(p)),
                    },
                },
            };
            let e = self.sessions.get_mut(&id).unwrap();
            if moved(&e.key, &key) {
                e.s.path_down(now);
                e.key = key;
                self.close(id);
            }
        }
        for id in self.sessions.keys().copied().collect::<Vec<_>>() {
            self.refresh(id, now);
        }
        self.wait_no_more(now);
        self.open_shared();
    }

    /// Try again what clients asked for too early.
    fn wait_no_more(&mut self, now: Instant) {
        for (user, key) in std::mem::take(&mut self.waiting) {
            self.attach(user, key, now);
        }
    }

    /// Parameters, sockets and whether the session can run.
    fn refresh(&mut self, id: u32, now: Instant) {
        let (p, profile) = self.params(id);
        let e = &self.sessions[&id];
        let bound = match &e.conf {
            // With an old key it waits for `reconcile`, which is due then.
            // Bound before that, it would go down there.
            Some(c) => {
                let (key, there) = self.resolve(c);
                there && !moved(&e.key, &key)
            }
            None => self.exists(&e.key),
        };
        let source = e.key.local.or_else(|| self.source(&e.key));
        let vrf = self.ifaces.vrf_name(e.key.vrf);
        let e = self.sessions.get_mut(&id).unwrap();
        let stale = e.source != source;
        (e.profile, e.source, e.bound, e.saved) = (profile, source, bound, None);
        let mut out = vec![];
        e.s.configure(p, now, &mut out);
        if !bound && e.resume.is_some() {
            return;
        }
        if !bound {
            e.s.path_down(now);
            self.close(id);
            self.timers.cancel(&id);
            return self.post(id, now);
        }
        if e.sock.is_none() {
            match e.udp(&vrf, &mut self.rng) {
                Ok((s, port)) => {
                    let t = self.token(Token::Session(id));
                    self.sessions.get_mut(&id).unwrap().sock = Some((s, t, port));
                }
                // The address may not be there yet. Tried again when an interface changes.
                Err(err) => debug!("session {}: {err}", e.key),
            }
        }
        let e = self.sessions.get_mut(&id).unwrap();
        if let Some(r) = e.resume.take() {
            e.s.resume(&r.s, now, self.start, self.clock);
        }
        if e.conf.as_ref().is_some_and(|c| c.srv6.is_some()) && self.raw6.is_none() {
            // IPPROTO_RAW: we write the IPv6 header.
            self.raw6 = Sock::raw(true, libc::IPPROTO_RAW as u8)
                .map_err(|e| info!("raw socket: {e}"))
                .ok();
        }
        if e.echo.is_some() && (stale || !e.s.p.echo) {
            let t = e.echo.take().unwrap().token;
            self.tokens.remove(&t);
            e.s.set_echo_ready(false, now);
        }
        if e.s.p.echo && e.echo.is_none() && !e.key.multihop && e.s.mode == Mode::Async {
            self.open_echo(id);
        }
        self.post(id, now);
    }

    fn open_echo(&mut self, id: u32) {
        let e = &self.sessions[&id];
        let Some(local) = e.source else { return };
        let Some(i) = self
            .ifaces
            .get(e.key.ifindex)
            .or_else(|| self.ifaces.owner(local, e.key.vrf))
        else {
            return;
        };
        if i.mac.len() != 6 || i.loopback {
            return;
        }
        let v6 = local.is_ipv6();
        let (ifindex, ours) = (i.ifindex, i.mac.clone());
        let sock = Sock::packet(if v6 { 0x86dd } else { 0x0800 }, ifindex).and_then(|s| {
            s.only_udp_ports(v6, [SINGLE_HOP_PORT, ECHO_PORT])
                .map(|_| s)
        });
        match sock {
            Ok(sock) => {
                let token = self.token(Token::Echo(id));
                self.sessions.get_mut(&id).unwrap().echo = Some(EchoIo {
                    sock,
                    token,
                    ifindex,
                    ours,
                    local,
                    neighbor: None,
                });
            }
            Err(e) => info!("echo socket: {e}"),
        }
    }

    /// Our address on the network that the peer is on.
    fn source(&self, k: &SessionKey) -> Option<IpAddr> {
        let ifs = self
            .ifaces
            .ifs
            .values()
            .filter(|i| i.vrf == k.vrf && (k.ifindex == 0 || i.ifindex == k.ifindex));
        match k.peer {
            IpAddr::V6(a) if is_link_local(a) => self
                .ifaces
                .get(k.ifindex)
                .and_then(link_local_of)
                .map(Into::into),
            _ => ifs
                .flat_map(|i| {
                    ipv4_of(i)
                        .map(|(a, l)| (IpAddr::from(a), l))
                        .chain(ipv6_of(i).map(|(a, l)| (a.into(), l)))
                })
                .filter(|(a, l)| Prefix::new(*a, *l).contains(k.peer))
                .max_by_key(|x| x.1)
                .map(|x| x.0),
        }
    }

    fn params(&self, id: u32) -> (Params, Option<String>) {
        let e = &self.sessions[&id];
        let profile = |s: &Settings| s.profile.as_ref().and_then(|p| self.conf.profiles.get(p));
        let asked: Vec<&SessionParams> = e
            .users
            .iter()
            .filter_map(|(u, k)| self.users.get(u)?.sessions.get(k))
            .collect();
        let cpi = !asked.is_empty() && asked.iter().all(|a| a.control_plane_independent);
        if let Some(s) = e.conf.as_ref().and_then(|c| self.conf.peers.get(c)) {
            return (
                Params {
                    cpi,
                    ..s.resolve(profile(s))
                },
                s.profile.clone(),
            );
        }
        let mut best: Option<(Params, Option<String>)> = None;
        for s in asked.into_iter().map(Settings::of_client) {
            let p = s.resolve(profile(&s));
            match &mut best {
                None => best = Some((p, s.profile)),
                Some((b, name)) => {
                    // The multiplier goes with the interval it was chosen for.
                    if p.min_tx < b.min_tx {
                        (b.min_tx, b.mult) = (p.min_tx, p.mult);
                    }
                    b.min_rx = b.min_rx.min(p.min_rx);
                    b.min_ttl = b.min_ttl.min(p.min_ttl);
                    if name.is_none() {
                        *name = s.profile;
                    }
                }
            }
        }
        let (p, name) = best.unwrap_or_default();
        (Params { cpi, ..p }, name)
    }

    /// Listen where there are sessions, and nowhere else.
    fn open_shared(&mut self) {
        let mut want = std::collections::HashSet::new();
        for e in self.sessions.values().filter(|e| e.bound) {
            let (vrf, v6) = (e.key.vrf, e.key.peer.is_ipv6());
            match e.s.mode {
                Mode::Async if e.key.multihop => drop(want.insert((vrf, Port::Multi, v6))),
                Mode::Async => {
                    want.insert((vrf, Port::Single, v6));
                    want.insert((vrf, Port::Echo, v6));
                }
                Mode::SbfdEcho => drop(want.insert((vrf, Port::Echo, v6))),
                Mode::SbfdInit(_) => {}
            }
        }
        want.extend(
            self.conf
                .reflectors
                .values()
                .map(|a| (VrfId::DEFAULT, Port::Sbfd, a.is_ipv6())),
        );
        if module_api::kernel::vrfs_are_new() {
            // For neighbors with link-local addresses in VRFs.
            let more: Vec<_> = want.iter().filter(|w| w.2 && matches!(w.1, Port::Single | Port::Echo)).map(|w| (VrfId::DEFAULT, w.1, true)).collect();
            want.extend(more);
        }
        let old: Vec<_> = self
            .shared
            .keys()
            .filter(|k| !want.contains(k))
            .copied()
            .collect();
        for k in old {
            let (_, t) = self.shared.remove(&k).unwrap();
            self.tokens.remove(&t);
        }
        for k in want {
            if self.shared.contains_key(&k) {
                continue;
            }
            let (vrf, port, v6) = k;
            let open = || -> io::Result<Sock> {
                let s = Sock::udp(v6)?
                    .reuse()?
                    .ttl(255)?
                    .control_traffic()?
                    .buffers(1 << 20)?;
                let s = if vrf == VrfId::DEFAULT {
                    s
                } else {
                    s.device(&self.ifaces.vrf_name(vrf))?
                };
                s.port(match port {
                    Port::Single => SINGLE_HOP_PORT,
                    Port::Multi => MULTIHOP_PORT,
                    Port::Echo => ECHO_PORT,
                    Port::Sbfd => SBFD_PORT,
                })
            };
            match open() {
                Ok(s) => {
                    let t = self.token(Token::Shared(vrf, port, v6));
                    self.shared.insert(k, (s, t));
                }
                Err(e) => module_api::error!("cannot listen ({port:?}): {e}"),
            }
        }
    }

    /// Run something on a session and deal with the consequences.
    fn with(
        &mut self,
        id: u32,
        now: Instant,
        f: impl FnOnce(&mut Session, &Filters, &mut Vec<Out>),
    ) {
        let Some(e) = self.sessions.get_mut(&id) else {
            return;
        };
        let mut out = vec![];
        f(&mut e.s, &self.keys, &mut out);
        for o in out {
            let r = match &o {
                Out::Control(b) => e.send_control(b, self.raw6.as_ref()),
                Out::Echo => match &e.echo {
                    Some(EchoIo {
                        sock,
                        neighbor: Some(n),
                        ours,
                        local,
                        ..
                    }) => {
                        let t = (now - self.start).as_micros() as u64;
                        sock.write(&echo_frame(ours[..].try_into().unwrap_or_default(), *n, *local, &echo_payload(id, t)))
                            .map(drop)
                    }
                    _ => Err(io::ErrorKind::NotConnected.into()),
                },
            };
            if let Err(err) = r {
                e.s.stats.tx_fail += 1;
                if self.conf.debug.contains("network") {
                    debug!("sending to {}: {err}", e.key);
                }
            }
        }
        self.post(id, now);
    }

    /// Restart the timer and report a new state.
    fn post(&mut self, id: u32, now: Instant) {
        let Some(e) = self.sessions.get_mut(&id) else {
            return;
        };
        match e.s.deadline(now).filter(|_| e.bound) {
            Some(t) => {
                if self.timers.get(&id) != Some(t) {
                    self.timers.set(id, t);
                }
            }
            None => self.timers.cancel(&id),
        }
        self.save(id);
        let Some(e) = self.sessions.get_mut(&id) else {
            return;
        };
        let state = reported(&e.s);
        if state == e.told {
            return;
        }
        let previous = std::mem::replace(&mut e.told, state);
        if e.s.p.log || self.conf.debug.contains("peer") {
            info!(
                "session {} changed from {previous} to {state}: {}",
                e.key, e.s.diag
            );
        }
        for (u, k) in &e.users {
            if let Some(u) = self.users.get_mut(u) {
                e.s.stats.notified += 1;
                (u.sink)(BfdEvent {
                    key: *k,
                    state,
                    previous,
                    diag: e.s.diag,
                    remote_control_plane_independent: e.s.remote.cpi,
                });
            }
        }
    }

    fn register(&mut self, user: u64, key: SessionKey, params: SessionParams, now: Instant) {
        let Some(u) = self.users.get_mut(&user) else {
            return;
        };
        u.sessions.insert(key, params);
        self.attach(user, key, now);
        self.open_shared();
    }

    /// Give a client the session that it has asked for.
    fn attach(&mut self, user: u64, key: SessionKey, now: Instant) {
        if self.waiting.contains(&(user, key)) {
            return;
        }
        let same = self.by_peer.get(&key.peer).into_iter().flatten();
        let id = match same
            .copied()
            .find(|id| self.sessions[id].users.contains(&(user, key)))
        {
            Some(id) => id,
            None if self.find(&key).is_none() && self.waits(&key) => {
                return self.waiting.push((user, key));
            }
            None => {
                let id = self.find(&key).unwrap_or_else(|| self.create(key, None));
                let e = self.sessions.get_mut(&id).unwrap();
                e.users.push((user, key));
                if e.conf.is_none() {
                    // Take over what an earlier client left open.
                    e.key.local = e.key.local.or(key.local);
                    if e.key.ifindex == 0 {
                        e.key.ifindex = key.ifindex;
                    }
                }
                let state = e.told;
                let ev = BfdEvent {
                    key,
                    state,
                    previous: state,
                    diag: e.s.diag,
                    remote_control_plane_independent: e.s.remote.cpi,
                };
                (self.users.get_mut(&user).unwrap().sink)(ev);
                id
            }
        };
        self.refresh(id, now);
    }

    fn deregister(&mut self, user: u64, key: &SessionKey, now: Instant) {
        if let Some(u) = self.users.get_mut(&user) {
            u.sessions.remove(key);
        }
        self.waiting.retain(|x| *x != (user, *key));
        let ids = self.by_peer.get(&key.peer).cloned().unwrap_or_default();
        for id in ids {
            let e = self.sessions.get_mut(&id).unwrap();
            let n = e.users.len();
            e.users.retain(|x| *x != (user, *key));
            if e.users.len() == n {
                continue;
            }
            if e.users.is_empty() && e.conf.is_none() {
                self.remove(id, now);
            } else {
                self.refresh(id, now);
            }
        }
    }

    fn bad(&self, from: SocketAddr, why: &str) {
        if self.conf.debug.contains("network") {
            debug!("packet from {from} dropped: {why}");
        }
    }

    fn control(
        &mut self,
        vrf: VrfId,
        multihop: bool,
        m: &proto_rt::Meta,
        data: &[u8],
        now: Instant,
    ) {
        let Ok((p, auth, whole)) = Packet::parse(data) else {
            return self.bad(m.src, "malformed");
        };
        let ttl = m.ttl.unwrap_or(0);
        if !multihop && ttl != 255 {
            return self.bad(m.src, "TTL is not 255");
        }
        let peer = m.src.ip();
        let fits = |e: &Entry| {
            e.key.peer == peer
                && e.key.vrf == vrf
                && e.key.multihop == multihop
                && e.s.mode == Mode::Async
                && (e.key.ifindex == 0 || multihop || e.key.ifindex == m.ifindex)
                && (e.key.local.is_none() || m.dst.is_none() || e.key.local == m.dst)
        };
        let id = if p.your_discr != 0 {
            self.sessions
                .get(&p.your_discr)
                .filter(|e| fits(e))
                .map(|_| p.your_discr)
        } else {
            self.by_peer
                .get(&peer)
                .and_then(|v| v.iter().find(|i| fits(&self.sessions[i])).copied())
        };
        let Some(id) = id else {
            return self.bad(m.src, "no session");
        };
        let e = self.sessions.get_mut(&id).unwrap();
        if multihop && ttl < e.s.p.min_ttl {
            e.s.stats.rx_bad += 1;
            return self.bad(m.src, "TTL too low");
        }
        self.with(id, now, |s, keys, out| {
            s.receive(&p, auth, whole, now, keys, out)
        });
    }

    /// Something for port 3785 through the IP stack.
    fn echo_port(&mut self, vrf: VrfId, m: &proto_rt::Meta, data: &[u8], now: Instant) {
        if let Some((discr, _)) = parse_echo(data) {
            // From a neighbor that relies on us to return it, rather than on our
            // kernel. Only for neighbors, and never twice.
            let ids = self.by_peer.get(&m.src.ip());
            let known = ids.is_some_and(|v| {
                v.iter()
                    .any(|i| self.sessions[i].key.vrf == vrf && self.sessions[i].s.p.echo_rx != 0)
            });
            if known && m.ttl == Some(255) && !self.sessions.contains_key(&discr) {
                if let Some((s, _)) = self.shared.get(&(vrf, Port::Echo, m.src.is_ipv6())) {
                    let _ = s.send(
                        data,
                        m.src,
                        SendOpt {
                            src: m.dst,
                            ifindex: m.ifindex,
                            ttl: Some(254),
                        },
                    );
                }
            }
        } else if let Ok((p, a, w)) = Packet::parse(data) {
            // An S-BFD echo that the network has returned.
            if self
                .sessions
                .get(&p.your_discr)
                .is_some_and(|e| e.s.mode == Mode::SbfdEcho && p.my_discr == p.your_discr)
            {
                self.with(p.your_discr, now, |s, keys, out| {
                    s.receive(&p, a, w, now, keys, out)
                });
            }
        }
    }

    fn reflector(&self, m: &proto_rt::Meta, data: &[u8]) {
        let Ok((p, None, _)) = Packet::parse(data) else {
            return self.bad(m.src, "malformed or authenticated");
        };
        match self.conf.reflectors.get(&p.your_discr) {
            Some(a) if Some(*a) == m.dst => {
                if let Some((s, _)) = self.shared.get(&(VrfId::DEFAULT, Port::Sbfd, a.is_ipv6())) {
                    let _ = s.send(
                        &reflect(&p, true),
                        m.src,
                        SendOpt {
                            src: Some(*a),
                            ..Default::default()
                        },
                    );
                }
            }
            _ => self.bad(m.src, "not our S-BFD discriminator"),
        }
    }

    fn frame(&mut self, id: u32, b: &[u8], now: Instant) {
        let Some(f) = parse_frame(b) else { return };
        let Some(e) = self.sessions.get_mut(&id) else {
            return;
        };
        let Some(io) = &mut e.echo else { return };
        if f.dst_port == SINGLE_HOP_PORT && f.src == e.key.peer && io.neighbor != Some(f.src_mac) {
            io.neighbor = Some(f.src_mac);
            self.with(id, now, |s, _, _| s.set_echo_ready(true, now));
        } else if f.dst_port == ECHO_PORT && f.src == io.local && f.src_mac[..] != io.ours[..] {
            if let Some((_, sent)) = parse_echo(f.data).filter(|x| x.0 == id) {
                let rtt = (now - self.start).saturating_sub(Duration::from_micros(sent));
                self.with(id, now, |s, _, _| s.echo_returned(rtt, now));
            }
        }
    }

    /// Sessions that a `show` or `clear` command is about. `w`: the words after
    /// `bfd`. Returns the remaining words as well.
    fn select<'a>(&self, mut w: &'a [&'a str]) -> Result<(Vec<u32>, &'a [&'a str]), CmdError> {
        let mut vrf = None;
        if let ["vrf", v, rest @ ..] = w {
            (vrf, w) = (Some(*v), rest);
        }
        let in_vrf = |e: &&Entry| vrf.is_none_or(|v| v == "all" || self.vrf_of(e) == v);
        let all = || self.sessions.values().filter(in_vrf);
        match w {
            ["peers", rest @ ..] => {
                let mut v: Vec<&Entry> = all().collect();
                v.sort_by_key(|e| e.key);
                Ok((v.iter().map(|e| e.s.discr).collect(), rest))
            }
            ["bfd-name", n, rest @ ..] => {
                let e = all()
                    .find(|e| {
                        e.conf
                            .as_ref()
                            .is_some_and(|c| c.name.as_deref() == Some(n))
                    })
                    .ok_or("Unable to find the peer")?;
                Ok((vec![e.s.discr], rest))
            }
            ["peer", a, rest @ ..] => {
                let peer: IpAddr = cli::parse(a, "address")?;
                let (mut multihop, mut local, mut ifname, mut i) = (false, None, None, 0);
                while i < rest.len() {
                    match (rest[i], rest.get(i + 1)) {
                        ("multihop", _) => (multihop, i) = (true, i + 1),
                        ("local-address", Some(a)) => {
                            (local, i) = (Some(cli::parse::<IpAddr>(a, "address")?), i + 2)
                        }
                        ("interface", Some(n)) => (ifname, i) = (Some(n.to_string()), i + 2),
                        _ => break,
                    }
                }
                let ok = |e: &&Entry| {
                    e.key.peer == peer
                        && (!multihop || e.key.multihop)
                        && (local.is_none() || e.key.local == local)
                        && (ifname.is_none() || self.interface_of(e) == ifname)
                };
                let e = all().find(ok).ok_or("Unable to find the peer")?;
                Ok((vec![e.s.discr], &rest[i..]))
            }
            _ => Err(CmdError::Unknown),
        }
    }
}

type Render<T> = fn(&Manager, &Entry, Instant) -> T;

const PEER_SETTINGS: [(&str, &str); 14] = [
    (
        "detect-multiplier (1-255)",
        "Packets that may be lost in a row before the session goes down",
    ),
    (
        "receive-interval (10-4294967)",
        "Shortest interval in ms at which we can receive",
    ),
    (
        "transmit-interval (10-4294967)",
        "Shortest interval in ms at which we want to send",
    ),
    ("shutdown", "Disable the session"),
    ("passive-mode", "Wait for the neighbor to begin"),
    (
        "log-session-changes",
        "Log when the session goes up or down",
    ),
    (
        "minimum-ttl (1-254)",
        "Lowest TTL accepted in multihop sessions",
    ),
    ("echo-mode", "Send echo packets"),
    ("echo-interval (10-4294967)", "Both echo intervals in ms"),
    (
        "echo transmit-interval (10-4294967)",
        "Interval in ms at which we send echo packets",
    ),
    (
        "echo receive-interval <disabled|(10-4294967)>",
        "Shortest interval in ms at which we return echo packets",
    ),
    (
        "authentication key-chain NAME",
        "Authenticate packets with a key chain",
    ),
    (
        "authentication algorithm meticulous",
        "Increase the sequence number with every packet",
    ),
    ("profile BFDPROF", "Use the settings of a profile"),
];

const fn commands() -> [Command; 38] {
    let mut c = [Command::config(Section::Top, "bfd", "Configure BFD peers"); 38];
    let mut i = 0;
    while i < 14 {
        c[1 + i] = Command::config(Section::BfdPeer, PEER_SETTINGS[i].0, PEER_SETTINGS[i].1);
        if i < 13 {
            c[15 + i] =
                Command::config(Section::BfdProfile, PEER_SETTINGS[i].0, PEER_SETTINGS[i].1);
        }
        i += 1;
    }
    c[28] = Command::config(
        Section::Bfd,
        "peer <A.B.C.D|X:X::X:X> [bfd-mode <bfd|sbfd-echo|sbfd-init>] [bfd-name NAME] [multihop] [local-address <A.B.C.D|X:X::X:X>] [vrf NAME] [interface IFNAME] [remote-discr (1-4294967295)] [srv6-source-ipv6 X:X::X:X] [srv6-encap-data LINE...]",
        "Configure a peer",
    );
    c[29] = Command::config(
        Section::Bfd,
        "profile BFDPROF",
        "Configure settings that peers can share",
    );
    c[30] = Command::config(
        Section::Bfd,
        "sbfd reflector source-address X:X::X:X discriminator LINE...",
        "Answer S-BFD packets",
    );
    c[31] = Command::config(
        Section::Top,
        "debug bfd <distributed|network|peer|zebra>",
        "Log details",
    );
    c[32] = Command::exec(
        "show bfd [vrf NAME] peers [<brief|counters>] [json]",
        "BFD sessions",
    );
    c[33] = Command::exec(
        "show bfd [vrf NAME] peer <A.B.C.D|X:X::X:X> [{multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME}] [counters] [json]",
        "One BFD session",
    );
    c[34] = Command::exec(
        "show bfd [vrf NAME] bfd-name NAME [counters] [json]",
        "One S-BFD session",
    );
    c[35] = Command::exec(
        "show bfd sbfd reflector",
        "S-BFD discriminators we answer to",
    );
    c[36] = Command::exec(
        "clear bfd [vrf NAME] <peers|peer <A.B.C.D|X:X::X:X> [{multihop|local-address <A.B.C.D|X:X::X:X>|interface IFNAME}]|bfd-name NAME> counters",
        "Set counters to zero",
    );
    c[37] = Command::exec("show debugging bfd", "What is being logged");
    c
}

impl Protocol for Manager {
    type Input = Input;
    const NAME: &'static str = "bfd";
    const COMMANDS: &'static [Command] = &commands();

    fn wants(l: &ConfigLine) -> bool {
        l.parent(0) == Some("bfd")
            || l.path.is_empty() && (l.line == "bfd" || l.line.starts_with("debug bfd "))
    }
    fn runs(l: &ConfigLine) -> bool {
        // Not profiles alone.
        let peer = |s: &str| s.starts_with("peer ") || s.starts_with("sbfd ");
        l.parent(0) == Some("bfd") && peer(l.parent(1).unwrap_or(&l.words().1.join(" ")))
    }
    const WORD: Option<&'static str> = Some("bfd");

    fn idle_command(line: &str) -> Result<String, CmdError> {
        let (l, json) = match line.strip_suffix(" json") {
            Some(l) => (l, true),
            None => (line, false),
        };
        match l {
            _ if !l.starts_with("show bfd ") => Err(CmdError::Unknown),
            _ if json => Ok("[]\n".into()),
            _ if l.ends_with(" peers") => Ok("BFD Peers:\n".into()),
            _ => Ok(String::new()),
        }
    }

    fn on_start(ctx: &Context, me: &Arc<Lazy<Self>>) -> Vec<Subscription> {
        vec![ctx.services().provide::<dyn Bfd>(Arc::new(Service {
            me: Arc::downgrade(me),
            next: AtomicU64::new(1),
        }))]
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Manager> {
        // BFD has no routes; the name only identifies the connection.
        let rib = ctx
            .connect_rib(Proto::Bfd, me.rib_sink())
            .map_err(io::Error::other)?;
        rib.subscribe(rib_api::Subscription {
            interfaces: true,
            vrfs: true,
            ..Default::default()
        })
        .map_err(io::Error::other)?;
        let path = ctx.state_dir().join("bfd-sessions");
        let (store, before) = match Store::open(&path, ctx.restarted()) {
            Ok((s, b)) => (Some(s), b),
            Err(e) => {
                warn!("{}: {e}; sessions do not survive a restart", path.display());
                (None, vec![])
            }
        };
        if !before.is_empty() {
            info!("going on with {} sessions", before.len());
        }
        Ok(Manager::assemble(rib, store, before))
    }

    fn rib(&mut self, ev: RibEvent, _now: Instant) {
        self.ifaces.update(&ev);
        self.dirty = true;
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Connect(id, name, sink) => drop(self.users.insert(
                id,
                User {
                    name,
                    sink,
                    sessions: BTreeMap::new(),
                },
            )),
            Input::Register(id, k, p) => self.register(id, k, p, now),
            Input::Deregister(id, k) => self.deregister(id, &k, now),
            Input::Disconnect(id) => {
                let keys: Vec<SessionKey> = self
                    .users
                    .get(&id)
                    .map_or(vec![], |u| u.sessions.keys().copied().collect());
                keys.iter().for_each(|k| self.deregister(id, k, now));
                self.users.remove(&id);
                self.open_shared();
            }
        }
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        let w = |s: &Sock, token| Watch {
            fd: s.fd(),
            token,
            write: false,
        };
        out.extend(self.shared.values().map(|(s, t)| w(s, *t)));
        for e in self.sessions.values() {
            if let (Mode::SbfdInit(_), Some((s, t, _))) = (e.s.mode, &e.sock) {
                out.push(w(s, *t));
            }
            if let Some(x) = &e.echo {
                out.push(w(&x.sock, x.token));
            }
        }
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let mut buf = [0u8; 1600];
        for _ in 0..BURST {
            match self.tokens.get(&token) {
                Some(&Token::Shared(vrf, port, v6)) => {
                    let Some((s, _)) = self.shared.get(&(vrf, port, v6)) else {
                        return;
                    };
                    let Ok(Some(m)) = s.recv(&mut buf) else {
                        return;
                    };
                    let d = &buf[..m.len];
                    let vrf = self.ifaces.get(m.ifindex).map_or(vrf, |i| i.vrf);
                    match port {
                        Port::Single => self.control(vrf, false, &m, d, now),
                        Port::Multi => self.control(vrf, true, &m, d, now),
                        Port::Echo => self.echo_port(vrf, &m, d, now),
                        Port::Sbfd => self.reflector(&m, d),
                    }
                }
                Some(&Token::Session(id)) => {
                    let Some((s, ..)) = self.sessions.get(&id).and_then(|e| e.sock.as_ref()) else {
                        return;
                    };
                    // Also returns errors such as "port unreachable", which is why
                    // it goes on after one.
                    let m = match s.recv(&mut buf) {
                        Ok(Some(m)) => m,
                        Ok(None) => return,
                        Err(_) => continue,
                    };
                    if let Ok((p, a, w)) = Packet::parse(&buf[..m.len]) {
                        if p.your_discr == id
                            && self.sessions[&id].s.mode == Mode::SbfdInit(p.my_discr)
                            && m.src.ip() == self.sessions[&id].key.peer
                        {
                            self.with(id, now, |s, keys, out| s.receive(&p, a, w, now, keys, out));
                        }
                    }
                }
                Some(&Token::Echo(id)) => {
                    let Some(e) = self.sessions.get(&id).and_then(|e| e.echo.as_ref()) else {
                        return;
                    };
                    let Ok(Some(n)) = e.sock.read(&mut buf) else {
                        return;
                    };
                    self.frame(id, &buf[..n], now);
                }
                None => return,
            }
        }
    }

    fn deadline(&self) -> Option<Instant> {
        if self.dirty {
            Some(self.start)
        } else {
            self.timers
                .next()
                .into_iter()
                .chain(self.before_until)
                .min()
        }
    }

    fn tick(&mut self, now: Instant) {
        if self.dirty {
            // An interface can get a new MAC address or index.
            let stale = |e: &Entry| {
                e.echo
                    .as_ref()
                    .is_some_and(|x| self.ifaces.get(x.ifindex).is_none_or(|i| i.mac != x.ours))
            };
            for id in self
                .sessions
                .values()
                .filter(|e| stale(e))
                .map(|e| e.s.discr)
                .collect::<Vec<_>>()
            {
                let e = self.sessions.get_mut(&id).unwrap();
                e.s.set_echo_ready(false, now);
                let t = e.echo.take().unwrap().token;
                self.tokens.remove(&t);
            }
            self.reconcile(now);
        }
        if self.before_until.is_some_and(|t| t <= now) {
            self.end_return(now);
        }
        while let Some(id) = self.timers.pop(now) {
            self.with(id, now, |s, keys, out| s.tick(now, keys, out));
        }
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let (_, w) = l.words();
        match l.section() {
            Section::Top if w.starts_with(&["key", "chain"]) => self.keys.configure(l),
            Section::KeyChain | Section::Key => self.keys.configure(l),
            _ => self.conf.configure(l),
        }
    }

    fn apply(&mut self, now: Instant) {
        self.reconcile(now);
    }

    fn running_config(&self) -> String {
        self.conf.render()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split_whitespace().collect();
        let (w, json) = cli::strip(&w, "json");
        match w {
            ["show", "debugging"] | ["show", "debugging", "bfd"] => Ok("BFD debugging status:\n"
                .to_string()
                + &self
                    .conf
                    .debug
                    .iter()
                    .map(|d| format!("  {d} debugging is on.\n"))
                    .collect::<String>()),
            ["show", "bfd", "distributed"] => Ok("The BFD data plane is not distributed.\n".into()),
            ["show", "bfd", "sbfd", "reflector"] | ["show", "sbfd", "reflector"] => {
                let l = self.conf.reflectors.iter().map(|(d, a)| {
                    format!("  sbfd reflector source-address {a} discriminator {d}\n")
                });
                Ok("sbfd reflector discriminator :\n".to_string() + &l.collect::<String>())
            }
            ["clear", "bfd", rest @ ..] => {
                let (ids, ["counters"]) = self.select(rest)? else {
                    return Err(CmdError::Unknown);
                };
                ids.iter()
                    .for_each(|i| self.sessions.get_mut(i).unwrap().s.stats = Default::default());
                Ok(String::new())
            }
            ["show", "bfd", rest @ ..] => {
                let one = !rest.contains(&"peers");
                let (ids, what) = self.select(rest)?;
                let all: Vec<&Entry> = ids.iter().map(|i| &self.sessions[i]).collect();
                let (text, value): (Render<String>, Render<serde_json::Value>) = match what {
                    [] => (Manager::show_peer, Manager::show_peer_json),
                    ["counters"] => (
                        |m, e, _| m.show_counters(e),
                        |m, e, _| m.show_counters_json(e),
                    ),
                    ["brief"] if !one => {
                        return cli::show(
                            json,
                            || all.iter().map(|e| self.show_brief_json(e)).collect(),
                            || self.show_brief(&all),
                        );
                    }
                    _ => return Err(CmdError::Unknown),
                };
                cli::show(
                    json,
                    || {
                        if one {
                            value(self, all[0], now)
                        } else {
                            all.iter().map(|e| value(self, e, now)).collect()
                        }
                    },
                    || {
                        format!("BFD Peer{}:\n", if one { "" } else { "s" })
                            + &all.iter().map(|e| text(self, e, now)).collect::<String>()
                    },
                )
            }
            _ => Err(CmdError::Unknown),
        }
    }

    fn stop(&mut self, why: Stop, now: Instant) {
        // Before a restart neighbors are left in the dark for a moment, which is
        // shorter than most detection times and otherwise a real failure.
        if why == Stop::Shutdown {
            for id in self.sessions.keys().copied().collect::<Vec<_>>() {
                self.remove(id, now);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::packet::Digest;
    use crate::session::Saved;
    use rib_api::{InterfaceInfo, RibClosed, RouteBatch};

    struct NoRib;
    impl RibClient for NoRib {
        fn submit(&self, _: RouteBatch) -> Result<(), RibClosed> {
            Ok(())
        }
        fn subscribe(&self, _: rib_api::Subscription) -> Result<(), RibClosed> {
            Ok(())
        }
        fn track_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
            Ok(())
        }
    }

    fn peer() -> (PeerKey, SessionKey) {
        let peer = PeerKey {
            peer: "127.0.0.2".parse().unwrap(),
            local: Some("127.0.0.1".parse().unwrap()),
            interface: Some("lo".into()),
            mode: PeerMode::Bfd,
            name: None,
            multihop: false,
            vrf: "default".into(),
            srv6: None,
        };
        let key = SessionKey {
            peer: peer.peer,
            local: peer.local,
            ifindex: 1,
            vrf: VrfId::DEFAULT,
            multihop: false,
        };
        (peer, key)
    }

    fn before(conf: Option<&PeerKey>) -> Manager {
        let before = Record {
            key: peer().1,
            conf: conf.map(hash),
            port: 50000,
            s: Saved {
                discr: 7,
                remote_discr: 8,
                remote_diag: 0,
                remote_mult: 3,
                remote_min_tx: 1_000_000,
                remote_min_rx: 1_000_000,
                remote_min_echo_rx: 0,
                remote_demand: false,
                remote_cpi: false,
                used_tx: 1_000_000,
                used_rx: 1_000_000,
                polling: false,
                since: clock(),
                seq_tx: 0,
                how: Digest::Rfc,
            },
        };
        Manager::assemble(Arc::new(NoRib), None, vec![before])
    }

    fn lo() -> RibEvent {
        RibEvent::Interface(InterfaceInfo {
            ifindex: 1,
            name: "lo".into(),
            vrf: VrfId::DEFAULT,
            mtu: 65536,
            mac: vec![0; 6],
            admin_up: true,
            oper_up: true,
            kind: String::new(),
            parent: 0,
            speed: None,
            loopback: true,
            broadcast: false,
            pointopoint: false,
            multicast: false,
            addrs: vec![],
        })
    }

    /// The new process hears of its interface and its configuration, and what a
    /// client wants of it, in any order. The session goes on in each.
    #[test]
    fn returns_whatever_comes_first() {
        let (conf, key) = peer();
        for order in ["cir", "cri", "irc", "icr", "ric", "rci"] {
            for reconcile in [false, true] {
                let mut m = before(Some(&conf));
                let now = Instant::now();
                let (tx, rx) = std::sync::mpsc::channel();
                let sink = Box::new(move |e: BfdEvent| tx.send(e).unwrap());
                m.input(Input::Connect(1, "rip".into(), sink), now);
                for what in order.chars() {
                    match what {
                        'c' => {
                            m.conf.peers.insert(conf.clone(), Settings::default());
                            m.apply(now);
                        }
                        'i' => m.rib(lo(), now),
                        _ => {
                            let k = SessionKey { local: None, ..key };
                            m.input(Input::Register(1, k, SessionParams::default()), now);
                        }
                    }
                    if reconcile {
                        m.tick(now);
                    }
                }
                m.tick(now);
                let ids: Vec<u32> = m.sessions.keys().copied().collect();
                assert_eq!(ids, [7], "{order}");
                let e = &m.sessions[&7];
                assert_eq!((e.s.state, e.key), (SessionState::Up, key), "{order}");
                assert_eq!(
                    (e.users.len(), &e.conf),
                    (1, &Some(conf.clone())),
                    "{order}"
                );
                let told: Vec<_> = rx.try_iter().map(|e| e.state).collect();
                assert_eq!(told, [SessionState::Up], "{order}");
            }
        }
    }

    /// A peer that is no longer configured does not keep a client waiting for ever.
    #[test]
    fn a_client_waits_only_so_long() {
        let (conf, key) = peer();
        let mut m = before(Some(&conf));
        let now = Instant::now();
        m.input(Input::Connect(1, "rip".into(), Box::new(|_| {})), now);
        m.rib(lo(), now);
        m.input(Input::Register(1, key, SessionParams::default()), now);
        m.tick(now);
        assert!(m.sessions.is_empty());
        m.tick(now + RETURN + Duration::from_secs(1));
        let e = m.sessions.values().next().unwrap();
        assert_ne!(e.s.discr, 7);
        assert_eq!((m.sessions.len(), e.bound, e.users.len()), (1, true, 1));
    }

    /// Without a previous process: one session, even if the client is first.
    #[test]
    fn one_session_whatever_comes_first() {
        let (conf, key) = peer();
        let mut m = Manager::assemble(Arc::new(NoRib), None, vec![]);
        let now = Instant::now();
        m.input(Input::Connect(1, "rip".into(), Box::new(|_| {})), now);
        let k = SessionKey { local: None, ..key };
        m.input(Input::Register(1, k, SessionParams::default()), now);
        m.conf.peers.insert(conf.clone(), Settings::default());
        m.apply(now);
        m.rib(lo(), now);
        m.tick(now);
        assert_eq!(m.sessions.len(), 1);
        let e = m.sessions.values().next().unwrap();
        assert_eq!((&e.conf, e.key.local), (&Some(conf), key.local));
    }
}
