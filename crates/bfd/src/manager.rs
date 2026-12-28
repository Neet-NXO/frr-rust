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
use proto_rt::sock::setopt;
use proto_rt::ifaces::{ipv4_of, ipv6_of, is_link_local, link_local_of};
use module_api::handover::{In, Out as ToNext};
use proto_rt::{cli, Handle, Ifaces, Lazy, Protocol, Rng, SendOpt, Sock, Timers, Watch};
use rib_api::{Mac, Prefix, Proto, RibClient, RibEvent, VrfId};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{Hash, Hasher};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{channel, Sender};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

mod handover;

pub const SBFD_PORT: u16 = 7784;
const SINGLE_HOP_PORT: u16 = 3784;
const MULTIHOP_PORT: u16 = 4784;
/// With hundreds of sessions, waking up for each packet takes more time than reading it. So when
/// they come one after the other, what has arrived is read this often. It is less than what it
/// can take in any case until a process gets its turn.
const REST: Duration = Duration::from_millis(2);
/// Packets read from a socket before other work gets a turn.
const BURST: usize = 256;
/// After a restart, how long the configuration, the clients and the interfaces
/// have to come back until a session of before is taken for gone.
const RETURN: Duration = Duration::from_secs(10);
/// How long clients of the previous process have to ask for their sessions again. It is
/// done in no time, unless one is replaced itself just then.
const CLIENTS_RETURN: Duration = Duration::from_secs(60);
/// Marks the numbers of those clients of the previous process.
const BEFORE: u64 = 1 << 63;

pub enum Input {
    Connect(u64, String, EventSink),
    Disconnect(u64),
    Register(u64, SessionKey, SessionParams),
    Deregister(u64, SessionKey),
    /// The connection to a RIB that has come back.
    Rib(Arc<dyn RibClient>),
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
    /// `None`: a client of the previous process that has not come back yet.
    sink: Option<EventSink>,
    sessions: BTreeMap<SessionKey, Asked>,
}

/// What a client asked for, and what it was told last.
struct Asked {
    params: SessionParams,
    told: SessionState,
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
    /// It was up when the previous process died: if it is not any more, clients have to hear of
    /// that when they come back. Who they were is not known; these have come back since.
    was_up: Option<BTreeSet<String>>,
    /// What the store has. Key and port change only in [`Manager::refresh`].
    saved: Option<(Saved, Option<Mac>)>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
#[repr(u16)]
enum Port {
    Single = SINGLE_HOP_PORT,
    Multi = MULTIHOP_PORT,
    Echo = ECHO_PORT,
    Sbfd = SBFD_PORT,
}

impl Port {
    /// For the packets of ordinary sessions.
    fn is_control(self) -> bool {
        matches!(self, Port::Single | Port::Multi)
    }
}

/// Whether this process has the sockets.
#[derive(Clone, Copy, PartialEq)]
enum Phase {
    /// Not yet: the old one does.
    Waits,
    Works,
    /// The next one has them too. This one only goes on sending.
    Held,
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
    /// What to wait for, as long as `next_token` and the number of tokens stay the same: there
    /// can be hundreds of sessions and thousands of packets a second. The sockets for control
    /// packets are the last, and here is how many others there are.
    watched: RefCell<((u64, usize), Vec<Watch>, usize)>,
    /// When control packets have been there last, and until when nobody waits for more.
    heard: Option<Instant>,
    rest: Option<Instant>,
    /// Sockets for control packets that had more than was read at a time.
    unread: BTreeSet<u64>,
    /// Whether the last socket read, of any kind, had more than that.
    more: bool,
    raw6: Option<Sock>,
    /// Closes sockets, see [`Manager::close_echo`].
    closer: Option<Sender<Sock>>,
    rng: Rng,
    /// Interfaces or the configuration changed.
    dirty: bool,
    phase: Phase,
    /// Echo packets carry the time since then.
    start: Instant,
    /// Those of before have waited for this process to begin.
    begun: Instant,
    store: Option<Store>,
    state_file: PathBuf,
    /// Sessions of the previous process that nobody has asked for yet.
    before: Vec<Record>,
    before_until: Option<Instant>,
    /// What clients asked for that belongs to a configured peer of the previous
    /// process, until the configuration is there.
    waiting: Vec<(u64, SessionKey)>,
    /// Until when clients of the previous process can come back.
    clients_until: Option<Instant>,
    rib: Arc<dyn RibClient>,
    /// What a RIB that has come back says, until it answers to the number.
    news: Option<(u64, Ifaces)>,
    /// Connects to the next RIB, elsewhere, and sends [`Input::Rib`].
    reconnect: Box<dyn Fn(Weak<dyn RibClient>)>,
}

/// May two keys mean the same session? Unspecified parts match anything.
fn compatible(a: &SessionKey, b: &SessionKey) -> bool {
    a.peer == b.peer
        && a.vrf == b.vrf
        && a.multihop == b.multihop
        && (a.local.is_none() || b.local.is_none() || a.local == b.local)
        && (a.ifindex == 0 || b.ifindex == 0 || a.ifindex == b.ifindex)
}

/// How the first version of the store denoted a configured peer.
pub fn hash(p: &PeerKey) -> u64 {
    let mut h = std::hash::DefaultHasher::new();
    p.hash(&mut h);
    h.finish()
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
    fn assemble(rib: Arc<dyn RibClient>, before: Vec<Record>) -> Manager {
        let now = Instant::now();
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
            watched: Default::default(),
            heard: None,
            rest: None,
            unread: BTreeSet::new(),
            more: false,
            raw6: None,
            closer: None,
            rng: Rng::from_system(),
            dirty: false,
            phase: Phase::Works,
            start: now,
            begun: now,
            store: None,
            state_file: PathBuf::new(),
            before_until: (!before.is_empty()).then(|| now + RETURN),
            clients_until: (!before.is_empty()).then(|| now + CLIENTS_RETURN),
            before,
            waiting: vec![],
            rib,
            news: None,
            reconnect: Box::new(|_| {}),
        }
    }

    /// What the previous process has left, if `resume`.
    fn open_store(&mut self, resume: bool) -> Vec<Record> {
        match Store::open(&self.state_file, resume) {
            Ok((s, before)) => {
                self.store = Some(s);
                before
            }
            Err(e) => {
                warn!("{}: {e}; sessions do not survive a restart", self.state_file.display());
                vec![]
            }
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
    /// Does the session go through this interface? If none was given, the one that has our address.
    fn uses(&self, e: &Entry, name: &str) -> bool {
        match (self.interface_of(e), e.key.local.or(e.source)) {
            (Some(n), _) => n == name,
            (None, Some(a)) => self.ifaces.by_name(name).is_some_and(|i| i.addrs.iter().any(|x| x.addr == a)),
            _ => false,
        }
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
        let numbers = conf.map(|c| [c.number(), hash(c)]);
        let is_bfd = conf.is_none_or(|c| c.mode == PeerMode::Bfd);
        let i = self
            .before
            .iter()
            .position(|r| r.conf.is_some_and(|c| numbers.is_some_and(|n| n.contains(&c))))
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
            was_up: resume.as_ref().map(|_| BTreeSet::new()),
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
        let echo = e.echo.as_ref().filter(|_| e.s.echo_active).and_then(|x| x.neighbor);
        let s = e.s.save().map(|s| (s, echo));
        if e.saved == s {
            return;
        }
        e.saved = s;
        match s {
            Some((s, echo)) => {
                let r = Record {
                    key: e.key,
                    conf: e.conf.as_ref().map(PeerKey::number),
                    port: e.sock.as_ref().map_or(0, |s| s.2),
                    s,
                    echo,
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
        if let Some((_, t, _)) = self.sessions.get_mut(&id).unwrap().sock.take() {
            self.tokens.remove(&t);
        }
        self.close_echo(id);
    }

    /// When the kernel closes a packet socket it waits for all processors, 10 ms and more for
    /// each. Neighbors would not hear of us for so long, so another thread does it.
    fn close_echo(&mut self, id: u32) {
        let Some(x) = self.sessions.get_mut(&id).unwrap().echo.take() else { return };
        self.tokens.remove(&x.token);
        let closer = self.closer.get_or_insert_with(|| {
            let (tx, rx) = channel::<Sock>();
            let all = move || rx.into_iter().for_each(drop);
            if let Err(e) = std::thread::Builder::new().name("bfd-close".into()).spawn(all) {
                debug!("closing sockets: {e}");
            }
            tx
        });
        // Without that thread it comes back and is closed here.
        let _ = closer.send(x.sock);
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
        if self.phase == Phase::Waits {
            return;
        }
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
            if r.echo.is_some() && e.s.p.echo {
                self.open_echo(id);
            }
            let e = self.sessions.get_mut(&id).unwrap();
            if let Some(x) = &mut e.echo {
                x.neighbor = r.echo;
                e.s.set_echo_ready(true, now);
            }
            e.s.resume(&r.s, now);
        }
        let e = self.sessions.get_mut(&id).unwrap();
        if e.conf.as_ref().is_some_and(|c| c.srv6.is_some()) && self.raw6.is_none() {
            // IPPROTO_RAW: we write the IPv6 header.
            self.raw6 = Sock::raw(true, libc::IPPROTO_RAW as u8)
                .map_err(|e| info!("raw socket: {e}"))
                .ok();
        }
        if e.echo.is_some() && (stale || !e.s.p.echo) {
            e.s.set_echo_ready(false, now);
            self.close_echo(id);
        }
        let e = &self.sessions[&id];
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
            .filter_map(|(u, k)| Some(&self.users.get(u)?.sessions.get(k)?.params))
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
            self.unread.remove(&t);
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
                // Room for what arrives while one process takes the place of another. Without
                // privilege the above has to do.
                let _ = setopt(s.socket(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(4 << 20));
                s.port(port as u16)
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

    fn control_sockets(&self) -> Vec<u64> {
        self.shared.iter().filter(|x| x.0.1.is_control()).map(|x| x.1.1).collect()
    }

    /// All packets that are there, but not for ever if somebody floods us.
    fn read_all(&mut self, token: u64, now: Instant) {
        for _ in 0..64 {
            self.ready(token, now);
            if !self.more {
                break;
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
        self.carry_out(id, now, f);
        self.post(id, now);
    }

    /// Run something on a session and send what it wants to be sent.
    fn carry_out(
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
            let Some(User { sink: Some(sink), sessions, .. }) = self.users.get_mut(u) else { continue };
            e.s.stats.notified += 1;
            let told = sessions.get_mut(k).map(|a| std::mem::replace(&mut a.told, state));
            sink(BfdEvent {
                key: *k,
                state,
                previous: told.unwrap_or(previous),
                diag: e.s.diag,
                remote_control_plane_independent: e.s.remote.cpi,
            });
        }
    }

    fn register(&mut self, user: u64, key: SessionKey, params: SessionParams, now: Instant) {
        let Some(u) = self.users.get_mut(&user) else {
            return;
        };
        match u.sessions.get_mut(&key) {
            Some(a) => a.params = params,
            None => drop(u.sessions.insert(key, Asked { params, told: SessionState::Down })),
        }
        self.attach(user, key, now);
        self.open_shared();
    }

    /// Give a client the session that it has asked for.
    fn attach(&mut self, user: u64, key: SessionKey, now: Instant) {
        if self.waiting.contains(&(user, key)) {
            return;
        }
        let same = self.by_peer.get(&key.peer).into_iter().flatten();
        if let Some(id) = same.copied().find(|id| self.sessions[id].users.contains(&(user, key))) {
            return self.refresh(id, now);
        }
        let before = self.come_back(user, &key);
        if before.is_none() && self.find(&key).is_none() && self.waits(&key) {
            return self.waiting.push((user, key));
        }
        let id = before.map(|b| b.0).or_else(|| self.find(&key)).unwrap_or_else(|| self.create(key, None));
        let e = self.sessions.get_mut(&id).unwrap();
        e.users.push((user, key));
        if e.conf.is_none() {
            // Take over what an earlier client left open.
            e.key.local = e.key.local.or(key.local);
            if e.key.ifindex == 0 {
                e.key.ifindex = key.ifindex;
            }
        }
        let u = self.users.get_mut(&user).unwrap();
        let was_up = e.was_up.as_mut().is_some_and(|back| back.insert(u.name.clone()));
        let state = e.told;
        let previous = before.map(|b| b.1).or(was_up.then_some(SessionState::Up)).unwrap_or(state);
        let ev = BfdEvent {
            key,
            state,
            previous,
            diag: e.s.diag,
            remote_control_plane_independent: e.s.remote.cpi,
        };
        if let Some(a) = u.sessions.get_mut(&key) {
            a.told = state;
        }
        if let Some(sink) = &mut u.sink {
            sink(ev);
        }
        self.refresh(id, now);
    }

    /// If this is what a client of the same name had asked the previous process for, it takes
    /// its place. Returns the session, and what the client was told last.
    fn come_back(&mut self, user: u64, key: &SessionKey) -> Option<(u32, SessionState)> {
        let name = &self.users.get(&user)?.name;
        let same = |u: &u64| self.users.get(u).is_some_and(|u| u.sink.is_none() && u.name == *name);
        let ids = self.by_peer.get(&key.peer)?;
        let all = || {
            let users = ids.iter().flat_map(|id| self.sessions[id].users.iter().map(|u| (*id, *u)));
            users.filter(|(_, (u, k))| same(u) && compatible(k, key))
        };
        let (id, old) = all().find(|(_, u)| u.1 == *key).or_else(|| all().next())?;
        self.sessions.get_mut(&id)?.users.retain(|u| *u != old);
        let u = self.users.get_mut(&old.0)?;
        let told = u.sessions.remove(&old.1)?.told;
        if u.sessions.is_empty() {
            self.users.remove(&old.0);
        }
        Some((id, told))
    }

    /// A client is gone, with all that it has asked for.
    fn leave(&mut self, user: u64, now: Instant) {
        let keys: Vec<SessionKey> = self.users.get(&user).map_or(vec![], |u| u.sessions.keys().copied().collect());
        keys.iter().for_each(|k| self.deregister(user, k, now));
        self.users.remove(&user);
        self.open_shared();
    }

    /// Clients of the previous process that have not come back by now do not come back.
    fn end_clients_return(&mut self, now: Instant) {
        self.clients_until = None;
        self.sessions.values_mut().for_each(|e| e.was_up = None);
        let gone: Vec<u64> = self.users.iter().filter(|u| u.1.sink.is_none()).map(|u| *u.0).collect();
        gone.into_iter().for_each(|u| self.leave(u, now));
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
            if self.phase == Phase::Works && self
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
                let sent = self.start + Duration::from_micros(sent);
                let rtt = (sent >= self.begun).then(|| now.saturating_duration_since(sent));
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
                let named = |e: &&Entry| e.conf.as_ref().is_some_and(|c| c.name.as_deref() == Some(n));
                Ok((all().filter(named).map(|e| e.s.discr).collect(), rest))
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
                        && (local.is_none() || e.key.local.or(e.source) == local)
                        && ifname.as_ref().is_none_or(|n| self.uses(e, n))
                };
                let e = all().find(ok).ok_or("Unable to find the peer")?;
                Ok((vec![e.s.discr], &rest[i..]))
            }
            _ => Err(CmdError::Unknown),
        }
    }
}

fn subscribe(rib: &dyn RibClient) -> Result<(), rib_api::RibClosed> {
    rib.subscribe(rib_api::Subscription { interfaces: true, vrfs: true, ..Default::default() })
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
        let rib = ctx.connect_rib(Proto::Bfd, me.rib_sink()).map_err(io::Error::other)?;
        subscribe(&*rib).map_err(io::Error::other)?;
        let mut m = Manager::assemble(rib, vec![]);
        m.state_file = ctx.state_dir().join("bfd-sessions");
        if ctx.takes_over() {
            m.phase = Phase::Waits;
        } else {
            let before = m.open_store(ctx.restarted());
            if !before.is_empty() {
                info!("going on with {} sessions", before.len());
                m.before_until = Some(m.start + RETURN);
                m.clients_until = Some(m.start + CLIENTS_RETURN);
            }
            m.before = before;
        }
        m.reconnect = Box::new(move |old| {
            let (c, me) = (ctx.clone(), me.clone());
            let wait = move || {
                // Until it has been replaced, or this has ended.
                while old.strong_count() > 0 {
                    match c.connect_rib(Proto::Bfd, me.rib_sink()) {
                        Ok(r) => {
                            me.send(Input::Rib(r));
                            return;
                        }
                        Err(_) => std::thread::sleep(Duration::from_millis(100)),
                    }
                }
            };
            if let Err(e) = ctx.spawn("bfd-rib", wait) {
                ctx.fail(format!("no connection to the RIB: {e}"));
            }
        });
        Ok(m)
    }

    const SURVIVES_RIB: bool = true;

    fn rib(&mut self, ev: RibEvent, _now: Instant) {
        match ev {
            RibEvent::Closed => {
                self.news = None;
                return (self.reconnect)(Arc::downgrade(&self.rib));
            }
            RibEvent::Synced(n) => match self.news.take_if(|x| x.0 == n) {
                Some(news) => self.ifaces = news.1,
                None => return,
            },
            ev => match &mut self.news {
                Some(n) => return n.1.update(&ev),
                None => self.ifaces.update(&ev),
            },
        }
        self.dirty = true;
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Connect(id, name, sink) => {
                self.users.insert(id, User { name, sink: Some(sink), sessions: BTreeMap::new() });
            }
            Input::Register(id, k, p) => self.register(id, k, p, now),
            Input::Deregister(id, k) => self.deregister(id, &k, now),
            Input::Disconnect(id) => self.leave(id, now),
            Input::Rib(r) => {
                // Until it has said everything, all is as before.
                self.next_token += 1;
                let n = self.next_token | 1 << 63;
                self.news = Some((n, Ifaces::default()));
                self.rib = r;
                if subscribe(&*self.rib).and_then(|()| self.rib.sync(n)).is_err() {
                    (self.reconnect)(Arc::downgrade(&self.rib));
                }
            }
        }
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        let mut list = self.watched.borrow_mut();
        // A new token is higher than all before.
        let now = (self.next_token, self.tokens.len());
        if list.0 != now {
            let w = |s: &Sock, token| Watch {
                fd: s.fd(),
                token,
                write: false,
            };
            let shared = |control| self.shared.iter().filter(move |x| x.0.1.is_control() == control).map(|(_, (s, t))| w(s, *t));
            list.0 = now;
            list.1.clear();
            list.1.extend(shared(false));
            for e in self.sessions.values() {
                if let (Mode::SbfdInit(_), Some((s, t, _))) = (e.s.mode, &e.sock) {
                    list.1.push(w(s, *t));
                }
                if let Some(x) = &e.echo {
                    list.1.push(w(&x.sock, x.token));
                }
            }
            list.2 = list.1.len();
            list.1.extend(shared(true));
        }
        out.extend_from_slice(if self.rest.is_some() { &list.1[..list.2] } else { &list.1 });
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let mut buf = [0u8; 1600];
        self.more = false;
        for n in 0..BURST {
            match self.tokens.get(&token) {
                Some(&Token::Shared(vrf, port, v6)) => {
                    let Some((s, _)) = self.shared.get(&(vrf, port, v6)) else {
                        return;
                    };
                    let Ok(Some(m)) = s.recv(&mut buf) else {
                        if port.is_control() {
                            self.unread.remove(&token);
                            if n > 0 {
                                let before = self.heard.replace(now);
                                // Not as long as there is something left anywhere.
                                self.rest = before.filter(|t| now - *t < 2 * REST && self.unread.is_empty()).map(|_| now + REST);
                            }
                        }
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
        self.more = true;
        if matches!(self.tokens.get(&token), Some(Token::Shared(_, port, _)) if port.is_control()) {
            self.unread.insert(token);
            self.rest = None;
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
                .chain(self.clients_until)
                .chain(self.rest)
                .min()
        }
    }

    fn tick(&mut self, now: Instant) {
        if self.rest.take().is_some() {
            self.control_sockets().into_iter().for_each(|t| self.ready(t, now));
        }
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
                self.sessions.get_mut(&id).unwrap().s.set_echo_ready(false, now);
                self.close_echo(id);
            }
            self.reconcile(now);
        }
        if self.before_until.is_some_and(|t| t <= now) {
            self.end_return(now);
        }
        if self.clients_until.is_some_and(|t| t <= now) {
            self.end_clients_return(now);
        }
        let mut read = false;
        while let Some(id) = self.timers.pop(now) {
            // Nobody is taken for silent whose packets are there already, after a command that took
            // long or if this process has not had its turn.
            if let Some(e) = self.sessions.get(&id).filter(|e| e.s.is_silent(now)) {
                let own = [e.sock.as_ref().map(|s| s.1), e.echo.as_ref().map(|x| x.token)];
                if !std::mem::replace(&mut read, true) {
                    let shared: Vec<u64> = self.shared.iter().filter(|x| x.0.1 != Port::Sbfd).map(|x| x.1.1).collect();
                    shared.into_iter().for_each(|t| self.read_all(t, now));
                }
                own.into_iter().flatten().for_each(|t| self.read_all(t, now));
            }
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
                // There may be none of this name.
                let one = !rest.iter().any(|x| matches!(*x, "peers" | "bfd-name"));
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

    const HANDOVER: u32 = 1;
    /// Until then failures are not noticed. A thousand sessions take a tenth of it.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(1);
    const SERVES: bool = true;

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut ToNext, now: Instant) -> Result<(), String> {
        self.share(now);
        self.write(to)
    }
    /// The deadlines are those of [`Manager::share`] then.
    fn overlap(&mut self, now: Instant) {
        while let Some(id) = self.timers.pop(now) {
            self.carry_out(id, now, |s, keys, out| s.send(now, keys, out));
            // The new one can die before it has written anything.
            self.save(id);
            if let Some(t) = self.sessions.get(&id).and_then(|e| e.s.send_at(now)) {
                self.timers.set(id, t);
            }
        }
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.timers.next()
    }
    /// Others rely on getting back what they send there. The state of our sessions has no part
    /// in it.
    fn overlap_watches(&self, out: &mut Vec<Watch>) {
        let back = self.shared.iter().filter(|(k, _)| matches!(k.1, Port::Echo | Port::Sbfd));
        out.extend(back.map(|(_, (s, t))| Watch { fd: s.fd(), token: *t, write: false }));
    }
    fn resume(&mut self, now: Instant) {
        self.go_on(now);
    }
    fn adopt(&mut self, from: &mut In, now: Instant) -> Result<(), String> {
        self.read(from)?;
        self.clients_until = Some(now + CLIENTS_RETURN);
        Ok(())
    }
    fn go(&mut self, now: Instant) {
        self.begun = now;
        self.go_on(now);
        // The old process no longer uses it.
        self.open_store(false);
        self.sessions.keys().copied().collect::<Vec<_>>().into_iter().for_each(|id| self.save(id));
        self.dirty = true;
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

    /// Passes on what it was asked to answer to.
    pub struct NoRib(pub Option<std::sync::mpsc::Sender<u64>>);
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
        fn sync(&self, n: u64) -> Result<(), RibClosed> {
            self.0.as_ref().map_or(Ok(()), |tx| tx.send(n)).map_err(|_| RibClosed)
        }
    }

    pub fn peer() -> (PeerKey, SessionKey) {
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

    pub fn before(conf: Option<&PeerKey>) -> Manager {
        let before = Record {
            key: peer().1,
            conf: conf.map(PeerKey::number),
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
                since: Instant::now(),
                seq_tx: 0,
                how: Digest::Rfc,
            },
            echo: None,
        };
        Manager::assemble(Arc::new(NoRib(None)), vec![before])
    }

    pub fn lo() -> RibEvent {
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
        let mut m = Manager::assemble(Arc::new(NoRib(None)), vec![]);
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

    /// A session with a neighbor, 7, and a socket for its packets that other tests do not have.
    fn listening(now: Instant) -> (Manager, u64, impl Fn(u32)) {
        let mut m = before(None);
        m.rib(lo(), now);
        m.input(Input::Connect(1, "ospf".into(), Box::new(|_| {})), now);
        m.input(Input::Register(1, peer().1, SessionParams::default()), now);
        m.tick(now);
        let sock = Sock::udp(false).unwrap().control_traffic().unwrap().port(0).unwrap();
        setopt(sock.socket(), libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, &(4 << 20)).unwrap();
        let to = SocketAddr::new(peer().1.local.unwrap(), sock.local_addr().unwrap().port());
        let token = m.token(Token::Shared(VrfId::DEFAULT, Port::Single, false));
        m.shared.insert((VrfId::DEFAULT, Port::Single, false), (sock, token));
        let s = std::net::UdpSocket::bind("127.0.0.2:0").unwrap();
        s.set_ttl(255).unwrap();
        // The neighbor says something to a session.
        let say = move |to_whom| {
            let p = Packet { diag: 0, state: SessionState::Up, flags: 0, mult: 3, my_discr: 8, your_discr: to_whom, min_tx: 1_000_000, min_rx: 1_000_000, min_echo_rx: 0 };
            assert_eq!(s.send_to(&p.write(), to).unwrap(), 24);
        };
        (m, token, say)
    }
    /// Whether it would be woken up by a packet.
    fn waits(m: &Manager) -> bool {
        let mut w = vec![];
        m.watches(&mut w);
        w.iter().any(|w| m.control_sockets().contains(&w.token))
    }

    /// When there are many packets they are not read one by one, but always before a session
    /// ends because there was none.
    #[test]
    fn reads_before_it_judges() {
        let now = Instant::now();
        let ms = |n| now + Duration::from_millis(n);
        let (mut m, token, say) = listening(now);
        let say = || say(7);
        let heard = |m: &Manager| m.sessions[&7].s.stats.rx;
        assert!(waits(&m));
        // One now and then.
        for t in [100, 200] {
            say();
            m.ready(token, ms(t));
            assert!(waits(&m));
        }
        assert_eq!(heard(&m), 2);
        say();
        m.ready(token, ms(201));
        assert!(!waits(&m) && m.deadline().unwrap() <= ms(203));
        say();
        // The process has not had its turn for a long time.
        m.tick(ms(201) + m.sessions[&7].s.detection_time());
        assert_eq!((heard(&m), m.sessions[&7].s.state), (4, SessionState::Up));
        assert!(waits(&m));
        say();
        say();
        m.ready(token, ms(9000));
        say();
        m.ready(token, ms(9001));
        assert!(!waits(&m));
        // Nothing more comes.
        m.tick(ms(9003));
        assert!(waits(&m) && m.sessions[&7].s.state == SessionState::Up);
        m.tick(ms(9001) + m.sessions[&7].s.detection_time());
        assert_eq!((heard(&m), m.sessions[&7].s.state), (7, SessionState::Down));
    }

    /// Also when there is more than it reads at a time.
    #[test]
    fn leaves_nothing_behind() {
        let now = Instant::now();
        let ms = |n| now + Duration::from_millis(n);
        let (mut m, token, say) = listening(now);
        let state = |m: &Manager| (m.sessions[&7].s.stats.rx, m.sessions[&7].s.state);
        let much = || (0..4 * BURST).for_each(|_| say(99));
        say(7);
        m.ready(token, ms(100));
        // It does not rest before it has read all.
        much();
        say(7);
        for i in 0..4 {
            m.ready(token, ms(101 + i));
            assert!(waits(&m) && m.rest.is_none());
        }
        assert_eq!(state(&m).0, 1);
        m.ready(token, ms(103));
        assert_eq!(state(&m).0, 2);
        say(7);
        m.ready(token, ms(104));
        assert!(!waits(&m));
        // Whether it rests or not.
        let long = m.sessions[&7].s.detection_time();
        much();
        say(7);
        m.tick(ms(104) + long);
        assert_eq!(state(&m), (4, SessionState::Up));
        m.rest = None;
        much();
        say(7);
        m.tick(ms(104) + 2 * long);
        assert_eq!(state(&m), (5, SessionState::Up));
        m.tick(ms(104) + 3 * long);
        assert_eq!(state(&m), (5, SessionState::Down));
    }

    /// By what a session really uses, not only by what has been configured for it.
    #[test]
    fn found_by_address_and_interface() {
        let now = Instant::now();
        let mut m = Manager::assemble(Arc::new(NoRib(None)), vec![]);
        for l in module_api::config::parse("bfd\n peer 127.0.0.2\n peer 127.0.0.9 bfd-mode sbfd-init bfd-name x local-address 127.0.0.1 remote-discr 77\n") {
            m.configure(&l, now).unwrap();
        }
        let RibEvent::Interface(i) = lo() else { unreachable!() };
        let addrs = vec![rib_api::InterfaceAddr { addr: "127.0.0.1".parse().unwrap(), len: 8, peer: None }];
        m.rib(RibEvent::Interface(InterfaceInfo { addrs, ..i }), now);
        m.reconcile(now);
        m.sessions.values_mut().filter(|e| e.key.local.is_none()).for_each(|e| e.source = Some("127.0.0.1".parse().unwrap()));
        let mut ask = |line: &str| m.command(line, now);
        for way in ["local-address 127.0.0.1", "interface lo", "interface lo local-address 127.0.0.1"] {
            assert!(ask(&format!("show bfd peer 127.0.0.2 {way}")).unwrap().contains("Local address: 127.0.0.1\n"), "{way}");
        }
        for way in ["local-address 127.0.0.3", "interface eth0", "multihop"] {
            assert!(ask(&format!("show bfd peer 127.0.0.2 {way}")).is_err(), "{way}");
        }
        let v: serde_json::Value = serde_json::from_str(&ask("show bfd peer 127.0.0.2 json").unwrap()).unwrap();
        assert_eq!((&v["local"], &v["rtt-max"], &v["authentication"]["configured"]), (&"127.0.0.1".into(), &0.into(), &false.into()));
        assert!(v["transmit-interval-actual"].is_u64());
        // A list, even if there is none of this name.
        assert_eq!(ask("show bfd bfd-name y").unwrap(), "BFD Peers:\n");
        assert_eq!(ask("show bfd bfd-name y json").unwrap().trim(), "[]");
        assert!(ask("show bfd bfd-name y counters").is_ok());
        assert!(ask("show bfd bfd-name x json").unwrap().contains("127.0.0.9"));
    }

    /// What has come back is read before a session with echo packets ends, even if the main loop
    /// has not come to it because a command took long.
    #[test]
    fn reads_echo_before_it_judges() {
        if !testnet::available() {
            return;
        }
        let (a, b) = (testnet::Ns::new("a"), testnet::Ns::new("b"));
        testnet::link((&a, "eth0", "10.0.0.1/24"), (&b, "eth0", "10.0.0.2/24"));
        let mac = |ns: &testnet::Ns| -> Vec<u8> {
            ns.sh("cat /sys/class/net/eth0/address").trim().split(':').map(|x| u8::from_str_radix(x, 16).unwrap()).collect()
        };
        b.ip(&format!("neigh replace 10.0.0.1 lladdr {} dev eth0", a.sh("cat /sys/class/net/eth0/address").trim()));
        let (ours, theirs, ifindex) = (mac(&a), mac(&b), a.ifindex("eth0"));
        for (mult, by_command) in [(3, false), (1, true), (3, true)] {
            for echo in [false, true] {
                let (ours, theirs) = (ours.clone(), theirs.clone());
                let r = a.run(move || {
                    let now = Instant::now();
                    let ms = |n| now + Duration::from_millis(n);
                    let mut m = Manager::assemble(Arc::new(NoRib(None)), vec![]);
                    let conf = if echo {
                        format!("bfd\n peer 10.0.0.2 local-address 10.0.0.1 interface eth0\n  echo-mode\n  echo-interval 50\n  detect-multiplier {mult}\n")
                    } else {
                        format!("bfd\n peer 10.0.0.1 bfd-mode sbfd-echo bfd-name x local-address 10.0.0.1\n  transmit-interval 50\n  receive-interval 50\n  detect-multiplier {mult}\n")
                    };
                    for l in module_api::config::parse(&conf) {
                        m.configure(&l, now).unwrap();
                    }
                    let RibEvent::Interface(i) = lo() else { unreachable!() };
                    m.rib(RibEvent::Interface(i.clone()), now);
                    let addrs = vec![rib_api::InterfaceAddr { addr: "10.0.0.1".parse().unwrap(), len: 24, peer: None }];
                    m.rib(RibEvent::Interface(InterfaceInfo { ifindex, name: "eth0".into(), mac: ours, loopback: false, addrs, ..i }), now);
                    m.tick(now);
                    let id = *m.sessions.keys().next().unwrap();
                    let token = if echo {
                        let e = m.sessions.get_mut(&id).unwrap();
                        e.echo.as_mut().unwrap().neighbor = Some(theirs[..].try_into().unwrap());
                        e.s.set_echo_ready(true, now);
                        for state in [SessionState::Down, SessionState::Init, SessionState::Up] {
                            let p = Packet { diag: 0, state, flags: 0, mult: 3, my_discr: 8, your_discr: id, min_tx: 1_000_000, min_rx: 1_000_000, min_echo_rx: 50_000 };
                            m.with(id, now, |s, k, o| s.receive(&p, None, &[], now, k, o));
                        }
                        m.tick(now);
                        m.sessions[&id].echo.as_ref().unwrap().token
                    } else {
                        m.shared[&(VrfId::DEFAULT, Port::Echo, false)].1
                    };
                    let there = || std::thread::sleep(Duration::from_millis(30));
                    there();
                    m.ready(token, ms(20));
                    let s = |m: &Manager| (m.sessions[&id].s.state, m.sessions[&id].s.stats.echo_tx, m.sessions[&id].s.stats.echo_rx);
                    assert_eq!(s(&m), (SessionState::Up, 1, 1));
                    if by_command {
                        // One more is sent, and then something takes long.
                        m.tick(ms(50));
                        assert_eq!(s(&m), (SessionState::Up, 2, 1));
                        there();
                        m.tick(ms(400));
                    } else {
                        for t in 21..175 {
                            if m.deadline().unwrap() <= ms(t) {
                                m.tick(ms(t));
                                there();
                            }
                        }
                    }
                    let before = s(&m);
                    m.ready(token, ms(401));
                    (before, s(&m).2)
                });

                assert_eq!(r.0.0, SessionState::Up, "{mult} {by_command} {echo}: {r:?}");
            }
        }
    }
}
