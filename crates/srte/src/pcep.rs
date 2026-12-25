//! Sessions with path computation elements. Does no IO and has no clock.
//!
//! The owner says what candidate paths there are ([`Engine::update`]), and the
//! engine keeps every server informed. What servers want is in [`Engine::out`]
//! and becomes effective with the owner's next `update`, which it has to call
//! after having done all that.

use crate::config::{self, Constraints, Options, PolicyKey};
use crate::packet::{self, frame, Body, Capabilities, Hop, Message, Object, Status};
use crate::policy::{Created, PathInfo, PathKey};
use module_api::{debug, warn};
use proto_rt::{Rng, Timers};
use rib_api::Labels;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime};

/// For connecting and for each step of opening a session (RFC 5440, 6.2).
const PATIENCE: Duration = Duration::from_secs(60);
const RECONNECT_MAX: u64 = 120;
/// How often a request without an answer is sent.
const TRIES: u32 = 4;
/// When a server that cannot tell about new paths is asked again.
const ASK_AGAIN: Duration = Duration::from_secs(60);
/// Strange messages within a minute that end a session.
const STRANGE: usize = 5;
/// Of paths that servers create, unless they say otherwise. As in FRR.
pub const CREATED_PREFERENCE: u32 = 255;
pub const CREATED_COLOR: u32 = 1;

const MAX_ID: u32 = (1 << 20) - 1;

pub mod close {
    pub const NO_REASON: u8 = 1;
    pub const DEAD: u8 = 2;
    pub const MALFORMED: u8 = 3;
    pub const UNKNOWN_REQUESTS: u8 = 4;
    pub const UNKNOWN_MESSAGES: u8 = 5;
}

/// How to reach a server.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Server {
    pub address: IpAddr,
    pub port: u16,
    pub precedence: u8,
    pub msd: u8,
    pub options: Options,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    /// Followed by [`Engine::connected`] or [`Engine::closed`].
    Connect(String),
    Disconnect(String),
    Send(String, Vec<u8>),
    /// Segments for a path that exists. None at all: it is not usable any more.
    Give(PathKey, Vec<Hop>, String),
    Create(PathKey, Created),
    Remove(PathKey),
    /// Nobody is responsible any more for anything that servers have said.
    Forget,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum State {
    #[default]
    Idle,
    Connecting,
    /// Whether the server accepts our settings, and we its.
    Opening { ours: bool, theirs: bool },
    Up,
}

#[derive(Serialize, Deserialize, Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub(crate) enum Timer {
    Reconnect(String),
    /// While not up.
    Patience(String),
    Keepalive(String),
    Dead(String),
    Request(String, u32),
    AskAgain(String),
    /// Another server takes over.
    Takeover,
    Forget,
}

#[derive(Clone, Debug)]
pub(crate) struct Request {
    pub key: PathKey,
    pub tries: u32,
}

pub struct Peer {
    pub server: Server,
    pub state: State,
    /// Failed attempts in a row.
    pub(crate) retries: u32,
    /// Hold times that the server prefers, for later sessions, too.
    pub(crate) asked: Option<(u8, u8)>,
    pub(crate) corrected: (bool, bool),
    /// What the server announced.
    pub keepalive: u8,
    pub dead: u8,
    pub can: Capabilities,
    pub(crate) session: u8,
    pub since: Option<SystemTime>,
    pub local: Option<SocketAddr>,
    pub(crate) ids: BTreeMap<PathKey, u32>,
    pub next_id: u32,
    pub next_request: u32,
    pub(crate) requests: BTreeMap<u32, Request>,
    /// Paths that it does not know, with what they were to satisfy.
    pub(crate) failed: BTreeMap<PathKey, Constraints>,
    /// What the present path had to satisfy.
    pub(crate) computed: BTreeMap<PathKey, Constraints>,
    /// What it knows about paths.
    pub(crate) told: BTreeMap<PathKey, Vec<Object>>,
    /// Paths that it does not want to be responsible for.
    pub(crate) returned: BTreeSet<PathKey>,
    /// Changes that it waits to hear about.
    pub(crate) changes: BTreeMap<PathKey, u32>,
    /// It was responsible and then lost.
    pub failed_before: bool,
    pub(crate) strange: VecDeque<Instant>,
    pub(crate) input: Vec<u8>,
    /// Messages sent and received, by kind. The first one is for unknown kinds.
    pub counters: [[u32; 14]; 2],
}

impl Peer {
    pub(crate) fn new(server: Server) -> Peer {
        Peer {
            server,
            state: State::Idle,
            retries: 0,
            asked: None,
            corrected: (false, false),
            keepalive: 0,
            dead: 0,
            can: Capabilities::default(),
            session: 0,
            since: None,
            local: None,
            ids: BTreeMap::new(),
            next_id: 1,
            next_request: 1,
            requests: BTreeMap::new(),
            failed: BTreeMap::new(),
            computed: BTreeMap::new(),
            told: BTreeMap::new(),
            returned: BTreeSet::new(),
            changes: BTreeMap::new(),
            failed_before: false,
            strange: VecDeque::new(),
            input: vec![],
            counters: [[0; 14]; 2],
        }
    }

    /// What we announce.
    pub fn capabilities(&self) -> Capabilities {
        let o = &self.server.options;
        Capabilities {
            stateful: Some(packet::CAN_UPDATE | if o.initiated { packet::CAN_INITIATE } else { 0 }),
            segments: Some((0, self.server.msd)),
            draft07: o.draft07,
            functions: None,
        }
    }
    pub fn hold_times(&self) -> (u8, u8) {
        let o = &self.server.options;
        self.asked.unwrap_or((o.timer(config::KEEPALIVE), o.timer(config::DEAD)))
    }
    /// It wants to know about all paths.
    fn stateful(&self) -> bool {
        self.can.stateful.is_some_and(|f| f & packet::CAN_UPDATE != 0)
    }

    fn id(&mut self, key: PathKey) -> u32 {
        if let Some(id) = self.ids.get(&key) {
            return *id;
        }
        let used: BTreeSet<u32> = self.ids.values().copied().collect();
        while used.contains(&self.next_id) {
            self.next_id = self.next_id % MAX_ID + 1;
        }
        let id = self.next_id;
        self.next_id = self.next_id % MAX_ID + 1;
        self.ids.insert(key, id);
        id
    }

    /// Count something strange. True if it was once too often.
    fn is_strange(&mut self, now: Instant) -> bool {
        while self.strange.front().is_some_and(|t| now.duration_since(*t) > Duration::from_secs(60)) {
            self.strange.pop_front();
        }
        self.strange.push_back(now);
        self.strange.len() > STRANGE
    }
}

pub struct Engine {
    pub peers: BTreeMap<String, Peer>,
    pub(crate) paths: BTreeMap<PathKey, PathInfo>,
    /// The server that is responsible for computed paths. It may be down, if
    /// others wait before they take over.
    pub best: Option<String>,
    /// Our addresses for the ends of paths.
    pub(crate) ids: (Option<IpAddr>, Option<IpAddr>),
    pub(crate) timers: Timers<Timer>,
    rng: Rng,
    pub debug: Arc<BTreeSet<&'static str>>,
    pub out: Vec<Out>,
}

fn secs(n: u8) -> Duration {
    Duration::from_secs(n.into())
}

/// The error (type and value) of a path that cannot be used.
fn unusable(hops: &[Hop]) -> Option<(u8, u8)> {
    if hops.iter().any(|h| h.label.is_none()) {
        Some((10, 15))
    } else if hops.len() > Labels::MAX {
        Some((10, 3))
    } else {
        None
    }
}

impl Engine {
    pub fn new(rng: Rng) -> Engine {
        Engine {
            peers: BTreeMap::new(),
            paths: BTreeMap::new(),
            best: None,
            ids: (None, None),
            timers: Timers::default(),
            rng,
            debug: Arc::default(),
            out: vec![],
        }
    }

    pub fn configure(&mut self, servers: BTreeMap<String, Server>, now: Instant) {
        let gone: Vec<String> = self.peers.keys().filter(|n| !servers.contains_key(*n)).cloned().collect();
        for n in &gone {
            self.end(n, Some(close::NO_REASON), now);
            self.peers.remove(n);
            self.timers.cancel_if(|t| matches!(t, Timer::Reconnect(p) | Timer::AskAgain(p) if *p == **n));
        }
        if self.best.as_ref().is_some_and(|b| gone.contains(b)) {
            self.choose(now);
        }
        for (name, server) in servers {
            let changed = match self.peers.get_mut(&name) {
                None => {
                    self.peers.insert(name.clone(), Peer::new(server));
                    self.connect(&name, now);
                    continue;
                }
                Some(p) => {
                    let new = Server { precedence: p.server.precedence, ..server.clone() };
                    let same = new == p.server;
                    p.server.precedence = server.precedence;
                    !same
                }
            };
            if changed {
                self.end(&name, Some(close::NO_REASON), now);
                let p = self.peers.get_mut(&name).unwrap();
                (p.server, p.asked, p.retries) = (server, None, 0);
                self.connect(&name, now);
            }
        }
        if self.peers.is_empty() && !gone.is_empty() {
            self.timers.cancel(&Timer::Forget);
            self.out.push(Out::Forget);
        }
        if self.timers.get(&Timer::Takeover).is_none() {
            self.choose(now);
        }
        self.sync_all(now);
    }

    /// Our router IDs.
    pub fn router(&mut self, v4: Option<IpAddr>, v6: Option<IpAddr>, now: Instant) {
        if self.ids != (v4, v6) {
            self.ids = (v4, v6);
            self.sync_all(now);
        }
    }

    /// The candidate paths that there are now.
    pub fn update(&mut self, paths: BTreeMap<PathKey, PathInfo>, now: Instant) {
        self.paths = paths;
        self.sync_all(now);
    }

    /// Be silent for so long without any server giving us up.
    pub(crate) fn will_pause(&mut self, time: Duration, now: Instant) {
        let short = |n: &String, p: &Peer| {
            let sent = self.timers.get(&Timer::Keepalive(n.clone()))?.checked_sub(secs(p.hold_times().0))?;
            Some(now + time > sent + secs(p.hold_times().1))
        };
        let names: Vec<String> = self.peers.iter().filter(|(n, p)| short(n, p) == Some(true)).map(|p| p.0.clone()).collect();
        names.iter().for_each(|n| self.send(n, Message::new(packet::KEEPALIVE, []), now));
    }

    /// End the session and start again.
    pub fn reset(&mut self, name: &str, now: Instant) {
        self.end(name, Some(close::NO_REASON), now);
        if let Some(p) = self.peers.get_mut(name) {
            p.retries = 0;
            self.connect(name, now);
        }
    }

    pub fn stop(&mut self, now: Instant) {
        let names: Vec<String> = self.peers.keys().cloned().collect();
        names.iter().for_each(|n| self.end(n, Some(close::NO_REASON), now));
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Reconnect(n) => self.connect(&n, now),
                Timer::Patience(n) => {
                    let error = match self.peers[&n].state {
                        State::Opening { theirs: false, .. } => Some((1, 2)),
                        State::Opening { .. } => Some((1, 7)),
                        _ => None,
                    };
                    if let Some((t, v)) = error {
                        self.error(&n, t, v, None, now);
                    }
                    self.end(&n, None, now);
                }
                Timer::Keepalive(n) => self.send(&n, Message::new(packet::KEEPALIVE, []), now),
                Timer::Dead(n) => {
                    warn!("pcep: {n}: no messages within {} seconds", self.peers[&n].dead);
                    self.end(&n, Some(close::DEAD), now);
                }
                Timer::Request(n, id) => self.unanswered(&n, id, now),
                Timer::AskAgain(n) => {
                    self.peers.get_mut(&n).unwrap().failed.clear();
                    self.sync(&n, false, now);
                }
                Timer::Takeover => {
                    self.choose(now);
                    self.sync_all(now);
                }
                Timer::Forget => {
                    warn!("pcep: no server for some time, removing what they have said");
                    self.out.push(Out::Forget);
                }
            }
        }
    }

    fn log(&self, kind: &str, text: impl FnOnce() -> String) {
        if self.debug.contains(kind) {
            debug!("pcep: {}", text());
        }
    }

    // Sessions.

    fn connect(&mut self, name: &str, now: Instant) {
        self.timers.cancel(&Timer::Reconnect(name.into()));
        self.peers.get_mut(name).unwrap().state = State::Connecting;
        self.timers.set(Timer::Patience(name.into()), now + PATIENCE);
        self.log("basic", || format!("{name}: connecting"));
        self.out.push(Out::Connect(name.into()));
    }

    pub fn connected(&mut self, name: &str, local: Option<SocketAddr>, now: Instant) {
        let Some(p) = self.peers.get_mut(name).filter(|p| p.state == State::Connecting) else { return };
        p.state = State::Opening { ours: false, theirs: false };
        p.local = local;
        (p.keepalive, p.dead) = (0, 0);
        p.input.clear();
        p.corrected = (false, false);
        p.session = p.session.wrapping_add(1);
        self.timers.set(Timer::Patience(name.into()), now + PATIENCE);
        self.open(name, now);
    }

    fn open(&mut self, name: &str, now: Instant) {
        let p = &self.peers[name];
        let (keepalive, dead) = p.hold_times();
        let open = Body::Open { keepalive, dead, session: p.session, can: p.capabilities() };
        self.send(name, Message::new(packet::OPEN, [open.into()]), now);
    }

    /// The connection could not be made, or is lost.
    pub fn closed(&mut self, name: &str, now: Instant) {
        if self.peers.get(name).is_some_and(|p| p.state != State::Idle) {
            self.end(name, None, now);
        }
    }

    /// End a session, telling why, unless the connection is gone or an error has been sent.
    fn end(&mut self, name: &str, why: Option<u8>, now: Instant) {
        let Some(p) = self.peers.get(name) else { return };
        let was = p.state;
        self.timers.cancel_if(|t| match t {
            Timer::Patience(n) | Timer::Keepalive(n) | Timer::Dead(n) | Timer::Request(n, _) | Timer::Reconnect(n) | Timer::AskAgain(n) => n == name,
            Timer::Takeover | Timer::Forget => false,
        });
        if was == State::Idle {
            return;
        }
        if let (Some(why), true) = (why, matches!(was, State::Opening { .. } | State::Up)) {
            self.send(name, Message::new(packet::CLOSE, [Body::Close(why).into()]), now);
            self.timers.cancel(&Timer::Keepalive(name.into()));
        }
        self.log("basic", || format!("{name}: disconnected"));
        self.out.push(Out::Disconnect(name.into()));
        let p = self.peers.get_mut(name).unwrap();
        p.state = State::Idle;
        p.since = None;
        p.input.clear();
        p.requests.clear();
        p.failed.clear();
        p.told.clear();
        p.returned.clear();
        p.changes.clear();
        p.strange.clear();
        // One, two, four ... seconds, and not all routers at once.
        let wait = Duration::from_secs((1 << p.retries.min(10)).min(RECONNECT_MAX));
        p.retries += 1;
        self.timers.set(Timer::Reconnect(name.into()), now + self.rng.jitter(wait, 75, 100));
        if was != State::Up {
            return;
        }
        warn!("pcep: session with {name} ended");
        let options = &self.peers[name].server.options;
        let (takeover, forget) = (options.timer(config::DELEGATION), options.timer(config::SESSION_TIMEOUT));
        if self.best.as_deref() == Some(name) {
            self.timers.set(Timer::Takeover, now + secs(takeover));
        }
        if !self.peers.values().any(|p| p.state == State::Up) {
            self.timers.set(Timer::Forget, now + secs(forget));
        }
    }

    /// Both sides agree.
    fn established(&mut self, name: &str, now: Instant) {
        let p = self.peers.get_mut(name).unwrap();
        p.state = State::Up;
        p.retries = 0;
        p.since = Some(SystemTime::now());
        if p.can.segments.is_none() {
            warn!("pcep: {name} does not say that it can compute paths of segments");
        }
        self.log("basic", || format!("{name}: session is up"));
        self.timers.cancel(&Timer::Patience(name.into()));
        self.timers.cancel(&Timer::Forget);
        // Others wait for the one that went down, except better ones.
        let better = |a: &Peer, b: &Peer| a.server.precedence <= b.server.precedence;
        let waiting = self.timers.get(&Timer::Takeover).and(self.best.clone()).filter(|b| b != name);
        if waiting.and_then(|b| self.peers.get(&b)).is_none_or(|b| better(&self.peers[name], b)) {
            self.choose(now);
        }
        self.sync(name, true, now);
        self.sync_all(now);
    }

    /// Choose the server that is responsible: the lowest precedence, then the highest address.
    fn choose(&mut self, now: Instant) {
        self.timers.cancel(&Timer::Takeover);
        let up = self.peers.iter().filter(|p| p.1.state == State::Up);
        let best = up.min_by_key(|(_, p)| (p.server.precedence, std::cmp::Reverse(p.server.address))).map(|p| p.0.clone());
        if best == self.best {
            return;
        }
        if let Some(p) = self.best.as_ref().and_then(|b| self.peers.get_mut(b)) {
            p.failed_before = p.state != State::Up;
        }
        if let Some(p) = best.as_ref().and_then(|b| self.peers.get_mut(b)) {
            p.failed_before = false;
        }
        self.log("basic", || format!("computed paths are up to {}", best.as_deref().unwrap_or("nobody")));
        // Requests are only for the one that is responsible.
        if let Some(old) = self.best.take().filter(|b| self.peers.contains_key(b)) {
            let ids: Vec<u32> = self.peers[&old].requests.keys().copied().collect();
            ids.into_iter().for_each(|id| self.cancel(&old, id, now));
        }
        self.best = best;
    }

    fn send(&mut self, name: &str, m: Message, now: Instant) {
        self.log("message", || format!("{name}: sending {m:?}"));
        let p = self.peers.get_mut(name).unwrap();
        p.counters[0][m.kind as usize] += 1;
        let keepalive = p.hold_times().0;
        if p.state == State::Up || matches!(p.state, State::Opening { theirs: true, .. }) {
            self.timers.set(Timer::Keepalive(name.into()), now + secs(keepalive));
        }
        self.out.push(Out::Send(name.into(), m.encode()));
    }

    fn error(&mut self, name: &str, kind: u8, value: u8, about: Option<Body>, now: Instant) {
        warn!("pcep: {name}: sending error {kind}/{value}");
        let about = about.map(Object::from);
        self.send(name, Message::new(packet::ERROR, about.into_iter().chain([Body::Error(kind, value).into()])), now);
    }

    pub fn received(&mut self, name: &str, data: &[u8], now: Instant) {
        let Some(p) = self.peers.get_mut(name) else { return };
        p.input.extend_from_slice(data);
        let mut at = 0;
        let input = std::mem::take(&mut p.input);
        let alive = |s: &Self| s.peers.get(name).is_some_and(|p| matches!(p.state, State::Opening { .. } | State::Up));
        while alive(self) {
            let m = match frame(&input[at..]) {
                Ok(None) => break,
                Ok(Some(len)) => {
                    at += len;
                    Message::decode(&input[at - len..at])
                }
                Err(e) => Err(e),
            };
            match m {
                Ok(m) => self.message(name, m, now),
                Err(_) => {
                    warn!("pcep: {name}: malformed message");
                    self.end(name, Some(close::MALFORMED), now);
                }
            }
        }
        if alive(self) {
            self.peers.get_mut(name).unwrap().input = input[at..].to_vec();
        }
    }

    fn message(&mut self, name: &str, m: Message, now: Instant) {
        self.log("message", || format!("{name}: received {m:?}"));
        let p = self.peers.get_mut(name).unwrap();
        let known = matches!(m.kind, 1..=7 | 10..=12);
        p.counters[1][if known { m.kind as usize } else { 0 }] += 1;
        if p.dead > 0 {
            self.timers.set(Timer::Dead(name.into()), now + secs(p.dead));
        }
        match (p.state, m.kind) {
            (_, packet::CLOSE) => self.end(name, None, now),
            (State::Opening { ours, .. }, packet::OPEN) => self.opened(name, ours, m, now),
            (State::Opening { theirs, .. }, packet::KEEPALIVE) => {
                p.state = State::Opening { ours: true, theirs };
                if theirs {
                    self.established(name, now);
                }
            }
            (State::Opening { .. }, packet::ERROR) => self.declined(name, m, now),
            (State::Opening { .. }, _) => {
                self.error(name, 1, 1, None, now);
                self.end(name, None, now);
            }
            (_, packet::OPEN) => self.error(name, 9, 0, None, now),
            (_, packet::KEEPALIVE) => {}
            (_, packet::REPLY) => self.groups(name, m, now, |b| matches!(b, Body::Request { .. }), Self::reply),
            (_, packet::UPDATE) => self.groups(name, m, now, |b| matches!(b, Body::Change { .. }), Self::changed),
            (_, packet::INITIATE) => self.groups(name, m, now, |b| matches!(b, Body::Change { .. }), Self::initiated),
            (_, packet::ERROR) => {
                for o in &m.objects {
                    if let Body::Error(t, v) = o.body {
                        warn!("pcep: {name} reports error {t}/{v}");
                    }
                }
            }
            (_, packet::NOTIFICATION) => {
                for o in &m.objects {
                    if let Body::Notification(t, v) = o.body {
                        self.log("basic", || format!("{name}: notification {t}/{v}"));
                    }
                }
            }
            // Requests and reports are for servers.
            _ => {
                let too_many = p.is_strange(now);
                self.error(name, 2, 0, None, now);
                if too_many {
                    self.end(name, Some(close::UNKNOWN_MESSAGES), now);
                }
            }
        }
    }

    /// Split a message in what is about one path each, and handle all that.
    fn groups(&mut self, name: &str, m: Message, now: Instant, first: fn(&Body) -> bool, handle: fn(&mut Self, &str, &[Body], Instant)) {
        let bodies: Vec<Body> = m.objects.into_iter().map(|o| o.body).collect();
        let mut starts: Vec<usize> = (0..bodies.len()).filter(|i| first(&bodies[*i])).collect();
        if starts.first() != Some(&0) {
            starts.insert(0, 0);
        }
        starts.push(bodies.len());
        for w in starts.windows(2) {
            if self.peers[name].state == State::Up {
                handle(self, name, &bodies[w[0]..w[1]], now);
            }
        }
    }

    fn opened(&mut self, name: &str, ours: bool, m: Message, now: Instant) {
        let p = self.peers.get_mut(name).unwrap();
        let open = m.objects.into_iter().find_map(|o| match o.body {
            Body::Open { keepalive, dead, session, can } => Some((keepalive, dead, session, can)),
            _ => None,
        });
        let (Some((keepalive, dead, session, can)), false) = (open, matches!(p.state, State::Opening { theirs: true, .. })) else {
            self.error(name, 1, 1, None, now);
            return self.end(name, None, now);
        };
        let o = &p.server.options;
        let good = (
            keepalive.clamp(o.timer(config::MIN_KEEPALIVE), o.timer(config::MAX_KEEPALIVE)),
            dead.clamp(o.timer(config::MIN_DEAD), o.timer(config::MAX_DEAD)),
        );
        if good != (keepalive, dead) {
            if std::mem::replace(&mut p.corrected.1, true) {
                self.error(name, 1, 5, None, now);
                return self.end(name, None, now);
            }
            warn!("pcep: {name} wants a keepalive of {keepalive} and a dead timer of {dead} seconds, proposing {} and {}", good.0, good.1);
            let error = Body::Error(1, 4).into();
            let open = Body::Open { keepalive: good.0, dead: good.1, session, can }.into();
            return self.send(name, Message::new(packet::ERROR, [error, open]), now);
        }
        (p.keepalive, p.dead, p.can) = (keepalive, dead, can);
        p.state = State::Opening { ours, theirs: true };
        self.timers.set(Timer::Dead(name.into()), now + secs(dead));
        self.send(name, Message::new(packet::KEEPALIVE, []), now);
        if ours {
            self.established(name, now);
        }
    }

    /// The server does not like our settings.
    fn declined(&mut self, name: &str, m: Message, now: Instant) {
        let p = self.peers.get_mut(name).unwrap();
        let mut wish = None;
        for o in &m.objects {
            match o.body {
                Body::Error(t, v) => warn!("pcep: {name} reports error {t}/{v}"),
                Body::Open { keepalive, dead, .. } => wish = Some((keepalive, dead)),
                _ => {}
            }
        }
        let can = |w: usize, v: u8| (config::TIMERS[w].1..=config::TIMERS[w].2).contains(&v);
        let wish = wish.filter(|(k, d)| can(config::KEEPALIVE, *k) && can(config::DEAD, *d));
        if wish.is_none() || std::mem::replace(&mut p.corrected.0, true) {
            return self.end(name, None, now);
        }
        p.asked = wish;
        self.open(name, now);
    }

    // Paths.

    /// Our end of a path to `to`.
    fn from(&self, name: &str, to: IpAddr) -> Option<IpAddr> {
        let id = if to.is_ipv4() { self.ids.0 } else { self.ids.1 };
        id.or(self.peers[name].local.map(|a| a.ip())).filter(|a| a.is_ipv4() == to.is_ipv4())
    }

    fn sync_all(&mut self, now: Instant) {
        let names: Vec<String> = self.peers.keys().cloned().collect();
        names.iter().for_each(|n| self.sync(n, false, now));
    }

    /// Whether the server is responsible for the path.
    fn delegated(&self, name: &str, key: &PathKey, path: &PathInfo) -> bool {
        let peer = &self.peers[name];
        // The one that has created it, as long as it is there (RFC 8281, 6).
        let to = path.created.as_ref().filter(|c| self.peers.get(*c).is_some_and(|p| p.state == State::Up)).or(self.best.as_ref());
        path.dynamic && to.is_some_and(|t| t == name) && !peer.returned.contains(key)
    }

    /// Tell a server what it does not know yet and ask it for what is missing.
    fn sync(&mut self, name: &str, first: bool, now: Instant) {
        if self.peers[name].state != State::Up {
            return;
        }
        let paths = std::mem::take(&mut self.paths);
        let best = self.best.as_deref() == Some(name);

        let p = &self.peers[name];
        let gone: Vec<(PathKey, Vec<Object>)> = p.told.iter().filter(|(k, _)| !paths.contains_key(k)).map(|(k, o)| (*k, o.clone())).collect();
        for (key, told) in gone {
            let p = self.peers.get_mut(name).unwrap();
            p.told.remove(&key);
            p.ids.remove(&key);
            let id = p.changes.remove(&key).unwrap_or(0);
            let mut objects = vec![Body::Change { id, remove: true }.required(true)];
            objects.extend(told.into_iter().map(|mut o| {
                if let Body::Lsp(l) = &mut o.body {
                    (l.removed, l.status) = (true, Status::Down as u8);
                }
                o
            }));
            self.send(name, Message::new(packet::REPORT, objects), now);
        }
        let p = self.peers.get_mut(name).unwrap();
        p.failed.retain(|k, c| paths.get(k).is_some_and(|p| p.constraints == *c));
        p.computed.retain(|k, _| paths.contains_key(k));
        p.returned.retain(|k| paths.contains_key(k));
        p.changes.retain(|k, _| paths.contains_key(k));
        let old: Vec<u32> = p.requests.iter().filter(|(_, r)| !paths.get(&r.key).is_some_and(|p| p.dynamic)).map(|r| *r.0).collect();
        old.into_iter().for_each(|id| self.cancel(name, id, now));

        for (key, path) in &paths {
            let Some(from) = self.from(name, key.policy.endpoint) else { continue };
            let p = &self.peers[name];
            let stateful = p.stateful();
            let missing = path.dynamic && path.hops.is_empty() && path.created.is_none();
            // Stateless servers do not notice.
            let outdated = path.dynamic && !stateful && p.computed.get(key).is_some_and(|c| *c != path.constraints);
            let changed = p.changes.contains_key(key);
            if (missing || outdated) && !p.failed.contains_key(key) && !changed {
                if best && !p.requests.values().any(|r| r.key == *key) {
                    self.request(name, *key, path, from, 1, now);
                }
                if !self.peers[name].told.contains_key(key) {
                    continue;
                }
            }
            if !stateful {
                continue;
            }
            self.report(name, *key, path, from, first, now);
        }
        self.paths = paths;
        if first && self.peers[name].stateful() {
            let nowhere = IpAddr::V4(Ipv4Addr::UNSPECIFIED);
            let end = packet::Lsp { ends: Some((nowhere, nowhere)), ..Default::default() };
            self.send(name, Message::new(packet::REPORT, [Body::Lsp(end).required(true), Body::Route(vec![]).required(true)]), now);
        }
    }

    fn report(&mut self, name: &str, key: PathKey, path: &PathInfo, from: IpAddr, first: bool, now: Instant) {
        let delegated = self.delegated(name, &key, path);
        let p = self.peers.get_mut(name).unwrap();
        let change = p.changes.remove(&key);
        let lsp = |status, sync, id| packet::Lsp {
            id,
            delegated,
            sync,
            removed: false,
            active: delegated,
            created: path.created.is_some(),
            status: status as u8,
            name: Some(path.name.clone()),
            ends: Some((from, key.policy.endpoint)),
            binding_sid: path.binding_sid,
        };
        let id = p.id(key);
        let build = |status, sync| {
            let mut o = vec![Body::Lsp(lsp(status, sync, id)).required(true), Body::Route(path.hops.clone()).required(true)];
            constraints(&path.constraints, &mut o);
            o
        };
        let news = build(path.status, false);
        if change.is_none() && p.told.get(&key) == Some(&news) {
            return;
        }
        p.told.insert(key, news.clone());
        let send = |s: &mut Self, objects: Vec<Object>| {
            let head = Body::Change { id: change.unwrap_or(0), remove: false }.required(true);
            s.send(name, Message::new(packet::REPORT, [head].into_iter().chain(objects)), now);
        };
        if change.is_some() && path.status != Status::Down {
            // Some servers, such as Cisco's and OpenDaylight, want to see it go up.
            send(self, build(Status::Down, first));
        }
        send(self, if first { build(path.status, true) } else { news });
    }

    fn request(&mut self, name: &str, key: PathKey, path: &PathInfo, from: IpAddr, tries: u32, now: Instant) {
        let p = self.peers.get_mut(name).unwrap();
        let id = p.next_request;
        p.next_request = id.checked_add(1).unwrap_or(1);
        p.requests.insert(id, Request { key, tries });
        let wait = secs(p.server.options.timer(config::REQUEST));
        let mut o = vec![Body::Request { id }.required(true), Body::Ends(from, key.policy.endpoint).required(true)];
        constraints(&path.constraints, &mut o);
        if let Some((f, required)) = path.constraints.function {
            o.push(Body::Function(f).required(required));
        }
        self.log("path", || format!("{name}: asking for {} to {} (request {id})", path.name, key.policy.endpoint));
        self.timers.set(Timer::Request(name.into(), id), now + wait);
        self.send(name, Message::new(packet::REQUEST, o), now);
    }

    fn cancel(&mut self, name: &str, id: u32, now: Instant) {
        self.timers.cancel(&Timer::Request(name.into(), id));
        let p = self.peers.get_mut(name).unwrap();
        if p.requests.remove(&id).is_some() && p.state == State::Up {
            self.send(name, Message::new(packet::NOTIFICATION, [Body::Request { id }.into(), Body::Notification(1, 1).into()]), now);
        }
    }

    fn unanswered(&mut self, name: &str, id: u32, now: Instant) {
        let Some(r) = self.peers[name].requests.get(&id).cloned() else { return };
        warn!("pcep: {name} does not answer request {id}");
        self.cancel(name, id, now);
        let Some(path) = self.paths.get(&r.key).cloned() else { return };
        let from = self.from(name, r.key.policy.endpoint);
        match from {
            Some(from) if r.tries < TRIES => self.request(name, r.key, &path, from, r.tries + 1, now),
            _ => self.no_path(name, r.key, now),
        }
    }

    /// The server does not know a path. If it is stateful it can still send one later.
    fn no_path(&mut self, name: &str, key: PathKey, now: Instant) {
        let constraints = self.paths.get(&key).map(|p| p.constraints.clone()).unwrap_or_default();
        let p = self.peers.get_mut(name).unwrap();
        p.failed.insert(key, constraints);
        if !p.stateful() {
            self.timers.set_if_idle(Timer::AskAgain(name.into()), now + ASK_AGAIN);
        }
        self.sync(name, false, now);
    }

    fn reply(&mut self, name: &str, group: &[Body], now: Instant) {
        let id = group.iter().find_map(|b| if let Body::Request { id } = b { Some(*id) } else { None });
        let p = self.peers.get_mut(name).unwrap();
        let Some(r) = id.and_then(|id| p.requests.remove(&id)) else {
            let too_many = p.is_strange(now);
            self.error(name, 7, 0, None, now);
            if too_many {
                self.end(name, Some(close::UNKNOWN_REQUESTS), now);
            }
            return;
        };
        self.timers.cancel(&Timer::Request(name.into(), id.unwrap()));
        match route(group) {
            Ok(Some(hops)) if !hops.is_empty() => {
                self.log("path", || format!("{name}: path for {}", self.paths.get(&r.key).map_or("nobody", |p| &p.name)));
                if let Some(path) = self.paths.get(&r.key) {
                    let c = path.constraints.clone();
                    self.peers.get_mut(name).unwrap().computed.insert(r.key, c);
                    self.out.push(Out::Give(r.key, hops, name.into()));
                }
            }
            Ok(_) => {
                self.log("path", || format!("{name}: no path for request {}", id.unwrap()));
                self.no_path(name, r.key, now);
            }
            Err((t, v)) => {
                self.error(name, t, v, None, now);
                self.no_path(name, r.key, now);
            }
        }
    }

    /// The server changes a path.
    fn changed(&mut self, name: &str, group: &[Body], now: Instant) {
        let (id, lsp) = match parts(group) {
            Ok((id, _, lsp)) => (id, lsp),
            Err((t, v)) => return self.error(name, t, v, None, now),
        };
        let about = Some(Body::Change { id, remove: false });
        let Some(key) = self.path(name, lsp.id) else { return self.error(name, 19, 3, about, now) };
        let path = &self.paths[&key];
        if !self.delegated(name, &key, path) {
            return self.error(name, 19, 1, about, now);
        }
        let hops = match route(group) {
            Err((t, v)) => return self.error(name, t, v, about, now),
            Ok(None) if lsp.delegated => return self.error(name, 6, 9, about, now),
            Ok(hops) => hops.unwrap_or_default(),
        };
        self.log("path", || format!("{name}: new path for {}", path.name));
        let p = self.peers.get_mut(name).unwrap();
        p.changes.insert(key, id);
        if !lsp.delegated && hops.is_empty() {
            // It is no longer interested, and says nothing about the path.
            p.returned.insert(key);
            self.sync(name, false, now);
        } else {
            if hops.is_empty() {
                // Do not ask at once for what it has just taken away.
                p.failed.insert(key, self.paths[&key].constraints.clone());
            }
            self.out.push(Out::Give(key, hops, name.into()));
        }
    }

    /// The path that a server knows by this number.
    fn path(&self, name: &str, id: u32) -> Option<PathKey> {
        self.peers[name].ids.iter().find(|(k, i)| **i == id && self.paths.contains_key(k)).map(|i| *i.0)
    }

    /// The server creates or removes a path.
    fn initiated(&mut self, name: &str, group: &[Body], now: Instant) {
        let (id, remove, lsp) = match parts(group) {
            Ok(p) => p,
            Err((t, v)) => return self.error(name, t, v, None, now),
        };
        let about = Some(Body::Change { id, remove });
        if !self.peers[name].server.options.initiated {
            return self.error(name, 24, 1, about, now);
        }
        if remove {
            let Some(key) = self.path(name, lsp.id) else { return self.error(name, 19, 3, about, now) };
            let path = &self.paths[&key];
            if path.created.is_none() {
                return self.error(name, 19, 9, about, now);
            }
            if !self.delegated(name, &key, path) {
                return self.error(name, 19, 1, about, now);
            }
            self.log("path", || format!("{name}: removing {}", path.name));
            self.peers.get_mut(name).unwrap().changes.insert(key, id);
            // It must be in what the server hears about, even if it was not yet.
            return self.out.push(Out::Remove(key));
        }
        let ends = group.iter().find_map(|b| if let Body::Ends(_, z) = b { Some(*z) } else { None });
        let color = group.iter().find_map(|b| if let Body::Color(c) = b { Some(*c) } else { None });
        let hops = match route(group) {
            Err((t, v)) => return self.error(name, t, v, about, now),
            Ok(hops) => hops.unwrap_or_default(),
        };
        let (error, endpoint, label) = match (ends, lsp.name) {
            _ if hops.is_empty() => ((6, 9), None, None),
            _ if lsp.id != 0 => ((19, 8), None, None),
            (_, None) => ((10, 8), None, None),
            (None, _) => ((6, 3), None, None),
            (Some(z), Some(n)) => ((0, 0), Some(z), Some(n)),
        };
        let (Some(endpoint), Some(label)) = (endpoint, label) else { return self.error(name, error.0, error.1, about, now) };
        let key = PathKey { policy: PolicyKey { endpoint, color: color.filter(|c| *c != 0).unwrap_or(CREATED_COLOR) }, preference: CREATED_PREFERENCE };
        if self.paths.iter().any(|(k, p)| *k != key && p.name == label) {
            return self.error(name, 23, 1, about, now);
        }
        // Again the same one is a change, but only by the same server.
        if self.paths.get(&key).is_some_and(|p| p.created.as_deref() != Some(name)) || self.from(name, endpoint).is_none() {
            return self.error(name, 24, 1, about, now);
        }
        self.log("path", || format!("{name}: creating {label}"));
        let p = self.peers.get_mut(name).unwrap();
        p.changes.insert(key, id);
        self.out.push(Out::Create(key, Created { name: label, binding_sid: lsp.binding_sid, server: name.into() }));
        self.out.push(Out::Give(key, hops, name.into()));
    }
}

fn constraints(c: &Constraints, o: &mut Vec<Object>) {
    if c.affinity.iter().any(|a| a.is_some()) {
        o.push(Body::Affinity(c.affinity.map(|a| a.unwrap_or(0))).required(true));
    }
    if let Some((v, required)) = c.bandwidth {
        o.push(Body::Bandwidth(v).required(required));
    }
    for (kind, m) in &c.metrics {
        o.push(Body::Metric { kind: *kind, bound: m.bound, computed: m.computed, value: m.value }.required(m.required));
    }
}

type Error = (u8, u8);

/// The number of a change, whether it is a removal, and the path.
fn parts(group: &[Body]) -> Result<(u32, bool, packet::Lsp), Error> {
    let change = group.iter().find_map(|b| if let Body::Change { id, remove } = b { Some((*id, *remove)) } else { None });
    let lsp = group.iter().find_map(|b| if let Body::Lsp(l) = b { Some(l.clone()) } else { None });
    let (id, remove) = change.ok_or((6, 10))?;
    Ok((id, remove, lsp.ok_or((6, 8))?))
}

/// The segments of the first path, if there is one.
fn route(group: &[Body]) -> Result<Option<Vec<Hop>>, Error> {
    if group.contains(&Body::NoPath) {
        return Ok(None);
    }
    let hops = group.iter().find_map(|b| match b {
        Body::Route(h) => Some(Ok(h.clone())),
        Body::BadRoute(v) => Some(Err((10, *v))),
        _ => None,
    });
    let hops = hops.transpose()?;
    match hops.as_ref().and_then(|h| unusable(h)) {
        Some(e) => Err(e),
        None => Ok(hops),
    }
}
