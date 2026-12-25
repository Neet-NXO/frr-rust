//! Owns the sockets and connects the engine to the rest of the router.
//!
//! The router with the lower address begins sessions. One that does not know the other's
//! address, because it has to find it and does not, learns it when the other one tries.

use crate::config::{scoped, Config};
use crate::engine::{Engine, Out};
use crate::handover::{follow, read, write, At, Known, Progress};
use crate::show;
use crate::wire::{lanes, Hello, Lane, Refused, Way, BACKUP_PORT, GROUP4, GROUP6, HELLO, PORT};
use mlag_api::{Closed, Entry, EntryKey, Event, EventSink, Mlag};
use module_api::context::retains;
use module_api::handover::{In, Out as ToNext};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Section, Stop, Subscription};
use proto_rt::cli::strip;
use proto_rt::{putln, Handle, Ifaces, Lazy, Protocol, Rng, SendOpt, Sock, Watch};
use rib_api::{InterfaceInfo, Mac, Proto, RibClient, RibEvent};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr, SocketAddrV6};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

/// More is only written once this has been sent.
const ROOM: usize = 1 << 18;
/// Connections that have not said who they are.
const STRANGERS: usize = 4;
/// So many of its addresses a router tells the other one.
const MAX_ADDRESSES: usize = 10_000;
/// Backup messages to one that asks are not sent more often.
const ANSWER: Duration = Duration::from_millis(50);
/// For [`RibClient::sync`].
const SYNC: u64 = 1 << 32;
const DEBUGS: [&str; 3] = ["session", "state", "hosts"];

pub enum Input {
    Connect(u64, bool, EventSink),
    Entry(u64, EntryKey, Option<Entry>),
    Complete(u64),
    Gone(u64),
}

/// What PIM gets to see.
struct Service {
    me: Weak<Lazy<Manager>>,
    next: AtomicU64,
}
struct Client(u64, Handle<Input>);

impl Mlag for Service {
    fn connect(&self, ipv6: bool, sink: EventSink) -> Result<Box<dyn mlag_api::Client>, Closed> {
        let h = self.me.upgrade().and_then(|l| l.handle().ok()).ok_or(Closed)?;
        let c = Client(self.next.fetch_add(1, Ordering::Relaxed), h);
        c.send(Input::Connect(c.0, ipv6, sink))?;
        Ok(Box::new(c))
    }
}
impl Client {
    fn send(&self, i: Input) -> Result<(), Closed> {
        if self.1.send(i) { Ok(()) } else { Err(Closed) }
    }
}
impl mlag_api::Client for Client {
    fn set_entry(&self, k: EntryKey, e: Option<Entry>) -> Result<(), Closed> {
        self.send(Input::Entry(self.0, k, e))
    }
    fn complete(&self) -> Result<(), Closed> {
        self.send(Input::Complete(self.0))
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.send(Input::Gone(self.0));
    }
}

/// A TCP connection.
pub(crate) struct Conn {
    pub token: u64,
    pub sock: Sock,
    pub peer: IpAddr,
    /// We have begun it.
    pub ours: bool,
    pub connected: bool,
    pub since: Instant,
    /// What we say first.
    pub hello: Hello,
    pub input: Vec<u8>,
    pub output: Vec<u8>,
    pub lanes: Option<(Lane, Lane)>,
}

impl Conn {
    /// Write what is possible.
    pub fn flush(&mut self) -> io::Result<()> {
        while self.connected && !self.output.is_empty() {
            match self.sock.write(&self.output)? {
                0 => break,
                n => drop(self.output.drain(..n)),
            }
        }
        Ok(())
    }
}

/// Sockets on the interface to the other router, by IPv6 or not.
#[derive(Default)]
pub(crate) struct Link {
    pub ifindex: u32,
    pub listen: [Option<(u64, Sock)>; 2],
    pub find: [Option<(u64, Sock)>; 2],
}

pub(crate) struct Backup {
    pub token: u64,
    pub sock: Sock,
    pub conf: crate::config::Backup,
    pub seq: u32,
    pub sent: VecDeque<At<u32>>,
    pub heard: (u64, u32),
}

pub struct Manager {
    pub conf: Config,
    pub engine: Engine,
    ifaces: Ifaces,
    rib: Arc<dyn RibClient>,
    pub(crate) link: Link,
    pub(crate) backup: Option<Backup>,
    pub(crate) session: Option<Conn>,
    /// Those that have not said who they are.
    pub(crate) strangers: Vec<Conn>,
    /// Where the other router was found.
    pub(crate) found: Option<At<(IpAddr, Mac)>>,
    /// The other router begins sessions, so we wait until then.
    pub(crate) patient_until: Option<Instant>,
    pub(crate) beat_at: Instant,
    /// The last connection that has failed, and why.
    pub trouble: Option<String>,
    clients: BTreeMap<u64, (bool, EventSink)>,
    debug: BTreeSet<&'static str>,
    next: u64,
    rng: Rng,
    file: PathBuf,
    /// Another process goes on, or has done so until just now. Then the RIB may not have told
    /// all that it knew.
    pub(crate) waits: Option<Known>,
    /// What it has sent since it was asked to stop.
    pub(crate) follows: Option<UnixStream>,
    /// This one is to stop.
    progress: Option<Progress>,
}

const fn c(s: Section, syntax: &'static str, help: &'static str) -> Command {
    Command::config(s, syntax, help)
}

const COMMANDS: &[Command] = {
    use Section::{Interface, Mlag, Top};
    &[
        c(Top, "debug mlag [{session|state|hosts}]", "Log MLAG activity"),
        c(Mlag, "peer-link INTERFACE", "Port of the bridge that leads to the other router"),
        c(Mlag, "peer-interface INTERFACE", "Interface to talk to the other router; by default the VLAN interface on the peer link"),
        c(Mlag, "peer-address <A.B.C.D|X:X::X:X>", "Address of the other router there; by default it is found"),
        c(Mlag, "backup-address <A.B.C.D|X:X::X:X> [vrf NAME] [source <A.B.C.D|X:X::X:X>]", "Address of the other router over another way, to tell whether it still lives when the peer link fails"),
        c(Mlag, "priority (0-65535)", "The router with the lower one becomes the primary; 32768 by default"),
        c(Mlag, "system-mac X:X:X:X:X:X", "What both routers call themselves in LACP; the same on both"),
        c(Mlag, "system-priority (1-65535)", "Of LACP; the same on both"),
        c(Mlag, "startup-delay (0-3600)", "Seconds after the start before hosts are served"),
        c(Mlag, "timers (100-60000) (300-300000)", "Milliseconds between signs of life, and until the other router is given up"),
        c(Mlag, "vxlan anycast-address <A.B.C.D|X:X::X:X>", "Address of VXLAN tunnels, the same on both"),
        c(Mlag, "password WORD", "Sign everything that the two say to each other"),
        c(Mlag, "shutdown", "Hold all bonds with a number down, so that the other router serves the hosts"),
        c(Interface, "mlag id (1-1023)", "Bond to a host that the other router has a bond to as well, with the same number"),
        Command::exec("show mlag [json]", "The pair of routers, and what does not fit"),
        Command::exec("show mlag interfaces [json]", "Bonds that both routers have"),
        Command::exec("show mlag hosts [json]", "Hosts that the routers have heard"),
        Command::exec("show mlag statistics [json]", "Messages between the routers"),
        Command::exec("show debugging mlag", "What is being logged"),
        Command::exec("clear mlag statistics", "Start counting from zero"),
        Command::exec("clear mlag role", "Elect the primary anew, by priority"),
    ]
};

impl Manager {
    pub(crate) fn token(&mut self) -> u64 {
        self.next += 1;
        self.next
    }
    fn debugs(&self, what: &str) -> bool {
        self.debug.contains(what)
    }
    pub fn over(&self) -> Option<&InterfaceInfo> {
        self.conf.pair.as_ref()?.talk_over(&self.ifaces)
    }
    pub fn peer_address(&self) -> Option<IpAddr> {
        self.session.as_ref().map(|s| s.peer).or(self.conf.pair.as_ref()?.peer_address).or(self.found.map(|f| f.1 .0))
    }
    /// Why there cannot be a session.
    pub fn obstacle(&self) -> Option<String> {
        let p = self.conf.pair.as_ref()?;
        match self.over() {
            None if p.peer_interface.is_some() => Some(format!("there is no interface {}", p.peer_interface.as_deref().unwrap_or(""))),
            None => Some("there is no VLAN interface on the peer link; make one, or set peer-interface".into()),
            Some(i) if !i.oper_up => Some(format!("{} is down", i.name)),
            Some(i) if i.addrs.is_empty() => Some(format!("{} has no address", i.name)),
            _ => None,
        }
    }

    // ---- sockets ----

    /// Something that is tried again and again.
    fn failed(&mut self, e: String) {
        if self.trouble.as_ref() != Some(&e) {
            warn!("{e}");
            self.trouble = Some(e);
        }
    }

    /// Follow interfaces and configuration.
    fn sync(&mut self, now: Instant) {
        if self.waits.is_some() {
            return;
        }
        let over = self.over().cloned();
        let id: Option<Mac> = over.as_ref().and_then(|i| i.mac.clone().try_into().ok());
        // An address of its own identifies a router, also while the interface is gone for a moment.
        if id.is_some() || self.conf.pair.is_none() {
            self.engine.identity(id, now);
        }
        let usable = over.filter(|i| i.oper_up && self.engine.missing().is_none() && self.conf.pair.is_some());
        let ifindex = usable.as_ref().map_or(0, |i| i.ifindex);
        if ifindex != self.link.ifindex {
            self.link = Link { ifindex, ..Link::default() };
            self.strangers.clear();
            self.found = None;
        }
        if let Some(i) = &usable {
            for v6 in [false, true] {
                let has = i.addrs.iter().any(|a| a.addr.is_ipv6() == v6);
                if has && self.link.listen[v6 as usize].is_none() {
                    let s = Sock::tcp(v6).and_then(|s| s.reuse()?.device(&i.name)).and_then(|s| {
                        s.unicast_ttl(255)?;
                        s.min_ttl(255)?;
                        let s = s.port(PORT)?;
                        s.listen()?;
                        Ok(s)
                    });
                    match s {
                        Ok(s) => self.link.listen[v6 as usize] = Some((self.token(), s)),
                        Err(e) => self.failed(format!("listening on {}: {e}", i.name)),
                    }
                }
                let find = has && self.conf.pair.as_ref().is_some_and(|p| p.peer_address.is_none());
                if !find {
                    self.link.find[v6 as usize] = None;
                } else if self.link.find[v6 as usize].is_none() {
                    let group = if v6 { GROUP6.into() } else { IpAddr::V4(GROUP4) };
                    let s = Sock::udp(v6).and_then(|s| s.reuse()?.device(&i.name)?.ttl(255)?.multicast_loop(false)?.control_traffic()?.port(PORT));
                    match s.and_then(|s| s.join(group, i.ifindex).map(|_| s)) {
                        Ok(s) => self.link.find[v6 as usize] = Some((self.token(), s)),
                        Err(e) => self.failed(format!("looking for the other router on {}: {e}", i.name)),
                    }
                }
            }
        }
        let want = self.conf.pair.as_ref().filter(|_| self.engine.missing().is_none()).and_then(|p| p.backup.clone());
        let want = want.filter(|b| b.vrf.is_empty() || self.ifaces.vrf(&b.vrf).is_some());
        if self.backup.as_ref().map(|b| &b.conf) != want.as_ref() {
            self.backup = None;
            if let Some(b) = want {
                let any = if b.addr.is_ipv6() { IpAddr::from([0; 16]) } else { IpAddr::from([0; 4]) };
                let at = SocketAddr::new(b.source.unwrap_or(any), BACKUP_PORT);
                match Sock::udp(b.addr.is_ipv6()).and_then(|s| s.reuse()?.device(&b.vrf)?.control_traffic()?.bind(at)) {
                    Ok(sock) => self.backup = Some(Backup { token: self.token(), sock, conf: b, seq: 0, sent: VecDeque::new(), heard: (0, 0) }),
                    // Tried again with each beat: the address may still come.
                    Err(e) => self.failed(format!("the backup address: {e}")),
                }
            }
        }
    }

    pub(crate) fn password(&self) -> Option<String> {
        self.conf.pair.as_ref()?.password.clone()
    }

    /// What has to be done from time to time.
    fn beat(&mut self, now: Instant) {
        let Some(p) = self.conf.pair.clone() else { return };
        self.sync(now);
        self.send_backup(now);
        let timeout = 3 * p.keepalive;
        self.strangers.retain(|c| now < c.since + timeout);
        if self.session.is_some() || self.link.ifindex == 0 {
            return;
        }
        self.send_find();
        if self.patient_until.is_some_and(|t| now < t) || self.strangers.iter().any(|c| c.ours) {
            return;
        }
        let me = self.engine.hello(Way::Session).map(|h| h.id);
        let found = self.found.filter(|f| now < f.0 + 5 * p.keepalive && me.is_some_and(|m| m < f.1 .1)).map(|f| f.1 .0);
        if let Some(to) = p.peer_address.or(found) {
            self.dial(to, now);
        }
    }

    fn send_find(&mut self) {
        let Some(h) = self.engine.hello(Way::Discovery) else { return };
        let b = h.encode(self.password().as_deref());
        for v6 in [false, true] {
            let Some((_, s)) = &self.link.find[v6 as usize] else { continue };
            let group = if v6 { GROUP6.into() } else { IpAddr::V4(GROUP4) };
            if let Err(e) = s.send(&b, SocketAddr::new(group, PORT), SendOpt { ifindex: self.link.ifindex, ..SendOpt::default() }) {
                if self.debugs("session") {
                    debug!("looking for the other router: {e}");
                }
            }
        }
    }

    fn send_backup(&mut self, now: Instant) {
        let (h, password) = (self.engine.hello(Way::Backup), self.password());
        let (Some(b), Some(h)) = (&mut self.backup, h) else { return };
        b.seq = b.seq.wrapping_add(1);
        b.sent.push_back(At(now, b.seq));
        if b.sent.len() > 64 {
            b.sent.pop_front();
        }
        let h = Hello { seq: b.seq, echo: b.heard, ..h };
        // A router that is down does not answer, which can show here as an error.
        let _ = b.sock.send(&h.encode(password.as_deref()), SocketAddr::new(b.conf.addr, BACKUP_PORT), SendOpt { src: b.conf.source, ..SendOpt::default() });
        self.engine.stats.backup_sent += 1;
    }

    fn hear_backup(&mut self, now: Instant) {
        let password = self.password();
        let mut buf = [0; HELLO + 1];
        loop {
            let Some(b) = &mut self.backup else { return };
            let Ok(Some(m)) = b.sock.recv(&mut buf) else { return };
            if m.src.ip() != b.conf.addr {
                continue;
            }
            let Ok(h) = Hello::decode(&buf[..m.len], password.as_deref()) else {
                self.engine.stats.refused += 1;
                continue;
            };
            if h.way != Way::Backup || h.instance == self.engine.instance {
                continue;
            }
            self.engine.stats.backup_received += 1;
            b.heard = (h.instance, h.seq);
            // Only what answers something recent proves that the other router lives.
            let since = b.sent.iter().find(|s| h.echo == (self.engine.instance, s.1)).map(|s| s.0);
            let idle = b.sent.back().is_none_or(|s| now >= s.0 + ANSWER);
            if let Some(at) = since {
                self.engine.backup_heard(h, at);
            }
            if idle && self.session.is_none() {
                self.send_backup(now);
            }
        }
    }

    fn hear_find(&mut self, v6: bool, now: Instant) {
        let password = self.password();
        let mut buf = [0; HELLO + 1];
        loop {
            let Some((_, s)) = &self.link.find[v6 as usize] else { return };
            let Ok(Some(m)) = s.recv(&mut buf) else { return };
            // Not from beyond the link.
            if m.ttl != Some(255) || m.ifindex != self.link.ifindex {
                continue;
            }
            let h = Hello::decode(&buf[..m.len], password.as_deref());
            let Some(h) = self.checked(h, now).filter(|h| h.way == Way::Discovery) else { continue };
            // The first address stays while it is heard, or the two families would alternate.
            let from = m.src.ip();
            if self.found.is_none_or(|f| f.1 .0 == from || f.1 .1 != h.id || now > f.0 + 5 * self.interval()) {
                let new = self.found.is_none_or(|f| f.1 .0 != from);
                self.found = Some(At(now, (from, h.id)));
                if new {
                    if self.debugs("session") {
                        debug!("found {from}");
                    }
                    self.beat(now);
                }
            }
        }
    }

    /// What it says, if we can talk to it.
    fn checked(&mut self, h: Result<Hello, Refused>, now: Instant) -> Option<Hello> {
        let (h, trusted) = match h {
            Ok(h) => (h, true),
            Err(Refused::Password(h)) => (h, false),
            Err(Refused::NotOurs) => return None,
        };
        // Our own, back by a loop.
        if h.instance == self.engine.instance {
            return None;
        }
        match self.engine.accept(&h, trusted, now) {
            Ok(()) => Some(h),
            Err(e) => {
                self.trouble = Some(e);
                None
            }
        }
    }

    fn interval(&self) -> Duration {
        self.conf.pair.as_ref().map_or(Duration::from_secs(1), |p| p.keepalive)
    }

    fn hello(&mut self) -> Option<Hello> {
        let mut h = self.engine.hello(Way::Session)?;
        h.nonce[..8].copy_from_slice(&self.rng.u64().to_be_bytes());
        h.nonce[8..].copy_from_slice(&self.rng.u64().to_be_bytes());
        Some(h)
    }

    fn dial(&mut self, to: IpAddr, now: Instant) {
        let Some(hello) = self.hello() else { return };
        let Some(name) = self.over().map(|i| i.name.clone()) else { return };
        let at = match to {
            IpAddr::V6(a) => SocketAddr::V6(SocketAddrV6::new(a, PORT, 0, if scoped(a) { self.link.ifindex } else { 0 })),
            a => SocketAddr::new(a, PORT),
        };
        let s = Sock::tcp(to.is_ipv6()).and_then(|s| s.device(&name)).and_then(|s| {
            s.unicast_ttl(255)?;
            s.min_ttl(255)?;
            s.no_delay()?;
            s.connect(at)?;
            Ok(s)
        });
        match s {
            Ok(sock) => {
                let output = hello.encode(self.password().as_deref());
                let token = self.token();
                self.strangers.push(Conn { token, sock, peer: to, ours: true, connected: false, since: now, hello, input: vec![], output, lanes: None });
            }
            Err(e) => self.trouble = Some(format!("connecting to {to}: {e}")),
        }
    }

    fn accept(&mut self, v6: bool, now: Instant) {
        while let Some((_, l)) = &self.link.listen[v6 as usize] {
            let Ok(Some((sock, from))) = l.accept() else { return };
            let expected = self.conf.pair.as_ref().and_then(|p| p.peer_address);
            if expected.is_some_and(|a| a != from.ip()) || self.strangers.len() >= STRANGERS {
                continue;
            }
            let _ = sock.no_delay();
            let Some(hello) = self.hello() else { return };
            let output = hello.encode(self.password().as_deref());
            let token = self.token();
            self.strangers.push(Conn { token, sock, peer: from.ip(), ours: false, connected: true, since: now, hello, input: vec![], output, lanes: None });
        }
    }

    /// A connection that has not said who it is can be used.
    fn stranger(&mut self, i: usize, now: Instant) {
        let mut c = self.strangers.remove(i);
        if let Err(e) = Self::stream(&mut c) {
            if c.ours {
                let e = if e.kind() == io::ErrorKind::ConnectionRefused { "the other router does not listen (is mlag configured there?)".into() } else { e.to_string() };
                self.trouble = Some(format!("connecting to {}: {e}", c.peer));
            }
            return;
        }
        let Some(b) = c.input.get(..HELLO) else { return self.strangers.push(c) };
        let h = Hello::decode(b, self.password().as_deref());
        let Some(h) = self.checked(h, now) else { return };
        c.input.drain(..HELLO);
        if self.engine.session.as_ref().is_some_and(|s| s.hello.id != h.id) {
            self.trouble = Some(format!("a third router at {}", c.peer));
            return;
        }
        let begins = if c.ours { c.hello.id < h.id } else { h.id < c.hello.id };
        if !begins {
            // Both know that the other one is there. The one with the lower address begins.
            if c.ours {
                self.patient_until = Some(now + 3 * self.interval());
            } else if !self.strangers.iter().any(|c| c.ours) {
                self.dial(c.peer, now);
            }
            return;
        }
        if self.session.take().is_some() {
            self.engine.closed("the other router has begun another session", now);
        }
        self.strangers.clear();
        self.trouble = None;
        c.lanes = Some(lanes(self.password().as_deref(), &c.hello, &h));
        self.engine.opened(&c.hello, h, now);
        self.session = Some(c);
        self.read_session(now);
    }

    /// Read and write what is possible.
    fn stream(c: &mut Conn) -> io::Result<()> {
        if !c.connected {
            c.sock.take_error()?;
            c.connected = true;
        }
        c.flush()?;
        let mut buf = [0; 16384];
        // Bounded, so that others get their turn.
        for _ in 0..64 {
            match c.sock.read(&mut buf)? {
                None => break,
                Some(0) => return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "the connection was closed")),
                Some(n) => c.input.extend_from_slice(&buf[..n]),
            }
            if c.lanes.is_none() && c.input.len() >= HELLO {
                break;
            }
        }
        Ok(())
    }

    fn read_session(&mut self, now: Instant) {
        while let Some(c) = &mut self.session {
            let Some((_, lane)) = &mut c.lanes else { return };
            match lane.take(&mut c.input) {
                Ok(None) => return,
                Ok(Some(m)) => {
                    if self.debugs("session") {
                        debug!("received {m:?}");
                    }
                    self.engine.message(m, now);
                    self.act(now);
                }
                Err(e) => return self.end_session(e, now),
            }
        }
    }

    fn end_session(&mut self, why: &str, now: Instant) {
        if let Some(mut c) = self.session.take() {
            let _ = c.flush();
        }
        self.engine.closed(why, now);
        // The other router may begin again, or not.
        self.patient_until = None;
        self.beat_at = now;
    }

    /// Do what the engine wants.
    fn act(&mut self, now: Instant) {
        while !self.engine.out.is_empty() {
            for o in std::mem::take(&mut self.engine.out) {
                match o {
                    Out::Send(m) => {
                        let log = self.debugs("session");
                        if let Some(c) = &mut self.session {
                            if log {
                                debug!("sending {m:?}");
                            }
                            c.lanes.as_mut().expect("in a session").0.put(&m, &mut c.output);
                        }
                    }
                    Out::Close(why) => {
                        if self.session.is_some() {
                            self.end_session(&why, now);
                        }
                    }
                    Out::Setup(s) => {
                        if self.debugs("state") {
                            debug!("setup: {s:?}");
                        }
                        let _ = self.rib.set_mlag(s);
                    }
                    Out::Peer(p) => {
                        if self.debugs("hosts") {
                            debug!("from the other router: {p:?}");
                        }
                        let _ = self.rib.mlag_peer(p);
                    }
                    Out::Pair(v6, p) => self.tell_pim(v6, Event::Pair(p)),
                    Out::Entry(v6, k, e) => self.tell_pim(v6, Event::Entry(k, e)),
                    Out::Probe => self.send_backup(now),
                    Out::Own(o) => {
                        let text = serde_json::to_string(&o).expect("names and addresses");
                        if let Err(e) = std::fs::write(&self.file, text) {
                            warn!("{}: {e}", self.file.display());
                        }
                    }
                }
            }
        }
        while let Some(c) = self.session.as_mut().filter(|c| c.output.len() < ROOM) {
            let all = self.engine.fill();
            if all.is_empty() {
                break;
            }
            let lane = &mut c.lanes.as_mut().expect("in a session").0;
            all.iter().for_each(|m| lane.put(m, &mut c.output));
        }
        if let Some(e) = self.session.as_mut().and_then(|c| c.flush().err()) {
            self.end_session(&e.to_string(), now);
            self.act(now);
        }
    }

    fn tell_pim(&mut self, v6: bool, e: Event) {
        self.clients.values_mut().filter(|c| c.0 == v6).for_each(|c| (c.1)(e.clone()));
    }

    /// Of this router.
    fn addresses(&mut self, now: Instant) {
        let mut all: Vec<IpAddr> = self.ifaces.ifs.values().flat_map(|i| &i.addrs).map(|a| a.addr).filter(|a| !a.is_loopback()).collect();
        all.sort_unstable();
        all.dedup();
        all.truncate(MAX_ADDRESSES);
        self.engine.addresses(all, now);
    }

    /// The RIB has told at least as much as the process before this one knew.
    fn informed(&mut self, now: Instant) {
        let Some(k) = self.waits.take() else { return };
        self.apply(now);
        self.addresses(now);
        self.engine.catch_up(k, now);
        self.act(now);
    }

    pub(crate) fn with(rib: Arc<dyn RibClient>, rng: Rng, engine: Engine, file: PathBuf, waits: bool, now: Instant) -> Manager {
        Manager {
            conf: Config::default(),
            engine,
            ifaces: Ifaces::default(),
            rib,
            link: Link::default(),
            backup: None,
            session: None,
            strangers: vec![],
            found: None,
            patient_until: None,
            beat_at: now,
            trouble: None,
            clients: BTreeMap::new(),
            debug: BTreeSet::new(),
            next: 0,
            rng,
            file,
            waits: waits.then(Known::default),
            follows: None,
            progress: None,
        }
    }
}

impl Protocol for Manager {
    type Input = Input;
    const NAME: &'static str = "mlag";
    const COMMANDS: &'static [Command] = COMMANDS;

    fn wants(l: &ConfigLine) -> bool {
        Config::wants(l) || l.section() == Section::Top && l.line.starts_with("debug mlag")
    }
    fn runs(l: &ConfigLine) -> bool {
        // Not the number of a bond alone.
        l.section() == Section::Mlag || l.section() == Section::Top && l.line == "mlag"
    }

    fn idle_command(line: &str) -> Result<String, CmdError> {
        match &line.split(' ').collect::<Vec<_>>()[..] {
            ["show", "mlag"] | ["show", "mlag", "interfaces" | "hosts" | "statistics"] => Ok("MLAG is not configured\n".into()),
            ["show", "mlag", "json"] | ["show", "mlag", "interfaces" | "hosts" | "statistics", "json"] => Ok("{}\n".into()),
            _ => Err(CmdError::Unknown),
        }
    }

    fn on_start(ctx: &Context, me: &Arc<Lazy<Self>>) -> Vec<Subscription> {
        vec![ctx.services().provide::<dyn Mlag>(Arc::new(Service { me: Arc::downgrade(me), next: AtomicU64::new(1) }))]
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Manager> {
        // There are no routes; the name only identifies the connection.
        let rib = ctx.connect_rib(Proto::Mlag, me.rib_sink()).map_err(io::Error::other)?;
        let s = rib_api::Subscription { interfaces: true, vrfs: true, mlag: true, ..Default::default() };
        rib.subscribe(s).map_err(io::Error::other)?;
        let now = Instant::now();
        let mut rng = Rng::from_system();
        let file = ctx.state_dir().join("mlag-tunnels.json");
        let own = std::fs::read_to_string(&file).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        let first = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as u64);
        let engine = Engine::new(rng.u64(), first, ctx.restarted(), own, now);
        Ok(Manager::with(rib.into(), rng, engine, file, ctx.takes_over(), now))
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        self.ifaces.update(&ev);
        if ev == RibEvent::Synced(SYNC) {
            return self.informed(now);
        }
        if let Some(k) = &mut self.waits {
            return k.hear(ev, now);
        }
        match ev {
            RibEvent::Interface(_) | RibEvent::InterfaceGone { .. } | RibEvent::Vrf(_) | RibEvent::VrfGone { .. } => {
                self.addresses(now);
                self.sync(now);
                // It may be possible to talk now.
                if self.session.is_none() {
                    self.beat_at = self.beat_at.min(now + Duration::from_millis(50));
                }
            }
            RibEvent::MlagPorts(p) => {
                if self.debugs("state") {
                    debug!("ports: {p:?}");
                }
                self.engine.ports(p, now);
            }
            RibEvent::MlagApplied { generation, error } => self.engine.applied(generation, error, now),
            RibEvent::MlagNews(n) => {
                if self.debugs("hosts") {
                    debug!("here: {n:?}");
                }
                self.engine.news(n, now);
            }
            _ => return,
        }
        self.act(now);
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Connect(id, v6, sink) => {
                // One for each family; an old one is about to go.
                self.clients.retain(|_, c| c.0 != v6);
                self.clients.insert(id, (v6, sink));
                self.engine.pim_connected(v6, now);
            }
            Input::Entry(id, k, e) => {
                if let Some((v6, _)) = self.clients.get(&id) {
                    self.engine.pim_entry(*v6, k, e);
                }
            }
            Input::Complete(id) => {
                if let Some((v6, _)) = self.clients.get(&id) {
                    self.engine.pim_complete(*v6, now);
                }
            }
            Input::Gone(id) => {
                if let Some((v6, _)) = self.clients.remove(&id) {
                    self.engine.pim_gone(v6, now);
                }
            }
        }
        self.act(now);
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        for (token, s) in self.link.listen.iter().chain(&self.link.find).flatten() {
            out.push(Watch { fd: s.fd(), token: *token, write: false });
        }
        out.extend(self.backup.iter().map(|b| Watch { fd: b.sock.fd(), token: b.token, write: false }));
        for c in self.strangers.iter().chain(&self.session) {
            out.push(Watch { fd: c.sock.fd(), token: c.token, write: !c.connected || !c.output.is_empty() });
        }
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let is = |s: &Option<(u64, Sock)>| s.as_ref().is_some_and(|s| s.0 == token);
        if let Some(i) = self.strangers.iter().position(|c| c.token == token) {
            self.stranger(i, now);
        } else if let Some(c) = self.session.as_mut().filter(|c| c.token == token) {
            // What has arrived counts, also if it was the last.
            let r = Self::stream(c);
            self.read_session(now);
            if let (Err(e), true) = (r, self.session.is_some()) {
                self.end_session(&e.to_string(), now);
            }
        } else if self.backup.as_ref().is_some_and(|b| b.token == token) {
            self.hear_backup(now);
        } else if let Some(i) = self.link.listen.iter().position(is) {
            self.accept(i == 1, now);
        } else if let Some(i) = self.link.find.iter().position(is) {
            self.hear_find(i == 1, now);
        }
        self.act(now);
    }

    fn deadline(&self) -> Option<Instant> {
        let beat = self.conf.pair.is_some().then_some(self.beat_at);
        self.engine.deadline(Instant::now()).into_iter().chain(beat).min()
    }

    fn tick(&mut self, now: Instant) {
        if self.beat_at <= now {
            self.beat_at = now + self.interval();
            self.beat(now);
        }
        self.engine.tick(now);
        self.act(now);
    }

    fn configure(&mut self, l: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let (no, w) = l.words();
        let ["debug", "mlag", ref w @ ..] = w[..] else { return self.conf.configure(l) };
        let what: Vec<&'static str> = DEBUGS.into_iter().filter(|d| w.is_empty() || w.contains(d)).collect();
        if w.iter().any(|x| !DEBUGS.contains(x)) {
            return Err(CmdError::Unknown);
        }
        for d in what {
            if no { self.debug.remove(d) } else { self.debug.insert(d) };
        }
        Ok(())
    }

    fn apply(&mut self, now: Instant) {
        if self.waits.is_some() {
            return;
        }
        let old = self.engine.conf.pair.clone();
        let talk = |p: &Option<crate::config::Pair>| p.as_ref().map(|p| (p.peer_link.clone(), p.peer_interface.clone(), p.peer_address, p.password.clone(), p.system_mac));
        let changed = talk(&old) != talk(&self.conf.pair) && old.is_some();
        self.engine.configure(self.conf.clone(), now);
        self.act(now);
        if changed {
            if self.session.is_some() {
                self.end_session("the configuration has changed", now);
            }
            self.strangers.clear();
            (self.found, self.link) = (None, Link::default());
        }
        self.sync(now);
        self.beat_at = now;
        self.act(now);
    }

    fn running_config(&self) -> String {
        let mut o = String::new();
        if self.debug.len() == DEBUGS.len() {
            o += "debug mlag\n";
        } else {
            self.debug.iter().for_each(|d| putln!(o, "debug mlag {d}"));
        }
        o + &self.conf.text()
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let w: Vec<&str> = line.split(' ').collect();
        match &w[..] {
            ["show", "debugging"] | ["show", "debugging", "mlag"] => {
                let mut o = String::from("MLAG debugging status:\n");
                self.debug.iter().for_each(|d| putln!(o, "  MLAG {d} debugging is on"));
                Ok(o)
            }
            ["clear", "mlag", "statistics"] => {
                self.engine.stats = Default::default();
                Ok(String::new())
            }
            ["clear", "mlag", "role"] => {
                self.engine.reelect();
                self.act(now);
                Ok(String::new())
            }
            ["show", "mlag", w @ ..] => {
                let (w, json) = strip(w, "json");
                show::show(self, w, json, now)
            }
            _ => Err(CmdError::Unknown),
        }
    }

    const HANDOVER: u32 = 1;
    /// Routers give up others that are silent for less than a second at worst. The old process
    /// goes on with signs of life in sessions, but not with what is said over the backup address.
    const HANDOVER_LIMIT: Duration = Duration::from_secs(2);

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }
    fn export(&mut self, to: &mut ToNext, now: Instant) -> Result<(), String> {
        self.progress = write(to, self, now).map_err(|e| e.to_string())?;
        Ok(())
    }
    fn overlap(&mut self, now: Instant) {
        let every = self.interval();
        let (Some(p), Some(c)) = (&mut self.progress, &mut self.session) else { return };
        if p.go_on(c, every, now).is_err() {
            // Whoever goes on will notice.
            self.progress = None;
        }
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.progress.as_ref().map(Progress::deadline)
    }
    fn resume(&mut self, _now: Instant) {
        self.progress = None;
    }
    fn adopt(&mut self, from: &mut In, _now: Instant) -> Result<(), String> {
        read(from, self).map_err(|e| e.to_string())
    }
    fn go(&mut self, now: Instant) {
        if let (Some(f), Some(c)) = (self.follows.take(), &mut self.session) {
            follow(f, c);
        }
        if self.rib.sync(SYNC).is_err() {
            self.informed(now);
        }
    }

    fn stop(&mut self, why: Stop, now: Instant) {
        self.engine.stop(why == Stop::Restart || retains(), now);
        self.act(now);
        for (_, (_, mut sink)) in std::mem::take(&mut self.clients) {
            sink(Event::Closed);
        }
    }
}
