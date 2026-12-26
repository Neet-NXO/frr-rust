//! The RIB for protocols in other processes, over a Unix socket.
//!
//! [`connect`] gives a [`RibClient`] that behaves like one in the RIB's own
//! process, with these additions:
//!
//! - If the RIB goes away, the sink gets [`RibEvent::Closed`] as its last event,
//!   and all calls fail from then on. Connect again and submit everything.
//! - If a protocol crashes, that is, its connection ends without the client having
//!   been dropped, its routes are held for [`CRASH_HOLD`] as after
//!   [`RibClient::hold_routes`]. The next client should call [`RibClient::sweep`]
//!   once it has submitted all its routes.
//! - [`RibClient::submit`] blocks while the RIB is busy, as it does without a
//!   socket between. Events never block the RIB: they are queued for a slow
//!   client, and one that is hopelessly behind is disconnected.
//! - If the RIB hands its work over to another process, its connections go along,
//!   and clients do not notice: see [`Front`].

use crate::wire::{dial, lock, put_message, read_message, wrong_data, ThreadStart, MAX_MESSAGE, USE, WATCH, WELCOME};
use crate::*;
use std::io::{self, BufReader, Read, Write};
use std::net::Shutdown;
use std::os::fd::AsRawFd;
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicU8, AtomicUsize, Ordering::*};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Condvar, Mutex, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

pub const CRASH_HOLD: Duration = Duration::from_secs(300);

/// So many events, or routes in them, may wait for a client.
const MAX_WAITING: usize = 20_000_000;

// ---- messages ----

/// Like [`RibEvent`] and all types in them, this may only be extended with new variants at the
/// end: see [`crate::wire`].
#[derive(Serialize, Deserialize, Debug, PartialEq)]
enum Request {
    /// The client was dropped, rather than lost.
    Bye,
    /// Always the first.
    Hello(Proto),
    Submit(RouteBatch),
    Subscribe(Subscription),
    Track(VrfId, IpAddr, u32),
    Untrack(VrfId, IpAddr, u32),
    Flush(Option<VrfId>),
    AllocateLabels(u32),
    ReserveLabels(u32, u32),
    ReleaseLabels(u32, u32),
    SetLabels(Vec<(u32, Option<LabelAction>)>),
    SetFec(Prefix, Vec<FecLabel>),
    SetPolicy(u32, IpAddr, Option<NextHopGroup>),
    HoldRoutes(Duration),
    Sweep,
    WillSweep(Option<Duration>),
    FlowsComplete,
    SetProtodown(u32, bool),
    SetFlood(u32, IpAddr, bool),
    SetRemoteMac(u32, Mac, Option<IpAddr>, Option<RemoteMac>),
    SetEsVteps(Esi, Vec<IpAddr>),
    SetEsDf(Esi, bool),
    SetSid(Ipv6Addr, Option<SidAction>),
    SetFlows(VrfId, Vec<FlowRule>),
    SetAdvertise(u32, bool),
    SetMlag(Option<MlagSetup>),
    MlagPeer(MlagPeer),
    Sync(u64),
    Renew(Duration),
}

// ---- the protocol's end ----

struct Remote {
    /// The socket, and space to encode in.
    out: Mutex<(UnixStream, Vec<u8>)>,
    /// Dropped: no more events.
    done: Arc<AtomicBool>,
}

/// Connect to the RIB at `path`, and return once it has answered. If there is a
/// socket but nobody serves it at the moment, this waits.
pub fn connect(path: &Path, proto: Proto, mut sink: EventSink) -> io::Result<Box<dyn RibClient>> {
    let s = dial(path, USE)?;
    let input = s.try_clone()?;
    let done = Arc::new(AtomicBool::new(false));
    let c = Remote { out: Mutex::new((s, vec![])), done: done.clone() };
    c.send(Request::Hello(proto)).map_err(|_| io::ErrorKind::ConnectionReset)?;
    std::thread::Builder::new().name("rib-events".into()).spawn(move || {
        let mut input = BufReader::with_capacity(1 << 16, input);
        let mut buf = vec![];
        loop {
            let e = read_message(&mut input, &mut buf);
            if done.load(Relaxed) {
                return;
            }
            match e {
                Ok(Some(RibEvent::Closed)) | Ok(None) => break,
                Ok(Some(e)) => sink(e),
                Err(e) => {
                    eprintln!("connection to the RIB: {e}");
                    break;
                }
            }
        }
        // Calls must fail from now on.
        let _ = input.get_ref().shutdown(Shutdown::Both);
        sink(RibEvent::Closed);
    })?;
    Ok(Box::new(c))
}

impl Remote {
    fn send(&self, r: Request) -> Result<(), RibClosed> {
        let mut g = lock(&self.out);
        let (s, buf) = &mut *g;
        buf.clear();
        put_message(&r, buf);
        let sent = s.write_all(buf);
        if buf.capacity() > 1 << 20 {
            *buf = vec![];
        }
        sent.map_err(|_| RibClosed)
    }
}

impl Drop for Remote {
    fn drop(&mut self) {
        self.done.store(true, Relaxed);
        let _ = self.send(Request::Bye);
        // What has been sent still arrives.
        let _ = lock(&self.out).0.shutdown(Shutdown::Both);
    }
}

impl RibClient for Remote {
    fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
        self.send(Request::Submit(b))
    }
    fn subscribe(&self, s: Subscription) -> Result<(), RibClosed> {
        self.send(Request::Subscribe(s))
    }
    fn track_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.send(Request::Track(vrf, a, 0))
    }
    fn untrack_nexthop(&self, vrf: VrfId, a: IpAddr) -> Result<(), RibClosed> {
        self.send(Request::Untrack(vrf, a, 0))
    }
    fn flush(&self, vrf: Option<VrfId>) -> Result<(), RibClosed> {
        self.send(Request::Flush(vrf))
    }
    fn allocate_labels(&self, size: u32) -> Result<(), RibClosed> {
        self.send(Request::AllocateLabels(size))
    }
    fn reserve_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.send(Request::ReserveLabels(start, size))
    }
    fn release_labels(&self, start: u32, size: u32) -> Result<(), RibClosed> {
        self.send(Request::ReleaseLabels(start, size))
    }
    fn set_labels(&self, l: Vec<(u32, Option<LabelAction>)>) -> Result<(), RibClosed> {
        self.send(Request::SetLabels(l))
    }
    fn set_fec(&self, p: Prefix, l: Vec<FecLabel>) -> Result<(), RibClosed> {
        self.send(Request::SetFec(p, l))
    }
    fn set_policy(&self, color: u32, end: IpAddr, path: Option<NextHopGroup>) -> Result<(), RibClosed> {
        self.send(Request::SetPolicy(color, end, path))
    }
    fn track_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.send(Request::Track(vrf, a, color))
    }
    fn untrack_colored(&self, vrf: VrfId, a: IpAddr, color: u32) -> Result<(), RibClosed> {
        self.send(Request::Untrack(vrf, a, color))
    }
    fn hold_routes(&self, time: Duration) -> Result<(), RibClosed> {
        self.send(Request::HoldRoutes(time))
    }
    fn sweep(&self) -> Result<(), RibClosed> {
        self.send(Request::Sweep)
    }
    fn will_sweep(&self, limit: Option<Duration>) -> Result<(), RibClosed> {
        self.send(Request::WillSweep(limit))
    }
    fn sync(&self, n: u64) -> Result<(), RibClosed> {
        self.send(Request::Sync(n))
    }
    fn renew(&self, limit: Duration) -> Result<(), RibClosed> {
        self.send(Request::Renew(limit))
    }
    fn flows_complete(&self) -> Result<(), RibClosed> {
        self.send(Request::FlowsComplete)
    }
    fn set_protodown(&self, ifindex: u32, down: bool) -> Result<(), RibClosed> {
        self.send(Request::SetProtodown(ifindex, down))
    }
    fn set_flood(&self, vni: u32, vtep: IpAddr, on: bool) -> Result<(), RibClosed> {
        self.send(Request::SetFlood(vni, vtep, on))
    }
    fn set_remote_mac(&self, vni: u32, mac: Mac, ip: Option<IpAddr>, r: Option<RemoteMac>) -> Result<(), RibClosed> {
        self.send(Request::SetRemoteMac(vni, mac, ip, r))
    }
    fn set_es_vteps(&self, esi: Esi, v: Vec<IpAddr>) -> Result<(), RibClosed> {
        self.send(Request::SetEsVteps(esi, v))
    }
    fn set_es_df(&self, esi: Esi, df: bool) -> Result<(), RibClosed> {
        self.send(Request::SetEsDf(esi, df))
    }
    fn set_sid(&self, sid: Ipv6Addr, a: Option<SidAction>) -> Result<(), RibClosed> {
        self.send(Request::SetSid(sid, a))
    }
    fn set_flows(&self, vrf: VrfId, r: Vec<FlowRule>) -> Result<(), RibClosed> {
        self.send(Request::SetFlows(vrf, r))
    }
    fn set_advertise(&self, ifindex: u32, on: bool) -> Result<(), RibClosed> {
        self.send(Request::SetAdvertise(ifindex, on))
    }
    fn set_mlag(&self, s: Option<MlagSetup>) -> Result<(), RibClosed> {
        self.send(Request::SetMlag(s))
    }
    fn mlag_peer(&self, p: MlagPeer) -> Result<(), RibClosed> {
        self.send(Request::MlagPeer(p))
    }
}

// ---- the RIB's end ----

/// A connection as one process of the RIB hands it to the next: the socket, and how far it is.
pub struct Connection {
    pub stream: UnixStream,
    /// [`WATCH`] or [`USE`], if it has said that already.
    pub purpose: Option<u8>,
    pub proto: Option<Proto>,
    /// [`RibClient::number`], if the RIB knows it.
    pub client: Option<u64>,
    /// It has said how long its routes are to be kept without it.
    pub held: bool,
    /// Read, but not carried out.
    pub input: Vec<u8>,
    /// Not sent yet.
    pub output: Vec<u8>,
}

/// One that is served here.
struct Session {
    id: u64,
    c: Connection,
    rib: Option<Box<dyn RibClient>>,
    events: Option<Events>,
}

/// What the RIB says, on the way to the writer. `None` only wakes it.
struct Events {
    from: Receiver<Option<RibEvent>>,
    to: Weak<Sender<Option<RibEvent>>>,
    waiting: Arc<AtomicUsize>,
}

/// Why a connection is not read any more.
enum Halt {
    /// We are to stop, not the client: see [`Mode`].
    Stopped,
    Ended,
    Bye,
    /// The RIB has ended.
    Closed,
    Wrong(io::Error),
}

const RUN: u8 = 0;
/// All threads leave everything as it is.
const FREEZE: u8 = 1;
/// They end once everything has been read.
const END: u8 = 2;

struct Shared {
    rib: Arc<dyn RibService>,
    listener: UnixListener,
    start: ThreadStart,
    mode: AtomicU8,
    /// Something can be read from the second one unless the mode is [`RUN`].
    wake: (UnixStream, UnixStream),
    next: AtomicU64,
    acceptor: Mutex<Option<JoinHandle<()>>>,
    threads: Mutex<Vec<JoinHandle<()>>>,
    /// Those whose thread has stopped because of [`FREEZE`].
    frozen: Mutex<Vec<Session>>,
    /// All connections, with the protocol if they have said it, for [`Shared::enter`].
    known: Mutex<Vec<(Option<Proto>, u64, UnixStream)>>,
    left: Condvar,
}

/// Serves the RIB until dropped, which ends the connections, unless they are
/// [frozen](Front::freeze).
pub struct Server(Arc<Shared>);

/// What the RIB can do with its connections: see [`RibService::served`].
#[derive(Clone)]
pub struct Front(Weak<Shared>);

/// Serve the RIB on `listener` until the result is dropped.
pub fn serve(listener: UnixListener, rib: Arc<dyn RibService>, start: ThreadStart) -> io::Result<Server> {
    let s = Arc::new(Shared {
        rib,
        listener,
        start,
        mode: AtomicU8::new(RUN),
        wake: UnixStream::pair()?,
        next: AtomicU64::new(0),
        acceptor: Mutex::default(),
        threads: Mutex::default(),
        frozen: Mutex::default(),
        known: Mutex::default(),
        left: Condvar::new(),
    });
    for c in s.rib.served(Front(Arc::downgrade(&s))) {
        s.add(c);
    }
    s.run()?;
    Ok(Server(s))
}

impl Drop for Server {
    fn drop(&mut self) {
        if self.0.mode.load(Acquire) == RUN {
            self.0.halt(END);
        }
    }
}

impl Front {
    /// Stop reading and writing, wherever that is, and accepting. Before that, the RIB gets
    /// everything that has been read completely, so it must go on with its work until this
    /// returns. What it says from then on stays here.
    pub fn freeze(&self) {
        if let Some(s) = self.0.upgrade().filter(|s| s.mode.load(Acquire) == RUN) {
            s.halt(FREEZE);
        }
    }

    /// All connections, after [`Front::freeze`]. The RIB says nothing from now on.
    pub fn connections(&self) -> io::Result<Vec<Connection>> {
        let Some(s) = self.0.upgrade() else { return Ok(vec![]) };
        let mut all = lock(&s.frozen);
        all.sort_by_key(|s| s.id);
        all.iter_mut().map(Session::copy).collect()
    }

    /// Go on after [`Front::freeze`].
    pub fn resume(&self) -> io::Result<()> {
        match self.0.upgrade().filter(|s| s.mode.load(Acquire) == FREEZE) {
            Some(s) => s.run(),
            None => Ok(()),
        }
    }
}

impl Session {
    fn copy(&mut self) -> io::Result<Connection> {
        let c = &mut self.c;
        if let Some(e) = &self.events {
            e.from.try_iter().flatten().for_each(|v| e.take(&v, &mut c.output));
        }
        Ok(Connection { stream: c.stream.try_clone()?, input: c.input.clone(), output: c.output.clone(), ..*c })
    }
}

impl Events {
    /// Encode one that has been received.
    fn take(&self, e: &RibEvent, out: &mut Vec<u8>) {
        self.waiting.fetch_sub(weight(e), Relaxed);
        put_message(e, out);
    }
}

impl Shared {
    fn add(&self, c: Connection) {
        let id = self.next.fetch_add(1, Relaxed);
        lock(&self.frozen).push(Session { id, c, rib: None, events: None });
    }

    /// Start the threads.
    fn run(self: &Arc<Self>) -> io::Result<()> {
        if self.mode.swap(RUN, AcqRel) != RUN {
            (&self.wake.1).read_exact(&mut [0])?;
        }
        let mut all = std::mem::take(&mut *lock(&self.frozen));
        all.sort_by_key(|s| s.id);
        // First all of them: somebody may wait for one that is lost.
        for s in &all {
            self.know(s.c.proto, s.id, &s.c.stream)?;
        }
        all.into_iter().for_each(|s| self.spawn(s));
        let s = self.clone();
        *lock(&self.acceptor) = Some(self.thread("rib-client", move || s.accept())?);
        Ok(())
    }

    fn thread(&self, name: &str, f: impl FnOnce() + Send + 'static) -> io::Result<JoinHandle<()>> {
        let start = self.start.clone();
        std::thread::Builder::new().name(name.into()).spawn(move || {
            start();
            f();
        })
    }

    fn halt(&self, mode: u8) {
        self.mode.store(mode, Release);
        let _ = (&self.wake.0).write_all(&[0]);
        drop(lock(&self.known));
        self.left.notify_all();
        let a = lock(&self.acceptor).take();
        a.into_iter().for_each(|t| drop(t.join()));
        if mode == END {
            // What has been said until now still counts.
            lock(&self.known).iter().for_each(|c| drop(c.2.shutdown(Shutdown::Read)));
        }
        let all = std::mem::take(&mut *lock(&self.threads));
        all.into_iter().for_each(|t| drop(t.join()));
    }

    fn accept(self: Arc<Self>) {
        while self.ready(&self.listener, false).is_ok() {
            match self.listener.accept().and_then(|(s, _)| s.set_nonblocking(true).map(|()| s)) {
                Ok(stream) => {
                    let c = Connection { stream, purpose: None, proto: None, client: None, held: false, input: vec![], output: vec![] };
                    let id = self.next.fetch_add(1, Relaxed);
                    if let Err(e) = self.know(None, id, &c.stream) {
                        eprintln!("client of the RIB: {e}");
                    }
                    self.spawn(Session { id, c, rib: None, events: None });
                }
                // Out of file descriptors, probably.
                Err(_) => std::thread::sleep(Duration::from_millis(100)),
            }
        }
    }

    fn spawn(self: &Arc<Self>, s: Session) {
        let (me, id) = (self.clone(), s.id);
        let mut g = lock(&self.threads);
        g.retain(|t| !t.is_finished());
        match self.thread("rib-client", move || me.session(s)) {
            Ok(t) => g.push(t),
            Err(e) => {
                eprintln!("client of the RIB: {e}");
                self.forget(id);
            }
        }
    }

    /// Wait until the socket can be read or written, or everything is to stop.
    fn ready(&self, s: &impl AsRawFd, write: bool) -> Result<(), Halt> {
        let mut fds = [sys::watch(s, write), sys::watch(&self.wake.1, false)];
        while fds[0].revents == 0 {
            if self.mode.load(Acquire) != RUN {
                return Err(Halt::Stopped);
            }
            sys::poll(&mut fds, None);
        }
        Ok(())
    }

    fn know(&self, proto: Option<Proto>, id: u64, s: &UnixStream) -> io::Result<()> {
        let mut all = lock(&self.known);
        match all.iter_mut().find(|c| c.1 == id) {
            Some(c) => c.0 = proto,
            None => all.push((proto, id, s.try_clone()?)),
        }
        self.left.notify_all();
        Ok(())
    }

    fn forget(&self, id: u64) {
        lock(&self.known).retain(|c| c.1 != id);
        self.left.notify_all();
    }

    /// A protocol that has crashed may be back before everything it had sent is
    /// processed. Wait for that, or its new routes would be held as old ones.
    fn enter(&self, proto: Proto, id: u64, s: &UnixStream) -> Result<(), Halt> {
        self.know(Some(proto), id, s)?;
        let mut all = lock(&self.known);
        let dead: Vec<u64> = all.iter().filter(|c| c.1 < id && hung_up(&c.2)).map(|c| c.1).collect();
        // One that has not said what it is may be of this protocol as well.
        while all.iter().any(|c| dead.contains(&c.1) && c.0.is_none_or(|p| p == proto)) {
            if self.mode.load(Acquire) == FREEZE {
                return Err(Halt::Stopped);
            }
            all = self.left.wait(all).unwrap_or_else(|e| e.into_inner());
        }
        Ok(())
    }

    /// The thread of one connection.
    fn session(self: Arc<Self>, mut s: Session) {
        let mut input = Input { to: s.c.input.len(), buf: std::mem::take(&mut s.c.input), from: 0 };
        let mut writer = None;
        let why = self.greet(&mut s, &mut input).and_then(|()| self.converse(&mut s, &mut input, &mut writer)).unwrap_or_else(|h| h);
        if matches!(why, Halt::Stopped) && self.mode.load(Acquire) == FREEZE {
            let rest = writer.take().map(|(w, wake): (Writer, Wake)| {
                if let Some(to) = wake.upgrade() {
                    let _ = to.send(None);
                }
                w.join().ok().flatten()
            });
            s.c.input = input.buf[input.from..input.to].to_vec();
            // It may have lost the client. What that has said before is still to be read.
            if let Some(Some((events, out))) = rest {
                (s.events, s.c.output) = (Some(events), out);
            }
            return lock(&self.frozen).push(s);
        }
        if let Halt::Wrong(e) = &why {
            eprintln!("client of the RIB{}: {e}", s.c.proto.map_or(String::new(), |p| format!(" ({})", p.name())));
        }
        if let Some(rib) = s.rib.filter(|_| !s.c.held && !matches!(why, Halt::Bye | Halt::Closed)) {
            let _ = rib.hold_routes(CRASH_HOLD);
        }
        if s.c.purpose == Some(WATCH) && wire::followed() {
            let _ = (&s.c.stream).write_all(&[1]);
        }
        let _ = s.c.stream.shutdown(Shutdown::Both);
        // The RIB drops the sink with its client, which ends the writer.
        if let Some((w, _)) = writer {
            let _ = w.join();
        }
        self.forget(s.id);
    }

    /// Until the client can say what it wants from the RIB.
    fn greet(&self, s: &mut Session, input: &mut Input) -> Result<(), Halt> {
        let c = &mut s.c;
        let purpose = match c.purpose {
            Some(p) => p,
            None => {
                let p = input.need(1, &c.stream, self)?[0];
                input.from += 1;
                // There is room for the first byte.
                (&c.stream).write_all(&[WELCOME])?;
                *c.purpose.insert(p)
            }
        };
        match purpose {
            USE => {}
            // Until it goes, or we do.
            WATCH => loop {
                input.need(1, &c.stream, self)?;
                input.from += 1;
            },
            _ => return Err(Halt::Ended),
        }
        if s.rib.is_some() {
            return Ok(());
        }
        let proto = match c.proto {
            Some(p) => p,
            None => match input.message(&c.stream, self)? {
                Request::Hello(p) => *c.proto.insert(p),
                _ => return Err(wrong_data().into()),
            },
        };
        self.enter(proto, s.id, &c.stream)?;
        let (tx, from) = channel();
        let (tx, waiting) = (Arc::new(tx), Arc::new(AtomicUsize::new(0)));
        let events = Events { from, to: Arc::downgrade(&tx), waiting: waiting.clone() };
        let sink = sink(tx, waiting, c.stream.try_clone()?);
        let rib = match c.client {
            Some(n) => self.rib.attach(n, proto, sink),
            None => self.rib.connect(proto, sink),
        };
        let rib = rib.map_err(|_| Halt::Closed)?;
        c.client = rib.number();
        (s.rib, s.events) = (Some(rib), Some(events));
        Ok(())
    }

    /// Carry out what the client says, while another thread writes what the RIB says.
    fn converse(self: &Arc<Self>, s: &mut Session, input: &mut Input, writer: &mut Option<(Writer, Wake)>) -> Result<Halt, Halt> {
        let Some(rib) = &s.rib else { return Ok(Halt::Closed) };
        if let Some(events) = s.events.take() {
            let (me, stream, wake, out) = (self.clone(), s.c.stream.try_clone()?, events.to.clone(), std::mem::take(&mut s.c.output));
            let w = std::thread::Builder::new().name("rib-events".into()).spawn(move || {
                (me.start)();
                let r = me.write_events(&stream, events, out);
                if r.is_none() {
                    // The RIB is gone, or the client.
                    let _ = stream.shutdown(Shutdown::Both);
                }
                r
            })?;
            *writer = Some((w, wake));
        }
        loop {
            let r = match input.message(&s.c.stream, self)? {
                Request::Bye => return Ok(Halt::Bye),
                r => r,
            };
            s.c.held |= matches!(r, Request::HoldRoutes(_));
            carry_out(&**rib, r).map_err(|_| Halt::Closed)?;
        }
    }

    /// `None`: the connection cannot be used any more. Otherwise we are to stop, and this is left.
    fn write_events(&self, mut to: &UnixStream, events: Events, mut out: Vec<u8>) -> Option<(Events, Vec<u8>)> {
        loop {
            let mut n = 0;
            while n < out.len() {
                match to.write(&out[n..]) {
                    Ok(m) => n += m,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => if self.ready(to, true).is_err() {
                        out.drain(..n);
                        return Some((events, out));
                    },
                    Err(_) => return None,
                }
            }
            out.clear();
            if self.mode.load(Acquire) != RUN {
                return Some((events, out));
            }
            let mut next = events.from.recv().ok()?;
            while let Some(e) = next {
                events.take(&e, &mut out);
                next = if out.len() < 1 << 16 { events.from.try_recv().ok().flatten() } else { None };
            }
        }
    }
}

type Writer = JoinHandle<Option<(Events, Vec<u8>)>>;
type Wake = Weak<Sender<Option<RibEvent>>>;

impl From<io::Error> for Halt {
    fn from(e: io::Error) -> Halt {
        match e.kind() {
            // It has not read all that it was told, for instance as another process has taken
            // its place.
            io::ErrorKind::ConnectionReset | io::ErrorKind::BrokenPipe => Halt::Ended,
            _ => Halt::Wrong(e),
        }
    }
}

/// What has been read from a connection. Reading can stop after any byte and go on later.
struct Input {
    buf: Vec<u8>,
    /// Between these two is what has not been used yet.
    from: usize,
    to: usize,
}

impl Input {
    /// The next `n` bytes. They stay.
    fn need(&mut self, n: usize, mut s: &UnixStream, by: &Shared) -> Result<&[u8], Halt> {
        if self.buf.len() - self.from < n {
            self.buf.copy_within(self.from..self.to, 0);
            (self.from, self.to) = (0, self.to - self.from);
        }
        while self.to - self.from < n {
            if self.to == self.buf.len() {
                self.buf.resize((2 * self.to).max(1 << 16), 0);
            }
            match s.read(&mut self.buf[self.to..]) {
                Ok(0) => return Err(Halt::Ended),
                Ok(m) => self.to += m,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => by.ready(s, false)?,
                Err(e) => return Err(e.into()),
            }
        }
        Ok(&self.buf[self.from..self.from + n])
    }

    fn message(&mut self, s: &UnixStream, by: &Shared) -> Result<Request, Halt> {
        if by.mode.load(Acquire) == FREEZE {
            return Err(Halt::Stopped);
        }
        let n = self.need(4, s, by)?;
        let n = u32::from_le_bytes([n[0], n[1], n[2], n[3]]) as usize;
        if n > MAX_MESSAGE {
            return Err(wrong_data().into());
        }
        let r = wire::get(&self.need(4 + n, s, by)?[4..]).ok_or_else(wrong_data)?;
        self.from += 4 + n;
        // One long message should not cost memory for ever.
        if self.from == self.to && self.buf.len() > 1 << 20 {
            *self = Input { buf: vec![], from: 0, to: 0 };
        }
        Ok(r)
    }
}

fn hung_up(s: &UnixStream) -> bool {
    let mut p = [sys::pollfd { events: 0, ..sys::watch(s, false) }];
    sys::poll(&mut p, Some(Duration::ZERO)) > 0 && p[0].revents & libc::POLLHUP != 0
}

fn carry_out(rib: &dyn RibClient, r: Request) -> Result<(), RibClosed> {
    match r {
        // Not in the middle.
        Request::Bye | Request::Hello(_) => Ok(()),
        Request::Submit(b) => rib.submit(b),
        Request::Subscribe(s) => rib.subscribe(s),
        Request::Track(v, a, 0) => rib.track_nexthop(v, a),
        Request::Track(v, a, c) => rib.track_colored(v, a, c),
        Request::Untrack(v, a, 0) => rib.untrack_nexthop(v, a),
        Request::Untrack(v, a, c) => rib.untrack_colored(v, a, c),
        Request::Flush(v) => rib.flush(v),
        Request::AllocateLabels(n) => rib.allocate_labels(n),
        Request::ReserveLabels(s, n) => rib.reserve_labels(s, n),
        Request::ReleaseLabels(s, n) => rib.release_labels(s, n),
        Request::SetLabels(l) => rib.set_labels(l),
        Request::SetFec(p, l) => rib.set_fec(p, l),
        Request::SetPolicy(c, e, p) => rib.set_policy(c, e, p),
        Request::HoldRoutes(t) => rib.hold_routes(t),
        Request::Sweep => rib.sweep(),
        Request::WillSweep(t) => rib.will_sweep(t),
        Request::FlowsComplete => rib.flows_complete(),
        Request::SetProtodown(i, d) => rib.set_protodown(i, d),
        Request::SetFlood(n, a, on) => rib.set_flood(n, a, on),
        Request::SetRemoteMac(n, m, i, r) => rib.set_remote_mac(n, m, i, r),
        Request::SetEsVteps(e, v) => rib.set_es_vteps(e, v),
        Request::SetEsDf(e, d) => rib.set_es_df(e, d),
        Request::SetSid(s, a) => rib.set_sid(s, a),
        Request::SetFlows(v, r) => rib.set_flows(v, r),
        Request::SetAdvertise(i, on) => rib.set_advertise(i, on),
        Request::SetMlag(s) => rib.set_mlag(s),
        Request::MlagPeer(p) => rib.mlag_peer(p),
        Request::Sync(n) => rib.sync(n),
        Request::Renew(t) => rib.renew(t),
    }
}

fn weight(e: &RibEvent) -> usize {
    1 + match e {
        RibEvent::Redistribute { routes, .. } => routes.len(),
        RibEvent::FibResult { installed, failed, .. } => installed.len() + failed.len(),
        _ => 0,
    }
}

fn sink(tx: Arc<Sender<Option<RibEvent>>>, waiting: Arc<AtomicUsize>, s: UnixStream) -> EventSink {
    Box::new(move |e| {
        if waiting.fetch_add(weight(&e), Relaxed) > MAX_WAITING {
            let _ = s.shutdown(Shutdown::Both);
            return;
        }
        let _ = tx.send(Some(e));
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde::de::DeserializeOwned;
    use std::sync::mpsc::RecvTimeoutError;

    fn a(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn batch() -> RouteBatch {
        let mut b = RouteBatch::new(VrfId(7));
        let hops = vec![
            NextHop { weight: 200, color: 9, backup: true, ..NextHop::gateway(a("10.0.0.1")).with_encap(Encap::Mpls(Labels::new(&[16, 1_000_000]).unwrap())) },
            NextHop { vrf: Some(VrfId(3)), onlink: true, ..NextHop::interface(4).with_encap(Encap::Srv6(Segments::new(&["fc00::1".parse().unwrap()]).unwrap().reduced(true))) },
            NextHop::blackhole().with_encap(Encap::Vxlan { vni: 100, router_mac: [1, 2, 3, 4, 5, 6] }),
        ];
        let x = b.attrs(RouteAttrs { tag: 5, src: Some(a("::1")), ..RouteAttrs::new(NextHopGroup::new(hops, false), 200).metric(u32::MAX).mtu(1400) });
        let y = b.attrs(RouteAttrs::new(NextHopGroup::gateway(a("2001:db8::1")), 20));
        for (p, k) in [("0.0.0.0/0", x), ("10.128.0.0/9", x), ("1.2.3.4/32", y), ("2001:db8::/33", y), ("::/0", x), ("::1/128", x)] {
            b.add(p.parse().unwrap(), k);
        }
        b.withdraw("10.0.0.0/8".parse().unwrap());
        b.add("11.0.0.0/8".parse().unwrap(), x);
        b
    }

    fn requests() -> Vec<Request> {
        let flows = vec![FlowRule {
            ipv6: true,
            matches: vec![
                FlowMatch::Destination("fc00::/7".parse().unwrap()), FlowMatch::Protocol(vec![(6, 6), (17, 20)]), FlowMatch::TcpFlags(vec![(2, 2)]),
                FlowMatch::Fragment(vec![FragmentKind::First, FragmentKind::NotFragment]),
                FlowMatch::SourceBits { mask: "0:ff::".parse().unwrap(), value: "0:12::".parse().unwrap() }, FlowMatch::FlowLabel(vec![(1, 0xfffff)]),
            ],
            actions: FlowActions { rate_bytes: Some(u64::MAX), set_dscp: Some(46), continue_: true, ..Default::default() },
            interfaces: vec!["eth0".into()],
        }];
        let fec = FecLabel { gateway: a("10.0.0.1"), ifindex: 3, label: 17 };
        vec![
            Request::Hello(Proto::SrTe), Request::Submit(batch()), Request::Submit(RouteBatch::default()),
            Request::Subscribe(Subscription { interfaces: true, redistribute: vec![Proto::Ospf, Proto::Static], locators: true, ..Default::default() }),
            Request::Track(VrfId(1), a("1.1.1.1"), 0), Request::Untrack(VrfId(1), a("::1"), 5), Request::Flush(None), Request::Flush(Some(VrfId(2))),
            Request::AllocateLabels(10), Request::ReserveLabels(16000, 8000), Request::ReleaseLabels(16, 1),
            Request::SetLabels(vec![(100, None), (101, Some(LabelAction::PopToVrf(VrfId(9)))), (102, Some(LabelAction::Forward(NextHopGroup::gateway(a("1.1.1.1")))))]),
            Request::SetFec("1.1.1.1/32".parse().unwrap(), vec![fec]), Request::SetPolicy(1, a("1.1.1.1"), None), Request::HoldRoutes(Duration::from_millis(1500)), Request::Sweep, Request::WillSweep(None), Request::FlowsComplete, Request::WillSweep(Some(Duration::from_secs(120))),
            Request::SetProtodown(1, true), Request::SetFlood(10, a("1.1.1.1"), false),
            Request::SetRemoteMac(1, [9; 6], Some(a("1.1.1.1")), Some(RemoteMac { dest: MacDest::Segment([7; 10]), flags: MacFlags { sticky: true, ..Default::default() }, seq: 4 })),
            Request::SetEsVteps([1; 10], vec![a("1.1.1.1"), a("::1")]), Request::SetEsDf([1; 10], false),
            Request::SetSid("fc00::1".parse().unwrap(), Some(SidAction::EndX { gateway: a("fe80::1"), ifindex: 2 })), Request::SetFlows(VrfId(0), flows),
            Request::SetAdvertise(300, true), Request::Bye, Request::SetMlag(None),
            Request::SetMlag(Some(MlagSetup {
                generation: 7, peer_link: "peer".into(), system: Some(([2; 6], 1000)), anycast: Some(a("10.0.0.9")), own: vec![("vx".into(), a("::9"))], first: true,
                bonds: vec![MlagBond { name: "bond1".into(), id: 1, hold: true, shared: false, quiet: true, alone: false }], ask: false,
            })),
            Request::MlagPeer(MlagPeer::News(news())), Request::MlagPeer(MlagPeer::Lost),
            Request::Sync(u64::MAX), Request::Renew(Duration::from_secs(30)),
        ]
    }

    fn news() -> Vec<MlagNews> {
        vec![
            MlagNews::Host { vlan: 10, mac: [4; 6], at: Some((MlagPlace::Bond(1), 3)), failed: false }, MlagNews::Host { vlan: 0, mac: [4; 6], at: None, failed: true },
            MlagNews::Neighbor { vlan: 10, ip: a("::1"), mac: [4; 6], router: true, fresh: true }, MlagNews::Ask { vlan: 1, ip: a("10.0.0.1") },
        ]
    }

    fn events() -> Vec<RibEvent> {
        let addr = InterfaceAddr { addr: a("10.0.0.1"), len: 31, peer: Some(a("10.0.0.0")) };
        let p: Prefix = "10.0.0.0/8".parse().unwrap();
        vec![
            RibEvent::Interface(InterfaceInfo {
                ifindex: 1000, name: "eth0.7".into(), vrf: VrfId(4), mtu: 9000, mac: vec![1, 2, 3, 4, 5, 6], admin_up: true, oper_up: false, kind: "vlan".into(),
                parent: 2, speed: Some(400_000), loopback: false, broadcast: true, pointopoint: false, multicast: true, addrs: vec![addr],
            }),
            RibEvent::InterfaceGone { ifindex: 1, name: "\u{fc}".into() },
            RibEvent::Vrf(VrfInfo { id: VrfId(2), name: "RED".into(), table: 1001, router_id: Some("1.1.1.1".parse().unwrap()) }),
            RibEvent::VrfGone { id: VrfId(2), name: String::new() },
            RibEvent::NextHop(NextHopStatus {
                vrf: VrfId(0), addr: a("1.1.1.1"), color: 1, reachable: true, connected: false, metric: 20, ifindexes: vec![1, 2], labels: Labels::new(&[3]).unwrap(),
                nexthops: vec![NextHop::gateway(a("10.0.0.2"))], distance: 110, prefix: Some(p),
                gateways: vec![a("10.0.0.3")], learned: Some(Learned { from: a("::3"), asn: u32::MAX }),
            }),
            RibEvent::Redistribute { vrf: VrfId(0), routes: vec![RedistributedRoute { prefix: p, proto: Proto::Kernel, route: None }] },
            RibEvent::FibResult { vrf: VrfId(0), installed: vec![p, "::/0".parse().unwrap()], failed: vec![] },
            RibEvent::Labels { start: 24000, size: 100 }, RibEvent::LabelFailed { label: 1, error: "no".into() },
            RibEvent::SidFailed { sid: "::1".parse().unwrap(), error: "no".into() },
            RibEvent::Vni(VniInfo { vni: 100, l3: true, up: true, vrf: VrfId(2), local_vtep: None, svi: 7, router_mac: Some([1; 6]), prefixes_only: true }), RibEvent::VniGone { vni: 1 },
            RibEvent::LocalMac(LocalMac { vni: 1, mac: [1; 6], ip: None, flags: MacFlags::default(), seq: 0, esi: Some([3; 10]) }),
            RibEvent::LocalMacGone { vni: 1, mac: [1; 6], ip: Some(a("::1")) },
            RibEvent::Segment(SegmentInfo { esi: [1; 10], ifindex: 1, up: true, df_preference: 32767, vnis: vec![1, 2], bypass: true }), RibEvent::SegmentGone { esi: [1; 10] },
            RibEvent::Locator(Locator { name: "L".into(), prefix: "fc00:1::/32".parse().unwrap(), block_len: 24, node_len: 8, func_len: 16, usid: true, psp: true }),
            RibEvent::StaticSid(StaticSid { sid: "fc00::1".parse().unwrap(), action: SidAction::End, locator: None }), RibEvent::StaticSidGone { sid: "fc00::1".parse().unwrap() },
            RibEvent::LocatorGone { name: "L".into() }, RibEvent::RouterNeighbor { ifindex: 1, addr: "fe80::1".parse().unwrap(), mac: None, up: true }, RibEvent::Closed,
            RibEvent::Policy { color: 7, endpoint: a("::1"), up: true },
            RibEvent::VxlanGroups(vec![(a("10.0.0.1"), a("239.1.1.1"))]), RibEvent::MulticastTable([true, false]),
            RibEvent::LabelBindings(vec![("10.0.0.0/8".parse().unwrap(), 100)]),
            RibEvent::MlagPorts(MlagPorts {
                age: 3, bridge: Some(MlagBridge { name: "br0".into(), filtering: true, vnis: vec![(10, 100)], tunnels: vec![("vx".into(), a("10.0.0.1"))] }), peer_link: None,
                bonds: vec![MlagPort { name: "bond1".into(), ifindex: 5, up: true, bridged: true, mtu: 1500, vlans: vec![(1, 4094)], segment: false, bond: Some(MlagLacp { lacp: true, system: Some([2; 6]), partner: None, enabled: true }) }],
            }),
            RibEvent::MlagApplied { generation: 7, error: Some("no".into()) }, RibEvent::MlagNews(news()), RibEvent::Synced(300),
        ]
    }

    /// Everything survives, and nothing that is cut or changed leads to a panic.
    fn check<T: Serialize + DeserializeOwned + PartialEq + std::fmt::Debug>(v: &T) {
        let mut b = vec![];
        wire::put(v, &mut b);
        assert_eq!(wire::get::<T>(&b).as_ref(), Some(v));
        for n in 0..b.len() {
            assert_eq!(wire::get::<T>(&b[..n]), None, "{v:?} cut to {n} bytes");
            for x in [0, 1, 0x7f, 0xff] {
                let mut c = b.clone();
                c[n] = x;
                wire::get::<T>(&c);
            }
        }
    }

    /// Whatever it has not read, a process that ends has ended.
    #[test]
    fn an_end_with_something_unread() {
        let (mut s, mut client) = UnixStream::pair().unwrap();
        let (mut b, mut buf) = (vec![], vec![]);
        put_message(&7u32, &mut b);
        client.write_all(&b).unwrap();
        s.write_all(&b).unwrap();
        drop(client);
        assert_eq!(read_message::<u32>(&mut s, &mut buf).unwrap(), Some(7));
        assert_eq!(read_message::<u32>(&mut s, &mut buf).unwrap(), None);
    }

    #[test]
    fn encoding_stays() {
        wire::golden(concat!(env!("CARGO_MANIFEST_DIR"), "/src/requests.hex"), &requests());
        wire::golden(concat!(env!("CARGO_MANIFEST_DIR"), "/src/events.hex"), &events());
    }

    #[test]
    fn encoding() {
        requests().iter().for_each(check);
        events().iter().for_each(check);
        let mut b = RouteBatch::new(VrfId::DEFAULT);
        let k = b.attrs(RouteAttrs::new(NextHopGroup::gateway(a("1.1.1.1")), 20));
        (0..1000).for_each(|i| b.add(Prefix::v4(i << 8, 24), k));
        let mut out = vec![];
        wire::put(&b, &mut out);
        assert!(out.len() < 8100, "{}", out.len());
    }

    /// Notes what it is asked to do, and answers each nexthop request.
    struct Mock {
        log: Sender<String>,
        sink: Mutex<EventSink>,
    }
    impl Drop for Mock {
        fn drop(&mut self) {
            let _ = self.log.send("drop".into());
        }
    }
    impl RibClient for Mock {
        fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
            let _ = self.log.send(format!("{} routes", b.len()));
            Ok(())
        }
        fn subscribe(&self, _: Subscription) -> Result<(), RibClosed> {
            events().into_iter().filter(|e| *e != RibEvent::Closed).for_each(|e| (lock(&self.sink))(e));
            Ok(())
        }
        fn track_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Err(RibClosed)
        }
        fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
            Ok(())
        }
        fn hold_routes(&self, t: Duration) -> Result<(), RibClosed> {
            let _ = self.log.send(format!("hold {}", t.as_secs()));
            Ok(())
        }
    }
    struct Service(Mutex<Sender<String>>);
    impl RibService for Service {
        fn connect(&self, _: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
            Ok(Box::new(Mock { log: lock(&self.0).clone(), sink: Mutex::new(sink) }))
        }
    }

    #[test]
    fn connections() {
        let path = std::env::temp_dir().join(format!("rib-api-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let (tx, log) = channel();
        let again = listener.try_clone().unwrap();
        let service = Arc::new(Service(Mutex::new(tx)));
        let server = serve(listener, service.clone(), Arc::new(|| {})).unwrap();
        let next = |r: &Receiver<String>| r.recv_timeout(Duration::from_secs(5)).unwrap();
        let client = || {
            let (tx, rx) = channel();
            (connect(&path, Proto::Bgp, Box::new(move |e| drop(tx.send(e)))).unwrap(), rx)
        };

        let (c, e) = client();
        c.submit(batch()).unwrap();
        assert_eq!(next(&log), "8 routes");
        c.subscribe(Subscription::default()).unwrap();
        for want in events().into_iter().filter(|e| *e != RibEvent::Closed) {
            assert_eq!(e.recv_timeout(Duration::from_secs(5)).unwrap(), want);
        }
        // A regular end, right after more work: nothing gets lost.
        c.submit(batch()).unwrap();
        drop(c);
        assert_eq!((next(&log), next(&log)), ("8 routes".into(), "drop".into()));
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Err(RecvTimeoutError::Disconnected));

        // Lost, and nonsense.
        for bad in [&[][..], &[3, 0, 0, 0, 99, 1, 2], &[0xff; 9]] {
            let mut s = dial(&path, USE).unwrap();
            let mut hello = vec![];
            put_message(&Request::Hello(Proto::Bgp), &mut hello);
            s.write_all(&hello).unwrap();
            s.write_all(bad).unwrap();
            if bad.is_empty() {
                drop(s);
            }
            assert_eq!((next(&log), next(&log)), ("hold 300".into(), "drop".into()));
        }

        // The RIB has ended by itself.
        let (c, e) = client();
        c.track_nexthop(VrfId::DEFAULT, a("1.1.1.1")).unwrap();
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Ok(RibEvent::Closed));
        assert_eq!(c.sweep(), Err(RibClosed));
        assert_eq!(next(&log), "drop");

        // The process ends; the next one gets those who have come meanwhile.
        let (_c, e) = client();
        drop(server);
        assert_eq!(e.recv_timeout(Duration::from_secs(5)), Ok(RibEvent::Closed));
        assert!(matches!(next(&log).as_str(), "hold 300" | "drop"));
        let p = path.clone();
        let early = std::thread::spawn(move || connect(&p, Proto::Bgp, Box::new(|_| {})).map(drop));
        std::thread::sleep(Duration::from_millis(50));
        assert!(!early.is_finished());
        let _server = serve(again, service, Arc::new(|| {})).unwrap();
        early.join().unwrap().unwrap();
        let _ = std::fs::remove_file(&path);
    }

    /// A RIB that gives everything to the next one, and remembers what it was asked to do.
    #[derive(Default)]
    struct Next {
        log: Arc<Mutex<Vec<String>>>,
        front: Mutex<Option<Front>>,
        inherited: Mutex<Vec<Connection>>,
        sinks: Arc<Mutex<Vec<EventSink>>>,
    }
    struct NextClient(u64, Arc<Mutex<Vec<String>>>, Arc<Mutex<Vec<EventSink>>>);
    impl RibService for Next {
        fn connect(&self, p: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
            lock(&self.log).push(format!("connect {}", p.name()));
            lock(&self.sinks).push(sink);
            Ok(Box::new(NextClient(7, self.log.clone(), self.sinks.clone())))
        }
        fn served(&self, by: Front) -> Vec<Connection> {
            *lock(&self.front) = Some(by);
            std::mem::take(&mut lock(&self.inherited))
        }
        fn attach(&self, n: u64, _: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
            lock(&self.sinks).push(sink);
            Ok(Box::new(NextClient(n, self.log.clone(), self.sinks.clone())))
        }
    }
    impl NextClient {
        fn note(&self, s: String) -> Result<(), RibClosed> {
            lock(&self.1).push(s);
            Ok(())
        }
    }
    impl Drop for NextClient {
        fn drop(&mut self) {
            let _ = self.note(format!("drop {}", self.0));
            drop(lock(&self.2).remove(0));
        }
    }
    impl RibClient for NextClient {
        fn number(&self) -> Option<u64> {
            Some(self.0)
        }
        fn submit(&self, b: RouteBatch) -> Result<(), RibClosed> {
            self.note(format!("{} routes", b.len()))
        }
        fn subscribe(&self, _: Subscription) -> Result<(), RibClosed> {
            self.note("subscribe".into())
        }
        fn track_nexthop(&self, _: VrfId, a: IpAddr) -> Result<(), RibClosed> {
            self.note(format!("track {a}"))
        }
        fn untrack_nexthop(&self, _: VrfId, _: IpAddr) -> Result<(), RibClosed> {
            Ok(())
        }
        fn flush(&self, _: Option<VrfId>) -> Result<(), RibClosed> {
            Ok(())
        }
        fn hold_routes(&self, t: Duration) -> Result<(), RibClosed> {
            self.note(format!("hold {}", t.as_secs()))
        }
    }

    fn begin(listener: &UnixListener, inherited: Vec<Connection>, log: &Arc<Mutex<Vec<String>>>) -> (Server, Arc<Next>, Front) {
        let rib = Arc::new(Next { log: log.clone(), inherited: Mutex::new(inherited), ..Default::default() });
        let server = serve(listener.try_clone().unwrap(), rib.clone(), Arc::new(|| {})).unwrap();
        let front = lock(&rib.front).clone().unwrap();
        (server, rib, front)
    }

    fn until(what: &str, f: impl Fn() -> bool) {
        let start = std::time::Instant::now();
        while !f() {
            assert!(start.elapsed() < Duration::from_secs(10), "{what}");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn socket(name: &str) -> (std::path::PathBuf, UnixListener) {
        let path = std::env::temp_dir().join(format!("rib-api-{name}-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = UnixListener::bind(&path).unwrap();
        (path, l)
    }

    /// Another process, or the same one, goes on after any byte that a client has sent.
    #[test]
    fn frozen_at_any_byte() {
        let (path, listener) = socket("frozen");
        let mut said = vec![USE];
        let mut small = RouteBatch::new(VrfId(1));
        let k = small.attrs(RouteAttrs::new(NextHopGroup::gateway(a("1.1.1.1")), 20));
        small.add("10.0.0.0/8".parse().unwrap(), k);
        for r in [Request::Hello(Proto::Bgp), Request::Submit(small), Request::Track(VrfId(0), a("1.1.1.1"), 0), Request::HoldRoutes(Duration::from_secs(9)), Request::Sync(1)] {
            put_message(&r, &mut said);
        }
        let end = said.len();
        put_message(&Request::Bye, &mut said);
        for cut in 0..=said.len() {
            for resume in [false, true] {
                let log = Arc::default();
                let (mut server, mut rib, front) = begin(&listener, vec![], &log);
                let mut c = UnixStream::connect(&path).unwrap();
                c.write_all(&said[..cut]).unwrap();
                if cut % 3 == 0 {
                    // Not always before anything has been read.
                    std::thread::sleep(Duration::from_millis(1));
                }
                front.freeze();
                let before = lock(&log).clone();
                let all = front.connections().unwrap();
                if resume {
                    front.resume().unwrap();
                } else {
                    let old = (server, rib);
                    (server, rib, _) = begin(&listener, all, &log);
                    // It is not noticed when that ends, but notes that its client is dropped.
                    let known = lock(&log).len();
                    drop(old);
                    lock(&log).retain(|l| cut == said.len() || !l.starts_with("drop"));
                    assert!(known >= before.len());
                }
                if cut == 0 {
                    // It may not have been accepted yet, and stays in the queue.
                    lock(&log).clear();
                }
                c.write_all(&said[cut..]).unwrap();
                let want = ["connect bgp", "1 routes", "track 1.1.1.1", "hold 9", "drop 7"];
                until(&format!("after {cut} of {end}"), || lock(&log).len() >= want.len());
                assert_eq!(*lock(&log), want, "after {cut} of {end}");
                let mut got = vec![];
                c.read_to_end(&mut got).unwrap();
                assert_eq!(got, [WELCOME]);
                drop((server, rib));
            }
        }
        let _ = std::fs::remove_file(&path);
    }

    /// A client that does not read gets everything later, once and in order, and one that only
    /// watches hears nothing.
    #[test]
    fn events_on_the_way() {
        let (path, listener) = socket("events");
        let log = Arc::default();
        let (mut server, mut rib, mut front) = begin(&listener, vec![], &log);
        let (mut go, gate) = UnixStream::pair().unwrap();
        let (tx, rx) = channel();
        let c = connect(&path, Proto::Bgp, Box::new(move |e| {
            if matches!(e, RibEvent::Synced(0)) {
                let _ = (&gate).read_exact(&mut [0]);
            }
            let _ = tx.send(e);
        })).unwrap();
        let watching = dial(&path, WATCH).unwrap();
        watching.set_nonblocking(true).unwrap();
        c.subscribe(Subscription::default()).unwrap();
        until("no client", || lock(&log).len() == 2);
        let mut n = 0;
        let mut say = |rib: &Next, much: usize| {
            for _ in 0..much {
                lock(&rib.sinks)[0](RibEvent::Synced(n));
                n += 1;
                lock(&rib.sinks)[0](RibEvent::InterfaceGone { ifindex: 1, name: "x".repeat(1000) });
            }
        };
        for round in 0..6 {
            say(&rib, 300);
            if round == 4 {
                go.write_all(&[0]).unwrap();
            }
            front.freeze();
            say(&rib, 10);
            let all = front.connections().unwrap();
            assert_eq!(all.len(), 2);
            assert!(round > 3 || !all[0].output.is_empty());
            if round % 2 == 0 {
                front.resume().unwrap();
                continue;
            }
            let old = (server, rib);
            (server, rib, front) = begin(&listener, all, &log);
            until("no sink", || lock(&rib.sinks).len() == 1);
            drop(old);
        }
        for i in 0..6 * 310 {
            assert_eq!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), RibEvent::Synced(i));
            assert!(matches!(rx.recv_timeout(Duration::from_secs(5)).unwrap(), RibEvent::InterfaceGone { .. }));
        }
        assert_eq!((&watching).read(&mut [0]).unwrap_err().kind(), io::ErrorKind::WouldBlock);
        // It takes its leave while nobody looks.
        front.freeze();
        lock(&log).clear();
        drop(c);
        front.resume().unwrap();
        until("not dropped", || lock(&log).contains(&"drop 7".into()));
        assert!(!lock(&log).iter().any(|l| l.starts_with("hold")));
        drop(server);
        assert_eq!((&watching).read(&mut [0]).unwrap(), 0);
        let _ = std::fs::remove_file(&path);
    }

    /// What a client had sent before it was lost during a hand-over is carried out, and then its
    /// routes are held. The next one of its protocol waits for that.
    #[test]
    fn lost_while_frozen() {
        let (path, listener) = socket("lost");
        let log = Arc::default();
        let (server, rib, front) = begin(&listener, vec![], &log);
        let mut c = dial(&path, USE).unwrap();
        let mut b = vec![];
        put_message(&Request::Hello(Proto::Bgp), &mut b);
        c.write_all(&b).unwrap();
        until("no client", || lock(&log).len() == 1);
        front.freeze();
        b.clear();
        (0..3).for_each(|_| put_message(&Request::Submit(batch()), &mut b));
        c.write_all(&b).unwrap();
        drop(c);
        // Accepted only by the next process.
        let p = path.clone();
        let back = std::thread::spawn(move || connect(&p, Proto::Bgp, Box::new(|_| {})).unwrap());
        let all = front.connections().unwrap();
        let old = (server, rib);
        let (_server, _rib, _) = begin(&listener, all, &log);
        let _back = back.join().unwrap();
        until("not all", || lock(&log).len() >= 7);
        assert_eq!(*lock(&log), ["connect bgp", "8 routes", "8 routes", "8 routes", "hold 300", "drop 7", "connect bgp"]);
        drop(old);
        let _ = std::fs::remove_file(&path);
    }

    /// Two of the same protocol wait to be served, and the first one is gone already, before it
    /// was known what it is.
    #[test]
    fn one_after_the_other() {
        let (path, listener) = socket("queue");
        for _ in 0..100 {
            let log = Arc::default();
            let old = begin(&listener, vec![], &log);
            let [mut first, mut second] = [0; 2].map(|_| dial(&path, USE).unwrap());
            old.2.freeze();
            for (c, n) in [(&mut first, 9), (&mut second, 8)] {
                let mut b = vec![];
                [Request::Hello(Proto::Bgp), Request::Submit(batch()), Request::HoldRoutes(Duration::from_secs(n))].iter().for_each(|r| put_message(r, &mut b));
                c.write_all(&b).unwrap();
            }
            drop(first);
            let _next = begin(&listener, old.2.connections().unwrap(), &log);
            until("not all", || lock(&log).len() >= 7);
            assert_eq!(*lock(&log), ["connect bgp", "8 routes", "hold 9", "drop 7", "connect bgp", "8 routes", "hold 8"]);
        }
        let _ = std::fs::remove_file(&path);
    }

    /// One says goodbye and goes, so that nothing can be told to it any more, while all are to
    /// stop. Its last word counts all the same.
    #[test]
    fn goodbye_while_freezing() {
        let (path, listener) = socket("goodbye");
        for i in 0..200 {
            let log = Arc::default();
            let old = begin(&listener, vec![], &log);
            let c = connect(&path, Proto::Bgp, Box::new(|_| {})).unwrap();
            until("no client", || lock(&log).len() == 1);
            old.2.freeze();
            c.submit(batch()).unwrap();
            drop(c);
            (0..10).for_each(|n| lock(&old.1.sinks)[0](RibEvent::Synced(n)));
            old.2.resume().unwrap();
            std::thread::sleep(Duration::from_micros(i % 10 * 20));
            old.2.freeze();
            let next = begin(&listener, old.2.connections().unwrap(), &log);
            until("not all", || lock(&log).iter().any(|l| l.starts_with("drop")));
            assert_eq!(*lock(&log), ["connect bgp", "8 routes", "drop 7"], "{i}");
            drop(next);
        }
        let _ = std::fs::remove_file(&path);
    }
}
