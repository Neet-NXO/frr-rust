use crate::mib::{Objects, Snapshot};
use module_api::handover::{In, Out};
use module_api::{CmdError, Command, ConfigLine, Context, Demand, Instance, Module, Need, Stop, Subscription};
use rib_api::{EventSink, RibClient, RibEvent};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::os::fd::RawFd;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::{Duration, Instant};
use sys::Wake;

/// A file descriptor to wait for.
#[derive(Clone, Copy, Debug)]
pub struct Watch {
    pub fd: RawFd,
    /// Passed to [`Protocol::ready`]. Must not be used again for another
    /// descriptor, because an event for a closed one can still be under way.
    pub token: u64,
    pub write: bool,
}

/// A protocol that runs on a thread of its own. It is created on that thread
/// and never leaves it.
///
/// To hand its work over to a new process ([`module_api::handover`]), it has the functions
/// from [`Protocol::HANDOVER`] on. The thread takes care that nothing else is called at the
/// wrong time:
///
/// * The old one, from `export` until `resume`: messages from the RIB and others are kept for
///   later, no descriptors but those of `overlap_watches` are looked at, and instead of `tick`
///   there is `overlap`. `show` commands are answered.
/// * The successor, until `adopt`: it gets its configuration and what the RIB says, as usual.
///   But there are no descriptors, no `tick`, and it must not open sockets or send anything.
///   This is the case if [`Context::takes_over`] says so, until `go`.
/// * Between `adopt` and `go` everything is kept for later.
/// * After `resume` and `go`, first what has been kept comes, then the descriptors until there
///   is nothing more to read, and only then `tick`: so nobody is taken for dead whose packets
///   have waited.
pub trait Protocol: Sized + 'static {
    /// Messages from other threads.
    type Input: Send + 'static;
    const NAME: &'static str;
    const COMMANDS: &'static [Command];

    /// Is this a line of ours that requires the protocol to run? Until there is
    /// one, no thread is started and all lines are answered with `Unknown`.
    fn wants(line: &ConfigLine) -> bool;
    /// Of those, is it one because of which there is something to do? With others alone,
    /// like settings of an interface, the process can end.
    fn runs(line: &ConfigLine) -> bool;
    /// See [`module_api::Demand::word`].
    const WORD: Option<&'static str> = None;
    /// The answer to operational commands while not running.
    fn idle_command(_line: &str) -> Result<String, CmdError> {
        Err(CmdError::Unknown)
    }
    /// Called when the module starts, before there is a thread, for example to
    /// register a service. The result is kept until the module stops. A successor registers
    /// after `go`.
    fn on_start(_ctx: &Context, _me: &Arc<Lazy<Self>>) -> Vec<Subscription> {
        vec![]
    }
    fn new(ctx: Context, me: Handle<Self::Input>) -> io::Result<Self>;

    fn rib(&mut self, ev: RibEvent, now: Instant);
    fn input(&mut self, i: Self::Input, now: Instant);
    fn watches(&self, out: &mut Vec<Watch>);
    /// The descriptor is readable, writable or broken. Must not block.
    fn ready(&mut self, token: u64, now: Instant);
    /// When to call [`Protocol::tick`] next.
    fn deadline(&self) -> Option<Instant>;
    fn tick(&mut self, now: Instant);

    /// Take in one line of configuration.
    fn configure(&mut self, line: &ConfigLine, now: Instant) -> Result<(), CmdError>;
    /// Make the configuration effective, after one or more lines.
    fn apply(&mut self, now: Instant);
    fn running_config(&self) -> String;
    /// `show`, `clear` and the like.
    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError>;
    /// Say goodbye to neighbors. Dropped afterwards.
    fn stop(&mut self, _why: Stop, _now: Instant) {}

    /// See [`Module::survives_rib`].
    const SURVIVES_RIB: bool = false;

    /// See [`Module::handover_format`].
    const HANDOVER: u32 = 0;
    /// See [`Module::handover_limit`].
    const HANDOVER_LIMIT: Duration = Duration::from_secs(5);
    /// Others can need it without a line of configuration: a successor starts even so.
    const SERVES: bool = false;
    /// The connection to the RIB, if there is one. A successor waits until the RIB has said
    /// everything that it has asked for with `subscribe` before the old one is stopped.
    /// `sync` is used for that with low numbers; events with others come to [`Protocol::rib`].
    fn rib_client(&self) -> Option<&dyn RibClient> {
        None
    }
    /// See [`Instance::export`]. The successor reads while this runs, but this does not wait
    /// for it.
    fn export(&mut self, _to: &mut Out, _now: Instant) -> Result<(), String> {
        Err("it cannot hand its work over".into())
    }
    /// What the old one has to do after `export`, so that neighbors do not give up.
    fn overlap(&mut self, _now: Instant) {}
    /// When to call [`Protocol::overlap`] next.
    fn overlap_deadline(&self) -> Option<Instant> {
        None
    }
    /// For what [`Protocol::ready`] shall be called even after `export`.
    fn overlap_watches(&self, _out: &mut Vec<Watch>) {}
    /// There is no successor. Also called if `export` has failed.
    fn resume(&mut self, _now: Instant) {}
    /// The successor goes on. The protocol is dropped afterwards, without `stop`: this must
    /// have no effect on the sockets, which the successor has as well. The connection to the
    /// RIB is to be dropped with it.
    fn release(&mut self) {}
    /// See [`Instance::adopt`]. Not called if the old process had nothing to do.
    fn adopt(&mut self, _from: &mut In, _now: Instant) -> Result<(), String> {
        Err("it cannot take over the work of another process".into())
    }
    /// See [`Instance::go`]. Always called for a successor, also without `adopt` before.
    fn go(&mut self, _now: Instant) {}

    /// The subtree of SNMP that [`Protocol::mib`] fills.
    const MIB: Option<&'static [u32]> = None;
    fn mib(&self, _now: Instant, _o: &mut Objects) {}
}

/// Objects of SNMP by their numbers.
pub type Rows = std::collections::BTreeMap<Vec<u32>, module_api::snmp::Value>;

enum Msg<I> {
    Rib(RibEvent),
    Input(I),
    Configure(Vec<ConfigLine>, Sender<Vec<Result<(), CmdError>>>),
    Command(String, Sender<Result<String, CmdError>>),
    Config(Sender<String>),
    Mib(Sender<Objects>),
    Stop(Stop, Sender<()>),
    /// Answer once the RIB has said everything.
    Sync(Sender<()>),
    Export(Out, Sender<Result<(), String>>),
    Adopt(In, Sender<(In, Result<(), String>)>),
    Resume(Sender<()>),
    Release(Sender<()>),
    Go(Sender<()>),
}

/// What the thread does, see [`Protocol`].
#[derive(Clone, Copy, PartialEq)]
enum Mode {
    Works,
    /// After `export`.
    Held,
    /// A successor before `adopt`.
    Waits,
    /// A successor after it.
    Adopted,
}

/// Reaches a protocol's thread from anywhere, without blocking.
pub struct Handle<I> {
    tx: Sender<Msg<I>>,
    waker: Arc<Wake>,
}

impl<I> Clone for Handle<I> {
    fn clone(&self) -> Self {
        Handle {
            tx: self.tx.clone(),
            waker: self.waker.clone(),
        }
    }
}

impl<I: Send + 'static> Handle<I> {
    fn post(&self, m: Msg<I>) -> bool {
        let ok = self.tx.send(m).is_ok();
        self.waker.wake();
        ok
    }
    /// Send and wait for the answer. `None` if the thread is gone.
    fn ask<T>(&self, m: impl FnOnce(Sender<T>) -> Msg<I>) -> Option<T> {
        let (tx, rx) = channel();
        self.post(m(tx));
        rx.recv().ok()
    }
    /// False if the protocol has stopped.
    pub fn send(&self, i: I) -> bool {
        self.post(Msg::Input(i))
    }
    /// A sink for [`Context::connect_rib`] that feeds [`Protocol::rib`].
    pub fn rib_sink(&self) -> EventSink {
        let h = self.clone();
        Box::new(move |e| {
            h.post(Msg::Rib(e));
        })
    }
}

/// Starts the protocol's thread when it is first needed.
pub struct Lazy<P: Protocol> {
    me: Weak<Lazy<P>>,
    ctx: Context,
    /// The old process works still.
    waits: AtomicBool,
    /// Its successor is about to go on.
    held: AtomicBool,
    running: Arc<Mutex<Option<Handle<P::Input>>>>,
    stopped: AtomicBool,
    keep: Mutex<Vec<Subscription>>,
}

impl<P: Protocol> Lazy<P> {
    pub fn new(ctx: Context) -> Arc<Lazy<P>> {
        Arc::new_cyclic(|me| Lazy {
            me: me.clone(),
            waits: ctx.takes_over().into(),
            held: AtomicBool::new(false),
            ctx,
            running: Arc::default(),
            stopped: AtomicBool::new(false),
            keep: Mutex::default(),
        })
    }
    pub fn running(&self) -> Option<Handle<P::Input>> {
        self.running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }
    /// Wait until the RIB has done what it was told, and has said everything.
    fn sync(&self, limit: Duration) -> bool {
        let Some(h) = self.running() else { return true };
        let (tx, rx) = channel();
        h.post(Msg::Sync(tx));
        rx.recv_timeout(limit).is_ok()
    }
    /// Starts the protocol if necessary.
    pub fn handle(&self) -> io::Result<Handle<P::Input>> {
        let mut r = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = &*r {
            return Ok(h.clone());
        }
        if self.stopped.load(Ordering::Acquire) {
            return Err(io::Error::other("the protocol has stopped"));
        }
        let waker = Arc::new(Wake::new()?);
        let (tx, rx) = channel();
        let handle = Handle { tx, waker };
        let (h, ctx) = (handle.clone(), self.ctx.clone());
        let (ready_tx, ready) = channel();
        let mode = if self.waits.load(Ordering::Acquire) { Mode::Waits } else { Mode::Works };
        self.ctx.spawn(P::NAME, move || {
            let waker = h.waker.clone();
            match P::new(ctx, h) {
                Ok(mut p) => {
                    let _ = ready_tx.send(Ok(()));
                    let released = run(&mut p, rx, &waker, mode);
                    drop(p);
                    // Now it has nothing any more.
                    released.map(|tx| tx.send(()));
                }
                Err(e) => drop(ready_tx.send(Err(e))),
            }
        })?;
        ready
            .recv()
            .unwrap_or_else(|_| Err(io::Error::other("the thread died")))?;
        *r = Some(handle.clone());
        Ok(handle)
    }
}

impl<P: Protocol> Instance for Lazy<P> {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        if self.running().is_none() && !lines.iter().any(P::wants) {
            return vec![Err(CmdError::Unknown); lines.len()];
        }
        let h = match self.handle() {
            Ok(h) => h,
            Err(e) => {
                let f = |l| {
                    Err(if P::wants(l) {
                        CmdError::Failed(e.to_string())
                    } else {
                        CmdError::Unknown
                    })
                };
                return lines.iter().map(f).collect();
            }
        };
        h.ask(|tx| Msg::Configure(lines.to_vec(), tx))
            .unwrap_or_else(|| vec![Err("the protocol is not running".into()); lines.len()])
    }
    fn running_config(&self) -> String {
        self.running()
            .and_then(|h| h.ask(Msg::Config))
            .unwrap_or_default()
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        let r = match self.running() {
            Some(_) if self.held.load(Ordering::Acquire) && line.split(' ').next() != Some("show") => Err("a new process is about to take over; try again".into()),
            Some(h) => h
                .ask(|tx| Msg::Command(line.into(), tx))
                .unwrap_or(Err("the protocol is not running".into())),
            None => P::idle_command(line),
        };
        Ok(out.write_all(r?.as_bytes())?)
    }
    fn mib(&self) -> Option<Arc<dyn module_api::snmp::Mib>> {
        let running = self.running.clone();
        let take = move || {
            let h = running.lock().unwrap_or_else(PoisonError::into_inner).clone();
            h.and_then(|h| h.ask(Msg::Mib)).unwrap_or_default().0
        };
        Some(Arc::new(Snapshot {
            root: P::MIB?,
            take,
            last: Mutex::default(),
        }))
    }
    fn loaded(&self, all: bool) {
        if !all || !self.waits.load(Ordering::Acquire) {
            return;
        }
        if P::SERVES {
            let _ = self.handle();
        }
        if !self.sync(SYNC) {
            module_api::warn!("the RIB takes long to answer");
        }
    }
    fn export(&self, to: &mut Out) -> Result<(), String> {
        let Some(h) = self.running() else { return Ok(()) };
        self.held.store(true, Ordering::Release);
        let (out, pieces) = to.detached();
        let (tx, rx) = channel();
        h.post(Msg::Export(out, tx));
        let written = to.pass_on(pieces);
        rx.recv().unwrap_or(Err("the protocol is not running".into()))?;
        written.map_err(|e| e.to_string())?;
        // What the successor tells the RIB has to come after all that this one has told it.
        if self.sync(P::HANDOVER_LIMIT) { Ok(()) } else { Err("the RIB takes too long to answer".into()) }
    }
    fn resume(&self) {
        self.held.store(false, Ordering::Release);
        self.running().and_then(|h| h.ask(Msg::Resume));
    }
    fn release(&self) {
        // Not `take`: for commands there is still one, which does not answer.
        self.running().and_then(|h| h.ask(Msg::Release));
    }
    fn adopt(&self, from: &mut In) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        if from.is_empty().map_err(e)? {
            return Ok(());
        }
        let h = self.handle().map_err(e)?;
        let (tx, rx) = channel();
        h.post(Msg::Adopt(from.take(), tx));
        let (rest, r) = rx.recv().map_err(|_| "the thread died")?;
        *from = rest;
        r
    }
    fn go(&self) {
        self.waits.store(false, Ordering::Release);
        self.running().and_then(|h| h.ask(Msg::Go));
        if let Some(me) = self.me.upgrade() {
            let keep = P::on_start(&self.ctx, &me);
            *self.keep.lock().unwrap_or_else(PoisonError::into_inner) = keep;
        }
    }
    fn stop(&self, why: Stop) {
        self.stopped.store(true, Ordering::Release);
        drop(std::mem::take(
            &mut *self.keep.lock().unwrap_or_else(PoisonError::into_inner),
        ));
        let h = self
            .running
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        // If the thread is dead, so is the channel, and this returns at once.
        h.and_then(|h| h.ask(|tx| Msg::Stop(why, tx)));
    }
}

/// Makes a module of a protocol.
pub struct ProtoModule<P>(PhantomData<fn() -> P>);

impl<P> ProtoModule<P> {
    pub const fn new() -> ProtoModule<P> {
        ProtoModule(PhantomData)
    }
}
impl<P> Default for ProtoModule<P> {
    fn default() -> Self {
        Self::new()
    }
}

/// For [`Module::demand`].
pub fn demand<P: Protocol>() -> Demand {
    Demand { need: need::<P>, word: P::WORD }
}

fn need<P: Protocol>(l: &ConfigLine) -> Need {
    let positive = || ConfigLine { path: l.path.clone(), line: l.words().1.join(" ") };
    if P::runs(l) {
        Need::Run
    } else if P::wants(l) || P::wants(&positive()) {
        Need::Judge
    } else {
        Need::No
    }
}

impl<P: Protocol> Module for ProtoModule<P> {
    fn name(&self) -> &'static str {
        P::NAME
    }
    fn commands(&self) -> &'static [Command] {
        P::COMMANDS
    }
    fn demand(&self) -> Option<Demand> {
        Some(demand::<P>())
    }
    fn idle_command(&self, line: &str) -> Result<String, CmdError> {
        P::idle_command(line)
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let l = Lazy::<P>::new(ctx.clone());
        if !ctx.takes_over() {
            let keep = P::on_start(&ctx, &l);
            *l.keep.lock().unwrap_or_else(PoisonError::into_inner) = keep;
        }
        Ok(l)
    }
    fn survives_rib(&self) -> bool {
        P::SURVIVES_RIB
    }
    fn handover_format(&self) -> u32 {
        P::HANDOVER
    }
    fn handover_limit(&self) -> Duration {
        P::HANDOVER_LIMIT
    }
}

/// How long the RIB may take to describe the network to a successor.
const SYNC: Duration = Duration::from_secs(15);

/// Messages that change something, in the order in which they came.
type Later<P> = VecDeque<Msg<<P as Protocol>::Input>>;

/// Returns whom to tell when `p` has been dropped.
fn run<P: Protocol>(p: &mut P, rx: Receiver<Msg<P::Input>>, waker: &Wake, mut mode: Mode) -> Option<Sender<()>> {
    let mut watches = vec![];
    let mut fds: Vec<sys::pollfd> = vec![];
    let mut later: Later<P> = VecDeque::new();
    let mut syncs: HashMap<u64, Sender<()>> = HashMap::new();
    loop {
        watches.clear();
        let deadline = match mode {
            Mode::Works => {
                p.watches(&mut watches);
                p.deadline()
            }
            Mode::Held => {
                p.overlap_watches(&mut watches);
                p.overlap_deadline()
            }
            Mode::Waits | Mode::Adopted => None,
        };
        fds.clear();
        fds.push(sys::watch(waker, false));
        fds.extend(watches.iter().map(|w| sys::watch(&w.fd, w.write)));
        let wait = deadline.map(|d| {
            d.saturating_duration_since(Instant::now())
                .min(Duration::from_secs(3600))
        });
        let n = sys::poll(&mut fds, wait);
        let now = Instant::now();
        if n > 0 {
            for (f, w) in fds[1..].iter().zip(&watches) {
                if f.revents != 0 {
                    p.ready(w.token, now);
                }
            }
            if fds[0].revents != 0 {
                waker.clear();
                // Bounded, so that a flood of messages cannot starve the timers.
                let mut left = 4096;
                while let Ok(m) = rx.try_recv() {
                    match m {
                        Msg::Rib(RibEvent::Synced(n)) if syncs.contains_key(&n) => drop(syncs.remove(&n).map(|tx| tx.send(()))),
                        m @ (Msg::Rib(_) | Msg::Input(_)) if matches!(mode, Mode::Held | Mode::Adopted) => later.push_back(m),
                        Msg::Rib(e) => p.rib(e, now),
                        Msg::Input(i) => p.input(i, now),
                        Msg::Configure(lines, tx) => {
                            if matches!(mode, Mode::Held | Mode::Adopted) {
                                let _ = tx.send(vec![Err("a new process is about to take over".into()); lines.len()]);
                                continue;
                            }
                            let r = lines.iter().map(|l| p.configure(l, now)).collect();
                            p.apply(now);
                            let _ = tx.send(r);
                        }
                        Msg::Command(line, tx) => drop(tx.send(p.command(&line, now))),
                        Msg::Config(tx) => drop(tx.send(p.running_config())),
                        Msg::Mib(tx) => {
                            let mut o = Objects::default();
                            p.mib(now, &mut o);
                            let _ = tx.send(o);
                        }
                        Msg::Stop(why, tx) => {
                            // One that has not begun has nobody to say goodbye to.
                            if matches!(mode, Mode::Works | Mode::Held) {
                                p.stop(why, now);
                            }
                            let _ = tx.send(());
                            return None;
                        }
                        Msg::Sync(tx) => {
                            let n = syncs.keys().max().unwrap_or(&0) + 1;
                            // Otherwise dropped, which is an answer too.
                            if p.rib_client().is_some_and(|r| r.sync(n).is_ok()) {
                                syncs.insert(n, tx);
                            } else {
                                let _ = tx.send(());
                            }
                        }
                        Msg::Export(mut out, tx) => {
                            let r = p.export(&mut out, Instant::now()).and_then(|()| out.flush().map_err(|e| e.to_string()));
                            mode = Mode::Held;
                            drop(out);
                            let _ = tx.send(r);
                        }
                        Msg::Adopt(mut from, tx) => {
                            let r = p.adopt(&mut from, Instant::now());
                            if r.is_ok() {
                                mode = Mode::Adopted;
                            }
                            let _ = tx.send((from, r));
                        }
                        Msg::Resume(tx) => {
                            mode = Mode::Works;
                            p.resume(Instant::now());
                            catch_up(p, &mut later);
                            let _ = tx.send(());
                        }
                        Msg::Go(tx) => {
                            mode = Mode::Works;
                            p.go(Instant::now());
                            catch_up(p, &mut later);
                            let _ = tx.send(());
                        }
                        Msg::Release(tx) => {
                            p.release();
                            return Some(tx);
                        }
                    }
                    left -= 1;
                    if left == 0 {
                        waker.wake();
                        break;
                    }
                }
            }
        }
        let now = Instant::now();
        match mode {
            Mode::Works if p.deadline().is_some_and(|d| d <= now) => p.tick(now),
            Mode::Held if p.overlap_deadline().is_some_and(|d| d <= now) => p.overlap(now),
            _ => {}
        }
    }
}

/// What came while there was nobody to take care of it, before any timer runs out.
fn catch_up<P: Protocol>(p: &mut P, later: &mut Later<P>) {
    for m in later.drain(..) {
        match m {
            Msg::Rib(e) => p.rib(e, Instant::now()),
            Msg::Input(i) => p.input(i, Instant::now()),
            _ => {}
        }
    }
    let end = Instant::now() + Duration::from_millis(500);
    let mut watches = vec![];
    // Only until each has been empty once: on busy ones there is always something new.
    let mut empty = HashSet::new();
    loop {
        watches.clear();
        p.watches(&mut watches);
        watches.retain(|w| !w.write && !empty.contains(&w.token));
        let mut fds: Vec<sys::pollfd> = watches.iter().map(|w| sys::watch(&w.fd, false)).collect();
        let now = Instant::now();
        if now > end || sys::poll(&mut fds, Some(Duration::ZERO)) == 0 {
            return;
        }
        for (f, w) in fds.iter().zip(&watches) {
            if f.revents != 0 {
                p.ready(w.token, now);
            } else {
                empty.insert(w.token);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::{handover, Services, Setup};
    use rib_api::{Proto, RibClosed, RibService, RouteBatch, Subscription as Sub, VrfId};
    use std::net::{IpAddr, UdpSocket};
    use std::os::fd::{AsFd, AsRawFd};
    use std::sync::atomic::AtomicU64;

    /// Answers `sync` only when it is told to.
    struct Rib(Mutex<Sender<EventSink>>);
    struct Client;
    /// What `sync` was called with last.
    static ASKED: AtomicU64 = AtomicU64::new(0);
    impl RibService for Rib {
        fn connect(&self, _: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
            self.0.lock().unwrap().send(sink).unwrap();
            Ok(Box::new(Client))
        }
    }
    impl RibClient for Client {
        fn submit(&self, _: RouteBatch) -> Result<(), RibClosed> {
            Ok(())
        }
        fn subscribe(&self, _: Sub) -> Result<(), RibClosed> {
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
            ASKED.store(n, Ordering::Release);
            Ok(())
        }
    }

    /// Notes everything that happens. Gives up if it hears nothing for a while.
    struct Echo {
        rib: Arc<dyn RibClient>,
        s: Option<UdpSocket>,
        log: Vec<String>,
        dead: Instant,
        beat: Option<Instant>,
    }
    const HOLD: Duration = Duration::from_millis(300);

    impl Protocol for Echo {
        type Input = u32;
        const NAME: &'static str = "echo";
        const COMMANDS: &'static [Command] = &[];
        const HANDOVER: u32 = 1;
        const SERVES: bool = true;
        fn wants(l: &ConfigLine) -> bool {
            l.line.starts_with("echo ")
        }
        fn runs(l: &ConfigLine) -> bool {
            Self::wants(l)
        }
        fn new(ctx: Context, me: Handle<u32>) -> io::Result<Self> {
            let rib = ctx.connect_rib(Proto::Rip, me.rib_sink()).map_err(io::Error::other)?;
            let s = if ctx.takes_over() {
                None
            } else {
                let s = UdpSocket::bind("127.0.0.1:0")?;
                s.set_nonblocking(true)?;
                Some(s)
            };
            Ok(Echo { rib, s, log: vec![], dead: Instant::now() + Duration::from_secs(60), beat: None })
        }
        fn rib(&mut self, e: RibEvent, _: Instant) {
            match e {
                RibEvent::VniGone { vni } => self.log.push(format!("rib {vni}")),
                RibEvent::Synced(n) => self.log.push(format!("synced {n}")),
                _ => {}
            }
        }
        fn input(&mut self, i: u32, _: Instant) {
            self.log.push(format!("input {i}"));
        }
        fn watches(&self, out: &mut Vec<Watch>) {
            out.extend(self.s.iter().map(|s| Watch { fd: s.as_raw_fd(), token: 1, write: false }));
        }
        fn ready(&mut self, _: u64, now: Instant) {
            let mut b = [0; 16];
            if let Ok((n, _)) = self.s.as_ref().unwrap().recv_from(&mut b) {
                self.log.push(String::from_utf8_lossy(&b[..n]).into());
                self.dead = now + HOLD;
                if b.starts_with(b"slow") {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        fn deadline(&self) -> Option<Instant> {
            Some(self.dead)
        }
        fn tick(&mut self, now: Instant) {
            self.log.push("dead".into());
            self.dead = now + Duration::from_secs(60);
        }
        fn configure(&mut self, _: &ConfigLine, _: Instant) -> Result<(), CmdError> {
            Ok(())
        }
        fn apply(&mut self, _: Instant) {}
        fn running_config(&self) -> String {
            String::new()
        }
        fn command(&mut self, line: &str, _: Instant) -> Result<String, CmdError> {
            Ok(match line {
                "show port" => self.s.as_ref().map_or(0, |s| s.local_addr().unwrap().port()).to_string(),
                _ => self.log.join(","),
            })
        }
        fn rib_client(&self) -> Option<&dyn RibClient> {
            Some(&*self.rib)
        }
        fn export(&mut self, to: &mut Out, now: Instant) -> Result<(), String> {
            self.beat = Some(now);
            to.put_with("all", &self.log, &[self.s.as_ref().unwrap().as_fd()]).map_err(|e| e.to_string())
        }
        fn overlap_deadline(&self) -> Option<Instant> {
            self.beat
        }
        fn overlap(&mut self, _: Instant) {
            self.log.push("beat".into());
            self.beat = None;
        }
        fn resume(&mut self, _: Instant) {
            self.log.push("resume".into());
        }
        fn adopt(&mut self, from: &mut In, _: Instant) -> Result<(), String> {
            let mut r = from.next().unwrap().unwrap();
            self.log = r.get().unwrap();
            self.s = Some(UdpSocket::from(r.fd().unwrap()));
            // Over if nothing has come since then.
            self.dead = Instant::now();
            Ok(())
        }
        fn go(&mut self, _: Instant) {
            self.log.push("go".into());
        }
        fn stop(&mut self, _: Stop, _: Instant) {
            self.log.push("stop".into());
        }
    }

    struct One {
        i: Arc<Lazy<Echo>>,
        sink: EventSink,
    }
    impl One {
        fn new(takes_over: bool) -> One {
            let (i, rx, _rib) = One::idle(takes_over);
            assert!(i.configure(&module_api::config::parse("echo on\n"))[0].is_ok());
            One { i, sink: rx.recv().unwrap() }
        }
        fn idle(takes_over: bool) -> (Arc<Lazy<Echo>>, Receiver<EventSink>, Subscription) {
            let (_, i, rx, rib) = One::with_context(takes_over);
            (i, rx, rib)
        }
        fn with_context(takes_over: bool) -> (Context, Arc<Lazy<Echo>>, Receiver<EventSink>, Subscription) {
            let (tx, rx) = channel();
            let services = Services::default();
            let rib = services.provide::<dyn RibService>(Arc::new(Rib(Mutex::new(tx))));
            let ctx = Context::new(Setup { module: "echo", generation: 0, restarted: false, takes_over, state_dir: "/".into(), services, on_failure: Box::new(|f| panic!("{}", f.reason)) });
            (ctx.clone(), Lazy::new(ctx), rx, rib)
        }
        fn show(&self, w: &str) -> String {
            let mut out = vec![];
            self.i.command(w, &mut out).unwrap();
            String::from_utf8(out).unwrap()
        }
        fn rib(&mut self, vni: u32) {
            (self.sink)(RibEvent::VniGone { vni });
        }
        /// It ends only when the RIB has answered.
        fn export(&mut self, out: &mut Out) {
            ASKED.store(0, Ordering::Release);
            let i = &self.i;
            std::thread::scope(|s| {
                let t = s.spawn(move || i.export(out).unwrap());
                while ASKED.load(Ordering::Acquire) == 0 {
                    std::thread::yield_now();
                }
                std::thread::sleep(Duration::from_millis(20));
                assert!(!t.is_finished());
                (self.sink)(RibEvent::Synced(ASKED.load(Ordering::Acquire)));
            });
        }
    }

    #[test]
    fn one_goes_on_for_another() {
        let mut old = One::new(false);
        let to = format!("127.0.0.1:{}", old.show("show port"));
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        let say = |t: &str| assert!(peer.send_to(t.as_bytes(), &to).is_ok());
        say("1");
        std::thread::sleep(Duration::from_millis(50));
        old.rib(1);
        std::thread::sleep(Duration::from_millis(100));
        assert_eq!(old.show("show"), "1,rib 1");

        let mut new = One::new(true);
        // It waits for what the RIB has to say.
        let i = new.i.clone();
        let waits = std::thread::spawn(move || i.loaded(true));
        new.rib(7);
        std::thread::sleep(Duration::from_millis(100));
        assert!(!waits.is_finished());
        (new.sink)(RibEvent::Synced(1));
        waits.join().unwrap();
        assert_eq!(new.show("show"), "rib 7");

        for fails in [true, false] {
            let (mut out, input) = handover::pair(1).unwrap();
            old.export(&mut out);
            out.finish().unwrap();
            // Nobody listens for longer than it takes to be taken for dead.
            say("2");
            old.rib(2);
            assert!(old.i.running().unwrap().send(3));
            std::thread::sleep(HOLD + Duration::from_millis(100));
            let before = if fails { "1,rib 1" } else { "1,rib 1,beat,resume,rib 2,input 3,2" };
            assert_eq!(old.show("show"), format!("{before},beat"));
            let mut o = vec![];
            assert!(old.i.command("clear", &mut o).is_err());
            assert!(old.i.configure(&module_api::config::parse("echo off\n"))[0].is_err());
            if fails {
                old.i.resume();
                assert_eq!(old.show("show"), format!("{before},beat,resume,rib 2,input 3,2"));
                continue;
            }
            new.i.adopt(&mut input().unwrap()).unwrap();
            new.rib(8);
            assert_eq!(new.show("show"), before);
            old.i.release();
            new.i.go();
            assert_eq!(new.show("show"), format!("{before},go,rib 8,2"));
        }
        new.i.stop(Stop::Shutdown);
    }

    /// A packet that comes together with the order to export is not lost.
    #[test]
    fn at_the_same_time() {
        let (mut old, new) = (One::new(false), One::new(true));
        let to = format!("127.0.0.1:{}", old.show("show port"));
        let peer = UdpSocket::bind("127.0.0.1:0").unwrap();
        peer.send_to(b"slow", &to).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // It is still busy, and finds both when it is done.
        peer.send_to(b"late", &to).unwrap();
        let (mut out, input) = handover::pair(1).unwrap();
        old.export(&mut out);
        out.finish().unwrap();
        new.i.adopt(&mut input().unwrap()).unwrap();
        // Later ones are for the successor.
        peer.send_to(b"last", &to).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert_eq!(old.show("show"), "slow,late,beat");
        old.i.release();
        new.i.go();
        assert_eq!(new.show("show"), "slow,late,go,last");
        new.i.stop(Stop::Shutdown);
    }

    /// Without configuration: it may take over what others have asked the old one for.
    #[test]
    fn one_that_serves_others() {
        let (i, rx, _rib) = One::idle(true);
        i.loaded(false);
        assert!(i.running().is_none());
        let j = i.clone();
        let waits = std::thread::spawn(move || j.loaded(true));
        let mut one = One { i, sink: rx.recv().unwrap() };
        // Its own questions to the RIB have other numbers.
        (one.sink)(RibEvent::Synced(77));
        // Nobody says when it has asked.
        while !waits.is_finished() {
            (one.sink)(RibEvent::Synced(1));
            std::thread::sleep(Duration::from_millis(1));
        }
        waits.join().unwrap();
        one.rib(5);
        let log = one.show("show");
        assert_eq!(log.split(',').filter(|l| *l != "synced 1").collect::<Vec<_>>(), ["synced 77", "rib 5"]);
        one.i.stop(Stop::Shutdown);
    }

    /// Its process has replaced another one long ago, when there was nothing to do.
    #[test]
    fn one_that_begins_later() {
        let (ctx, i, rx, _rib) = One::with_context(true);
        ctx.goes_on();
        i.go();
        assert!(i.configure(&module_api::config::parse("echo on\n"))[0].is_ok());
        let mut one = One { i, sink: rx.recv().unwrap() };
        one.rib(3);
        assert_eq!(one.show("show"), "rib 3");
        assert_ne!(one.show("show port"), "0");
        one.i.stop(Stop::Shutdown);
    }

    #[test]
    fn nothing_to_go_on_with() {
        let new = One::new(true);
        let (out, input) = handover::pair(1).unwrap();
        out.finish().unwrap();
        new.i.adopt(&mut input().unwrap()).unwrap();
        // It does as much as nothing until then.
        new.i.stop(Stop::Shutdown);
        let ctx = Context::for_test("echo");
        let idle = Lazy::<Echo>::new(ctx);
        let (mut out, input) = handover::pair(1).unwrap();
        idle.export(&mut out).unwrap();
        out.finish().unwrap();
        assert!(input().unwrap().is_empty().unwrap());
        idle.release();
    }
}
