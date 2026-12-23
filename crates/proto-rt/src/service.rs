use crate::mib::{Objects, Snapshot};
use module_api::{CmdError, Command, ConfigLine, Context, Instance, Module, Stop, Subscription};
use rib_api::{EventSink, RibEvent};
use std::io::{self, Write};
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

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
pub trait Protocol: Sized + 'static {
    /// Messages from other threads.
    type Input: Send + 'static;
    const NAME: &'static str;
    const COMMANDS: &'static [Command];

    /// Is this a line of ours that requires the protocol to run? Until there is
    /// one, no thread is started and all lines are answered with `Unknown`.
    fn wants(line: &ConfigLine) -> bool;
    /// The answer to operational commands while not running.
    fn idle_command(_line: &str) -> Result<String, CmdError> {
        Err(CmdError::Unknown)
    }
    /// Called when the module starts, before there is a thread, for example to
    /// register a service. The result is kept until the module stops.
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
}

struct Waker {
    fd: OwnedFd,
    signaled: AtomicBool,
}

impl Waker {
    fn wake(&self) {
        if !self.signaled.swap(true, Ordering::AcqRel) {
            let one = 1u64;
            unsafe { libc::write(self.fd.as_raw_fd(), &one as *const _ as *const _, 8) };
        }
    }
    fn clear(&self) {
        let mut v = 0u64;
        unsafe { libc::read(self.fd.as_raw_fd(), &mut v as *mut _ as *mut _, 8) };
        self.signaled.store(false, Ordering::Release);
    }
}

/// Reaches a protocol's thread from anywhere, without blocking.
pub struct Handle<I> {
    tx: Sender<Msg<I>>,
    waker: Arc<Waker>,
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
    ctx: Context,
    running: Arc<Mutex<Option<Handle<P::Input>>>>,
    stopped: AtomicBool,
    keep: Mutex<Vec<Subscription>>,
}

impl<P: Protocol> Lazy<P> {
    pub fn new(ctx: Context) -> Arc<Lazy<P>> {
        Arc::new(Lazy {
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
    /// Starts the protocol if necessary.
    pub fn handle(&self) -> io::Result<Handle<P::Input>> {
        let mut r = self.running.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(h) = &*r {
            return Ok(h.clone());
        }
        if self.stopped.load(Ordering::Acquire) {
            return Err(io::Error::other("the protocol has stopped"));
        }
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let waker = Arc::new(Waker {
            fd: unsafe { OwnedFd::from_raw_fd(fd) },
            signaled: AtomicBool::new(false),
        });
        let (tx, rx) = channel();
        let handle = Handle { tx, waker };
        let (h, ctx) = (handle.clone(), self.ctx.clone());
        let (ready_tx, ready) = channel();
        self.ctx.spawn(P::NAME, move || {
            let waker = h.waker.clone();
            match P::new(ctx, h) {
                Ok(mut p) => {
                    let _ = ready_tx.send(Ok(()));
                    run(&mut p, rx, &waker);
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

impl<P: Protocol> Module for ProtoModule<P> {
    fn name(&self) -> &'static str {
        P::NAME
    }
    fn commands(&self) -> &'static [Command] {
        P::COMMANDS
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        let l = Lazy::<P>::new(ctx.clone());
        let keep = P::on_start(&ctx, &l);
        *l.keep.lock().unwrap_or_else(PoisonError::into_inner) = keep;
        Ok(l)
    }
}

fn run<P: Protocol>(p: &mut P, rx: Receiver<Msg<P::Input>>, waker: &Waker) {
    let mut watches = vec![];
    let mut fds: Vec<libc::pollfd> = vec![];
    loop {
        watches.clear();
        p.watches(&mut watches);
        fds.clear();
        fds.push(libc::pollfd {
            fd: waker.fd.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        fds.extend(watches.iter().map(|w| libc::pollfd {
            fd: w.fd,
            events: libc::POLLIN | if w.write { libc::POLLOUT } else { 0 },
            revents: 0,
        }));
        let wait = p.deadline().map(|d| {
            d.saturating_duration_since(Instant::now())
                .min(Duration::from_secs(3600))
        });
        let ts = wait.map(|d| libc::timespec {
            tv_sec: d.as_secs() as _,
            tv_nsec: d.subsec_nanos() as _,
        });
        let n = unsafe {
            libc::ppoll(
                fds.as_mut_ptr(),
                fds.len() as _,
                ts.as_ref().map_or(std::ptr::null(), |t| t),
                std::ptr::null(),
            )
        };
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
                        Msg::Rib(e) => p.rib(e, now),
                        Msg::Input(i) => p.input(i, now),
                        Msg::Configure(lines, tx) => {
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
                            p.stop(why, now);
                            let _ = tx.send(());
                            return;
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
        if p.deadline().is_some_and(|d| d <= now) {
            p.tick(now);
        }
    }
}
