use crate::cli::{CmdError, CmdResult, Conf};
use rib_api::{EventSink, Proto, RibClient, RibClosed, RibEvent};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Connects a protocol to the RIB; usually `zebra::Handle::connect`.
pub type RibConnector = Arc<dyn Fn(Proto, EventSink) -> Result<Box<dyn RibClient>, RibClosed> + Send + Sync>;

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
pub trait Protocol: Sized {
    /// Messages from other threads.
    type Input: Send + 'static;
    /// Appears in logs and as the thread's name.
    const NAME: &'static str;

    fn rib(&mut self, ev: RibEvent, now: Instant);
    fn input(&mut self, i: Self::Input, now: Instant);
    fn watches(&self, out: &mut Vec<Watch>);
    /// The descriptor is readable, writable or broken. Must not block.
    fn ready(&mut self, token: u64, now: Instant);
    /// When to call [`Protocol::tick`] next.
    fn deadline(&self) -> Option<Instant>;
    fn tick(&mut self, now: Instant);
    /// Execute one line in the configuration context `ctx`; see [`crate::Shell`].
    fn command(&mut self, ctx: &[String], line: &str, now: Instant) -> CmdResult;
    /// The running configuration.
    fn config(&self) -> Vec<Conf>;
    /// Say goodbye to neighbors. Dropped afterwards.
    fn stop(&mut self, _now: Instant) {}
}

enum Msg<I> {
    Rib(RibEvent),
    Input(I),
    Command(Vec<String>, String, Sender<CmdResult>),
    Config(Sender<Vec<Conf>>),
    Stop,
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
        Handle { tx: self.tx.clone(), waker: self.waker.clone() }
    }
}

impl<I: Send + 'static> Handle<I> {
    fn post(&self, m: Msg<I>) -> bool {
        let ok = self.tx.send(m).is_ok();
        self.waker.wake();
        ok
    }
    /// False if the protocol has stopped.
    pub fn send(&self, i: I) -> bool {
        self.post(Msg::Input(i))
    }
    /// A sink for [`RibConnector`] that feeds [`Protocol::rib`].
    pub fn rib_sink(&self) -> EventSink {
        let h = self.clone();
        Box::new(move |e| {
            h.post(Msg::Rib(e));
        })
    }
}

/// Configures and queries a running protocol.
pub trait Control: Send + Sync {
    fn command(&self, ctx: &[String], line: &str) -> CmdResult;
    fn config(&self) -> Vec<Conf>;
}

impl<I: Send + 'static> Control for Handle<I> {
    fn command(&self, ctx: &[String], line: &str) -> CmdResult {
        let (tx, rx) = channel();
        self.post(Msg::Command(ctx.to_vec(), line.into(), tx));
        rx.recv().unwrap_or(Err(CmdError::Failed("the protocol is not running".into())))
    }
    fn config(&self) -> Vec<Conf> {
        let (tx, rx) = channel();
        self.post(Msg::Config(tx));
        rx.recv().unwrap_or_default()
    }
}

/// A running protocol. Stops when dropped.
pub struct Service<I: Send + 'static> {
    handle: Handle<I>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl<I: Send + 'static> Service<I> {
    /// Create the protocol with `make` on a new thread and run it there.
    pub fn start<P, F>(make: F) -> io::Result<Service<I>>
    where
        P: Protocol<Input = I>,
        F: FnOnce(Handle<I>) -> io::Result<P> + Send + 'static,
    {
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let waker = Arc::new(Waker { fd: unsafe { OwnedFd::from_raw_fd(fd) }, signaled: AtomicBool::new(false) });
        let (tx, rx) = channel();
        let handle = Handle { tx, waker: waker.clone() };
        let h = handle.clone();
        let (ready_tx, ready) = channel();
        let thread = std::thread::Builder::new().name(P::NAME.into()).spawn(move || {
            let mut p = match make(h) {
                Ok(p) => p,
                Err(e) => return drop(ready_tx.send(Err(e))),
            };
            let _ = ready_tx.send(Ok(()));
            // A bug in one protocol must not take the others down.
            if catch_unwind(AssertUnwindSafe(|| run(&mut p, rx, &waker))).is_err() {
                crate::log!(P::NAME, "stopped after an internal error");
            }
        })?;
        ready.recv().unwrap_or_else(|_| Err(io::Error::other("the thread died")))?;
        Ok(Service { handle, thread: Some(thread) })
    }
    pub fn handle(&self) -> Handle<I> {
        self.handle.clone()
    }
    /// False after an internal error; start it again then.
    pub fn is_running(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl<I: Send + 'static> Drop for Service<I> {
    fn drop(&mut self) {
        self.handle.post(Msg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run<P: Protocol>(p: &mut P, rx: Receiver<Msg<P::Input>>, waker: &Waker) {
    let mut watches = vec![];
    let mut fds: Vec<libc::pollfd> = vec![];
    loop {
        watches.clear();
        p.watches(&mut watches);
        fds.clear();
        fds.push(libc::pollfd { fd: waker.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 });
        fds.extend(watches.iter().map(|w| libc::pollfd {
            fd: w.fd,
            events: libc::POLLIN | if w.write { libc::POLLOUT } else { 0 },
            revents: 0,
        }));
        let wait = p.deadline().map(|d| d.saturating_duration_since(Instant::now()).min(Duration::from_secs(3600)));
        let ts = wait.map(|d| libc::timespec { tv_sec: d.as_secs() as _, tv_nsec: d.subsec_nanos() as _ });
        let n = unsafe {
            libc::ppoll(fds.as_mut_ptr(), fds.len() as _, ts.as_ref().map_or(std::ptr::null(), |t| t), std::ptr::null())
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
                        Msg::Command(ctx, line, tx) => drop(tx.send(p.command(&ctx, &line, now))),
                        Msg::Config(tx) => drop(tx.send(p.config())),
                        Msg::Stop => return p.stop(now),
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
