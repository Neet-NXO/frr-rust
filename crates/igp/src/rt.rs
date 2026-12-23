//! Runs one engine on its own thread.

use crate::timer::Ms;
use rib_api::RibEvent;
use std::io;
use std::os::fd::RawFd;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;

pub trait Engine: Send + 'static {
    /// Do what is due, then send what has accumulated.
    fn tick(&mut self, now: Ms);
    fn deadline(&self) -> Option<Ms>;
    fn rib_event(&mut self, ev: RibEvent, now: Ms);
    /// Sockets to wait for.
    fn fds(&self, out: &mut Vec<RawFd>);
    fn readable(&mut self, fd: RawFd, now: Ms);
    /// Say goodbye to the neighbours. The engine is dropped afterwards.
    fn stop(&mut self, now: Ms);
}

type Job<E> = Box<dyn FnOnce(&mut E, Ms) + Send>;

enum Msg<E> {
    Rib(RibEvent),
    Job(Job<E>),
    Stop,
}

struct Wake(RawFd);

impl Wake {
    fn new() -> io::Result<Wake> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 { Err(io::Error::last_os_error()) } else { Ok(Wake(fd)) }
    }
    fn wake(&self) {
        let one = 1u64.to_ne_bytes();
        unsafe { libc::write(self.0, one.as_ptr().cast(), 8) };
    }
    fn clear(&self) {
        let mut b = [0u8; 8];
        unsafe { libc::read(self.0, b.as_mut_ptr().cast(), 8) };
    }
}

impl Drop for Wake {
    fn drop(&mut self) {
        unsafe { libc::close(self.0) };
    }
}

/// Talks to an engine on its thread.
pub struct Handle<E> {
    tx: Sender<Msg<E>>,
    wake: Arc<Wake>,
}

impl<E> Clone for Handle<E> {
    fn clone(&self) -> Self {
        Handle { tx: self.tx.clone(), wake: self.wake.clone() }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Stopped;

impl std::fmt::Display for Stopped {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the protocol is not running")
    }
}
impl std::error::Error for Stopped {}

impl<E: Engine> Handle<E> {
    /// Run `f` on the engine's thread and wait for its result.
    pub fn call<R: Send + 'static>(&self, f: impl FnOnce(&mut E, Ms) -> R + Send + 'static) -> Result<R, Stopped> {
        let (tx, rx) = channel();
        self.post(move |e, now| {
            let _ = tx.send(f(e, now));
        })?;
        rx.recv().map_err(|_| Stopped)
    }
    /// Run `f` on the engine's thread without waiting.
    pub fn post(&self, f: impl FnOnce(&mut E, Ms) + Send + 'static) -> Result<(), Stopped> {
        self.send(Msg::Job(Box::new(f)))
    }
    pub fn rib_event(&self, ev: RibEvent) {
        let _ = self.send(Msg::Rib(ev));
    }
    fn send(&self, m: Msg<E>) -> Result<(), Stopped> {
        self.tx.send(m).map_err(|_| Stopped)?;
        self.wake.wake();
        Ok(())
    }
}

/// A running engine. Dropping it stops the thread and waits for it.
pub struct Running<E: Engine> {
    handle: Handle<E>,
    thread: Option<std::thread::JoinHandle<()>>,
}

impl<E: Engine> Running<E> {
    /// Two steps, because an engine's RIB client wants the handle for its events.
    pub fn start(name: &str, make: impl FnOnce(Handle<E>) -> io::Result<E>) -> io::Result<Running<E>> {
        let (tx, rx) = channel();
        let handle = Handle { tx, wake: Arc::new(Wake::new()?) };
        let engine = make(handle.clone())?;
        let wake = handle.wake.clone();
        let label = name.to_string();
        let thread = std::thread::Builder::new().name(name.into()).spawn(move || {
            // A defect in one protocol must not take the others down.
            let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| run(engine, rx, &wake)));
            if r.is_err() {
                eprintln!("{label}: stopped by an internal error");
            }
        })?;
        Ok(Running { handle, thread: Some(thread) })
    }
    pub fn handle(&self) -> Handle<E> {
        self.handle.clone()
    }
    pub fn is_alive(&self) -> bool {
        self.thread.as_ref().is_some_and(|t| !t.is_finished())
    }
}

impl<E: Engine> Drop for Running<E> {
    fn drop(&mut self) {
        let _ = self.handle.send(Msg::Stop);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn run<E: Engine>(mut e: E, rx: Receiver<Msg<E>>, wake: &Wake) {
    let t0 = Instant::now();
    // Not 0, so that "long ago" can be expressed.
    let now = || t0.elapsed().as_millis() as Ms + 100_000_000;
    let mut fds = vec![];
    let mut raw = vec![];
    loop {
        e.tick(now());
        raw.clear();
        e.fds(&mut raw);
        fds.clear();
        fds.push(libc::pollfd { fd: wake.0, events: libc::POLLIN, revents: 0 });
        fds.extend(raw.iter().map(|fd| libc::pollfd { fd: *fd, events: libc::POLLIN, revents: 0 }));
        let wait = e.deadline().map_or(60_000, |d| d.saturating_sub(now()).min(60_000)) as i32;
        let n = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, wait) };
        if n <= 0 {
            continue;
        }
        if fds[0].revents != 0 {
            wake.clear();
            // Bounded, so that hellos are not starved by a flood of events.
            for i in 0..4096 {
                match rx.try_recv() {
                    Ok(Msg::Rib(ev)) => e.rib_event(ev, now()),
                    Ok(Msg::Job(f)) => f(&mut e, now()),
                    Ok(Msg::Stop) => return e.stop(now()),
                    Err(_) => break,
                }
                if i == 4095 {
                    wake.wake();
                }
            }
        }
        for f in &fds[1..] {
            if f.revents != 0 {
                e.readable(f.fd, now());
            }
        }
    }
}
