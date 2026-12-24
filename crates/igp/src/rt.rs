//! Runs one engine on its own thread.

use crate::timer::Ms;
use rib_api::RibEvent;
use std::io;
use std::os::fd::RawFd;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::Instant;
use sys::Wake;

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
    done: Receiver<()>,
}

impl<E: Engine> Running<E> {
    /// Two steps, because an engine's RIB client wants the handle for its events.
    pub fn start(ctx: &module_api::Context, name: &str, make: impl FnOnce(Handle<E>) -> io::Result<E>) -> io::Result<Running<E>> {
        let (tx, rx) = channel();
        let handle = Handle { tx, wake: Arc::new(Wake::new()?) };
        let engine = make(handle.clone())?;
        let wake = handle.wake.clone();
        let (alive, done) = channel();
        ctx.spawn(name, move || {
            let _alive = alive;
            run(engine, rx, &wake);
        })?;
        Ok(Running { handle, done })
    }
    pub fn handle(&self) -> &Handle<E> {
        &self.handle
    }
}

impl<E: Engine> Drop for Running<E> {
    fn drop(&mut self) {
        let _ = self.handle.send(Msg::Stop);
        // Ends when the thread does, also by a panic.
        let _ = self.done.recv_timeout(std::time::Duration::from_secs(3));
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
        fds.push(sys::watch(wake, false));
        fds.extend(raw.iter().map(|fd| sys::watch(fd, false)));
        let wait = e.deadline().map_or(60_000, |d| d.saturating_sub(now()).min(60_000));
        if sys::poll(&mut fds, Some(std::time::Duration::from_millis(wait))) == 0 {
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
