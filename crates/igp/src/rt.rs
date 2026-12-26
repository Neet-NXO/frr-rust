//! Runs one engine on its own thread.

use crate::timer::Ms;
use module_api::handover::{self, In, Out};
use rib_api::{RibClient, RibEvent};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io;
use std::os::fd::RawFd;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::Arc;
use std::time::{Duration, Instant};
use sys::Wake;

/// To hand its work over to a new process ([`module_api::handover`]), an engine has the
/// functions from [`Engine::rib_client`] on. The thread takes care that nothing else is called
/// at the wrong time:
///
/// * The old one, from `export` until `resume`: events of the RIB and what is
///   [posted](Handle::post) are kept for later, no socket is read, and instead of `tick` there
///   is `overlap`. What is [called](Handle::call) is done, which is for `show` commands.
/// * The successor, until `adopt`: events and jobs come as usual, but no socket is read and
///   there is no `tick`. It must not open sockets or send anything. This is the case if
///   [`Context::takes_over`](module_api::Context::takes_over) says so, until `go`.
/// * Between `adopt` and `go` everything is kept for later.
/// * After `resume` and `go`, first what has been kept comes, then the sockets until there is
///   nothing more to read, and only then `tick`: so nobody is taken for dead whose hellos have
///   waited.
///
/// All times are those of [`now`], so they mean the same in both processes.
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

    /// The connection to the RIB, if there is one. A successor waits until the RIB has said
    /// everything that it has asked for with `subscribe` before the old one is stopped.
    fn rib_client(&self) -> Option<&dyn RibClient> {
        None
    }
    /// See [`module_api::Instance::export`]. The successor reads while this runs, but this does
    /// not wait for it.
    fn export(&mut self, _to: &mut Out, _now: Ms) -> Result<(), String> {
        Err("it cannot hand its work over".into())
    }
    /// What the old one has to do after `export`, so that neighbours do not give up: hellos.
    fn overlap(&mut self, _now: Ms) {}
    /// When to call [`Engine::overlap`] next.
    fn overlap_deadline(&self) -> Option<Ms> {
        None
    }
    /// There is no successor. Also called if `export` has failed.
    fn resume(&mut self, _now: Ms) {}
    /// The successor goes on. The engine is dropped afterwards, without `stop`: this must have
    /// no effect on the sockets, which the successor has as well. The connection to the RIB is
    /// to be dropped with it.
    fn release(&mut self) {}
    /// See [`module_api::Instance::adopt`]. Not called if the old process had nothing to do.
    /// By now all events of the RIB have come that the old one had got before `export`.
    fn adopt(&mut self, _from: &mut In, _now: Ms) -> Result<(), String> {
        Err("it cannot take over the work of another process".into())
    }
    /// See [`module_api::Instance::go`]. Always called for a successor, also without `adopt`
    /// before.
    fn go(&mut self, _now: Ms) {}
}

type Job<E> = Box<dyn FnOnce(&mut E, Ms) + Send>;

enum Msg<E> {
    Rib(RibEvent),
    Job(Job<E>),
    /// Somebody waits for the result.
    Call(Job<E>),
    Stop,
    /// Answer once the RIB has said everything.
    Sync(Sender<()>),
    Export(Out, Sender<Result<(), String>>),
    Adopt(In, Sender<(In, Result<(), String>)>),
    Resume(Sender<()>),
    Release(Sender<()>),
    Go(Sender<()>),
}

/// What the thread does, see [`Engine`].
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

/// How long the RIB may take to describe the network to a successor.
const SYNC: Duration = Duration::from_secs(15);
/// And how long to do the last that it has been told, while no neighbour is listened to.
const LAST: Duration = Duration::from_secs(2);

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
        self.send(Msg::Call(Box::new(move |e, now| {
            let _ = tx.send(f(e, now));
        })))?;
        rx.recv().map_err(|_| Stopped)
    }
    /// Run `f` on the engine's thread without waiting. Between two processes it waits.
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
    fn ask<T>(&self, m: impl FnOnce(Sender<T>) -> Msg<E>) -> Result<T, String> {
        let (tx, rx) = channel();
        self.send(m(tx)).map_err(|e| e.to_string())?;
        rx.recv().map_err(|_| Stopped.to_string())
    }

    // What `Instance` has of the same names.

    /// False if the RIB takes too long.
    pub fn sync(&self) -> bool {
        self.sync_within(SYNC)
    }
    fn sync_within(&self, limit: Duration) -> bool {
        let (tx, rx) = channel();
        self.send(Msg::Sync(tx)).is_err() || rx.recv_timeout(limit).is_ok()
    }
    pub fn export(&self, to: &mut Out) -> Result<(), String> {
        let (out, pieces) = to.detached();
        let (tx, rx) = channel();
        self.send(Msg::Export(out, tx)).map_err(|e| e.to_string())?;
        let written = to.pass_on(pieces);
        rx.recv().map_err(|_| Stopped.to_string())??;
        written.map_err(|e| e.to_string())?;
        // What the successor tells the RIB has to come after all that this one has told it.
        self.sync_within(LAST).then_some(()).ok_or("the RIB takes too long to answer".into())
    }
    pub fn adopt(&self, from: &mut In) -> Result<(), String> {
        let (rest, r) = self.ask(|tx| Msg::Adopt(from.take(), tx))?;
        *from = rest;
        r
    }
    pub fn resume(&self) {
        let _ = self.ask(Msg::Resume);
    }
    pub fn release(&self) {
        let _ = self.ask(Msg::Release);
    }
    pub fn go(&self) {
        let _ = self.ask(Msg::Go);
    }
}

/// A running engine. Dropping it stops the thread and waits for it.
pub struct Running<E: Engine> {
    handle: Handle<E>,
    done: Receiver<()>,
}

impl<E: Engine> Running<E> {
    /// Two steps, because an engine's RIB client wants the handle for its events. `waits`: it
    /// is a successor, and the old process works still.
    pub fn start(ctx: &module_api::Context, name: &str, waits: bool, make: impl FnOnce(Handle<E>) -> io::Result<E>) -> io::Result<Running<E>> {
        let (tx, rx) = channel();
        let handle = Handle { tx, wake: Arc::new(Wake::new()?) };
        let engine = make(handle.clone())?;
        let wake = handle.wake.clone();
        let (alive, done) = channel();
        ctx.spawn(name, move || {
            let _alive = alive;
            let mut engine = engine;
            let released = run(&mut engine, rx, &wake, if waits { Mode::Waits } else { Mode::Works });
            drop(engine);
            // Now it has nothing any more.
            released.map(|tx| tx.send(()));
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
        let _ = self.done.recv_timeout(Duration::from_secs(3));
    }
}

/// Milliseconds of the clock that all processes of this machine share. Not from 0 on, so that
/// "long ago" can be expressed.
pub fn now() -> Ms {
    handover::time::to_duration(Instant::now()).as_millis() as Ms + 100_000_000
}

/// Returns whom to tell when the engine has been dropped.
fn run<E: Engine>(e: &mut E, rx: Receiver<Msg<E>>, wake: &Wake, mut mode: Mode) -> Option<Sender<()>> {
    let mut fds = vec![];
    let mut raw = vec![];
    let mut later = VecDeque::new();
    let mut syncs: HashMap<u64, Sender<()>> = HashMap::new();
    loop {
        raw.clear();
        let deadline = match mode {
            Mode::Works => {
                e.tick(now());
                e.fds(&mut raw);
                e.deadline()
            }
            Mode::Held => {
                if e.overlap_deadline().is_some_and(|d| d <= now()) {
                    e.overlap(now());
                }
                e.overlap_deadline()
            }
            Mode::Waits | Mode::Adopted => None,
        };
        fds.clear();
        fds.push(sys::watch(wake, false));
        fds.extend(raw.iter().map(|fd| sys::watch(fd, false)));
        let wait = deadline.map_or(60_000, |d| d.saturating_sub(now()).min(60_000));
        if sys::poll(&mut fds, Some(Duration::from_millis(wait))) == 0 {
            continue;
        }
        if fds[0].revents != 0 {
            wake.clear();
            // Bounded, so that hellos are not starved by a flood of events.
            for i in 0..4096 {
                match rx.try_recv() {
                    Ok(Msg::Rib(RibEvent::Synced(n))) => drop(syncs.remove(&n).map(|tx| tx.send(()))),
                    Ok(m @ (Msg::Rib(_) | Msg::Job(_))) if matches!(mode, Mode::Held | Mode::Adopted) => later.push_back(m),
                    Ok(Msg::Rib(ev)) => e.rib_event(ev, now()),
                    Ok(Msg::Job(f) | Msg::Call(f)) => f(e, now()),
                    Ok(Msg::Stop) => {
                        // One that has not begun has nobody to say goodbye to.
                        if matches!(mode, Mode::Works | Mode::Held) {
                            e.stop(now());
                        }
                        return None;
                    }
                    Ok(Msg::Sync(tx)) => {
                        let n = syncs.keys().max().unwrap_or(&0) + 1;
                        if e.rib_client().is_some_and(|r| r.sync(n).is_ok()) {
                            syncs.insert(n, tx);
                        } else {
                            let _ = tx.send(());
                        }
                    }
                    Ok(Msg::Export(mut out, tx)) => {
                        let r = e.export(&mut out, now()).and_then(|()| out.flush().map_err(|e| e.to_string()));
                        mode = Mode::Held;
                        drop(out);
                        let _ = tx.send(r);
                    }
                    Ok(Msg::Adopt(mut from, tx)) => {
                        let r = e.adopt(&mut from, now());
                        if r.is_ok() {
                            mode = Mode::Adopted;
                        }
                        let _ = tx.send((from, r));
                    }
                    Ok(m @ (Msg::Resume(_) | Msg::Go(_))) => {
                        mode = Mode::Works;
                        let tx = match m {
                            Msg::Resume(tx) => {
                                e.resume(now());
                                tx
                            }
                            Msg::Go(tx) => {
                                e.go(now());
                                tx
                            }
                            _ => continue,
                        };
                        catch_up(e, &mut later);
                        let _ = tx.send(());
                    }
                    Ok(Msg::Release(tx)) => {
                        e.release();
                        return Some(tx);
                    }
                    Err(_) => break,
                }
                if i == 4095 {
                    wake.wake();
                }
            }
        }
        // What is in them after `export` is for the successor.
        for f in fds[1..].iter().filter(|_| mode == Mode::Works) {
            if f.revents != 0 {
                e.readable(f.fd, now());
            }
        }
    }
}

/// What came while there was nobody to take care of it, before any timer runs out.
fn catch_up<E: Engine>(e: &mut E, later: &mut VecDeque<Msg<E>>) {
    for m in later.drain(..) {
        match m {
            Msg::Rib(ev) => e.rib_event(ev, now()),
            Msg::Job(f) => f(e, now()),
            _ => {}
        }
    }
    let end = now() + 500;
    let mut raw = vec![];
    // Only until each has been empty once: on busy ones there is always something new.
    let mut empty = HashSet::new();
    loop {
        raw.clear();
        e.fds(&mut raw);
        raw.retain(|fd| !empty.contains(fd));
        let mut fds: Vec<_> = raw.iter().map(|fd| sys::watch(fd, false)).collect();
        if now() > end || sys::poll(&mut fds, Some(Duration::ZERO)) == 0 {
            return;
        }
        for f in &fds {
            if f.revents != 0 {
                e.readable(f.fd, now());
            } else {
                empty.insert(f.fd);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use module_api::{Context, Services, Setup};
    use std::net::UdpSocket;
    use std::os::fd::{AsFd, AsRawFd};
    use rib_api::{RibClosed, RouteBatch, Subscription, VrfId};
    use std::net::IpAddr;
    use std::sync::atomic::{AtomicBool, Ordering};

    /// A RIB that takes a while to answer `sync`, and notes when it has.
    struct Slow(Handle<Echo>, Arc<AtomicBool>);
    impl RibClient for Slow {
        fn submit(&self, _: RouteBatch) -> Result<(), RibClosed> {
            Ok(())
        }
        fn subscribe(&self, _: Subscription) -> Result<(), RibClosed> {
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
            let (h, done) = (self.0.clone(), self.1.clone());
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(100));
                done.store(true, Ordering::Release);
                h.rib_event(RibEvent::Synced(n));
            });
            Ok(())
        }
    }

    /// Notes everything that happens. Gives up if it hears nothing for a while.
    struct Echo {
        s: Option<UdpSocket>,
        log: Vec<String>,
        dead: Ms,
        beat: Option<Ms>,
        rib: Slow,
    }
    const HOLD: Ms = 300;

    impl Engine for Echo {
        fn tick(&mut self, now: Ms) {
            if now >= self.dead {
                self.log.push("dead".into());
                self.dead = Ms::MAX;
            }
        }
        fn deadline(&self) -> Option<Ms> {
            Some(self.dead)
        }
        fn rib_event(&mut self, ev: RibEvent, _: Ms) {
            if let RibEvent::VniGone { vni } = ev {
                self.log.push(format!("rib {vni}"));
            }
        }
        fn fds(&self, out: &mut Vec<RawFd>) {
            out.extend(self.s.iter().map(|s| s.as_raw_fd()));
        }
        fn readable(&mut self, _: RawFd, now: Ms) {
            let mut b = [0; 16];
            if let Ok((n, _)) = self.s.as_ref().unwrap().recv_from(&mut b) {
                self.log.push(String::from_utf8_lossy(&b[..n]).into());
                self.dead = now + HOLD;
                if b.starts_with(b"slow") {
                    std::thread::sleep(Duration::from_millis(100));
                }
            }
        }
        fn stop(&mut self, _: Ms) {
            panic!("no goodbye");
        }
        fn rib_client(&self) -> Option<&dyn RibClient> {
            Some(&self.rib)
        }
        fn export(&mut self, to: &mut Out, now: Ms) -> Result<(), String> {
            self.beat = Some(now);
            to.put_with("all", &self.log, &[self.s.as_ref().unwrap().as_fd()]).map_err(|e| e.to_string())
        }
        fn overlap(&mut self, _: Ms) {
            self.log.push("beat".into());
            self.beat = None;
        }
        fn overlap_deadline(&self) -> Option<Ms> {
            self.beat
        }
        fn resume(&mut self, _: Ms) {
            self.log.push("resume".into());
        }
        fn adopt(&mut self, from: &mut In, _: Ms) -> Result<(), String> {
            let mut r = from.next().unwrap().unwrap();
            self.log = r.get().unwrap();
            self.s = Some(UdpSocket::from(r.fd().unwrap()));
            // Over if nothing has come since then.
            self.dead = 0;
            Ok(())
        }
        fn go(&mut self, _: Ms) {
            self.log.push("go".into());
        }
    }

    fn start(s: Option<UdpSocket>) -> Running<Echo> {
        let ctx = Context::new(Setup {
            module: "echo", generation: 0, restarted: false, takes_over: s.is_none(), state_dir: std::env::temp_dir(), services: Services::default(), on_failure: Box::new(|x| panic!("{x:?}")),
        });
        Running::start(&ctx, "echo", s.is_none(), |h| Ok(Echo { s, log: vec![], dead: Ms::MAX, beat: None, rib: Slow(h, Arc::default()) })).unwrap()
    }

    #[test]
    fn hand_over() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_nonblocking(true).unwrap();
        let (to, other) = (s.local_addr().unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        let mut old = start(Some(s));
        let log = |r: &Running<Echo>| r.handle().call(|e, _| e.log.join(",")).unwrap();
        let mut n = 0;
        // Things happen when nobody is there for them.
        let mut meanwhile = |all: &[&Running<Echo>]| {
            std::thread::sleep(Duration::from_millis(HOLD + 50));
            n += 1;
            for r in all {
                r.handle().rib_event(RibEvent::VniGone { vni: n });
                r.handle().post(move |e, _| e.log.push(format!("job {n}"))).unwrap();
            }
            other.send_to(format!("packet {n}").as_bytes(), to).unwrap();
            std::thread::sleep(Duration::from_millis(50));
        };
        meanwhile(&[&old]);
        assert_eq!(log(&old), "rib 1,job 1,packet 1");
        for ok in [false, true] {
            old.handle().call(|e, _| e.log.clear()).unwrap();
            let new = start(None);
            let (mut out, input) = handover::pair(1).unwrap();
            let done = old.handle().call(|e, _| e.rib.1.clone()).unwrap();
            done.store(false, Ordering::Release);
            old.handle().export(&mut out).unwrap();
            // The RIB has done all that the old one has told it.
            assert!(done.load(Ordering::Acquire));
            out.finish().unwrap();
            assert!(new.handle().sync());
            new.handle().adopt(&mut input().unwrap()).unwrap();
            meanwhile(&[&old, &new]);
            assert_eq!((log(&old), log(&new)), ("beat".into(), String::new()));
            if !ok {
                drop(new);
                old.handle().resume();
                assert_eq!(log(&old), "beat,resume,rib 2,job 2,packet 2");
                continue;
            }
            old.handle().release();
            assert!(old.handle().call(|_, _| ()).is_err());
            new.handle().go();
            assert_eq!(log(&new), "go,rib 3,job 3,packet 3");
            meanwhile(&[&new]);
            // It gives up only now.
            assert_eq!(log(&new), "go,rib 3,job 3,packet 3,dead,rib 4,job 4,packet 4");
            old = new;
        }
        old.handle().release();
    }

    /// A packet that comes together with the order to export is not for the old one any more.
    #[test]
    fn at_the_same_time() {
        let s = UdpSocket::bind("127.0.0.1:0").unwrap();
        s.set_nonblocking(true).unwrap();
        let (to, other) = (s.local_addr().unwrap(), UdpSocket::bind("127.0.0.1:0").unwrap());
        let (old, new) = (start(Some(s)), start(None));
        other.send_to(b"slow", to).unwrap();
        std::thread::sleep(Duration::from_millis(50));
        // It is still busy, and finds both when it is done.
        other.send_to(b"late", to).unwrap();
        let (mut out, input) = handover::pair(1).unwrap();
        old.handle().export(&mut out).unwrap();
        out.finish().unwrap();
        new.handle().adopt(&mut input().unwrap()).unwrap();
        assert_eq!(old.handle().call(|e, _| e.log.join(",")).unwrap(), "slow,beat");
        old.handle().release();
        new.handle().go();
        assert_eq!(new.handle().call(|e, _| e.log.join(",")).unwrap(), "slow,go,late");
        new.handle().release();
    }
}
