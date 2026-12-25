//! A process that runs one module.

use sys::signal::Kind as Signal;
use crate::run::{self, Env, FAILED, REPLACED, RESTART};
use crate::{lock, HOLD};
use crate::{agentx, logging, settings};
use module_api::log::Level;
use crate::remote::{self, Conn, Op, Pieces, REFUSES};
use module_api::handover::{self, In, Out};
use module_api::rib_api::wire;
use module_api::*;
use std::io::{self, BufWriter, Read, Write};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a module may take to stop.
const STOP: Duration = Duration::from_secs(8);
const PANIC: &str = "panic: ";
const RECONNECT: Duration = Duration::from_millis(200);
/// How long a service may be away that says that another process will offer it.
const FOLLOWS: Duration = Duration::from_secs(10);
/// How long a successor waits for the old process to end its work, which is a matter of
/// milliseconds.
const RELEASE: Duration = Duration::from_secs(20);
/// How long the old process may take to end its work.
const LET_GO: Duration = Duration::from_secs(3);
/// What the two say to each other after that: the successor is ready, and the old one has let
/// go of everything.
const READY: u8 = b'r';
const GONE: u8 = b'g';

/// An interface between modules that reaches across processes.
///
/// To see whether a service is there, a connection is made that says so with
/// one byte 0 and is answered with one byte 1. Users of the service say 1.
pub struct ServiceDef {
    /// Name of the socket.
    pub name: &'static str,
    /// The module that has it.
    pub owner: &'static str,
    /// The modules that use it; none are named if any may.
    pub users: &'static [&'static str],
    /// Offer what is behind the socket to the module in this process. `None`:
    /// it went away meanwhile.
    pub client: fn(&Services, &Path) -> Option<Subscription>,
    /// Offer what the module in this process provides on the socket.
    pub server: fn(&Services, UnixListener) -> Subscription,
}

/// The one that most depend on.
pub const RIB: &str = "rib";

static CONTROL: Mutex<Option<UnixStream>> = Mutex::new(None);

/// Tell the management why, and end.
fn leave(kind: char, why: &str, code: i32) -> ! {
    if let Some(s) = &mut *lock(&CONTROL) {
        let _ = s.set_write_timeout(Some(Duration::from_secs(1)));
        let _ = s.write_all(format!("{kind}{}\n", why.replace('\n', " ")).as_bytes());
    }
    let _ = io::stdout().flush();
    // Nothing else is to run any more: other threads may be anywhere.
    sys::exit_now(code)
}

struct Child {
    ctx: Context,
    module: &'static str,
    live: Mutex<Option<Arc<dyn Instance>>>,
    ready: AtomicBool,
    stopping: AtomicBool,
    format: u32,
    limit: Duration,
    /// Not yet, or no longer.
    takes_over: AtomicBool,
    /// Offers what the module provides to others, on sockets that only one process may
    /// use at a time.
    offers: Mutex<Vec<Subscription>>,
    offer: Box<dyn Fn() -> Vec<Subscription> + Send + Sync>,
}

pub fn run(module: Box<dyn Module>, env: Env, defs: &'static [ServiceDef]) -> ! {
    let name = module.name();
    let services = Services::default();
    let ctx = Context::new(Setup {
        module: name,
        generation: 0,
        restarted: env.restarted,
        takes_over: env.takes_over,
        state_dir: env.state_dir.clone(),
        services: services.clone(),
        on_failure: Box::new(|f| {
            // The log has the details already.
            leave('F', &f.reason, FAILED)
        }),
    });
    let sockets: Vec<(&ServiceDef, UnixListener)> = defs.iter().filter(|d| d.owner == name).filter_map(|d| Some((d, env.listener(d.name)?))).collect();
    let provided = services.clone();
    // Again if a successor has failed.
    let offer = move || sockets.iter().filter_map(|(d, l)| Some((d.server)(&provided, l.try_clone().ok()?))).collect();
    let c = Arc::new(Child {
        ctx, module: name, live: Mutex::default(), ready: false.into(), stopping: false.into(), format: module.handover_format(), limit: module.handover_limit(), takes_over: env.takes_over.into(), offers: Mutex::default(), offer: Box::new(offer),
    });
    if !env.takes_over {
        c.offer(true);
    }
    let survives = module.survives_rib();
    let (tx, rib) = channel();
    let used = |d: &&ServiceDef| d.owner != name && (d.name != RIB || module.uses_rib()) && (d.users.is_empty() || d.users.contains(&name));
    for d in defs.iter().filter(used) {
        let (c, tx, services, path) = (c.clone(), tx.clone(), services.clone(), env.socket(d.name));
        let run = move || loop {
            let Ok(mut s) = monitor(&path) else {
                std::thread::sleep(RECONNECT);
                continue;
            };
            let Some(mut there) = (d.client)(&services, &path) else {
                std::thread::sleep(RECONNECT);
                continue;
            };
            if d.name == RIB {
                let _ = tx.send(());
            }
            // It says so if another process takes the place of that one at once. Then there
            // is no moment without the service.
            while s.read(&mut [0]).is_ok_and(|n| n == 1) {
                let end = Instant::now() + FOLLOWS;
                let next = loop {
                    if let Some(n) = monitor(&path).ok().and_then(|m| Some((m, (d.client)(&services, &path)?))) {
                        break Some(n);
                    }
                    if Instant::now() > end {
                        break None;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                };
                let Some(n) = next else { break };
                // The new one is there already when the old one goes.
                (s, there) = n;
            }
            drop(there);
            if d.name == RIB && !survives && !c.stopping.load(Ordering::Acquire) {
                c.restart("the RIB restarts");
            }
        };
        std::thread::Builder::new().name(format!("{}-watch", d.name)).spawn(run).expect("thread");
    }
    if module.uses_rib() && defs.iter().any(|d| d.name == RIB) {
        // Until then there is nothing that could be configured or shown.
        let c = c.clone();
        std::thread::Builder::new().name("main".into()).spawn(move || {
            let _ = rib.recv();
            c.start(module, env)
        })
    } else {
        let c = c.clone();
        std::thread::Builder::new().name("main".into()).spawn(move || c.start(module, env))
    }
    .expect("thread");
    loop {
        match run::next_signal(None) {
            Some(Signal::SIGUSR1) => logging::reopen(),
            Some(Signal::SIGTERM) => break,
            _ => {}
        }
    }
    c.stopping.store(true, Ordering::Release);
    c.stop(Stop::Shutdown);
    let _ = io::stdout().flush();
    sys::exit_now(0)
}

fn would_block(e: &io::Error) -> bool {
    matches!(e.kind(), io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut)
}

/// A connection that lasts for as long as the service.
fn monitor(path: &Path) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    s.write_all(&[0])?;
    s.read_exact(&mut [0])?;
    Ok(s)
}

impl Child {
    fn start(self: Arc<Child>, module: Box<dyn Module>, env: Env) {
        let r = self.ctx.guard(|| module.start(self.ctx.clone())).unwrap_or_else(|e| Err(format!("{PANIC}{e}")));
        match r {
            Ok(i) => *lock(&self.live) = Some(i),
            Err(e) => {
                let e = format!("it did not start: {e}");
                error!("{}: {e}", self.module);
                // The management keeps the reason.
                if let Ok(mut s) = UnixStream::connect(env.socket("mgmt")) {
                    if self.hello(&mut s).is_ok() {
                        *lock(&CONTROL) = Some(s);
                    }
                }
                leave('F', &e, FAILED)
            }
        }
        loop {
            if let Err(e) = self.serve(&env) {
                debug!("management: {e}");
            }
            *lock(&CONTROL) = None;
            std::thread::sleep(RECONNECT);
        }
    }

    /// Answer the management until it goes away.
    fn serve(self: &Arc<Child>, env: &Env) -> io::Result<()> {
        let mut s = UnixStream::connect(env.socket("mgmt"))?;
        let successor = self.takes_over.load(Ordering::Acquire);
        self.hello(&mut s)?;
        *lock(&CONTROL) = Some(s.try_clone()?);
        if successor && !self.takes_over.load(Ordering::Acquire) {
            // It has taken over just now.
            return Ok(());
        }
        while let Some((mut r, other)) = remote::next_request(&s)? {
            let c = self.clone();
            std::thread::Builder::new().name("request".into()).spawn(move || drop(c.request(&mut r, other)))?;
        }
        Ok(())
    }

    fn request(&self, s: &mut UnixStream, other: Option<UnixStream>) -> io::Result<()> {
        let (op, body) = remote::read_request(s)?;
        let live = lock(&self.live).clone();
        let Some(live) = live else { return Ok(()) };
        let mut answer = vec![];
        match op {
            Op::Configure => {
                let lines = wire::get(&body).and_then(remote::unpack).ok_or(io::ErrorKind::InvalidData)?;
                match self.ctx.guard(|| (live.configure(&lines), live.running_config())) {
                    Ok((mut r, config)) => {
                        if r.len() != lines.len() {
                            warn!("{}: {} results for {} statements", self.module, r.len(), lines.len());
                            r.resize(lines.len(), Err(CmdError::Unknown));
                        }
                        wire::put(&(r, config), &mut answer);
                    }
                    Err(e) => {
                        self.ctx.fail(format!("{PANIC}{e}"));
                        return Ok(());
                    }
                }
            }
            Op::Config => match self.ctx.guard(|| live.running_config()) {
                Ok(c) => answer = c.into_bytes(),
                Err(e) => {
                    self.ctx.fail(format!("{PANIC}{e}"));
                    return Ok(());
                }
            },
            Op::Command => {
                let line = String::from_utf8_lossy(&body);
                let r = {
                    let mut out = BufWriter::with_capacity(1 << 16, Pieces(s));
                    // A panic here does not touch the module's threads, so it goes on.
                    let r = self.ctx.guard(|| live.command(&line, &mut out));
                    out.flush()?;
                    r.unwrap_or_else(|e| Err(CmdError::Failed(format!("{}: internal error: {e}", self.module))))
                };
                answer.extend([0; 4]);
                wire::put(&r, &mut answer);
                return s.write_all(&answer);
            }
            Op::Log => {
                if let Err(e) = settings::set_log(&String::from_utf8_lossy(&body)) {
                    warn!("{e}");
                }
            }
            Op::Snmp => {
                let to = String::from_utf8_lossy(&body).into_owned();
                agentx::set(self.module, (!to.is_empty()).then_some(to), || self.ctx.guard(|| live.mib()).unwrap_or(None));
            }
            Op::Monitor => {
                let level = Level::ALL.into_iter().find(|l| body.first() == Some(&(*l as u8))).unwrap_or(Level::Debug);
                logging::feed(s, level, body.get(1) == Some(&1));
                return Ok(());
            }
            Op::Recent => wire::put(&logging::recent(), &mut answer),
            Op::Ready => {
                let all = body.first() == Some(&1);
                let _ = self.ctx.guard(|| live.loaded(all));
                self.ready.fetch_or(all, Ordering::AcqRel);
            }
            Op::Restart => self.restart("as asked"),
            Op::Export | Op::Adopt => {
                let other = other.ok_or(io::ErrorKind::InvalidData)?;
                let format = body.first_chunk().map_or(0, |b| u32::from_le_bytes(*b));
                let r = if op == Op::Export { self.hand_over(&*live, other, format, s) } else { self.take_over(&*live, other) };
                let said = s.write_all(r.as_ref().map_or_else(String::as_str, |()| ".").as_bytes());
                match r {
                    // Of no use any more. Or this is the only process by now, and has to be started
                    // again.
                    Err(e) if op == Op::Adopt => leave('F', &e, FAILED),
                    // Another management process knows this one as a successor, if at all.
                    Ok(()) if said.is_err() => self.introduce_again(),
                    _ => {}
                }
                return said;
            }
        }
        answer.push(b'.');
        s.write_all(&answer)
    }

    /// `serve` connects once more.
    fn introduce_again(&self) {
        if let Some(s) = &*lock(&CONTROL) {
            let _ = s.shutdown(std::net::Shutdown::Both);
        }
    }

    fn hello(&self, s: &mut UnixStream) -> io::Result<()> {
        Conn::hello(s, self.module, self.ready.load(Ordering::Acquire), self.takes_over.load(Ordering::Acquire), self.format)
    }

    /// Offer to other modules what this one provides, or no longer.
    fn offer(&self, on: bool) {
        let mut g = lock(&self.offers);
        g.clear();
        if on {
            *g = (self.offer)();
        }
    }

    /// A panic counts as a failure.
    fn call<R>(&self, f: impl FnOnce() -> Result<R, String>) -> Result<R, String> {
        self.ctx.guard(f).unwrap_or_else(|e| Err(format!("{PANIC}{e}")))
    }

    /// Give everything to the successor and end. Returns only if that has failed.
    fn hand_over(&self, live: &dyn Instance, to: UnixStream, format: u32, tell: &mut UnixStream) -> Result<(), String> {
        let e = |e: io::Error| if would_block(&e) { "its successor takes too long".into() } else { e.to_string() };
        let start = Instant::now();
        let end = start + self.limit;
        let give = || {
            to.set_write_timeout(Some(self.limit)).map_err(e)?;
            let mut out = Out::new(to, format).map_err(e)?;
            let asked = Instant::now();
            if let Err(why) = self.call(|| live.export(&mut out)) {
                out.give_up(&why);
                // It has not begun if it says so at once.
                let refuses = asked.elapsed() < Duration::from_millis(500) && !why.starts_with(PANIC);
                return Err(if refuses { format!("{REFUSES}{why}") } else { why });
            }
            let mut s = out.finish().map_err(e)?;
            info!("its successor has got everything after {} ms", start.elapsed().as_millis());
            // Nothing there is none of.
            let left = end.saturating_duration_since(Instant::now()).max(Duration::from_millis(1));
            match handover::answer(&mut s, left).map_err(e)? {
                Some(READY) => Ok(s),
                // It says why to the management.
                _ => Err("its successor has failed".into()),
            }
        };
        match give() {
            Ok(mut s) => {
                // Nobody can be told to stop here any more.
                self.stopping.store(true, Ordering::Release);
                let ready = Instant::now();
                self.end_in_any_case(&s, tell);
                // Others come to the successor then, which already knows them.
                wire::successor_follows();
                self.offer(false);
                let _ = self.ctx.guard(|| live.release());
                let _ = s.write_all(&[GONE]);
                info!("its successor goes on, after {} ms and {} us", (ready - start).as_millis(), ready.elapsed().as_micros());
                let _ = tell.write_all(b".");
                let _ = io::stdout().flush();
                sys::exit_now(REPLACED)
            }
            Err(why) => {
                if let Err(e) = self.ctx.guard(|| live.resume()) {
                    self.ctx.fail(format!("{PANIC}{e}"));
                }
                Err(why)
            }
        }
    }

    /// The successor has everything and waits only for the end of this one, so nothing here may
    /// hold it up for long.
    fn end_in_any_case(&self, to: &UnixStream, tell: &UnixStream) {
        let (Ok(mut to), Ok(mut tell)) = (to.try_clone(), tell.try_clone()) else { return };
        let _ = std::thread::Builder::new().name("end".into()).spawn(move || {
            std::thread::sleep(LET_GO);
            warn!("it does not let go of everything within {} s, and ends", LET_GO.as_secs());
            let _ = to.write_all(&[GONE]);
            let _ = tell.write_all(b".");
            let _ = io::stdout().flush();
            sys::exit_now(REPLACED)
        });
    }

    /// Be the successor.
    fn take_over(&self, live: &dyn Instance, from: UnixStream) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        // There may not be enough memory for both.
        let usual = run::offer_to_oom_killer(1000);
        let r = (|| {
            // The old one watches the time.
            let mut input = In::new(from).map_err(e)?;
            self.call(|| live.adopt(&mut input))?;
            let mut s = input.finish().map_err(e)?;
            s.write_all(&[READY]).map_err(e)?;
            // Without this it may have gone on at the last moment.
            if handover::answer(&mut s, RELEASE).map_err(e)? != Some(GONE) {
                return Err("the old process goes on, or has died".into());
            }
            run::offer_to_oom_killer(usual - 1000);
            self.takes_over.store(false, Ordering::Release);
            self.ctx.goes_on();
            self.call(|| {
                live.go();
                Ok(())
            })?;
            self.offer(true);
            Ok(())
        })();
        if let Err(why) = &r {
            warn!("it cannot take over: {why}");
        }
        r
    }

    fn restart(&self, why: &str) -> ! {
        if self.stopping.swap(true, Ordering::AcqRel) {
            // Another thread is about to end the process.
            loop {
                std::thread::park();
            }
        }
        self.stop(Stop::Restart);
        leave('R', why, RESTART)
    }

    fn stop(&self, why: Stop) {
        if why == Stop::Restart || run::retain() {
            self.ctx.hold_routes(HOLD);
        }
        let Some(live) = lock(&self.live).take() else { return };
        let end = Instant::now() + STOP;
        let (tx, rx) = channel();
        let c = self.ctx.clone();
        let _ = std::thread::Builder::new().name("stop".into()).spawn(move || {
            let r = c.guard(move || {
                live.stop(why);
                drop(live);
            });
            let _ = tx.send(r);
        });
        match rx.recv_timeout(STOP) {
            Ok(Ok(())) => {}
            Ok(Err(e)) => warn!("{}: panic while stopping: {e}", self.module),
            Err(_) => warn!("{} does not stop", self.module),
        }
        while !self.ctx.threads().is_empty() && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(2));
        }
    }
}
