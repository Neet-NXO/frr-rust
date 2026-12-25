//! A process that runs one module.

use sys::signal::Kind as Signal;
use crate::{agentx, core};
use crate::guard::{Env, FAILED, RESTART};
use crate::host::{lock, HOLD};
use crate::{logging, monitor};
use module_api::log::Level;
use crate::remote::{self, Conn, Op, Pieces};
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
const RECONNECT: Duration = Duration::from_millis(200);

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
}

pub fn run(module: Box<dyn Module>, env: Env, defs: &'static [ServiceDef]) -> ! {
    let name = module.name();
    let services = Services::default();
    let ctx = Context::new(Setup {
        module: name,
        generation: 0,
        restarted: env.restarted,
        state_dir: env.state_dir.clone(),
        services: services.clone(),
        on_failure: Box::new(|f| {
            // The log has the details already.
            leave('F', &f.reason, FAILED)
        }),
    });
    let mut keep = vec![];
    for d in defs {
        if d.owner == name {
            if let Some(l) = env.listener(d.name) {
                keep.push((d.server)(&services, l));
            }
        }
    }
    let c = Arc::new(Child { ctx, module: name, live: Mutex::default(), ready: false.into(), stopping: false.into() });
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
            let Some(there) = (d.client)(&services, &path) else {
                std::thread::sleep(RECONNECT);
                continue;
            };
            if d.name == RIB {
                let _ = tx.send(());
            }
            let _ = s.read(&mut [0]);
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
            c.start(module, env, keep)
        })
    } else {
        let c = c.clone();
        std::thread::Builder::new().name("main".into()).spawn(move || c.start(module, env, keep))
    }
    .expect("thread");
    loop {
        match crate::guard::next_signal(None) {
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

/// A connection that lasts for as long as the service.
fn monitor(path: &Path) -> io::Result<UnixStream> {
    let mut s = UnixStream::connect(path)?;
    s.write_all(&[0])?;
    s.read_exact(&mut [0])?;
    Ok(s)
}

impl Child {
    fn start(self: Arc<Child>, module: Box<dyn Module>, env: Env, keep: Vec<Subscription>) {
        let r = self.ctx.guard(|| module.start(self.ctx.clone())).unwrap_or_else(|e| Err(format!("panic: {e}")));
        match r {
            Ok(i) => *lock(&self.live) = Some(i),
            Err(e) => {
                let e = format!("it did not start: {e}");
                error!("{}: {e}", self.module);
                // The management keeps the reason.
                if let Ok(mut s) = UnixStream::connect(env.socket("mgmt")) {
                    if Conn::hello(&mut s, self.module, false).is_ok() {
                        *lock(&CONTROL) = Some(s);
                    }
                }
                leave('F', &e, FAILED)
            }
        }
        let _keep = keep;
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
        Conn::hello(&mut s, self.module, self.ready.load(Ordering::Acquire))?;
        *lock(&CONTROL) = Some(s.try_clone()?);
        while let Some(mut r) = remote::recv_fd(&s)? {
            let c = self.clone();
            std::thread::Builder::new().name("request".into()).spawn(move || drop(c.request(&mut r)))?;
        }
        Ok(())
    }

    fn request(&self, s: &mut UnixStream) -> io::Result<()> {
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
                        self.ctx.fail(format!("panic: {e}"));
                        return Ok(());
                    }
                }
            }
            Op::Config => match self.ctx.guard(|| live.running_config()) {
                Ok(c) => answer = c.into_bytes(),
                Err(e) => {
                    self.ctx.fail(format!("panic: {e}"));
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
                if let Err(e) = core::set_log(&String::from_utf8_lossy(&body)) {
                    warn!("{e}");
                }
            }
            Op::Snmp => {
                let to = String::from_utf8_lossy(&body).into_owned();
                agentx::set(self.module, (!to.is_empty()).then_some(to), || self.ctx.guard(|| live.mib()).unwrap_or(None));
            }
            Op::Monitor => {
                let level = Level::ALL.into_iter().find(|l| body.first() == Some(&(*l as u8))).unwrap_or(Level::Debug);
                monitor::feed(s, level, body.get(1) == Some(&1));
                return Ok(());
            }
            Op::Recent => wire::put(&logging::recent(), &mut answer),
            Op::Ready => {
                let all = body.first() == Some(&1);
                let _ = self.ctx.guard(|| live.loaded(all));
                self.ready.fetch_or(all, Ordering::AcqRel);
            }
            Op::Restart => self.restart("as asked"),
        }
        answer.push(b'.');
        s.write_all(&answer)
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
        if why == Stop::Restart || crate::guard::retain() {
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
