use crate::{RibService, Services};
use rib_api::{EventSink, Proto, RibClient, RibClosed};
use std::cell::{Cell, RefCell};
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, Once, PoisonError, Weak};
use std::thread::JoinHandle;
use std::time::Duration;

/// Why a module no longer works.
#[derive(Clone, Debug)]
pub struct Failure {
    pub module: &'static str,
    /// Tells a failure of this instance from one of its predecessor.
    pub generation: u64,
    pub reason: String,
}

/// For the host and for tests.
pub struct Setup {
    pub module: &'static str,
    pub generation: u64,
    pub restarted: bool,
    /// See [`Context::takes_over`].
    pub takes_over: bool,
    pub state_dir: PathBuf,
    pub services: Services,
    /// Called at most once, on the failing thread.
    pub on_failure: Box<dyn Fn(Failure) + Send + Sync>,
}

struct Shared {
    s: Setup,
    takes_over: AtomicBool,
    failed: AtomicBool,
    threads: Mutex<Vec<JoinHandle<()>>>,
    ribs: Mutex<Vec<Weak<dyn RibClient>>>,
}

/// What the host gives a module. Cheap to clone.
#[derive(Clone)]
pub struct Context(Arc<Shared>);

thread_local! {
    static CURRENT: RefCell<Option<Context>> = const { RefCell::new(None) };
    /// The host catches and handles panics here itself.
    static GUARDED: Cell<bool> = const { Cell::new(false) };
}

static PROCESS: std::sync::OnceLock<&'static str> = std::sync::OnceLock::new();

/// For the host: the name for messages of threads that belong to no module.
pub fn set_process_name(n: &'static str) {
    let _ = PROCESS.set(n);
}

static DRY_RUN: AtomicBool = AtomicBool::new(false);

/// For the host: this process only finds out what a configuration would do.
pub fn set_dry_run() {
    DRY_RUN.store(true, Ordering::Release);
}

/// If so, modules are in a network of their own, but not with files of their own: they must
/// neither write any, except in the state directory, nor connect to sockets that are files.
pub fn is_dry_run() -> bool {
    DRY_RUN.load(Ordering::Acquire)
}

static RETAIN: AtomicBool = AtomicBool::new(false);

/// For the host: see [`retains`].
pub fn set_retain(on: bool) {
    RETAIN.store(on, Ordering::Release);
}

/// The kernel goes on with what it has when the whole program ends (`frr -r`).
pub fn retains() -> bool {
    RETAIN.load(Ordering::Acquire)
}

static GRACEFUL: AtomicBool = AtomicBool::new(false);

/// For the host: what a previous run has left in the kernel stays until the protocols are
/// complete again (`frr -g`).
pub fn set_graceful(on: bool) {
    GRACEFUL.store(on, Ordering::Release);
}

/// Packets are forwarded while the whole program restarts and until it is complete again.
pub fn survives() -> bool {
    retains() && GRACEFUL.load(Ordering::Acquire)
}

pub(crate) fn current_name() -> &'static str {
    CURRENT.try_with(|c| c.try_borrow().ok().and_then(|c| c.as_ref().map(|c| c.0.s.module))).ok().flatten().or(PROCESS.get().copied()).unwrap_or("frr")
}

/// Restores the previous state of the thread.
struct Entered {
    old: Option<Context>,
    guarded: bool,
}
impl Drop for Entered {
    fn drop(&mut self) {
        CURRENT.with(|c| c.replace(self.old.take()));
        GUARDED.set(self.guarded);
    }
}

impl Context {
    pub fn new(s: Setup) -> Context {
        static HOOK: Once = Once::new();
        HOOK.call_once(|| {
            std::panic::set_hook(Box::new(|p| {
                let msg = p.payload_as_str().unwrap_or("panic");
                let at = p.location().map(|l| format!(" at {}:{}", l.file(), l.line())).unwrap_or_default();
                let reason = format!("{msg}{at}");
                crate::error!("panic in thread '{}': {reason}\n{}", std::thread::current().name().unwrap_or("?"), std::backtrace::Backtrace::capture());
                if !GUARDED.get() {
                    // Cloned so that a panic of the callback cannot find the cell borrowed.
                    let c = CURRENT.try_with(|c| c.try_borrow().ok().and_then(|c| c.clone())).ok().flatten();
                    if let Some(c) = c {
                        c.fail(reason);
                    }
                }
            }));
        });
        Context(Arc::new(Shared { takes_over: s.takes_over.into(), s, failed: AtomicBool::new(false), threads: Mutex::default(), ribs: Mutex::default() }))
    }

    /// For unit tests: nothing around the module.
    pub fn for_test(module: &'static str) -> Context {
        Context::new(Setup {
            module,
            generation: 0,
            restarted: false,
            takes_over: false,
            state_dir: std::env::temp_dir(),
            services: Services::default(),
            on_failure: Box::new(|_| {}),
        })
    }

    pub fn module(&self) -> &'static str {
        self.0.s.module
    }
    pub fn generation(&self) -> u64 {
        self.0.s.generation
    }
    /// The previous instance crashed or was restarted by command: neighbours and
    /// the kernel may still have its state.
    pub fn restarted(&self) -> bool {
        self.0.s.restarted
    }
    /// Another process of this module works at this moment, and this one is to take its place:
    /// [`crate::handover`]. Until [`Instance::go`](crate::Instance::go) it must not open
    /// sockets of its protocol, send anything, or write files that the other one uses. From
    /// then on this is false, so that what begins later does not wait as well.
    pub fn takes_over(&self) -> bool {
        self.0.takes_over.load(Ordering::Acquire)
    }
    /// For the host, right before [`Instance::go`](crate::Instance::go): the other one is gone.
    pub fn goes_on(&self) {
        self.0.takes_over.store(false, Ordering::Release);
    }
    /// Packets have been forwarded all the time while this module was away: it restarts
    /// alone, or the RIB keeps the routes of the previous run ([`survives`]).
    pub fn kept_forwarding(&self) -> bool {
        self.restarted() || self.0.s.takes_over || survives()
    }
    /// For the few things that must survive a restart, such as authentication
    /// sequence numbers. Exists.
    pub fn state_dir(&self) -> &std::path::Path {
        &self.0.s.state_dir
    }
    pub fn services(&self) -> &Services {
        &self.0.s.services
    }

    /// Connect to the RIB. See [`EventSink`] for what the sink must not do.
    /// If the RIB restarts, so do the modules, except if [`Module::survives_rib`].
    /// Dropping the last clone withdraws the routes.
    pub fn connect_rib(&self, proto: Proto, sink: EventSink) -> Result<Arc<dyn RibClient>, RibClosed> {
        let c: Arc<dyn RibClient> = Arc::from(self.services().get::<dyn RibService>().ok_or(RibClosed)?.connect(proto, sink)?);
        let mut r = self.0.ribs.lock().unwrap_or_else(PoisonError::into_inner);
        r.retain(|c| c.strong_count() > 0);
        r.push(Arc::downgrade(&c));
        Ok(c)
    }

    /// For the host, before a restart. See [`RibClient::hold_routes`].
    pub fn hold_routes(&self, time: Duration) {
        let r: Vec<_> = self.0.ribs.lock().unwrap_or_else(PoisonError::into_inner).iter().filter_map(Weak::upgrade).collect();
        for c in r {
            let _ = c.hold_routes(time);
        }
    }

    /// Start a thread of this module. A panic in it restarts the module.
    /// Names are at most 15 characters; start them with the module's name.
    pub fn spawn(&self, name: &str, f: impl FnOnce() + Send + 'static) -> io::Result<()> {
        let c = self.clone();
        let h = std::thread::Builder::new().name(name.into()).spawn(move || {
            c.enter();
            f();
        })?;
        let mut t = self.0.threads.lock().unwrap_or_else(PoisonError::into_inner);
        t.retain(|h| !h.is_finished());
        t.push(h);
        Ok(())
    }

    /// Mark the calling thread as belonging to this module, for threads that
    /// something else has started:
    /// `runtime.on_thread_start(move || ctx.enter())`.
    pub fn enter(&self) {
        CURRENT.with(|c| c.replace(Some(self.clone())));
    }

    /// Give up: something is wrong that only a restart can repair.
    pub fn fail(&self, reason: impl Into<String>) {
        if !self.0.failed.swap(true, Ordering::AcqRel) {
            let s = &self.0.s;
            (s.on_failure)(Failure { module: s.module, generation: s.generation, reason: reason.into() });
        }
    }

    pub fn has_failed(&self) -> bool {
        self.0.failed.load(Ordering::Acquire)
    }

    /// For the host: call into the module. A panic is returned, not reported.
    pub fn guard<R>(&self, f: impl FnOnce() -> R) -> Result<R, String> {
        let _e = Entered { old: CURRENT.with(|c| c.replace(Some(self.clone()))), guarded: GUARDED.replace(true) };
        std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).map_err(|p| {
            let s = p.downcast_ref::<String>().map(String::as_str).or(p.downcast_ref::<&str>().copied());
            s.unwrap_or("panic").to_string()
        })
    }

    /// For the host: names of the module's threads that still run.
    pub fn threads(&self) -> Vec<String> {
        let mut t = self.0.threads.lock().unwrap_or_else(PoisonError::into_inner);
        t.retain(|h| !h.is_finished());
        t.iter().map(|h| h.thread().name().unwrap_or("?").to_string()).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;

    fn ctx() -> (Context, std::sync::mpsc::Receiver<Failure>) {
        let (tx, rx) = channel();
        let tx = Mutex::new(tx);
        let c = Context::new(Setup {
            module: "test",
            generation: 7,
            restarted: false,
            takes_over: false,
            state_dir: "/".into(),
            services: Services::default(),
            on_failure: Box::new(move |f| tx.lock().unwrap().send(f).unwrap()),
        });
        (c, rx)
    }

    #[test]
    fn panic_in_thread_is_reported_once() {
        let (c, rx) = ctx();
        for _ in 0..2 {
            c.spawn("test-x", || panic!("oh {}", "no")).unwrap();
        }
        let f = rx.recv().unwrap();
        assert!(f.reason.starts_with("oh no at ") && f.generation == 7 && f.module == "test");
        while !c.threads().is_empty() {
            std::thread::yield_now();
        }
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn panic_in_foreign_thread() {
        let (c, rx) = ctx();
        let d = c.clone();
        let _ = std::thread::spawn(move || {
            d.enter();
            // As tokio does it.
            let _ = std::panic::catch_unwind(|| panic!("task"));
        })
        .join();
        assert!(rx.recv().unwrap().reason.starts_with("task"));
    }

    #[test]
    fn guarded_call() {
        let (c, rx) = ctx();
        assert_eq!(c.guard(|| 1), Ok(1));
        assert_eq!(c.guard(|| -> u32 { panic!("x") }), Err("x".into()));
        assert!(rx.try_recv().is_err() && !c.has_failed());
        assert_eq!(current_name(), "frr");
    }
}
