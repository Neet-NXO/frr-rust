//! A RIB for the tests in the place of the real one: with ZEBRA_TEST_HANDOVER another one takes
//! over its work again and again, whenever a test configures or waits for something. Nobody
//! may notice: neither the test, nor its clients, nor the kernel.

// Some of it is only for the tests in `src`.
#[allow(dead_code)]
mod value;

use bfd_api::Bfd;
use rib_api::*;
use std::cell::{Cell, RefCell};
use std::fs::File;
use std::os::unix::net::UnixListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};
use std::time::Duration;
use value::Written;
use zebra::nl::{self, NlSock};
use zebra::server::{CmdError, Reply};
use zebra::Options;

pub fn handing_over() -> bool {
    std::env::var_os("ZEBRA_TEST_HANDOVER").is_some()
}

/// Clients are in another process, or could be.
pub fn remote_clients() -> bool {
    handing_over() || std::env::var_os("ZEBRA_TEST_IPC").is_some()
}

struct Router {
    opt: Options,
    /// Where it has been started.
    ns: File,
    now: Mutex<Now>,
    /// Without it nothing can be handed over yet.
    loaded: AtomicBool,
    count: AtomicUsize,
}

struct Now {
    zebra: Option<zebra::Zebra>,
    h: zebra::Handle,
    filters: Option<filter::Filters>,
    bfd: Option<Arc<dyn Bfd>>,
    fronts: Vec<Front>,
}

struct Front {
    path: PathBuf,
    listener: UnixListener,
    server: Option<ipc::Server>,
}

/// Like [`zebra::Zebra`].
pub struct Zebra(Arc<Router>);

/// Like [`zebra::Handle`], but it reaches whoever does the work now.
#[derive(Clone)]
pub struct Handle(Arc<Router>);

thread_local! {
    /// Those that the test of this thread deals with.
    static ROUTERS: RefCell<Vec<Weak<Router>>> = const { RefCell::new(vec![]) };
    static STAY: Cell<bool> = const { Cell::new(false) };
}

/// No more of that in this test until further notice.
pub fn stay(on: bool) {
    STAY.set(on);
}

/// Replace all of them, if there is to be any of that.
pub fn replace_all() {
    if handing_over() && !STAY.get() {
        let all: Vec<_> = ROUTERS.with_borrow(|r| r.iter().filter_map(Weak::upgrade).collect());
        all.iter().for_each(|r| r.replace_now());
    }
}

/// Do something in the network namespace of `ns`.
fn within<T: Send>(ns: &File, f: impl FnOnce() -> T + Send) -> T {
    std::thread::scope(|s| s.spawn(|| {
        nix::sched::setns(ns, nix::sched::CloneFlags::CLONE_NEWNET).unwrap();
        f()
    }).join()).unwrap_or_else(|e| std::panic::resume_unwind(e))
}

impl Zebra {
    pub fn start(opt: Options) -> std::io::Result<Zebra> {
        let zebra = zebra::Zebra::start(opt.clone())?;
        let r = Arc::new(Router {
            ns: File::open("/proc/thread-self/ns/net")?,
            loaded: (!opt.wait).into(),
            opt,
            now: Mutex::new(Now { h: zebra.handle(), zebra: Some(zebra), filters: None, bfd: None, fronts: vec![] }),
            count: AtomicUsize::new(0),
        });
        r.known();
        Ok(Zebra(r))
    }
    pub fn handle(&self) -> Handle {
        self.0.known();
        Handle(self.0.clone())
    }
}

impl Drop for Zebra {
    fn drop(&mut self) {
        let z = self.0.now().zebra.take();
        drop(z);
    }
}

impl Handle {
    pub fn run(&self, line: &str) -> Result<String, String> {
        self.0.now().h.run(line)
    }
    pub fn command(&self, line: &str) -> Reply {
        self.0.now().h.command(line)
    }
    pub fn configure(&self, lines: Vec<String>) -> Vec<Result<String, CmdError>> {
        self.0.now().h.configure(lines)
    }
    pub fn configure_with(&self, f: Option<filter::Filters>, lines: Vec<String>) -> Vec<Result<String, CmdError>> {
        let mut n = self.0.now();
        n.filters = f.clone().or(n.filters.take());
        n.h.configure_with(f, lines)
    }
    pub fn set_filters(&self, f: filter::Filters) {
        let mut n = self.0.now();
        n.filters = Some(f.clone());
        n.h.set_filters(f);
    }
    pub fn set_bfd(&self, b: Option<Arc<dyn Bfd>>) {
        let mut n = self.0.now();
        n.bfd = b.clone();
        n.h.set_bfd(b);
    }
    pub fn loaded(&self, all: bool) {
        let h = self.0.now().h.clone();
        h.loaded(all);
        self.0.loaded.store(true, Ordering::Relaxed);
    }

    /// In this process.
    pub fn connect(&self, proto: Proto, sink: EventSink) -> Result<Box<dyn RibClient>, RibClosed> {
        self.0.now().h.connect(proto, sink)
    }
    /// A socket for clients, until the end of the RIB.
    pub fn serve(&self) -> PathBuf {
        static NEXT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!("rib-{}-{}.sock", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed)));
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).unwrap();
        let mut n = self.0.now();
        let server = Some(serve(&listener, &n.h));
        n.fronts.push(Front { path: path.clone(), listener, server });
        path
    }
    /// The one socket that all share, as in reality: it puts a client that comes back after its
    /// predecessor.
    pub fn socket(&self) -> PathBuf {
        let first = self.0.now().fronts.first().map(|f| f.path.clone());
        first.unwrap_or_else(|| self.serve())
    }
    /// Clients cannot come any more, and those that there are lose their connection.
    pub fn close(&self) {
        let f = std::mem::take(&mut self.0.now().fronts);
        drop(f);
    }

    /// Let another process do the work from now on.
    pub fn replace(&self) -> Result<(), String> {
        self.0.replace().map(drop)
    }
    /// For `src/server/handover.json`.
    pub fn record(&self) {
        let n = self.0.now();
        let (all, r) = Written::new(|out| n.h.export(out));
        r.unwrap();
        n.h.resume();
        print!("\n{}", all.to_text());
    }
}

fn serve(l: &UnixListener, h: &zebra::Handle) -> ipc::Server {
    ipc::serve(l.try_clone().unwrap(), Arc::new(h.clone()), Arc::new(|| {})).unwrap()
}

/// Everything that is written into the kernel, whoever does it.
pub struct Changes(NlSock);

impl Changes {
    pub fn new(ns: &File) -> Changes {
        let groups = [
            nl::RTNLGRP_LINK, nl::RTNLGRP_IPV4_IFADDR, nl::RTNLGRP_IPV6_IFADDR, nl::RTNLGRP_IPV4_ROUTE, nl::RTNLGRP_IPV6_ROUTE,
            nl::RTNLGRP_NEXTHOP, nl::RTNLGRP_NEIGH, nl::RTNLGRP_IPV4_RULE, nl::RTNLGRP_IPV6_RULE,
            // RTNLGRP_MPLS_ROUTE
            27,
        ];
        Changes(within(ns, || NlSock::open(&groups, 4 << 20)).unwrap())
    }
    /// Their numbers, see `rtnetlink`.
    pub fn all(&mut self) -> Vec<u16> {
        let mut v = vec![];
        loop {
            match self.0.recv(false) {
                Ok(Some(b)) => v.extend(nl::Msgs(b).map(|m| m.ty)),
                Ok(None) => return v,
                // There were more than it has room for. It still has those from before that.
                Err(e) => assert_eq!(e.raw_os_error(), Some(libc::ENOBUFS), "{e}"),
            }
        }
    }
}

fn is_neighbor(t: u16) -> bool {
    matches!(t, libc::RTM_NEWNEIGH | libc::RTM_DELNEIGH | libc::RTM_GETNEIGH)
}

impl Router {
    fn now(&self) -> MutexGuard<'_, Now> {
        self.now.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn known(self: &Arc<Self>) {
        ROUTERS.with_borrow_mut(|all| if !all.iter().any(|r| std::ptr::eq(r.as_ptr(), &**self)) {
            all.push(Arc::downgrade(self));
        });
    }

    fn replace_now(&self) {
        // Until points of time are large numbers, see `value`.
        while std::fs::read_to_string("/proc/uptime").unwrap().split('.').next().unwrap().len() < 2 {
            std::thread::sleep(Duration::from_secs(1));
        }
        if !self.loaded.load(Ordering::Relaxed) || self.now().zebra.is_none() {
            return;
        }
        let mut last = String::new();
        for _ in 0..20 {
            match self.replace() {
                Ok(None) => return,
                // It cannot be told apart from what we do. Later it is quiet.
                Ok(Some(d)) => last = d,
                Err(e) if e.contains("not reached the kernel yet") => last = e,
                // A restart has to come to its end first.
                Err(e) => return assert!(e.contains("a process before"), "{e}"),
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!("something changes all the time: {last}");
    }

    fn successor(&self, n: &Now) -> zebra::Zebra {
        let z = within(&self.ns, || zebra::Zebra::start(Options { wait: true, successor: true, ..self.opt.clone() })).unwrap();
        let h = z.handle();
        if n.bfd.is_some() {
            h.set_bfd(n.bfd.clone());
        }
        let text = n.h.run("show running-config").unwrap();
        let mut s = zebra::config::Sections::default();
        let lines: Vec<String> = text.lines().filter_map(|l| s.command(l)).collect();
        for (l, r) in lines.iter().zip(h.configure_with(n.filters.clone(), lines.clone())) {
            assert_eq!(r, Ok(String::new()), "{l}");
        }
        h.loaded(true);
        z
    }

    /// Returns what has changed at the same time, if the network has, or by the time.
    fn replace(&self) -> Result<Option<String>, String> {
        let mut changes = Changes::new(&self.ns);
        let mut n = self.now();
        let i = self.count.fetch_add(1, Ordering::Relaxed);
        let mut new = self.successor(&n);
        let (all, r) = Written::new(|out| n.h.export(out));
        if let Err(e) = r {
            n.h.resume();
            return Err(e);
        }
        if i.is_multiple_of(3) {
            // Now and then the first successor fails.
            let e = new.handle().adopt(&mut all.read(true)).unwrap_err();
            assert!(e.contains("something new"), "{e}");
            drop(new);
            n.h.resume();
            drop(n);
            std::thread::sleep(Duration::from_millis(i as u64 % 5));
            n = self.now();
            new = self.successor(&n);
            let (all, r) = Written::new(|out| n.h.export(out));
            r.inspect_err(|_| n.h.resume())?;
            return Ok(self.finish(n, new, all, &mut changes));
        }
        Ok(self.finish(n, new, all, &mut changes))
    }

    fn finish(&self, mut n: MutexGuard<Now>, new: zebra::Zebra, all: Written, changes: &mut Changes) -> Option<String> {
        // The old one has written the rest until now.
        let before = changes.all();
        let mut input = all.read(false);
        let h = new.handle();
        h.adopt(&mut input).unwrap_or_else(|e| panic!("{e}"));
        assert!(input.is_empty().unwrap());
        n.h.release();
        n.fronts.iter_mut().for_each(|f| f.server = None);
        n.h = h;
        n.zebra = Some(new);
        n.h.go();
        // Before any client can say something, it hands over the same.
        let (again, r) = Written::new(|out| n.h.export(out));
        if let Err(e) = r {
            assert!(e.contains("clients in its own process"), "{e}");
        }
        let (c, due) = (changes.all(), all.was_due());
        n.h.resume();
        let h = n.h.clone();
        n.fronts.iter_mut().for_each(|f| f.server = Some(serve(&f.listener, &h)));
        drop(n);
        let d = all.differences(&again);
        if d.is_empty() && c.iter().all(|t| is_neighbor(*t)) || all.is_busy() {
            return None;
        }
        let text = format!("messages {c:?}, differences {d:#?}");
        // Of links and addresses, or neighbours.
        assert!(due || before.iter().chain(&c).any(|t| (libc::RTM_NEWLINK..libc::RTM_NEWROUTE).contains(t) || is_neighbor(*t)), "{text}");
        Some(text)
    }
}
