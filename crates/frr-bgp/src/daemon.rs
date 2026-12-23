//! BGP as a component of a larger process.
//!
//! [`Bgp::start`] runs BGP on threads of its own; everything stops when the
//! handle is stopped or dropped. Several can run side by side.

use crate::engine::{Engine, Event, Services};
use crate::session;
use crossbeam_channel::Sender;
use std::sync::Arc;
use std::time::Duration;

type RibConnect = Box<dyn FnOnce(rib_api::EventSink) -> Arc<dyn rib_api::RibClient> + Send>;

#[derive(Default)]
pub struct Options {
    /// Configuration in FRR syntax.
    pub config: String,
    /// Attach to the RIB. Without it, all next hops count as reachable and no
    /// routes are installed.
    pub rib: Option<RibConnect>,
    pub bfd: Option<Arc<dyn bfd_api::Bfd>>,
    pub sessions: session::Options,
    /// Threads for the sessions; 0 = one per CPU, at most 8.
    pub workers: usize,
}

pub struct Bgp {
    tx: Sender<Event>,
    engine: Option<std::thread::JoinHandle<()>>,
}

impl Bgp {
    /// Start BGP. Returns it with the configuration lines that were ignored
    /// because they are not supported.
    pub fn start(o: Options) -> Result<(Bgp, Vec<String>), String> {
        let (rib, bfd) = (o.rib, o.bfd);
        let alone = rib.is_none();
        let (mut engine, h) = Engine::with(|tx| -> Services {
            let (a, b) = (tx.clone(), tx.clone());
            let rib = rib.map(|f| {
                f(Box::new(move |e| {
                    let _ = a.send(Event::Rib(e));
                }))
            });
            let bfd = bfd.and_then(|f| {
                f.connect("bgp", Box::new(move |e| {
                    let _ = b.send(Event::Bfd(e));
                }))
                .ok()
            });
            (rib, bfd)
        });
        if alone {
            // Addresses decide about next hops on shared networks.
            for i in local_interfaces() {
                engine.handle(Event::Rib(rib_api::RibEvent::Interface(i)));
            }
        }
        let warn = engine.configure(&o.config)?;
        let n = if o.workers > 0 { o.workers } else { std::thread::available_parallelism().map_or(2, |n| n.get()).min(8) };
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(n)
            .thread_name("bgp-io")
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let sessions = rt.spawn(session::supervise(h.ctl, h.tx.clone(), o.sessions));
        let tx = h.tx;
        let engine = std::thread::Builder::new()
            .name("bgp".into())
            .spawn(move || {
                engine.run();
                let _ = rt.block_on(sessions);
                rt.shutdown_timeout(Duration::from_millis(200));
            })
            .map_err(|e| e.to_string())?;
        Ok((Bgp { tx, engine: Some(engine) }, warn))
    }

    /// Execute an operational command, for example `show bgp summary json`.
    pub fn command(&self, line: &str) -> Result<String, String> {
        self.commander()(line)
    }

    /// Like [`Bgp::command`], but can be handed to other threads.
    pub fn commander(&self) -> impl Fn(&str) -> Result<String, String> + Clone + Send + Sync + 'static {
        let tx = self.tx.clone();
        move |line| {
            let (reply, rx) = crossbeam_channel::bounded(1);
            tx.send(Event::Command { line: line.into(), reply }).map_err(|_| "BGP is not running")?;
            rx.recv().map_err(|_| "BGP is not running".into())
        }
    }

    /// Apply configuration lines, `no` forms included. On error nothing
    /// changes. Returns the lines that are not supported.
    pub fn configure(&self, text: &str) -> Result<Vec<String>, String> {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.tx.send(Event::Configure { text: text.into(), reply }).map_err(|_| "BGP is not running")?;
        rx.recv().map_err(|_| "BGP is not running")?
    }

    /// Ask BGP to stop without waiting; safe to call from a signal handler thread.
    pub fn stopper(&self) -> impl Fn() + Send + 'static {
        let tx = self.tx.clone();
        move || {
            let _ = tx.send(Event::Stop);
        }
    }

    /// Wait until BGP has stopped by itself or through a [`Bgp::stopper`].
    /// An error means that it crashed.
    pub fn wait(mut self) -> Result<(), String> {
        self.engine.take().map_or(Ok(()), |t| t.join().map_err(|_| "BGP stopped unexpectedly".into()))
    }

    /// Close all sessions and wait for the end.
    pub fn stop(self) -> Result<(), String> {
        self.stopper()();
        self.wait()
    }
}

/// Interfaces and addresses as they are now, for running without a RIB.
fn local_interfaces() -> Vec<rib_api::InterfaceInfo> {
    let mut out: std::collections::BTreeMap<u32, rib_api::InterfaceInfo> = Default::default();
    for (name, addr, len) in session::interface_addrs() {
        let Ok(c) = std::ffi::CString::new(name.clone()) else { continue };
        // SAFETY: a valid C string.
        let ifindex = unsafe { libc::if_nametoindex(c.as_ptr()) };
        let i = out.entry(ifindex).or_insert_with(|| rib_api::InterfaceInfo {
            ifindex,
            loopback: name == "lo",
            name,
            vrf: rib_api::VrfId::DEFAULT,
            mtu: 1500,
            mac: vec![],
            kind: String::new(),
            parent: 0,
            speed: None,
            broadcast: true,
            pointopoint: false,
            multicast: true,
            admin_up: true,
            oper_up: true,
            addrs: vec![],
        });
        i.addrs.push(rib_api::InterfaceAddr { addr, len, peer: None });
    }
    out.into_values().collect()
}

impl Drop for Bgp {
    fn drop(&mut self) {
        if let Some(t) = self.engine.take() {
            let _ = self.tx.send(Event::Stop);
            let _ = t.join();
        }
    }
}
