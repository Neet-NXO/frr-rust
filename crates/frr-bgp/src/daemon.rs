//! BGP as a component of a larger process.
//!
//! [`Bgp::start`] runs BGP on threads of its own; everything stops when the
//! handle is stopped or dropped. Several can run side by side.

use crate::config::Config;
use crate::engine::{spawner, Engine, Event, Services, Spawn};
use crate::session;
use crate::config::Tree;
use crossbeam_channel::{Receiver, Sender};
use module_api::handover::{In, Out};
use rib_api::{EventSink, RibClient, RibClosed};
use std::io::Write;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::Arc;
use std::time::Duration;

type RibConnect = Box<dyn FnOnce(EventSink) -> Result<Arc<dyn RibClient>, RibClosed> + Send>;

pub struct Options {
    /// Configuration in FRR syntax.
    pub config: String,
    /// Attach to the RIB. Without it, all next hops count as reachable and no
    /// routes are installed.
    pub rib: Option<RibConnect>,
    pub bfd: Option<Arc<dyn bfd_api::Bfd>>,
    /// The databases of link state protocols, for BGP-LS.
    pub ted: Option<crate::engine::ls::TedSource>,
    /// What a RIB would tell, if there is none.
    pub events: Vec<rib_api::RibEvent>,
    pub sessions: session::Options,
    /// Threads for the sessions; 0 = one per CPU, at most 8.
    pub workers: usize,
    /// How to start threads.
    pub spawn: Spawn,
    /// No route goes to the RIB or to a neighbour before the Flowspec rules are complete.
    pub wait_for_rules: bool,
    /// Packets were forwarded all the time since an earlier process of BGP.
    pub kept_forwarding: bool,
    /// Do nothing but wait for [`Bgp::adopt`] and [`Bgp::go`].
    pub takes_over: bool,
    /// Called on each thread of the session runtime.
    pub on_thread_start: Arc<dyn Fn() + Send + Sync>,
}

impl Default for Options {
    fn default() -> Self {
        Options {
            config: String::new(),
            rib: None,
            bfd: None,
            ted: None,
            events: vec![],
            sessions: Default::default(),
            workers: 0,
            spawn: spawner(),
            wait_for_rules: false,
            kept_forwarding: false,
            takes_over: false,
            on_thread_start: Arc::new(|| {}),
        }
    }
}

fn connect_bfd(b: Arc<dyn bfd_api::Bfd>, tx: Sender<Event>) -> Option<Box<dyn bfd_api::BfdClient>> {
    b.connect("bgp", Box::new(move |e| {
        let _ = tx.send(Event::Bfd(e));
    }))
    .ok()
}

/// Passes the events of one connection to the RIB on. When there is another
/// one, what still comes from this one is of no interest.
fn sink(run: &Arc<AtomicU32>, tx: Sender<Event>) -> EventSink {
    let mine = run.fetch_add(1, Ordering::AcqRel) + 1;
    let run = run.clone();
    Box::new(move |e| {
        if run.load(Ordering::Acquire) == mine {
            let _ = tx.send(Event::Rib(e));
        }
    })
}

pub struct Bgp {
    tx: Sender<Event>,
    /// Number of the current connection to the RIB.
    run: Arc<AtomicU32>,
    /// Gets a message when everything has ended; closed if BGP crashed.
    done: Receiver<()>,
}

impl Bgp {
    /// Start BGP. Returns it with the configuration lines that were ignored
    /// because they are not supported.
    pub fn start(o: Options) -> Result<(Bgp, Vec<String>), String> {
        let (rib, bfd) = (o.rib, o.bfd);
        let mut gone = None;
        let alone = rib.is_none();
        let run_number = Arc::new(AtomicU32::new(0));
        let (mut engine, h) = Engine::with(&o.spawn, |tx| -> Services {
            let rib = rib.map(|f| f(sink(&run_number, tx.clone())));
            let rib = rib.and_then(|r| r.map_err(|e| gone = Some(e)).ok());
            (rib, bfd.and_then(|b| connect_bfd(b, tx.clone())))
        });
        if let Some(e) = gone {
            return Err(e.to_string());
        }
        if o.takes_over {
            engine.tree = Tree::parse(&o.config)?;
            engine.listen_to_rib();
        } else if alone {
            // Addresses decide about next hops on shared networks.
            for i in local_interfaces() {
                engine.handle(Event::Rib(rib_api::RibEvent::Interface(i)));
            }
        }
        if let Some(t) = o.ted {
            engine.ls.set_source(t, h.tx.clone());
        }
        engine.wait_for_rules(o.wait_for_rules);
        engine.kept_forwarding = o.kept_forwarding;
        let warn = if o.takes_over { vec![] } else { engine.configure(&o.config)? };
        for e in o.events {
            engine.handle(Event::Rib(e));
        }
        let n = if o.workers > 0 { o.workers } else { std::thread::available_parallelism().map_or(2, |n| n.get()).min(8) };
        let enter = o.on_thread_start;
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(n)
            .thread_name("bgp-io")
            .on_thread_start(move || enter())
            .enable_all()
            .build()
            .map_err(|e| e.to_string())?;
        let supervise = session::supervise(h.ctl, h.tx.clone(), o.sessions);
        let tx = h.tx;
        let (end, done) = crossbeam_channel::bounded(1);
        let run = move || {
            if o.takes_over {
                match engine.succeed() {
                    // The sessions first: neighbours may have waited for a while.
                    Some(later) => {
                        let sessions = rt.spawn(supervise);
                        engine.go(later);
                        engine.run();
                        let _ = rt.block_on(sessions);
                    }
                    None => drop(engine),
                }
            } else {
                let sessions = rt.spawn(supervise);
                engine.run();
                let _ = rt.block_on(sessions);
            }
            rt.shutdown_timeout(Duration::from_millis(200));
            let _ = end.send(());
        };
        (o.spawn)("bgp", Box::new(run)).map_err(|e| e.to_string())?;
        Ok((Bgp { tx, run: run_number, done }, warn))
    }

    /// Execute an operational command, for example `show bgp summary json`.
    pub fn command(&self, line: &str) -> Result<String, String> {
        let mut o = vec![];
        self.commander().run(line, &mut o)?;
        Ok(String::from_utf8_lossy(&o).into_owned())
    }

    /// Runs commands; can be handed to other threads.
    pub fn commander(&self) -> Commander {
        Commander(self.tx.clone())
    }

    /// Replace the whole configuration.
    pub fn apply(&self, c: Config) -> Result<(), String> {
        self.tx.send(Event::Apply(Box::new(c))).map_err(|_| GONE.into())
    }

    /// What BGP shows to SNMP. Has nothing after BGP has ended.
    pub fn mib(&self) -> Mib {
        Mib(self.tx.clone())
    }

    /// Use this BFD service from now on.
    pub fn bfd_setter(&self) -> impl Fn(Option<Arc<dyn bfd_api::Bfd>>) + Send + Sync + 'static {
        let tx = self.tx.clone();
        move |b| {
            let _ = tx.send(Event::BfdService(b.and_then(|b| connect_bfd(b, tx.clone()))));
        }
    }

    /// Call the result when the RIB has restarted, with a function that connects
    /// to it. Sessions and tables stay.
    pub fn rib_setter(&self) -> impl Fn(&dyn Fn(EventSink) -> Result<Arc<dyn RibClient>, RibClosed>) + Send + Sync + 'static {
        let (tx, run) = (self.tx.clone(), self.run.clone());
        move |connect| {
            // If that one has ended already, there will be another.
            if let Ok(r) = connect(sink(&run, tx.clone())) {
                let _ = tx.send(Event::RibService(r));
            }
        }
    }

    /// Apply configuration lines, `no` forms included. On error nothing
    /// changes. Returns the lines that are not supported.
    pub fn configure(&self, text: &str) -> Result<Vec<String>, String> {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.tx.send(Event::Configure { text: text.into(), reply }).map_err(|_| GONE)?;
        rx.recv().map_err(|_| GONE)?
    }

    /// Stop where it is, and write everything for another process. If that works,
    /// [`Bgp::resume`] or [`Bgp::release`] follows; otherwise BGP has gone on already.
    pub fn export(&self, to: &mut Out) -> Result<(), String> {
        let (out, pieces) = to.detached();
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.tx.send(Event::Export { to: out, reply }).map_err(|_| GONE)?;
        let r = to.pass_on(pieces);
        rx.recv().map_err(|_| GONE)??;
        r.map_err(|e| e.to_string())
    }

    /// There is no other process: go on.
    pub fn resume(&self) {
        let _ = self.tx.send(Event::Resume);
    }

    /// The other process goes on: from now on nothing is sent or received. What is left of this
    /// one can be dropped.
    pub fn release(&self) {
        let (done, rx) = crossbeam_channel::bounded(0);
        let _ = self.tx.send(Event::Release { done });
        let _ = rx.recv_timeout(Duration::from_secs(3));
    }

    /// Become what another process was: see [`Options::takes_over`]. Without `conf` it has the
    /// configuration it has started with.
    pub fn adopt(&self, conf: Option<Config>, from: &mut In) -> Result<(), String> {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.tx.send(Event::Adopt { conf: conf.map(Box::new), from: from.take(), reply }).map_err(|_| GONE)?;
        let (back, r) = rx.recv().map_err(|_| GONE)?;
        *from = back;
        r
    }

    /// The other process has released everything.
    pub fn go(&self) {
        let _ = self.tx.send(Event::Go);
    }

    /// Ask BGP to stop without waiting; safe to call from a signal handler thread.
    pub fn stopper(&self) -> impl Fn() + Send + 'static {
        let tx = self.tx.clone();
        move || {
            let _ = tx.send(Event::Stop { back: true });
        }
    }

    /// Wait until BGP has stopped by itself or through a [`Bgp::stopper`].
    /// An error means that it crashed.
    pub fn wait(&self) -> Result<(), String> {
        self.done.recv().map_err(|_| "BGP stopped unexpectedly".into())
    }

    /// Close all sessions and wait for the end. `back`: another process goes on soon, and
    /// packets are forwarded meanwhile; so neighbours that can do so keep our routes.
    pub fn stop(self, back: bool) -> Result<(), String> {
        let _ = self.tx.send(Event::Stop { back });
        self.wait()
    }
}

const GONE: &str = "BGP is not running";

/// Answers requests of SNMP.
#[derive(Clone)]
pub struct Mib(Sender<Event>);

impl Mib {
    pub fn ask(&self, oid: &[u32], next: bool) -> Option<(Vec<u32>, module_api::snmp::Value)> {
        let (reply, rx) = crossbeam_channel::bounded(1);
        self.0.send(Event::Mib { oid: oid.into(), next, reply }).ok()?;
        rx.recv().ok()?
    }
}

#[derive(Clone)]
pub struct Commander(Sender<Event>);

impl Commander {
    /// Output is written in parts as it is produced.
    pub fn run(&self, line: &str, out: &mut dyn Write) -> Result<(), String> {
        let ask = |from| {
            let (reply, rx) = crossbeam_channel::bounded(1);
            self.0.send(Event::Command { line: line.into(), from, reply }).map_err(|_| GONE)?;
            Ok::<_, String>(rx)
        };
        let mut next = Some(ask(None)?);
        let mut spare = String::new();
        while let Some(rx) = next {
            let mut p = rx.recv().map_err(|_| GONE)?;
            if let Some(e) = p.text.strip_prefix("% ") {
                return Err(e.trim_end().into());
            }
            // The next part is made while this one is on its way.
            next = p.more.map(|mut c| {
                c.spare = std::mem::take(&mut spare);
                ask(Some(c))
            }).transpose()?;
            out.write_all(p.text.as_bytes()).map_err(|e| e.to_string())?;
            spare = std::mem::take(&mut p.text);
        }
        Ok(())
    }
}

/// Interfaces and addresses as they are now, for running without a RIB.
fn local_interfaces() -> Vec<rib_api::InterfaceInfo> {
    let mut out: std::collections::BTreeMap<u32, rib_api::InterfaceInfo> = Default::default();
    for (name, addr, len) in session::interface_addrs() {
        let ifindex = nix::net::if_::if_nametoindex(&*name).unwrap_or(0);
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
        let _ = self.tx.send(Event::Stop { back: true });
        // Closed or already received: nothing to wait for.
        let _ = self.done.recv();
    }
}
