//! What makes an engine a module: configuration, commands and services.

use crate::cfg::{Schema, Tree};
use crate::mib::{self, Mib, Slot};
use crate::rt::{self, Handle, Running};
use bfd_api::{Bfd, BfdClient, BfdEvent, SessionKey, SessionParams};
use filter::Filters;
use module_api::handover::{In, Out};
use module_api::{CmdError, ConfigLine, Context, Instance, Stop};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

/// How a protocol differs from the others.
pub trait Protocol: Clone + Send + Sync + 'static {
    type Conf: Clone + PartialEq + Send + 'static;
    type Proc: rt::Engine;

    fn schema(&self) -> &'static Schema;
    /// Is this line, or the section it opens, for us?
    fn ours(&self, l: &ConfigLine) -> bool;
    /// A statement as it is written today, if this is an old form.
    fn modern(&self, _: &ConfigLine) -> Option<String> {
        None
    }
    /// What is wrong goes to `bad`, as "where: what".
    fn compile(&self, t: &Tree, filters: &Arc<Filters>, bad: &mut Vec<String>) -> Vec<Self::Conf>;
    fn make(&self, ctx: &Context, h: Handle<Self::Proc>) -> io::Result<Self::Proc>;
    /// Watch services for as long as the protocol runs.
    fn watch(&self, ctx: &Context, h: &Handle<Self::Proc>) -> Vec<module_api::Subscription>;
    fn apply(p: &mut Self::Proc, confs: Vec<Self::Conf>, now: crate::timer::Ms);
    /// The part of a command that `run` wants, `None` if it is for others.
    fn command(&self, w: &[&str]) -> Option<Vec<String>>;
    /// The output, or `None` if there is no such command.
    fn run(p: &mut Self::Proc, w: &[&str], now: crate::timer::Ms) -> Option<String>;
    /// The router's configured name, which is not ours to keep.
    fn hostname(_p: &mut Self::Proc, _name: Option<String>, _now: crate::timer::Ms) {}
    /// What SNMP shows of it.
    fn mib(&self) -> Vec<Mib<Self::Proc>> {
        vec![]
    }
    /// We are about to be stopped, and started again at once.
    fn restarting(_p: &mut Self::Proc, _now: crate::timer::Ms) {}
}

pub struct Inst<P: Protocol> {
    p: P,
    ctx: Context,
    /// The old process works still.
    waits: AtomicBool,
    /// Its successor is about to go on.
    held: AtomicBool,
    state: Mutex<State<P>>,
    /// For SNMP, which outlives a run of the protocol.
    engine: Slot<P::Proc>,
}

struct State<P: Protocol> {
    tree: Tree,
    filters: Arc<Filters>,
    confs: Vec<P::Conf>,
    hostname: Option<String>,
    watch: Vec<module_api::Subscription>,
    running: Option<Running<P::Proc>>,
}

impl<P: Protocol> Inst<P> {
    pub fn new(p: P, ctx: Context) -> Inst<P> {
        let state = State { tree: Tree::default(), filters: Arc::default(), confs: vec![], hostname: None, watch: vec![], running: None };
        Inst { p, waits: ctx.takes_over().into(), held: AtomicBool::new(false), ctx, state: Mutex::new(state), engine: Slot::default() }
    }

    fn state(&self) -> MutexGuard<'_, State<P>> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn set_running(&self, st: &mut State<P>, r: Option<Running<P::Proc>>) {
        *self.engine.lock().unwrap_or_else(PoisonError::into_inner) = r.as_ref().map(|r| r.handle().clone());
        st.running = r;
    }

    fn apply(&self, st: &mut State<P>) -> Result<(), String> {
        let confs = self.p.compile(&st.tree, &st.filters, &mut vec![]);
        if confs == st.confs {
            return Ok(());
        }
        if confs.is_empty() {
            st.watch.clear();
            // First as if there were others: this is no restart.
            if let Some(r) = &st.running {
                let _ = r.handle().post(|p, now| P::apply(p, vec![], now));
            }
            self.set_running(st, None);
            st.confs = confs;
            return Ok(());
        }
        if st.running.is_none() {
            let r = Running::start(&self.ctx, self.ctx.module(), self.waits.load(Ordering::Acquire), |h| self.p.make(&self.ctx, h)).map_err(|e| e.to_string())?;
            st.watch = self.p.watch(&self.ctx, r.handle());
            self.set_running(st, Some(r));
            self.name(st);
        }
        st.confs = confs.clone();
        if let Some(r) = &st.running {
            r.handle().post(move |p, now| P::apply(p, confs, now)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }

    fn handle(&self) -> Option<Handle<P::Proc>> {
        self.state().running.as_ref().map(|r| r.handle().clone())
    }

    fn name(&self, st: &State<P>) {
        if let Some(r) = &st.running {
            let n = st.hostname.clone();
            let _ = r.handle().post(move |p, now| P::hostname(p, n, now));
        }
    }
}

impl<P: Protocol> Instance for Inst<P> {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut st = self.state();
        let schema = self.p.schema();
        let mut changed = false;
        let hostname = st.hostname.clone();
        let mut filters = (*st.filters).clone();
        let mut out: Vec<Result<(), CmdError>> = lines
            .iter()
            .map(|l| {
                let new = self.p.modern(l).map(|line| ConfigLine { line, ..l.clone() });
                let l = new.as_ref().unwrap_or(l);
                match filters.configure(l) {
                    Err(CmdError::Unknown) => {}
                    r => return r,
                }
                if let (true, (yes, ["hostname", n @ ..])) = (l.path.is_empty(), (!l.words().0, &l.words().1[..])) {
                    st.hostname = n.first().filter(|_| yes).map(|n| n.to_string());
                }
                if !self.p.ours(l) {
                    return Err(CmdError::Unknown);
                }
                let path: Vec<&str> = l.path.iter().map(|p| &*p.1).collect();
                if !l.words().0 {
                    // Alone, so that a mistake is found once and for this line.
                    let mut t = Tree::default();
                    schema.edit(&mut t, &path, &l.line);
                    let mut bad = vec![];
                    self.p.compile(&t, &Arc::default(), &mut bad);
                    if let Some(e) = bad.first() {
                        if e.ends_with("unknown command") {
                            return Err(CmdError::Unknown);
                        }
                        return Err(CmdError::Failed(e.rsplit(": ").next().unwrap_or(e).into()));
                    }
                }
                changed |= schema.edit(&mut st.tree, &path, &l.line);
                Ok(())
            })
            .collect();
        if hostname != st.hostname {
            self.name(&st);
        }
        if filters != *st.filters {
            st.filters = Arc::new(filters);
            changed = true;
        }
        if changed {
            if let Err(e) = self.apply(&mut st) {
                if let Some(r) = out.iter_mut().rev().find(|r| r.is_ok()) {
                    *r = Err(CmdError::Failed(e));
                }
            }
        }
        out
    }

    fn running_config(&self) -> String {
        let mut t = self.state().tree.clone();
        // Interfaces without a line of ours belong to others.
        t.0.retain(|n| !n.line.starts_with("interface ") || !n.kids.is_empty());
        t.render()
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        let args = self.p.command(&crate::cfg::words(line)).ok_or(CmdError::Unknown)?;
        if args.is_empty() {
            return Ok(());
        }
        let Some(h) = self.handle() else { return Ok(()) };
        if self.held.load(Ordering::Acquire) && line.split(' ').next() != Some("show") {
            return Err("a new process is about to take over; try again".into());
        }
        let text = h.call(move |p, now| P::run(p, &args.iter().map(|s| s.as_str()).collect::<Vec<_>>(), now));
        match text {
            Ok(Some(t)) => Ok(out.write_all(t.as_bytes())?),
            Ok(None) => Err(CmdError::Unknown),
            Err(e) => Err(CmdError::Failed(e.to_string())),
        }
    }

    fn loaded(&self, all: bool) {
        if all && self.waits.load(Ordering::Acquire) {
            if let Some(h) = self.handle() {
                h.sync();
            }
        }
    }

    fn export(&self, to: &mut Out) -> Result<(), String> {
        let Some(h) = self.handle() else { return Ok(()) };
        self.held.store(true, Ordering::Release);
        h.export(to)
    }

    fn resume(&self) {
        self.held.store(false, Ordering::Release);
        self.handle().iter().for_each(Handle::resume);
    }

    fn release(&self) {
        self.handle().iter().for_each(Handle::release);
    }

    fn adopt(&self, from: &mut In) -> Result<(), String> {
        if from.is_empty().map_err(|e| e.to_string())? {
            return Ok(());
        }
        self.handle().ok_or("there is no configuration for what the old process does")?.adopt(from)
    }

    fn go(&self) {
        self.waits.store(false, Ordering::Release);
        self.handle().iter().for_each(Handle::go);
    }

    fn stop(&self, why: Stop) {
        let mut st = self.state();
        st.watch.clear();
        if let Some(r) = st.running.as_ref().filter(|_| why == Stop::Restart) {
            let _ = r.handle().post(P::restarting);
        }
        self.set_running(&mut st, None);
    }

    fn mib(&self) -> Option<Arc<dyn module_api::snmp::Mib>> {
        mib::serve(self.p.mib(), &self.engine)
    }
}

/// BFD sessions, which outlive the BFD service.
#[derive(Default)]
pub struct BfdSessions {
    client: Option<Box<dyn BfdClient>>,
    sessions: BTreeMap<SessionKey, SessionParams>,
}

impl BfdSessions {
    /// Watch or, without parameters, no longer.
    pub fn set(&mut self, key: SessionKey, p: Option<SessionParams>) {
        match p {
            Some(p) => {
                if let Some(b) = &self.client {
                    let _ = b.register(key, p.clone());
                }
                self.sessions.insert(key, p);
            }
            None => {
                self.sessions.remove(&key);
                if let Some(b) = &self.client {
                    let _ = b.deregister(&key);
                }
            }
        }
    }

    /// The service has come or gone. `tell` gets the sessions that fail (`false`) or come up.
    pub fn service(&mut self, name: &str, b: Option<Arc<dyn Bfd>>, tell: impl Fn(SessionKey, bool) + Send + Sync + 'static) {
        let sink = move |ev: BfdEvent| {
            if ev.failed() || ev.state == bfd_api::SessionState::Up && ev.previous != ev.state {
                tell(ev.key, !ev.failed());
            }
        };
        self.client = b.and_then(|b| b.connect(name, Box::new(sink)).ok());
        if let Some(b) = &self.client {
            for (k, p) in &self.sessions {
                let _ = b.register(*k, p.clone());
            }
        }
    }
}
