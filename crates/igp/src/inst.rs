//! What makes an engine a module: configuration, commands and services.

use crate::cfg::{Schema, Tree};
use crate::mib::{self, Mib, Slot};
use crate::rt::{self, Handle, Running};
use bfd_api::{Bfd, BfdClient, BfdEvent, SessionInfo, SessionKey, SessionParams, States};
use filter::Filters;
use module_api::handover::{In, Out};
use module_api::{CmdError, ConfigLine, Context, Instance, Stop};
use std::collections::{BTreeMap, BTreeSet};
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
            let waits = self.waits.load(Ordering::Acquire);
            let r = Running::start(&self.ctx, self.ctx.module(), waits, |h| self.p.make(&self.ctx, h)).map_err(|e| e.to_string())?;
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
        if all && self.waits.load(Ordering::Acquire) && self.handle().is_some_and(|h| !h.sync()) {
            module_api::warn!("the RIB takes long to answer");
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
        let h = self.handle().ok_or("there is no configuration for what the old process does")?;
        // It has stopped. What it knew of the network then, we have to know as well.
        if !h.sync() {
            return Err("the RIB does not answer".into());
        }
        h.adopt(from)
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
    known: Arc<Mutex<Known>>,
}

#[derive(Default)]
struct Known {
    /// Sessions that are up.
    up: BTreeSet<SessionKey>,
    /// Those of them of which only the old process knows that, see [`BfdSessions::adopt`].
    adopted: BTreeSet<SessionKey>,
    states: States,
}

impl Known {
    /// Whether there was a service, and is one now.
    fn service(&mut self, before: bool, now: bool) {
        if !now {
            self.up.clear();
            self.states.clear();
        }
        if before {
            self.adopted.clone_from(&self.up);
        }
    }

    /// Whether this is a failure (`false`) or a session that has come up.
    fn event(&mut self, ev: &BfdEvent) -> Option<bool> {
        let up = ev.state == bfd_api::SessionState::Up;
        self.states.event(ev);
        // The first event says only how it is.
        let adopted = self.adopted.remove(&ev.key);
        if up {
            self.up.insert(ev.key);
        } else {
            self.up.remove(&ev.key);
        }
        match () {
            () if ev.failed() || adopted && ev.state == bfd_api::SessionState::Down => Some(false),
            () if up && ev.previous != ev.state && !adopted => Some(true),
            () => None,
        }
    }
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
                let mut k = self.known.lock().unwrap_or_else(PoisonError::into_inner);
                k.up.remove(&key);
                k.adopted.remove(&key);
                k.states.remove(&key);
                drop(k);
                if let Some(b) = &self.client {
                    let _ = b.deregister(&key);
                }
            }
        }
    }

    /// The service has come or gone, or is another one, which has taken over the sessions of
    /// the last. `tell` gets the sessions that fail (`false`) or come up.
    pub fn service(&mut self, name: &str, b: Option<Arc<dyn Bfd>>, tell: impl Fn(SessionKey, bool) + Send + Sync + 'static) {
        self.known.lock().unwrap_or_else(PoisonError::into_inner).service(self.client.is_some(), b.is_some());
        let known = self.known.clone();
        let sink = move |ev: BfdEvent| {
            let r = known.lock().unwrap_or_else(PoisonError::into_inner).event(&ev);
            if let Some(up) = r {
                tell(ev.key, up);
            }
        };
        self.client = b.and_then(|b| b.connect(name, Box::new(sink)).ok());
        if let Some(b) = &self.client {
            for (k, p) in &self.sessions {
                let _ = b.register(*k, p.clone());
            }
        }
    }

    /// All sessions, for show commands.
    pub fn info(&self) -> Vec<(SessionKey, SessionInfo)> {
        let k = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        self.sessions.iter().map(|(x, p)| (*x, k.states.info(x, p))).collect()
    }

    /// The sessions that are up, for the process that takes the place of this one.
    pub fn up(&self) -> BTreeSet<SessionKey> {
        self.known.lock().unwrap_or_else(PoisonError::into_inner).up.clone()
    }

    /// These were up for the old process. To be called before [`BfdSessions::set`], which
    /// registers them for this one: a session that is down by then has failed meanwhile, and
    /// `tell` gets it.
    pub fn adopt(&mut self, up: BTreeSet<SessionKey>) {
        let mut k = self.known.lock().unwrap_or_else(PoisonError::into_inner);
        k.adopted.clone_from(&up);
        k.up = up;
    }

    /// Has BFD said something about all of these?
    pub fn confirmed(&self) -> bool {
        self.known.lock().unwrap_or_else(PoisonError::into_inner).adopted.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bfd_api::SessionState::{self, *};

    #[test]
    fn sessions_of_the_old_process() {
        let key = |i| SessionKey::single_hop("10.0.0.1".parse().unwrap(), i, rib_api::VrfId(0));
        let ev = |i, state: SessionState, previous| BfdEvent { key: key(i), state, previous, diag: bfd_api::Diag::None, remote_control_plane_independent: false };
        let mut k = Known { up: [key(1), key(2)].into(), adopted: [key(1), key(2)].into(), ..Default::default() };
        // As it was; and one that has failed when nobody was told.
        assert_eq!((k.event(&ev(1, Up, Up)), k.event(&ev(2, Down, Down))), (None, Some(false)));
        // What comes later, and others, are as always.
        assert_eq!((k.event(&ev(3, Down, Down)), k.event(&ev(3, Up, Down)), k.event(&ev(2, Down, Down))), (None, Some(true), None));
        assert_eq!(k.event(&ev(1, Down, Up)), Some(false));
        assert_eq!(k.up, [key(3)].into());

        // Another process of the service, in which a session has failed; and one after a crash.
        k.service(true, true);
        assert_eq!((k.event(&ev(3, Down, Down)), k.event(&ev(3, Up, Down))), (Some(false), Some(true)));
        k.service(true, false);
        k.service(false, true);
        assert_eq!((k.event(&ev(3, Down, Down)), k.up.len()), (None, 0));
    }
}
