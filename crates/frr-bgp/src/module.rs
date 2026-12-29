//! BGP as a module of the single `frr` process.

use crate::config::{Tree, NOTHING, UNKNOWN_CLAUSE};
use crate::daemon::{Bgp, Options};
use crate::engine::Spawn;
use module_api::*;
use rib_api::Proto;
use std::io::Write;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

pub struct BgpModule;

struct Running {
    ctx: Context,
    /// For SNMP: the BGP that runs now.
    mib: Arc<Asked>,
    /// Starts BGP if it had to wait for the RIB.
    _rib: Subscription,
    state: Mutex<State>,
}

#[derive(Default)]
struct Asked(Mutex<Option<crate::daemon::Mib>>);

impl Asked {
    fn ask(&self, oid: &[u32], next: bool) -> Option<(Vec<u32>, snmp::Value)> {
        let m = self.0.lock().unwrap_or_else(PoisonError::into_inner).clone();
        m?.ask(oid, next)
    }
    fn set(&self, m: Option<crate::daemon::Mib>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = m;
    }
}

impl snmp::Mib for Asked {
    fn roots(&self) -> Vec<Vec<u32>> {
        crate::engine::snmp::roots()
    }
    fn get(&self, oid: &[u32]) -> Option<snmp::Value> {
        self.ask(oid, false).map(|x| x.1)
    }
    fn next(&self, oid: &[u32]) -> Option<(Vec<u32>, snmp::Value)> {
        self.ask(oid, true)
    }
}

#[derive(Default)]
struct State {
    tree: Tree,
    /// Runs while there is a `router bgp`.
    bgp: Option<(Bgp, [Subscription; 2])>,
    stopped: bool,
    /// Another process still works.
    waits: bool,
    /// It has no BGP that runs.
    idle: bool,
}

impl Module for BgpModule {
    fn name(&self) -> &'static str {
        "bgp"
    }
    fn commands(&self) -> &'static [Command] {
        crate::commands::COMMANDS
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new_cyclic(|me: &Weak<Running>| {
            let (me, c) = (me.clone(), ctx.clone());
            let rib = ctx.services().watch::<dyn RibService>(move |r| {
                // Not here: this must not wait.
                if let (Some(_), Some(me)) = (r, me.upgrade()) {
                    let _ = c.spawn("bgp-start", move || me.rib_there());
                }
            });
            let state = Mutex::new(State { waits: ctx.takes_over(), ..Default::default() });
            Running { ctx, mib: Arc::default(), _rib: rib, state }
        }))
    }
    fn survives_rib(&self) -> bool {
        true
    }
    fn handover_format(&self) -> u32 {
        1
    }
    fn demand(&self) -> Option<Demand> {
        Some(Demand { need, word: None })
    }
    fn idle_command(&self, line: &str) -> Result<String, CmdError> {
        if answers(line) && !line.starts_with("show debugging") { Err("BGP is not configured".into()) } else { Err(CmdError::Unknown) }
    }
}

/// Is this a statement for BGP, or one that BGP shares with others?
fn ours(l: &ConfigLine) -> bool {
    use Section::*;
    match l.section() {
        Top => matches!(
            l.words().1[..],
            ["router", "bgp", ..]
                | ["hostname" | "domainname", _]
                | ["frr", "defaults" | "version", _, ..]
                | ["rpki"]
                | ["debug", "bgp" | "rpki", ..]
                | ["dump", "bgp", ..]
                | ["bgp", ..]
                | ["route-map", ..]
                | ["access-list", ..]
                | ["mac", "access-list", ..]
                | ["ip" | "ipv6", "prefix-list" | "access-list", ..]
                | ["mpls", "label", "global-block", ..]
        ),
        Interface => matches!(l.words().1[..], ["mpls", "bgp", ..]),
        RouteMap | Bgp | BgpAf | BgpVni | BgpSrv6 | Bmp | Rpki | VrfRpki => true,
        Vrf => l.words().1[..] == ["rpki"],
        _ => false,
    }
}

/// Only `router bgp` makes BGP run. Others know lists, and most of route maps; what they
/// do not is for BGP to judge, like what else begins with `bgp`.
fn need(l: &ConfigLine) -> Need {
    let w = l.words().1;
    match l.section() {
        _ if l.top().starts_with(&["router", "bgp"]) => Need::Run,
        _ if !ours(l) || l.path.is_empty() && (w[0] == "route-map" || shared(&w.join(" "))) => Need::No,
        Section::RouteMap => Need::Shared,
        _ => Need::Judge,
    }
}

/// Whether an operational command can be for BGP.
fn answers(line: &str) -> bool {
    let w: Vec<&str> = line.split_whitespace().collect();
    matches!(w[..], ["show" | "clear" | "debug", "bgp", ..] | ["show" | "clear", "ip", "bgp", ..] | ["show", "ip", "as-path-access-list", ..] | ["show", "debugging", ..] | ["show" | "clear", "evpn", ..] | ["no", "debug", ..] | ["debug", "rpki"] | ["show", "rpki", ..] | ["show", "bmp"] | ["rpki", ..])
}

/// Statements that the host keeps itself.
fn shared(line: &str) -> bool {
    let l = line.strip_prefix("no ").unwrap_or(line);
    ["hostname ", "domainname ", "frr defaults ", "frr version ", "ip prefix-list ", "ipv6 prefix-list ", "access-list ", "ip access-list ", "ipv6 access-list "].iter().any(|p| l.starts_with(p))
}

fn set(t: &mut Tree, l: &ConfigLine) -> Result<(), String> {
    let path: Vec<&str> = l.path.iter().map(|p| &*p.1).collect();
    t.set(&path, &l.line)
}

fn problem(e: String, l: &ConfigLine) -> CmdError {
    if e.contains(UNKNOWN_CLAUSE) {
        return CmdError::Unknown;
    }
    // The statement is known to whoever typed it.
    CmdError::Failed(e.strip_prefix(&format!("'{}': ", l.line)).unwrap_or(&e).to_string())
}

/// Apply the statements that work, whatever their order.
fn apply(t: &mut Tree, lines: &[(usize, &ConfigLine)], out: &mut [Result<(), CmdError>]) {
    judge(t, lines, out);
    // Halving also separates a statement from what it needs and comes only later, as one in
    // an address family from the neighbour that it is for.
    let mut left = usize::MAX;
    loop {
        let failed = |(n, (i, l)): (usize, &(usize, &ConfigLine))| matches!(out[*i], Err(CmdError::Failed(_))) && !lines[n + 1..].iter().any(|x| takes_back(x.1, l));
        let again: Vec<_> = lines.iter().enumerate().filter(|l| failed(*l)).map(|l| *l.1).collect();
        if again.is_empty() || again.len() >= left {
            return;
        }
        left = again.len();
        again.iter().for_each(|l| out[l.0] = Ok(()));
        judge(t, &again, out);
    }
}

/// Does `no` remove what this statement sets, or the section that it is in?
fn takes_back(no: &ConfigLine, l: &ConfigLine) -> bool {
    let Some(what) = no.line.strip_prefix("no ") else { return false };
    let n = no.path.len();
    let same = l.path.len() >= n && l.path.iter().zip(no.path.iter()).all(|(a, b)| a.1 == b.1);
    let word = |s: &str| s.strip_prefix(what).is_some_and(|r| r.is_empty() || r.starts_with(' '));
    same && word(l.path.get(n).map_or(&l.line, |s| &s.1))
}

/// Apply the statements that work, all at once if possible. Otherwise the ones
/// that do not are found by halving.
fn judge(t: &mut Tree, lines: &[(usize, &ConfigLine)], out: &mut [Result<(), CmdError>]) {
    let mut new = t.clone();
    let mut bad = None;
    let mut good = Vec::with_capacity(lines.len());
    for (i, l) in lines {
        match set(&mut new, l) {
            Ok(()) => good.push((*i, *l)),
            Err(e) => out[*i] = Err(if e == NOTHING { nothing(t, l) } else { problem(e, l) }),
        }
    }
    if good.len() < lines.len() {
        // These do not matter to the rest.
        return if good.is_empty() { () } else { judge(t, &good, out) };
    }
    if bad.is_none() {
        let gone = new.settle();
        // Something new must not disappear without a word, as what lacks a neighbour. One by
        // one it shows whether it is wrong, or was only removed again later on.
        let about = |l: &ConfigLine| l.line.strip_prefix("neighbor ").and_then(|l| l.split(' ').next()).is_some_and(|n| gone.iter().any(|g| g == n));
        match new.compile() {
            _ if lines.len() > 1 && lines.iter().any(|l| about(l.1)) => bad = Some(CmdError::Unknown),
            Ok((_, w)) if w.is_empty() => {
                *t = new;
                return;
            }
            Ok(_) => bad = Some(CmdError::Unknown),
            Err(e) => bad = Some(problem(e, lines[0].1)),
        }
    }
    if let [(i, _)] = lines {
        out[*i] = Err(bad.expect("a problem"));
        return;
    }
    let (a, b) = lines.split_at(lines.len() / 2);
    judge(t, a, out);
    judge(t, b, out);
}

/// Why does `no X` remove nothing: is X not set, or not a statement at all?
fn nothing(t: &Tree, l: &ConfigLine) -> CmdError {
    let mut new = t.clone();
    let positive = ConfigLine { path: l.path.clone(), line: l.line.trim_start_matches("no ").into() };
    match set(&mut new, &positive).map(|()| new.compile()) {
        Ok(Ok((_, w))) if !w.is_empty() => CmdError::Unknown,
        Ok(Err(e)) if e.contains(UNKNOWN_CLAUSE) => CmdError::Unknown,
        _ => module_api::absent("there is no such configuration"),
    }
}

impl Running {
    fn lock(&self) -> MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn rib_there(&self) {
        let mut st = self.lock();
        if st.bgp.is_none() && !st.waits {
            if let Err(e) = self.update(&mut st) {
                error!("{e}");
            }
        }
    }

    fn launch(&self, takes_over: bool) -> Result<(Bgp, [Subscription; 2]), String> {
        let (c, d, e, t) = (self.ctx.clone(), self.ctx.clone(), self.ctx.clone(), self.ctx.clone());
        let spawn: Spawn = Arc::new(move |name, f| c.spawn(name, f));
        let Some(rib) = self.ctx.services().get::<dyn RibService>() else {
            return Err("the RIB is not running; BGP will start together with it".into());
        };
        let (bgp, _) = Bgp::start(Options {
            rib: Some(Box::new(move |sink| d.connect_rib(Proto::Bgp, sink))),
            ted: Some(Box::new(move |sink| Box::new(ted_api::watch(t.services(), &ted_api::Protocol::ALL, sink)))),
            spawn,
            on_thread_start: Arc::new(move || e.enter()),
            wait_for_rules: true,
            kept_forwarding: self.ctx.kept_forwarding(),
            takes_over,
            ..Default::default()
        })?;
        self.mib.set(Some(bgp.mib()));
        let set = bgp.bfd_setter();
        let bfd = self.ctx.services().watch::<dyn bfd_api::Bfd>(set);
        let (set, ctx, first) = (bgp.rib_setter(), self.ctx.clone(), Arc::downgrade(&rib));
        let rib = self.ctx.services().watch::<dyn RibService>(move |r| {
            // Not the one that it has started with.
            if r.is_some_and(|r| !std::ptr::addr_eq(Arc::as_ptr(&r), first.as_ptr())) {
                set(&|sink| ctx.connect_rib(Proto::Bgp, sink));
            }
        });
        Ok((bgp, [bfd, rib]))
    }

    /// Bring the running BGP in line with the tree.
    fn update(&self, st: &mut State) -> Result<(), String> {
        if !st.tree.active() || st.stopped {
            self.mib.set(None);
            let old = st.bgp.take();
            return old.map_or(Ok(()), |(b, w)| {
                drop(w);
                b.stop(false)
            });
        }
        let (conf, _) = st.tree.compile()?;
        if st.waits {
            return Ok(());
        }
        if st.bgp.is_none() {
            st.bgp = Some(self.launch(false)?);
        }
        st.bgp.as_ref().expect("running").0.apply(conf)
    }
}

impl Instance for Running {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut out: Vec<_> = lines.iter().map(|_| Ok(())).collect();
        let mut mine = vec![];
        for (i, l) in lines.iter().enumerate() {
            if ours(l) {
                mine.push((i, l));
            } else {
                out[i] = Err(CmdError::Unknown);
            }
        }
        if mine.is_empty() {
            return out;
        }
        let mut st = self.lock();
        apply(&mut st.tree, &mine, &mut out);
        if let Err(e) = self.update(&mut st) {
            error!("{e}");
            for (i, _) in mine {
                if out[i].is_ok() {
                    out[i] = Err(CmdError::Failed(e.clone()));
                }
            }
        }
        out
    }

    fn running_config(&self) -> String {
        self.lock().tree.to_text().lines().filter(|l| !shared(l)).fold(String::new(), |o, l| o + l + "\n")
    }

    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        if !answers(line) {
            return Err(CmdError::Unknown);
        }
        // Not while the output is written.
        let Some(c) = self.lock().bgp.as_ref().map(|b| b.0.commander()) else {
            return Err("BGP is not configured".into());
        };
        c.run(line, out).map_err(|e| if e == "Unknown command" { CmdError::Unknown } else { CmdError::Failed(e) })
    }

    /// Get ready while another process still works.
    fn loaded(&self, all: bool) {
        let mut st = self.lock();
        if all && st.waits && st.bgp.is_none() && st.tree.active() {
            // If the RIB is not there yet, `adopt` tries again.
            st.bgp = self.launch(true).ok();
        }
    }

    fn export(&self, to: &mut handover::Out) -> Result<(), String> {
        match &self.lock().bgp {
            Some((b, _)) => b.export(to),
            // No records at all.
            None => Ok(()),
        }
    }

    fn resume(&self) {
        if let Some((b, _)) = &self.lock().bgp {
            b.resume();
        }
    }

    fn release(&self) {
        let mut st = self.lock();
        st.stopped = true;
        if let Some((b, w)) = st.bgp.take() {
            drop(w);
            b.release();
            // Nobody waits until it has cleared up.
            std::mem::forget(b);
        }
    }

    fn adopt(&self, from: &mut handover::In) -> Result<(), String> {
        let mut st = self.lock();
        st.idle = from.is_empty().map_err(|e| e.to_string())?;
        if st.idle {
            return Ok(());
        }
        let (conf, _) = st.tree.compile()?;
        if st.bgp.is_none() {
            st.bgp = Some(self.launch(true)?);
        }
        st.bgp.as_ref().expect("running").0.adopt(Some(conf), from)
    }

    fn go(&self) {
        let mut st = self.lock();
        st.waits = false;
        if !std::mem::take(&mut st.idle) {
            if let Some((b, _)) = &st.bgp {
                return b.go();
            }
        }
        // As at any other start.
        drop(st.bgp.take());
        if let Err(e) = self.update(&mut st) {
            error!("{e}");
        }
    }

    fn mib(&self) -> Option<Arc<dyn snmp::Mib>> {
        Some(self.mib.clone())
    }

    fn stop(&self, why: Stop) {
        let mut st = self.lock();
        st.stopped = true;
        self.mib.set(None);
        if let Some((b, w)) = st.bgp.take() {
            drop(w);
            let _ = b.stop(why == Stop::Restart || context::survives());
        }
    }
}
