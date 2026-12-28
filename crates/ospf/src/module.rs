//! OSPF as modules of the single process: configuration, sockets and services.

use crate::api::net::{Did, Listener, Pair};
use crate::conf::{compile, BfdConf, Conf, SCHEMA};
use crate::engine::{Engine, Out, T};
use crate::gr;
use crate::handover::{self, Around, Import};
use bfd_api::{Bfd, SessionKey, SessionParams};
use filter::Filters;
use igp::cfg::{Schema, Tree};
use igp::inst::{BfdSessions, Inst, Protocol};
use igp::mib::Mib;
use igp::ted::Publisher;
use igp::rt::{self, Handle};
use igp::sock::OspfSocket;
use igp::timer::Ms;
use ldp_api::LdpSync;
use module_api::handover::{In, Out as To};
use module_api::{Command, ConfigLine, Context, Demand, Instance, Module, Need, Section};
use rib_api::*;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::os::fd::{AsFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// See [`Module::handover_format`].
const FORMAT: u32 = 1;

/// When another process takes the place of one of LDP, or of us, how long to wait until it
/// says that LDP is still ready on a link.
const CONFIRM: Ms = 5000;

/// `router ospf`. `api`: where to offer the OSPF API, if at all.
#[derive(Clone, Copy, Debug, Default)]
pub struct Ospf {
    pub api: Option<SocketAddr>,
}
/// `router ospf6`.
pub struct Ospf6;

impl Module for Ospf {
    fn name(&self) -> &'static str {
        "ospf"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::V2
    }
    fn demand(&self) -> Option<Demand> {
        // Clients of the API can come at any time.
        self.api.is_none().then_some(Demand { need: |l| need(false, l), word: None })
    }
    fn handover_format(&self) -> u32 {
        FORMAT
    }
    fn handover_limit(&self) -> Duration {
        handover::LIMIT
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(Version { v3: false, api: self.api }, ctx)))
    }
}

impl Module for Ospf6 {
    fn name(&self) -> &'static str {
        "ospf6"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::V3
    }
    fn demand(&self) -> Option<Demand> {
        Some(Demand { need: |l| need(true, l), word: None })
    }
    fn handover_format(&self) -> u32 {
        FORMAT
    }
    fn handover_limit(&self) -> Duration {
        handover::LIMIT
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(Version { v3: true, api: None }, ctx)))
    }
}

#[derive(Clone)]
struct Version {
    v3: bool,
    api: Option<SocketAddr>,
}

/// Is this line, or the section it opens, for us?
fn ours(v3: bool, l: &ConfigLine) -> bool {
    let (_, w) = l.words();
    let me = if v3 { "ospf6" } else { "ospf" };
    match l.section() {
        Section::Top => match w[..] {
            ["router", x, ..] => x == me,
            ["interface", ..] => true,
            ["affinity-map", ..] => !v3,
            _ => false,
        },
        Section::Ospf => !v3,
        Section::Ospf6 => v3,
        Section::Interface => match w[..] {
            ["ip", "ospf", ..] => !v3,
            ["ipv6", "ospf6", ..] => v3,
            ["link-params"] => !v3,
            _ => false,
        },
        Section::LinkParams => !v3,
        _ => false,
    }
}

/// Interfaces have settings for OSPF without OSPF.
fn need(v3: bool, l: &ConfigLine) -> Need {
    let w = l.words().1;
    match l.section() {
        _ if l.top().starts_with(&["router", if v3 { "ospf6" } else { "ospf" }]) => Need::Run,
        Section::Interface if !v3 && w[0] == "ospf" => Need::Judge,
        _ if !ours(v3, l) || w[0] == "interface" => Need::No,
        // IS-IS has them too.
        Section::Top | Section::LinkParams => Need::Shared,
        Section::Interface if w[0] == "link-params" => Need::Shared,
        _ => Need::Judge,
    }
}

impl Protocol for Version {
    type Conf = Conf;
    type Proc = Proc;

    fn schema(&self) -> &'static Schema {
        &SCHEMA
    }
    fn ours(&self, l: &ConfigLine) -> bool {
        ours(self.v3, l)
    }
    fn modern(&self, l: &ConfigLine) -> Option<String> {
        let (no, w) = l.words();
        // `ospf cost 5` on an interface.
        (!self.v3 && l.section() == Section::Interface && w[0] == "ospf").then(|| format!("{}ip {}", if no { "no " } else { "" }, w.join(" ")))
    }
    fn compile(&self, t: &Tree, filters: &Arc<Filters>, bad: &mut Vec<String>) -> Vec<Conf> {
        compile(self.v3, t, filters, bad)
    }
    fn make(&self, ctx: &Context, h: Handle<Proc>) -> io::Result<Proc> {
        let mut p = Proc::new(self.v3, ctx, h)?;
        p.api_at = self.api;
        if p.works {
            p.listen();
        }
        Ok(p)
    }
    fn watch(&self, ctx: &Context, h: &Handle<Proc>) -> Vec<module_api::Subscription> {
        let (b, l) = (h.clone(), h.clone());
        let mut out = vec![ctx.services().watch::<dyn Bfd>(move |s| {
            let _ = b.post(move |p: &mut Proc, _| p.set_bfd(s));
        })];
        if !self.v3 {
            // Ends with the next service, or with the module.
            let watching: Mutex<Option<Box<dyn Send + Sync>>> = Mutex::new(None);
            out.push(ctx.services().watch::<dyn LdpSync>(move |s| {
                let mut w = watching.lock().unwrap_or_else(PoisonError::into_inner);
                let replaced = w.take().is_some() && s.is_some();
                let _ = l.post(move |p: &mut Proc, now| p.ldp_service(replaced, now));
                let sink = l.clone();
                *w = s.map(|s| {
                    s.watch(Box::new(move |i, up| {
                        let _ = sink.post(move |p: &mut Proc, now| p.ldp_sync(i, up, now));
                    }))
                });
            }));
        }
        out
    }
    fn apply(p: &mut Proc, confs: Vec<Conf>, now: Ms) {
        p.confs = confs;
        p.sync(now);
    }
    fn command(&self, w: &[&str]) -> Option<Vec<String>> {
        let v3 = self.v3;
        let r = match w {
            [v @ ("show" | "clear"), "ip", "ospf", r @ ..] if !v3 => [&[*v], r].concat(),
            [v @ ("show" | "clear"), "ipv6", "ospf6", r @ ..] if v3 => [&[*v], r].concat(),
            ["graceful-restart", "prepare", x, "ospf"] if *x == if v3 { "ipv6" } else { "ip" } => vec!["prepare"],
            ["debug", x, ..] | ["no", "debug", x, ..] if *x == if v3 { "ospf6" } else { "ospf" } => vec![],
            _ => return None,
        };
        Some(r.into_iter().map(str::to_string).collect())
    }
    fn run(p: &mut Proc, w: &[&str], now: Ms) -> Option<String> {
        match w[0] {
            "show" => p.show(&w[1..], now),
            "prepare" => {
                if let Some(m) = p.members.iter().find(|m| !m.e.can_restart()) {
                    return Some(format!("% Can't start graceful restart: opaque capability not enabled (VRF {})\n\n", m.name.1));
                }
                p.prepare(now);
                Some(String::new())
            }
            _ => p.clear(&w[1..], now),
        }
    }
    fn mib(&self) -> Vec<Mib<Proc>> {
        vec![crate::mib::mib(self.v3, |p: &mut Proc| p.members.iter().find(|m| m.name.0 == 0 && m.e.vrf == VrfId::DEFAULT).map(|m| &m.e))]
    }
    fn restarting(p: &mut Proc, now: Ms) {
        p.prepare(now);
    }
}

/// One engine and its sockets.
pub struct Member {
    pub name: (u16, String),
    pub e: Engine,
    socks: BTreeMap<u32, OspfSocket>,
    /// All that it knows is in the RIB.
    swept: bool,
}

/// Everything on the protocol's thread.
pub struct Proc {
    v3: bool,
    rib: Arc<dyn RibClient>,
    handle: Handle<Proc>,
    wall: i64,
    links: BTreeMap<u32, InterfaceInfo>,
    vrfs: BTreeMap<String, VrfInfo>,
    confs: Vec<Conf>,
    pub members: Vec<Member>,
    subscribed: BTreeSet<Proto>,
    bfd: BfdSessions,
    /// Links on which LDP is ready.
    synced: BTreeSet<u32>,
    /// Those on which it was, and until when that has to be confirmed.
    unconfirmed: (BTreeSet<u32>, Ms),
    ted: Publisher,
    api: Option<Listener>,
    api_at: Option<SocketAddr>,
    buf: Vec<u8>,
    /// Where to note that we may be back soon.
    file: PathBuf,
    /// What the file says.
    noted: BTreeMap<String, Note>,
    /// The file as our predecessor left it.
    before: BTreeMap<String, Note>,
    /// We take the place of another instance.
    again: bool,
    /// Packets have been forwarded all the time since that one ended.
    kept: bool,
    /// What the RIB knows of the grace period.
    limit: Option<Option<u32>>,
    started: Ms,
    /// Not the successor of a process that works still.
    works: bool,
    /// Routes of other protocols that come before there are engines.
    early: Vec<(VrfId, Vec<RedistributedRoute>)>,
}

/// For another process: what is not about one engine.
#[derive(Serialize, Deserialize)]
struct Common {
    bfd_up: BTreeSet<SessionKey>,
    /// About instances that are not there yet.
    before: BTreeMap<String, Note>,
    again: bool,
    kept: bool,
    started: Ms,
}

/// The same for each engine.
#[derive(Serialize, Deserialize)]
struct Swept(bool);

/// With the socket.
#[derive(Serialize, Deserialize)]
struct Handed {
    ifindex: u32,
    origin: igp::sock::Origin,
}

/// About the graceful restart of an instance.
#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
struct Note {
    /// The grace period in seconds.
    period: u32,
    /// Its end in Unix time, if the neighbors have been told.
    until: Option<i64>,
}

fn read_notes(p: &Path) -> BTreeMap<String, Note> {
    let v: Value = std::fs::read(p).ok().and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default();
    let one = |v: &Value| Some(Note { period: v["gracePeriod"].as_u64()?.try_into().ok()?, until: v["timestamp"].as_i64() });
    v["instances"].as_object().into_iter().flatten().filter_map(|(k, v)| Some((k.clone(), one(v)?))).collect()
}

fn write_notes(p: &Path, notes: &BTreeMap<String, Note>) -> io::Result<()> {
    if notes.is_empty() {
        return std::fs::remove_file(p).or_else(|e| if e.kind() == io::ErrorKind::NotFound { Ok(()) } else { Err(e) });
    }
    let one = |n: &Note| match n.until {
        Some(t) => json!({"gracePeriod": n.period, "timestamp": t}),
        None => json!({"gracePeriod": n.period}),
    };
    let all: serde_json::Map<String, Value> = notes.iter().map(|(k, n)| (k.clone(), one(n))).collect();
    let new = p.with_extension("new");
    std::fs::write(&new, json!({"instances": all}).to_string())?;
    std::fs::rename(new, p)
}

fn key(name: &(u16, String)) -> String {
    if name.0 == 0 { name.1.clone() } else { format!("{} {}", name.0, name.1) }
}

fn origin(m: &Member, area: u32) -> ted_api::Origin {
    let protocol = if m.e.v3 { ted_api::Protocol::Ospf6 } else { ted_api::Protocol::Ospf };
    let instance = if m.name.0 == 0 { String::new() } else { m.name.0.to_string() };
    ted_api::Origin { protocol, instance, vrf: m.e.vrf, area }
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

/// The instance that the OSPF API is about.
fn api_engine(m: &mut [Member]) -> Option<&mut Engine> {
    m.iter_mut().find(|m| m.name.0 == 0 && m.e.vrf == VrfId::DEFAULT).map(|m| &mut m.e)
}

impl Proc {
    fn new(v3: bool, ctx: &Context, handle: Handle<Proc>) -> io::Result<Proc> {
        let h = handle.clone();
        let file = ctx.state_dir().join(format!("{}-restart.json", ctx.module()));
        let rib = ctx.connect_rib(if v3 { Proto::Ospf6 } else { Proto::Ospf }, Box::new(move |ev| h.rib_event(ev))).map_err(io::Error::other)?;
        rib.subscribe(Subscription { interfaces: true, vrfs: true, ..Default::default() }).map_err(io::Error::other)?;
        let h = handle.clone();
        let wanted = move |on| {
            let _ = h.post(move |p: &mut Proc, now| p.ted_wanted(on, now));
        };
        let mut ted = if v3 { Publisher::later::<{ ted_api::OSPF6 }>(ctx.services(), wanted) } else { Publisher::later::<{ ted_api::OSPF }>(ctx.services(), wanted) };
        let works = !ctx.takes_over();
        if works {
            ted.offer();
        }
        Ok(Proc {
            v3, rib, handle, wall: 0, links: BTreeMap::new(), vrfs: BTreeMap::new(), confs: vec![], members: vec![],
            subscribed: BTreeSet::new(), bfd: BfdSessions::default(), synced: BTreeSet::new(), unconfirmed: Default::default(), ted, api: None, api_at: None, buf: vec![0; 65536],
            before: if works { read_notes(&file) } else { BTreeMap::new() }, file, noted: BTreeMap::new(), again: ctx.restarted(), kept: ctx.kept_forwarding(), limit: None, started: 0, works, early: vec![],
        })
    }

    /// Start, configure and stop engines.
    fn sync(&mut self, now: Ms) {
        if self.wall == 0 {
            self.wall = unix_ms() - now as i64;
            self.started = now;
        }
        if !self.works {
            return self.subscribe(false);
        }
        let vrfs = &self.vrfs;
        let confs = &self.confs;
        let (keep, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut self.members)
            .into_iter()
            .partition(|m| confs.iter().any(|c| (c.instance, &c.vrf) == (m.name.0, &m.name.1)) && vrfs.get(&m.name.1).is_some_and(|v| v.id == m.e.vrf));
        self.members = keep;
        for mut m in gone {
            m.e.now = now;
            m.e.prepared = None;
            m.e.stop();
            self.act(&mut m);
            let mut b = RouteBatch::new(m.e.vrf);
            m.e.routes.table.keys().for_each(|p| b.withdraw(*p));
            let _ = self.rib.submit(b);
            let _ = self.rib.set_labels(m.e.sr.labels.keys().map(|l| (*l, None)).collect());
            m.e.areas.keys().for_each(|a| self.ted.publish(origin(&m, *a), None));
            for (a, n) in m.e.sr.blocks.all() {
                let _ = self.rib.release_labels(*a, *n);
            }
        }
        let mut fresh = false;
        for c in self.confs.clone() {
            let Some(vrf) = self.vrfs.get(&c.vrf) else { continue };
            let name = (c.instance, c.vrf.clone());
            let at = match self.members.iter().position(|m| m.name == name) {
                Some(i) => i,
                None => {
                    let mut e = Engine::new(self.v3, vrf.id, now, self.wall, unix_ms() as u64 ^ (c.instance as u64) << 40 ^ (vrf.id.0 as u64) << 20);
                    e.ldp_ready = &self.synced | &self.unconfirmed.0;
                    e.set_ted_wanted(self.ted.is_wanted());
                    e.set_auto_rid(vrf.router_id.map_or(0, u32::from));
                    self.resume(&name, &c, &mut e);
                    self.members.push(Member { name, e, socks: BTreeMap::new(), swept: false });
                    fresh = true;
                    self.members.len() - 1
                }
            };
            let m = &mut self.members[at];
            m.e.now = now;
            let before = m.e.conf.redist_protos();
            m.e.configure(c);
            for l in self.links.values() {
                if l.vrf == m.e.vrf && !m.e.links.contains_key(&l.ifindex) {
                    m.e.set_link(l.clone());
                }
            }
            fresh |= !m.e.conf.redist_protos().is_subset(&before);
        }
        self.subscribe(fresh);
        self.note();
        let limit = (!self.members.is_empty()).then(|| self.members.iter().filter_map(|m| m.e.conf.gr.restart).max());
        if limit.is_some() && limit != self.limit {
            self.limit = limit;
            let _ = self.rib.will_sweep(limit.flatten().map(|t| Duration::from_secs(t as u64)));
        }
        // Another engine, or none at all.
        if let Some(a) = self.api.as_mut().filter(|a| a.server.has_clients()) {
            match api_engine(&mut self.members) {
                Some(e) if e.has_api() => {}
                e => a.server.engine(e, false),
            }
        }
        self.api_send(now);
    }

    // ---- the OSPF API ----

    fn listen(&mut self) {
        self.api = self.api_at.and_then(|a| Listener::new(a).inspect_err(|e| module_api::error!("OSPF API on {a}: {e}")).ok());
    }

    fn api_open(&mut self, p: Pair, now: Ms) {
        let Some(a) = &mut self.api else { return };
        match a.open(p) {
            Ok(()) => {
                if let Some(e) = api_engine(&mut self.members).filter(|e| !e.has_api()) {
                    a.server.engine(Some(e), true);
                }
            }
            Err(e) => module_api::warn!("OSPF API: {e}"),
        }
        self.api_send(now);
    }

    fn api_close(&mut self, id: u32) {
        let Some(a) = &mut self.api else { return };
        a.drop_conn(id);
        let mut e = api_engine(&mut self.members);
        a.server.close(id, e.as_deref_mut());
        if let Some(e) = e {
            a.server.tell_types(e);
            e.set_api(a.server.has_clients());
        }
    }

    /// Is this one of its sockets? Then see what has come.
    fn api_readable(&mut self, fd: RawFd, now: Ms) -> bool {
        let Some(a) = &mut self.api else { return false };
        if a.is_listener(fd) {
            let h = self.handle.clone();
            a.accept(move |c| {
                let _ = h.post(move |p: &mut Proc, now| p.api_open(c, now));
            });
            return true;
        }
        let Some((id, all)) = a.read(fd) else { return false };
        for d in all {
            let mut e = api_engine(&mut self.members);
            let Some(a) = &mut self.api else { break };
            match d {
                Did::Request(kind, seq, body) => {
                    if let Some(e) = &mut e {
                        e.now = now;
                    }
                    a.server.request(id, kind, seq, &body, e.as_deref_mut());
                    if let Some(e) = e {
                        a.server.tell_types(e);
                    }
                }
                Did::Close => {
                    self.api_close(id);
                    break;
                }
            }
        }
        self.api_send(now);
        true
    }

    fn api_send(&mut self, now: Ms) {
        for id in self.api.as_mut().map_or(vec![], |a| a.send(now)) {
            module_api::warn!("OSPF API: a client does not read what we send");
            self.api_close(id);
        }
    }

    fn ted_wanted(&mut self, on: bool, now: Ms) {
        for m in &mut self.members {
            m.e.now = now;
            m.e.set_ted_wanted(on);
        }
    }

    /// Go on where our predecessor stopped, if its neighbors wait for us.
    fn resume(&mut self, name: &(u16, String), c: &Conf, e: &mut Engine) {
        let now = e.now;
        // Without graceful restart the RIB keeps the old routes for a while too.
        e.timers.set(T::Sweep, now + 60_000);
        let Some(period) = c.gr.restart else { return };
        let known = self.before.remove(&key(name));
        // Without a way for their packets the neighbors must not go on as if we were there.
        if !self.kept || now > self.started + 30_000 || !(self.v3 || c.opaque) {
            return;
        }
        match known {
            Some(Note { until: Some(t), period }) => {
                let left = t * 1000 - unix_ms();
                if left > 0 {
                    e.enter_restart(period, left as Ms, gr::SOFTWARE);
                }
            }
            // It had no time to say goodbye.
            Some(n) => e.enter_restart(n.period, n.period as Ms * 1000, gr::UNKNOWN),
            None if self.again => e.enter_restart(period, period as Ms * 1000, gr::UNKNOWN),
            None => {}
        }
        if let Some(r) = e.restart {
            // Not before the routes are complete.
            e.timers.set(T::Sweep, r.until + 60_000);
        }
    }

    /// Keep the file up to date.
    fn note(&mut self) {
        let wall = self.wall;
        let one = |m: &Member| {
            let until = m.e.prepared.filter(|_| m.e.is_prepared()).map(|p| (p.until as i64 + wall) / 1000);
            Some((key(&m.name), Note { period: m.e.conf.gr.restart?, until }))
        };
        let want: BTreeMap<String, Note> = self.members.iter().filter_map(one).collect();
        if want != self.noted {
            if let Err(e) = write_notes(&self.file, &want) {
                module_api::warn!("{}: {e}", self.file.display());
            }
            self.noted = want;
        }
    }

    /// Tell the neighbors that we will be back soon.
    fn prepare(&mut self, now: Ms) {
        for mut m in std::mem::take(&mut self.members) {
            m.e.now = now;
            m.e.prepare_restart();
            self.act(&mut m);
            self.members.push(m);
        }
        self.note();
        // The RIB has to keep the routes for as long.
        if let Some(t) = self.members.iter().filter_map(|m| m.e.prepared).map(|p| p.period).max() {
            let _ = self.rib.hold_routes(Duration::from_secs(t.max(300) as u64));
        }
    }

    fn subscribe(&mut self, again: bool) {
        let confs: Vec<&Conf> = if self.works { self.members.iter().map(|m| &m.e.conf).collect() } else { self.confs.iter().collect() };
        let want: BTreeSet<Proto> = confs.into_iter().flat_map(|c| c.redist_protos()).collect();
        if want != self.subscribed || again && !want.is_empty() {
            let s = |redistribute| Subscription { interfaces: true, vrfs: true, redistribute, ..Default::default() };
            // The RIB sends only what is new in the subscription.
            if again && !self.subscribed.is_disjoint(&want) {
                let _ = self.rib.subscribe(s(vec![]));
            }
            let _ = self.rib.subscribe(s(want.iter().copied().collect()));
            self.subscribed = want;
        }
    }

    /// Carry out what an engine wants.
    fn act(&mut self, m: &mut Member) {
        for o in std::mem::take(&mut m.e.out) {
            match o {
                Out::Send { ifindex, src, dst, pkt } => {
                    let Some(s) = self.socket(m, ifindex) else { continue };
                    if let Err(e) = s.send(src, dst, &pkt) {
                        if e.kind() == io::ErrorKind::WouldBlock {
                            // Retransmission takes care of it.
                            continue;
                        }
                        module_api::debug!("sending to {dst} on interface {ifindex}: {e}");
                    }
                }
                Out::Member { ifindex, group, on } => {
                    if let Some(s) = self.socket(m, ifindex) {
                        if let Err(e) = s.member(group, on) {
                            if on {
                                module_api::warn!("joining {group} on interface {ifindex}: {e}");
                            }
                        }
                    }
                }
                Out::Routes(b) => {
                    let _ = self.rib.submit(b);
                }
                Out::Reserve(a, n) => {
                    let _ = self.rib.reserve_labels(a, n);
                }
                Out::Release(a, n) => {
                    let _ = self.rib.release_labels(a, n);
                }
                Out::Labels(l) => {
                    let _ = self.rib.set_labels(l);
                }
                Out::Sweep => m.swept = true,
                Out::Ted(a, t) => self.ted.publish(origin(m, a), t),
                Out::Trap(t) => module_api::snmp::trap(t),
                Out::Api(e) => {
                    if let Some(a) = &mut self.api {
                        a.server.event(e);
                    }
                }
                Out::Bfd { ifindex, local, peer, conf } => self.session(m.e.vrf, ifindex, local, peer, conf),
            }
        }
    }

    fn socket<'a>(&self, m: &'a mut Member, ifindex: u32) -> Option<&'a OspfSocket> {
        if let std::collections::btree_map::Entry::Vacant(v) = m.socks.entry(ifindex) {
            let l = self.links.get(&ifindex)?;
            match OspfSocket::open(self.v3, &l.name, ifindex, m.e.vrf.0) {
                Ok(s) => drop(v.insert(s)),
                Err(e) => {
                    module_api::error!("cannot open a socket on {}: {e}", l.name);
                    return None;
                }
            }
        }
        m.socks.get(&ifindex)
    }

    fn session(&mut self, vrf: VrfId, ifindex: u32, local: IpAddr, peer: IpAddr, conf: Option<BfdConf>) {
        let params = conf.map(|c| {
            let mut p = SessionParams::default();
            if let Some(n) = &c.profile {
                p = p.profile(n);
            }
            if let Some((m, r, t)) = c.timers {
                p = p.intervals(m, r, t);
            }
            p
        });
        self.bfd.set(SessionKey::single_hop(peer, ifindex, vrf).local(local), params);
    }

    fn set_bfd(&mut self, b: Option<Arc<dyn Bfd>>) {
        let h = self.handle.clone();
        self.bfd.service(if self.v3 { "ospf6" } else { "ospf" }, b, move |k, up| {
            let _ = h.post(move |p: &mut Proc, now| p.bfd_event(k, up, now));
        });
    }

    /// LDP has come or gone. `replaced`: another process has taken the place of the last one.
    /// As that is no change, what is ready is so until the new one has had time to say it.
    fn ldp_service(&mut self, replaced: bool, now: Ms) {
        let old = std::mem::take(&mut self.synced);
        if replaced {
            self.unconfirmed.0.extend(old);
            self.unconfirmed.1 = now + CONFIRM;
        } else {
            old.into_iter().for_each(|i| self.ldp_sync(i, false, now));
            self.ldp_unconfirmed(now);
        }
    }

    fn ldp_unconfirmed(&mut self, now: Ms) {
        for i in std::mem::take(&mut self.unconfirmed.0) {
            self.ldp_sync(i, false, now);
        }
    }

    fn ldp_sync(&mut self, ifindex: u32, up: bool, now: Ms) {
        self.unconfirmed.0.remove(&ifindex);
        if up { self.synced.insert(ifindex) } else { self.synced.remove(&ifindex) };
        for m in &mut self.members {
            m.e.now = now;
            m.e.ldp_synced(ifindex, up);
        }
    }

    fn bfd_event(&mut self, k: SessionKey, up: bool, now: Ms) {
        for m in self.members.iter_mut().filter(|m| m.e.vrf == k.vrf) {
            m.e.now = now;
            if up { m.e.bfd_up(k.ifindex, k.peer) } else { m.e.bfd_down(k.ifindex, k.peer) }
        }
    }

    fn ldp_deadline(&self) -> Option<Ms> {
        (!self.unconfirmed.0.is_empty()).then_some(self.unconfirmed.1)
    }

    /// Everything, for another process.
    fn write(&self, to: &mut To) -> io::Result<()> {
        to.put("common", &Common { bfd_up: self.bfd.up(), before: self.before.clone(), again: self.again, kept: self.kept, started: self.started })?;
        for m in &self.members {
            m.e.export(to)?;
            to.put("swept", &Swept(m.swept))?;
            for (ifindex, s) in &m.socks {
                to.put_with("socket", &Handed { ifindex: *ifindex, origin: s.origin() }, &[s.as_fd()])?;
            }
        }
        self.api.as_ref().map_or(Ok(()), |a| a.export(to))
    }

    fn read(&mut self, from: &mut In, now: Ms) -> io::Result<()> {
        let odd = |why: String| io::Error::new(io::ErrorKind::InvalidData, why);
        let mut common: Option<Common> = None;
        let mut all: Vec<(Import, BTreeMap<u32, OspfSocket>, bool)> = vec![];
        let mut api: Option<Listener> = None;
        while let Some(mut r) = from.next()? {
            match (r.kind(), all.last_mut(), &mut api) {
                ("common", ..) => common = Some(r.get()?),
                ("engine", ..) => all.push((Import::new(&r)?, BTreeMap::new(), false)),
                ("api", ..) => api = Some(Listener::adopt(r)?),
                ("api client", _, Some(a)) => a.adopt_client(r)?,
                ("swept", Some(m), _) => m.2 = r.get::<Swept>()?.0,
                ("socket", Some(m), _) => {
                    let h: Handed = r.get()?;
                    m.1.insert(h.ifindex, OspfSocket::from_fd(r.fd()?, h.origin));
                }
                (_, Some(m), _) => {
                    if !m.0.read(&r)? {
                        r.unknown()?;
                    }
                }
                _ => r.unknown()?,
            }
        }
        let common = common.ok_or_else(|| odd("not from OSPF".into()))?;
        let mut members = vec![];
        for (i, socks, swept) in all {
            let h = &i.head;
            let name = (h.instance, h.vrf.clone());
            let c = self.confs.iter().find(|c| (c.instance, &c.vrf) == (name.0, &name.1)).ok_or_else(|| odd(format!("no configuration for instance {}", key(&name))))?;
            let vrf = self.vrfs.get(&name.1).filter(|v| v.id.0 == h.vrf_id).ok_or_else(|| odd(format!("VRF {} is another one now", name.1)))?;
            let around = Around {
                links: self.links.iter().filter(|(_, l)| l.vrf == vrf.id).map(|(i, l)| (*i, l.clone())).collect(),
                auto_rid: vrf.router_id.map_or(0, u32::from),
                redist: self.early.iter().filter(|e| e.0 == vrf.id).flat_map(|e| e.1.iter().cloned()).collect(),
                now, wall: self.wall, seed: unix_ms() as u64 ^ (name.0 as u64) << 40 ^ (h.vrf_id as u64) << 20,
            };
            members.push(Member { name, e: i.engine(c.clone(), around)?, socks, swept });
        }
        // From here on it works. Our BFD sessions must not be without a user when the old
        // process ends.
        self.early.clear();
        self.bfd.adopt(common.bfd_up);
        for m in &mut members {
            let (bfd, rest) = std::mem::take(&mut m.e.out).into_iter().partition(|o| matches!(o, Out::Bfd { .. }));
            m.e.out = bfd;
            self.act(m);
            m.e.out = rest;
        }
        (self.before, self.again, self.kept, self.started) = (common.before, common.again, common.kept, common.started);
        (self.members, self.api) = (members, api);
        // LDP may have told us more, or not yet everything.
        self.unconfirmed = (self.members.iter().flat_map(|m| m.e.ldp_ready.clone()).collect(), now + CONFIRM);
        std::mem::take(&mut self.synced).into_iter().for_each(|i| self.ldp_sync(i, true, now));
        Ok(())
    }

    /// Close the sockets of interfaces that are no longer in use.
    fn trim(&mut self) {
        for m in &mut self.members {
            let used: BTreeSet<u32> = m.e.ifs.values().map(|f| f.ifindex).collect();
            m.socks.retain(|i, _| used.contains(i));
        }
    }

    fn show(&mut self, a: &[&str], now: Ms) -> Option<String> {
        if a.contains(&"neighbor") {
            let all = self.bfd.info();
            for m in &mut self.members {
                m.e.bfd_info = all.iter().filter(|x| x.0.vrf == m.e.vrf).map(|(k, i)| ((k.ifindex, k.peer), i.clone())).collect();
            }
        }
        if self.v3 { crate::show6::show(&mut self.members, a, now) } else { crate::show::show(&mut self.members, a, now) }
    }

    fn clear(&mut self, a: &[&str], now: Ms) -> Option<String> {
        let a: Vec<&str> = a.iter().copied().filter(|x| x.parse::<u16>().is_err()).collect();
        for m in &mut self.members {
            m.e.now = now;
            match a.as_slice() {
                ["process"] => m.e.reset(),
                ["neighbor"] | ["interface", ..] => m.e.clear_neighbors(a.get(1).copied()),
                ["neighbor", r] => {
                    let r: std::net::Ipv4Addr = r.parse().ok()?;
                    m.e.clear_neighbor(r.into());
                }
                _ => return None,
            }
        }
        Some(String::new())
    }
}

impl rt::Engine for Proc {
    fn tick(&mut self, now: Ms) {
        if self.ldp_deadline().is_some_and(|d| d <= now) {
            self.ldp_unconfirmed(now);
        }
        for mut m in std::mem::take(&mut self.members) {
            if m.e.deadline().is_some_and(|d| d <= now) || !m.e.out.is_empty() {
                m.e.tick(now);
                self.act(&mut m);
            }
            self.members.push(m);
        }
        self.api_send(now);
        if self.members.iter().any(|m| m.swept) && self.members.iter().all(|m| m.swept || !m.e.timers.active(T::Sweep)) {
            self.members.iter_mut().for_each(|m| m.swept = false);
            let _ = self.rib.sweep();
        }
    }

    fn deadline(&self) -> Option<Ms> {
        let api = self.api.as_ref().and_then(|a| a.deadline());
        self.members.iter().filter_map(|m| m.e.deadline()).chain(api).chain(self.ldp_deadline()).min()
    }

    fn rib_event(&mut self, ev: RibEvent, now: Ms) {
        for m in &mut self.members {
            m.e.now = now;
        }
        match ev {
            RibEvent::Interface(i) => {
                for m in &mut self.members {
                    m.e.set_link(i.clone());
                }
                self.links.insert(i.ifindex, i);
                self.trim();
            }
            RibEvent::InterfaceGone { ifindex, .. } => {
                self.links.remove(&ifindex);
                for m in &mut self.members {
                    m.e.del_link(ifindex);
                }
                self.trim();
            }
            RibEvent::Vrf(v) => {
                for m in self.members.iter_mut().filter(|m| m.e.vrf == v.id) {
                    m.e.set_auto_rid(v.router_id.map_or(0, u32::from));
                }
                let new = self.vrfs.get(&v.name).is_none_or(|o| o.id != v.id);
                self.vrfs.insert(v.name.clone(), v);
                if new {
                    self.sync(now);
                }
            }
            RibEvent::VrfGone { name, .. } => {
                self.vrfs.remove(&name);
                self.sync(now);
            }
            RibEvent::Labels { start, size } => {
                for m in &mut self.members {
                    m.e.sr_reserved(start, size);
                }
            }
            RibEvent::LabelFailed { label, error } => module_api::warn!("label {label}: {error}"),
            RibEvent::Redistribute { vrf, routes } => {
                for m in self.members.iter_mut().filter(|m| m.e.vrf == vrf) {
                    m.e.redistributed(routes.clone());
                }
                if !self.works {
                    self.early.push((vrf, routes));
                }
            }
            _ => {}
        }
    }

    fn fds(&self, out: &mut Vec<RawFd>) {
        out.extend(self.members.iter().flat_map(|m| m.socks.values().map(|s| s.fd())));
        if let Some(a) = &self.api {
            a.fds(out);
        }
    }

    fn readable(&mut self, fd: RawFd, now: Ms) {
        if self.api_readable(fd, now) {
            return;
        }
        for m in &mut self.members {
            let Some((ifindex, s)) = m.socks.iter().find(|(_, s)| s.fd() == fd) else { continue };
            m.e.now = now;
            // Bounded, for the sake of the other sockets and timers.
            for _ in 0..256 {
                match s.recv(&mut self.buf) {
                    Ok((meta, pkt)) => m.e.rx(*ifindex, meta.src, meta.dst, pkt),
                    Err(e) if e.kind() == io::ErrorKind::InvalidData => {}
                    Err(_) => break,
                }
            }
            return;
        }
    }

    fn stop(&mut self, now: Ms) {
        for mut m in std::mem::take(&mut self.members) {
            m.e.now = now;
            m.e.stop();
            self.act(&mut m);
            if !m.e.is_prepared() {
                self.noted.remove(&key(&m.name));
            }
        }
        // What is left tells our successor what to expect.
        let _ = write_notes(&self.file, &self.noted);
    }

    // ---- another process takes over ----

    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }

    fn export(&mut self, to: &mut To, now: Ms) -> Result<(), String> {
        // So that nothing is left half done.
        for _ in 0..10 {
            if self.deadline().is_none_or(|d| d > now) {
                break;
            }
            self.tick(now);
        }
        for m in &mut self.members {
            m.e.now = now;
        }
        self.write(to).map_err(|e| e.to_string())
    }

    fn overlap(&mut self, now: Ms) {
        for mut m in std::mem::take(&mut self.members) {
            m.e.greet(now);
            self.act(&mut m);
            self.members.push(m);
        }
    }

    fn overlap_deadline(&self) -> Option<Ms> {
        self.members.iter().filter_map(|m| m.e.next_hello()).map(|h| h.1).min()
    }

    fn adopt(&mut self, from: &mut In, now: Ms) -> Result<(), String> {
        self.read(from, now).map_err(|e| e.to_string())
    }

    fn go(&mut self, now: Ms) {
        self.works = true;
        for mut m in std::mem::take(&mut self.members) {
            m.e.now = now;
            self.act(&mut m);
            self.members.push(m);
        }
        self.sync(now);
        // If the old one had no engines.
        for (vrf, routes) in std::mem::take(&mut self.early) {
            self.rib_event(RibEvent::Redistribute { vrf, routes }, now);
        }
        self.ted.offer();
        if self.api.is_none() {
            self.listen();
        }
    }
}
