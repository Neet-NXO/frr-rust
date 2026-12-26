//! IS-IS and OpenFabric as modules: configuration, sockets and services.

use crate::conf::{compile, Conf, SCHEMA};
use crate::engine::{Engine, Kind, Out, Redistributed, ALL_IS, ALL_L1, ALL_L2};
use crate::srv6::Pool;
use crate::state::{invalid, Area};
use crate::tlv::SysId;
use bfd_api::{Bfd, SessionKey, SessionParams};
use filter::Filters;
use igp::cfg::{Schema, Tree};
use igp::inst::{BfdSessions, Inst, Protocol};
use igp::mib::Mib;
use igp::rt::{self, Handle};
use igp::sock::IsisSocket;
use igp::ted::Publisher;
use igp::timer::Ms;
use ldp_api::{Asking, LdpSync, RemoteLabels, Tunnel};
use module_api::handover::{In, Out as Successor};
use module_api::{Command, ConfigLine, Context, Demand, Instance, Module, Need, Section, Services};
use rib_api::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv6Addr};
use std::os::fd::{AsFd, RawFd};
use std::sync::mpsc::{channel, Receiver};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

/// How long neighbours certainly have patience. Hellos go on meanwhile.
const LIMIT: Duration = Duration::from_secs(10);

/// `router isis`.
pub struct Isis;
/// `router openfabric`.
pub struct OpenFabric;

impl Module for Isis {
    fn name(&self) -> &'static str {
        "isis"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::ISIS
    }
    fn demand(&self) -> Option<Demand> {
        Some(Demand { need: |l| need(false, l), word: None })
    }
    fn handover_format(&self) -> u32 {
        1
    }
    fn handover_limit(&self) -> Duration {
        LIMIT
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(Variant { fabric: false }, ctx)))
    }
}

impl Module for OpenFabric {
    fn name(&self) -> &'static str {
        "openfabric"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::FABRIC
    }
    fn demand(&self) -> Option<Demand> {
        Some(Demand { need: |l| need(true, l), word: None })
    }
    fn handover_format(&self) -> u32 {
        1
    }
    fn handover_limit(&self) -> Duration {
        LIMIT
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(Variant { fabric: true }, ctx)))
    }
}

#[derive(Clone)]
struct Variant {
    fabric: bool,
}

impl Variant {
    fn name(&self) -> &'static str {
        if self.fabric { "openfabric" } else { "isis" }
    }
}

/// Interfaces have settings for IS-IS without IS-IS.
fn need(fabric: bool, l: &ConfigLine) -> Need {
    let v = Variant { fabric };
    let w = l.words().1;
    match l.section() {
        _ if l.top().starts_with(&["router", v.name()]) => Need::Run,
        _ if !v.ours(l) || w[0] == "interface" => Need::No,
        // OSPF has them too.
        Section::Top | Section::LinkParams => Need::Shared,
        Section::Interface if w[0] == "link-params" => Need::Shared,
        _ => Need::Judge,
    }
}

impl Protocol for Variant {
    type Conf = Conf;
    type Proc = Proc;

    fn schema(&self) -> &'static Schema {
        &SCHEMA
    }

    fn ours(&self, l: &ConfigLine) -> bool {
        let (_, w) = l.words();
        let me = self.name();
        match l.section() {
            Section::Top => match w[..] {
                ["router", x, ..] => x == me,
                ["interface", ..] => true,
                ["affinity-map", ..] => !self.fabric,
                _ => false,
            },
            Section::Isis | Section::IsisFlexAlgo | Section::IsisSrv6 | Section::IsisSrv6Msd => !self.fabric,
            Section::OpenFabric => self.fabric,
            Section::Interface => match w[..] {
                ["link-params"] => !self.fabric,
                ["ip" | "ipv6", "router", x, ..] | [x, ..] => x == me,
                _ => false,
            },
            Section::LinkParams => !self.fabric,
            _ => false,
        }
    }

    fn compile(&self, t: &Tree, filters: &Arc<Filters>, bad: &mut Vec<String>) -> Vec<Conf> {
        compile(self.fabric, t, filters, bad)
    }

    fn make(&self, ctx: &Context, h: Handle<Proc>) -> io::Result<Proc> {
        Proc::new(self.fabric, ctx, h)
    }

    fn watch(&self, ctx: &Context, h: &Handle<Proc>) -> Vec<module_api::Subscription> {
        let (b, l) = (h.clone(), h.clone());
        // Ends with the next service, or with the module.
        let watching: Mutex<Option<Box<dyn Send + Sync>>> = Mutex::new(None);
        vec![
            ctx.services().watch::<dyn Bfd>(move |s| {
                let _ = b.post(move |p: &mut Proc, _| p.set_bfd(s));
            }),
            ctx.services().watch::<dyn LdpSync>(move |s| {
                // Nothing of the old one may come after this.
                let old = watching.lock().unwrap_or_else(PoisonError::into_inner).take();
                drop(old);
                let gone = s.is_none();
                let _ = l.post(move |p: &mut Proc, now| if gone { p.ldp_gone(now) } else { p.ldp_replaced(now) });
                let sink = l.clone();
                let asking = s.as_ref().map(|s| {
                    let sink = l.clone();
                    s.remote_labels(Box::new(move |t, x| {
                        let _ = sink.post(move |p: &mut Proc, now| p.ldp_labels(t, x, now));
                    }))
                });
                let _ = l.post(|p: &mut Proc, _| p.set_ldp(asking));
                let w = s.map(|s| {
                    s.watch(Box::new(move |i, up| {
                        let _ = sink.post(move |p: &mut Proc, now| p.ldp_sync(i, up, now));
                    }))
                });
                *watching.lock().unwrap_or_else(PoisonError::into_inner) = w;
            }),
        ]
    }

    fn apply(p: &mut Proc, confs: Vec<Conf>, now: Ms) {
        p.confs = confs;
        p.sync(now);
    }

    fn command(&self, w: &[&str]) -> Option<Vec<String>> {
        let me = self.name();
        let r = match w {
            [v @ ("show" | "clear"), x, r @ ..] if *x == me => [&[*v], r].concat(),
            ["show", "ip" | "ipv6", x, r @ ..] if *x == me => [&["show"], r].concat(),
            ["debug", x, ..] | ["no", "debug", x, ..] if *x == me => vec![],
            _ => return None,
        };
        Some(r.into_iter().map(str::to_string).collect())
    }

    fn run(p: &mut Proc, w: &[&str], now: Ms) -> Option<String> {
        for m in &mut p.members {
            m.e.now = now;
        }
        // `vrf` can be in front of every command.
        let (vrf, w) = match w {
            [v, "vrf", n, r @ ..] => (*n, [&[*v], r].concat()),
            w => ("default", w.to_vec()),
        };
        let mut chosen: Vec<&mut Member> = p.members.iter_mut().filter(|m| vrf == "all" || m.name.1 == vrf).collect();
        if w[0] == "show" {
            let engines: Vec<&Engine> = chosen.iter().map(|m| &m.e).collect();
            return crate::show::show(&engines, &w[1..]);
        }
        let who: Option<&str> = match w[1..] {
            ["neighbor"] => None,
            ["neighbor", n] => Some(n),
            [] => {
                chosen.iter_mut().for_each(|m| m.e.restart());
                return Some(String::new());
            }
            _ => return None,
        };
        for m in &mut chosen {
            match who {
                None => m.e.clear_neighbors(None),
                Some(n) => match m.e.find_system(n) {
                    Some(s) => m.e.clear_neighbors(Some(s)),
                    None => return Some(format!("Invalid system id {n}\n")),
                },
            }
        }
        Some(String::new())
    }

    fn mib(&self) -> Vec<Mib<Proc>> {
        if self.fabric {
            return vec![];
        }
        vec![crate::mib::mib(|p: &mut Proc| p.members.iter().find(|m| m.e.vrf == VrfId::DEFAULT).map(|m| &m.e))]
    }

    fn hostname(p: &mut Proc, name: Option<String>, now: Ms) {
        p.hostname = name.unwrap_or_else(system_name);
        for m in &mut p.members {
            m.e.now = now;
            m.e.set_hostname(&p.hostname);
        }
    }
}

fn system_name() -> String {
    std::fs::read_to_string("/proc/sys/kernel/hostname").map(|s| s.trim().to_string()).unwrap_or_default()
}

/// One area and its sockets.
pub struct Member {
    /// Tag and VRF.
    pub name: (String, String),
    pub e: Engine,
    socks: BTreeMap<u32, IsisSocket>,
}

/// What is not the matter of one area only, for the process that takes the place of this one.
/// The fields are a format, as in `engine`.
#[derive(Serialize, Deserialize)]
struct Head {
    sweep: Option<Ms>,
    /// Whether there was BFD, and its sessions that were up.
    bfd: bool,
    up: BTreeSet<SessionKey>,
    synced: BTreeSet<u32>,
    remote: BTreeMap<Tunnel, RemoteLabels>,
    pool: Pool,
}

/// How long the RIB and BFD may take to answer between two processes.
const ANSWER: Duration = Duration::from_secs(2);
/// After this time what a new LDP has not repeated is no longer true.
const DOUBT: Ms = 5000;

/// Everything on the protocol's thread.
pub struct Proc {
    fabric: bool,
    /// The old process works still. There are no members until it has stopped.
    waits: bool,
    /// Routes from elsewhere that have come until then.
    early: BTreeMap<VrfId, Redistributed>,
    hostname: String,
    services: Services,
    rib: Arc<dyn RibClient>,
    /// The RIB has done everything that it was told until [`LAST`].
    done: Receiver<()>,
    handle: Handle<Proc>,
    wall: i64,
    links: BTreeMap<u32, InterfaceInfo>,
    vrfs: BTreeMap<String, VrfInfo>,
    confs: Vec<Conf>,
    pub members: Vec<Member>,
    subscribed: BTreeSet<Proto>,
    bfd: BfdSessions,
    has_bfd: bool,
    /// Interfaces on which LDP is ready.
    synced: BTreeSet<u32>,
    /// For labels of distant routers: LDP, what each area wants, and what is known.
    ldp: Option<Box<dyn Asking>>,
    wanted: BTreeMap<(String, String), BTreeSet<Tunnel>>,
    remote: BTreeMap<Tunnel, RemoteLabels>,
    /// What only an LDP before this one has said, and until when that is good enough.
    doubt: Option<(Ms, BTreeSet<u32>, BTreeSet<Tunnel>)>,
    /// For SRv6: the locators, functions in use, and segments of each area and of all.
    locators: BTreeMap<String, Locator>,
    pool: Arc<Mutex<Pool>>,
    segments: BTreeMap<(String, String), BTreeMap<Ipv6Addr, SidAction>>,
    sids: BTreeMap<Ipv6Addr, SidAction>,
    /// Not before this process works.
    ted: Option<Publisher>,
    buf: Vec<u8>,
    /// After a restart: when the RIB may forget what is still missing. IS-IS itself
    /// has no graceful restart, as in FRR.
    sweep: Option<Ms>,
}

/// Watch a neighbour, or with `None` no longer.
fn set_bfd(to: &mut BfdSessions, vrf: VrfId, ifindex: u32, (local, peer): (IpAddr, IpAddr), conf: Option<Option<String>>) {
    let params = conf.map(|profile| match profile {
        Some(n) => SessionParams::default().profile(&n),
        None => SessionParams::default(),
    });
    to.set(SessionKey::single_hop(peer, ifindex, vrf).local(local), params);
}

fn origin(m: &Member, area: u32) -> ted_api::Origin {
    let protocol = if m.e.conf.fabric { ted_api::Protocol::Fabric } else { ted_api::Protocol::Isis };
    ted_api::Origin { protocol, instance: m.name.0.clone(), vrf: m.e.vrf, area }
}

/// Asks the RIB for an answer that is not for the thread of the protocol, as that waits for it.
const LAST: u64 = u64::MAX;

fn unix_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

impl Proc {
    fn new(fabric: bool, ctx: &Context, handle: Handle<Proc>) -> io::Result<Proc> {
        let h = handle.clone();
        let (tx, done) = channel();
        let event = move |ev| match ev {
            RibEvent::Synced(LAST) => tx.send(()).unwrap_or_default(),
            ev => h.rib_event(ev),
        };
        let rib = ctx.connect_rib(if fabric { Proto::OpenFabric } else { Proto::Isis }, Box::new(event)).map_err(io::Error::other)?;
        rib.subscribe(Subscription { interfaces: true, vrfs: true, locators: !fabric, ..Default::default() }).map_err(io::Error::other)?;
        let mut p = Proc {
            fabric, waits: ctx.takes_over(), early: BTreeMap::new(), hostname: system_name(), services: ctx.services().clone(), rib, done, handle, wall: 0, links: BTreeMap::new(), vrfs: BTreeMap::new(), confs: vec![], members: vec![],
            subscribed: BTreeSet::new(), bfd: BfdSessions::default(), has_bfd: false, synced: BTreeSet::new(), ldp: None, segments: BTreeMap::new(), sids: BTreeMap::new(), ted: None, pool: Default::default(), locators: BTreeMap::new(), wanted: BTreeMap::new(), remote: BTreeMap::new(), doubt: None, buf: vec![0; 65536],
            sweep: None,
        };
        if !p.waits {
            p.offer_ted();
        }
        Ok(p)
    }

    fn offer_ted(&mut self) {
        let h = self.handle.clone();
        let wanted = move |on| {
            let _ = h.post(move |p: &mut Proc, now| p.ted_wanted(on, now));
        };
        self.ted = Some(if self.fabric { Publisher::new::<{ ted_api::FABRIC }>(&self.services, wanted) } else { Publisher::new::<{ ted_api::ISIS }>(&self.services, wanted) });
    }

    fn publish(&self, o: ted_api::Origin, t: Option<ted_api::Topology>) {
        if let Some(p) = &self.ted {
            p.publish(o, t);
        }
    }

    /// Start, configure and stop engines.
    fn sync(&mut self, now: Ms) {
        if self.waits {
            return self.subscribe(false);
        }
        if self.wall == 0 {
            self.wall = unix_ms() - now as i64;
            // The neighbours do not know that we have restarted, nor do we know when all is there.
            self.sweep = Some(now + 60_000);
            let _ = self.rib.will_sweep(None);
        }
        let (vrfs, confs) = (&self.vrfs, &self.confs);
        let (keep, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut self.members)
            .into_iter()
            .partition(|m| confs.iter().any(|c| (&c.tag, &c.vrf) == (&m.name.0, &m.name.1)) && vrfs.get(&m.name.1).is_some_and(|v| v.id == m.e.vrf));
        self.members = keep;
        for mut m in gone {
            m.e.now = now;
            m.e.stop();
            self.act(&mut m);
            let mut b = RouteBatch::new(m.e.vrf);
            m.e.installed.keys().for_each(|p| b.withdraw(*p));
            let _ = self.rib.submit(b);
            let _ = self.rib.set_labels(m.e.sr.labels.keys().map(|l| (*l, None)).collect());
            [1, 2].into_iter().for_each(|l| self.publish(origin(&m, l), None));
            if self.segments.remove(&m.name).is_some() {
                self.set_sids();
            }
            if self.wanted.remove(&m.name).is_some() {
                self.ask_ldp();
            }
            for (a, n) in m.e.sr.blocks.all() {
                let _ = self.rib.release_labels(*a, *n);
            }
        }
        let mut fresh = false;
        for c in self.confs.clone() {
            let Some(vrf) = self.vrfs.get(&c.vrf) else { continue };
            let name = (c.tag.clone(), c.vrf.clone());
            let at = match self.members.iter().position(|m| m.name == name) {
                Some(i) => i,
                None => {
                    self.members.push(Member { e: self.engine(vrf, self.members.len(), now), name, socks: BTreeMap::new() });
                    self.members.len() - 1
                }
            };
            let m = &mut self.members[at];
            m.e.now = now;
            if m.e.conf != c {
                fresh |= !c.redist_protos().is_subset(&m.e.conf.redist_protos());
                m.e.configure(c);
            }
            self.synced.iter().for_each(|i| m.e.ldp_synced(*i, true));
        }
        self.trim();
        self.subscribe(fresh);
    }

    /// One that has everything but its configuration. `n`: how many there are already.
    fn engine(&self, vrf: &VrfInfo, n: usize, now: Ms) -> Engine {
        let seed = unix_ms() as u64 ^ (n as u64) << 40 ^ (vrf.id.0 as u64) << 20;
        let mut e = Engine::new(vrf.id, now, self.wall, seed);
        e.set_hostname(&self.hostname);
        e.set_router_id(vrf.router_id);
        e.set_ted_wanted(self.ted.as_ref().is_some_and(|t| t.is_wanted()));
        e.srv6.pool = self.pool.clone();
        e.srv6.locators = self.locators.clone();
        self.links.values().filter(|l| l.vrf == vrf.id).for_each(|l| e.set_link(l.clone()));
        e
    }

    /// `again`: all routes from elsewhere are needed, also those that have come before. As
    /// the RIB sends only those of protocols that are new, none are wanted first.
    fn subscribe(&mut self, again: bool) {
        let want: BTreeSet<Proto> = self.confs.iter().flat_map(|c| c.redist_protos()).collect();
        let again = again && want.intersection(&self.subscribed).next().is_some();
        if want == self.subscribed && !again {
            return;
        }
        for protos in [again.then(Vec::new), Some(want.iter().copied().collect())].into_iter().flatten() {
            let s = Subscription { interfaces: true, vrfs: true, locators: !self.fabric, redistribute: protos, ..Default::default() };
            let _ = self.rib.subscribe(s);
        }
        self.subscribed = want;
    }

    fn all_sids(&self) -> BTreeMap<Ipv6Addr, SidAction> {
        self.segments.values().flatten().map(|(s, a)| (*s, *a)).collect()
    }

    /// Tell the RIB about segments that are new, changed or in no instance any more.
    fn set_sids(&mut self) {
        let want = self.all_sids();
        for s in self.sids.keys().filter(|s| !want.contains_key(s)) {
            let _ = self.rib.set_sid(*s, None);
        }
        for (s, a) in want.iter().filter(|(s, a)| self.sids.get(s) != Some(a)) {
            let _ = self.rib.set_sid(*s, Some(*a));
        }
        self.sids = want;
    }

    fn ted_wanted(&mut self, on: bool, now: Ms) {
        for m in &mut self.members {
            m.e.now = now;
            m.e.set_ted_wanted(on);
        }
    }

    fn locator(&mut self, name: &str, l: Option<Locator>, now: Ms) {
        for m in &mut self.members {
            m.e.now = now;
            m.e.set_locator(name, l.clone());
        }
        match l {
            Some(l) => drop(self.locators.insert(name.into(), l)),
            None => drop(self.locators.remove(name)),
        }
    }

    /// Carry out what an engine wants.
    fn act(&mut self, m: &mut Member) {
        for o in std::mem::take(&mut m.e.out) {
            match o {
                Out::Send { ifindex, dst, pdu } => {
                    let Some(s) = m.socks.get(&ifindex) else { continue };
                    if let Err(e) = s.send(dst, &pdu) {
                        module_api::debug!("sending on interface {ifindex}: {e}");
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
                Out::Sids(s) => {
                    self.segments.insert(m.name.clone(), s);
                    self.set_sids();
                }
                Out::Ted(l, t) => self.publish(origin(m, l as u32), t),
                Out::Trap(t) => module_api::snmp::trap(t),
                // LDP runs in the default VRF only.
                Out::Remote(want) if m.e.vrf == VrfId::DEFAULT => {
                    for t in &want {
                        m.e.remote_labels(*t, self.remote.get(t).cloned());
                    }
                    self.wanted.insert(m.name.clone(), want);
                    self.ask_ldp();
                }
                Out::Remote(_) => {}
                Out::Labels(l) => {
                    let _ = self.rib.set_labels(l);
                }
                Out::Bfd { ifindex, local, peer, conf } => set_bfd(&mut self.bfd, m.e.vrf, ifindex, (local, peer), conf),
            }
        }
    }

    /// Sockets for the circuits in use, and no others.
    fn trim(&mut self) {
        for m in &mut self.members {
            let e = &m.e;
            let used = |i: &u32| e.circuits.get(i).is_some_and(|c| c.active());
            m.socks.retain(|i, _| used(i));
            for c in e.circuits.values().filter(|c| c.active()) {
                if m.socks.contains_key(&c.ifindex) {
                    continue;
                }
                let groups: &[[u8; 6]] = if c.kind == Kind::P2p { &[ALL_IS, ALL_L1, ALL_L2] } else { &[ALL_L1, ALL_L2] };
                match IsisSocket::open(c.ifindex, groups) {
                    Ok(s) => drop(m.socks.insert(c.ifindex, s)),
                    Err(x) => module_api::error!("cannot open a socket on {}: {x}", c.name),
                }
            }
        }
    }

    fn set_bfd(&mut self, b: Option<Arc<dyn Bfd>>) {
        let h = self.handle.clone();
        self.has_bfd = b.is_some();
        self.bfd.service(if self.fabric { "openfabric" } else { "isis" }, b, move |k, up| {
            if !up {
                let _ = h.post(move |p: &mut Proc, now| p.bfd_down(k, now));
            }
        });
    }

    fn bfd_down(&mut self, k: SessionKey, now: Ms) {
        for m in self.members.iter_mut().filter(|m| m.e.vrf == k.vrf) {
            m.e.now = now;
            m.e.bfd_down(k.ifindex, k.peer);
        }
    }

    fn ldp_sync(&mut self, ifindex: u32, up: bool, now: Ms) {
        if let Some(d) = &mut self.doubt {
            d.1.remove(&ifindex);
        }
        if up { self.synced.insert(ifindex) } else { self.synced.remove(&ifindex) };
        for m in &mut self.members {
            m.e.now = now;
            m.e.ldp_synced(ifindex, up);
        }
    }

    fn set_ldp(&mut self, l: Option<Box<dyn Asking>>) {
        self.ldp = l;
        self.ask_ldp();
    }

    /// Tell LDP which labels of distant routers we need.
    fn ask_ldp(&mut self) {
        let all: BTreeSet<Tunnel> = self.wanted.values().flatten().copied().collect();
        self.remote.retain(|t, _| all.contains(t));
        if let Some(l) = &self.ldp {
            l.want(all);
        }
    }

    fn ldp_labels(&mut self, t: Tunnel, l: Option<RemoteLabels>, now: Ms) {
        if let Some(d) = &mut self.doubt {
            d.2.remove(&t);
        }
        if !self.wanted.values().any(|w| w.contains(&t)) {
            return;
        }
        match &l {
            Some(l) => drop(self.remote.insert(t, l.clone())),
            None => drop(self.remote.remove(&t)),
        }
        for m in self.members.iter_mut().filter(|m| m.e.vrf == VrfId::DEFAULT) {
            m.e.now = now;
            m.e.remote_labels(t, l.clone());
        }
    }

    /// There is another LDP. As a rule everything is as it was, and it says so soon.
    fn ldp_replaced(&mut self, now: Ms) {
        self.ldp = None;
        self.doubt = Some((now + DOUBT, self.synced.clone(), self.remote.keys().copied().collect()));
    }

    /// Forget what has not been confirmed.
    fn end_doubt(&mut self, now: Ms) {
        let Some((_, synced, remote)) = self.doubt.take_if(|d| d.0 <= now) else { return };
        synced.into_iter().for_each(|i| self.ldp_sync(i, false, now));
        remote.into_iter().for_each(|t| self.ldp_labels(t, None, now));
    }

    fn ldp_gone(&mut self, now: Ms) {
        self.ldp = None;
        self.doubt = None;
        self.remote.clear();
        for m in &mut self.members {
            m.e.now = now;
            m.e.remote_reset();
        }
        for i in std::mem::take(&mut self.synced) {
            self.ldp_sync(i, false, now);
        }
    }
}

/// Between two processes.
impl Proc {
    fn write(&self, to: &mut Successor) -> io::Result<()> {
        to.put("head", &Head {
            sweep: self.sweep, bfd: self.has_bfd, up: self.bfd.up(), synced: self.synced.clone(), remote: self.remote.clone(),
            pool: self.pool.lock().unwrap_or_else(PoisonError::into_inner).clone(),
        })?;
        for m in &self.members {
            m.e.export(to)?;
            for (i, s) in &m.socks {
                to.put_with("socket", i, &[s.as_fd()])?;
            }
        }
        Ok(())
    }

    fn read(&mut self, from: &mut In, now: Ms) -> io::Result<(Head, Vec<Member>)> {
        let head: Head = from.next()?.filter(|r| r.kind() == "head").ok_or_else(|| invalid("no head"))?.get()?;
        let mut all: Vec<Member> = vec![];
        while let Some(mut r) = from.next()? {
            if r.kind() == "area" {
                let a: Area = r.get()?;
                let c = self.confs.iter().find(|c| (&c.tag, &c.vrf) == (&a.tag, &a.vrf));
                let (c, vrf) = c.zip(self.vrfs.get(&a.vrf)).ok_or_else(|| invalid(format!("there is no area {} in VRF {} here", a.tag, a.vrf)))?;
                let mut e = self.engine(vrf, all.len(), now);
                e.conf = c.clone();
                e.wall = unix_ms() - now as i64;
                let alone = self.confs.iter().filter(|x| x.vrf == a.vrf).count() == 1;
                e.redist = if alone { self.early.remove(&vrf.id) } else { self.early.get(&vrf.id).cloned() }.unwrap_or_default();
                e.adopt_area(a)?;
                all.push(Member { name: (c.tag.clone(), c.vrf.clone()), e, socks: BTreeMap::new() });
                continue;
            }
            let m = all.last_mut().ok_or_else(|| invalid(format!("{} without an area", r.kind())))?;
            if r.kind() == "socket" {
                let i = r.get()?;
                m.socks.insert(i, IsisSocket::from_fd(r.fd()?, i));
            } else {
                m.e.adopt(&r)?;
            }
        }
        all.iter_mut().for_each(|m| m.e.derive(now));
        Ok((head, all))
    }

    /// Ask BFD for the sessions of the old process before that leaves, or they would end.
    fn keep_bfd(&mut self, up: BTreeSet<SessionKey>) -> Result<(), &'static str> {
        self.bfd.adopt(up);
        for m in &self.members {
            for c in m.e.circuits.values() {
                for (local, peer) in c.adjs.values().filter_map(|a| a.bfd) {
                    set_bfd(&mut self.bfd, m.e.vrf, c.ifindex, (local, peer), Some(c.conf.bfd_profile.clone()));
                }
            }
        }
        let t0 = std::time::Instant::now();
        while !self.bfd.confirmed() {
            if t0.elapsed() > ANSWER {
                return Err("BFD does not answer");
            }
            std::thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

impl rt::Engine for Proc {
    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.rib)
    }

    fn export(&mut self, to: &mut Successor, now: Ms) -> Result<(), String> {
        // Nobody is taken for dead whose hello has waited.
        let mut fds = vec![];
        self.fds(&mut fds);
        fds.into_iter().for_each(|fd| self.readable(fd, now));
        for mut m in std::mem::take(&mut self.members) {
            m.e.tick(now);
            self.act(&mut m);
            self.members.push(m);
        }
        self.write(to).map_err(|e| e.to_string())?;
        // What the successor says must not be overtaken by what we have said.
        self.done.try_iter().for_each(drop);
        let r = self.rib.sync(LAST).is_ok() && self.done.recv_timeout(ANSWER).is_ok();
        r.then_some(()).ok_or_else(|| "the RIB does not answer".into())
    }

    fn overlap(&mut self, now: Ms) {
        for mut m in std::mem::take(&mut self.members) {
            m.e.overlap(now);
            self.act(&mut m);
            self.members.push(m);
        }
    }

    fn overlap_deadline(&self) -> Option<Ms> {
        self.members.iter().filter_map(|m| m.e.overlap_deadline()).min()
    }

    fn adopt(&mut self, from: &mut In, now: Ms) -> Result<(), String> {
        let (head, all) = self.read(from, now).map_err(|e| e.to_string())?;
        if head.bfd && !self.has_bfd {
            return Err("there is no BFD yet".into());
        }
        *self.pool.lock().unwrap_or_else(PoisonError::into_inner) = head.pool;
        (self.members, self.sweep, self.wall) = (all, head.sweep, unix_ms() - now as i64);
        for m in &self.members {
            if !m.e.srv6.sids.is_empty() {
                self.segments.insert(m.name.clone(), m.e.srv6.sids.clone());
            }
            if m.e.vrf == VrfId::DEFAULT && !m.e.asked.is_empty() {
                self.wanted.insert(m.name.clone(), m.e.asked.clone());
            }
        }
        self.sids = self.all_sids();
        self.doubt = Some((now + DOUBT, head.synced.difference(&self.synced).copied().collect(), head.remote.keys().copied().collect()));
        self.synced.extend(head.synced);
        self.remote = head.remote;
        self.ask_ldp();
        self.keep_bfd(head.up).map_err(str::to_string)
    }

    fn go(&mut self, now: Ms) {
        self.waits = false;
        self.offer_ted();
        self.members.iter_mut().for_each(|m| m.e.go(now));
        self.sync(now);
        self.early.clear();
    }

    fn tick(&mut self, now: Ms) {
        for mut m in std::mem::take(&mut self.members) {
            if m.e.deadline().is_some_and(|d| d <= now) || !m.e.out.is_empty() {
                m.e.tick(now);
                self.act(&mut m);
            }
            self.members.push(m);
        }
        if self.sweep.is_some_and(|t| t <= now) {
            self.sweep = None;
            let _ = self.rib.sweep();
        }
        self.end_doubt(now);
    }

    fn deadline(&self) -> Option<Ms> {
        self.members.iter().filter_map(|m| m.e.deadline()).chain(self.sweep).chain(self.doubt.as_ref().map(|d| d.0)).min()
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
                    m.e.set_router_id(v.router_id);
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
            RibEvent::Locator(l) => self.locator(&l.name.clone(), Some(l), now),
            RibEvent::LocatorGone { name } => self.locator(&name, None, now),
            RibEvent::SidFailed { sid, error } => module_api::warn!("segment {sid}: {error}"),
            RibEvent::LabelFailed { label, error } => module_api::warn!("label {label}: {error}"),
            RibEvent::Redistribute { vrf, routes } if self.waits => {
                let all = self.early.entry(vrf).or_default();
                routes.into_iter().for_each(|r| crate::orig::learn(all, r.prefix, r.proto, r.route));
            }
            RibEvent::Redistribute { vrf, routes } => {
                for m in self.members.iter_mut().filter(|m| m.e.vrf == vrf) {
                    m.e.redistributed(routes.clone());
                }
            }
            _ => {}
        }
    }

    fn fds(&self, out: &mut Vec<RawFd>) {
        out.extend(self.members.iter().flat_map(|m| m.socks.values().map(|s| s.fd())));
    }

    fn readable(&mut self, fd: RawFd, now: Ms) {
        for m in &mut self.members {
            let Some((ifindex, s)) = m.socks.iter().find(|(_, s)| s.fd() == fd) else { continue };
            m.e.now = now;
            // Bounded, for the sake of the other sockets and timers.
            for _ in 0..256 {
                match s.recv(&mut self.buf) {
                    Ok((src, pdu)) => m.e.rx(*ifindex, src, pdu),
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
        }
    }
}

impl Engine {
    /// A system by its name or id.
    pub fn find_system(&self, s: &str) -> Option<SysId> {
        if s == self.hostname {
            return Some(self.conf.sys);
        }
        if let Some((k, _)) = self.names.iter().find(|(_, n)| n.0 == s) {
            return Some(*k);
        }
        let hex: String = s.chars().filter(|c| *c != '.').collect();
        if hex.len() != 12 || !hex.is_ascii() {
            return None;
        }
        let mut out = [0; 6];
        for (i, b) in out.iter_mut().enumerate() {
            *b = u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()?;
        }
        Some(out)
    }
}
