//! OSPF as modules of the single process: configuration, sockets and services.

use crate::conf::{compile, BfdConf, Conf, SCHEMA};
use crate::engine::{Engine, Out};
use bfd_api::{Bfd, BfdClient, BfdEvent, SessionKey, SessionParams};
use filter::Filters;
use igp::cfg::{words, Tree};
use igp::rt::{self, Handle, Running};
use igp::sock::OspfSocket;
use igp::timer::Ms;
use module_api::{CmdError, Command, ConfigLine, Context, Instance, Module, Section, Stop};
use rib_api::*;
use std::collections::{BTreeMap, BTreeSet};
use std::io::{self, Write};
use std::net::IpAddr;
use std::os::fd::RawFd;
use std::sync::{Arc, Mutex, PoisonError};

/// `router ospf`.
pub struct Ospf;
/// `router ospf6`.
pub struct Ospf6;

impl Module for Ospf {
    fn name(&self) -> &'static str {
        "ospf"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::V2
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(false, ctx)))
    }
}

impl Module for Ospf6 {
    fn name(&self) -> &'static str {
        "ospf6"
    }
    fn commands(&self) -> &'static [Command] {
        crate::syntax::V3
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Inst::new(true, ctx)))
    }
}

struct Inst {
    v3: bool,
    ctx: Context,
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    tree: Tree,
    filters: Arc<Filters>,
    confs: Vec<Conf>,
    running: Option<Running<Proc>>,
    watch: Option<module_api::Subscription>,
}

/// Is this line, or the section it opens, for us?
fn ours(v3: bool, l: &ConfigLine) -> bool {
    let (_, w) = l.words();
    let me = if v3 { "ospf6" } else { "ospf" };
    match l.section() {
        Section::Top => match w[..] {
            ["router", x, ..] => x == me,
            ["interface", ..] => true,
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

impl Inst {
    fn new(v3: bool, ctx: Context) -> Inst {
        Inst { v3, ctx, state: Mutex::default() }
    }

    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn handle(&self) -> Option<Handle<Proc>> {
        self.state().running.as_ref().map(|r| r.handle().clone())
    }

    fn apply(&self, st: &mut State) -> Result<(), String> {
        let confs = compile(self.v3, &st.tree, &st.filters, &mut vec![]);
        if confs == st.confs {
            return Ok(());
        }
        if confs.is_empty() {
            st.watch = None;
            st.running = None;
            st.confs = confs;
            return Ok(());
        }
        if st.running.is_none() {
            let (v3, ctx) = (self.v3, self.ctx.clone());
            let r = Running::start(&self.ctx, self.ctx.module(), move |h| Proc::new(v3, &ctx, h)).map_err(|e| e.to_string())?;
            let h = r.handle().clone();
            st.watch = Some(self.ctx.services().watch::<dyn Bfd>(move |b| {
                let _ = h.post(move |p: &mut Proc, _| p.set_bfd(b));
            }));
            st.running = Some(r);
        }
        st.confs = confs.clone();
        if let Some(r) = &st.running {
            r.handle().post(move |p, now| p.configure(confs, now)).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}

impl Instance for Inst {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        let mut st = self.state();
        let mut changed = false;
        let mut filters = (*st.filters).clone();
        let mut out: Vec<Result<(), CmdError>> = lines
            .iter()
            .map(|l| {
                match filters.configure(l) {
                    Err(CmdError::Unknown) => {}
                    r => return r,
                }
                if !ours(self.v3, l) {
                    return Err(CmdError::Unknown);
                }
                let path: Vec<&str> = l.path.iter().map(|p| &*p.1).collect();
                if !l.words().0 {
                    // Alone, so that a mistake is found once and for this line.
                    let mut t = Tree::default();
                    SCHEMA.edit(&mut t, &path, &l.line);
                    let mut bad = vec![];
                    compile(self.v3, &t, &Arc::default(), &mut bad);
                    if let Some(e) = bad.first() {
                        if e.ends_with("unknown command") {
                            return Err(CmdError::Unknown);
                        }
                        return Err(CmdError::Failed(e.rsplit(": ").next().unwrap_or(e).into()));
                    }
                }
                changed |= SCHEMA.edit(&mut st.tree, &path, &l.line);
                Ok(())
            })
            .collect();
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
        let w = words(line);
        let v3 = self.v3;
        let rest = match w.as_slice() {
            [v @ ("show" | "clear"), "ip", "ospf", r @ ..] if !v3 => (*v, r),
            [v @ ("show" | "clear"), "ipv6", "ospf6", r @ ..] if v3 => (*v, r),
            ["debug", x, ..] | ["no", "debug", x, ..] if *x == if v3 { "ospf6" } else { "ospf" } => return Ok(()),
            _ => return Err(CmdError::Unknown),
        };
        let verb = rest.0.to_string();
        let args: Vec<String> = rest.1.iter().map(|s| s.to_string()).collect();
        let Some(h) = self.handle() else { return Ok(()) };
        let text = h.call(move |p, now| {
            let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            if verb == "show" { p.show(&a, now) } else { p.clear(&a, now) }
        });
        match text {
            Ok(Some(t)) => Ok(out.write_all(t.as_bytes())?),
            Ok(None) => Err(CmdError::Unknown),
            Err(e) => Err(CmdError::Failed(e.to_string())),
        }
    }

    fn stop(&self, _why: Stop) {
        let mut st = self.state();
        st.watch = None;
        st.running = None;
    }
}

/// One engine and its sockets.
pub struct Member {
    pub name: (u16, String),
    pub e: Engine,
    socks: BTreeMap<u32, OspfSocket>,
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
    bfd: Option<Box<dyn BfdClient>>,
    sessions: BTreeMap<SessionKey, SessionParams>,
    buf: Vec<u8>,
}

fn unix_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_millis() as i64)
}

impl Proc {
    fn new(v3: bool, ctx: &Context, handle: Handle<Proc>) -> io::Result<Proc> {
        let h = handle.clone();
        let rib = ctx.connect_rib(if v3 { Proto::Ospf6 } else { Proto::Ospf }, Box::new(move |ev| h.rib_event(ev))).map_err(io::Error::other)?;
        rib.subscribe(Subscription { interfaces: true, vrfs: true, ..Default::default() }).map_err(io::Error::other)?;
        Ok(Proc {
            v3, rib, handle, wall: 0, links: BTreeMap::new(), vrfs: BTreeMap::new(), confs: vec![], members: vec![],
            subscribed: BTreeSet::new(), bfd: None, sessions: BTreeMap::new(), buf: vec![0; 65536],
        })
    }

    fn configure(&mut self, confs: Vec<Conf>, now: Ms) {
        self.confs = confs;
        self.sync(now);
    }

    /// Start, configure and stop engines.
    fn sync(&mut self, now: Ms) {
        if self.wall == 0 {
            self.wall = unix_ms() - now as i64;
        }
        let vrfs = &self.vrfs;
        let confs = &self.confs;
        let (keep, gone): (Vec<_>, Vec<_>) = std::mem::take(&mut self.members)
            .into_iter()
            .partition(|m| confs.iter().any(|c| (c.instance, &c.vrf) == (m.name.0, &m.name.1)) && vrfs.get(&m.name.1).is_some_and(|v| v.id == m.e.vrf));
        self.members = keep;
        for mut m in gone {
            m.e.now = now;
            m.e.stop();
            self.act(&mut m);
            let mut b = RouteBatch::new(m.e.vrf);
            m.e.routes.table.keys().for_each(|p| b.withdraw(*p));
            let _ = self.rib.submit(b);
        }
        let mut fresh = false;
        for c in self.confs.clone() {
            let Some(vrf) = self.vrfs.get(&c.vrf) else { continue };
            let name = (c.instance, c.vrf.clone());
            let at = match self.members.iter().position(|m| m.name == name) {
                Some(i) => i,
                None => {
                    let mut e = Engine::new(self.v3, vrf.id, now, self.wall, unix_ms() as u64 ^ (c.instance as u64) << 40 ^ (vrf.id.0 as u64) << 20);
                    e.set_auto_rid(vrf.router_id.map_or(0, u32::from));
                    self.members.push(Member { name, e, socks: BTreeMap::new() });
                    fresh = true;
                    self.members.len() - 1
                }
            };
            let m = &mut self.members[at];
            m.e.now = now;
            let before = m.e.redist_protos();
            m.e.configure(c);
            for l in self.links.values() {
                if l.vrf == m.e.vrf && !m.e.links.contains_key(&l.ifindex) {
                    m.e.set_link(l.clone());
                }
            }
            fresh |= !m.e.redist_protos().is_subset(&before);
        }
        self.subscribe(fresh);
    }

    fn subscribe(&mut self, again: bool) {
        let want: BTreeSet<Proto> = self.members.iter().flat_map(|m| m.e.redist_protos()).collect();
        if want != self.subscribed || again && !want.is_empty() {
            self.subscribed = want.clone();
            let s = Subscription { interfaces: true, vrfs: true, redistribute: want.into_iter().collect(), ..Default::default() };
            let _ = self.rib.subscribe(s);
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
                Out::Labels(l) => {
                    let _ = self.rib.set_labels(l);
                }
                Out::Bfd { ifindex, local, peer, conf } => self.session(m.e.vrf, ifindex, local, peer, conf),
            }
        }
    }

    fn socket<'a>(&self, m: &'a mut Member, ifindex: u32) -> Option<&'a OspfSocket> {
        if let std::collections::btree_map::Entry::Vacant(v) = m.socks.entry(ifindex) {
            let l = self.links.get(&ifindex)?;
            match OspfSocket::open(self.v3, &l.name, ifindex) {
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
        let key = SessionKey::single_hop(peer, ifindex, vrf).local(local);
        match conf {
            Some(c) => {
                let mut p = SessionParams::default();
                if let Some(n) = &c.profile {
                    p = p.profile(n);
                }
                if let Some((m, r, t)) = c.timers {
                    p = p.intervals(m, r, t);
                }
                if let Some(b) = &self.bfd {
                    let _ = b.register(key, p.clone());
                }
                self.sessions.insert(key, p);
            }
            None => {
                self.sessions.remove(&key);
                if let Some(b) = &self.bfd {
                    let _ = b.deregister(&key);
                }
            }
        }
    }

    fn set_bfd(&mut self, b: Option<Arc<dyn Bfd>>) {
        let h = self.handle.clone();
        let sink = move |ev: BfdEvent| {
            if ev.failed() {
                let _ = h.post(move |p: &mut Proc, now| p.bfd_down(ev.key, now));
            }
        };
        self.bfd = b.and_then(|b| b.connect(if self.v3 { "ospf6" } else { "ospf" }, Box::new(sink)).ok());
        if let Some(b) = &self.bfd {
            for (k, p) in &self.sessions {
                let _ = b.register(*k, p.clone());
            }
        }
    }

    fn bfd_down(&mut self, k: SessionKey, now: Ms) {
        for m in self.members.iter_mut().filter(|m| m.e.vrf == k.vrf) {
            m.e.now = now;
            m.e.bfd_down(k.ifindex, k.peer);
        }
    }

    /// Close the sockets of interfaces that are no longer in use.
    fn trim(&mut self) {
        for m in &mut self.members {
            let used: BTreeSet<u32> = m.e.ifs.values().map(|f| f.ifindex).collect();
            m.socks.retain(|i, _| used.contains(i));
        }
    }

    fn show(&mut self, a: &[&str], now: Ms) -> Option<String> {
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
        for mut m in std::mem::take(&mut self.members) {
            if m.e.deadline().is_some_and(|d| d <= now) || !m.e.out.is_empty() {
                m.e.tick(now);
                self.act(&mut m);
            }
            self.members.push(m);
        }
    }

    fn deadline(&self) -> Option<Ms> {
        self.members.iter().filter_map(|m| m.e.deadline()).min()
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
        }
    }
}
