//! `pim` and `pim6` as protocols of the host: one engine and its sockets for
//! each VRF, on one thread.

use crate::cli::{self, Changed, Conf};
use crate::debug::Debug;
use crate::engine::*;
use crate::io::{IoRef, Kern, Shared, Source};
use crate::kernel::{MRoute, Upcall};
use bfd_api::{Bfd, BfdEvent, SessionState};
use mlag_api::Mlag;
use module_api::handover::{time, In, Out};
use module_api::kernel::{lacks, Feature};
use module_api::{debug, warn, CmdError, Command, ConfigLine, Context, Demand, Instance, Module, Stop};
use proto_rt::sock::strip_ipv4;
use proto_rt::{Handle, Ifaces, Lazy, Protocol, Watch};
use rib_api::{InterfaceInfo, NextHopStatus, Prefix, Proto, RibClient, RibEvent, VrfId};
use serde::{Deserialize, Serialize};
use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::io::{self, Write};
use std::net::IpAddr;
use std::rc::Rc;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

/// Packets read from a socket before others get their turn.
const BURST: usize = 256;

pub enum Input {
    /// BFD has started, or stopped.
    Bfd(Option<Arc<dyn Bfd>>),
    Session(BfdEvent),
    /// MLAG has started, or stopped.
    Mlag(Option<Arc<dyn Mlag>>),
    /// From this connection to it.
    Pair(u64, mlag_api::Event),
}

/// The filters of the configuration, as the engine asks for them.
struct Lists {
    v6: bool,
    f: Rc<RefCell<filter::Filters>>,
}

impl Filters for Lists {
    fn prefix_list(&self, name: &str, p: Prefix) -> Match {
        let f = self.f.borrow();
        let Some(l) = f.prefix_lists.get(&(self.v6, name.to_string())) else { return Match::Missing };
        if l.rules().next().is_none() {
            return Match::Permit(0);
        }
        match l.address(p.addr()) {
            Some(r) if r.permit => Match::Permit(r.prefix.map_or(0, |p| p.len())),
            _ => Match::Deny,
        }
    }
    fn prefix_list_rules(&self, name: &str) -> Vec<(Prefix, bool)> {
        let all = cli::all_groups(self.v6);
        let f = self.f.borrow();
        f.prefix_lists.get(&(self.v6, name.to_string())).map_or(vec![], |l| l.rules().map(|r| (r.prefix.unwrap_or(all), r.permit)).collect())
    }
    fn access_list(&self, name: &str, s: IpAddr, g: IpAddr) -> Option<bool> {
        self.f.borrow().access_list_sg(name, s, g)
    }
    fn route_map(&self, name: &str, s: IpAddr, g: IpAddr, ifname: &str) -> Option<bool> {
        let mut r = filter::Route::new(Prefix::host(g));
        r.sg = Some((s, g));
        r.ifname = ifname;
        self.f.borrow().route_map(name, &mut r)
    }
}

pub struct Vrf {
    pub e: Engine,
    pub kern: Rc<RefCell<Kern>>,
    pub id: VrfId,
    /// What `clear ip mroute count` has set to zero.
    pub cleared: crate::show::Cleared,
}

/// What all VRFs have in common, for the next process. A field that is new needs a default.
#[derive(Serialize, Deserialize)]
struct Common {
    #[serde(with = "time")]
    epoch: Instant,
    #[serde(with = "time")]
    started: Instant,
    /// BFD sessions that are up.
    bfd: HashSet<bfd_api::SessionKey>,
}
/// The state of a VRF begins with this.
#[derive(Serialize, Deserialize)]
struct Start {
    name: String,
    id: VrfId,
    table: Option<u32>,
    cleared: crate::show::Cleared,
}

pub struct Pim<const V6: bool> {
    pub shared: Rc<Shared>,
    pub ifaces: Ifaces,
    pub conf: Conf,
    /// Those that exist and have a use for multicast routing.
    pub vrfs: BTreeMap<String, Vrf>,
    /// Those where the kernel cannot do it, as already told.
    impossible: BTreeSet<String>,
    filters: Rc<RefCell<filter::Filters>>,
    filters_changed: bool,
    changed_vrfs: BTreeSet<String>,
    changed_ifs: BTreeSet<String>,
    epoch: Instant,
    /// Of the time zero of the engines, in seconds since 1970.
    pub started: Instant,
    /// Of the tunnels, which are in the default VRF.
    vxlan: BTreeSet<(IpAddr, IpAddr)>,
    seeds: proto_rt::Rng,
    buf: Vec<u8>,
    /// Another process still does the work: nothing is opened or sent.
    waits: bool,
    me: Handle<Input>,
    _services: [module_api::Subscription; 2],
}

impl<const V6: bool> Pim<V6> {
    pub fn ms(&self, now: Instant) -> Ms {
        now.saturating_duration_since(self.epoch).as_millis() as Ms + 1
    }

    fn instant(&self, t: Ms) -> Instant {
        self.epoch + Duration::from_millis(t.saturating_sub(1))
    }

    fn vrf_by_id(&mut self, id: VrfId) -> Option<&mut Vrf> {
        self.vrfs.values_mut().find(|v| v.id == id)
    }

    /// A VRF about which nothing is known yet.
    fn vrf(&mut self, name: &str, id: VrfId, table: Option<u32>) -> Vrf {
        let kern = Rc::new(RefCell::new(Kern::new(self.shared.clone(), id, name.into(), table)));
        let lists = Lists { v6: V6, f: self.filters.clone() };
        let e = Engine::new(V6, self.seeds.u64(), Box::new(IoRef(kern.clone())), Box::new(lists));
        Vrf { e, kern, id, cleared: Default::default() }
    }

    /// Start or stop multicast routing in a VRF as needed.
    fn sync_vrf(&mut self, name: &str) {
        if self.waits {
            return;
        }
        let id = self.ifaces.vrf(name);
        let table = self.ifaces.vrfs.values().find(|v| v.name == name).map(|v| v.table);
        let wanted = |i: &InterfaceInfo| Some(i.vrf) == id && self.conf.ifs.contains_key(&i.name);
        let used = self.conf.vrfs.contains_key(name) || self.ifaces.ifs.values().any(wanted);
        // Neighbors would send us what we cannot pass on.
        let lack = if V6 { Feature::VrfMulticast6 } else { Feature::VrfMulticast };
        let possible = matches!(id, None | Some(VrfId::DEFAULT)) || !lacks(lack);
        if used && !possible && self.impossible.insert(name.into()) {
            warn!("VRF {name}: this kernel does not support {}", lack.title());
        }
        let id = id.filter(|_| used && possible);
        if self.vrfs.get(name).map(|v| v.id) != id {
            self.vrfs.remove(name);
            let Some(id) = id else { return };
            let table = if id == VrfId::DEFAULT { None } else { table };
            let mut v = self.vrf(name, id, table);
            let e = &mut v.e;
            e.now = self.ms(Instant::now());
            e.configure(self.conf.effective(name));
            let (pair, peers) = {
                let m = self.shared.mlag.borrow();
                (m.pair(), m.peers.iter().filter(|x| x.0 .0 == name).map(|(k, c)| (k.1, k.2, *c)).collect::<Vec<_>>())
            };
            e.mlag_pair(pair);
            peers.into_iter().for_each(|(s, g, c)| e.mlag_peer(s, g, Some(c)));
            self.vrfs.insert(name.into(), v);
            let ifs: Vec<u32> = self.ifaces.ifs.values().filter(|i| i.vrf == id).map(|i| i.ifindex).collect();
            ifs.into_iter().for_each(|i| self.sync_link(i));
            if id == VrfId::DEFAULT && !self.vxlan.is_empty() {
                self.sync_vxlan();
            }
        }
    }

    fn sync_vxlan(&mut self) {
        let l = std::mem::take(&mut self.vxlan);
        if let Some(v) = self.vrf_by_id(VrfId::DEFAULT) {
            v.e.vxlan_groups(&l);
        }
        self.vxlan = l;
    }

    fn mlag_sink(&self) -> impl Fn(u64, mlag_api::Event) + Send + 'static {
        let me = self.me.clone();
        move |turn, e| {
            me.send(Input::Pair(turn, e));
        }
    }

    /// Connect to the module that looks after an MLAG pair while there is a use for it.
    fn sync_mlag(&mut self) {
        if self.waits {
            return;
        }
        let want = !self.vxlan.is_empty() || self.conf.ifs.values().any(|c| c.active_active && c.pim);
        self.shared.mlag.borrow_mut().want(want, V6, self.mlag_sink());
        self.mlag_news();
    }

    /// Pass on what it has said.
    fn mlag_news(&mut self) {
        let (pair, news, connected) = {
            let mut m = self.shared.mlag.borrow_mut();
            (m.pair(), m.news(), m.connected())
        };
        if self.shared.debug.get().has(Debug::MLAG) {
            debug!("MLAG{}: {pair:?}, {} changed entries of the other router", if connected { "" } else { " (not connected)" }, news.len());
        }
        self.vrfs.values_mut().for_each(|v| v.e.mlag_pair(pair.clone()));
        for ((vrf, s, g), cost) in news {
            if let Some(v) = self.vrfs.get_mut(&vrf) {
                v.e.mlag_peer(s, g, cost);
            }
        }
        self.vrfs.values_mut().for_each(Self::after);
    }

    /// Tell the engine of an interface's VRF about it, and all others that it is gone.
    fn sync_link(&mut self, ifindex: u32) {
        let info = self.ifaces.get(ifindex);
        for v in self.vrfs.values_mut() {
            match info.filter(|i| i.vrf == v.id) {
                Some(i) => {
                    let conf = self.conf.ifs.get(&i.name).cloned().unwrap_or_else(|| IfConfig::new(V6));
                    if v.e.if_conf.get(&i.name).unwrap_or(&IfConfig::new(V6)) != &conf {
                        v.e.configure_if(&i.name, |c| *c = conf);
                    }
                    v.e.link(link_of(i));
                }
                None if v.e.links.contains_key(&ifindex) => v.e.link_gone(ifindex),
                None => {}
            }
        }
    }

    fn write(&mut self, to: &mut Out, now: Ms) -> io::Result<()> {
        if self.vrfs.is_empty() {
            return Ok(());
        }
        to.put("pim", &Common { epoch: self.epoch, started: self.started, bfd: self.shared.bfd.borrow().up.clone() })?;
        to.put("mlag", &*self.shared.mlag.borrow())?;
        for (name, v) in &mut self.vrfs {
            // Timers that are due now are left to the next process.
            v.e.hold = true;
            v.e.advance(now);
            v.e.before_pause(Self::HANDOVER_LIMIT.as_millis() as Ms);
            Self::after(v);
            let k = v.kern.borrow();
            to.put("vrf", &Start { name: name.clone(), id: v.id, table: k.table, cleared: v.cleared.clone() })?;
            k.export(to)?;
            drop(k);
            v.e.export(to)?;
        }
        Ok(())
    }

    fn read(&mut self, from: &mut In, now: Instant) -> io::Result<()> {
        let mut vrf = String::new();
        while let Some(mut r) = from.next()? {
            match r.kind() {
                "pim" => {
                    let c: Common = r.get()?;
                    (self.epoch, self.started) = (c.epoch, c.started);
                    self.shared.bfd.borrow_mut().adopt(c.bfd);
                }
                "mlag" => self.shared.mlag.borrow_mut().adopt(r.get()?, now),
                "vrf" => {
                    let s: Start = r.get()?;
                    let mut v = self.vrf(&s.name, s.id, s.table);
                    v.cleared = s.cleared;
                    (v.e.conf, v.e.if_conf) = (self.conf.effective(&s.name), self.conf.ifs.clone());
                    vrf = s.name;
                    self.vrfs.insert(vrf.clone(), v);
                }
                _ => {
                    let v = self.vrfs.get_mut(&vrf);
                    let known = match v {
                        Some(v) => v.e.import(&r)? || v.kern.borrow_mut().import(&mut r)?,
                        None => false,
                    };
                    if !known {
                        r.unknown()?;
                    }
                }
            }
        }
        for v in self.vrfs.values_mut() {
            v.e.imported();
            v.kern.borrow_mut().msdp_peers(v.e.msdp_listens());
        }
        Ok(())
    }

    /// After the engine of a VRF has worked: tell it which connections failed.
    fn after(v: &mut Vrf) {
        for _ in 0..4 {
            let broken = std::mem::take(&mut v.kern.borrow_mut().broken);
            if broken.is_empty() {
                break;
            }
            broken.iter().for_each(|(p, why)| v.e.msdp_closed(*p, why));
        }
        if let Some(e) = v.e.last_error.take() {
            warn!("{e}");
        }
        let a = &v.e.conf.autorp;
        let mut k = v.kern.borrow_mut();
        k.listen_autorp([a.discovery, a.mapping.is_some()]);
        if k.pings.len() != v.e.conf.ssmpingd.len() || k.pings.keys().any(|a| !v.e.conf.ssmpingd.contains(a)) {
            k.listen_ssmping(&v.e.conf.ssmpingd);
        }
    }

    fn raw_packets(v: &mut Vrf, src: Source, buf: &mut [u8]) {
        let dbg = v.kern.borrow().shared.debug.get();
        for _ in 0..BURST {
            let m = v.kern.borrow().recv(src, buf);
            let Some(m) = m else { return };
            let p = &buf[..m.len];
            // IPv4 raw sockets deliver the IP header, IPv6 ones do not.
            let (header, body) = if V6 || src == Source::AutoRp { (&[][..], p) } else {
                let Some(x) = strip_ipv4(p) else { continue };
                x
            };
            let dst = if header.is_empty() { m.dst } else { Some(IpAddr::from([header[16], header[17], header[18], header[19]])) };
            let Some(dst) = dst.or(m.dst) else { continue };
            let gm = |v: &mut Vrf, ra: bool| {
                if dbg.has(Debug::GM_PACKETS) {
                    debug!("receive {} from {} to {dst}, interface {}, length {}", crate::debug::packet_name(if V6 { 58 } else { 2 }, body), m.src, m.ifindex, body.len());
                }
                v.e.gm_packet(m.ifindex, m.src, dst, ra, body);
            };
            match src {
                Source::MRoute => {
                    let u = MRoute::upcall(V6, p);
                    if dbg.has(Debug::MROUTE) && !matches!(u, Some(Upcall::Packet)) {
                        debug!("from the kernel: {u:?}");
                    }
                    match u {
                        Some(Upcall::NoCache { vif, source, group }) => v.e.no_cache(vif, source, group),
                        Some(Upcall::WrongVif { vif, source, group }) => v.e.wrong_vif(vif, source, group),
                        Some(Upcall::Whole(p)) => v.e.whole_packet(p),
                        Some(Upcall::Packet) => {
                            let alert = router_alert(header);
                            if let (IpAddr::V4(d), true) = (dst, alert) {
                                if v.kern.borrow().forward(p, d) {
                                    continue;
                                }
                            }
                            gm(v, alert);
                        }
                        None => {}
                    }
                }
                Source::Mld => gm(v, m.router_alert),
                Source::Pim => {
                    if dbg.has(Debug::pim_packet(body)) {
                        debug!("receive {} from {} to {dst}, interface {}, length {}", crate::debug::packet_name(103, body), m.src, m.ifindex, body.len());
                    }
                    if dbg.has(Debug::DUMP_RECEIVE) {
                        debug!("{}", crate::debug::dump(body));
                    }
                    v.e.pim_packet(m.ifindex, m.src, dst, body);
                }
                Source::AutoRp => {
                    if dbg.has(Debug::AUTORP) {
                        debug!("receive Auto-RP message from {} to {dst}, interface {}, length {}", m.src, m.ifindex, body.len());
                    }
                    v.e.autorp_packet(m.ifindex, m.src, body);
                }
                _ => {}
            }
        }
    }

    fn msdp(v: &mut Vrf, peer: IpAddr, buf: &mut [u8]) {
        let r = v.kern.borrow_mut().msdp_progress(peer);
        match r {
            Ok(false) => {}
            Ok(true) => v.e.msdp_connected(peer),
            Err(e) => return v.e.msdp_closed(peer, &e),
        }
        for _ in 0..16 {
            let r = v.kern.borrow_mut().msdp_read(peer, buf);
            match r {
                Ok(None) => return,
                Ok(Some(n)) => v.e.msdp_data(peer, &buf[..n]),
                Err(e) => return v.e.msdp_closed(peer, &e),
            }
        }
    }
}

fn router_alert(header: &[u8]) -> bool {
    let mut o = header.get(20..).unwrap_or_default();
    while let [t, rest @ ..] = o {
        match t {
            0 => return false,
            1 => o = rest,
            0x94 => return true,
            _ => o = rest.first().and_then(|n| o.get((*n as usize).max(2)..)).unwrap_or_default(),
        }
    }
    false
}

pub fn link_of(i: &InterfaceInfo) -> Link {
    Link {
        ifindex: i.ifindex,
        name: i.name.clone(),
        up: i.admin_up && i.oper_up,
        mtu: i.mtu,
        // The device of a VRF is its loopback.
        loopback: i.loopback || i.kind == "vrf",
        pointopoint: i.pointopoint,
        multicast: i.multicast,
        addrs: i.addrs.iter().map(|a| (a.addr, a.len, a.peer)).collect(),
    }
}

fn route_of(n: &NextHopStatus) -> Route {
    if !n.reachable {
        return Route::default();
    }
    let hop = |h: &rib_api::NextHop| NextHop { gateway: h.gateway, ifindex: h.ifindex };
    Route {
        nexthops: n.nexthops.iter().filter(|h| !h.blackhole && !h.backup).map(hop).collect(),
        connected: n.connected,
        distance: n.distance,
        metric: n.metric,
        prefix_len: n.prefix.map_or(0, |p| p.len()),
        gateways: n.gateways.clone(),
        learned: n.learned.map(|l| (l.from, l.asn)),
    }
}

impl<const V6: bool> Protocol for Pim<V6> {
    type Input = Input;
    const NAME: &'static str = if V6 { "pim6" } else { "pim" };
    const COMMANDS: &'static [Command] = if V6 { crate::commands::PIM6 } else { crate::commands::PIM };

    fn wants(line: &ConfigLine) -> bool {
        cli::wants(V6, line)
    }
    fn runs(line: &ConfigLine) -> bool {
        cli::runs(V6, line)
    }

    fn new(ctx: Context, me: Handle<Input>) -> io::Result<Self> {
        let rib = ctx.connect_rib(if V6 { Proto::Pim6 } else { Proto::Pim }, me.rib_sink()).map_err(io::Error::other)?;
        rib.subscribe(rib_api::Subscription { interfaces: true, vrfs: true, vxlan_groups: !V6, multicast_table: true, ..Default::default() }).map_err(io::Error::other)?;
        let h = me.clone();
        let bfd = ctx.services().watch::<dyn Bfd>(move |b| {
            h.send(Input::Bfd(b));
        });
        let h = me.clone();
        let mlag = ctx.services().watch::<dyn Mlag>(move |m| {
            h.send(Input::Mlag(m));
        });
        let now = Instant::now();
        Ok(Pim {
            shared: Rc::new(Shared::new(V6, rib)),
            ifaces: Ifaces::default(),
            conf: Conf::default(),
            vrfs: BTreeMap::new(),
            impossible: BTreeSet::new(),
            filters: Rc::default(),
            filters_changed: false,
            changed_vrfs: BTreeSet::new(),
            changed_ifs: BTreeSet::new(),
            epoch: now,
            started: now,
            vxlan: BTreeSet::new(),
            seeds: proto_rt::Rng::from_system(),
            buf: vec![0; 1 << 16],
            waits: ctx.takes_over(),
            me,
            _services: [bfd, mlag],
        })
    }

    fn rib(&mut self, ev: RibEvent, now: Instant) {
        let t = self.ms(now);
        let dbg = self.shared.debug.get();
        if dbg.has(Debug::ZEBRA) || dbg.has(Debug::NHT) && matches!(ev, RibEvent::NextHop(_)) {
            debug!("from the RIB: {ev:?}");
        }
        self.ifaces.update(&ev);
        match ev {
            RibEvent::Interface(i) => {
                let name = self.ifaces.vrf_name(i.vrf);
                if self.conf.ifs.contains_key(&i.name) {
                    self.sync_vrf(&name);
                }
                self.vrfs.values_mut().for_each(|v| v.e.advance(t));
                self.sync_link(i.ifindex);
            }
            RibEvent::InterfaceGone { ifindex, .. } => {
                self.vrfs.values_mut().for_each(|v| v.e.advance(t));
                self.sync_link(ifindex);
            }
            RibEvent::Vrf(v) => self.sync_vrf(&v.name),
            RibEvent::VrfGone { name, .. } => self.sync_vrf(&name),
            RibEvent::VxlanGroups(l) => {
                self.vxlan = l.into_iter().filter(|x| x.0.is_ipv6() == V6).collect();
                if let Some(v) = self.vrf_by_id(VrfId::DEFAULT) {
                    v.e.advance(t);
                }
                self.sync_vxlan();
                self.sync_mlag();
            }
            RibEvent::MulticastTable(on) => {
                let on = on[V6 as usize];
                if self.shared.multicast.replace(on) == on {
                    return;
                }
                let shared = self.shared.clone();
                if let Some(v) = self.vrf_by_id(VrfId::DEFAULT) {
                    v.e.tracked().filter(|t| !crate::engine::is_link_local(t.0)).for_each(|t| shared.follow_multicast(*t.0, on));
                    if !on {
                        v.e.advance(t);
                        v.e.no_multicast_routes();
                        v.e.settle();
                    }
                }
            }
            RibEvent::NextHop(n) if n.vrf == VrfId::MULTICAST => {
                let on = self.shared.multicast.get();
                if let Some(v) = self.vrf_by_id(VrfId::DEFAULT).filter(|_| on) {
                    v.e.advance(t);
                    v.e.multicast_route(n.addr, route_of(&n));
                    v.e.settle();
                }
            }
            RibEvent::NextHop(n) => {
                if let Some(v) = self.vrf_by_id(n.vrf) {
                    v.e.advance(t);
                    v.e.route(n.addr, route_of(&n));
                    v.e.settle();
                }
            }
            _ => {}
        }
        self.vrfs.values_mut().for_each(Self::after);
    }

    fn input(&mut self, i: Input, now: Instant) {
        match i {
            Input::Bfd(b) => {
                let me = self.me.clone();
                let c = b.and_then(|b| b.connect(Self::NAME, Box::new(move |e| {
                    me.send(Input::Session(e));
                })).ok());
                let t = self.ms(now);
                let on = c.is_some();
                // Before the new sessions say that they are down.
                for v in self.vrfs.values_mut().filter(|_| on) {
                    v.e.advance(t);
                    v.e.paths_restart();
                }
                self.shared.bfd.borrow_mut().connect(c);
            }
            Input::Mlag(m) => {
                let t = self.ms(now);
                self.vrfs.values_mut().for_each(|v| v.e.advance(t));
                self.shared.mlag.borrow_mut().service(m, V6, self.mlag_sink(), now);
                self.mlag_news();
            }
            Input::Pair(turn, e) => {
                let t = self.ms(now);
                self.vrfs.values_mut().for_each(|v| v.e.advance(t));
                self.shared.mlag.borrow_mut().event(turn, e, now);
                self.mlag_news();
            }
            Input::Session(e) => {
                let t = self.ms(now);
                let k = e.key;
                let failed = self.shared.bfd.borrow_mut().event(&e);
                if let Some(v) = self.vrf_by_id(k.vrf) {
                    v.e.advance(t);
                    if failed && !k.multihop {
                        v.e.bfd_down(k.ifindex, k.peer);
                    }
                    if let Some(local) = k.local {
                        let up = match e.state {
                            SessionState::Up => Some(true),
                            SessionState::AdminDown => None,
                            _ => Some(false),
                        };
                        v.e.path_event(&Path { gateway: k.peer, local, ifindex: k.ifindex }, up, e.previous == SessionState::AdminDown);
                    }
                    Self::after(v);
                }
            }
        }
    }

    fn watches(&self, out: &mut Vec<Watch>) {
        self.vrfs.values().for_each(|v| v.kern.borrow().watches(out));
    }

    fn ready(&mut self, token: u64, now: Instant) {
        let t = self.ms(now);
        for v in self.vrfs.values_mut() {
            let Some(s) = v.kern.borrow().source(token) else { continue };
            v.e.advance(t);
            match s {
                Source::MsdpListener => {
                    let c = v.kern.borrow_mut().accept();
                    if let Some((sock, peer, local)) = c {
                        if v.e.msdp_accept(peer, local) {
                            v.kern.borrow_mut().adopt(peer, sock);
                            v.e.msdp_connected(peer);
                        }
                    }
                }
                Source::Ping(a) => v.kern.borrow_mut().ssmping(a, &mut self.buf),
                Source::Msdp(peer) => Self::msdp(v, peer, &mut self.buf),
                s => Self::raw_packets(v, s, &mut self.buf),
            }
            Self::after(v);
            return;
        }
    }

    fn deadline(&self) -> Option<Instant> {
        let t = self.vrfs.values().filter_map(|v| v.e.deadline()).min();
        t.map(|t| self.instant(t)).into_iter().chain(self.shared.mlag.borrow().deadline()).min()
    }
    fn tick(&mut self, now: Instant) {
        let t = self.ms(now);
        for v in self.vrfs.values_mut().filter(|v| v.e.deadline().is_some_and(|d| d <= t)) {
            v.e.hold = false;
            v.e.advance(t);
            Self::after(v);
        }
        let changed = self.shared.mlag.borrow_mut().tick(now);
        if changed {
            self.mlag_news();
        }
    }

    fn configure(&mut self, line: &ConfigLine, _now: Instant) -> Result<(), CmdError> {
        let r = self.filters.borrow_mut().configure(line);
        match r {
            Err(CmdError::Unknown) => {}
            Ok(()) => {
                self.filters_changed = true;
                return Ok(());
            }
            e => return e,
        }
        if let (Some(cmd), Some(i)) = (line.line.strip_prefix("ip igmp generate-query-once"), line.parent(0).and_then(|p| p.split(' ').nth(1))) {
            let version = cmd.trim().strip_prefix("version").and_then(|v| v.trim().parse().ok());
            let done = self.vrfs.values_mut().any(|v| v.e.gm_query_once(i, version));
            return if done { Ok(()) } else { Err(CmdError::Failed(format!("IGMP/PIM is not enabled on the interface {i}"))) };
        }
        match self.conf.configure(V6, line)? {
            Changed::Vrf(v) => drop(self.changed_vrfs.insert(v)),
            Changed::AllVrfs => self.changed_vrfs.extend(self.conf.vrfs.keys().chain(self.vrfs.keys()).cloned()),
            Changed::Interface(i) => drop(self.changed_ifs.insert(i)),
            Changed::Debug => self.shared.debug.set(self.conf.debug),
        }
        Ok(())
    }

    fn apply(&mut self, now: Instant) {
        let t = self.ms(now);
        self.vrfs.values_mut().for_each(|v| v.e.advance(t));
        for n in std::mem::take(&mut self.changed_vrfs) {
            let c = self.conf.effective(&n);
            if self.conf.vrfs.get(&n).is_some_and(|c| *c == Config::default()) {
                self.conf.vrfs.remove(&n);
            }
            if let Some(v) = self.vrfs.get_mut(&n) {
                v.e.configure(c);
            }
            self.sync_vrf(&n);
        }
        for n in std::mem::take(&mut self.changed_ifs) {
            if let Some((i, vrf)) = self.ifaces.by_name(&n).map(|i| (i.ifindex, i.vrf)) {
                let vrf = self.ifaces.vrf_name(vrf);
                self.sync_vrf(&vrf);
                self.sync_link(i);
                // Without its last interface a VRF has no use for an engine.
                self.sync_vrf(&vrf);
            }
        }
        self.sync_mlag();
        if std::mem::take(&mut self.filters_changed) {
            self.vrfs.values_mut().for_each(|v| v.e.filters_changed());
        }
        self.vrfs.values_mut().for_each(Self::after);
    }

    fn running_config(&self) -> String {
        self.conf.text(V6)
    }

    fn command(&mut self, line: &str, now: Instant) -> Result<String, CmdError> {
        let t = self.ms(now);
        self.vrfs.values_mut().for_each(|v| v.e.advance(t));
        let r = self.exec(line);
        self.vrfs.values_mut().for_each(Self::after);
        r
    }

    fn stop(&mut self, _why: Stop, _now: Instant) {
        self.vrfs.values_mut().for_each(|v| v.e.shutdown());
    }

    const HANDOVER: u32 = 1;
    fn rib_client(&self) -> Option<&dyn RibClient> {
        Some(&*self.shared.rib)
    }
    fn export(&mut self, to: &mut Out, now: Instant) -> Result<(), String> {
        let t = self.ms(now);
        self.write(to, t).map_err(|e| e.to_string())
    }
    // Other Joins than those sent before, and the messages of MSDP, can wait for much longer than
    // a hand-over takes.
    fn overlap(&mut self, now: Instant) {
        let t = self.ms(now);
        self.vrfs.values_mut().for_each(|v| v.e.hellos(t));
    }
    fn overlap_deadline(&self) -> Option<Instant> {
        self.vrfs.values().filter_map(|v| v.e.next_hello()).min().map(|t| self.instant(t))
    }
    fn adopt(&mut self, from: &mut In, now: Instant) -> Result<(), String> {
        self.read(from, now).map_err(|e| e.to_string())
    }
    fn go(&mut self, now: Instant) {
        self.waits = false;
        let t = self.ms(now);
        self.vrfs.values_mut().for_each(|v| v.e.advance(t));
        // What has changed since the other process stopped, or what it had not begun with.
        let vrfs: BTreeSet<String> = self.ifaces.vrfs.values().map(|v| v.name.clone()).chain(self.conf.vrfs.keys().cloned()).chain(self.vrfs.keys().cloned()).collect();
        vrfs.iter().for_each(|n| self.sync_vrf(n));
        let links: BTreeSet<u32> = self.ifaces.ifs.keys().copied().chain(self.vrfs.values().flat_map(|v| v.e.links.keys().copied())).collect();
        links.into_iter().for_each(|i| self.sync_link(i));
        self.sync_vxlan();
        self.sync_mlag();
        let multicast = self.shared.multicast.get();
        for v in self.vrfs.values_mut() {
            if !multicast {
                v.e.no_multicast_routes();
            }
            v.e.recheck();
            Self::after(v);
        }
    }
}

/// `pim` or `pim6`, for the host.
pub struct PimModule<const V6: bool>;

/// Remembers filters until multicast routing is first configured: they can come
/// long before.
struct Waiting<const V6: bool> {
    lazy: Arc<Lazy<Pim<V6>>>,
    filters: Mutex<filter::Filters>,
}

impl<const V6: bool> Module for PimModule<V6> {
    fn name(&self) -> &'static str {
        Pim::<V6>::NAME
    }
    fn commands(&self) -> &'static [Command] {
        Pim::<V6>::COMMANDS
    }
    fn demand(&self) -> Option<Demand> {
        Some(proto_rt::demand::<Pim<V6>>())
    }
    fn idle_command(&self, line: &str) -> Result<String, CmdError> {
        Pim::<V6>::idle_command(line)
    }
    fn start(&self, ctx: Context) -> Result<Arc<dyn Instance>, String> {
        Ok(Arc::new(Waiting::<V6> { lazy: Lazy::new(ctx), filters: Mutex::default() }))
    }
    fn handover_format(&self) -> u32 {
        Pim::<V6>::HANDOVER
    }
    fn handover_limit(&self) -> Duration {
        Pim::<V6>::HANDOVER_LIMIT
    }
}

impl<const V6: bool> Waiting<V6> {
    /// The configuration that has not been given to anybody yet.
    fn remembered(&self) -> Vec<ConfigLine> {
        let mut f = self.filters.lock().unwrap_or_else(PoisonError::into_inner);
        module_api::config::parse(&std::mem::take(&mut *f).config())
    }
}

impl<const V6: bool> Instance for Waiting<V6> {
    fn configure(&self, lines: &[ConfigLine]) -> Vec<Result<(), CmdError>> {
        if self.lazy.running().is_some() {
            return self.lazy.configure(lines);
        }
        if !lines.iter().any(Pim::<V6>::wants) {
            let mut f = self.filters.lock().unwrap_or_else(PoisonError::into_inner);
            return lines.iter().map(|l| f.configure(l)).collect();
        }
        let mut all = self.remembered();
        let known = all.len();
        all.extend_from_slice(lines);
        self.lazy.configure(&all).split_off(known)
    }
    fn running_config(&self) -> String {
        self.lazy.running_config()
    }
    fn command(&self, line: &str, out: &mut dyn Write) -> Result<(), CmdError> {
        self.lazy.command(line, out)
    }
    fn stop(&self, why: Stop) {
        self.lazy.stop(why)
    }
    fn loaded(&self, all: bool) {
        self.lazy.loaded(all)
    }
    fn export(&self, to: &mut Out) -> Result<(), String> {
        self.lazy.export(to)
    }
    fn resume(&self) {
        self.lazy.resume()
    }
    fn release(&self) {
        self.lazy.release()
    }
    fn adopt(&self, from: &mut In) -> Result<(), String> {
        let e = |e: io::Error| e.to_string();
        // The other process can have something left from a configuration that is gone.
        if self.lazy.running().is_none() && !from.is_empty().map_err(e)? {
            self.lazy.handle().map_err(e)?;
            self.lazy.configure(&self.remembered());
            // This one has to wait for the RIB, too.
            self.lazy.loaded(true);
        }
        self.lazy.adopt(from)
    }
    fn go(&self) {
        self.lazy.go()
    }
}

#[test]
fn router_alert_option() {
    let mut h = vec![0x46; 20];
    assert!(!router_alert(&h));
    h.extend([1, 7, 3, 0, 0x94, 4, 0, 0]);
    assert!(router_alert(&h));
    h[21] = 0;
    assert!(!router_alert(&h));
}

/// What the process before has written, here as JSON, can be read, and no field gets lost.
#[cfg(test)]
pub fn remains<T: Serialize + serde::de::DeserializeOwned>(old: &str) {
    fn within(old: &serde_json::Value, new: &serde_json::Value) -> bool {
        match (old, new) {
            (serde_json::Value::Object(o), serde_json::Value::Object(n)) => o.iter().all(|(k, v)| n.get(k).is_some_and(|n| within(v, n))),
            _ => old == new,
        }
    }
    let new = serde_json::to_string(&serde_json::from_str::<T>(old).unwrap()).unwrap();
    assert!(within(&serde_json::from_str(old).unwrap(), &serde_json::from_str(&new).unwrap()), "{old} is {new} now");
}

#[test]
fn formats() {
    remains::<Common>(r#"{"epoch":7,"started":5,"bfd":[{"peer":"10.0.0.2","local":null,"ifindex":3,"vrf":0,"multihop":false}]}"#);
    remains::<Start>(r#"{"name":"red","id":4,"table":10,"cleared":{}}"#);
}
