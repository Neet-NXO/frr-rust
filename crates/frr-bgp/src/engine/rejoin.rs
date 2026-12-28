//! The RIB runs in a process of its own and can restart. Sessions and tables
//! stay; the new RIB is told everything that the old one knew.
//!
//! What we know from the old one stays valid at first. The new one tells its
//! state again, but some of it late: other protocols have to find their
//! neighbours again before their routes, and the next hops behind them, are
//! back. So for a while what is missing counts as not yet there.

use super::*;
use crate::debug::{self, dbg_log};
use rib_api::{Esi, Mac, NextHopStatus, Proto};
use serde::{Deserialize, Serialize};

/// For OSPF or IS-IS to become adjacent and to compute routes.
const PATIENCE: Duration = Duration::from_secs(60);

/// Something that the RIB told and has not repeated yet.
#[derive(PartialEq, Eq, Hash, Debug)]
pub(super) enum Known {
    Interface(u32, String),
    Vrf(VrfId, String),
    Route(VrfId, Proto, rib_api::Prefix),
    Locator(String),
    StaticSid(Ipv6Addr),
    Vni(u32),
    Mac(u32, Mac, Option<IpAddr>),
    Segment(Esi),
}

/// Its fields are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub(super) struct Rejoin {
    /// Until then the RIB is still finding out.
    #[serde(with = "handover::maybe_time")]
    pub(super) until: Option<Instant>,
    /// It has had enough time already, and will say when it has told everything.
    #[serde(skip)]
    ready: bool,
    /// Next hops that were reachable and are not at the moment.
    #[serde(with = "handover::map")]
    pub(super) late: HashMap<(VrfId, IpAddr, u32), NextHopStatus>,
    #[serde(skip)]
    pub(super) unseen: HashSet<Known>,
    /// What it said last about them; it may still be reading its configuration.
    pub(super) bindings: Vec<(rib_api::Prefix, u32)>,
}

impl Known {
    /// What an event is about.
    pub(super) fn of(ev: &RibEvent) -> Vec<Known> {
        vec![match ev {
            RibEvent::Interface(i) => Known::Interface(i.ifindex, i.name.clone()),
            RibEvent::Vrf(v) => Known::Vrf(v.id, v.name.clone()),
            RibEvent::Redistribute { vrf, routes } => return routes.iter().map(|r| Known::Route(*vrf, r.proto, r.prefix)).collect(),
            RibEvent::Locator(l) => Known::Locator(l.name.clone()),
            RibEvent::StaticSid(s) => Known::StaticSid(s.sid),
            RibEvent::Vni(v) => Known::Vni(v.vni),
            RibEvent::LocalMac(m) => Known::Mac(m.vni, m.mac, m.ip),
            RibEvent::Segment(s) => Known::Segment(s.esi),
            _ => return vec![],
        }]
    }
}

/// What goes to the RIB in order.
pub(super) enum Fib {
    Routes(RouteBatch),
    /// All routes have been sent: drop those of the process before this one.
    Sweep,
    /// Say that all before this has been sent.
    Reached(Sender<()>),
}

/// Sends routes to the RIB. `submit` can block; the engine never does.
pub(super) fn fib_thread(spawn: &Spawn, r: &Arc<dyn RibClient>) -> std::io::Result<Sender<Fib>> {
    let (tx, rx) = crossbeam_channel::unbounded::<Fib>();
    let r = r.clone();
    let send = move |x| match x {
        Fib::Routes(b) => r.submit(b),
        Fib::Sweep => r.sweep(),
        Fib::Reached(tx) => {
            let _ = tx.send(());
            Ok(())
        }
    };
    spawn("bgp-fib", Box::new(move || while rx.recv().is_ok_and(|x| send(x).is_ok()) {}))?;
    Ok(tx)
}

/// Routes that an earlier process left in the RIB. Its fields are a format: see `handover`.
#[derive(Serialize, Deserialize)]
pub(super) struct Left {
    #[serde(with = "handover::time")]
    pub(super) since: Instant,
    /// The neighbours have sent everything. Next hops may still be looked up.
    synced: bool,
    gone: bool,
    /// How long the RIB waits for that at most, as told to it.
    limit: Option<u16>,
}

impl Default for Left {
    fn default() -> Self {
        Self { since: Instant::now(), synced: false, gone: false, limit: None }
    }
}

impl Engine {
    /// The RIB is back, or it is another one.
    pub(super) fn rib_back(&mut self, r: Arc<dyn RibClient>) {
        module_api::info!("connected to the RIB again");
        match fib_thread(&self.spawn, &r) {
            Ok(tx) => self.fib_tx = Some(tx),
            // Without it no route would ever be installed again.
            Err(e) => panic!("cannot start a thread: {e}"),
        }
        self.rib = Some(r.clone());
        self.left.limit = None;
        self.tell_limit();
        self.rejoin = Rejoin { until: Some(Instant::now() + PATIENCE), late: HashMap::new(), unseen: self.known(), ..Default::default() };
        // First what the rest refers to.
        self.subscribe();
        for i in &self.advertise {
            let _ = r.set_advertise(*i, true);
        }
        self.reclaim_labels(&*r);
        for n in self.nhs.list.iter().filter(|n| n.refs > 0 && scope::of(n.addr) == 0 && !self.insts[n.inst as usize].conf.view) {
            let _ = r.track_colored(self.insts[n.inst as usize].vrf, n.addr, n.color);
        }
        for a in self.srv6.sids.values() {
            let _ = r.set_sid(a.addr, Some(a.action()));
        }
        self.gate_rejoin(&*r);
        self.resend_evpn(&*r);
        self.mark();
    }

    /// Another process has told the RIB everything, and what it knew we know as well. This is
    /// another connection: the RIB tells everything again, and has to know who asks.
    pub(super) fn rib_again(&mut self) {
        let Some(r) = self.rib.clone() else { return };
        self.rejoin.ready = self.rejoin.until.is_none();
        self.rejoin.until.get_or_insert(Instant::now() + PATIENCE);
        self.rejoin.unseen = self.known();
        self.subscribe();
        for n in self.nhs.list.iter().filter(|n| n.refs > 0 && scope::of(n.addr) == 0 && !self.insts[n.inst as usize].conf.view) {
            let _ = r.track_colored(self.insts[n.inst as usize].vrf, n.addr, n.color);
        }
        if self.rejoin.ready {
            let _ = r.sync(self.synced + 1);
        }
    }

    /// The RIB has answered everything that it was asked before.
    pub(super) fn rib_synced(&mut self, n: u64) {
        self.synced = n;
        if self.rejoin.ready {
            self.rejoined();
        }
    }

    fn known(&self) -> HashSet<Known> {
        let mut k: HashSet<Known> = HashSet::new();
        k.extend(self.ifaces.values().map(|i| Known::Interface(i.ifindex, i.name.clone())));
        k.extend(self.vrfs.values().map(|v| Known::Vrf(v.id, v.name.clone())));
        for x in &self.insts {
            k.extend(x.rib_routes.iter().map(|(p, r)| Known::Route(x.vrf, r.0, rib_api::Prefix::new(p.addr, p.len))));
        }
        k.extend(self.srv6.locators.keys().map(|l| Known::Locator(l.clone())));
        k.extend(self.ls.sids.keys().map(|s| Known::StaticSid(*s)));
        k.extend(self.evpn.vnis.keys().map(|v| Known::Vni(*v)));
        k.extend(self.evpn.local_macs().map(|(v, m, i)| Known::Mac(v, m, i)));
        k.extend(self.evpn.segs.keys().map(|e| Known::Segment(*e)));
        k
    }

    /// Our labels must be ours again, and lead where they did.
    fn reclaim_labels(&mut self, r: &dyn RibClient) {
        let block = self.conf.srgb.map(|(a, b)| (a, b - a + 1));
        let fixed = self.insts.iter().flat_map(|x| x.vpn_label.iter().flatten()).filter(|l| !l.auto() && l.ordinary()).map(|l| (l.value(), 1));
        let mut all: Vec<(u32, u32)> = self.labels.chunks.iter().copied().chain(block).chain(fixed).collect();
        all.sort_unstable();
        all.dedup();
        self.labels.reserved.clear();
        for (a, n) in all {
            self.reserve(r, a, n);
        }
        self.ask_again(r);
        self.resend_labels();
    }

    /// All routes in the order of the tables.
    pub(super) fn resend_routes(&mut self) {
        let Some(tx) = &self.fib_tx else { return };
        for x in &self.insts {
            for (f, tab) in FAMILIES.into_iter().zip(&x.tabs) {
                let Some(tab) = tab else { continue };
                let mut all = tab.t.iter().filter(|d| tab.t.dest(*d).fib != 0).peekable();
                while all.peek().is_some() {
                    let mut to: Vec<RouteBatch> = vec![RouteBatch::with_capacity(x.vrf, 8192)];
                    let mut refs = HashMap::new();
                    for d in all.by_ref().take(8192) {
                        let (Some(p), set) = (tab.t.key(d).prefix(f), tab.t.dest(d).fib) else { continue };
                        let (n, a) = *refs.entry(set).or_insert_with(|| {
                            let t = self.fibs.target(set, x.vrf);
                            let n = to.iter().position(|b| b.vrf == t).unwrap_or_else(|| {
                                to.push(RouteBatch::new(t));
                                to.len() - 1
                            });
                            (n, to[n].attrs(self.fibs.list[set as usize].0.clone().expect("in use").0))
                        });
                        to[n].add(rib_api::Prefix::new(p.addr, p.len), a);
                    }
                    for b in to {
                        let _ = tx.send(Fib::Routes(b));
                    }
                }
            }
        }
    }

    /// Look at an event of a RIB that has restarted. Returns those that count now.
    pub(super) fn rejoin_filter(&mut self, ev: RibEvent) -> Option<RibEvent> {
        if self.rejoin.until.is_none() {
            return Some(ev);
        }
        for k in Known::of(&ev) {
            self.rejoin.unseen.remove(&k);
        }
        match &ev {
            RibEvent::NextHop(s) => {
                let k = (s.vrf, s.addr, s.color);
                self.rejoin.late.remove(&k);
                let up = |i: usize| self.nhs.map.get(&(i as u16, s.addr, s.color)).is_some_and(|n| self.nhs.list[*n as usize].ok);
                if !s.reachable && (0..self.insts.len()).any(|i| self.insts[i].vrf == s.vrf && !self.insts[i].conf.view && up(i)) {
                    dbg_log!(debug::NHT, "nht: {} is not reachable yet after the restart of the RIB", s.addr);
                    self.rejoin.late.insert(k, s.clone());
                    return None;
                }
            }
            RibEvent::LabelBindings(l) => {
                self.rejoin.bindings.clone_from(l);
                return None;
            }
            _ => {}
        }
        Some(ev)
    }

    pub(super) fn rejoin_tick(&mut self) {
        if self.rejoin.until.is_some_and(|t| t <= Instant::now()) {
            self.rejoined();
        }
    }

    /// The RIB had enough time: what is missing is gone.
    pub(super) fn rejoined(&mut self) {
        let old = std::mem::take(&mut self.rejoin);
        if old.until.is_none() {
            return;
        }
        for s in old.late.into_values() {
            self.rib_event(RibEvent::NextHop(s));
        }
        self.rib_event(RibEvent::LabelBindings(old.bindings));
        let mut unseen: Vec<Known> = old.unseen.into_iter().collect();
        // Interfaces and VRFs last, as what is in them goes with them.
        unseen.sort_by_key(|k| matches!(k, Known::Interface(..)) as u8 + 2 * matches!(k, Known::Vrf(..)) as u8);
        for k in unseen {
            self.rib_event(match k {
                Known::Interface(ifindex, name) if self.ifaces.get(&ifindex).is_some_and(|i| i.name == name) => RibEvent::InterfaceGone { ifindex, name },
                Known::Vrf(id, name) if self.vrfs.get(&name).is_some_and(|v| v.id == id) => RibEvent::VrfGone { id, name },
                // Renamed, or back with another number.
                Known::Interface(..) | Known::Vrf(..) => continue,
                Known::Route(vrf, proto, prefix) => {
                    // Another protocol may have the route now.
                    let p = Prefix { addr: prefix.addr(), len: prefix.len() };
                    if !self.insts.iter().any(|x| x.vrf == vrf && x.rib_routes.get(&p).is_some_and(|r| r.0 == proto)) {
                        continue;
                    }
                    RibEvent::Redistribute { vrf, routes: vec![rib_api::RedistributedRoute { prefix, proto, route: None }] }
                }
                Known::Locator(name) => RibEvent::LocatorGone { name },
                Known::StaticSid(sid) => RibEvent::StaticSidGone { sid },
                Known::Vni(vni) => RibEvent::VniGone { vni },
                Known::Mac(vni, mac, ip) => RibEvent::LocalMacGone { vni, mac, ip },
                Known::Segment(esi) => RibEvent::SegmentGone { esi },
            });
        }
        // All its routes are those that we know, unless it was a RIB without any.
        if !old.ready {
            self.sweep_routes();
        }
        self.mark();
    }

    /// After a restart of everything the RIB waits for us as long as the neighbours do.
    pub(super) fn tell_limit(&mut self) {
        let limit = self.conf.instances.iter().map(|i| i.gr_restart_time).max();
        if limit.is_some() && limit != self.left.limit {
            self.left.limit = limit;
            if let Some(r) = &self.rib {
                let _ = r.will_sweep(limit.map(|t| Duration::from_secs(t as u64)));
            }
        }
    }

    fn sweep_routes(&self) {
        if let Some(tx) = &self.fib_tx {
            let _ = tx.send(Fib::Sweep);
        }
    }

    /// Drop the routes of the process before this one, once all neighbours have
    /// sent theirs or after `bgp graceful-restart rib-stale-time`.
    pub(super) fn left_tick(&mut self) {
        if self.left.gone || self.insts.is_empty() || !self.gate.open {
            return;
        }
        let stale = self.insts.iter().map(|x| x.conf.gr_rib_stale).max().unwrap_or(0);
        if self.left.since.elapsed().as_secs() < stale as u64 {
            let quiet = |i: usize| !self.live_peers().any(|p| p.inst == i && p.conf.shutdown.is_none());
            let done = |i: usize| !self.holding(i) && (quiet(i) || self.initial_sync_done(i));
            let all = 0..self.insts.len();
            let synced = self.dirty_since.is_none() && all.clone().all(done) && !all.clone().all(quiet);
            if !std::mem::replace(&mut self.left.synced, synced) || !synced {
                return;
            }
        }
        self.left.gone = true;
        self.sweep_routes();
    }
}
