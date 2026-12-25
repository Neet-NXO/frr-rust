//! The virtual routers, without I/O: packets and events go in, [`Out`] comes out.

use crate::config::{Config, Group};
use crate::packet::{announcement, seconds, virtual_mac, Advert, TTL};
use module_api::kernel::{lacks, Feature};
use module_api::{debug, info, warn};
use proto_rt::ifaces::{ipv4_of, link_local_of};
use proto_rt::{Ifaces, Timers};
use rib_api::{InterfaceInfo, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv6Addr};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// When something could not be sent.
const RETRY: Duration = Duration::from_millis(200);

/// Priority of the router that the addresses belong to: always the master while it is there.
const OWNER: u8 = 255;

/// Interface and number of a virtual router.
pub type GroupKey = (String, u8);
/// The third part is true for IPv6.
pub type Key = (String, u8, bool);

// From here to `Virtual`: the names of the fields are a format, see `handover.rs`.

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum State {
    #[default]
    Initialize,
    Backup,
    Master,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Initialize => "Initialize",
            State::Backup => "Backup",
            State::Master => "Master",
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct Stats {
    pub sent: u32,
    pub received: u32,
    pub announced: u32,
    pub transitions: u32,
}

/// Our part in a virtual router, for one address family.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Router {
    pub state: State,
    /// The interface with the virtual MAC address.
    pub shared: Option<(u32, String)>,
    /// The source of our advertisements, while master.
    pub src: Option<IpAddr>,
    /// That of the master, in hundredths of a second.
    pub master_interval: u16,
    pub stats: Stats,
    pub addrs: Vec<IpAddr>,
    /// There is something to send as soon as the interface is up.
    pending: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Virtual {
    pub conf: Group,
    pub auto: bool,
    pub base: u32,
    /// IPv4 and IPv6.
    pub routers: [Router; 2],
}

#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    /// Start or stop listening for advertisements.
    Join { ifindex: u32, v6: bool, on: bool },
    /// Send an advertisement on the shared interface.
    Advert { key: Key, ifindex: u32, src: IpAddr, data: Vec<u8> },
    Frame { key: Key, ifindex: u32, data: Vec<u8> },
    Protodown { ifindex: u32, on: bool },
    /// Send router advertisements on it.
    RouterAdverts { ifindex: u32, on: bool },
}

#[derive(Clone, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum Timer {
    Advert(Key),
    MasterDown(Key),
}

#[derive(Default)]
pub struct Engine {
    pub groups: BTreeMap<GroupKey, Virtual>,
    ifaces: Ifaces,
    pub(crate) joined: BTreeSet<(u32, bool)>,
    /// Interfaces in VRFs where it is not possible, as already told.
    lost: BTreeSet<String>,
    pub(crate) timers: Timers<Timer>,
    pub debug: Arc<BTreeSet<String>>,
    pub out: Vec<Out>,
}

fn cs(t: u32) -> Duration {
    Duration::from_millis(t as u64 * 10)
}

impl Virtual {
    /// Skew time and master down interval, in hundredths of a second.
    pub fn times(&self, v6: bool) -> (u32, u32) {
        let c = &self.conf;
        let i = if c.version == 3 { self.routers[v6 as usize].master_interval } else { c.interval } as u32;
        let unit = if c.version == 3 { i } else { 100 };
        let skew = (256 - c.priority as u32) * unit / 256;
        (skew, 3 * i + skew)
    }
}

/// The one that the kernel derives from the virtual MAC address is the same on all routers.
/// Kernels before 4.5 cannot be told not to make it.
fn own_link_local(i: &InterfaceInfo) -> Option<Ipv6Addr> {
    let virt = |a: &Ipv6Addr| matches!(a.octets()[8..], [2, 0, 0x5e, 0xff, 0xfe, 0, 2, _]);
    let all = i.addrs.iter().filter_map(|a| if let IpAddr::V6(a) = a.addr { Some(a) } else { None });
    all.filter(|a| a.is_unicast_link_local()).find(|a| !virt(a)).or_else(|| link_local_of(i))
}

impl Engine {
    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }

    fn debugs(&self, what: &str) -> bool {
        self.debug.contains(what)
    }

    fn router(&mut self, k: &Key) -> Option<&mut Router> {
        // The key is only borrowed as a whole.
        self.groups.get_mut(&(k.0.clone(), k.1)).map(|g| &mut g.routers[k.2 as usize])
    }

    pub(crate) fn see(&mut self, ifaces: &Ifaces) {
        self.ifaces = Ifaces { ifs: ifaces.ifs.clone(), vrfs: BTreeMap::new() };
    }

    /// Bring everything in line with configuration and interfaces.
    pub fn refresh(&mut self, conf: &Config, ifaces: &Ifaces, now: Instant) {
        self.see(ifaces);
        let mut want: BTreeMap<GroupKey, (Group, bool)> = BTreeMap::new();
        for (name, (_, groups)) in &conf.ifs {
            want.extend(groups.iter().map(|(v, g)| ((name.clone(), *v), (g.clone(), false))));
        }
        if let Some(version) = conf.auto {
            for i in ifaces.ifs.values() {
                let Some((v6, vrid, base)) = self.shared_by(i) else { continue };
                let g = || (Group { version, addrs: vec![], ..conf.defaults.clone() }, true);
                let (g, true) = want.entry((base.name.clone(), vrid)).or_insert_with(g) else { continue };
                if !v6 || version == 3 {
                    let a = i.addrs.iter().map(|a| a.addr).filter(|a| a.is_ipv6() == v6);
                    g.addrs.extend(a.filter(|a| !matches!(a, IpAddr::V6(a) if proto_rt::ifaces::is_link_local(*a))));
                }
            }
        }
        for k in self.groups.keys().filter(|k| !want.contains_key(k)).cloned().collect::<Vec<_>>() {
            for v6 in [false, true] {
                self.shut(&(k.0.clone(), k.1, v6), now);
            }
            self.groups.remove(&k);
        }
        for (k, (g, auto)) in want {
            self.update(k, g, auto, now);
        }
        let join = self.listening();
        for (ifindex, v6) in self.joined.symmetric_difference(&join).copied() {
            self.out.push(Out::Join { ifindex, v6, on: join.contains(&(ifindex, v6)) });
        }
        self.joined = join;
    }

    /// Interfaces and families where others can be heard.
    fn listening(&self) -> BTreeSet<(u32, bool)> {
        let of = |g: &Virtual, v6: bool| (g.routers[v6 as usize].state != State::Initialize).then_some((g.base, v6));
        self.groups.values().flat_map(|g| [of(g, false), of(g, true)]).flatten().collect()
    }

    /// A new process goes on with `groups`.
    pub(crate) fn adopt(&mut self, groups: BTreeMap<GroupKey, Virtual>, timers: Timers<Timer>) {
        (self.groups, self.timers) = (groups, timers);
        self.joined = self.listening();
    }

    /// If this is a shared interface: family, number, and the interface below.
    fn shared_by(&self, i: &InterfaceInfo) -> Option<(bool, u8, &InterfaceInfo)> {
        let [0, 0, 0x5e, 0, family @ 1..=2, vrid] = i.mac[..] else { return None };
        let base = self.ifaces.get(i.parent).filter(|b| b.vrf == i.vrf && vrid != 0)?;
        Some((family == 2, vrid, base))
    }

    fn update(&mut self, k: GroupKey, conf: Group, auto: bool, now: Instant) {
        let base = self.ifaces.by_name(&k.0).cloned();
        let ifindex = base.as_ref().map_or(0, |b| b.ifindex);
        let old = self.groups.get(&k).map(|g| (g.conf.clone(), g.base));
        let other = old.is_some_and(|(c, b)| c.version != conf.version || b != ifindex);
        for v6 in [false, true] {
            let key = (k.0.clone(), k.1, v6);
            let mac = virtual_mac(v6, k.1);
            let shared = self.ifaces.ifs.values().find(|i| i.mac == mac && i.parent == ifindex && ifindex != 0).cloned();
            let new = shared.as_ref().map(|i| (i.ifindex, i.name.clone()));
            let src = match (&base, &shared) {
                (Some(b), _) if !v6 => ipv4_of(b).next().map(|a| a.0.into()),
                (_, Some(s)) if v6 => own_link_local(s).map(IpAddr::V6),
                _ => None,
            };
            let addrs: Vec<IpAddr> = conf.addrs.iter().filter(|a| a.is_ipv6() == v6).copied().collect();
            // Without a link-local address it can start, but not send.
            // Nor in a VRF where the kernel loses the packets: all would be masters.
            let lost = !v6 && lacks(Feature::VrfGroups) && base.as_ref().is_some_and(|b| b.vrf != VrfId::DEFAULT);
            if lost && self.lost.insert(k.0.clone()) {
                warn!("{}: this kernel does not support {}", k.0, Feature::VrfGroups.title());
            }
            let runs = !lost && !conf.shutdown && new.is_some() && !addrs.is_empty() && if v6 { conf.version == 3 } else { src.is_some() };
            let replaced = self.router(&key).is_some_and(|r| r.shared != new && r.shared.is_some());
            if other || replaced || !runs {
                self.shut(&key, now);
            }
            let g = self.groups.entry(k.clone()).or_insert_with(|| Virtual { conf: conf.clone(), auto, base: ifindex, routers: Default::default() });
            let faster = conf.interval < g.conf.interval;
            g.conf = Group { addrs: conf.addrs.clone(), ..conf.clone() };
            g.auto = auto;
            g.base = ifindex;
            let r = &mut g.routers[v6 as usize];
            r.shared = new;
            let fresh: Vec<IpAddr> = addrs.iter().filter(|a| !r.addrs.contains(a)).copied().collect();
            r.addrs = addrs;
            if !runs {
                continue;
            }
            let up = shared.is_some_and(|i| i.oper_up);
            match r.state {
                State::Initialize => {
                    // Wait for a master, even if we have the highest priority.
                    r.master_interval = conf.interval;
                    if conf.priority == OWNER {
                        self.lead(&key, now);
                    } else {
                        self.change(&key, State::Backup);
                        self.wait_for_master(&key, now);
                    }
                }
                State::Backup if conf.priority == OWNER => self.lead(&key, now),
                State::Backup => {}
                State::Master => {
                    if r.src != src {
                        r.src = src;
                        r.pending = true;
                    }
                    if r.pending {
                        if up {
                            self.take_over(&key, now);
                        }
                    } else {
                        fresh.into_iter().for_each(|a| self.announce(&key, a));
                    }
                    if faster {
                        self.schedule(&key, now);
                    }
                }
            }
        }
    }

    fn change(&mut self, k: &Key, to: State) {
        let base = self.groups[&(k.0.clone(), k.1)].base;
        let v4_src = self.ifaces.get(base).and_then(|b| ipv4_of(b).next()).map(|a| a.0.into());
        let Some(r) = self.router(k) else { return };
        let Some((ifindex, _)) = r.shared.clone() else { return };
        let from = std::mem::replace(&mut r.state, to);
        r.stats.transitions += 1;
        r.pending = to == State::Master;
        r.src = None;
        info!("{} {} {}: {} -> {}", k.0, k.1, if k.2 { "IPv6" } else { "IPv4" }, from.name(), to.name());
        if to == State::Master {
            let src = if k.2 { self.ifaces.get(ifindex).and_then(own_link_local).map(IpAddr::V6) } else { v4_src };
            self.router(k).unwrap().src = src;
        }
        if to == State::Initialize {
            self.router(k).unwrap().master_interval = 0;
            self.timers.cancel(&Timer::MasterDown(k.clone()));
        }
        if to != State::Master {
            self.timers.cancel(&Timer::Advert(k.clone()));
        }
        // Without one, hosts would find the address here, too.
        self.out.push(Out::Protodown { ifindex, on: to != State::Master });
        if k.2 && (to == State::Master || from == State::Master) {
            self.out.push(Out::RouterAdverts { ifindex, on: to == State::Master });
        }
    }

    /// Stop taking part.
    fn shut(&mut self, k: &Key, now: Instant) {
        let state = self.router(k).map_or(State::Initialize, |r| r.state);
        if state == State::Master {
            self.advertise(k, Some(0), now);
        }
        if state != State::Initialize {
            self.change(k, State::Initialize);
        }
    }

    pub fn stop(&mut self, now: Instant) {
        for k in self.groups.keys().cloned().collect::<Vec<_>>() {
            for v6 in [false, true] {
                self.shut(&(k.0.clone(), k.1, v6), now);
            }
        }
    }

    fn wait_for_master(&mut self, k: &Key, now: Instant) {
        let (_, down) = self.groups[&(k.0.clone(), k.1)].times(k.2);
        self.timers.set(Timer::MasterDown(k.clone()), now + cs(down));
    }

    fn schedule(&mut self, k: &Key, now: Instant) {
        let i = self.groups[&(k.0.clone(), k.1)].conf.interval;
        self.timers.set(Timer::Advert(k.clone()), now + cs(i as u32));
    }

    fn up(&self, k: &Key) -> bool {
        let r = &self.groups[&(k.0.clone(), k.1)].routers[k.2 as usize];
        r.shared.as_ref().and_then(|s| self.ifaces.get(s.0)).is_some_and(|i| i.oper_up)
    }

    fn advertise(&mut self, k: &Key, priority: Option<u8>, _now: Instant) {
        if !self.up(k) {
            return;
        }
        let g = &self.groups[&(k.0.clone(), k.1)];
        let r = &g.routers[k.2 as usize];
        let (Some(src), Some((ifindex, _))) = (r.src, r.shared.clone()) else { return };
        let c = &g.conf;
        let a = Advert { version: c.version, vrid: k.1, priority: priority.unwrap_or(c.priority), interval: c.interval, addrs: r.addrs.clone() };
        if self.debugs("packets") {
            debug!("{} {}: sending from {src}: {a:?}", k.0, k.1);
        }
        self.out.push(Out::Advert { key: k.clone(), ifindex, src, data: a.encode(src, c.pseudo) });
        self.router(k).unwrap().stats.sent += 1;
    }

    fn announce(&mut self, k: &Key, a: IpAddr) {
        if self.debugs(if k.2 { "ndisc" } else { "arp" }) {
            debug!("{} {}: announcing {a}", k.0, k.1);
        }
        let Some(r) = self.router(k) else { return };
        let Some((ifindex, _)) = r.shared else { return };
        r.stats.announced += 1;
        self.out.push(Out::Frame { key: k.clone(), ifindex, data: announcement(virtual_mac(k.2, k.1), a) });
    }

    /// Become the master.
    fn lead(&mut self, k: &Key, now: Instant) {
        self.timers.cancel(&Timer::MasterDown(k.clone()));
        self.change(k, State::Master);
        self.schedule(k, now);
        if self.up(k) {
            self.take_over(k, now);
        }
    }

    /// Tell everybody that we are the master now.
    fn take_over(&mut self, k: &Key, now: Instant) {
        let Some(r) = self.router(k) else { return };
        r.pending = false;
        if r.src.is_none() {
            r.pending = true;
            return;
        }
        let addrs = r.addrs.clone();
        self.advertise(k, None, now);
        self.schedule(k, now);
        addrs.into_iter().for_each(|a| self.announce(k, a));
    }

    /// The last [`Out::Advert`] or [`Out::Frame`] could not be sent: the interface
    /// is not quite up.
    pub fn failed(&mut self, k: &Key, frame: bool, now: Instant) {
        let Some(r) = self.router(k) else { return };
        let s = if frame { &mut r.stats.announced } else { &mut r.stats.sent };
        *s = s.saturating_sub(1);
        if r.state == State::Master {
            r.pending = true;
            self.timers.set(Timer::Advert(k.clone()), now + RETRY);
        }
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::Advert(k) => {
                    if self.router(&k).is_none_or(|r| r.state != State::Master) {
                        continue;
                    }
                    self.schedule(&k, now);
                    if !self.up(&k) {
                        // Everything is to be said again when it is up.
                        self.router(&k).unwrap().pending = true;
                    } else if self.router(&k).unwrap().pending {
                        self.take_over(&k, now);
                    } else {
                        self.advertise(&k, None, now);
                    }
                }
                Timer::MasterDown(k) => self.lead(&k, now),
            }
        }
    }

    /// While another process is about to take over: the others have to hear a master. Nothing
    /// else happens.
    pub fn overlap(&mut self, now: Instant) {
        let advert = |(t, at): (&Timer, Instant)| if let Timer::Advert(k) = t { (at <= now).then(|| k.clone()) } else { None };
        for k in self.timers.iter().filter_map(advert).collect::<Vec<_>>() {
            self.schedule(&k, now);
            if self.up(&k) && !self.router(&k).unwrap().pending {
                self.advertise(&k, None, now);
            }
        }
    }

    pub fn overlap_deadline(&self) -> Option<Instant> {
        self.timers.iter().find(|t| matches!(t.0, Timer::Advert(_))).map(|t| t.1)
    }

    pub fn receive(&mut self, v6: bool, src: IpAddr, ifindex: u32, ttl: Option<u8>, p: &[u8], now: Instant) {
        let Some(vrid) = p.get(1) else { return };
        let Some(name) = self.ifaces.get(ifindex).map(|i| i.name.clone()) else { return };
        let k = (name, *vrid, v6);
        let Some(g) = self.groups.get(&(k.0.clone(), k.1)) else { return };
        let r = &g.routers[v6 as usize];
        // The owner of the addresses may send from one that we have too, in reserve.
        let shared = r.addrs.contains(&src) && r.src != Some(src);
        let own = !shared && self.ifaces.ifs.values().any(|i| i.addrs.iter().any(|a| a.addr == src));
        if r.state == State::Initialize || own {
            return;
        }
        let bad = |why: &str| {
            if self.debugs("protocol") || self.debugs("packets") {
                debug!("{} {}: from {src}: {why}", k.0, k.1);
            }
        };
        if ttl != Some(TTL) {
            return bad("wrong hop count");
        }
        let a = match Advert::decode(p, src, g.conf.version, g.conf.pseudo) {
            Ok(a) => a,
            Err(e) => return bad(e),
        };
        if a.version == 2 && a.interval != seconds(g.conf.interval) as u16 * 100 {
            return bad("another advertisement interval");
        }
        if a.addrs.len() != r.addrs.len() {
            bad("another number of addresses");
        }
        if self.debugs("packets") {
            debug!("{} {}: from {src}: {a:?}", k.0, k.1);
        }
        let ours = g.conf.priority;
        let follow = match r.state {
            State::Master => a.priority != 0 && (a.priority, Some(src)) > (ours, r.src),
            _ => a.priority != 0 && (!g.conf.preempt || a.priority >= ours),
        };
        let (state, version) = (r.state, a.version);
        let (skew, _) = g.times(v6);
        let r = self.router(&k).unwrap();
        r.stats.received += 1;
        if follow {
            if version == 3 {
                r.master_interval = a.interval;
            }
            if state == State::Master {
                self.change(&k, State::Backup);
            }
            self.wait_for_master(&k, now);
        } else if a.priority == 0 {
            if state == State::Master {
                self.advertise(&k, None, now);
                self.schedule(&k, now);
            } else {
                // Take over soon; those with a higher priority do so first.
                self.timers.set(Timer::MasterDown(k), now + cs(skew));
            }
        }
    }
}
