//! One IS-IS area as a state machine. Adjacencies are in `adj`, flooding in
//! `flood`, our own LSPs in `orig` and routes in `spf`.
//!
//! What can be serialized here goes to the process that takes the place of this one, see
//! `state`. So the fields and variants of these types are a format: new ones need a default,
//! and those that are there are neither renamed nor changed.

use crate::conf::{Conf, IfConf, L1, L12, L2};
use crate::mib::{Counts, LevelCounts};
use crate::tlv::*;
use igp::throttle::{Ietf, Throttle, ThrottleConf};
use igp::timer::{Ms, Rng, Timers};
use rib_api::*;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const ALL_L1: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x14];
pub const ALL_L2: [u8; 6] = [0x01, 0x80, 0xc2, 0x00, 0x00, 0x15];
pub const ALL_IS: [u8; 6] = [0x09, 0x00, 0x2b, 0x00, 0x00, 0x05];

#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    Send { ifindex: u32, dst: [u8; 6], pdu: Vec<u8> },
    Routes(RouteBatch),
    /// Find out the labels that these routers have for these prefixes.
    Remote(BTreeSet<ldp_api::Tunnel>),
    Labels(Vec<(u32, Option<LabelAction>)>),
    /// Ranges of labels, by their start and size.
    Reserve(u32, u32),
    Release(u32, u32),
    /// All our SRv6 segments.
    Sids(BTreeMap<std::net::Ipv6Addr, SidAction>),
    /// What others may know of a level.
    Ted(u8, Option<ted_api::Topology>),
    Trap(module_api::snmp::Trap),
    /// Watch a neighbour, or with `None` no longer.
    Bfd { ifindex: u32, local: IpAddr, peer: IpAddr, conf: Option<Option<String>> },
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Lan,
    P2p,
    Loopback,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AdjState {
    Down,
    Initializing,
    Up,
}

/// A neighbour on a circuit. On a LAN there is one for each level.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Adj {
    /// For SNMP, on its circuit.
    pub num: u32,
    pub sys: SysId,
    pub mac: [u8; 6],
    pub state: AdjState,
    /// Levels it is used for.
    pub levels: u8,
    /// Levels it says it does on this circuit.
    pub circuit: u8,
    pub hold: u16,
    pub since: Ms,
    pub priority: u8,
    pub lan_id: NodeId,
    pub threeway: u8,
    pub ext_circuit: Option<u32>,
    pub says: Hello,
    /// Topologies both sides take part in.
    pub mt: Vec<u16>,
    pub flaps: u32,
    pub last_flap: Ms,
    #[serde(skip)]
    pub reason: &'static str,
    pub bfd: Option<(IpAddr, IpAddr)>,
    /// Changes of its role as designated router.
    pub dis_changes: u32,
    pub is_dis: bool,
    pub dis_since: Ms,
    /// Labels for its adjacency segments: IPv4, IPv6, and those with a backup.
    pub sids: [Option<u32>; 4],
}

impl Adj {
    pub fn up(&self) -> bool {
        self.state == AdjState::Up
    }
    /// Its address as a next hop, best one of our subnets.
    pub fn addr4(&self, ours: &[InterfaceAddr]) -> Option<Ipv4Addr> {
        let fits = |a: &&Ipv4Addr| ours.iter().any(|o| Prefix::new(o.addr, o.len).contains(IpAddr::V4(**a)) || o.peer == Some(IpAddr::V4(**a)));
        self.says.addrs4.iter().find(fits).or(self.says.addrs4.first()).copied()
    }
    pub fn addr6(&self) -> Option<Ipv6Addr> {
        self.says.addrs6.iter().find(|a| a.is_unicast_link_local()).copied()
    }
}

/// What a circuit has for each level.
#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct CircuitLevel {
    /// The LAN's pseudonode; zeros if it has none.
    pub dis: NodeId,
    pub is_dis: bool,
    /// The first election waits until everybody had a chance to speak.
    pub elect: bool,
    pub dis_changes: u32,
    /// LSPs to send, and when; those that were sent before are waiting for
    /// their acknowledgement.
    pub srm: BTreeMap<LspId, (Ms, bool)>,
    /// Those of them that the neighbour is to keep for itself.
    pub quiet: BTreeSet<LspId>,
    /// LSPs to acknowledge or ask for.
    pub ssn: BTreeSet<LspId>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Circuit {
    pub ifindex: u32,
    pub name: String,
    /// Another process has it from the configuration.
    #[serde(skip)]
    pub conf: IfConf,
    pub kind: Kind,
    pub passive: bool,
    /// 1 to 255, distinct among LANs.
    pub id: u8,
    pub mac: [u8; 6],
    /// Longest PDU.
    pub mtu: usize,
    pub up: bool,
    pub level: u8,
    pub addrs4: Vec<InterfaceAddr>,
    pub ll6: Vec<Ipv6Addr>,
    pub addrs6: Vec<InterfaceAddr>,
    /// By level (0 on point-to-point links) and system.
    pub adjs: BTreeMap<(u8, SysId), Adj>,
    pub lv: [CircuitLevel; 2],
    pub rx: [u64; 10],
    pub tx: [u64; 10],
    /// Hellos not accepted.
    pub rejected: u64,
    pub counts: Counts,
    #[serde(with = "crate::state::twice")]
    pub ldp_waiting: Option<Option<Ms>>,
}

impl Circuit {
    pub fn lv(&mut self, level: u8) -> &mut CircuitLevel {
        &mut self.lv[level as usize - 1]
    }
    pub fn active(&self) -> bool {
        self.up && !self.passive && self.kind != Kind::Loopback
    }
    /// The adjacencies that count at a level.
    pub fn ups(&self, level: u8) -> impl Iterator<Item = &Adj> {
        self.adjs.iter().filter(move |((l, _), a)| a.up() && a.levels & level != 0 && (*l == 0 || *l == level)).map(|x| x.1)
    }
    pub fn metric(&self, level: u8) -> u32 {
        self.conf.metric.at(level)
    }
}

/// A link state PDU in the database.
#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Lsp {
    #[serde(with = "crate::state::boxed")]
    pub pdu: Box<[u8]>,
    /// When its lifetime is over.
    pub expires: Ms,
    /// Dead: for how long it stays to be flooded.
    pub gone_at: Option<Ms>,
    pub installed: Ms,
    pub own: bool,
}

impl Lsp {
    pub fn view(&self) -> LspView<'_> {
        LspView(&self.pdu)
    }
    pub fn lifetime(&self, now: Ms) -> u16 {
        if self.gone_at.is_some() { 0 } else { (self.expires.saturating_sub(now)).div_ceil(1000) as u16 }
    }
    pub fn entry(&self, now: Ms) -> Entry {
        let v = self.view();
        Entry { lifetime: self.lifetime(now), id: v.id(), seq: v.seq(), cksum: v.cksum() }
    }
    pub fn dead(&self) -> bool {
        self.gone_at.is_some()
    }
}

/// What is not serialized follows from the database, or is handed over with it.
#[derive(Serialize, Deserialize, Default)]
pub struct Level {
    #[serde(skip)]
    pub db: BTreeMap<LspId, Lsp>,
    #[serde(skip)]
    pub trees: Vec<crate::spf::Tree>,
    #[serde(skip)]
    pub routes: BTreeMap<Prefix, crate::spf::Route>,
    #[serde(skip)]
    pub caps: BTreeMap<SysId, crate::sr::Caps>,
    /// The definitions in use of flexible algorithms, and whose they are.
    #[serde(skip)]
    pub fads: BTreeMap<u8, (SysId, crate::sr::Fad)>,
    #[serde(skip)]
    pub flex: BTreeMap<u8, crate::sr::Flex>,
    pub spf: Throttle,
    pub ietf: Ietf,
    pub spf_runs: u32,
    pub spf_last: Ms,
    pub spf_us: u64,
    pub gen: Throttle,
    /// Where each piece of our LSPs is, so that a change stays in one fragment.
    pub places: BTreeMap<u8, BTreeMap<Vec<u8>, u8>>,
    pub gen_count: u32,
    pub purges: u32,
    pub counts: LevelCounts,
    /// External routes that we announce.
    #[serde(skip)]
    pub ext: BTreeMap<Prefix, u32>,
}

#[derive(Serialize, Deserialize, Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub(crate) enum T {
    /// Circuit and level.
    Hello(u32, u8),
    Hold(u32, u8, SysId),
    Elect(u32, u8),
    Csnp(u32, u8),
    Psnp(u32, u8),
    Tx(u32, u8),
    /// Our LSPs at a level: those of the router (0) or of a pseudonode.
    Gen(u8, u8),
    Refresh(u8, u8),
    Expire(u8, LspId),
    Spf(u8),
    Overload,
    /// OpenFabric: the first exchange, and the tier.
    Sync,
    Tier,
    Ldp(u32),
    /// Others need to know what has changed at a level.
    Ted(u8),
    /// Look at the routes from elsewhere.
    Ext,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Stats {
    pub rx: [u64; 10],
    pub tx: [u64; 10],
    /// Received, but of no use.
    pub dropped: [u64; 10],
    /// LSPs that nobody acknowledged in time.
    pub resent: u64,
    pub errors: BTreeMap<Cow<'static, str>, u64>,
}

/// Position of a PDU type in counters.
pub fn slot(kind: u8) -> usize {
    match kind {
        LAN_L1 => 0,
        LAN_L2 => 1,
        P2P => 2,
        LSP_L1 => 3,
        LSP_L2 => 4,
        LSP_CIRCUIT => 9,
        CSNP_L1 => 5,
        CSNP_L2 => 6,
        PSNP_L1 => 7,
        _ => 8,
    }
}

/// Routes from elsewhere.
pub type Redistributed = BTreeMap<Prefix, BTreeMap<Proto, RouteAttrs>>;

pub struct Engine {
    pub now: Ms,
    /// Unix time in milliseconds at `now` 0.
    pub wall: i64,
    pub vrf: VrfId,
    pub conf: Conf,
    pub hostname: String,
    pub rid: Option<Ipv4Addr>,
    pub links: BTreeMap<u32, InterfaceInfo>,
    pub circuits: BTreeMap<u32, Circuit>,
    pub levels: [Level; 2],
    pub(crate) timers: Timers<T>,
    pub rng: Rng,
    pub out: Vec<Out>,
    pub stats: Stats,
    pub names: BTreeMap<SysId, (String, u8)>,
    pub redist: Redistributed,
    /// Overloaded because we have just started.
    pub starting: bool,
    /// Routes in the RIB.
    pub installed: BTreeMap<Prefix, RouteAttrs>,
    pub rib_dirty: bool,
    pub sr: crate::sr::Sr,
    pub srv6: crate::srv6::Srv6,
    pub fabric: crate::fabric::Fabric,
    /// Labels of remote routers, from LDP.
    pub remote: BTreeMap<ldp_api::Tunnel, ldp_api::RemoteLabels>,
    /// What LDP was asked for.
    pub(crate) asked: BTreeSet<ldp_api::Tunnel>,
    pub started: Ms,
    pub ted_wanted: bool,
    /// Number of the latest circuit.
    pub(crate) next_num: u32,
    pub(crate) was_overloaded: bool,
    /// When notifications of each kind were last sent.
    pub(crate) told: BTreeMap<u32, Ms>,
}

impl Engine {
    pub fn new(vrf: VrfId, now: Ms, wall: i64, seed: u64) -> Engine {
        Engine {
            now, wall, vrf, conf: Conf::new(false, ""), hostname: String::new(), rid: None, links: BTreeMap::new(), circuits: BTreeMap::new(),
            levels: Default::default(), timers: Timers::default(), rng: Rng::new(seed), out: vec![], stats: Stats::default(), names: BTreeMap::new(),
            redist: BTreeMap::new(), starting: false, installed: BTreeMap::new(), rib_dirty: false, sr: Default::default(), srv6: Default::default(), fabric: Default::default(), remote: BTreeMap::new(), asked: BTreeSet::new(), started: now,
            ted_wanted: false, next_num: 0, was_overloaded: false, told: BTreeMap::new(),
        }
    }

    pub fn running(&self) -> bool {
        !self.conf.areas.is_empty()
    }
    pub fn lv(&self, level: u8) -> &Level {
        &self.levels[level as usize - 1]
    }
    pub fn lv_mut(&mut self, level: u8) -> &mut Level {
        &mut self.levels[level as usize - 1]
    }
    pub fn each_level(&self) -> impl Iterator<Item = u8> {
        let t = self.conf.is_type;
        [L1, L2].into_iter().filter(move |l| t & l != 0)
    }

    pub fn deadline(&self) -> Option<Ms> {
        self.timers.next()
    }

    pub fn tick(&mut self, now: Ms) {
        self.now = now;
        while let Some(t) = self.timers.pop(now) {
            match t {
                T::Hello(c, l) => self.send_hello(c, l),
                T::Hold(c, l, s) => self.adj_down(c, (l, s), "Hold time expired"),
                T::Elect(c, l) => {
                    if let Some(x) = self.circuits.get_mut(&c) {
                        x.lv(l).elect = true;
                    }
                    self.elect(c, l);
                }
                T::Csnp(c, l) => self.csnp_due(c, l),
                T::Psnp(c, l) => self.send_psnp(c, l),
                T::Tx(c, l) => self.send_lsps(c, l),
                T::Gen(l, pn) => self.generate(l, pn, false),
                T::Refresh(l, pn) => self.generate(l, pn, true),
                T::Expire(l, id) => self.expire(l, id),
                T::Spf(l) => self.run_spf(l),
                T::Overload => {
                    self.starting = false;
                    self.changed(L12);
                }
                T::Sync => self.sync_check(),
                T::Tier => self.tier_due(),
                T::Ldp(c) => self.ldp_timeout(c),
                T::Ted(l) => self.give_ted(l),
                T::Ext => self.sync_ext(),
            }
        }
        if std::mem::take(&mut self.sr.check) {
            self.sync_adj_sids();
            self.sync_srv6();
        }
        if std::mem::take(&mut self.rib_dirty) {
            self.install();
        }
        self.check_overload();
    }

    pub fn error(&mut self, what: &'static str) {
        *self.stats.errors.entry(what.into()).or_default() += 1;
    }

    /// Apply a configuration. What has changed starts over as far as needed.
    pub fn configure(&mut self, c: Conf) {
        let old = std::mem::replace(&mut self.conf, c);
        let new = &self.conf;
        let first = old.areas.is_empty();
        let restart = !first && (old.sys != new.sys || old.is_type != new.is_type || new.areas.is_empty() || old.lsp_mtu != new.lsp_mtu);
        if first && !new.areas.is_empty() {
            self.started = self.now;
            if new.overload_startup > 0 {
                self.starting = true;
                self.timers.set(T::Overload, self.now + new.overload_startup as Ms * 1000);
            }
        }
        if restart {
            let new = std::mem::replace(&mut self.conf, old);
            self.reset();
            self.conf = new;
            self.sync_circuits();
        } else {
            let areas = old.areas != self.conf.areas;
            self.sync_circuits();
            if areas {
                self.hello_all();
            }
        }
        self.sr_configure();
        self.changed(L12);
        self.sync_ext();
        for l in self.each_level().collect::<Vec<_>>() {
            self.spf_soon(l);
        }
        self.ted_soon(L12);
        self.rib_dirty = true;
        self.timers.set_min(T::Spf(0), self.now);
    }

    pub fn set_link(&mut self, i: InterfaceInfo) {
        if i.vrf != self.vrf {
            return self.del_link(i.ifindex);
        }
        self.links.insert(i.ifindex, i);
        self.sync_circuits();
    }

    pub fn del_link(&mut self, ifindex: u32) {
        if self.links.remove(&ifindex).is_some() {
            self.sync_circuits();
        }
    }

    pub fn set_router_id(&mut self, a: Option<Ipv4Addr>) {
        if self.rid != a {
            self.rid = a;
            self.changed(L12);
        }
    }

    pub fn set_hostname(&mut self, n: &str) {
        if self.hostname != n {
            self.hostname = n.into();
            self.changed(L12);
        }
    }

    /// Bring the circuits in line with interfaces and configuration.
    pub(crate) fn sync_circuits(&mut self) {
        let mut want = BTreeMap::new();
        if self.running() {
            for l in self.links.values() {
                let Some(c) = self.conf.ifs.get(&l.name) else { continue };
                want.insert(l.ifindex, (l.clone(), c.clone()));
            }
        }
        let gone: Vec<u32> = self.circuits.keys().copied().filter(|i| !want.contains_key(i)).collect();
        for i in gone {
            self.circuit_down(i, "Circuit deleted");
            self.circuits.remove(&i);
            self.changed(L12);
        }
        for (i, (l, conf)) in want {
            let kind = if l.loopback || l.kind == "dummy" && self.conf.fabric {
                Kind::Loopback
            } else if conf.p2p || !l.broadcast {
                Kind::P2p
            } else {
                Kind::Lan
            };
            let mut c = Circuit {
                ifindex: i,
                name: l.name.clone(),
                kind,
                // RFC 9346, 4: no hellos to another AS.
                passive: conf.passive || kind == Kind::Loopback
                    || self.conf.te && self.conf.te_inter_as.is_some() && conf.link.as_ref().is_some_and(|l| l.neighbor.is_some()),
                id: 0,
                mac: l.mac.get(..6).and_then(|m| m.try_into().ok()).unwrap_or_default(),
                mtu: (l.mtu as usize).saturating_sub(3).min(16000),
                up: l.admin_up && l.oper_up,
                level: conf.circuit & self.conf.is_type,
                addrs4: if conf.v4 { l.addrs.iter().filter(|a| a.addr.is_ipv4() && !a.addr.is_loopback()).copied().collect() } else { vec![] },
                ll6: vec![],
                addrs6: vec![],
                adjs: BTreeMap::new(),
                lv: Default::default(),
                rx: [0; 10],
                tx: [0; 10],
                rejected: 0,
                counts: Counts::default(),
                ldp_waiting: None,
                conf,
            };
            if c.conf.v6 {
                for a in &l.addrs {
                    match a.addr {
                        IpAddr::V6(x) if x.is_unicast_link_local() => c.ll6.push(x),
                        IpAddr::V6(x) if !x.is_loopback() => c.addrs6.push(*a),
                        _ => {}
                    }
                }
            }
            match self.circuits.get(&i) {
                None => {
                    c.id = (1..=255).find(|n| !self.circuits.values().any(|c| c.id == *n)).unwrap_or(0);
                    self.next_num += 1;
                    c.counts.num = self.next_num;
                    let start = c.up;
                    self.circuits.insert(i, c);
                    if start {
                        self.circuit_up(i);
                    }
                    self.changed(L12);
                }
                Some(o) => {
                    let same = o.conf == c.conf && o.addrs4 == c.addrs4 && o.addrs6 == c.addrs6 && o.ll6 == c.ll6 && o.up == c.up && o.mtu == c.mtu;
                    let restart = (o.kind, o.passive, o.level, o.mac, o.up) != (c.kind, c.passive, c.level, c.mac, c.up)
                        || (o.conf.v4, o.conf.v6) != (c.conf.v4, c.conf.v6);
                    let timers = o.conf.hello != c.conf.hello || o.conf.priority != c.conf.priority;
                    let levels = o.conf.bfd != c.conf.bfd || o.conf.bfd_profile != c.conf.bfd_profile;
                    if same && !restart {
                        continue;
                    }
                    if restart {
                        self.circuit_down(i, if c.up { "Configuration changed" } else { "Circuit down" });
                    }
                    if let Some(o) = self.circuits.get_mut(&i) {
                        (c.id, c.rx, c.tx, c.rejected) = (o.id, o.rx, o.tx, o.rejected);
                        c.counts = std::mem::take(&mut o.counts);
                        c.adjs = std::mem::take(&mut o.adjs);
                        c.lv = std::mem::take(&mut o.lv);
                        c.ldp_waiting = o.ldp_waiting;
                        *o = c;
                    }
                    if restart && self.circuits[&i].up {
                        self.circuit_up(i);
                    } else if self.circuits[&i].active() {
                        self.hello_now(i);
                        if timers {
                            for l in [L1, L2] {
                                self.elect(i, l);
                            }
                        }
                        if levels {
                            self.sync_bfd(i);
                        }
                        // Next hops can depend on our addresses.
                        for l in self.each_level().collect::<Vec<_>>() {
                            self.spf_soon(l);
                        }
                    }
                    self.changed(L12);
                }
            }
        }
    }

    fn circuit_up(&mut self, i: u32) {
        if let Some(c) = self.circuits.get_mut(&i) {
            c.counts.up_since = Some(self.now);
        }
        let c = &self.circuits[&i];
        if !c.active() {
            return;
        }
        let (kind, level, hello, csnp) = (c.kind, c.level, c.conf.hello, c.conf.csnp);
        self.hello_now(i);
        self.ldp_start(i);
        for l in [L1, L2] {
            if level & l == 0 {
                continue;
            }
            if kind == Kind::Lan {
                self.timers.set(T::Elect(i, l), self.now + 2000 * hello.at(l) as Ms);
            }
            let at = self.now + self.rng.reduce(1000 * csnp.at(l) as Ms, 10);
            self.timers.set(T::Csnp(i, l), at);
        }
    }

    fn circuit_down(&mut self, i: u32, why: &'static str) {
        let Some(c) = self.circuits.get(&i) else { return };
        for k in c.adjs.keys().copied().collect::<Vec<_>>() {
            self.adj_down(i, k, why);
        }
        for l in [L1, L2] {
            self.resign(i, l);
        }
        if let Some(c) = self.circuits.get_mut(&i) {
            c.lv = Default::default();
        }
        self.timers.cancel_if(|t| {
            matches!(t, T::Hello(c, _) | T::Hold(c, ..) | T::Elect(c, _) | T::Csnp(c, _) | T::Psnp(c, _) | T::Tx(c, _) | T::Ldp(c) if *c == i)
        });
    }

    /// Forget everything, as `clear isis` or a new identity demands.
    pub fn reset(&mut self) {
        for i in self.circuits.keys().copied().collect::<Vec<_>>() {
            self.circuit_down(i, "Process reset");
        }
        self.circuits.clear();
        self.levels = Default::default();
        self.fabric = Default::default();
        self.names.clear();
        let keep = self.timers.get(T::Overload);
        self.timers = Timers::default();
        if let Some(at) = keep {
            self.timers.set(T::Overload, at);
        }
        self.rib_dirty = true;
    }

    /// Start over with the same configuration.
    pub fn restart(&mut self) {
        self.reset();
        self.sync_circuits();
        self.changed(L12);
        self.sync_ext();
        self.timers.set_min(T::Spf(0), self.now);
    }

    /// Tell the neighbours that we leave.
    pub fn stop(&mut self) {
        for l in self.each_level().collect::<Vec<_>>() {
            let own: Vec<LspId> = self.lv(l).db.iter().filter(|(_, x)| x.own && !x.dead()).map(|(k, _)| *k).collect();
            for id in own {
                self.purge(l, id, None);
            }
            // There is no later.
            self.now += 1;
            for c in self.circuits.keys().copied().collect::<Vec<_>>() {
                self.send_lsps(c, l);
            }
        }
        for i in self.circuits.keys().copied().collect::<Vec<_>>() {
            self.circuit_down(i, "Process stopped");
        }
        self.stop_srv6();
        self.circuits.clear();
    }

    /// Our own LSPs are out of date.
    pub fn changed(&mut self, levels: u8) {
        self.sr.check = true;
        if !self.running() {
            return;
        }
        for l in self.each_level().filter(|l| levels & l != 0).collect::<Vec<_>>() {
            self.gen_soon(l, 0);
        }
    }

    pub(crate) fn gen_soon(&mut self, l: u8, pn: u8) {
        if self.timers.active(T::Gen(l, pn)) {
            return;
        }
        let now = self.now;
        let at = if let (Some(s), 0) = (self.conf.gen_interval.at(l), pn) {
            let c = ThrottleConf { delay: 50, initial: s as Ms * 1000, max: s as Ms * 1000 };
            self.lv_mut(l).gen.schedule(now, &c)
        } else if pn == 0 {
            self.lv_mut(l).gen.schedule(now, &ThrottleConf { delay: 50, initial: 200, max: 5000 })
        } else {
            now + 50
        };
        self.timers.set(T::Gen(l, pn), at);
    }

    pub(crate) fn spf_soon(&mut self, l: u8) {
        self.sr.check = true;
        if self.timers.active(T::Spf(l)) {
            return;
        }
        let now = self.now;
        let max = self.conf.spf_interval.at(l) as Ms * 1000;
        let ietf = self.conf.ietf;
        let x = self.lv_mut(l);
        let at = match ietf {
            Some(c) => x.ietf.schedule(now, &c),
            None => x.spf.schedule(now, &ThrottleConf { delay: 50, initial: 200.min(max), max }),
        };
        self.timers.set(T::Spf(l), at);
    }

    pub(crate) fn emit(&mut self, i: u32, dst: [u8; 6], pdu: Vec<u8>) {
        let s = slot(pdu[4]);
        self.stats.tx[s] += 1;
        if let Some(c) = self.circuits.get_mut(&i) {
            c.tx[s] += 1;
        }
        self.out.push(Out::Send { ifindex: i, dst, pdu });
    }

    /// Where PDUs of a level go on a circuit.
    pub(crate) fn dest(&self, c: &Circuit, level: u8) -> [u8; 6] {
        match (c.kind, level) {
            (Kind::P2p, _) => ALL_IS,
            (_, L1) => ALL_L1,
            _ => ALL_L2,
        }
    }

    pub fn rx(&mut self, i: u32, src: [u8; 6], p: &[u8]) {
        if let Err(e) = self.receive(i, src, p) {
            self.error(e);
            self.refused(i, p, e);
            if let Ok((kind, _)) = check_header(p) {
                self.stats.dropped[slot(kind)] += 1;
            }
            if self.conf.log_drops {
                module_api::warn!("ISIS {}: PDU from {} on interface {i} dropped: {e}", self.conf.tag, Mac6(&src));
            }
        }
    }

    fn receive(&mut self, i: u32, src: [u8; 6], p: &[u8]) -> Result<(), &'static str> {
        let (kind, hl) = check_header(p)?;
        let Some(c) = self.circuits.get_mut(&i) else { return Err("circuit is not enabled") };
        if !c.active() {
            return Err("circuit is not enabled");
        }
        if src == c.mac {
            return Ok(());
        }
        c.rx[slot(kind)] += 1;
        self.stats.rx[slot(kind)] += 1;
        let n = igp::wire::be16(p, len_at(kind)) as usize;
        if n < hl || n > p.len() {
            return Err("invalid length");
        }
        let p = &p[..n];
        if !Tlvs(&p[hl..]).valid() {
            return Err("malformed TLVs");
        }
        let level = match kind {
            LAN_L1 | LSP_L1 | CSNP_L1 | PSNP_L1 => L1,
            P2P => 0,
            _ => L2,
        };
        if level != 0 && c.level & level == 0 {
            if kind == LAN_L1 || kind == LAN_L2 {
                c.rejected += 1;
            }
            return Err("wrong level");
        }
        match kind {
            LAN_L1 | LAN_L2 | P2P => {
                let r = self.rx_hello(i, src, level, p, hl);
                if r.is_err() {
                    if let Some(c) = self.circuits.get_mut(&i) {
                        c.rejected += 1;
                    }
                }
                r
            }
            LSP_L1 | LSP_L2 => self.rx_lsp(i, src, level, p, false),
            LSP_CIRCUIT if !self.conf.fabric || p[7] != SCOPE_L2 => Err("unknown PDU type"),
            LSP_CIRCUIT => {
                // It is kept like any other.
                let mut p = p.to_vec();
                (p[4], p[7]) = (LSP_L2, 0);
                self.rx_lsp(i, src, level, &p, true)
            }
            _ => self.rx_snp(i, src, level, p, hl, matches!(kind, CSNP_L1 | CSNP_L2)),
        }
    }

    // ---- LDP ----

    /// How long to announce the highest metric, if LDP is not ready.
    pub(crate) fn ldp_start(&mut self, i: u32) {
        let Some(c) = self.circuits.get_mut(&i) else { return };
        let on = c.conf.ldp_sync.unwrap_or(self.conf.ldp_sync) && c.active() && c.kind == Kind::P2p;
        c.ldp_waiting = on.then(|| match c.conf.ldp_holddown.unwrap_or(self.conf.ldp_holddown) {
            0 => None,
            s => Some(self.now + s as Ms * 1000),
        });
        match c.ldp_waiting {
            Some(Some(at)) => self.timers.set(T::Ldp(i), at),
            _ => self.timers.cancel(T::Ldp(i)),
        }
    }

    pub fn ldp_synced(&mut self, i: u32, up: bool) {
        if up {
            self.ldp_timeout(i);
        } else {
            self.ldp_start(i);
            self.changed(L12);
            self.spf_levels(L12);
        }
    }

    fn ldp_timeout(&mut self, i: u32) {
        self.timers.cancel(T::Ldp(i));
        if self.circuits.get_mut(&i).is_some_and(|c| c.ldp_waiting.take().is_some()) {
            self.changed(L12);
            // Our LSP may be the old one again, with routes from the time in between.
            self.spf_levels(L12);
        }
    }

    // ---- names ----

    pub fn name_of(&self, s: &[u8]) -> String {
        if s[..6] == self.conf.sys {
            return if self.conf.hostname { self.hostname.clone() } else { Id(&s[..6]).to_string() };
        }
        match self.names.get(&sys(s)) {
            Some(n) if self.conf.hostname => n.0.clone(),
            _ => Id(&s[..6]).to_string(),
        }
    }
    /// `name.00` or `name.00-00`.
    pub fn show_id(&self, id: &[u8]) -> String {
        let mut s = self.name_of(id);
        s.push_str(&format!(".{:02x}", id[6]));
        if let Some(f) = id.get(7) {
            s.push_str(&format!("-{f:02x}"));
        }
        s
    }
}

pub struct Mac6<'a>(pub &'a [u8; 6]);

impl std::fmt::Display for Mac6<'_> {
    /// `5254.0012.3456`.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let m = self.0;
        write!(f, "{:02x}{:02x}.{:02x}{:02x}.{:02x}{:02x}", m[0], m[1], m[2], m[3], m[4], m[5])
    }
}
