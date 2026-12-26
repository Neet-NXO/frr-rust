//! Discovery and sessions. Knows nothing of sockets: what is to be done is
//! collected in [`Ldp::out`].

use crate::bindings::Lib;
use crate::config::{Config, Gtsm, NbrConf, KEEPALIVE, LINK_HOLD, TARGET_HOLD};
use crate::mib::{self, Troubles};
use crate::packet::{self, status, *};
use crate::pw::Pws;
use crate::remote::Remote;
use filter::Filters;
use ldp_api::{RemoteLabels, Tunnel};
use module_api::handover::{bytes, maybe_time, time};
use module_api::{debug, info, warn};
use proto_rt::ifaces::{ipv4_of, ipv6_of, is_link_local, link_local_of};
use proto_rt::{Ifaces, Timers};
use rib_api::{FecLabel, InterfaceInfo, LabelAction, Prefix, VrfId};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::{Duration, Instant};

/// How long a session may take to come up.
const INIT_TIMEOUT: Duration = Duration::from_secs(15);
/// First and longest delay after a session that could not be negotiated.
const BACKOFF: [u64; 4] = [15, 30, 60, 120];
/// How long a connection may wait for a hello from its other end.
const PENDING: Duration = Duration::from_secs(5);
/// Labels that an IGP wants are collected for this long.
const REMOTE_DELAY: Duration = Duration::from_millis(50);
const INFINITE: u16 = 0xffff;

pub type Conn = u64;
pub type Id = Ipv4Addr;

/// What a hello adjacency depends on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Source {
    Link { ifindex: u32, v6: bool, src: IpAddr },
    Target(IpAddr),
}

impl Source {
    pub fn is_ipv6(&self) -> bool {
        match self {
            Source::Link { v6, .. } => *v6,
            Source::Target(a) => a.is_ipv6(),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Adj {
    pub transport: IpAddr,
    pub dual: bool,
    pub gtsm: bool,
    pub hold: u16,
    #[serde(with = "maybe_time")]
    pub expires: Option<Instant>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum State {
    /// No connection, or one that is being set up.
    Present,
    Initialized,
    OpenSent,
    OpenRec,
    Operational,
}

impl State {
    pub fn name(self) -> &'static str {
        match self {
            State::Present => "PRESENT",
            State::Initialized => "INITIALIZED",
            State::OpenSent => "OPENSENT",
            State::OpenRec => "OPENREC",
            State::Operational => "OPERATIONAL",
        }
    }
}

/// Messages of each kind, in the order of FRR's output.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Stats {
    pub sent: [u32; 10],
    pub received: [u32; 10],
}

pub const STATS: [(&str, &str); 10] = [
    ("Keepalive", "keepalive"),
    ("Address", "address"),
    ("Address Withdraw", "addressWithdraw"),
    ("Notification", "notification"),
    ("Capability", "capability"),
    ("Label Mapping", "labelMapping"),
    ("Label Request", "labelRequest"),
    ("Label Withdraw", "labelWithdraw"),
    ("Label Release", "labelRelease"),
    ("Label Abort Request", "labelAbortRequest"),
];

fn stat(b: &Body) -> Option<usize> {
    Some(match b {
        Body::KeepAlive => 0,
        Body::Address { withdraw, .. } => 1 + *withdraw as usize,
        Body::Notification(_) => 3,
        Body::Capability(_) => 4,
        Body::Label(l) => match l.op {
            LabelOp::Mapping => 5,
            LabelOp::Request => 6,
            LabelOp::Withdraw => 7,
            LabelOp::Release => 8,
            LabelOp::Abort => 9,
        },
        Body::Hello(_) | Body::Init(_) => return None,
    })
}

/// Another router. Exists while there is a hello adjacency with it.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Neighbor {
    /// Both families are used, whatever the session runs over.
    pub dual: bool,
    pub local: IpAddr,
    pub remote: IpAddr,
    /// For a link-local transport address.
    pub scope: u32,
    pub sequence: u32,
    pub state: State,
    pub conn: Option<Conn>,
    pub ports: (u16, u16),
    #[serde(with = "maybe_time")]
    pub up_since: Option<Instant>,
    /// The last change of its state.
    #[serde(with = "time")]
    pub since: Instant,
    /// Messages and TLVs that we do not know.
    pub unknown: (u32, u32),
    pub keepalive: u16,
    pub max_pdu: usize,
    pub caps: Capabilities,
    pub stats: Stats,
    pub addrs: BTreeSet<IpAddr>,
    failures: usize,
    /// Messages to go into the next PDUs. Empty after [`Ldp::flush`].
    #[serde(skip)]
    queue: Vec<u8>,
    /// Where in `queue` the PDUs start.
    #[serde(skip)]
    pdu: usize,
}

impl Neighbor {
    pub fn is_ipv6(&self) -> bool {
        self.remote.is_ipv6()
    }
    /// Does this neighbor get labels and addresses of this family?
    pub fn uses(&self, v6: bool) -> bool {
        self.dual || self.is_ipv6() == v6
    }
    pub fn operational(&self) -> bool {
        self.state == State::Operational
    }
    /// The one with the higher address connects.
    fn active(&self) -> bool {
        self.local > self.remote
    }
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct Tcp {
    /// `None` until a hello says who this is.
    nbr: Option<Id>,
    remote: Option<SocketAddr>,
    ports: (u16, u16),
    /// The beginning of a PDU.
    #[serde(with = "bytes")]
    buf: Vec<u8>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub(crate) enum Timer {
    LinkHello(u32, bool),
    TargetHello(IpAddr),
    Adj(Source, Id),
    KeepaliveSend(Id),
    KeepaliveExpire(Id),
    Init(Id),
    Backoff(Id),
    Pending(Conn),
    Sync(u32),
    Remote,
}

/// Something for the owner of the sockets, or for the RIB.
#[derive(Clone, Debug, PartialEq)]
pub enum Out {
    /// To all routers on a link.
    LinkHello {
        ifindex: u32,
        v6: bool,
        data: Vec<u8>,
    },
    TargetedHello {
        src: IpAddr,
        dst: IpAddr,
        data: Vec<u8>,
    },
    /// Set the password for connections from an address, or remove it.
    Key {
        peer: IpAddr,
        key: Option<String>,
    },
    Connect {
        conn: Conn,
        local: IpAddr,
        remote: IpAddr,
        scope: u32,
        key: Option<String>,
    },
    /// Require this TTL. Comes after `Connect` or when an incoming connection is
    /// taken over.
    MinTtl {
        conn: Conn,
        ttl: u8,
    },
    Send {
        conn: Conn,
        data: Vec<u8>,
    },
    /// Close after everything has been sent.
    Close(Conn),
    AllocateLabels(u32),
    Label(u32, Option<LabelAction>),
    Fec(Prefix, Vec<FecLabel>),
    /// Have labels been exchanged with a neighbor on this interface?
    Sync {
        ifindex: u32,
        up: bool,
    },
    /// What an IGP has asked for, or that it is gone.
    Remote(Tunnel, Option<RemoteLabels>),
}

/// [`Timers`], as a list of timers and the time when each runs out.
mod timers {
    use super::*;
    use serde::{Deserializer, Serializer};

    pub fn serialize<S: Serializer>(t: &Timers<Timer>, s: S) -> Result<S::Ok, S::Error> {
        s.collect_seq(t.iter().map(|(k, at)| (k, time::to_duration(at))))
    }
    pub fn deserialize<'a, D: Deserializer<'a>>(d: D) -> Result<Timers<Timer>, D::Error> {
        let all = Vec::<(Timer, Duration)>::deserialize(d)?;
        Ok(all.into_iter().map(|(k, at)| (k, time::from_duration(at))).collect())
    }
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize)]
pub struct Link {
    #[serde(with = "time")]
    pub since: Instant,
}

#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Target {
    pub configured: bool,
    /// The other side asked for it.
    pub dynamic: bool,
    pub pseudowire: bool,
    /// An IGP wants to know its labels.
    pub remote: bool,
}

impl Target {
    /// Do we ask for the session?
    fn ours(&self) -> bool {
        self.configured || self.pseudowire || self.remote
    }
}

/// LDP-IGP synchronization on an interface.
#[derive(Clone, Copy, Debug, Default, Serialize, Deserialize)]
pub struct Sync {
    pub up: bool,
    pub peer: Option<Id>,
    #[serde(with = "maybe_time")]
    pub waiting: Option<Instant>,
}

/// A new process that takes the place of this one gets it as it is, but for what is skipped
/// here: that comes from the configuration and from the RIB, or is always empty when nothing
/// is being done. So this is a format, with all types in it: fields may be added if they have
/// a `#[serde(default)]`, and those that are there do not change.
#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Ldp {
    #[serde(skip)]
    pub conf: Config,
    #[serde(skip)]
    pub filters: Filters,
    #[serde(skip)]
    pub ifaces: Ifaces,
    /// Router id chosen by the RIB, used if none is configured.
    #[serde(skip)]
    pub auto_id: Option<Id>,
    /// The id in use, while LDP is active.
    pub id: Option<Id>,
    pub links: BTreeMap<(u32, bool), Link>,
    pub targets: BTreeMap<IpAddr, Target>,
    pub adjs: BTreeMap<(Source, Id), Adj>,
    pub nbrs: BTreeMap<Id, Neighbor>,
    pub syncs: BTreeMap<u32, Sync>,
    pub(crate) lib: Lib,
    pub(crate) pws: Pws,
    pub(crate) remote: Remote,
    #[serde(skip)]
    pub out: Vec<Out>,
    /// What to log, in the words of `debug mpls ldp ...`.
    #[serde(skip)]
    pub debug: BTreeSet<String>,
    /// Our interface addresses, as told to neighbors.
    addrs: BTreeSet<IpAddr>,
    transports: [Option<IpAddr>; 2],
    sequence: u32,
    conns: BTreeMap<Conn, Tcp>,
    next_conn: Conn,
    msg_id: u32,
    #[serde(with = "timers")]
    pub(crate) timers: Timers<Timer>,
    /// Counted for SNMP.
    pub troubles: Troubles,
    /// When the configuration was last changed.
    #[serde(with = "maybe_time")]
    pub changed: Option<Instant>,
}

fn secs(s: impl Into<u64>) -> Duration {
    Duration::from_secs(s.into())
}

fn usable(a: IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => {
            !(a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.octets()[0] >= 240)
        }
        IpAddr::V6(a) => !(a.is_unspecified() || a.is_loopback() || a.is_multicast()),
    }
}
fn link_local(a: IpAddr) -> bool {
    matches!(a, IpAddr::V6(a) if is_link_local(a))
}

impl Ldp {
    pub fn next_message(&mut self) -> u32 {
        self.msg_id = self.msg_id.wrapping_add(1);
        self.msg_id
    }

    fn debugs(&self, what: &str) -> bool {
        self.debug.contains(what)
    }

    /// Forget all routes, because the RIB will tell them again.
    pub fn forget_routes(&mut self, now: Instant) {
        self.lib.map.values_mut().for_each(|b| b.route = None);
        self.update_all(now);
        self.flush(now);
    }

    pub fn deadline(&self) -> Option<Instant> {
        self.timers.next()
    }

    pub(crate) fn conns(&self) -> impl Iterator<Item = &Conn> {
        self.conns.keys()
    }

    /// What has been said with [`Out::Key`].
    pub(crate) fn passwords(&self) -> BTreeMap<IpAddr, String> {
        let key = |id| self.conf.nbrs.get(id)?.password.clone();
        self.nbrs.iter().filter_map(|(id, n)| Some((n.remote, key(id)?))).collect()
    }

    // ---- Configuration and interfaces ----

    pub fn set_config(&mut self, conf: Config, filters: Filters, now: Instant) {
        if self.conf == conf && self.filters == filters {
            return;
        }
        let old = std::mem::replace(&mut self.conf, conf);
        self.changed = Some(now);
        let refilter = self.filters != filters;
        self.filters = filters;
        let global = |c: &Config| (c.prefer_ipv4, c.cisco, c.dual_stack(), c.enabled);
        self.sequence = self.sequence.wrapping_add(1);
        if global(&old) != global(&self.conf) {
            self.reset_all(now);
        }
        // Neighbors whose own settings changed.
        let ids: Vec<Id> = self.nbrs.keys().copied().collect();
        for id in ids {
            let d = NbrConf::default();
            let (a, b) = (
                old.nbrs.get(&id).unwrap_or(&d),
                self.conf.nbrs.get(&id).unwrap_or(&d),
            );
            if a != b {
                let key = b.password.clone();
                if a.password != b.password {
                    let peer = self.nbrs[&id].remote;
                    self.out.push(Out::Key { peer, key });
                }
                self.shutdown(id, status::SHUTDOWN, now);
                self.timers.cancel(&Timer::Backoff(id));
            }
        }
        self.refresh(now);
        // Hello intervals may have changed.
        for (i, v6) in self.links.keys().copied().collect::<Vec<_>>() {
            self.timers.set(Timer::LinkHello(i, v6), now);
        }
        for t in self.targets.keys().copied().collect::<Vec<_>>() {
            self.timers.set(Timer::TargetHello(t), now);
        }
        self.refresh_pws(&old, now);
        let policy = |c: &Config| {
            let a = c.af.clone().map(|a| {
                (
                    a.enabled,
                    a.allocate,
                    a.advertise_to,
                    a.advertise_for,
                    a.explicit_null,
                )
            });
            (a, c.ordered, c.allow_broken)
        };
        if refilter || policy(&old) != policy(&self.conf) {
            self.update_all(now);
        }
        for v6 in [false, true] {
            let f = |c: &Config| {
                (
                    c.af[v6 as usize].accept_from.clone(),
                    c.af[v6 as usize].accept_for.clone(),
                )
            };
            if f(&old) != f(&self.conf) || (refilter && f(&old) != (None, None)) {
                self.accept_changed(v6, now);
            }
        }
        self.flush(now);
    }

    /// The tunnels that IGPs want to know the labels of.
    pub fn set_remote(&mut self, want: BTreeSet<Tunnel>, now: Instant) {
        if self.remote.want(want) {
            self.refresh(now);
            self.flush(now);
        }
    }

    pub fn interfaces_changed(&mut self, now: Instant) {
        self.refresh(now);
        self.flush(now);
    }

    fn link_ready(&self, i: &InterfaceInfo, v6: bool) -> bool {
        self.conf.af[v6 as usize].ifs.contains_key(&i.name)
            && i.oper_up
            && i.vrf == VrfId::DEFAULT
            && if v6 {
                link_local_of(i).is_some()
            } else {
                ipv4_of(i).next().is_some()
            }
    }

    fn refresh(&mut self, now: Instant) {
        let id = self
            .conf
            .router_id
            .or(self.auto_id)
            .filter(|_| self.conf.enabled);
        let transports = [0, 1].map(|n| {
            let a = &self.conf.af[n];
            a.transport.filter(|_| a.enabled && id.is_some())
        });
        if (id, transports) != (self.id, self.transports) {
            self.reset_all(now);
            (self.id, self.transports) = (id, transports);
        }

        let mut links = BTreeSet::new();
        for v6 in [false, true] {
            if transports[v6 as usize].is_some() {
                let i = self.ifaces.ifs.values().filter(|i| self.link_ready(i, v6));
                links.extend(i.map(|i| (i.ifindex, v6)));
            }
        }
        let gone: Vec<_> = self
            .links
            .keys()
            .filter(|k| !links.contains(k))
            .copied()
            .collect();
        for k in gone {
            self.links.remove(&k);
            self.timers.cancel(&Timer::LinkHello(k.0, k.1));
            self.drop_adjs(
                status::SHUTDOWN,
                now,
                |s| matches!(s, Source::Link { ifindex, v6, .. } if (*ifindex, *v6) == k),
            );
        }
        for k in links {
            if let std::collections::btree_map::Entry::Vacant(e) = self.links.entry(k) {
                e.insert(Link { since: now });
                self.timers.set(Timer::LinkHello(k.0, k.1), now);
            }
        }

        let mut targets: BTreeMap<IpAddr, Target> = BTreeMap::new();
        for v6 in [false, true] {
            if transports[v6 as usize].is_some() {
                for t in &self.conf.af[v6 as usize].targets {
                    targets.entry(*t).or_default().configured = true;
                }
            }
        }
        for a in self.pw_addresses() {
            if transports[a.is_ipv6() as usize].is_some() {
                targets.entry(a).or_default().pseudowire = true;
            }
        }
        for a in self.remote.routers() {
            if transports[0].is_some() && !self.addrs.contains(&a) {
                targets.entry(a).or_default().remote = true;
            }
        }
        for (a, t) in &self.targets {
            if t.dynamic && self.accepts_target(*a) {
                targets.entry(*a).or_default().dynamic = true;
            }
        }
        let gone: Vec<_> = self
            .targets
            .keys()
            .filter(|k| !targets.contains_key(k))
            .copied()
            .collect();
        for t in gone {
            self.timers.cancel(&Timer::TargetHello(t));
            self.drop_adjs(status::SHUTDOWN, now, |s| *s == Source::Target(t));
        }
        for t in targets.keys() {
            if !self.targets.contains_key(t) {
                self.timers.set(Timer::TargetHello(*t), now);
            }
        }
        self.targets = targets;

        let mut addrs = BTreeSet::new();
        for i in self
            .ifaces
            .ifs
            .values()
            .filter(|i| i.vrf == VrfId::DEFAULT && i.oper_up)
        {
            addrs.extend(ipv4_of(i).map(|a| IpAddr::V4(a.0)));
            addrs.extend(ipv6_of(i).map(|a| IpAddr::V6(a.0)));
        }
        addrs.retain(|a| usable(*a) && !link_local(*a));
        let old = std::mem::replace(&mut self.addrs, addrs.clone());
        let ids: Vec<Id> = self.operational();
        for id in ids {
            self.send_addresses(id, true, old.difference(&addrs).copied().collect(), now);
            self.send_addresses(id, false, addrs.difference(&old).copied().collect(), now);
        }
        self.refresh_syncs(now);
    }

    fn accepts_target(&self, a: IpAddr) -> bool {
        let af = &self.conf.af[a.is_ipv6() as usize];
        match &af.accept_targeted {
            None => false,
            Some(None) => self.transports[a.is_ipv6() as usize].is_some(),
            Some(Some(l)) => {
                self.transports[a.is_ipv6() as usize].is_some()
                    && self
                        .filters
                        .access_list(l, &Prefix::host(a))
                        .unwrap_or(false)
            }
        }
    }

    /// Give up everything that has been learned from hellos.
    fn reset_all(&mut self, now: Instant) {
        self.drop_adjs(status::SHUTDOWN, now, |_| true);
        self.links.clear();
        self.targets.clear();
        self.timers
            .cancel_if(|t| matches!(t, Timer::LinkHello(..) | Timer::TargetHello(_)));
    }

    /// Say goodbye to everybody.
    pub fn stop(&mut self, now: Instant) {
        self.reset_all(now);
        self.flush(now);
    }

    // ---- Hellos ----

    fn hello(&mut self, v6: bool, mut h: Hello) -> Option<Vec<u8>> {
        let id = self.id?;
        match self.transports[v6 as usize]? {
            IpAddr::V4(a) => h.transport4 = Some(a),
            IpAddr::V6(a) => h.transport6 = Some(a),
        }
        h.sequence = Some(self.sequence);
        if self.conf.dual_stack() {
            h.dual_stack = Some(if self.conf.prefer_ipv4 { 4 } else { 6 });
            h.cisco = self.conf.cisco;
        }
        let m = Message {
            id: self.next_message(),
            body: Body::Hello(h),
        };
        let mut b = Vec::with_capacity(80);
        start_pdu(&mut b, id);
        m.write(&mut b);
        finish_pdu(&mut b);
        Some(b)
    }

    fn link_hello(&mut self, ifindex: u32, v6: bool) -> Option<u16> {
        let name = &self.ifaces.get(ifindex)?.name;
        let af = &self.conf.af[v6 as usize];
        let (hold, interval) = self.conf.link_times(v6, af.ifs.get(name)?);
        let h = Hello {
            hold,
            gtsm: !v6 && !af.no_gtsm,
            ..Default::default()
        };
        let data = self.hello(v6, h)?;
        self.out.push(Out::LinkHello { ifindex, v6, data });
        Some(interval)
    }

    fn target_hello(&mut self, dst: IpAddr) -> Option<u16> {
        let v6 = dst.is_ipv6();
        let (hold, interval) = self.conf.target_times(v6);
        let t = self.targets.get(&dst)?;
        let h = Hello {
            hold,
            targeted: true,
            request: t.ours(),
            ..Default::default()
        };
        let data = self.hello(v6, h)?;
        let src = self.transports[v6 as usize]?;
        self.out.push(Out::TargetedHello { src, dst, data });
        Some(interval)
    }

    /// A UDP packet. `ttl` is what it arrived with.
    pub fn recv_hello(
        &mut self,
        src: IpAddr,
        multicast: bool,
        ifindex: u32,
        ttl: Option<u8>,
        data: &[u8],
        now: Instant,
    ) {
        if let Err(why) = self.hello_in(src, multicast, ifindex, ttl, data, now) {
            if self.debugs("discovery hello recv") {
                debug!("ldp: hello from {src} ignored: {why}");
            }
        }
        self.flush(now);
    }

    fn hello_in(
        &mut self,
        src: IpAddr,
        multicast: bool,
        ifindex: u32,
        ttl: Option<u8>,
        data: &[u8],
        now: Instant,
    ) -> Result<(), &'static str> {
        let (id, msg, h) = parse_hello(data).ok_or("malformed")?;
        let v6 = src.is_ipv6();
        let local = self.transports[v6 as usize].ok_or("family not in use")?;
        if Some(id) == self.id {
            return Err(if self.addrs.contains(&src) {
                "our own"
            } else {
                "it has our LSR id"
            });
        }
        if h.hold != 0 && h.hold < 3 {
            return Err("invalid hold time");
        }
        if h.targeted == multicast {
            return Err("wrong kind of destination address");
        }
        let transport = match v6 {
            false => h.transport4.map(IpAddr::V4),
            true => h.transport6.map(IpAddr::V6),
        };
        if (h.transport4.is_some() && v6) || (h.transport6.is_some() && !v6 && transport.is_none())
        {
            return Err("transport address of the wrong family");
        }
        let transport = transport.unwrap_or(src);
        if !usable(transport) || (h.targeted && (link_local(transport) || link_local(src))) {
            return Err("invalid transport address");
        }
        let scope = if link_local(transport) { ifindex } else { 0 };

        let (source, max_hold, default_hold) = if h.targeted {
            let known = self.targets.get(&src).copied();
            let wanted = h.request && self.accepts_target(src);
            let t = Target {
                dynamic: wanted,
                ..known.unwrap_or_default()
            };
            if !(t.ours() || t.dynamic) {
                if known.is_some() {
                    self.targets.remove(&src);
                    self.timers.cancel(&Timer::TargetHello(src));
                    self.drop_adjs(status::SHUTDOWN, now, |s| *s == Source::Target(src));
                }
                return Err("no targeted session wanted");
            }
            self.targets.insert(src, t);
            if known.is_none() {
                self.timers.set(Timer::TargetHello(src), now);
            }
            (
                Source::Target(src),
                self.conf.target_times(v6).0,
                TARGET_HOLD,
            )
        } else {
            if !self.links.contains_key(&(ifindex, v6)) {
                return Err("LDP is not enabled there");
            }
            // RFC 7552, section 9. For IPv4 there may be routers that do not send 255.
            if v6 && !self.conf.af[1].no_gtsm && ttl.is_some_and(|t| t != 255) {
                return Err("hop limit is not 255");
            }
            let name = self.ifaces.name(ifindex);
            let c = self.conf.af[v6 as usize]
                .ifs
                .get(&name)
                .copied()
                .unwrap_or_default();
            (
                Source::Link { ifindex, v6, src },
                self.conf.link_times(v6, &c).0,
                LINK_HOLD,
            )
        };
        let key = (source, id);
        let dual = h.dual_stack.is_some();
        if self.adjs.get(&key).is_some_and(|a| a.dual != dual) {
            return Err("dual-stack capability changed; waiting for the old adjacency to expire");
        }

        // RFC 7552, section 6.1.1: both ends must want the same transport.
        let ours = if self.conf.prefer_ipv4 { 4 } else { 6 };
        if self.conf.dual_stack() && h.dual_stack.is_some_and(|p| p != ours) {
            warn!("ldp: neighbor {id} prefers another transport family than we do");
            self.notify_and_close(id, status::TRANSPORT_MISMATCH, msg, 0x0100, now);
            self.drop_adjs(status::SHUTDOWN, now, |s| *s == source);
            return Ok(());
        }
        if !dual
            && self.conf.dual_stack()
            && self.adjs.keys().any(|(s, i)| *i == id && s.is_ipv6() != v6)
        {
            warn!("ldp: neighbor {id} uses both families but does not say so");
            self.notify_and_close(id, status::DUAL_STACK_NONCOMPLIANCE, msg, 0x0100, now);
            return Ok(());
        }
        let conflict = match self.nbrs.get(&id) {
            Some(n) => n.is_ipv6() == v6 && (n.remote, n.scope) != (transport, scope),
            None => self
                .nbrs
                .values()
                .any(|n| (n.remote, n.scope) == (transport, scope)),
        };
        if conflict {
            warn!(
                "ldp: {id} at {transport} conflicts with another neighbor or its earlier address"
            );
            self.drop_adjs(status::SHUTDOWN, now, |s| *s == source);
            return Ok(());
        }

        let hold = max_hold.min(if h.hold == 0 { default_hold } else { h.hold });
        let expires = (hold != INFINITE).then(|| now + secs(hold));
        let new = self
            .adjs
            .insert(
                key,
                Adj {
                    transport,
                    dual,
                    gtsm: h.gtsm,
                    hold,
                    expires,
                },
            )
            .is_none();
        match expires {
            Some(t) => self.timers.set(Timer::Adj(source, id), t),
            None => self.timers.cancel(&Timer::Adj(source, id)),
        }

        let family_ok = !self.conf.dual_stack() || !dual || (ours == 6) == v6;
        if !self.nbrs.contains_key(&id) && family_ok {
            self.new_neighbor(
                id,
                dual && self.conf.dual_stack(),
                local,
                transport,
                scope,
                now,
            );
        }
        let Some(n) = self.nbrs.get_mut(&id) else {
            return Ok(());
        };
        if let Some(s) = h.sequence {
            // Its configuration has changed: another attempt may succeed.
            if s != n.sequence {
                n.sequence = s;
                self.timers.cancel(&Timer::Backoff(id));
            }
        }
        if new {
            // Link-local next hops are recognized by their adjacency.
            self.update_from(id, now);
            self.refresh_syncs(now);
        }
        self.try_connect(id, now);
        Ok(())
    }

    fn new_neighbor(
        &mut self,
        id: Id,
        dual: bool,
        local: IpAddr,
        remote: IpAddr,
        scope: u32,
        now: Instant,
    ) {
        let n = Neighbor {
            dual,
            local,
            remote,
            scope,
            sequence: 0,
            state: State::Present,
            conn: None,
            ports: (0, 0),
            up_since: None,
            since: now,
            unknown: (0, 0),
            keepalive: KEEPALIVE,
            max_pdu: MAX_PDU,
            caps: Capabilities::default(),
            stats: Stats::default(),
            addrs: BTreeSet::new(),
            failures: 0,
            queue: vec![],
            pdu: 0,
        };
        self.nbrs.insert(id, n);
        let key = self.conf.nbrs.get(&id).and_then(|c| c.password.clone());
        let signed = key.is_some();
        if signed {
            self.out.push(Out::Key { peer: remote, key });
        }
        let waiting = self
            .conns
            .iter()
            .find(|(_, c)| c.nbr.is_none() && c.remote.is_some_and(|r| r.ip() == remote));
        match waiting.map(|c| *c.0) {
            // Without a key only connections without a signature get through.
            Some(c) if signed => self.close_conn(c),
            Some(c) => self.adopt(c, id, now),
            None => {}
        }
    }

    /// Remove adjacencies, and the neighbors that have none left.
    fn drop_adjs(&mut self, why: u32, now: Instant, f: impl Fn(&Source) -> bool) {
        let gone: Vec<_> = self.adjs.keys().filter(|k| f(&k.0)).copied().collect();
        for k in gone {
            self.drop_adj(k, why, now);
        }
    }

    fn drop_adj(&mut self, k: (Source, Id), why: u32, now: Instant) {
        self.adjs.remove(&k);
        self.timers.cancel(&Timer::Adj(k.0, k.1));
        if !self.adjs.keys().any(|a| a.1 == k.1) {
            self.shutdown(k.1, why, now);
            if let Some(n) = self.nbrs.remove(&k.1) {
                if self
                    .conf
                    .nbrs
                    .get(&k.1)
                    .is_some_and(|c| c.password.is_some())
                {
                    self.out.push(Out::Key {
                        peer: n.remote,
                        key: None,
                    });
                }
                if let Some(c) = n.conn {
                    self.close_conn(c);
                }
            }
            self.timers.cancel(&Timer::Backoff(k.1));
        }
        self.refresh_syncs(now);
    }

    // ---- Connections ----

    fn nbr_gtsm(&self, id: Id) -> Option<u8> {
        let n = &self.nbrs[&id];
        let hops = match self.conf.nbrs.get(&id).and_then(|c| c.gtsm) {
            Some(Gtsm::Disable) => return None,
            Some(Gtsm::Hops(h)) => h,
            None if self.conf.af[n.is_ipv6() as usize].no_gtsm => return None,
            None => {
                let mut a = self.adjs.iter().filter(|a| a.0 .1 == id);
                // IPv4 neighbors say whether they can; IPv6 ones must.
                let ok = if n.is_ipv6() {
                    a.any(|a| matches!(a.0 .0, Source::Link { v6: true, .. }))
                } else {
                    a.any(|a| a.1.gtsm)
                };
                if !ok {
                    return None;
                }
                1
            }
        };
        // One less than necessary: a packet that arrives with a label is
        // decremented on its way up.
        Some(255 - hops)
    }

    fn try_connect(&mut self, id: Id, now: Instant) {
        let n = &self.nbrs[&id];
        if n.conn.is_some() || !n.active() || self.timers.get(&Timer::Backoff(id)).is_some() {
            return;
        }
        let ttl = self.nbr_gtsm(id);
        self.next_conn += 1;
        let conn = self.next_conn;
        let n = self.nbrs.get_mut(&id).unwrap();
        n.conn = Some(conn);
        self.conns.insert(
            conn,
            Tcp {
                nbr: Some(id),
                ..Default::default()
            },
        );
        // Make sure that the other side has heard of us before it gets the connection.
        let sources: Vec<Source> = self
            .adjs
            .keys()
            .filter(|k| k.1 == id)
            .map(|k| k.0)
            .collect();
        for s in sources {
            match s {
                Source::Link { ifindex, v6, .. } => {
                    let name = self.ifaces.name(ifindex);
                    if self.conf.af[v6 as usize]
                        .ifs
                        .get(&name)
                        .is_some_and(|c| !c.no_establish_hello)
                    {
                        self.link_hello(ifindex, v6);
                    }
                }
                Source::Target(a) => drop(self.target_hello(a)),
            }
        }
        let n = &self.nbrs[&id];
        let key = self.conf.nbrs.get(&id).and_then(|c| c.password.clone());
        self.out.push(Out::Connect {
            conn,
            local: n.local,
            remote: n.remote,
            scope: n.scope,
            key,
        });
        if let Some(ttl) = ttl {
            self.out.push(Out::MinTtl { conn, ttl });
        }
        self.timers.set(Timer::Init(id), now + INIT_TIMEOUT);
    }

    /// The connection is there. `ports`: local and remote.
    pub fn connected(&mut self, conn: Conn, ports: (u16, u16), now: Instant) {
        let Some(id) = self.conns.get(&conn).and_then(|c| c.nbr) else {
            return;
        };
        let Some(n) = self.nbrs.get_mut(&id) else {
            return;
        };
        n.ports = ports;
        n.state = State::Initialized;
        n.since = now;
        self.send_init(id, now);
        self.nbrs.get_mut(&id).unwrap().state = State::OpenSent;
        self.timers.set(Timer::Init(id), now + INIT_TIMEOUT);
        self.flush(now);
    }

    /// Somebody connected to us. The connection is ours from now on.
    pub fn accepted(&mut self, local: SocketAddr, remote: SocketAddr, now: Instant) -> Conn {
        self.next_conn += 1;
        let conn = self.next_conn;
        self.conns.insert(
            conn,
            Tcp {
                nbr: None,
                remote: Some(remote),
                ports: (local.port(), remote.port()),
                buf: vec![],
            },
        );
        match self
            .nbrs
            .iter()
            .find(|n| n.1.remote == remote.ip())
            .map(|n| *n.0)
        {
            Some(id) => self.adopt(conn, id, now),
            None => self.timers.set(Timer::Pending(conn), now + PENDING),
        }
        self.flush(now);
        conn
    }

    fn adopt(&mut self, conn: Conn, id: Id, now: Instant) {
        self.timers.cancel(&Timer::Pending(conn));
        let ttl = self.nbr_gtsm(id);
        let n = &self.nbrs[&id];
        if n.active() {
            debug!("ldp: unexpected connection from neighbor {id}");
            self.close_conn(conn);
            return;
        }
        if let Some(old) = n.conn {
            // It has only one, so that one has ended without a word that has reached us.
            self.close_conn(old);
            self.session_down(id, "it has connected again", now);
        }
        let n = self.nbrs.get_mut(&id).unwrap();
        let c = self.conns.get_mut(&conn).unwrap();
        c.nbr = Some(id);
        n.conn = Some(conn);
        n.ports = c.ports;
        n.state = State::Initialized;
        n.since = now;
        self.timers.set(Timer::Init(id), now + INIT_TIMEOUT);
        if let Some(ttl) = ttl {
            self.out.push(Out::MinTtl { conn, ttl });
        }
        if !self.conns[&conn].buf.is_empty() {
            self.process(conn, now);
        }
    }

    fn close_conn(&mut self, conn: Conn) {
        self.timers.cancel(&Timer::Pending(conn));
        if self.conns.remove(&conn).is_some() {
            self.out.push(Out::Close(conn));
        }
    }

    /// The other side closed the connection, or it could not be made.
    pub fn closed(&mut self, conn: Conn, now: Instant) {
        let Some(c) = self.conns.remove(&conn) else {
            return;
        };
        self.timers.cancel(&Timer::Pending(conn));
        if let Some(id) = c.nbr {
            if self.nbrs.get(&id).is_some_and(|n| n.conn == Some(conn)) {
                self.session_down(id, "connection closed", now);
            }
        }
        self.flush(now);
    }

    pub fn received(&mut self, conn: Conn, data: &[u8], now: Instant) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        // Without a neighbor only an initialization message can be waiting.
        if c.nbr.is_none() && c.buf.len() + data.len() > MAX_PDU {
            self.close_conn(conn);
            return;
        }
        c.buf.extend_from_slice(data);
        if c.nbr.is_some() {
            self.process(conn, now);
        }
        self.flush(now);
    }

    fn process(&mut self, conn: Conn, now: Instant) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(id) = c.nbr else { return };
        let buf = std::mem::take(&mut c.buf);
        let mut at = 0;
        loop {
            // Gone if a message ended the session.
            let Some(n) = self.nbrs.get(&id).filter(|n| n.conn == Some(conn)) else {
                return;
            };
            match packet::header(&buf[at..], n.max_pdu) {
                Ok(Some((len, from))) if buf.len() - at >= len => {
                    if from != id {
                        return self.shutdown_about(id, status::BAD_LDP_ID, 0, 0, now);
                    }
                    self.pdu(id, conn, &buf[at + PDU_HEADER..at + len], now);
                    at += len;
                }
                Ok(_) => break,
                Err(e) => return self.shutdown_about(id, e, 0, 0, now),
            }
        }
        if let Some(c) = self.conns.get_mut(&conn) {
            c.buf = buf[at..].to_vec();
        }
    }

    fn pdu(&mut self, id: Id, conn: Conn, data: &[u8], now: Instant) {
        if self.nbrs[&id].operational() {
            self.keepalive_received(id, now);
        }
        let mut r = proto_rt::wire::Rd(data);
        while !r.is_empty() {
            if self.nbrs.get(&id).is_none_or(|n| n.conn != Some(conn)) {
                return;
            }
            match message(&mut r) {
                Ok(None) => {}
                Ok(Some(m)) => self.message(id, m, now),
                Err(f) if f.fatal() => {
                    return self.shutdown_about(id, f.status, f.msg_id, f.msg_type, now)
                }
                Err(f) => {
                    debug!("ldp: neighbor {id}: {}", status::text(f.status));
                    let n = self.nbrs.get_mut(&id).unwrap();
                    match f.status {
                        status::UNKNOWN_MESSAGE => n.unknown.0 += 1,
                        status::UNKNOWN_TLV => n.unknown.1 += 1,
                        _ => {}
                    }
                    self.notify(id, f.status, f.msg_id, f.msg_type, now);
                }
            }
        }
    }

    fn keepalive_received(&mut self, id: Id, now: Instant) {
        let k = self.nbrs[&id].keepalive;
        if k == INFINITE {
            self.timers.cancel(&Timer::KeepaliveExpire(id));
        } else {
            self.timers.set(Timer::KeepaliveExpire(id), now + secs(k));
        }
    }

    // ---- Sessions ----

    pub fn send(&mut self, id: Id, body: Body, now: Instant) -> u32 {
        let msg = self.next_message();
        let Some(us) = self.id else { return msg };
        let Some(n) = self.nbrs.get_mut(&id).filter(|n| n.conn.is_some()) else {
            return msg;
        };
        if let Some(s) = stat(&body) {
            n.stats.sent[s] += 1;
        }
        if let Body::Notification(x) = &body {
            self.troubles.count(x.status, true, n.operational());
        }
        let quiet = if body == Body::KeepAlive {
            "messages sent all"
        } else {
            "messages sent"
        };
        if self.debug.contains(quiet) || self.debug.contains("messages sent all") {
            debug!("ldp: to {id}: {body:?}");
        }
        let mut b = vec![];
        Message { id: msg, body }.write(&mut b);
        if n.queue.len() - n.pdu + b.len() > n.max_pdu {
            finish_pdu(&mut n.queue[n.pdu..]);
            n.pdu = n.queue.len();
        }
        if n.queue.len() == n.pdu {
            start_pdu(&mut n.queue, us);
        }
        n.queue.append(&mut b);
        if n.operational() {
            // Anything we send keeps the session alive.
            let t = now + Duration::from_millis(n.keepalive as u64 * 1000 / 3);
            self.timers.set(Timer::KeepaliveSend(id), t);
        }
        msg
    }

    fn flush_neighbor(&mut self, id: Id) {
        let Some(n) = self.nbrs.get_mut(&id) else {
            return;
        };
        let Some(conn) = n.conn.filter(|_| !n.queue.is_empty()) else {
            return;
        };
        finish_pdu(&mut n.queue[n.pdu..]);
        n.pdu = 0;
        self.out.push(Out::Send {
            conn,
            data: std::mem::take(&mut n.queue),
        });
    }

    /// To be called at the end of everything that comes from outside.
    pub(crate) fn flush(&mut self, now: Instant) {
        // Whether pseudowires work depends on almost everything.
        self.update_pws(now);
        if std::mem::take(&mut self.remote.changed)
            && self.timers.get(&Timer::Remote).is_none()
        {
            self.timers.set(Timer::Remote, now + REMOTE_DELAY);
        }
        let ids: Vec<Id> = self
            .nbrs
            .iter()
            .filter(|n| !n.1.queue.is_empty())
            .map(|n| *n.0)
            .collect();
        ids.into_iter().for_each(|i| self.flush_neighbor(i));
    }

    pub fn notify(&mut self, id: Id, status: u32, msg_id: u32, msg_type: u16, now: Instant) {
        self.send(
            id,
            Body::Notification(Notification {
                status,
                msg_id,
                msg_type,
                ..Default::default()
            }),
            now,
        );
    }

    fn notify_and_close(&mut self, id: Id, status: u32, msg_id: u32, msg_type: u16, now: Instant) {
        if self.nbrs.contains_key(&id) {
            self.shutdown_about(id, status, msg_id, msg_type, now);
        }
    }

    /// End the session, if there is one, and tell the neighbor why.
    fn shutdown(&mut self, id: Id, status: u32, now: Instant) {
        self.shutdown_about(id, status, 0, 0, now);
    }

    fn shutdown_about(&mut self, id: Id, status: u32, msg_id: u32, msg_type: u16, now: Instant) {
        let Some(n) = self.nbrs.get(&id) else { return };
        let Some(conn) = n.conn else { return };
        if n.state != State::Present {
            self.notify(id, status, msg_id, msg_type, now);
            self.flush_neighbor(id);
        }
        self.close_conn(conn);
        self.session_down(id, status::text(status), now);
    }

    /// The connection is gone already.
    fn session_down(&mut self, id: Id, why: &str, now: Instant) {
        let Some(n) = self.nbrs.get_mut(&id) else {
            return;
        };
        let state = std::mem::replace(&mut n.state, State::Present);
        let active = n.active();
        n.conn = None;
        n.queue.clear();
        n.pdu = 0;
        n.up_since = None;
        n.since = now;
        n.max_pdu = MAX_PDU;
        n.caps = Capabilities::default();
        n.addrs.clear();
        for t in [
            Timer::KeepaliveSend(id),
            Timer::KeepaliveExpire(id),
            Timer::Init(id),
        ] {
            self.timers.cancel(&t);
        }
        if state == State::Operational {
            info!("ldp: neighbor {id} down: {why}");
            if let Some(us) = self.id {
                mib::session_changed(us, id, &self.nbrs[&id]);
            }
            self.session_gone(id, now);
            self.pw_session_gone(id);
            self.refresh_syncs(now);
        } else {
            debug!("ldp: session with {id} not established: {why}");
            if active && state != State::Present {
                // It could not be negotiated. Do not insist (RFC 5036, 2.5.3).
                let n = self.nbrs.get_mut(&id).unwrap();
                let d = BACKOFF[n.failures.min(BACKOFF.len() - 1)];
                n.failures += 1;
                self.timers.set(Timer::Backoff(id), now + secs(d));
            }
        }
    }

    fn our_keepalive(&self, id: Id) -> u16 {
        let n = self.conf.nbrs.get(&id).and_then(|c| c.keepalive);
        n.or(self.conf.af[self.nbrs[&id].is_ipv6() as usize].keepalive)
            .unwrap_or(KEEPALIVE)
    }

    fn send_init(&mut self, id: Id, now: Instant) {
        let i = Init {
            keepalive: self.our_keepalive(id),
            on_demand: false,
            loop_detection: false,
            path_vector_limit: 0,
            max_pdu: MAX_PDU as u16,
            receiver: id,
            receiver_space: 0,
            caps: Capabilities::OURS,
        };
        self.send(id, Body::Init(i), now);
    }

    fn message(&mut self, id: Id, m: Message, now: Instant) {
        let ty = m.body.code();
        let quiet = if m.body == Body::KeepAlive {
            "messages recv all"
        } else {
            "messages recv"
        };
        if self.debugs(quiet) || self.debugs("messages recv all") {
            debug!("ldp: from {id}: {:?}", m.body);
        }
        let n = self.nbrs.get_mut(&id).unwrap();
        if let Some(s) = stat(&m.body) {
            n.stats.received[s] += 1;
        }
        let state = n.state;
        match (m.body, state) {
            (Body::Notification(x), _) => self.notification(id, x, now),
            (Body::Init(i), State::Initialized | State::OpenSent) => self.init(id, m.id, i, now),
            (Body::KeepAlive, State::OpenRec) => self.up(id, now),
            (Body::KeepAlive, State::Operational) => {}
            (Body::Capability(c), State::Operational) => {
                let caps = &mut self.nbrs.get_mut(&id).unwrap().caps;
                let mut unknown = false;
                for (t, on) in c {
                    match t {
                        0x050b => caps.typed_wildcard = on,
                        0x0603 => caps.unrecognized_notification = on,
                        _ => unknown = true,
                    }
                }
                if unknown {
                    self.notify(id, status::UNSUPPORTED_CAPABILITY, m.id, ty, now);
                }
            }
            (Body::Address { withdraw, addrs }, State::Operational) => {
                let n = self.nbrs.get_mut(&id).unwrap();
                for a in addrs {
                    if withdraw {
                        n.addrs.remove(&a);
                    } else if usable(a) {
                        n.addrs.insert(a);
                    }
                }
                self.remote.changed = true;
                self.update_from(id, now);
            }
            (Body::Label(l), State::Operational) => self.label_message(id, m.id, l, now),
            // Anything else is out of order.
            _ => self.shutdown_about(id, status::SHUTDOWN, m.id, ty, now),
        }
    }

    fn init(&mut self, id: Id, msg: u32, i: Init, now: Instant) {
        let bad = if Some(i.receiver) != self.id || i.receiver_space != 0 {
            Some(status::NO_HELLO)
        } else if i.keepalive < 3 {
            Some(status::BAD_KEEPALIVE)
        } else if i.on_demand {
            Some(status::BAD_ADVERTISEMENT_MODE)
        } else {
            None
        };
        if let Some(s) = bad {
            return self.shutdown_about(id, s, msg, 0x0200, now);
        }
        let keepalive = self.our_keepalive(id).min(i.keepalive);
        let n = self.nbrs.get_mut(&id).unwrap();
        n.keepalive = keepalive;
        n.caps = i.caps;
        let passive = n.state == State::Initialized;
        if passive {
            self.send_init(id, now);
        }
        // Values up to 255 mean the default.
        let n = self.nbrs.get_mut(&id).unwrap();
        if i.max_pdu > 255 {
            n.max_pdu = MAX_PDU.min(i.max_pdu as usize);
        }
        n.state = State::OpenRec;
        n.since = now;
        self.send(id, Body::KeepAlive, now);
        self.timers.set(Timer::Init(id), now + INIT_TIMEOUT);
    }

    fn up(&mut self, id: Id, now: Instant) {
        self.timers.cancel(&Timer::Init(id));
        let n = self.nbrs.get_mut(&id).unwrap();
        n.state = State::Operational;
        n.up_since = Some(now);
        n.since = now;
        n.failures = 0;
        info!("ldp: neighbor {id} up");
        if let Some(us) = self.id {
            mib::session_changed(us, id, n);
        }
        self.keepalive_received(id, now);
        self.timers.set(
            Timer::KeepaliveSend(id),
            now + Duration::from_millis(self.nbrs[&id].keepalive as u64 * 1000 / 3),
        );
        self.send_addresses(id, false, self.addrs.iter().copied().collect(), now);
        self.advertise_all(id, now);
        self.refresh_syncs(now);
    }

    fn send_addresses(&mut self, id: Id, withdraw: bool, addrs: Vec<IpAddr>, now: Instant) {
        for v6 in [false, true] {
            if !self.nbrs[&id].uses(v6) {
                continue;
            }
            let a: Vec<IpAddr> = addrs
                .iter()
                .filter(|a| a.is_ipv6() == v6)
                .copied()
                .collect();
            let chunk = (self.nbrs[&id].max_pdu - 40) / 16;
            for c in a.chunks(chunk) {
                self.send(
                    id,
                    Body::Address {
                        withdraw,
                        addrs: c.to_vec(),
                    },
                    now,
                );
            }
        }
    }

    fn notification(&mut self, id: Id, x: Notification, now: Instant) {
        let up = self.nbrs[&id].operational();
        self.troubles.count(x.status, false, up);
        if x.status & status::FATAL != 0 {
            info!(
                "ldp: neighbor {id} closed the session: {}",
                status::text(x.status)
            );
            if let Some(c) = self.nbrs[&id].conn {
                self.close_conn(c);
            }
            return self.session_down(id, status::text(x.status), now);
        }
        match x.status {
            status::PW_STATUS => self.pw_status(id, &x),
            status::END_OF_LIB => {}
            s => debug!("ldp: neighbor {id} says: {}", status::text(s)),
        }
    }

    /// `clear mpls ldp neighbor`
    pub fn clear(&mut self, addr: Option<IpAddr>, now: Instant) {
        let ids: Vec<Id> = self
            .nbrs
            .iter()
            .filter(|n| addr.is_none_or(|a| a == n.1.remote || a == IpAddr::V4(*n.0)))
            .map(|n| *n.0)
            .collect();
        for id in ids {
            self.shutdown(id, status::SHUTDOWN, now);
            self.timers.cancel(&Timer::Backoff(id));
        }
        self.flush(now);
    }

    pub(crate) fn operational(&self) -> Vec<Id> {
        self.nbrs
            .iter()
            .filter(|n| n.1.operational())
            .map(|n| *n.0)
            .collect()
    }

    /// The neighbor that a next hop address belongs to.
    pub(crate) fn neighbor_at(&self, gateway: IpAddr, ifindex: u32) -> Option<Id> {
        if link_local(gateway) {
            let k = self.adjs.keys().find(|k| {
                matches!(k.0, Source::Link { ifindex: i, src, .. } if src == gateway && i == ifindex)
            })?;
            return Some(k.1).filter(|id| self.nbrs.get(id).is_some_and(|n| n.operational()));
        }
        self.nbrs
            .iter()
            .find(|n| n.1.addrs.contains(&gateway))
            .map(|n| *n.0)
    }

    // ---- LDP-IGP synchronization ----

    fn refresh_syncs(&mut self, now: Instant) {
        let mut want: BTreeMap<u32, Option<Id>> = self.links.keys().map(|k| (k.0, None)).collect();
        for (s, id) in self.adjs.keys() {
            if let Source::Link { ifindex, .. } = s {
                if self.nbrs.get(id).is_some_and(|n| n.operational()) {
                    want.insert(*ifindex, Some(*id));
                }
            }
        }
        let gone: Vec<u32> = self
            .syncs
            .keys()
            .filter(|i| !want.contains_key(i))
            .copied()
            .collect();
        for i in gone {
            self.timers.cancel(&Timer::Sync(i));
            if self.syncs.remove(&i).is_some_and(|s| s.up) {
                self.out.push(Out::Sync {
                    ifindex: i,
                    up: false,
                });
            }
        }
        for (ifindex, peer) in want {
            let s = self.syncs.entry(ifindex).or_default();
            if s.peer == peer {
                continue;
            }
            if s.peer.is_none() {
                // Give it time to send its labels.
                let t = now + secs(self.conf.sync_wait.unwrap_or(crate::config::SYNC_WAIT));
                s.waiting = Some(t);
                self.timers.set(Timer::Sync(ifindex), t);
            } else if peer.is_none() {
                s.waiting = None;
                self.timers.cancel(&Timer::Sync(ifindex));
                if std::mem::take(&mut s.up) {
                    self.out.push(Out::Sync { ifindex, up: false });
                }
            }
            s.peer = peer;
        }
    }

    // ---- Another process goes on for this one ----

    /// Send now what would be due by `until`, as nothing can be sent on connections then.
    pub fn keepalives_until(&mut self, until: Instant, now: Instant) {
        for id in self.operational() {
            if self.timers.get(&Timer::KeepaliveSend(id)).is_some_and(|t| t <= until) {
                self.send(id, Body::KeepAlive, now);
            }
        }
        self.flush(now);
    }

    fn next_hello(&self) -> Option<(Timer, Instant)> {
        let mut t = self.timers.iter().map(|(k, at)| (*k, at));
        t.find(|(k, _)| matches!(k, Timer::LinkHello(..) | Timer::TargetHello(_)))
    }
    pub fn hello_deadline(&self) -> Option<Instant> {
        Some(self.next_hello()?.1)
    }
    /// Only the hellos of [`Ldp::tick`].
    pub fn send_hellos(&mut self, now: Instant) {
        while let Some((t, _)) = self.next_hello().filter(|t| t.1 <= now) {
            self.timers.cancel(&t);
            self.hello_due(t, now);
        }
    }

    /// Go on in the place of another process, whose state this is. `own` has what this one
    /// has heard from the RIB. If that is the same, nothing is to be done.
    pub fn go(&mut self, own: Ldp, now: Instant) {
        (self.ifaces, self.auto_id) = (own.ifaces, own.auto_id);
        self.refresh_pws(&Config::default(), now);
        self.refresh(now);
        self.take_routes(own.lib, now);
        self.flush(now);
    }

    // ---- Time ----

    fn hello_due(&mut self, t: Timer, now: Instant) {
        let interval = match t {
            Timer::LinkHello(i, v6) => self.link_hello(i, v6),
            Timer::TargetHello(a) => self.target_hello(a),
            _ => None,
        };
        if let Some(s) = interval {
            self.timers.set(t, now + secs(s));
        }
    }

    pub fn tick(&mut self, now: Instant) {
        while let Some(t) = self.timers.pop(now) {
            match t {
                Timer::LinkHello(..) | Timer::TargetHello(_) => self.hello_due(t, now),
                Timer::Adj(s, id) => {
                    debug!("ldp: no more hellos from {id}");
                    self.drop_adj((s, id), status::HOLD_TIMER, now);
                    if let Source::Target(a) = s {
                        if self
                            .targets
                            .get(&a)
                            .is_some_and(|t| !t.ours())
                        {
                            self.targets.remove(&a);
                            self.timers.cancel(&Timer::TargetHello(a));
                        }
                    }
                }
                Timer::Remote => self.tell_remote(),
                Timer::KeepaliveSend(id) => drop(self.send(id, Body::KeepAlive, now)),
                Timer::KeepaliveExpire(id) => self.shutdown(id, status::KEEPALIVE_TIMER, now),
                Timer::Init(id) => {
                    if let Some(n) = self.nbrs.get(&id) {
                        if let Some(c) = n.conn {
                            self.close_conn(c);
                            self.session_down(id, "timeout", now);
                        }
                    }
                }
                Timer::Backoff(id) => {
                    if self.nbrs.contains_key(&id) {
                        self.try_connect(id, now);
                    }
                }
                Timer::Pending(c) => self.close_conn(c),
                Timer::Sync(ifindex) => {
                    if let Some(s) = self.syncs.get_mut(&ifindex) {
                        s.waiting = None;
                        s.up = true;
                        self.out.push(Out::Sync { ifindex, up: true });
                    }
                }
            }
        }
        self.flush(now);
    }
}
