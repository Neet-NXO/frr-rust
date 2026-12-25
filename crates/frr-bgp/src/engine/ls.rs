//! BGP link state: routes about the network, from the databases of link state protocols
//! and from what BGP itself knows (RFC 9552, RFC 9086, RFC 9514).

use super::{LOCAL, *};
use crate::blob::Blob;
use crate::wire::ls::{self as wire_ls, *};
use serde::{Deserialize, Serialize};
use std::any::Any;
use ted_api::{Change, NodeId, Origin, Protocol, Sid};

/// `run` is the subscription that it belongs to.
pub struct TedEvent {
    run: u32,
    from: Protocol,
    event: ted_api::Event,
    again: bool,
}

/// The flag says of `Closed` that another process has the database already, and will tell
/// everything again.
pub type TedSink = Box<dyn Fn(Protocol, ted_api::Event, bool) + Send + Sync>;
/// Begins to watch the databases, until the result is dropped.
pub type TedSource = Box<dyn Fn(TedSink) -> Box<dyn Any + Send> + Send>;

type RouteOf = (Vec<u8>, Vec<u8>);

/// For another process of a link state protocol to tell its databases again.
const PATIENCE: Duration = Duration::from_secs(30);

/// What a route comes from.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
enum Key {
    Node(NodeId),
    Link(ted_api::LinkKey),
    Prefix(ted_api::PrefixKey),
}

#[derive(Serialize, Deserialize)]
struct Database {
    /// Tells its paths from those of others.
    pid: u32,
    /// Names of the routes.
    routes: BTreeMap<Key, Vec<Vec<u8>>>,
    /// Known from a process before the one that has it now, since then.
    #[serde(skip)]
    old: Option<Instant>,
}

/// Its fields are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    #[serde(skip)]
    source: Option<(TedSource, Sender<Event>)>,
    #[serde(skip)]
    watch: Option<Box<dyn Any + Send>>,
    #[serde(skip)]
    run: u32,
    all: BTreeMap<Origin, Database>,
    /// Instance number in routes about BGP, if wanted.
    pub fabric: Option<u64>,
    /// Segments from the configuration of the RIB.
    pub sids: BTreeMap<Ipv6Addr, rib_api::StaticSid>,
    /// Sessions, locators, segments or names changed.
    pub stale: bool,
    /// (instance number, AS, router ID) in the routes now.
    id: Option<(u64, u32, Ipv4Addr)>,
    /// Routes about this node, its links and locators.
    own: BTreeMap<Vec<u8>, Vec<u8>>,
    /// Kinds of routes, one bit each, for which there is one about a prefix.
    #[serde(with = "handover::map")]
    prefixes: HashMap<(Family, Prefix), u8>,
}

/// What a static segment does, as it is announced (RFC 8986, RFC 9800).
fn behavior(s: &rib_api::StaticSid) -> Option<u16> {
    let (usid, psp) = s.locator.as_ref().map_or((false, false), |l| (l.usid, l.psp));
    Some(match (s.action, usid, psp) {
        (rib_api::SidAction::End, false, false) => 1,
        (rib_api::SidAction::End, false, true) => 2,
        (rib_api::SidAction::End, true, false) => 43,
        (rib_api::SidAction::End, true, true) => 44,
        // The RIB installs these without PSP.
        (rib_api::SidAction::EndX { .. }, false, _) => 5,
        (rib_api::SidAction::EndX { .. }, true, _) => 52,
        // Those with a VRF belong to VPN routes.
        _ => return None,
    })
}

fn static_structure(s: &rib_api::StaticSid) -> Option<[u8; 4]> {
    s.locator.as_ref().map(|l| [l.block_len, l.node_len, l.func_len, 0])
}

const PID_OWN: u32 = PID_LS + 1;
const PID_FIRST: u32 = PID_LS + 2;

impl State {
    pub fn set_source(&mut self, s: TedSource, tx: Sender<Event>) {
        self.source = Some((s, tx));
    }
}

/// Elements of an attribute.
#[derive(Default)]
struct Parts(Vec<(u16, Vec<u8>)>);

impl Parts {
    fn put(&mut self, t: u16, v: impl Into<Vec<u8>>) {
        self.0.push((t, v.into()));
    }
    fn num(&mut self, t: u16, v: Option<u32>) {
        self.0.extend(v.map(|v| (t, v.to_be_bytes().to_vec())));
    }
    fn list(&mut self, t: u16, v: Vec<u8>) {
        if !v.is_empty() {
            self.put(t, v);
        }
    }
    fn done(mut self) -> Vec<u8> {
        self.0.sort_by_key(|x| x.0);
        let mut o = vec![];
        self.0.iter().for_each(|(t, v)| wire_ls::put(&mut o, *t, v));
        o
    }
}

fn numbers(v: impl IntoIterator<Item = u32>) -> Vec<u8> {
    v.into_iter().flat_map(u32::to_be_bytes).collect()
}

fn pairs(v: &[(u8, u8)]) -> Vec<u8> {
    v.iter().flat_map(|m| [m.0, m.1]).collect()
}

fn u24(n: u32) -> [u8; 3] {
    let [_, a, b, c] = n.to_be_bytes();
    [a, b, c]
}

fn flag(on: bool, bit: u8) -> u8 {
    if on { bit } else { 0 }
}

/// Which protocol the routes name.
fn protocol(o: &Origin) -> u8 {
    match o.protocol {
        Protocol::Ospf => OSPF,
        Protocol::Ospf6 => OSPF6,
        Protocol::Isis if o.area == 1 => ISIS_L1,
        Protocol::Isis | Protocol::Fabric => ISIS_L2,
    }
}

fn node_of(o: &Origin, n: &NodeId) -> Node {
    let (id, area) = match *n {
        NodeId::Isis { system, circuit: 0 } => (system.to_vec(), None),
        NodeId::Isis { system, circuit } => ([&system[..], &[circuit]].concat(), None),
        NodeId::Ospf { router, network } => ([router.octets().to_vec(), network.map_or(vec![], |n| n.octets().to_vec())].concat(), Some(o.area)),
        NodeId::Ospf6 { router, network } => ([router.octets().to_vec(), network.map_or(vec![], |n| n.to_be_bytes().to_vec())].concat(), Some(o.area)),
    };
    Node { area, igp: Some(id), ..Default::default() }
}

fn node_attrs(o: &Origin, id: &NodeId, n: &ted_api::Node) -> Vec<u8> {
    let mut p = Parts::default();
    // Overload, attached, external, area border.
    let flags = flag(n.overload, 0x80) | flag(n.attached, 0x40) | flag(n.asbr, 0x20) | flag(n.abr, 0x10);
    if flags != 0 {
        p.put(NODE_FLAGS, [flags]);
    }
    if !id.is_network() {
        p.list(NODE_NAME, n.name.as_deref().unwrap_or("").as_bytes().iter().take(255).copied().collect());
    }
    n.areas.iter().for_each(|a| p.put(AREA, &a[..]));
    p.num(LOCAL_ID, n.router_v4.map(Into::into));
    if let Some(a) = n.router_v6 {
        p.put(LOCAL_ID6, a.octets());
    }
    let isis = matches!(o.protocol, Protocol::Isis | Protocol::Fabric);
    // Forwards packets with labels for IPv4 and IPv6 (IS-IS). The database does not
    // tell the flags; FRR sets both, here and in its LSPs.
    for (t, l, flags) in [(SR_CAPABILITIES, &n.srgb, if isis { 0xc0 } else { 0 }), (SR_LOCAL_BLOCK, &n.srlb, 0)] {
        let mut v = vec![flags, 0];
        for r in l {
            v.extend(u24(r.size));
            wire_ls::put(&mut v, SID, &u24(r.start));
        }
        if !l.is_empty() {
            p.put(t, v);
        }
    }
    p.list(SR_ALGORITHMS, n.algorithms.clone());
    p.list(NODE_MSD, pairs(&n.msd));
    if let Some(f) = n.srv6 {
        p.put(SRV6_CAPABILITIES, [f.to_be_bytes(), [0; 2]].concat());
    }
    if n.topologies.iter().any(|t| *t != 0) {
        p.list(TOPOLOGIES, n.topologies.iter().flat_map(|t| t.to_be_bytes()).collect());
    }
    p.done()
}

fn structure(s: &ted_api::Structure) -> [u8; 4] {
    [s.block, s.node, s.function, s.argument]
}

/// The neighbour on a network, as the segments for it name it.
fn neighbor(n: &NodeId) -> Vec<u8> {
    match n {
        NodeId::Isis { system, .. } => system.to_vec(),
        NodeId::Ospf { router, .. } | NodeId::Ospf6 { router, .. } => router.octets().to_vec(),
    }
}

fn link_attrs(o: &Origin, l: &ted_api::Link) -> Vec<u8> {
    let mut p = Parts::default();
    let isis = matches!(o.protocol, Protocol::Isis | Protocol::Fabric);
    p.num(ADMIN_GROUP, l.admin_group);
    p.list(EXT_ADMIN_GROUP, numbers(l.ext_admin_group.iter().copied()));
    for (t, b) in [(MAX_BANDWIDTH, l.max_bandwidth), (RESERVABLE, l.reservable), (RESIDUAL, l.residual), (AVAILABLE, l.available), (UTILIZED, l.used)] {
        p.num(t, b.map(|b| b.0));
    }
    if let Some(u) = l.unreserved {
        p.put(UNRESERVED, numbers(u.0.map(|b| b.0)));
    }
    p.num(TE_METRIC, l.te_metric);
    if isis {
        p.put(IGP_METRIC, u24(l.metric));
    } else {
        p.put(IGP_METRIC, (l.metric.min(0xffff) as u16).to_be_bytes());
    }
    p.list(SRLG, numbers(l.srlg.iter().copied()));
    p.list(LINK_NAME, l.name.as_deref().unwrap_or("").bytes().take(255).collect());
    if let Some(d) = &l.delay {
        p.num(DELAY, Some(d.average));
        if let Some((a, b)) = d.range {
            p.put(DELAY_RANGE, numbers([a, b]));
        }
    }
    p.num(DELAY_VARIATION, l.delay_variation);
    p.num(LOSS, l.loss);
    p.list(LINK_MSD, pairs(&l.msd));
    for s in &l.adj_sids {
        // Always a label of this router (V, L).
        let f = if isis {
            flag(s.v6, 0x80) | flag(s.backup, 0x40) | 0x30 | flag(s.set, 0x08) | flag(s.persistent, 0x04)
        } else {
            flag(s.backup, 0x80) | 0x60 | flag(s.set, 0x10) | flag(s.persistent, 0x08)
        };
        let to = s.to.as_ref().map(neighbor);
        let t = if to.is_some() { LAN_ADJ_SID } else { ADJ_SID };
        p.put(t, [&[f, s.weight, 0, 0], &to.unwrap_or_default()[..], &u24(s.label)].concat());
    }
    for s in &l.end_x {
        let f = flag(s.backup, 0x80) | flag(s.set, 0x40) | flag(s.persistent, 0x20);
        let to = s.to.as_ref().map(neighbor);
        let t = match to {
            None => END_X,
            Some(_) if isis => LAN_END_X,
            Some(_) => LAN_END_X_OSPF,
        };
        let [a, b] = s.behavior.to_be_bytes();
        let mut v = [&[a, b, f, s.algorithm, s.weight, 0], &to.unwrap_or_default()[..], &s.sid.octets()].concat();
        if let Some(s) = &s.structure {
            wire_ls::put(&mut v, STRUCTURE, &structure(s));
        }
        p.put(t, v);
    }
    p.done()
}

fn prefix_attrs(o: &Origin, r: &ted_api::Reach) -> Vec<u8> {
    let mut p = Parts::default();
    let isis = matches!(o.protocol, Protocol::Isis | Protocol::Fabric);
    if isis && r.inter_area {
        p.put(IGP_FLAGS, [0x80]);
    }
    p.num(TAG, r.tag);
    p.num(PREFIX_METRIC, Some(r.metric));
    match r.forward {
        Some(IpAddr::V4(a)) => p.put(FORWARDING, a.octets()),
        Some(IpAddr::V6(a)) => p.put(FORWARDING, a.octets()),
        None => {}
    }
    // As the protocol has them in its own attributes of prefixes.
    let flags = match o.protocol {
        Protocol::Ospf => flag(r.node, 0x40),
        Protocol::Ospf6 => flag(r.node, 0x20),
        _ => flag(r.external, 0x80) | flag(r.inter_area, 0x40) | flag(r.node, 0x20),
    };
    if flags != 0 {
        p.put(PREFIX_FLAGS, [flags]);
    }
    for s in &r.sids {
        let mut f = if isis { flag(s.readvertised, 0x80) | flag(r.node, 0x40) | flag(s.no_php, 0x20) } else { flag(s.no_php, 0x40) };
        f |= flag(s.explicit_null, 0x10);
        let sid = match s.sid {
            Sid::Index(n) => n.to_be_bytes().to_vec(),
            Sid::Label(n) => {
                f |= 0x0c;
                u24(n).to_vec()
            }
        };
        p.put(PREFIX_SID, [&[f, s.algorithm, 0, 0], &sid[..]].concat());
    }
    if let Some(l) = &r.locator {
        p.put(LOCATOR, locator(flag(r.inter_area, 0x80), l.algorithm, l.metric));
    }
    p.done()
}

fn locator(flags: u8, algorithm: u8, metric: u32) -> Vec<u8> {
    [&[flags, algorithm, 0, 0], &metric.to_be_bytes()[..]].concat()
}

/// All routes for one thing in a database.
fn routes(o: &Origin, c: Change) -> (Key, Vec<RouteOf>) {
    let nlri = |node: &NodeId, part| Nlri { protocol: protocol(o), instance: 0, node: node_of(o, node), part }.encode();
    // The standard topology is not named.
    let topology = |t: u16| Some(t).filter(|t| *t != 0);
    match c {
        Change::Node(k, v) => {
            let r = v.map(|v| (nlri(&k, Part::Node), node_attrs(o, &k, &v)));
            (Key::Node(k), r.into_iter().collect())
        }
        Change::Link(k, v) => {
            let mut out = vec![];
            if let Some(l) = v {
                let a = link_attrs(o, &l);
                let mut to = node_of(o, &k.to);
                if let Some((asn, id)) = l.remote_as {
                    // Not in this area.
                    to = Node { asn: Some(asn), igp: Some(id.octets().to_vec()), ..Default::default() };
                }
                // The one in the key is the first; both families if there are (RFC 9552, 5.2.2).
                fn all(key: Option<IpAddr>, more: &[IpAddr]) -> impl Iterator<Item = IpAddr> + '_ {
                    key.into_iter().chain(more.iter().copied())
                }
                let v4 = |key, more| {
                    all(key, more).find_map(|a| match a {
                        IpAddr::V4(a) => Some(a),
                        _ => None,
                    })
                };
                let v6 = |key, more| {
                    all(key, more).find_map(|a| match a {
                        IpAddr::V6(a) if !a.is_unicast_link_local() => Some(a),
                        _ => None,
                    })
                };
                let mut base = Link {
                    ids: (k.local_id != 0 || k.remote_id != 0).then_some((k.local_id, k.remote_id)),
                    local4: v4(k.local, &l.local),
                    remote4: v4(k.remote, &l.remote),
                    local6: v6(k.local, &l.local),
                    remote6: v6(k.remote, &l.remote),
                    ..Default::default()
                };
                if base == Link::default() {
                    // From a pseudonode. Without any descriptor neighbours such as FRR
                    // reject the route and end the session.
                    base.ids = Some((0, 0));
                }
                let all: &[u16] = if l.topologies.is_empty() { &[0] } else { &l.topologies };
                for t in all {
                    let link = Link { topology: topology(*t), ..base.clone() };
                    out.push((nlri(&k.from, Part::Link { to: to.clone(), link }), a.clone()));
                }
            }
            (Key::Link(k), out)
        }
        Change::Prefix(k, v) => {
            let mut out = vec![];
            if let Some(r) = v {
                let ospf = matches!(o.protocol, Protocol::Ospf | Protocol::Ospf6).then_some(match (r.external, r.nssa, r.inter_area) {
                    (true, nssa, _) => 3 + 2 * nssa as u8 + r.type2 as u8,
                    (_, _, inter) => 1 + inter as u8,
                });
                let prefix = Prefix { addr: k.prefix.addr(), len: k.prefix.len() };
                out.push((nlri(&k.node, Part::Prefix { prefix, topology: topology(r.topology), ospf, bgp: None }), prefix_attrs(o, &r)));
                if let Some(l) = &r.locator {
                    for e in &l.ends {
                        let mut p = Parts::default();
                        let [a, b] = e.behavior.to_be_bytes();
                        p.put(BEHAVIOR, [a, b, 0, l.algorithm]);
                        if let Some(s) = &e.structure {
                            p.put(STRUCTURE, structure(s));
                        }
                        out.push((nlri(&k.node, Part::Segment { sid: e.sid, topology: topology(r.topology) }), p.done()));
                    }
                }
            }
            (Key::Prefix(k), out)
        }
    }
}

impl Engine {
    fn ls_inst(&self) -> Option<usize> {
        self.insts.iter().position(|x| x.conf.vrf.is_none())
    }

    fn ls_put(&mut self, i: usize, nlri: &[u8], attrs: &[u8], pid: u32) {
        let mut a = Attrs { origin: 2, weight: 32768, local_pref: self.insts[i].conf.default_local_pref, scope: i as u16, ..Default::default() };
        if !attrs.is_empty() {
            a.edit_extra(|x| x.other.push((0x80, attr::LINK_STATE, Blob::new(attrs))));
        }
        self.tab(i, Family::LinkState);
        let attr = self.store.intern_new(a);
        self.upsert(i, Family::LinkState, KeyRef::Raw(nlri), Path { attr, path_id: pid, peer: LOCAL, flags: 0, time: 0 });
        self.release(attr, 1);
        dbg_log!(debug::LINK_STATE, "{} originated", wire_ls::name(nlri));
    }

    fn ls_drop(&mut self, i: usize, nlri: &[u8], pid: u32) {
        self.drop_key(i, Family::LinkState, KeyRef::Raw(nlri), pid);
        dbg_log!(debug::LINK_STATE, "{} withdrawn", wire_ls::name(nlri));
    }

    /// Watch the databases while a neighbour wants to know, and no longer.
    pub(super) fn ls_configure(&mut self) {
        let f = Family::LinkState as usize;
        let c = self.conf.instances.iter().find(|n| n.vrf.is_none());
        let wanted = c.is_some_and(|c| c.peers.values().chain(c.groups.values()).any(|p| p.af[f].is_some()));
        self.ls.fabric = c.and_then(|c| c.af[f].fabric);
        self.ls.stale = true;
        if wanted && self.ls.watch.is_none() {
            if let Some((source, tx)) = &self.ls.source {
                self.ls.run += 1;
                let (tx, run) = (tx.clone(), self.ls.run);
                self.ls.watch = Some(source(Box::new(move |from, event, again| {
                    let _ = tx.send(Event::Ted(TedEvent { run, from, event, again }));
                })));
            }
        } else if !wanted && self.ls.watch.take().is_some() {
            self.ted_forget(|_| true);
        }
    }

    fn ted_forget(&mut self, which: impl Fn(&Origin) -> bool) {
        let gone: Vec<Origin> = self.ls.all.keys().filter(|o| which(o)).cloned().collect();
        for o in gone {
            let (Some(d), Some(i)) = (self.ls.all.remove(&o), self.ls_inst()) else { continue };
            for r in d.routes.values().flatten() {
                self.ls_drop(i, r, d.pid);
            }
        }
    }

    /// Somebody else tells these databases from now on.
    fn ted_again(&mut self, which: impl Fn(&Origin) -> bool) {
        self.ls.all.iter_mut().filter(|d| which(d.0)).for_each(|d| d.1.old = Some(Instant::now()));
    }

    pub(super) fn ted_tick(&mut self) {
        let late: Vec<Origin> = self.ls.all.iter().filter(|d| d.1.old.is_some_and(|t| t.elapsed() > PATIENCE)).map(|d| d.0.clone()).collect();
        if !late.is_empty() {
            self.ted_forget(|o| late.contains(o));
        }
    }

    /// What another process of BGP knew.
    pub(super) fn ls_adopt(&mut self, s: State) {
        let source = self.ls.source.take();
        self.ls = State { source, ..s };
    }

    /// Watch the databases as that one did.
    pub(super) fn ls_adopted(&mut self) {
        let stale = self.ls.stale;
        self.ted_again(|_| true);
        self.ls_configure();
        self.ls.stale = stale;
    }

    pub(super) fn ted_event(&mut self, e: TedEvent) {
        if e.run != self.ls.run || self.ls.watch.is_none() {
            return;
        }
        let (origin, changes) = match e.event {
            ted_api::Event::Update { origin, changes } => (origin, changes),
            ted_api::Event::Gone(o) => return self.ted_forget(|x| *x == o),
            ted_api::Event::Closed if e.again => return self.ted_again(|x| x.protocol == e.from),
            ted_api::Event::Closed => return self.ted_forget(|x| x.protocol == e.from),
        };
        let Some(i) = self.ls_inst() else { return };
        if origin.vrf != VrfId::DEFAULT {
            return;
        }
        let mut d = self.ls.all.remove(&origin).unwrap_or_else(|| {
            let free = (PID_FIRST..).find(|p| self.ls.all.values().all(|d| d.pid != *p));
            Database { pid: free.expect("a number"), routes: BTreeMap::new(), old: None }
        });
        // A route may move from one thing to another: first remove, then add.
        let mut add = vec![];
        let mut gone = HashSet::new();
        if d.old.take().is_some() {
            // The first one has everything there is.
            gone.extend(std::mem::take(&mut d.routes).into_values().flatten());
        }
        for c in changes {
            let (k, new) = routes(&origin, c);
            let names: Vec<Vec<u8>> = new.iter().map(|r| r.0.clone()).collect();
            let old = if names.is_empty() { d.routes.remove(&k) } else { d.routes.insert(k, names) };
            gone.extend(old.into_iter().flatten());
            add.extend(new);
        }
        for (n, _) in &add {
            gone.remove(n);
        }
        for n in gone {
            self.ls_drop(i, &n, d.pid);
        }
        for (n, a) in add {
            self.ls_put(i, &n, &a, d.pid);
        }
        self.ls.all.insert(origin, d);
    }

    // ---- about BGP itself ----

    pub(super) fn ls_sid(&mut self, sid: Ipv6Addr, s: Option<rib_api::StaticSid>) {
        match s {
            Some(s) => drop(self.ls.sids.insert(sid, s)),
            None => drop(self.ls.sids.remove(&sid)),
        }
        self.ls.stale = true;
        self.mark();
    }

    /// The neighbour that a static segment for a link leads to: the one with that
    /// address, or the only one there, whose link-local address we need not know.
    fn ls_across(&self, i: usize, gateway: IpAddr, ifindex: u32) -> Option<PeerId> {
        let there = |p: &&Peer| p.inst == i && p.sess.as_ref().is_some_and(|s| s.ifindex == ifindex && scope::from_socket(s.remote).is_ipv6());
        let addr = |p: &Peer| p.sess.as_ref().map(|s| scope::bare(scope::from_socket(s.remote)));
        if let Some(p) = self.live_peers().filter(there).find(|p| addr(p) == Some(gateway)) {
            return Some(p.id);
        }
        let mut all = self.live_peers().filter(there);
        let one = all.next().filter(|_| matches!(gateway, IpAddr::V6(g) if g.is_unicast_link_local()))?;
        let known = addr(one).is_some_and(|a| matches!(a, IpAddr::V6(a) if a.is_unicast_link_local()));
        (all.next().is_none() && !known).then_some(one.id)
    }

    /// Bring the routes about this node and its sessions up to date.
    pub(super) fn ls_refresh(&mut self) {
        if !std::mem::take(&mut self.ls.stale) {
            return;
        }
        let Some(i) = self.ls_inst() else { return };
        let id = self.ls.fabric.map(|n| (n, self.insts[i].conf.asn, self.insts[i].router_id));
        if id != self.ls.id {
            for ((_, p), kinds) in std::mem::take(&mut self.ls.prefixes) {
                self.ls_prefix(i, p, kinds, 0);
            }
            self.ls.id = id;
            for f in [Family::V4Unicast, Family::V6Unicast] {
                let all: Vec<DestId> = self.insts[i].tabs[f as usize].as_ref().filter(|_| id.is_some()).map_or(vec![], |t| t.t.iter().collect());
                self.ls_prefixes(i, f, &all);
            }
        }
        let new = id.map_or(BTreeMap::new(), |id| self.ls_own(i, id));
        let old = std::mem::take(&mut self.ls.own);
        for n in old.keys().filter(|n| !new.contains_key(*n)) {
            self.ls_drop(i, n, PID_OWN);
        }
        for (n, a) in new.iter().filter(|(n, a)| old.get(*n) != Some(a)) {
            self.ls_put(i, n, a, PID_OWN);
        }
        self.ls.own = new;
    }

    fn ls_own(&self, i: usize, (instance, asn, id): (u64, u32, Ipv4Addr)) -> BTreeMap<Vec<u8>, Vec<u8>> {
        let me = Node { asn: Some(asn), bgp: Some(id), ..Default::default() };
        let nlri = |part| Nlri { protocol: BGP, instance, node: me.clone(), part }.encode();
        let mut out = BTreeMap::new();
        let mut p = Parts::default();
        p.list(NODE_NAME, self.hostname.bytes().take(255).collect());
        if !self.srv6.locators.is_empty() {
            p.put(SRV6_CAPABILITIES, [0; 4]);
        }
        out.insert(nlri(Part::Node), p.done());
        for l in self.srv6.locators.values() {
            let mut p = Parts::default();
            p.put(LOCATOR, locator(0, 0, 0));
            let prefix = Prefix { addr: l.prefix.addr(), len: l.prefix.len() };
            out.insert(nlri(Part::Prefix { prefix, topology: None, ospf: None, bgp: Some(wire_ls::LOCAL) }), p.done());
        }
        let mut across: HashMap<PeerId, Parts> = HashMap::new();
        for s in self.ls.sids.values() {
            let Some(b) = behavior(s) else { continue };
            let [b0, b1] = b.to_be_bytes();
            let structure = static_structure(s);
            if let rib_api::SidAction::EndX { gateway, ifindex } = s.action {
                let Some(p) = self.ls_across(i, gateway, ifindex) else { continue };
                let mut v = [&[b0, b1, 0, 0, 0, 0], &s.sid.octets()[..]].concat();
                if let Some(x) = structure {
                    wire_ls::put(&mut v, STRUCTURE, &x);
                }
                across.entry(p).or_default().put(END_X, v);
                continue;
            }
            let mut p = Parts::default();
            p.put(BEHAVIOR, [b0, b1, 0, 0]);
            if let Some(x) = structure {
                p.put(STRUCTURE, x);
            }
            let node = Node { bgp: Some(id), ..Default::default() };
            out.insert(Nlri { protocol: STATIC, instance, node, part: Part::Segment { sid: s.sid, topology: None } }.encode(), p.done());
        }
        for p in self.live_peers().filter(|p| p.inst == i) {
            let Some(s) = &p.sess else { continue };
            let local = p.conf.link_ids.0.unwrap_or(s.ifindex);
            if local == 0 {
                continue; // The number is mandatory (RFC 9086, 4.2).
            }
            let mut link = Link { ids: Some((local, p.conf.link_ids.1.unwrap_or(0))), ..Default::default() };
            match (scope::from_socket(s.local), scope::from_socket(s.remote)) {
                (IpAddr::V4(a), IpAddr::V4(b)) => (link.local4, link.remote4) = (Some(a), Some(b)),
                (a, b) if scope::is_link_local(a) || scope::is_link_local(b) => {}
                (IpAddr::V6(a), IpAddr::V6(b)) => (link.local6, link.remote6) = (Some(a), Some(b)),
                _ => {}
            }
            let to = Node { asn: Some(p.remote_as), bgp: Some(p.remote_id.into()), ..Default::default() };
            out.insert(nlri(Part::Link { to, link }), across.remove(&p.id).unwrap_or_default().done());
        }
        out
    }

    /// Routes about a prefix, from one set of kinds to another.
    fn ls_prefix(&mut self, i: usize, prefix: Prefix, old: u8, new: u8) {
        let Some((instance, asn, id)) = self.ls.id else { return };
        for kind in (1..=5).filter(|k| (old ^ new) & 1 << k != 0) {
            let node = Node { asn: Some(asn), bgp: Some(id), ..Default::default() };
            let n = Nlri { protocol: BGP, instance, node, part: Part::Prefix { prefix, topology: None, ospf: None, bgp: Some(kind) } }.encode();
            if new & 1 << kind != 0 {
                self.ls_put(i, &n, &[], PID_LS);
            } else {
                self.ls_drop(i, &n, PID_LS);
            }
        }
    }

    /// The paths of these destinations changed.
    pub(super) fn ls_prefixes(&mut self, i: usize, f: Family, dests: &[DestId]) {
        for &d in dests {
            let Some(tab) = &self.insts[i].tabs[f as usize] else { return };
            let Some(prefix) = tab.t.key(d).prefix(f) else { continue };
            let mut new = 0u8;
            for p in tab.t.paths(d).iter().filter(|p| p.flags & P_FILTERED == 0) {
                let kind = match (p.peer, p.path_id) {
                    (LOCAL, PID_NETWORK | PID_AGGREGATE) => wire_ls::LOCAL,
                    (LOCAL, PID_REDIST) if self.insts[i].rib_routes.get(&prefix).is_some_and(|r| r.0 == rib_api::Proto::Connected) => ATTACHED,
                    (LOCAL, _) => REDISTRIBUTED,
                    (id, _) if self.peer(id).kind == PeerKind::Ibgp => INTERNAL,
                    _ => EXTERNAL,
                };
                new |= 1 << kind;
            }
            let k = (f, prefix);
            let old = if new == 0 { self.ls.prefixes.remove(&k) } else { self.ls.prefixes.insert(k, new) }.unwrap_or(0);
            self.ls_prefix(i, prefix, old, new);
        }
    }

    /// `show bgp link-state link-state NLRI`
    pub(super) fn ls_route(&self, inst: usize, name: &str, js: bool) -> String {
        let o = self.show_route(inst, Family::LinkState, name, js, "", None);
        match o.as_str() {
            "{}\n" => "{\"error\":\"NLRI not found\"}\n".into(),
            "% Network not in table\n" => "% BGP-LS NLRI not found\n".into(),
            _ => o,
        }
    }
}

/// The attribute, if a route has it.
pub(super) fn attr_of(a: &Attrs) -> Option<&[u8]> {
    a.x().other.iter().find(|x| x.1 == attr::LINK_STATE).map(|x| &x.2[..])
}
