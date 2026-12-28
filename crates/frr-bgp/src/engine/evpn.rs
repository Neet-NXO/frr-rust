//! EVPN over VXLAN (RFC 7432, 8365, 9135, 9136): routes for our networks,
//! hosts, segments and VRFs, and what the routes of others mean for them.
//!
//! There is one table, the EVPN table of one instance. For every network it is
//! indexed by MAC address, IP address and tunnel endpoint; what the RIB has to
//! know about one of these is selected among all routes found there.

mod dup;
mod show;

use super::vpn::{Copied, NTH, UNICAST};
use super::*;
use crate::debug::{self, dbg_log};
use crate::blob::Blob;
use crate::config::{implied_instance, EvpnTargets};
use crate::decision::MacRank;
use crate::wire::aspath;
use crate::wire::nlri::{evpn_key, RouteDist};
use rib_api::{Esi, LocalMac, Mac, MacDest, MacFlags, RemoteMac, SegmentInfo, VniInfo};
use serde::{Deserialize, Serialize};

type Rt = [u8; 8];

/// Path ids of routes for our networks: PID_L2 + VNI.
const PID_L2: u32 = 0x4100_0000;
/// Routes of our segments as a whole.
const PID_ES: u32 = 0x4200_0000;
/// `default-originate` of instance n.
const PID_DEFAULT: u32 = 0x40fe_0000;

const NO_ESI: Esi = [0; 10];
/// Tag of the route for a segment with all its networks.
const TAG_ES: u32 = u32::MAX;
const ENCAP_VXLAN: Rt = [3, 0x0c, 0, 0, 0, 0, 0, 8];
const EVPN: u8 = 6;
/// Algorithm to elect the designated forwarder: by preference.
const DF_PREFERENCE: u8 = 2;
/// The others need this long to hear of a new segment.
const DF_DELAY: Duration = Duration::from_secs(3);

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub enum Host {
    Mac(Mac),
    Ip(IpAddr),
    Vtep(IpAddr),
}

/// A route of ours in a network (or 0 for segments).
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
pub enum What {
    Flood,
    Host(Mac, Option<IpAddr>),
    /// Segment as seen from one network.
    EadEvi(Esi),
    Es(Esi),
    /// Segment with a part of its networks.
    EadEs(Esi, u16),
}

/// Who has an automatic route distinguisher.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Debug, Serialize, Deserialize)]
enum Owner {
    Inst(usize),
    Vni(u32),
    Es(Esi, u16),
}

/// A network that is up.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct L2 {
    pub vtep: IpAddr,
    pub rd: RouteDist,
    /// The part for the AS is 0 if it does not matter.
    pub import: Vec<Rt>,
    pub export: Vec<Rt>,
    pub flooding: bool,
    soo: Option<Rt>,
    /// Instance of the VRF it is routed in.
    pub tenant: Option<usize>,
    /// Added to routes for hosts with an address.
    l3: Option<(u32, Mac, Vec<Rt>)>,
    /// Our own MACs and addresses to announce; as the default gateway?
    own: Vec<(Mac, Vec<IpAddr>, bool)>,
    pip: Option<(IpAddr, Mac)>,
}

/// A VRF with a network that connects it to those of others.
#[derive(Clone, PartialEq, Debug, Serialize, Deserialize)]
pub struct L3 {
    pub vni: u32,
    pub vtep: IpAddr,
    /// The one that is shared with other routers, if there is one.
    pub mac: Mac,
    /// `advertise-pip`: address and MAC that only this router has.
    pub pip: Option<(IpAddr, Mac)>,
    pub rd: RouteDist,
    pub import: Vec<Rt>,
    pub export: Vec<Rt>,
    /// Routes for hosts do not lead here (`vni N prefix-routes-only`).
    pub prefixes_only: bool,
}

/// What is known about a segment, ours or not.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct EsState {
    /// Destinations of segment routes.
    dests: BTreeSet<DestId>,
    /// Remote hosts behind it.
    #[serde(with = "handover::set")]
    hosts: HashSet<(u32, Host)>,
    pub vteps: Vec<IpAddr>,
    /// Routes for the election: endpoint, algorithm, preference.
    pub rivals: Vec<(IpAddr, u8, u16)>,
    pub df: Option<bool>,
    /// Others may take part in the election for a while from then on.
    #[serde(with = "handover::maybe_time")]
    since: Option<Instant>,
}

impl State {
    /// Is this router attached to a segment, and tells the others so?
    pub(super) fn attached(&self, e: &Esi) -> bool {
        self.segs.get(e).is_some_and(|s| !s.bypass)
    }
    /// Hosts of ours that the RIB told.
    pub(super) fn local_macs(&self) -> impl Iterator<Item = (u32, Mac, Option<IpAddr>)> + '_ {
        self.macs.keys().copied()
    }
}

#[cfg(test)]
impl EsState {
    /// Pretend that it is known for long.
    pub fn age(&mut self) {
        self.since = Instant::now().checked_sub(DF_DELAY);
    }
    /// The time begins again, so that it does not end while something is compared.
    pub fn renew(&mut self) {
        self.since = self.since.map(|_| Instant::now());
    }
}

/// Its fields, and those of what is in them, are a format: see `handover`.
#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct State {
    /// The instance with the EVPN table in use.
    pub inst: Option<usize>,
    /// The tables below no longer fit configuration and RIB.
    pub stale: bool,
    pub vnis: BTreeMap<u32, VniInfo>,
    pub(super) macs: BTreeMap<(u32, Mac, Option<IpAddr>), LocalMac>,
    pub segs: BTreeMap<Esi, SegmentInfo>,
    pub l2: BTreeMap<u32, L2>,
    /// By instance.
    pub l3: BTreeMap<usize, L3>,
    #[serde(with = "handover::map")]
    ids: HashMap<Owner, u16>,
    /// Networks and instances by route target.
    #[serde(with = "handover::map")]
    pub rts: HashMap<Rt, Vec<u32>>,
    #[serde(with = "handover::map")]
    pub vrf_rts: HashMap<Rt, Vec<usize>>,
    /// Keys of our routes.
    own: BTreeMap<(u32, What), Box<[u8]>>,
    /// Local hosts that a better remote route hides.
    #[serde(with = "handover::set")]
    lost: HashSet<(u32, What)>,
    #[serde(with = "handover::map")]
    pub index: HashMap<(u32, Host), Vec<DestId>>,
    /// Where a destination is in the index, and VRFs it is imported to.
    #[serde(with = "handover::map")]
    at: HashMap<DestId, Vec<u32>>,
    #[serde(with = "handover::map")]
    pub(super) at_vrf: HashMap<DestId, Vec<usize>>,
    #[serde(with = "handover::map")]
    pub es: HashMap<Esi, EsState>,
    /// Given to the RIB.
    #[serde(with = "handover::map")]
    pub remote: HashMap<(u32, Mac, Option<IpAddr>), RemoteMac>,
    pub flood: BTreeSet<(u32, IpAddr)>,
    /// MAC address in use for a remote IP address.
    #[serde(with = "handover::map")]
    mac_of: HashMap<(u32, IpAddr), Mac>,
    #[serde(with = "handover::set")]
    todo: HashSet<(u32, Host)>,
    #[serde(with = "handover::set")]
    todo_es: HashSet<Esi>,
    /// Destinations to import again when one of these addresses changes.
    #[serde(with = "handover::map")]
    gateways: HashMap<IpAddr, BTreeSet<DestId>>,
    /// Router MACs of remote endpoints, by instance.
    #[serde(with = "handover::map")]
    rmacs: HashMap<(usize, IpAddr), Mac>,
    /// Hosts that move about.
    #[serde(with = "handover::map")]
    dups: HashMap<(u32, Host), dup::Dup>,
    #[serde(skip)]
    dup_conf: Option<crate::config::DupDetect>,
    /// Configuration that the prefix routes of an instance were made with.
    #[serde(with = "handover::map")]
    sig: HashMap<usize, String>,
    import_sig: String,
}

/// An EVPN route in parts. Works on what was received, not on keys.
#[derive(Clone, Debug, PartialEq)]
pub struct Nlri {
    pub rd: RouteDist,
    pub esi: Esi,
    pub tag: u32,
    pub kind: Kind,
}

#[derive(Clone, Debug, PartialEq)]
pub enum Kind {
    Ead { label: u32 },
    /// The second label is that of the VRF, 0 if there is none.
    Host { mac: Mac, ip: Option<IpAddr>, vni: u32, l3: u32 },
    Flood { ip: IpAddr },
    Es { ip: IpAddr },
    Prefix { prefix: Prefix, gateway: Option<IpAddr>, vni: u32 },
}

fn ip_of(b: &[u8]) -> Option<IpAddr> {
    match b.len() {
        4 => Some(IpAddr::from(<[u8; 4]>::try_from(b).ok()?)),
        16 => Some(IpAddr::from(<[u8; 16]>::try_from(b).ok()?)),
        _ => None,
    }
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().to_vec(),
        IpAddr::V6(a) => a.octets().to_vec(),
    }
}

fn u24(b: &[u8]) -> u32 {
    u32::from_be_bytes([0, b[0], b[1], b[2]])
}

impl Nlri {
    pub fn parse(raw: &[u8]) -> Option<Nlri> {
        let b = raw.get(2..)?;
        let rd = RouteDist(b.get(..8)?.try_into().ok()?);
        let esi_at = |b: &[u8]| b.get(8..18).and_then(|e| Esi::try_from(e).ok());
        let u32_at = |i: usize| b.get(i..i + 4).map(|x| u32::from_be_bytes(x.try_into().unwrap()));
        let (esi, tag, kind) = match raw[0] {
            1 if b.len() == 25 => (esi_at(b)?, u32_at(18)?, Kind::Ead { label: u24(&b[22..]) }),
            2 => {
                let n = *b.get(29)? as usize / 8;
                let rest = b.len().checked_sub(30 + n)?;
                if b[22] != 48 || !matches!(n, 0 | 4 | 16) || !matches!(rest, 3 | 6) {
                    return None;
                }
                let l = &b[30 + n..];
                let kind = Kind::Host { mac: b[23..29].try_into().ok()?, ip: ip_of(&b[30..30 + n]), vni: u24(l), l3: l.get(3..).filter(|l| l.len() == 3).map_or(0, u24) };
                (esi_at(b)?, u32_at(18)?, kind)
            }
            3 if matches!(b.len(), 17 | 29) => (NO_ESI, u32_at(8)?, Kind::Flood { ip: ip_of(&b[13..])? }),
            4 if matches!(b.len(), 23 | 35) => (esi_at(b)?, 0, Kind::Es { ip: ip_of(&b[19..])? }),
            5 if matches!(b.len(), 34 | 58) => {
                let n = (b.len() - 26) / 2;
                let gw = ip_of(&b[23 + n..23 + 2 * n])?;
                let prefix = Prefix::new(ip_of(&b[23..23 + n])?, b[22])?;
                (esi_at(b)?, u32_at(18)?, Kind::Prefix { prefix, gateway: (!gw.is_unspecified()).then_some(gw), vni: u24(&b[23 + 2 * n..]) })
            }
            _ => return None,
        };
        Some(Nlri { rd, esi, tag, kind })
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut o = vec![0, 0];
        o.extend(self.rd.0);
        let label = |l: u32| l.to_be_bytes()[1..].to_vec();
        let addr = |a: Option<IpAddr>| {
            let v = a.map_or(vec![], octets);
            [vec![v.len() as u8 * 8], v].concat()
        };
        if !matches!(self.kind, Kind::Flood { .. }) {
            o.extend(self.esi);
        }
        if !matches!(self.kind, Kind::Es { .. }) {
            o.extend(self.tag.to_be_bytes());
        }
        o[0] = match &self.kind {
            Kind::Ead { label: l } => {
                o.extend(label(*l));
                1
            }
            Kind::Host { mac, ip, vni, l3 } => {
                o.push(48);
                o.extend(mac);
                o.extend(addr(*ip));
                o.extend(label(*vni));
                if *l3 != 0 {
                    o.extend(label(*l3));
                }
                2
            }
            Kind::Flood { ip } => {
                o.extend(addr(Some(*ip)));
                3
            }
            Kind::Es { ip } => {
                o.extend(addr(Some(*ip)));
                4
            }
            Kind::Prefix { prefix, gateway, vni } => {
                o.push(prefix.len);
                let p = octets(prefix.addr);
                o.extend(&p);
                o.extend(gateway.map_or(vec![0; p.len()], octets));
                o.extend(label(*vni));
                5
            }
        };
        o[1] = o.len() as u8 - 2;
        o
    }

    pub fn prefix(&self) -> Option<Prefix> {
        match self.kind {
            Kind::Host { ip: Some(ip), .. } => Prefix::new(ip, if ip.is_ipv4() { 32 } else { 128 }),
            Kind::Prefix { prefix, .. } => Some(prefix),
            _ => None,
        }
    }
}

/// Is the route unusable according to RFC 9136 or RFC 7432?
pub fn malformed(raw: &[u8], a: &Attrs) -> bool {
    let Some(n) = Nlri::parse(raw) else { return matches!(raw.first(), Some(1..=5)) };
    let mac = router_mac(a);
    match n.kind {
        Kind::Prefix { gateway, vni, .. } => {
            gateway.is_some() && n.esi != NO_ESI
                || gateway.is_none() && n.esi == NO_ESI && vni == 0 && mac.is_none()
                || mac.is_some_and(|m| m[0] & 1 != 0)
        }
        _ => false,
    }
}

fn evpn_community(a: &Attrs, sub: u8) -> Option<Rt> {
    a.ecomm.chunks_exact(8).find(|c| c[0] == EVPN && c[1] == sub).map(|c| c.try_into().unwrap())
}

pub fn router_mac(a: &Attrs) -> Option<Mac> {
    evpn_community(a, 3).map(|c| c[2..].try_into().unwrap()).filter(|m| *m != [0; 6])
}

/// Sticky, sequence number.
fn mobility(a: &Attrs) -> (bool, u32) {
    evpn_community(a, 0).map_or((false, 0), |c| (c[2] & 1 != 0, u32::from_be_bytes(c[4..].try_into().unwrap())))
}

fn mac_flags(a: &Attrs) -> MacFlags {
    MacFlags {
        sticky: mobility(a).0,
        gateway: a.ecomm.chunks_exact(8).any(|c| c[..2] == [3, 0x0d]),
        router: evpn_community(a, 8).is_some_and(|c| c[2] & 1 != 0),
        proxy: evpn_community(a, 8).is_some_and(|c| c[2] & 4 != 0),
    }
}

/// How a MAC/IP route compares with others for the same host. `None` for
/// other routes.
pub fn rank(a: &Attrs, local: &dyn Fn(&Esi) -> bool) -> Option<MacRank> {
    let raw = &a.x().nlri;
    if raw.first() != Some(&2) {
        return None;
    }
    let esi: Esi = raw.get(10..20)?.try_into().ok()?;
    let (sticky, seq) = mobility(a);
    let proxy = evpn_community(a, 8).is_some_and(|c| c[2] & 4 != 0);
    Some(MacRank { sticky, seq, esi: (esi != NO_ESI).then_some(esi), local_segment: esi != NO_ESI && local(&esi), proxy })
}

/// Route target without the AS number or address in front.
fn any_as(mut t: Rt) -> Rt {
    let n = if t[0] == 0 { 4 } else { 6 };
    t[2..n].fill(0);
    t
}

fn auto_target(asn: u32, vni: u32, rfc8365: bool) -> Rt {
    let v = vni | if rfc8365 { 0x1000_0000 } else { 0 };
    let mut t = [0, 2, 0, 0, 0, 0, 0, 0];
    t[2..4].copy_from_slice(&(asn as u16).to_be_bytes());
    t[4..].copy_from_slice(&v.to_be_bytes());
    t
}

/// Import and export targets.
fn targets(t: &EvpnTargets, auto: Rt) -> (Vec<Rt>, Vec<Rt>) {
    let mut im = t.list[0].clone();
    for v in &t.any_as {
        let mut x = [0u8; 8];
        x[1] = 2;
        x[4..].copy_from_slice(&v.to_be_bytes());
        im.push(x);
    }
    if im.is_empty() || t.auto[0] {
        im.push(any_as(auto));
    }
    let mut ex = t.list[1].clone();
    if ex.is_empty() || t.auto[1] {
        ex.push(auto);
    }
    (im, ex)
}

fn find<T: Copy + PartialEq>(m: &HashMap<Rt, Vec<T>>, a: &Attrs) -> Vec<T> {
    let mut v: Vec<T> = vec![];
    for t in a.route_targets() {
        for x in [m.get(&t), m.get(&any_as(t))].into_iter().flatten().flatten() {
            if !v.contains(x) {
                v.push(*x);
            }
        }
    }
    v
}

fn add_communities(a: &mut Attrs, add: &[&[Rt]]) {
    let mut v = a.ecomm.to_vec();
    v.extend(add.iter().flat_map(|x| x.iter().flatten()));
    a.ecomm = attr::canon_list(&v, 8);
}

fn is_link_local(a: &IpAddr) -> bool {
    match a {
        IpAddr::V4(a) => a.is_link_local(),
        IpAddr::V6(a) => a.segments()[0] & 0xffc0 == 0xfe80,
    }
}

/// Is this one of the routes for our networks?
fn own_vni(p: &Path) -> Option<u32> {
    (p.peer == LOCAL && p.path_id & 0xff00_0000 == PID_L2).then_some(p.path_id & 0xff_ffff)
}

impl Engine {
    // ---- what we have ----------------------------------------------------

    pub(super) fn evpn_event(&mut self, ev: RibEvent) {
        let e = &mut self.evpn;
        match ev {
            RibEvent::Vni(v) => {
                e.stale |= e.vnis.insert(v.vni, v.clone()) != Some(v);
            }
            RibEvent::VniGone { vni } => {
                e.vnis.remove(&vni);
                e.stale = true;
            }
            RibEvent::LocalMac(m) => {
                e.macs.insert((m.vni, m.mac, m.ip), m);
                self.evpn_host(m.vni, m.mac, m.ip);
            }
            RibEvent::LocalMacGone { vni, mac, ip } => {
                e.macs.remove(&(vni, mac, ip));
                self.evpn_host(vni, mac, ip);
            }
            RibEvent::Segment(s) => {
                let esi = s.esi;
                if e.segs.insert(esi, s).is_none() {
                    e.es.entry(esi).or_default().since = Some(Instant::now());
                }
                e.stale = true;
            }
            RibEvent::SegmentGone { esi } => {
                e.segs.remove(&esi);
                if let Some(s) = e.es.get_mut(&esi) {
                    (s.since, s.df) = (None, None);
                }
                e.stale = true;
            }
            _ => {}
        }
        self.mark();
    }

    /// All of it is what another process had made of the same configuration.
    pub(super) fn evpn_adopted(&mut self) {
        self.evpn.dup_conf = self.dup_conf();
    }

    /// Instances that nobody configured, for VRFs with a network of their own.
    pub(super) fn implied(&self, conf: &mut Config) {
        conf.instances.retain(|i| !i.implied);
        let Some(asn) = conf.instances.iter().find(|i| i.evpn.all_vni).map(|i| i.asn) else { return };
        for v in self.evpn.vnis.values().filter(|v| v.l3) {
            let Some(name) = self.vrfs.values().find(|x| x.id == v.vrf && x.id != VrfId::DEFAULT).map(|x| x.name.clone()) else { continue };
            if !conf.instances.iter().any(|i| i.vrf.as_ref() == Some(&name)) {
                conf.instances.push(implied_instance(asn, name));
            }
        }
    }

    /// The interface with an address that several routers share: a macvlan on
    /// top of the one that routes for a network.
    fn anycast(&self, svi: u32) -> Option<(u32, Mac)> {
        let i = self.ifaces.values().find(|i| i.kind == "macvlan" && i.parent == svi && svi != 0 && i.admin_up)?;
        Some((i.ifindex, i.mac.clone().try_into().ok()?))
    }

    /// `advertise-pip`: what is configured, or else the router id and the MAC of the SVI.
    fn system_address(&self, j: usize, c: &crate::config::EvpnConf, svi: Option<Mac>) -> (IpAddr, Mac) {
        (c.pip_ip.unwrap_or(self.insts[j].router_id).into(), c.pip_mac.or(svi).unwrap_or_default())
    }

    fn auto_rd(&mut self, who: Owner) -> RouteDist {
        let ids = &mut self.evpn.ids;
        let id = match ids.get(&who) {
            Some(i) => *i,
            None => {
                let i = (1..=u16::MAX).find(|i| !ids.values().any(|x| x == i)).unwrap_or(u16::MAX);
                ids.insert(who, i);
                i
            }
        };
        let mut o = [0, 1, 0, 0, 0, 0, 0, 0];
        o[2..6].copy_from_slice(&self.insts[self.evpn.inst.unwrap_or(0)].router_id.octets());
        o[6..].copy_from_slice(&id.to_be_bytes());
        RouteDist(o)
    }

    /// Number in the automatic route distinguisher of an instance.
    pub(super) fn rd_number(&self, i: usize) -> u16 {
        self.evpn.ids.get(&Owner::Inst(i)).copied().unwrap_or(i as u16 + 1)
    }

    /// Bring everything in line with the configuration and with the networks
    /// that the RIB told us about.
    pub(super) fn evpn_refresh(&mut self) {
        if !std::mem::take(&mut self.evpn.stale) {
            return;
        }
        let mut c = (*self.conf).clone();
        self.implied(&mut c);
        let names = |c: &Config| c.instances.iter().filter(|i| i.implied).map(|i| i.vrf.clone()).collect::<BTreeSet<_>>();
        if names(&c) != names(&self.conf) {
            self.apply(c);
            self.evpn.stale = false;
        }
        let known: Vec<bool> = self.insts.iter().map(|x| self.conf.instances.iter().any(|n| n.vrf == x.conf.vrf)).collect();
        let inst = (0..self.insts.len()).find(|&i| known[i] && self.insts[i].conf.evpn.all_vni);
        if inst.is_none() {
            self.evpn.vnis.clear();
            self.evpn.macs.clear();
            self.evpn.segs.clear();
        }
        let home = inst.or_else(|| self.insts.iter().position(|x| x.conf.vrf.is_none()));
        if home != self.evpn.inst {
            if let Some(j) = self.evpn.inst {
                self.evpn_clear(j);
            }
            self.evpn.inst = home;
        }
        let Some(j) = home else { return };
        self.tab(j, Family::Evpn);
        for i in 0..self.insts.len() {
            self.auto_rd(Owner::Inst(i));
        }
        let conf = self.insts[j].conf.clone();
        let e = &conf.evpn;
        let vnis: Vec<VniInfo> = self.evpn.vnis.values().filter(|v| v.up && v.local_vtep.is_some()).cloned().collect();
        let mut l3 = BTreeMap::new();
        for v in vnis.iter().filter(|v| v.l3) {
            let Some(i) = (0..self.insts.len()).find(|&i| known[i] && self.insts[i].vrf == v.vrf && !self.insts[i].conf.view && self.insts[i].vrf_ready) else { continue };
            let c = self.insts[i].conf.evpn.clone();
            let (import, export) = targets(&c.targets, auto_target(self.insts[i].conf.asn, v.vni, e.autort_8365));
            let rd = c.rd.unwrap_or_else(|| self.auto_rd(Owner::Inst(i)));
            let vtep = v.local_vtep.unwrap();
            let anycast = self.anycast(v.svi).map(|a| a.1);
            let pip = anycast.filter(|_| c.pip && vtep.is_ipv4()).map(|_| self.system_address(j, &c, v.router_mac));
            l3.insert(i, L3 { vni: v.vni, vtep, mac: anycast.or(v.router_mac).unwrap_or_default(), pip, rd, import, export, prefixes_only: v.prefixes_only });
        }
        let mut l2 = BTreeMap::new();
        for v in vnis.iter().filter(|v| !v.l3) {
            let c = e.vnis.get(&v.vni).cloned().unwrap_or_default();
            let (import, export) = targets(&c.targets, auto_target(conf.asn, v.vni, e.autort_8365));
            let tenant = (0..self.insts.len()).find(|&i| known[i] && self.insts[i].vrf == v.vrf && !self.insts[i].conf.view);
            let gateway = c.default_gw || e.default_gw;
            let addrs = |ifindex: u32| self.ifaces.get(&ifindex).map_or(vec![], |i| i.addrs.iter().map(|a| a.addr).filter(|a| !is_link_local(a)).collect());
            let own = [
                v.router_mac.filter(|_| gateway || c.svi_ip || e.svi_ip).map(|m| (m, addrs(v.svi), gateway)),
                self.anycast(v.svi).filter(|_| gateway).map(|(i, m)| (m, addrs(i), true)),
            ];
            l2.insert(v.vni, L2 {
                vtep: v.local_vtep.unwrap(),
                rd: c.rd.unwrap_or_else(|| self.auto_rd(Owner::Vni(v.vni))),
                import,
                export,
                flooding: !(c.no_flooding || e.no_flooding),
                soo: e.soo,
                tenant,
                l3: tenant.and_then(|t| l3.get(&t)).filter(|x: &&L3| x.mac != [0; 6] && !x.prefixes_only).map(|x| (x.vni, x.mac, x.export.clone())),
                own: own.into_iter().flatten().collect(),
                pip: tenant.and_then(|t| l3.get(&t)).and_then(|x| x.pip),
            });
        }
        let State { ids, segs, .. } = &mut self.evpn;
        ids.retain(|o, _| match o {
            Owner::Inst(_) => true,
            Owner::Vni(v) => l2.contains_key(v),
            Owner::Es(e, _) => segs.contains_key(e),
        });
        let mut rts: HashMap<Rt, Vec<u32>> = HashMap::new();
        for (v, l) in &l2 {
            l.import.iter().for_each(|t| rts.entry(*t).or_default().push(*v));
        }
        let mut vrf_rts: HashMap<Rt, Vec<usize>> = HashMap::new();
        for (i, l) in &l3 {
            l.import.iter().for_each(|t| vrf_rts.entry(*t).or_default().push(*i));
        }
        let old_l2 = std::mem::replace(&mut self.evpn.l2, l2);
        let old_l3 = std::mem::replace(&mut self.evpn.l3, l3);
        let sig = format!("{:?}{:?}{:?}", e.soo, e.resolve_overlay, e.ead_evi_rx);
        let mut again = self.evpn.rts != rts || self.evpn.vrf_rts != vrf_rts || old_l3 != self.evpn.l3;
        again |= std::mem::replace(&mut self.evpn.import_sig, sig.clone()) != sig;
        self.evpn.rts = rts;
        self.evpn.vrf_rts = vrf_rts;
        let changed: BTreeSet<u32> = old_l2.keys().chain(self.evpn.l2.keys()).copied().filter(|v| old_l2.get(v) != self.evpn.l2.get(v)).collect();
        for &v in &changed {
            self.evpn_own(v);
            let hosts: Vec<_> = self.evpn.flood.iter().filter(|f| f.0 == v).map(|f| (v, Host::Vtep(f.1))).collect();
            self.evpn.todo.extend(hosts);
            again |= old_l2.get(&v).map(|l| l.flooding) != self.evpn.l2.get(&v).map(|l| l.flooding);
        }
        self.evpn_segments(j);
        let known_es: Vec<Esi> = self.evpn.es.keys().copied().collect();
        self.evpn.todo_es.extend(known_es);
        if again {
            self.evpn_touch(j);
        }
        for i in 0..self.insts.len() {
            self.evpn_prefixes(i, j);
        }
        self.evpn_networks(j);
        self.dup_refresh();
        self.evpn_eval();
    }

    /// Look at all routes again.
    fn evpn_touch(&mut self, j: usize) {
        let tab = self.tab(j, Family::Evpn);
        let all: Vec<DestId> = tab.t.iter().collect();
        all.into_iter().for_each(|d| tab.touch(d, false));
        self.mark();
    }

    /// Remove everything that we put in the table of an instance.
    fn evpn_clear(&mut self, j: usize) {
        self.evpn.own.clear();
        self.evpn.lost.clear();
        self.evpn.sig.clear();
        for d in 0..self.insts[j].tabs[Family::Evpn as usize].as_ref().map_or(0, |t| t.t.slots() as u32) {
            while let Some(k) = self.insts[j].tabs[Family::Evpn as usize].as_ref().unwrap().t.paths(d).iter().position(|p| p.peer == LOCAL) {
                self.drop_path(j, Family::Evpn, d, k);
            }
        }
        self.evpn.l2.clear();
        self.evpn.l3.clear();
        self.evpn.rts.clear();
        self.evpn.vrf_rts.clear();
        let all: Vec<DestId> = self.evpn.at.keys().chain(self.evpn.at_vrf.keys()).copied().collect();
        self.evpn_decided(j, &all);
    }

    // ---- our routes ------------------------------------------------------

    /// Attributes of a route from here.
    fn evpn_attrs(&self, j: usize, vtep: IpAddr, rts: &[&[Rt]]) -> Attrs {
        let mut a = Attrs {
            origin: 0,
            weight: 32768,
            local_pref: self.insts[j].conf.default_local_pref,
            nexthop: vtep,
            flags: attr::F_NEXTHOP,
            scope: j as u16,
            ..Default::default()
        };
        add_communities(&mut a, &[&[ENCAP_VXLAN]]);
        add_communities(&mut a, rts);
        a
    }

    fn evpn_put(&mut self, vni: u32, what: What, n: &Nlri, mut a: Attrs) {
        let Some(j) = self.evpn.inst else { return };
        let raw = n.encode();
        let key = evpn_key(&raw);
        a.edit_extra(|x| x.nlri = Blob::new(&raw));
        let pid = Self::own_pid(vni, what);
        if let Some(old) = self.evpn.own.insert((vni, what), key.clone()).filter(|o| *o != key) {
            self.drop_key(j, Family::Evpn, KeyRef::Raw(&old), pid);
        }
        self.tab(j, Family::Evpn);
        let attr = self.store.intern_new(a);
        let flags = if self.evpn.lost.contains(&(vni, what)) { P_FILTERED } else { 0 };
        self.upsert(j, Family::Evpn, KeyRef::Raw(&key), Path { attr, path_id: pid, peer: LOCAL, flags, time: 0 });
        self.release(attr, 1);
    }

    fn own_pid(vni: u32, what: What) -> u32 {
        match what {
            What::Es(_) | What::EadEs(..) => PID_ES,
            _ => PID_L2 | vni,
        }
    }

    fn evpn_remove(&mut self, vni: u32, what: What) {
        let (Some(j), Some(key)) = (self.evpn.inst, self.evpn.own.remove(&(vni, what))) else { return };
        self.evpn.lost.remove(&(vni, what));
        self.drop_key(j, Family::Evpn, KeyRef::Raw(&key), Self::own_pid(vni, what));
    }

    /// Keep only these of the routes with a VNI.
    fn evpn_only(&mut self, vni: u32, keep: &HashSet<What>, among: fn(&What) -> bool) {
        let old: Vec<What> = self.evpn.own.range((vni, What::Flood)..).take_while(|x| x.0 .0 == vni).map(|x| x.0 .1).filter(|w| among(w) && !keep.contains(w)).collect();
        for w in old {
            self.evpn_remove(vni, w);
        }
    }

    /// All routes for one network.
    fn evpn_own(&mut self, vni: u32) {
        let Some(l) = self.evpn.l2.get(&vni).cloned() else {
            return self.evpn_only(vni, &HashSet::new(), |_| true);
        };
        let Some(j) = self.evpn.inst else { return };
        let mut keep = HashSet::new();
        if l.flooding {
            let mut a = self.evpn_attrs(j, l.vtep, &[&l.export, l.soo.as_slice()]);
            // No leaf information, ingress replication, VNI, endpoint.
            let t = [vec![0, 6], vni.to_be_bytes()[1..].to_vec(), octets(l.vtep)].concat();
            a.set_other(0xc0, attr::PMSI_TUNNEL, Some(&t));
            self.evpn_put(vni, What::Flood, &Nlri { rd: l.rd, esi: NO_ESI, tag: 0, kind: Kind::Flood { ip: l.vtep } }, a);
            keep.insert(What::Flood);
        }
        let hosts: Vec<(Mac, Option<IpAddr>)> = self.evpn.macs.range((vni, [0; 6], None)..).take_while(|x| x.0 .0 == vni).map(|x| (x.0 .1, x.0 .2)).collect();
        let own = l.own.iter().flat_map(|(m, a, _)| a.iter().map(|a| (*m, Some(*a))));
        for (m, ip) in own.chain(hosts).collect::<Vec<_>>() {
            if self.evpn_host(vni, m, ip) {
                keep.insert(What::Host(m, ip));
            }
        }
        self.evpn_only(vni, &keep, |w| !matches!(w, What::EadEvi(_)));
    }

    /// Announce a local host, or withdraw it if it is gone.
    fn evpn_host(&mut self, vni: u32, mac: Mac, ip: Option<IpAddr>) -> bool {
        let what = What::Host(mac, ip);
        let (Some(j), Some(l)) = (self.evpn.inst, self.evpn.l2.get(&vni)) else { return false };
        let ours = l.own.iter().find(|o| o.0 == mac && ip.is_some_and(|i| o.1.contains(&i))).map(|o| LocalMac {
            vni,
            mac,
            ip,
            flags: MacFlags { gateway: o.2, ..Default::default() },
            seq: 0,
            esi: None,
        });
        let single = ours.is_some_and(|o| !o.flags.gateway);
        let Some(h) = ours.or_else(|| self.evpn.macs.get(&(vni, mac, ip)).copied()) else {
            self.evpn_remove(vni, what);
            return false;
        };
        let l3 = l.l3.as_ref().filter(|_| ip.is_some_and(|i| !is_link_local(&i)));
        // Our own address in the network is only here, not on all that share
        // an endpoint.
        let pip = l.pip.filter(|_| l3.is_some() && single);
        let mut a = self.evpn_attrs(j, pip.map_or(l.vtep, |p| p.0), &[&l.export, l.soo.as_slice()]);
        let mut v: Vec<Rt> = vec![];
        if let Some((_, m, rts)) = l3 {
            let m = pip.map_or(*m, |p| p.1);
            v.extend(rts);
            v.push([EVPN, 3, m[0], m[1], m[2], m[3], m[4], m[5]]);
        }
        let s = h.seq.to_be_bytes();
        if h.flags.sticky {
            v.push([EVPN, 0, 1, 0, 0, 0, 0, 0]);
        } else if h.seq > 0 && !h.flags.gateway {
            v.push([EVPN, 0, 0, 0, s[0], s[1], s[2], s[3]]);
        }
        if h.flags.gateway {
            v.push([3, 0x0d, 0, 0, 0, 0, 0, 0]);
        }
        let nd = h.flags.router as u8 | (h.flags.proxy as u8) << 2;
        if nd != 0 {
            v.push([EVPN, 8, nd, 0, 0, 0, 0, 0]);
        }
        add_communities(&mut a, &[&v]);
        let kind = Kind::Host { mac, ip, vni, l3: l3.map_or(0, |x| x.0) };
        let n = Nlri { rd: l.rd, esi: h.esi.unwrap_or(NO_ESI), tag: 0, kind };
        self.evpn_put(vni, what, &n, a);
        true
    }

    /// Routes for our segments.
    fn evpn_segments(&mut self, j: usize) {
        dbg_log!(debug::EVPN_ES, "evpn: looking at {} segments again", self.evpn.es.len());
        let e = &self.insts[j].conf.evpn;
        let (fragment, all_rts, evi_tx) = (e.ead_fragment, e.ead_targets.clone(), e.ead_evi_tx);
        let mut keep: HashSet<What> = HashSet::new();
        let mut evis: BTreeMap<u32, HashSet<What>> = self.evpn.l2.keys().map(|v| (*v, HashSet::new())).collect();
        for s in self.evpn.segs.values().cloned().collect::<Vec<_>>() {
            let live: Vec<(u32, L2)> = s.vnis.iter().filter_map(|v| Some((*v, self.evpn.l2.get(v)?.clone()))).collect();
            let Some(vtep) = live.first().map(|l| &l.1).or(self.evpn.l2.values().next()).map(|l| l.vtep) else { continue };
            for (v, l) in live.iter().filter(|_| evi_tx) {
                let a = self.evpn_attrs(j, l.vtep, &[&l.export]);
                self.evpn_put(*v, What::EadEvi(s.esi), &Nlri { rd: l.rd, esi: s.esi, tag: 0, kind: Kind::Ead { label: *v } }, a);
                evis.get_mut(v).unwrap().insert(What::EadEvi(s.esi));
            }
            // Hosts of a port in bypass can only be reached here, so the others must not
            // take this router for one of the segment.
            if !s.up || s.bypass {
                continue;
            }
            let rd = self.auto_rd(Owner::Es(s.esi, 0));
            let mut a = self.evpn_attrs(j, vtep, &[]);
            let m = &s.esi[1..7];
            let p = s.df_preference.to_be_bytes();
            add_communities(&mut a, &[&[[EVPN, 2, m[0], m[1], m[2], m[3], m[4], m[5]], [EVPN, 6, DF_PREFERENCE, 0, 0, 0, p[0], p[1]]]]);
            self.evpn_put(0, What::Es(s.esi), &Nlri { rd, esi: s.esi, tag: 0, kind: Kind::Es { ip: vtep } }, a);
            keep.insert(What::Es(s.esi));
            for (n, part) in live.chunks(fragment).enumerate() {
                let rd = self.auto_rd(Owner::Es(s.esi, n as u16));
                let rts: Vec<Rt> = if all_rts.is_empty() { part.iter().flat_map(|l| l.1.export.clone()).collect() } else { all_rts.clone() };
                let a = self.evpn_attrs(j, vtep, &[&[[EVPN, 1, 0, 0, 0, 0, 0, 0]], &rts]);
                let what = What::EadEs(s.esi, n as u16);
                self.evpn_put(0, what, &Nlri { rd, esi: s.esi, tag: TAG_ES, kind: Kind::Ead { label: 0 } }, a);
                keep.insert(what);
            }
        }
        self.evpn_only(0, &keep, |_| true);
        for (v, keep) in evis {
            self.evpn_only(v, &keep, |w| matches!(w, What::EadEvi(_)));
        }
    }

    /// `network` in the EVPN address family.
    fn evpn_networks(&mut self, j: usize) {
        let sig = format!("{:?}{}{}", self.insts[j].conf.evpn.networks, self.insts[j].router_id, self.conf.policy_text);
        if self.evpn.sig.insert(usize::MAX, sig.clone()).as_ref() == Some(&sig) {
            return;
        }
        self.evpn_withdraw(j, PID_VPN_NETWORK);
        for n in self.insts[j].conf.evpn.networks.clone() {
            let Some((mut a, _)) = self.local_attrs(j, Family::Evpn, n.prefix, Attrs { origin: 0, ..Default::default() }, &n.route_map, "system", None) else { continue };
            let m = n.router_mac;
            add_communities(&mut a, &[&[ENCAP_VXLAN, [EVPN, 3, m[0], m[1], m[2], m[3], m[4], m[5]]]]);
            let kind = Kind::Prefix { prefix: n.prefix, gateway: Some(n.gateway).filter(|g| !g.is_unspecified()), vni: n.label };
            let raw = Nlri { rd: n.rd, esi: n.esi, tag: n.tag, kind }.encode();
            a.edit_extra(|x| x.nlri = Blob::new(&raw));
            a.scope = j as u16;
            self.place_copies(j, Family::Evpn, KeyRef::Raw(&evpn_key(&raw)), PID_VPN_NETWORK, vec![Copied { attrs: a, from: None }]);
        }
    }

    /// Remove the prefix routes with a path id.
    fn evpn_withdraw(&mut self, j: usize, base: u32) {
        let own = |p: &Path| p.peer == LOCAL && p.path_id & !(0x3f << NTH) == base;
        for d in 0..self.insts[j].tabs[Family::Evpn as usize].as_ref().map_or(0, |t| t.t.slots() as u32) {
            loop {
                let tab = self.insts[j].tabs[Family::Evpn as usize].as_ref().unwrap();
                let Some(k) = tab.t.paths(d).iter().position(own) else { break };
                if !matches!(tab.t.key(d), KeyRef::Raw([5, ..])) {
                    break;
                }
                self.drop_path(j, Family::Evpn, d, k);
                self.mark();
            }
        }
    }

    /// Are routes of this table announced as prefix routes?
    pub(super) fn evpn_exports(&self, i: usize, f: Family) -> bool {
        self.evpn.l3.contains_key(&i) && UNICAST.iter().position(|x| *x == f).is_some_and(|k| self.insts[i].conf.evpn.advertise[k].is_some())
    }

    /// Prefix routes of a VRF, if the way they are made changed.
    fn evpn_prefixes(&mut self, i: usize, j: usize) {
        let c = &self.insts[i].conf;
        let maps = c.evpn.advertise.iter().flatten().any(|a| a.route_map.is_some());
        let l3 = self.evpn.l3.get(&i).cloned();
        let sig = match &l3 {
            None => String::new(),
            Some(l) => format!("{l:?}{:?}{:?}{}{}{}", c.evpn.advertise, c.evpn.default_originate, c.asn, self.insts[j].conf.asn, if maps { &self.conf.policy_text } else { "" }),
        };
        if self.evpn.sig.insert(i, sig.clone()).unwrap_or_default() == sig {
            return;
        }
        self.evpn_withdraw(j, PID_EXPORT + i as u32);
        self.evpn_withdraw(j, PID_DEFAULT + i as u32);
        let Some(l3) = l3 else { return };
        for (k, f) in UNICAST.into_iter().enumerate() {
            if self.insts[i].conf.evpn.default_originate[k] {
                let any: IpAddr = if k == 0 { Ipv4Addr::UNSPECIFIED.into() } else { Ipv6Addr::UNSPECIFIED.into() };
                let p = Prefix::new(any, 0).unwrap();
                let a = Attrs { origin: 0, weight: 32768, local_pref: self.insts[i].conf.default_local_pref, ..Default::default() };
                let raw = Nlri { rd: l3.rd, esi: NO_ESI, tag: 0, kind: Kind::Prefix { prefix: p, gateway: None, vni: l3.vni } }.encode();
                let a = self.evpn_prefix_attrs(i, j, &l3, a, &raw);
                self.place_copies(j, Family::Evpn, KeyRef::Raw(&evpn_key(&raw)), PID_DEFAULT + i as u32, vec![Copied { attrs: a, from: None }]);
            }
            if self.evpn_exports(i, f) {
                let all: Vec<DestId> = self.insts[i].tabs[f as usize].as_ref().map_or(vec![], |t| t.t.iter().collect());
                self.evpn_export(i, f, &all);
            }
        }
    }

    fn evpn_prefix_attrs(&self, i: usize, j: usize, l: &L3, mut a: Attrs, raw: &[u8]) -> Attrs {
        let (nexthop, m) = l.pip.unwrap_or((l.vtep, l.mac));
        a.nexthop = nexthop;
        a.flags = a.flags & !(attr::F_SELF | attr::F_OWN_SID | attr::F_GRE) | attr::F_NEXTHOP;
        a.label = 0;
        a.scope = j as u16;
        a.set_other(0xc0, attr::PREFIX_SID, None);
        a.edit_extra(|x| {
            x.nlri = Blob::new(raw);
            x.nh_ll = None;
            x.overlay = None;
        });
        let mac = [EVPN, 3, m[0], m[1], m[2], m[3], m[4], m[5]];
        add_communities(&mut a, &[&[ENCAP_VXLAN], &l.export, if m == [0; 6] { &[] } else { std::slice::from_ref(&mac) }]);
        let (from, to) = (self.insts[i].conf.asn, self.insts[j].conf.asn);
        if from != to {
            a.as_path = Blob::new(&aspath::prepend(&a.as_path, from, 1, aspath::SEQ));
        }
        a
    }

    /// Announce routes of a VRF table as prefix routes.
    pub(super) fn evpn_export(&mut self, i: usize, f: Family, dests: &[DestId]) {
        let (Some(j), Some(l)) = (self.evpn.inst, self.evpn.l3.get(&i).cloned()) else { return };
        let k = (f == Family::V6Unicast) as usize;
        let Some(conf) = self.insts[i].conf.evpn.advertise[k].clone() else { return };
        for &d in dests {
            let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
            if !tab.t.used(d) {
                continue;
            }
            let Some(p) = tab.t.key(d).prefix(f) else { continue };
            let best = tab.t.best(d).copied();
            // Without gateways all next hops look the same to others.
            let more = tab.t.paths(d).iter().filter(|p| conf.gateway && p.flags & P_MULTIPATH != 0).copied();
            let paths: Vec<Path> = best.into_iter().chain(more).filter(|p| !(p.peer == LOCAL && p.path_id >= PID_IMPORT_EVPN)).collect();
            let mut list = vec![];
            let base = Nlri { rd: l.rd, esi: NO_ESI, tag: 0, kind: Kind::Prefix { prefix: p, gateway: None, vni: l.vni } }.encode();
            for b in paths {
                let mut a = self.store.get(b.attr).attrs.clone();
                let tab = self.insts[i].tabs[f as usize].as_ref().unwrap();
                if tab.aggs.iter().any(|x| x.suppresses(&p, &a, &self.conf.policies)) {
                    continue;
                }
                a.edit_extra(|x| x.nlri = Blob::new(&base));
                if let Some(m) = &conf.route_map {
                    let mut c = self.copy_ctx(f, p.key().as_ref(), b.peer, &a, self.insts[i].conf.asn);
                    if !self.conf.policies.run(m, &mut a, &mut c) {
                        continue;
                    }
                }
                let gw = scope::bare(a.nexthop);
                if conf.gateway && !gw.is_unspecified() && gw.is_ipv4() == p.addr.is_ipv4() {
                    attr::set_evpn_gateway(&mut a, gw);
                }
                let raw = a.x().nlri.to_vec();
                list.push(Copied { attrs: self.evpn_prefix_attrs(i, j, &l, a, &raw), from: None });
            }
            self.place_copies(j, Family::Evpn, KeyRef::Raw(&evpn_key(&base)), PID_EXPORT + i as u32, list);
        }
    }

    // ---- what others have ------------------------------------------------

    /// Is there a reason not to use a route here at all?
    fn evpn_ours(&self, a: &Attrs) -> bool {
        let soo = self.evpn.inst.and_then(|j| self.insts[j].conf.evpn.soo);
        soo.is_some_and(|s| a.ecomm.chunks_exact(8).any(|c| c == s))
    }

    /// Can the next hop of a route be reached?
    fn evpn_reachable(&self, p: &Path) -> bool {
        p.flags & (P_FILTERED | P_DAMPED) == 0 && self.nhs.list.get(self.store.get(p.attr).nh as usize).is_some_and(|n| n.ok)
    }

    /// Networks that a remote route belongs to.
    fn evpn_vnis(&self, p: &Path) -> Vec<u32> {
        let a = &self.store.get(p.attr).attrs;
        if self.evpn_ours(a) { vec![] } else { find(&self.evpn.rts, a) }
    }

    /// Destinations of the EVPN table were decided: what changes for our
    /// networks and VRFs?
    pub(super) fn evpn_decided(&mut self, j: usize, dests: &[DestId]) {
        for &d in dests {
            let Some(tab) = self.insts[j].tabs[Family::Evpn as usize].as_ref() else { return };
            let KeyRef::Raw(key) = tab.t.key(d) else { continue };
            let mut vnis: Vec<u32> = vec![];
            for p in tab.t.paths(d) {
                let of = match own_vni(p) {
                    Some(v) => vec![v],
                    None if p.peer != LOCAL && p.flags & (P_FILTERED | P_DAMPED) == 0 => self.evpn_vnis(p),
                    None => continue,
                };
                vnis.extend(of);
            }
            vnis.sort_unstable();
            vnis.dedup();
            let hosts: Vec<Host> = match key {
                [2, ..] => {
                    let mac = Host::Mac(key[14..20].try_into().unwrap());
                    [mac].into_iter().chain(ip_of(&key[21..]).map(Host::Ip)).collect()
                }
                [3, ..] => ip_of(&key[14..]).map(Host::Vtep).into_iter().collect(),
                [1 | 4, ..] => {
                    let esi: Esi = key[9..19].try_into().unwrap();
                    let ours = self.evpn.segs.contains_key(&esi);
                    let there = !tab.t.paths(d).is_empty() && (key[0] == 4 && ours || !vnis.is_empty());
                    let s = self.evpn.es.entry(esi).or_default();
                    if if there { s.dests.insert(d) } else { s.dests.remove(&d) } || there {
                        self.evpn.todo_es.insert(esi);
                    }
                    continue;
                }
                _ => continue,
            };
            let e = &mut self.evpn;
            let old = if vnis.is_empty() { e.at.remove(&d) } else { e.at.insert(d, vnis.clone()) }.unwrap_or_default();
            for &v in old.iter().filter(|v| !vnis.contains(v)) {
                for h in &hosts {
                    if let std::collections::hash_map::Entry::Occupied(mut x) = e.index.entry((v, *h)) {
                        x.get_mut().retain(|x| *x != d);
                        if x.get().is_empty() {
                            x.remove();
                        }
                    }
                    e.todo.insert((v, *h));
                }
            }
            for &v in &vnis {
                for h in &hosts {
                    let l = e.index.entry((v, *h)).or_default();
                    if !l.contains(&d) {
                        l.push(d);
                    }
                    e.todo.insert((v, *h));
                }
            }
        }
        self.evpn_eval();
        self.evpn_import(j, dests);
    }

    /// Work on everything that may have changed.
    pub(super) fn evpn_eval(&mut self) {
        let Some(j) = self.evpn.inst else { return };
        for esi in std::mem::take(&mut self.evpn.todo_es) {
            self.evpn_segment(j, esi);
        }
        // Addresses that turn out to be used twice are looked at again.
        while !self.evpn.todo.is_empty() {
            for (v, h) in std::mem::take(&mut self.evpn.todo) {
                match h {
                    Host::Vtep(ip) => self.evpn_vtep(j, v, ip),
                    _ => self.evpn_remote(j, v, h),
                }
            }
        }
    }

    /// The best path among those of several destinations.
    fn evpn_select(&self, j: usize, paths: &[Path]) -> decision::Selection {
        let conf = &self.insts[j].conf;
        let peers = |p: PeerId| self.peers[p as usize].as_ref().map_or(decision::LOCAL_PEER, |p| p.info());
        let nexthop = |_: &Path, e: &crate::store::Entry, _: PeerId| self.nhs.list.get(e.nh as usize).map_or((false, 0), |n| (n.ok, n.metric));
        let local = |e: &Esi| self.evpn.attached(e);
        let mac = |a: &Attrs| rank(a, &local);
        let cx = decision::Ctx {
            conf,
            store: &self.store,
            peers: &peers,
            nexthop: &nexthop,
            origin: &|_| None,
            distance: &|_| 0,
            equal_cluster: false,
            mac: Some(&mac),
        };
        decision::select(&cx, paths, None, (1, 1), &mut vec![])
    }

    /// Paths for a host in a network.
    pub(super) fn evpn_paths(&self, j: usize, vni: u32, h: Host) -> Vec<(DestId, Path)> {
        let mut v = vec![];
        let Some(tab) = self.insts[j].tabs[Family::Evpn as usize].as_ref() else { return v };
        for &d in self.evpn.index.get(&(vni, h)).into_iter().flatten() {
            let KeyRef::Raw(key) = tab.t.key(d) else { continue };
            for p in tab.t.paths(d) {
                match own_vni(p) {
                    // Addresses do not compete with a MAC address alone.
                    Some(o) => {
                        if o == vni && !(matches!(h, Host::Mac(_)) && key.get(20) != Some(&0)) {
                            v.push((d, Path { flags: p.flags & !P_FILTERED, ..*p }));
                        }
                    }
                    None if p.peer != LOCAL && p.flags & (P_FILTERED | P_DAMPED) == 0 && self.evpn_vnis(p).contains(&vni) => v.push((d, *p)),
                    None => {}
                }
            }
        }
        v.sort_by_key(|x| (x.1.peer, x.1.path_id, x.0));
        v
    }

    /// Best path for a host.
    pub(super) fn evpn_best(&self, j: usize, vni: u32, h: Host) -> (Vec<(DestId, Path)>, Option<usize>) {
        let v = self.evpn_paths(j, vni, h);
        let paths: Vec<Path> = v.iter().map(|x| x.1).collect();
        let b = self.evpn_select(j, &paths).best;
        (v, b)
    }

    fn evpn_vtep(&mut self, j: usize, vni: u32, ip: IpAddr) {
        let (v, b) = self.evpn_best(j, vni, Host::Vtep(ip));
        let on = self.evpn.l2.get(&vni).is_some_and(|l| l.flooding && l.vtep != ip)
            && b.is_some_and(|b| {
                let p = &v[b].1;
                // Only copies for each endpoint, no multicast trees.
                p.peer != LOCAL && self.store.get(p.attr).attrs.other(attr::PMSI_TUNNEL).is_none_or(|t| t.get(1) == Some(&6))
            });
        let changed = if on { self.evpn.flood.insert((vni, ip)) } else { self.evpn.flood.remove(&(vni, ip)) };
        if let (Some(r), true) = (&self.rib, changed) {
            let _ = r.set_flood(vni, ip, on);
        }
    }

    fn evpn_remote(&mut self, j: usize, vni: u32, h: Host) {
        let (v, b) = self.evpn_best(j, vni, h);
        let best = b.map(|b| v[b].1);
        let hidden = best.is_some_and(|b| b.peer != LOCAL);
        let on_ours = |p: &Path| {
            let raw = &self.store.get(p.attr).attrs.x().nlri;
            raw.get(10..20).is_some_and(|e| e.try_into().is_ok_and(|e| self.evpn.attached(e)))
        };
        // Hosts on a segment of ours are heard here and there.
        if let Some(p) = best.filter(|p| !on_ours(p)) {
            let known = match h {
                Host::Mac(m) => Some((m, None)),
                Host::Ip(ip) => self.evpn.mac_of.get(&(vni, ip)).map(|m| (*m, Some(ip))),
                Host::Vtep(_) => None,
            };
            let old = known.and_then(|(m, ip)| self.evpn.remote.get(&(vni, m, ip))).map(|r| r.dest);
            match old {
                Some(MacDest::Vtep(a)) if !hidden => self.dup_moved(vni, h, true, Some(a)),
                None if hidden => {
                    let to = self.store.get(p.attr).attrs.nexthop;
                    self.dup_moved(vni, h, false, Some(to));
                }
                _ => {}
            }
        }
        // Our own routes are only announced while no other is better.
        for (d, p) in v.iter().filter(|x| x.1.peer == LOCAL) {
            let Some(Kind::Host { mac, ip, .. }) = Nlri::parse(&self.store.get(p.attr).attrs.x().nlri).map(|n| n.kind) else { continue };
            let what = (vni, What::Host(mac, ip));
            let hide = hidden || self.dup_held(vni, h, Some(mac), true);
            if if hide { self.evpn.lost.insert(what) } else { self.evpn.lost.remove(&what) } {
                let tab = self.insts[j].tabs[Family::Evpn as usize].as_mut().unwrap();
                if let Some(x) = tab.t.paths_mut(*d).iter_mut().find(|x| x.peer == LOCAL && x.path_id == p.path_id) {
                    x.flags = x.flags & !P_FILTERED | if hide { P_FILTERED } else { 0 };
                    tab.touch(*d, false);
                    self.mark();
                }
            }
        }
        // On a segment that we share, our own route is always the best. The RIB still has to
        // know who else has the host: it stays reachable if only the other one hears it.
        let other = || {
            let of = |p: &Path| match Nlri::parse(&self.store.get(p.attr).attrs.x().nlri) {
                Some(Nlri { esi, kind: Kind::Host { mac, .. }, .. }) => Some((esi, mac)),
                _ => None,
            };
            let me = best.filter(|_| !hidden).and_then(|p| of(&p)).filter(|m| self.evpn.attached(&m.0))?;
            let rank = |p: &Path| {
                let a = &self.store.get(p.attr).attrs;
                (mac_flags(a).proxy, std::cmp::Reverse(mobility(a).1))
            };
            v.iter().map(|x| x.1).filter(|p| p.peer != LOCAL && self.evpn_reachable(p) && of(p) == Some(me)).min_by_key(rank)
        };
        let new = best.filter(|_| hidden).or_else(other).and_then(|p| {
            let a = &self.store.get(p.attr).attrs;
            let n = Nlri::parse(&a.x().nlri)?;
            let Kind::Host { mac, .. } = n.kind else { return None };
            let known = self.evpn.attached(&n.esi) || self.evpn.es.get(&n.esi).is_some_and(|s| !s.vteps.is_empty());
            let dest = if n.esi != NO_ESI && known { MacDest::Segment(n.esi) } else { MacDest::Vtep(a.nexthop) };
            Some((mac, n.esi, RemoteMac { dest, flags: mac_flags(a), seq: mobility(a).1 }))
        });
        let ip = if let Host::Ip(ip) = h { Some(ip) } else { None };
        let mac = match h {
            Host::Mac(m) => Some(m),
            _ => new.as_ref().map(|n| n.0),
        };
        if let Some(ip) = ip {
            let old = match mac {
                Some(m) => self.evpn.mac_of.insert((vni, ip), m),
                None => self.evpn.mac_of.remove(&(vni, ip)),
            };
            if old != mac {
                if let Some(old) = old {
                    self.evpn_give(vni, old, Some(ip), None);
                }
            }
            if old.is_some() != mac.is_some() {
                if let Some(d) = self.evpn.gateways.get(&ip) {
                    let d: Vec<DestId> = d.iter().copied().collect();
                    self.evpn_import(j, &d);
                }
            }
        }
        if let Some((_, esi, _)) = new.as_ref().filter(|n| n.1 != NO_ESI) {
            self.evpn.es.entry(*esi).or_default().hosts.insert((vni, h));
        }
        if let Some(m) = mac {
            let held = self.dup_held(vni, h, mac, false);
            self.evpn_give(vni, m, ip, new.map(|n| n.2).filter(|_| !held));
        }
    }

    /// Tell the RIB about a remote host.
    fn evpn_give(&mut self, vni: u32, mac: Mac, ip: Option<IpAddr>, r: Option<RemoteMac>) {
        dbg_log!(debug::EVPN_ROUTE, "evpn: host {} {ip:?} in VNI {vni}: {r:?}", crate::wire::nlri::octets(&mac));
        let k = (vni, mac, ip);
        let old = match r {
            Some(r) => self.evpn.remote.insert(k, r),
            None => self.evpn.remote.remove(&k),
        };
        if let (Some(x), true) = (&self.rib, old != r) {
            let _ = x.set_remote_mac(vni, mac, ip, r);
        }
    }

    /// Tell a new RIB what the old one knew.
    pub(super) fn resend_evpn(&self, r: &dyn RibClient) {
        for (vni, vtep) in &self.evpn.flood {
            let _ = r.set_flood(*vni, *vtep, true);
        }
        for ((vni, mac, ip), x) in &self.evpn.remote {
            let _ = r.set_remote_mac(*vni, *mac, *ip, Some(*x));
        }
        for (esi, s) in &self.evpn.es {
            if !s.vteps.is_empty() {
                let _ = r.set_es_vteps(*esi, s.vteps.clone());
            }
            if let Some(df) = s.df {
                let _ = r.set_es_df(*esi, df);
            }
        }
    }

    /// Who else is attached to a segment, and who forwards into it?
    fn evpn_segment(&mut self, j: usize, esi: Esi) {
        let rx = self.insts[j].conf.evpn.ead_evi_rx;
        let Some(s) = self.evpn.es.get(&esi) else { return };
        let ours = self.evpn.segs.get(&esi);
        let (mut all, mut evi, mut rivals) = (BTreeSet::new(), BTreeSet::new(), vec![]);
        for &d in &s.dests {
            let Some(tab) = self.insts[j].tabs[Family::Evpn as usize].as_ref() else { return };
            for p in tab.t.paths(d).iter().filter(|p| p.peer != LOCAL && self.evpn_reachable(p)) {
                let a = &self.store.get(p.attr).attrs;
                match Nlri::parse(&a.x().nlri).map(|n| (n.tag, n.kind)) {
                    Some((TAG_ES, Kind::Ead { .. })) if !self.evpn_vnis(p).is_empty() => all.insert(a.nexthop),
                    Some((_, Kind::Ead { .. })) if !self.evpn_vnis(p).is_empty() => evi.insert(a.nexthop),
                    Some((_, Kind::Es { ip })) if ours.is_some() => {
                        let c = evpn_community(a, 6).unwrap_or_default();
                        rivals.push((ip, c[2] & 0x1f, u16::from_be_bytes([c[6], c[7]])));
                        true
                    }
                    _ => false,
                };
            }
        }
        rivals.sort_unstable();
        rivals.dedup();
        let vteps: Vec<IpAddr> = all.into_iter().filter(|a| !rx || evi.contains(a)).collect();
        let df = ours.map(|o| {
            let me = self.evpn.own.get(&(0, What::Es(esi))).and_then(|k| ip_of(&k[20..]));
            let late = s.since.is_none_or(|t| t.elapsed() >= DF_DELAY);
            let mine = me.map(|a| (o.df_preference, std::cmp::Reverse(a)));
            // Without a common algorithm nobody can be sure.
            // As an ordinary port, it gets everything.
            o.bypass || o.up && late && mine.is_some_and(|m| rivals.iter().all(|r| r.1 == DF_PREFERENCE && (r.2, std::cmp::Reverse(r.0)) < m))
        });
        let s = self.evpn.es.get_mut(&esi).unwrap();
        s.rivals = rivals;
        let df_changed = s.df != df && df.is_some();
        s.df = df;
        let changed = s.vteps != vteps;
        s.vteps = vteps.clone();
        let unused = s.dests.is_empty() && s.vteps.is_empty() && ours.is_none();
        let hosts: Vec<_> = s.hosts.iter().copied().collect();
        if let Some(r) = &self.rib {
            if changed {
                let _ = r.set_es_vteps(esi, vteps);
            }
            if df_changed {
                let _ = r.set_es_df(esi, df == Some(true));
            }
        }
        if changed {
            // Hosts may be reached through the segment now, or no longer.
            self.evpn_touch_hosts(esi);
        }
        self.evpn.todo.extend(hosts);
        if unused {
            self.evpn.es.remove(&esi);
        }
    }

    /// The routers for hosts on a segment changed: install their routes again.
    fn evpn_touch_hosts(&mut self, esi: Esi) {
        for (v, h) in self.evpn.es.get(&esi).into_iter().flat_map(|s| &s.hosts) {
            let Host::Ip(ip) = h else { continue };
            let p = Prefix::new(*ip, if ip.is_ipv4() { 32 } else { 128 }).unwrap();
            let Some(i) = self.evpn.l2.get(v).and_then(|l| l.tenant) else { continue };
            let Some(tab) = self.insts[i].tabs[UNICAST[ip.is_ipv6() as usize] as usize].as_mut() else { continue };
            if let Some(d) = tab.t.find_prefix(&p) {
                tab.touch(d, true);
                self.dirty_since.get_or_insert_with(Instant::now);
            }
        }
    }

    /// Copy routes for hosts and prefixes to the VRFs that import them.
    fn evpn_import(&mut self, j: usize, dests: &[DestId]) {
        for &d in dests {
            let Some(tab) = self.insts[j].tabs[Family::Evpn as usize].as_ref() else { return };
            let KeyRef::Raw(key) = tab.t.key(d) else { continue };
            let p = match key {
                [2, ..] => ip_of(&key[21..]).and_then(|a| Prefix::new(a, if a.is_ipv4() { 32 } else { 128 })),
                [5, ..] => ip_of(&key[14..]).and_then(|a| Prefix::new(a, key[13])),
                _ => None,
            };
            let Some(p) = p.filter(|_| d >> NTH == 0) else { continue };
            let mut lists: BTreeMap<usize, Vec<Copied>> = self.evpn.at_vrf.get(&d).into_iter().flatten().map(|i| (*i, vec![])).collect();
            let mut macs = vec![];
            for b in Self::candidates(tab, d, |b| b.peer == LOCAL) {
                let a = &self.store.get(b.attr).attrs;
                if self.evpn_ours(a) {
                    continue;
                }
                for x in find(&self.evpn.vrf_rts, a) {
                    if let Some(c) = self.evpn_vrf_attrs(j, x, a) {
                        if let Some(o) = &c.x().overlay {
                            macs.push(((x, c.nexthop), o.router_mac, o.esi));
                        }
                        lists.entry(x).or_default().push(Copied { attrs: c, from: Some((b.attr, b.peer)) });
                    }
                    let n = Nlri::parse(&a.x().nlri);
                    if let Some(Nlri { kind: Kind::Prefix { gateway: Some(g), .. }, .. }) = n {
                        self.evpn.gateways.entry(g).or_default().insert(d);
                    }
                }
            }
            for (k, m, esi) in macs {
                if self.evpn.rmacs.insert(k, m) != Some(m) && esi != NO_ESI {
                    self.evpn_touch_hosts(esi);
                }
            }
            let now: Vec<usize> = lists.iter().filter(|x| !x.1.is_empty()).map(|x| *x.0).collect();
            if now.is_empty() {
                self.evpn.at_vrf.remove(&d);
            } else {
                self.evpn.at_vrf.insert(d, now);
            }
            let f = UNICAST[p.addr.is_ipv6() as usize];
            for (x, list) in lists {
                self.place_copies(x, f, p.key().as_ref(), PID_IMPORT_EVPN + d, list);
            }
        }
    }

    fn evpn_vrf_attrs(&self, j: usize, x: usize, a: &Attrs) -> Option<Attrs> {
        let n = Nlri::parse(&a.x().nlri)?;
        n.prefix()?;
        let mac = router_mac(a);
        if mac.is_some() && self.evpn.l3.values().any(|l| Some(l.mac) == mac && l.pip.is_none_or(|p| p.0 == a.nexthop || l.vtep == a.nexthop) || l.pip.is_some_and(|p| Some(p.1) == mac)) {
            return None;
        }
        let me = &self.insts[x].conf;
        if aspath::count(&a.as_path, me.asn) > 0 && me.asn != self.insts[j].conf.asn {
            return None;
        }
        let (vni, gateway) = match n.kind {
            Kind::Host { l3, .. } if !self.evpn.segs.contains_key(&n.esi) => (l3, None),
            Kind::Prefix { gateway, vni, .. } => (vni, gateway),
            _ => return None,
        };
        let mut o = a.clone();
        let rest: Vec<u8> = a.ecomm.chunks_exact(8).filter(|c| !(c[0] <= 2 && c[1] == 2 || c[..2] == [3, 0x0c] || c[0] == EVPN)).flatten().copied().collect();
        o.ecomm = Blob::new(&rest);
        o.weight = 0;
        o.label = 0;
        o.edit_extra(|e| {
            e.nlri = Blob::EMPTY;
            e.other.retain(|t| t.1 != attr::PMSI_TUNNEL);
            e.nh_ll = None;
        });
        match gateway {
            Some(g) => {
                if self.insts[j].conf.evpn.resolve_overlay && !self.evpn_has(x, g) {
                    return None;
                }
                o.nexthop = g;
                o.scope = x as u16;
            }
            None => {
                o.flags |= attr::F_SELF;
                let router_mac = mac.unwrap_or_default();
                o.edit_extra(|e| e.overlay = Some(attr::Overlay { vni, router_mac, esi: n.esi }));
            }
        }
        Some(o)
    }

    /// Is this the address of a remote host in a network of a VRF?
    fn evpn_has(&self, x: usize, ip: IpAddr) -> bool {
        self.evpn.l2.iter().any(|(v, l)| l.tenant == Some(x) && self.evpn.mac_of.contains_key(&(*v, ip)))
    }

    /// Next hops of a route through the overlay: all routers on the segment of
    /// a host, or just the one.
    pub(super) fn overlay_hops(&self, i: usize, via: IpAddr, o: &attr::Overlay) -> Vec<NextHop> {
        let hop = |a: IpAddr, router_mac: Mac| {
            let mut n = NextHop::gateway(scope::bare(a));
            n.encap = rib_api::Encap::Vxlan { vni: o.vni, router_mac };
            n
        };
        let on = self.evpn.inst.is_some_and(|j| self.insts[j].conf.evpn.es_l3nhg);
        if let Some(s) = self.evpn.es.get(&o.esi).filter(|_| on && o.esi != NO_ESI) {
            let v: Vec<NextHop> = s.vteps.iter().filter_map(|a| Some(hop(*a, *self.evpn.rmacs.get(&(i, *a))?))).collect();
            if !v.is_empty() {
                return v;
            }
        }
        vec![hop(via, o.router_mac)]
    }

    pub(super) fn evpn_tick(&mut self) {
        self.dup_tick();
        let e = &mut self.evpn;
        let late = e.es.iter_mut().filter_map(|(x, s)| s.since.take_if(|t| t.elapsed() >= DF_DELAY).map(|_| *x));
        e.todo_es.extend(late);
        if !e.todo_es.is_empty() {
            self.evpn_eval();
        }
    }
}
