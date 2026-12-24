//! The link state database as others want it: for SR policies, BGP-LS and
//! `show isis mpls-te database`.

use crate::conf::L12;
use crate::engine::{Engine, Out, T};
use crate::sr::{Block, Caps, MSD_SRV6};
use crate::srv6::locators;
use crate::tlv::*;
use igp::wire::{be16, be32, Rd};
use rib_api::Prefix;
use std::collections::btree_map::Entry;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use ted_api::*;

/// Changes come in groups.
const WAIT: igp::timer::Ms = 200;

fn id(n: &[u8]) -> ted_api::NodeId {
    ted_api::NodeId::Isis { system: sys(n), circuit: n[6] }
}

fn v6(v: &[u8]) -> Option<Ipv6Addr> {
    Some(<[u8; 16]>::try_from(v.get(..16)?).ok()?.into())
}

fn range(b: &Block) -> LabelRange {
    LabelRange { start: b.base, size: b.size }
}

/// Label or index, by the length.
fn sid(v: &[u8]) -> Option<Sid> {
    match v.len() {
        3 => Some(Sid::Label(Rd(v).u24()? & 0xf_ffff)),
        4 => Some(Sid::Index(be32(v, 0))),
        _ => None,
    }
}

fn link(from: &[u8], r: &IsReach) -> (LinkKey, Link) {
    let mut k = LinkKey { from: id(from), to: id(&r.node), local_id: 0, remote_id: 0, local: None, remote: None };
    let mut l = Link { metric: r.metric, topologies: if r.mt == MT_STD { vec![] } else { vec![r.mt] }, ..Default::default() };
    let mut asn = None;
    for (t, v) in Tlvs(r.subs) {
        let n = || (v.len() == 4).then(|| be32(v, 0));
        let low = || n().map(|n| n & 0xff_ffff);
        let bw = || n().map(Bandwidth);
        match t {
            3 => l.admin_group = n(),
            4 if v.len() == 8 => (k.local_id, k.remote_id) = (be32(v, 0), be32(v, 4)),
            6 => l.local.extend(n().map(|a| IpAddr::V4(a.into()))),
            8 => l.remote.extend(n().map(|a| IpAddr::V4(a.into()))),
            9 => l.max_bandwidth = bw(),
            10 => l.reservable = bw(),
            11 if v.len() == 32 => l.unreserved = Some(Unreserved(std::array::from_fn(|i| Bandwidth(be32(v, i * 4))))),
            12 => l.local.extend(v6(v).map(IpAddr::V6)),
            13 => l.remote.extend(v6(v).map(IpAddr::V6)),
            14 => l.ext_admin_group = v.chunks_exact(4).map(|c| be32(c, 0)).collect(),
            15 => l.msd = v.chunks_exact(2).map(|c| (c[0], c[1])).collect(),
            18 => l.te_metric = Rd(v).u24(),
            24 => asn = n(),
            25 => l.remote_as = asn.zip(n().map(Ipv4Addr::from)),
            31 | 32 => l.adj_sids.extend(adj_sid(t == 32, v)),
            33 => l.delay = low().map(|average| Delay { average, range: l.delay.and_then(|d| d.range) }),
            34 if v.len() == 8 => l.delay.get_or_insert_default().range = Some((be32(v, 0) & 0xff_ffff, be32(v, 4) & 0xff_ffff)),
            35 => l.delay_variation = low(),
            36 => l.loss = low(),
            37 => l.residual = bw(),
            38 => l.available = bw(),
            39 => l.used = bw(),
            43 | 44 => l.end_x.extend(end_x(t == 44, v)),
            _ => {}
        }
    }
    // IPv4 comes first.
    l.local.sort();
    l.remote.sort();
    (k.local, k.remote) = (l.local.first().copied(), l.remote.first().copied());
    (k, l)
}

/// On a LAN the neighbour is named.
fn to(lan: bool, r: &mut Rd) -> Option<Option<ted_api::NodeId>> {
    Some(if lan { Some(ted_api::NodeId::Isis { system: r.arr()?, circuit: 0 }) } else { None })
}

fn adj_sid(lan: bool, v: &[u8]) -> Option<AdjSid> {
    let mut r = Rd(v);
    let (f, weight) = (r.u8()?, r.u8()?);
    let to = to(lan, &mut r)?;
    let Sid::Label(label) = sid(r.0)? else { return None };
    Some(AdjSid { label, weight, v6: f & 0x80 != 0, backup: f & 0x40 != 0, set: f & 8 != 0, persistent: f & 4 != 0, to })
}

/// Among what is said of a segment.
fn structure(subs: &[u8]) -> Option<Structure> {
    match Tlvs(subs).of(1).next()? {
        &[block, node, function, argument] => Some(Structure { block, node, function, argument }),
        _ => None,
    }
}

/// Segments of a locator for the router itself.
fn ends(subs: &[u8]) -> Vec<End> {
    let one = |v| {
        let mut r = Rd(v);
        r.u8()?;
        let behavior = r.u16()?;
        let sid = r.arr::<16>()?.into();
        let n = r.u8()?;
        Some(End { sid, behavior, structure: structure(r.take(n as usize)?) })
    };
    Tlvs(subs).of(5).filter_map(one).collect()
}

fn end_x(lan: bool, v: &[u8]) -> Option<EndX> {
    let mut r = Rd(v);
    let to = to(lan, &mut r)?;
    let (f, algorithm, weight) = (r.u8()?, r.u8()?, r.u8()?);
    let behavior = r.u16()?;
    let sid = r.arr::<16>()?.into();
    let structure = r.u8().and_then(|n| structure(r.take(n as usize)?));
    Some(EndX { sid, behavior, algorithm, weight, backup: f & 0x80 != 0, set: f & 0x40 != 0, persistent: f & 0x20 != 0, to, structure })
}

/// With the bits for overload and a way out in front.
fn topologies<'a>(v: impl Iterator<Item = &'a [u8]>) -> Vec<u16> {
    v.flat_map(|v| v.chunks_exact(2)).map(|c| be16(c, 0) & 0xfff).collect()
}

fn reach(r: &IpReach) -> Reach {
    let mut x = Reach { metric: r.metric, external: r.external, inter_area: r.down, topology: r.mt, ..Default::default() };
    for (t, v) in Tlvs(r.subs) {
        match t {
            1 if v.len() >= 4 => x.tag = Some(be32(v, 0)),
            3 if v.len() > 2 => {
                let f = v[0];
                x.node |= f & 0x40 != 0;
                x.sids.extend(sid(&v[2..]).map(|sid| PrefixSid { algorithm: v[1], sid, no_php: f & 0x20 != 0, explicit_null: f & 0x10 != 0, readvertised: f & 0x80 != 0 }));
            }
            // RFC 7794
            4 if !v.is_empty() => {
                x.external |= v[0] & 0x80 != 0;
                x.inter_area |= v[0] & 0x40 != 0;
                x.node |= v[0] & 0x20 != 0;
            }
            _ => {}
        }
    }
    x
}

impl Engine {
    /// Whether others may have it. OpenFabric has no command for this: whoever asks gets it.
    fn ted_on(&self, l: u8) -> bool {
        self.running() && self.conf.is_type & l != 0 && (self.conf.fabric || self.conf.te && self.conf.te_export || self.conf.te_give)
    }

    /// Somebody wants the database, or nobody any more.
    pub fn set_ted_wanted(&mut self, on: bool) {
        self.ted_wanted = on;
        self.ted_soon(L12);
    }

    pub(crate) fn ted_soon(&mut self, levels: u8) {
        for l in [1, 2].into_iter().filter(|l| self.ted_wanted && levels & l != 0) {
            self.timers.set_min(T::Ted(l), self.now + WAIT);
        }
    }

    pub(crate) fn give_ted(&mut self, l: u8) {
        if self.ted_wanted {
            let t = self.ted_on(l).then(|| self.topology(l));
            self.out.push(Out::Ted(l, t));
        }
    }

    /// All that is known at a level.
    pub fn topology(&self, l: u8) -> Topology {
        let mut t = Topology::default();
        for f in self.alive(l) {
            let me = id(&f.id);
            let all = || f.list.iter().flat_map(|v| v.tlvs());
            let of = |t: u8| all().filter(move |x| x.0 == t).map(|x| x.1);
            let c = Caps::parse(of(T_CAP));
            let mut n = Node {
                local: f.id == node(&self.conf.sys, 0),
                name: of(T_HOST).next().map(|n| String::from_utf8_lossy(n).into_owned()),
                router_v4: of(T_TE_ID).find(|v| v.len() == 4).map(|v| be32(v, 0).into()),
                router_v6: of(T_TE_ID6).find_map(v6),
                overload: f.list[0].flags() & 4 != 0,
                attached: f.list[0].flags() & 0x78 != 0,
                areas: of(T_AREA).filter_map(areas).flatten().collect(),
                srgb: c.srgb.iter().map(range).collect(),
                srlb: c.srlb.iter().map(range).collect(),
                algorithms: c.algos.iter().copied().collect(),
                topologies: topologies(of(T_MT)),
                srv6: c.srv6_flags,
                ..Default::default()
            };
            n.msd.extend((c.msd != 0).then_some((1, c.msd)));
            n.msd.extend(MSD_SRV6.into_iter().zip(c.srv6).filter(|m| m.1 != 0));
            t.nodes.insert(me, n);
            for (kind, v) in all() {
                // Metrics of old TLVs are small, and there is nothing but them.
                let _ = is_reach(kind, v, |r| {
                    let (k, mut x) = link(&f.id, &r);
                    match t.links.entry(k) {
                        Entry::Vacant(e) => drop(e.insert(x)),
                        // The other topology.
                        Entry::Occupied(mut e) => {
                            let o = e.get_mut();
                            // The standard one has to be named now.
                            for t in [&mut o.topologies, &mut x.topologies] {
                                if t.is_empty() {
                                    t.push(MT_STD);
                                }
                            }
                            let new: Vec<u16> = x.topologies.into_iter().filter(|t| !o.topologies.contains(t)).collect();
                            o.topologies.extend(new);
                            let new: Vec<EndX> = x.end_x.into_iter().filter(|s| !o.end_x.contains(s)).collect();
                            o.end_x.extend(new);
                            let new: Vec<AdjSid> = x.adj_sids.into_iter().filter(|s| !o.adj_sids.contains(s)).collect();
                            o.adj_sids.extend(new);
                        }
                    }
                });
                let _ = ip_reach(kind, v, |r| {
                    let e = t.prefixes.entry(PrefixKey { node: me, prefix: r.prefix });
                    let x = reach(&r);
                    match e {
                        Entry::Occupied(o) if o.get().metric <= x.metric => {}
                        Entry::Occupied(mut o) => drop(o.insert(x)),
                        Entry::Vacant(v) => drop(v.insert(x)),
                    }
                });
            }
            inter_as(all(), |a| {
                let (mut k, mut x) = link(&f.id, &IsReach { mt: MT_STD, node: f.id, metric: a.metric, subs: a.subs, narrow: false });
                // The router over there has no place in our area; it is known by its address.
                if let Some((_, peer)) = x.remote_as.filter(|_| !a.down) {
                    k.to = ted_api::NodeId::Ospf { router: peer, network: None };
                    x.topologies = vec![];
                    t.links.insert(k, x);
                }
            });
            for v in of(T_SRV6).filter(|v| v.len() > 2 && matches!(be16(v, 0) & 0xfff, MT_STD | MT_V6)) {
                let _ = locators(v, |mt, prefix: Prefix, metric, down, subs| {
                    let r = t.prefixes.entry(PrefixKey { node: me, prefix }).or_insert(Reach { metric, inter_area: down, topology: mt, ..Default::default() });
                    r.locator = Some(Locator { algorithm: 0, metric, ends: ends(subs) });
                });
            }
        }
        t
    }
}
