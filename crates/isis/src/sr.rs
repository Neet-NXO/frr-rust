//! Segment routing with MPLS (RFC 8667), flexible algorithms (RFC 9350) and the
//! link attributes they need (RFC 5305, 7810, 8919).

use crate::conf::{FlexAlgoConf, MetricType, Sid, L1, L2};
use crate::engine::*;
use crate::spf::{best_of, Nh, Route, Tree};
use crate::tlv::*;
use igp::te;
use igp::wire::{be32, Rd, Wr};
use rib_api::*;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

/// Flags of a prefix segment.
pub const P_READVERTISED: u8 = 0x80;
pub const P_NODE: u8 = 0x40;
pub const P_NO_PHP: u8 = 0x20;
pub const P_EXPLICIT_NULL: u8 = 0x10;
pub const P_VALUE: u8 = 0x08;
pub const P_LOCAL: u8 = 0x04;

/// Flags of an adjacency segment.
const A_V6: u8 = 0x80;
const A_BACKUP: u8 = 0x40;
const A_LABEL: u8 = 0x20 | 0x10;

/// Applications that link attributes are for: flexible algorithms.
const APP_FLEX: u8 = 0x10;

/// Types of the limits in [`Caps::srv6`].
pub(crate) const MSD_SRV6: [u8; 4] = [41, 42, 44, 45];
/// Longest list of sub-TLVs that fits together with its neighbour or prefix.
const MAX_SUBS: usize = 240;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PrefixSid {
    pub flags: u8,
    pub algo: u8,
    pub value: u32,
}

/// A range of labels.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Block {
    pub flags: u8,
    pub base: u32,
    pub size: u32,
}

/// Definition of a flexible algorithm.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Fad {
    pub algo: u8,
    pub metric: u8,
    pub calc: u8,
    pub priority: u8,
    pub flags: u8,
    pub exclude_any: Vec<u32>,
    pub include_any: Vec<u32>,
    pub include_all: Vec<u32>,
    pub exclude_srlg: bool,
    pub unknown: bool,
}

impl Fad {
    pub fn supported(&self) -> bool {
        self.calc == 0 && self.metric == 0 && self.flags == 0 && !self.exclude_srlg && !self.unknown
    }

    fn parse(v: &[u8]) -> Option<Fad> {
        let mut r = Rd(v);
        let mut f = Fad { algo: r.u8()?, metric: r.u8()?, calc: r.u8()?, priority: r.u8()?, ..Default::default() };
        for (t, v) in Tlvs(r.0) {
            let words = || v.chunks_exact(4).map(|c| be32(c, 0)).collect();
            match t {
                1 => f.exclude_any = words(),
                2 => f.include_any = words(),
                3 => f.include_all = words(),
                4 => f.flags = v.first().copied().unwrap_or(0),
                5 => f.exclude_srlg = true,
                _ => f.unknown = true,
            }
        }
        Some(f)
    }

    fn put(&self, b: &mut Vec<u8>) {
        let mut v = vec![self.algo, self.metric, self.calc, self.priority];
        for (t, g) in [(1, &self.exclude_any), (2, &self.include_any), (3, &self.include_all)] {
            if !g.is_empty() {
                put_tlv(&mut v, t, &be(g));
            }
        }
        if self.flags != 0 {
            put_tlv(&mut v, 4, &[self.flags]);
        }
        put_tlv(b, 26, &v);
    }

    /// May the algorithm use a link with these colours?
    fn allows(&self, c: &[u32]) -> bool {
        !te::match_any(&self.exclude_any, c)
            && (self.include_any.iter().all(|w| *w == 0) || te::match_any(&self.include_any, c))
            && te::match_all(&self.include_all, c)
    }
}

fn be(words: &[u32]) -> Vec<u8> {
    words.iter().flat_map(|w| w.to_be_bytes()).collect()
}

/// What a router says it can do.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Caps {
    pub router: Ipv4Addr,
    pub srgb: Option<Block>,
    pub srlb: Option<Block>,
    pub algos: BTreeSet<u8>,
    pub msd: u8,
    /// Limits for SRv6: segments left, removed, added, and at decapsulation.
    pub srv6: [u8; 4],
    /// Its flags for SRv6, if it can do that.
    pub srv6_flags: Option<u16>,
    pub fads: Vec<Fad>,
}

impl Default for Caps {
    fn default() -> Caps {
        Caps { router: Ipv4Addr::UNSPECIFIED, srgb: None, srlb: None, algos: BTreeSet::new(), msd: 0, srv6: [0; 4], srv6_flags: None, fads: vec![] }
    }
}

fn block(v: &[u8]) -> Option<Block> {
    let mut r = Rd(v);
    let (flags, size) = (r.u8()?, r.u24()?);
    let _ = r.u8()?;
    let base = match r.u8()? {
        3 => r.u24()?,
        4 => r.u32()?,
        _ => return None,
    };
    (size > 0 && base >= 16 && base as u64 + size as u64 <= 1 << 20).then_some(Block { flags, base, size })
}

impl Caps {
    pub fn parse<'a>(tlvs: impl Iterator<Item = &'a [u8]>) -> Caps {
        let mut c = Caps::default();
        for v in tlvs.filter(|v| v.len() >= 5) {
            if c.router.is_unspecified() {
                c.router = be32(v, 0).into();
            }
            for (t, v) in Tlvs(&v[5..]) {
                match t {
                    2 if c.srgb.is_none() => c.srgb = block(v),
                    22 if c.srlb.is_none() => c.srlb = block(v),
                    19 => c.algos.extend(v),
                    23 => {
                        for x in v.chunks_exact(2) {
                            match x[0] {
                                1 => c.msd = x[1],
                                t => {
                                    if let Some(i) = MSD_SRV6.iter().position(|k| *k == t) {
                                        c.srv6[i] = x[1];
                                    }
                                }
                            }
                        }
                    }
                    25 if v.len() >= 2 => c.srv6_flags = Some(u16::from_be_bytes([v[0], v[1]])),
                    26 => c.fads.extend(Fad::parse(v)),
                    _ => {}
                }
            }
        }
        c
    }
}

/// The segment for an algorithm among a prefix's sub-TLVs.
pub fn prefix_sid(subs: &[u8], algo: u8) -> Option<PrefixSid> {
    Tlvs(subs).of(3).find_map(|v| {
        let (flags, a) = (*v.first()?, *v.get(1)?);
        let value = match v.len() {
            5 => Rd(&v[2..]).u24()? & 0xf_ffff,
            6 => be32(v, 2),
            _ => return None,
        };
        (a == algo).then_some(PrefixSid { flags, algo, value })
    })
}

/// The colours of a link, for flexible algorithms.
fn colors(subs: &[u8]) -> Vec<u32> {
    let of = |t: Tlvs| {
        let admin = t.of(3).find(|v| v.len() == 4).map(|v| be32(v, 0));
        te::merge(admin, t.of(14).next().into_iter().flat_map(|v| v.chunks_exact(4)).map(|c| be32(c, 0)))
    };
    for v in Tlvs(subs).of(16).filter(|v| v.len() >= 2) {
        let (std, own) = ((v[0] & 0x7f) as usize, (v[1] & 0x7f) as usize);
        let Some(rest) = v.get(2 + std + own..) else { continue };
        if std > 0 && v[2] & APP_FLEX != 0 {
            return of(Tlvs(if v[0] & 0x80 != 0 { subs } else { rest }));
        }
    }
    vec![]
}

/// Segment routing on this router.
#[derive(Clone, Debug, Default)]
pub struct Sr {
    pub blocks: igp::sr::Blocks,
    /// Handling of labels in the RIB.
    pub labels: BTreeMap<u32, LabelAction>,
    /// Neighbours or their addresses may have changed.
    pub check: bool,
}

/// Which of an adjacency's segments: IPv4, IPv6, and the same with a backup.
pub const SLOTS: [(bool, bool); 4] = [(false, false), (true, false), (false, true), (true, true)];

impl Engine {
    pub fn sr_on(&self) -> bool {
        self.conf.sr.on && self.running() && self.sr.blocks.ready()
    }

    /// Ask for the labels that the configuration names, and give back others.
    pub(crate) fn sr_configure(&mut self) {
        let c = &self.conf.sr;
        let want: &[_] = if c.on && self.running() { &[c.srgb, c.srlb] } else { &[] };
        let Some((old, new)) = self.sr.blocks.set(want) else { return };
        self.out.extend(old.iter().map(|r| Out::Release(r.0, r.1)));
        self.out.extend(new.iter().map(|r| Out::Reserve(r.0, r.1)));
        self.sr.check = true;
        self.rib_dirty = true;
    }

    /// The RIB's answer; without a size it refuses.
    pub fn sr_reserved(&mut self, start: u32, size: u32) {
        if let Some(Err((a, b))) = self.sr.blocks.answer(start, size) {
            module_api::error!("ISIS {}: labels {a} to {b} are in use, no segment routing", self.conf.tag);
        } else if self.sr_on() {
            self.changed(L1 | L2);
            self.each_level().collect::<Vec<_>>().into_iter().for_each(|l| self.spf_soon(l));
            self.rib_dirty = true;
        }
    }

    /// Give the adjacencies their labels, and take them from those that are gone.
    pub(crate) fn sync_adj_sids(&mut self) {
        let on = self.sr_on();
        let mut want = vec![];
        let mut used = BTreeSet::new();
        for (i, c) in &self.circuits {
            for (k, a) in &c.adjs {
                for (s, (v6, backup)) in SLOTS.into_iter().enumerate() {
                    let ok = on && a.up() && c.active() && self.sid_wanted(c, a, v6, backup);
                    if ok {
                        used.extend(a.sids[s]);
                    }
                    if ok != a.sids[s].is_some() {
                        want.push((*i, *k, s, ok));
                    }
                }
            }
        }
        if want.is_empty() {
            return;
        }
        let (first, last) = self.conf.sr.srlb;
        let mut free = (first..=last).filter(|l| !used.contains(l));
        for (i, k, s, ok) in want {
            let Some(a) = self.circuits.get_mut(&i).and_then(|c| c.adjs.get_mut(&k)) else { continue };
            a.sids[s] = if ok { free.next() } else { None };
        }
        self.changed(L1 | L2);
        self.rib_dirty = true;
    }

    fn sid_wanted(&self, c: &Circuit, a: &Adj, v6: bool, backup: bool) -> bool {
        let known = match self.next_hop(c, a, v6) {
            Some(gw @ IpAddr::V4(_)) => c.addrs4.iter().any(|o| Prefix::new(o.addr, o.len).contains(gw)),
            gw => gw.is_some(),
        };
        known && (!backup || !self.adjacency_backup(c, a, v6).is_empty())
    }

    /// The configured segments of a prefix.
    pub fn prefix_subs(&self, p: &Prefix, external: bool) -> Vec<u8> {
        let mut b = vec![];
        if !self.sr_on() {
            return b;
        }
        for ((_, algo), s) in self.conf.sr.sids.range((*p, 0)..=(*p, 255)) {
            if *algo != 0 && !self.takes_part(*algo) {
                continue;
            }
            let v = self.own_sid(p, *algo, s, external);
            let mut x = vec![v.flags, v.algo];
            if s.absolute { x.p24(v.value) } else { x.p32(v.value) }
            put_tlv(&mut b, 3, &x);
        }
        b
    }

    fn own_sid(&self, p: &Prefix, algo: u8, s: &Sid, external: bool) -> PrefixSid {
        let node = !s.not_node && self.links.values().filter(|l| l.loopback).flat_map(|l| &l.addrs).any(|a| Prefix::host(a.addr) == *p && a.len == p.len());
        let flags = [(external, P_READVERTISED), (node, P_NODE), (s.no_php, P_NO_PHP), (s.explicit_null, P_EXPLICIT_NULL), (s.absolute, P_VALUE | P_LOCAL)];
        PrefixSid { flags: flags.iter().filter(|f| f.0).map(|f| f.1).sum(), algo, value: s.value }
    }

    /// Contents of the router capability TLVs, without the router id and its flags.
    pub fn capability_subs(&self) -> Vec<Vec<u8>> {
        let mut b = vec![];
        let range = |b: &mut Vec<u8>, t: u8, flags: u8, (first, last): (u32, u32)| {
            let mut v = vec![flags];
            v.p24(last - first + 1);
            v.put(&[1, 3]);
            v.p24(first);
            put_tlv(b, t, &v);
        };
        let c = &self.conf;
        let algos: Vec<u8> = [0].into_iter().chain(c.flex.keys().copied().filter(|a| self.takes_part(*a))).collect();
        if self.sr_on() {
            range(&mut b, 2, 0xc0, c.sr.srgb);
            put_tlv(&mut b, 19, &algos);
            range(&mut b, 22, 0, c.sr.srlb);
            if let Some(m) = c.sr.msd {
                put_tlv(&mut b, 23, &[1, m]);
            }
        }
        let mut all = vec![];
        for (a, f) in c.flex.iter().filter(|f| f.1.advertise) {
            let mut one = vec![];
            self.definition(*a, f).put(&mut one);
            if b.len() + one.len() > 250 {
                all.push(std::mem::take(&mut b));
            }
            b.extend(one);
        }
        if let Some(s) = &c.srv6 {
            let mut one = vec![];
            put_tlv(&mut one, 25, &[0, 0]);
            if !self.sr_on() {
                put_tlv(&mut one, 19, &[0]);
            }
            let msd: Vec<u8> = MSD_SRV6.into_iter().zip([s.segs_left, s.end_pop, s.h_encaps, s.end_d]).filter(|m| m.1 != 0).flat_map(|m| [m.0, m.1]).collect();
            if !msd.is_empty() {
                put_tlv(&mut one, 23, &msd);
            }
            if b.len() + one.len() > 250 {
                all.push(std::mem::take(&mut b));
            }
            b.extend(one);
        }
        all.push(b);
        all
    }

    // ---- flexible algorithms ----

    /// Our own definition.
    pub fn definition(&self, algo: u8, f: &FlexAlgoConf) -> Fad {
        let g = |n: &BTreeSet<String>| te::named(n, &self.conf.affinity);
        Fad {
            algo,
            metric: match f.metric {
                MetricType::Igp => 0,
                MetricType::Delay => 1,
                MetricType::Te => 2,
            },
            priority: f.priority,
            flags: if f.prefix_metric { 0x80 } else { 0 },
            exclude_any: g(&f.exclude_any),
            include_any: g(&f.include_any),
            include_all: g(&f.include_all),
            ..Default::default()
        }
    }

    /// Whose definition everybody uses: that of the highest priority, then of the
    /// highest system id.
    pub(crate) fn elect_fads(&self, caps: &BTreeMap<SysId, Caps>) -> BTreeMap<u8, (SysId, Fad)> {
        let mut out = BTreeMap::new();
        for (a, f) in self.conf.flex.iter().filter(|f| f.1.mpls) {
            let theirs = caps.iter().filter(|c| *c.0 != self.conf.sys).flat_map(|(s, c)| c.fads.iter().filter(|x| x.algo == *a).map(|x| (*s, x.clone())));
            let ours = f.advertise.then(|| (self.conf.sys, self.definition(*a, f)));
            if let Some(best) = theirs.chain(ours).max_by_key(|(s, f)| (f.priority, *s)) {
                out.insert(*a, best);
            }
        }
        out
    }

    /// Do we take part in the algorithm?
    pub fn takes_part(&self, algo: u8) -> bool {
        self.levels.iter().any(|l| l.fads.get(&algo).is_some_and(|f| f.1.supported()))
    }

    /// May the tree use the link that has these sub-TLVs?
    pub(crate) fn link_ok(fad: Option<&Fad>, subs: &[u8]) -> bool {
        fad.is_none_or(|f| f.allows(&colors(subs)))
    }

    // ---- links ----

    pub fn link_attrs(&self, c: &Circuit) -> Option<te::LinkAttrs> {
        let speed = self.links.get(&c.ifindex).and_then(|l| l.speed);
        Some(c.conf.link.as_ref()?.resolve(speed, &self.conf.affinity))
    }

    /// Attributes and segments of a circuit, or of one neighbour on a point-to-point one.
    pub fn link_subs(&self, c: &Circuit, l: u8, only: Option<&Adj>) -> Vec<u8> {
        let mut b = vec![];
        let mut put = |t: u8, v: &[u8]| {
            // Whatever is too much stays out: the entry has to fit in one TLV.
            if b.len() + 2 + v.len() <= MAX_SUBS {
                put_tlv(&mut b, t, v);
            }
        };
        let attrs = self.link_attrs(c);
        let zero = self.conf.zero_groups;
        let groups = |a: &te::LinkAttrs| {
            let none = zero && a.admin_group.is_none() && a.ext_group.is_empty();
            (a.admin_group.or(none.then_some(0)), if none { vec![0] } else { a.ext_group.clone() })
        };
        let adjs: Vec<&Adj> = c.ups(l).filter(|a| only.is_none_or(|o| o.sys == a.sys)).collect();
        if self.conf.te || self.conf.srv6.is_some() {
            if let Some(a) = &attrs {
                let (admin, ext) = groups(a);
                admin.iter().for_each(|g| put(3, &g.to_be_bytes()));
                if !ext.is_empty() {
                    put(14, &be(&ext));
                }
                if let Some(IpAddr::V4(x)) = c.addrs4.first().map(|a| a.addr) {
                    put(6, &x.octets());
                }
            }
            if let Some(x) = adjs.iter().rev().find_map(|a| a.addr4(&c.addrs4)).filter(|_| c.conf.v4) {
                put(8, &x.octets());
            }
            if let (Some(_), Some(IpAddr::V6(x))) = (&attrs, c.addrs6.first().map(|a| a.addr)) {
                put(12, &x.octets());
            }
            if let Some(x) = adjs.iter().rev().find_map(|a| a.says.globals6.first()).filter(|_| c.conf.v6) {
                put(13, &x.octets());
            }
            if let Some(a) = &attrs {
                put(9, &a.max_bw.to_be_bytes());
                put(10, &a.max_rsv_bw.to_be_bytes());
                put(11, &be(&a.unrsv_bw));
                let p = &a.params;
                p.metric.iter().for_each(|m| put(18, &m.to_be_bytes()[1..]));
                if let Some((ip, asn)) = p.neighbor {
                    put(24, &asn.to_be_bytes());
                    put(25, &ip.octets());
                }
                if let Some((d, range)) = p.delay {
                    put(33, &d.to_be_bytes());
                    range.iter().for_each(|(a, b)| put(34, &be(&[*a, *b])));
                }
                for (t, v) in [(35, p.delay_variation), (36, p.loss), (37, p.res_bw), (38, p.ava_bw), (39, p.use_bw)] {
                    v.iter().for_each(|v| put(t, &v.to_be_bytes()));
                }
            }
        }
        for a in &adjs {
            for ((v6, backup), sid) in SLOTS.into_iter().zip(a.sids) {
                let Some(sid) = sid else { continue };
                let mut v = vec![A_LABEL | if v6 { A_V6 } else { 0 } | if backup { A_BACKUP } else { 0 }, 0];
                if c.kind == Kind::Lan {
                    v.put(&a.sys);
                }
                v.p24(sid);
                put(if c.kind == Kind::Lan { 32 } else { 31 }, &v);
            }
        }
        for (t, v) in adjs.iter().filter_map(|a| self.end_x(c, a)) {
            put(t, &v);
        }
        if let Some(a) = attrs.filter(|_| !self.conf.flex.is_empty()) {
            let mut v = vec![1, 1, APP_FLEX, 0];
            if self.conf.asla_legacy {
                v[0] |= 0x80;
                put(16, &v);
                return b;
            }
            let (admin, ext) = groups(&a);
            admin.iter().for_each(|g| put_tlv(&mut v, 3, &g.to_be_bytes()));
            if !ext.is_empty() {
                put_tlv(&mut v, 14, &be(&ext));
            }
            a.params.metric.iter().for_each(|m| put_tlv(&mut v, 18, &m.to_be_bytes()[1..]));
            if let Some((d, range)) = a.params.delay {
                put_tlv(&mut v, 33, &d.to_be_bytes());
                range.iter().for_each(|(a, b)| put_tlv(&mut v, 34, &be(&[*a, *b])));
            }
            if v.len() > 4 {
                put(16, &v);
            }
        }
        b
    }

    // ---- labels ----

    /// The label that packets for the segment have when they come to us.
    pub fn in_label(&self, s: &PrefixSid, own: bool) -> Option<u32> {
        if own && (s.flags & P_NO_PHP == 0 || s.flags & P_EXPLICIT_NULL != 0) {
            return None;
        }
        if s.flags & (P_VALUE | P_LOCAL) != 0 {
            return Some(s.value);
        }
        let (first, last) = self.conf.sr.srgb;
        (s.value <= last - first).then(|| first + s.value)
    }

    /// The label that a neighbour wants on packets for the segment. `last`: it is
    /// the one that announces it.
    pub fn out_label(&self, l: u8, s: &PrefixSid, to: &SysId, last: bool, v6: bool) -> Option<u32> {
        if last {
            if s.flags & P_NO_PHP == 0 {
                return Some(Labels::IMPLICIT_NULL);
            }
            if s.flags & P_EXPLICIT_NULL != 0 {
                return Some(if v6 { 2 } else { 0 });
            }
        }
        if s.flags & (P_VALUE | P_LOCAL) != 0 {
            return last.then_some(s.value);
        }
        let g = self.lv(l).caps.get(to)?.srgb?;
        (g.flags & if v6 { 0x40 } else { 0x80 } != 0 && s.value < g.size).then(|| g.base + s.value)
    }

    /// The label for one next hop of a route, if the route has a segment.
    pub fn hop_label(&self, l: u8, p: &Prefix, r: &Route, n: &Nh) -> Option<u32> {
        let s = r.sid.as_ref().filter(|_| self.sr_on())?;
        self.out_label(l, s, &n.sys, r.from.contains(&n.sys), p.is_ipv6())
    }

    pub fn sr_encap(&self, l: u8, p: &Prefix, r: &Route, n: &Nh, h: &mut NextHop) {
        if let Some(x) = self.hop_label(l, p, r, n).filter(|x| *x != Labels::IMPLICIT_NULL) {
            h.encap = Labels::new(&[x]).map_or(Encap::None, Encap::Mpls);
        }
    }

    fn wanted_labels(&self) -> BTreeMap<u32, LabelAction> {
        let mut want = BTreeMap::new();
        if !self.sr_on() {
            return want;
        }
        for (l, r) in [L1, L2].map(|l| (l, &self.lv(l).flex)) {
            for f in r.values() {
                for (p, r) in &f.routes {
                    want.extend(self.segment(l, p, r).filter(|_| l == L1 || !self.lv(L1).flex.get(&f.fad.algo).is_some_and(|f| f.routes.contains_key(p))));
                }
            }
        }
        for (p, (l, r)) in best_of(self.levels.each_ref().map(|l| &l.routes)) {
            want.extend(self.segment(l, &p, r));
        }
        for c in self.circuits.values() {
            for a in c.adjs.values() {
                for ((v6, backup), sid) in SLOTS.into_iter().zip(a.sids) {
                    if let (Some(sid), Some(gw)) = (sid, self.next_hop(c, a, v6)) {
                        let mut hops = vec![self.via(c.ifindex, gw)];
                        if backup {
                            hops.extend(self.next_hops(self.adjacency_backup(c, a, v6), false));
                        }
                        want.insert(sid, LabelAction::Forward(NextHopGroup::new(hops, false)));
                    }
                }
            }
        }
        want
    }

    /// Where a prefix segment goes from here.
    fn segment(&self, l: u8, p: &Prefix, r: &Route) -> Option<(u32, LabelAction)> {
        let s = r.sid.as_ref()?;
        let label = self.in_label(s, r.nhs.is_empty())?;
        if r.nhs.is_empty() {
            return Some((label, LabelAction::PopToVrf(self.vrf)));
        }
        let one = |n: &Nh| {
            let out = self.hop_label(l, p, r, n)?;
            let mut h = self.via(n.ifindex, n.gw);
            if out != Labels::IMPLICIT_NULL {
                h.encap = Encap::Mpls(Labels::new(&[out])?);
            }
            Some(h)
        };
        let backups = self.backups(l, s.algo, p, true);
        let mut hops: Vec<NextHop> = r.nhs.iter().filter(|n| self.alive_nh(n)).filter_map(one).collect();
        if hops.is_empty() && backups.is_empty() {
            hops = r.nhs.iter().filter_map(one).collect();
        }
        hops.extend(backups);
        (!hops.is_empty()).then(|| (label, LabelAction::Forward(NextHopGroup::new(hops, false))))
    }

    /// Tell the RIB which labels have changed.
    pub fn sr_labels(&mut self) {
        let want = self.wanted_labels();
        let diff = igp::sr::replace(&mut self.sr.labels, want);
        if !diff.is_empty() {
            self.out.push(Out::Labels(diff));
        }
    }
}

/// Paths of a flexible algorithm at one level.
#[derive(Clone, Debug, Default)]
pub struct Flex {
    pub fad: Fad,
    pub trees: Vec<Tree>,
    pub routes: BTreeMap<Prefix, Route>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn definitions() {
        let f = Fad { algo: 128, priority: 7, exclude_any: vec![1, 2], include_all: vec![4], ..Default::default() };
        let mut b = vec![0; 5];
        f.put(&mut b);
        assert_eq!(Caps::parse([&b[..]].into_iter()).fads, [f.clone()]);
        assert!(f.allows(&[4]) && !f.allows(&[5]) && !f.allows(&[4, 2]) && !f.allows(&[]));
    }

    #[test]
    fn garbage_is_no_danger() {
        let mut r = igp::timer::Rng::new(3);
        for _ in 0..20_000 {
            let v: Vec<u8> = (0..r.u32() % 40).map(|_| (r.u32() % 27) as u8).collect();
            Caps::parse([&v[..]].into_iter());
            colors(&v);
            prefix_sid(&v, 0);
        }
    }
}
