//! Path attributes: in-memory form, RFC 7606 parsing, encoding.

use super::{aspath, nlri::Family, Notification, Rd};
use crate::blob::Blob;
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::Arc;

pub const ORIGIN: u8 = 1;
pub const AS_PATH: u8 = 2;
pub const NEXT_HOP: u8 = 3;
pub const MED: u8 = 4;
pub const LOCAL_PREF: u8 = 5;
pub const ATOMIC_AGGREGATE: u8 = 6;
pub const AGGREGATOR: u8 = 7;
pub const COMMUNITIES: u8 = 8;
pub const ORIGINATOR_ID: u8 = 9;
pub const CLUSTER_LIST: u8 = 10;
pub const MP_REACH: u8 = 14;
pub const MP_UNREACH: u8 = 15;
pub const EXT_COMMUNITIES: u8 = 16;
pub const AS4_PATH: u8 = 17;
pub const AS4_AGGREGATOR: u8 = 18;
pub const PMSI_TUNNEL: u8 = 22;
pub const TUNNEL_ENCAP: u8 = 23;
pub const IPV6_EXT_COMMUNITIES: u8 = 25;
pub const AIGP: u8 = 26;
pub const LINK_STATE: u8 = 29;
pub const LARGE_COMMUNITIES: u8 = 32;
pub const OTC: u8 = 35;
/// Next hop dependent characteristics.
pub const NHC: u8 = 39;
pub const PREFIX_SID: u8 = 40;
/// Characteristic: next-next-hop nodes.
pub const NHC_NNHN: u16 = 2;

pub const F_MED: u8 = 1;
pub const F_LOCAL_PREF: u8 = 2;
pub const F_ATOMIC: u8 = 4;
pub const F_NEXTHOP: u8 = 8;
pub const F_WEIGHT: u8 = 16;
/// Exported from a VRF: VPN neighbours get our own address as next hop.
pub const F_SELF: u8 = 32;
/// Labels may be sent through a GRE tunnel to the next hop.
pub const F_GRE: u8 = 64;
/// The SRv6 segment is one of ours.
pub const F_OWN_SID: u8 = 128;

// Well-known communities.
pub const C_GSHUT: u32 = 0xffff0000;
pub const C_LLGR_STALE: u32 = 0xffff0006;
pub const C_ACCEPT_OWN: u32 = 0xffff0001;
pub const C_NO_LLGR: u32 = 0xffff0007;
pub const C_BLACKHOLE: u32 = 0xffff029a;
pub const C_NO_EXPORT: u32 = 0xffffff01;
pub const C_NO_ADVERTISE: u32 = 0xffffff02;
pub const C_LOCAL_AS: u32 = 0xffffff03;
pub const C_NO_PEER: u32 = 0xffffff04;

/// Way to a destination in another router's VRF through VXLAN.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Serialize, Deserialize)]
pub struct Overlay {
    pub vni: u32,
    pub router_mac: [u8; 6],
    /// Of the segment with the host, or 0.
    pub esi: [u8; 10],
}

/// Rarely used attributes, out of line. Its fields are a format: see `engine::handover`.
#[derive(Clone, PartialEq, Eq, Hash, Debug, Default, Serialize, Deserialize)]
#[serde(default)]
pub struct Extra {
    pub aggregator: Option<(u32, [u8; 4])>,
    pub originator: Option<[u8; 4]>,
    /// Packed 4-octet cluster ids.
    pub cluster: Blob,
    pub nh_ll: Option<[u8; 16]>,
    pub otc: Option<u32>,
    pub aigp: Option<u64>,
    /// Route tag (local, never sent).
    pub tag: u32,
    /// The import policy of a VRF has chosen the next hop (local, never sent): it is
    /// not to be replaced by ours.
    pub chosen_nh: bool,
    /// Kernel table and SR policy color set by policy (local, never sent).
    pub table: u32,
    pub color: u32,
    /// Administrative distance set by policy, 0 = none.
    pub distance: u8,
    /// Full NLRI for families with non-key NLRI fields (EVPN).
    pub nlri: Blob,
    /// Where EVPN routes imported to a VRF lead (local, never sent).
    pub overlay: Option<Overlay>,
    /// Transitive attributes carried opaquely: (flags, type, value), sorted by type.
    pub other: Vec<(u8, u8, Blob)>,
}

/// One set of path attributes.
#[derive(Clone, PartialEq, Eq, Hash, Debug)]
pub struct Attrs {
    pub flags: u8,
    pub origin: u8,
    /// BGP instance the next hop belongs to (set on import, not on the wire).
    pub scope: u16,
    pub nexthop: IpAddr,
    pub med: u32,
    pub local_pref: u32,
    pub weight: u32,
    /// 24-bit label field of labelled NLRI; 0 = none.
    pub label: u32,
    pub as_path: Blob,
    pub comm: Blob,
    pub ecomm: Blob,
    pub lcomm: Blob,
    pub extra: Option<Arc<Extra>>,
}

pub const NO_NEXTHOP: IpAddr = IpAddr::V4(Ipv4Addr::UNSPECIFIED);

impl Default for Attrs {
    fn default() -> Self {
        Attrs {
            flags: 0,
            origin: 2,
            scope: 0,
            nexthop: NO_NEXTHOP,
            med: 0,
            local_pref: 100,
            weight: 0,
            label: 0,
            as_path: Blob::EMPTY,
            comm: Blob::EMPTY,
            ecomm: Blob::EMPTY,
            lcomm: Blob::EMPTY,
            extra: None,
        }
    }
}

static NO_EXTRA: Extra = Extra {
    aggregator: None,
    originator: None,
    cluster: Blob::EMPTY,
    nh_ll: None,
    otc: None,
    aigp: None,
    tag: 0,
    chosen_nh: false,
    table: 0,
    color: 0,
    distance: 0,
    nlri: Blob::EMPTY,
    overlay: None,
    other: Vec::new(),
};

impl Attrs {
    pub fn has(&self, f: u8) -> bool {
        self.flags & f != 0
    }
    pub fn x(&self) -> &Extra {
        self.extra.as_deref().unwrap_or(&NO_EXTRA)
    }
    /// Modify the out-of-line part, dropping it again when it becomes empty.
    pub fn edit_extra(&mut self, f: impl FnOnce(&mut Extra)) {
        let mut e = (*self.x()).clone();
        f(&mut e);
        self.extra = if e == NO_EXTRA { None } else { Some(Arc::new(e)) };
    }
    /// Value of an attribute that is carried opaquely.
    pub fn other(&self, typ: u8) -> Option<&Blob> {
        self.x().other.iter().find(|o| o.1 == typ).map(|o| &o.2)
    }
    pub fn set_other(&mut self, flags: u8, typ: u8, v: Option<&[u8]>) {
        self.edit_extra(|x| {
            x.other.retain(|o| o.1 != typ);
            if let Some(v) = v {
                x.other.push((flags, typ, Blob::new(v)));
                x.other.sort_by_key(|o| o.1);
            }
        });
    }
    pub fn communities(&self) -> impl Iterator<Item = u32> + '_ {
        self.comm.chunks_exact(4).map(|c| u32::from_be_bytes([c[0], c[1], c[2], c[3]]))
    }
    pub fn has_community(&self, c: u32) -> bool {
        self.communities().any(|x| x == c)
    }
    pub fn set_communities(&mut self, mut v: Vec<u32>) {
        v.sort_unstable();
        v.dedup();
        let b: Vec<u8> = v.iter().flat_map(|c| c.to_be_bytes()).collect();
        self.comm = Blob::new(&b);
    }
    pub fn route_targets(&self) -> impl Iterator<Item = [u8; 8]> + '_ {
        self.ecomm
            .chunks_exact(8)
            .map(|c| <[u8; 8]>::try_from(c).unwrap())
            .filter(|c| c[0] <= 2 && c[1] == 2)
    }
    pub fn heap_size(&self) -> usize {
        self.comm.heap_size()
            + self.ecomm.heap_size()
            + self.lcomm.heap_size()
            + self.extra.as_ref().map_or(0, |e| {
                16 + std::mem::size_of::<Extra>()
                    + e.cluster.heap_size()
                    + e.nlri.heap_size()
                    + e.other.iter().map(|o| 16 + o.2.heap_size()).sum::<usize>()
            })
    }
}

/// Normalise a packed list of fixed-size elements: sort and dedupe.
pub fn canon_list(b: &[u8], w: usize) -> Blob {
    let mut sorted = true;
    let mut prev: &[u8] = &[];
    for c in b.chunks_exact(w) {
        if !prev.is_empty() && prev >= c {
            sorted = false;
            break;
        }
        prev = c;
    }
    if sorted {
        return Blob::new(b);
    }
    let mut v: Vec<&[u8]> = b.chunks_exact(w).collect();
    v.sort_unstable();
    v.dedup();
    Blob::new(&v.concat())
}

/// Session properties that affect attribute parsing.
#[derive(Clone, Debug, Default)]
pub struct ParseCtx {
    pub as4: bool,
    /// Peer is external (not iBGP and not a confederation member).
    pub ebgp: bool,
    pub confed: bool,
    /// External, but in the same administrative domain.
    pub oad: bool,
    /// Use the accumulated IGP metric.
    pub aigp: bool,
    /// Accept loopback and class E next hops.
    pub martian: bool,
    pub discard: Vec<u8>,
    pub withdraw: Vec<u8>,
}

/// Attribute section of an UPDATE after parsing.
#[derive(Default)]
pub struct Parsed<'a> {
    pub attrs: Attrs,
    /// RFC 7606: routes in this UPDATE must be treated as withdrawn.
    pub treat_as_withdraw: Option<&'static str>,
    pub mp_reach: Option<(Family, &'a [u8])>,
    pub mp_unreach: Option<(Family, &'a [u8])>,
    /// AFI/SAFI present but not known to us; ignored.
    pub unknown_family: bool,
    pub seen: u64,
}

fn err3(sub: u8) -> Notification {
    Notification::new(3, sub)
}

pub fn parse_attrs<'a>(data: &'a [u8], ctx: &ParseCtx) -> Result<Parsed<'a>, Notification> {
    let mut p = Parsed::default();
    let mut r = Rd(data);
    let mut as4_path: Option<&[u8]> = None;
    let mut as4_aggr: Option<(u32, [u8; 4])> = None;
    let mut ex = Extra::default();
    let mut taw: Option<&'static str> = None;
    let mut mp_nh: Option<IpAddr> = None;
    while !r.is_empty() {
        let hdr = (|| {
            let flags = r.u8()?;
            let typ = r.u8()?;
            let len = if flags & 0x10 != 0 { r.u16()? as usize } else { r.u8()? as usize };
            Some((flags, typ, r.take(len)?))
        })();
        let Some((flags, typ, v)) = hdr else {
            // RFC 7606 section 4: length overrun => treat-as-withdraw.
            taw = taw.or(Some("attribute length overrun"));
            break;
        };
        if typ < 64 {
            if p.seen >> typ & 1 == 1 {
                if typ == MP_REACH || typ == MP_UNREACH {
                    return Err(err3(1));
                }
                continue; // duplicates: keep the first
            }
            p.seen |= 1 << typ;
        }
        if ctx.discard.contains(&typ) && typ > 3 && typ != MP_REACH && typ != MP_UNREACH {
            continue;
        }
        if ctx.withdraw.contains(&typ) {
            taw = taw.or(Some("path-attribute treat-as-withdraw"));
            continue;
        }
        // Optional/transitive flag check for the attributes we interpret.
        let want = match typ {
            ORIGIN | AS_PATH | NEXT_HOP | LOCAL_PREF | ATOMIC_AGGREGATE => Some(0x40),
            MED | ORIGINATOR_ID | CLUSTER_LIST | MP_REACH | MP_UNREACH | AIGP | LINK_STATE => Some(0x80),
            AGGREGATOR | COMMUNITIES | EXT_COMMUNITIES | AS4_PATH | AS4_AGGREGATOR | LARGE_COMMUNITIES
            | PMSI_TUNNEL | TUNNEL_ENCAP | IPV6_EXT_COMMUNITIES | OTC | NHC | PREFIX_SID => Some(0xc0),
            _ => None,
        };
        if want.is_some_and(|w| w != flags & 0xc0) {
            if matches!(typ, AS4_PATH | AS4_AGGREGATOR | AIGP | ATOMIC_AGGREGATE | AGGREGATOR) {
                continue; // attribute discard
            }
            if typ == MP_REACH || typ == MP_UNREACH {
                return Err(Notification::with(3, 4, &[flags, typ]));
            }
            taw = taw.or(Some("attribute flags error"));
            continue;
        }
        let a = &mut p.attrs;
        let ip4 = |v: &[u8]| -> [u8; 4] { v.try_into().unwrap() };
        match typ {
            ORIGIN if v.len() == 1 && v[0] <= 2 => a.origin = v[0],
            ORIGIN => taw = Some("invalid ORIGIN"),
            AS_PATH => match aspath::parse(v, ctx.as4) {
                // RFC 5065 5
                Some(path) if ctx.ebgp && aspath::confed_length(&path) > 0 => taw = Some("AS_PATH with a confederation segment from outside the confederation"),
                Some(path) => a.as_path = Blob::new(&path),
                None => taw = Some("malformed AS_PATH"),
            },
            NEXT_HOP if v.len() == 4 => {
                let ip = Ipv4Addr::from(ip4(v));
                if ip.is_unspecified() || ip.is_multicast() || !ctx.martian && (ip.is_loopback() || ip.octets()[0] >= 240) {
                    taw = Some("invalid NEXT_HOP");
                }
                a.nexthop = IpAddr::V4(ip);
                a.flags |= F_NEXTHOP;
            }
            NEXT_HOP => taw = Some("invalid NEXT_HOP length"),
            MED if v.len() == 4 => {
                a.med = u32::from_be_bytes(ip4(v));
                a.flags |= F_MED;
            }
            MED => taw = Some("invalid MED"),
            LOCAL_PREF if ctx.ebgp && !ctx.oad => {}
            LOCAL_PREF if v.len() == 4 => {
                a.local_pref = u32::from_be_bytes(ip4(v));
                a.flags |= F_LOCAL_PREF;
            }
            LOCAL_PREF => taw = Some("invalid LOCAL_PREF"),
            ATOMIC_AGGREGATE if v.is_empty() => a.flags |= F_ATOMIC,
            AGGREGATOR => {
                if ctx.as4 && v.len() == 8 {
                    ex.aggregator = Some((u32::from_be_bytes(ip4(&v[..4])), ip4(&v[4..])));
                } else if !ctx.as4 && v.len() == 6 {
                    ex.aggregator = Some((u16::from_be_bytes([v[0], v[1]]) as u32, ip4(&v[2..])));
                }
            }
            COMMUNITIES if !v.is_empty() && v.len() % 4 == 0 => a.comm = canon_list(v, 4),
            COMMUNITIES => taw = Some("malformed COMMUNITIES"),
            EXT_COMMUNITIES if !v.is_empty() && v.len() % 8 == 0 => {
                a.ecomm = canon_list(v, 8)
            }
            EXT_COMMUNITIES => taw = Some("malformed EXTENDED COMMUNITIES"),
            LARGE_COMMUNITIES if !v.is_empty() && v.len() % 12 == 0 => a.lcomm = canon_list(v, 12),
            LARGE_COMMUNITIES => taw = Some("malformed LARGE COMMUNITIES"),
            ORIGINATOR_ID | CLUSTER_LIST if ctx.ebgp => {}
            ORIGINATOR_ID if v.len() == 4 => ex.originator = Some(ip4(v)),
            ORIGINATOR_ID => taw = Some("malformed ORIGINATOR_ID"),
            CLUSTER_LIST if !v.is_empty() && v.len() % 4 == 0 => ex.cluster = Blob::new(v),
            CLUSTER_LIST => taw = Some("malformed CLUSTER_LIST"),
            OTC if v.len() == 4 => ex.otc = Some(u32::from_be_bytes(ip4(v))),
            OTC => taw = Some("malformed OTC"),
            // Useless, but no reason to lose the route (RFC 9552, 8.2.2).
            LINK_STATE if !super::ls::well_formed(v) => {}
            AIGP => {
                if !ctx.ebgp || ctx.aigp || ctx.oad {
                    let mut t = Rd(v);
                    while let (Some(ty), Some(l)) = (t.u8(), t.u16()) {
                        let Some(b) = t.take((l as usize).saturating_sub(3)) else { break };
                        if ty == 1 && b.len() == 8 {
                            ex.aigp = Some(u64::from_be_bytes(b.try_into().unwrap())).filter(|m| *m != u64::MAX);
                            break;
                        }
                    }
                }
            }
            AS4_PATH if !ctx.as4 => as4_path = Some(v),
            AS4_AGGREGATOR if !ctx.as4 && v.len() == 8 => {
                as4_aggr = Some((u32::from_be_bytes(ip4(&v[..4])), ip4(&v[4..])))
            }
            AS4_PATH | AS4_AGGREGATOR | ATOMIC_AGGREGATE => {}
            MP_REACH => {
                let mut m = Rd(v);
                let parts = (|| {
                    let afi = m.u16()?;
                    let safi = m.u8()?;
                    let n = m.u8()? as usize;
                    let nh = m.take(n)?;
                    m.u8()?;
                    Some((afi, safi, nh, m.0))
                })();
                let Some((afi, safi, nh, rest)) = parts else { return Err(err3(9)) };
                let Some(f) = Family::from_afi_safi(afi, safi) else {
                    p.unknown_family = true;
                    continue;
                };
                let nh = if f.vpn() && nh.len() >= 8 { strip_rd(nh) } else { Some(nh.to_vec()) };
                match nh.as_deref() {
                    Some([]) if f.flowspec() => {}
                    Some(b) if b.len() == 4 => mp_nh = Some(IpAddr::V4(ip4(b).into())),
                    Some(b) if b.len() == 16 || b.len() == 32 => {
                        let g = Ipv6Addr::from(<[u8; 16]>::try_from(&b[..16]).unwrap());
                        mp_nh = Some(match g.to_ipv4_mapped() {
                            Some(v4) if f.vpn() => IpAddr::V4(v4),
                            _ => IpAddr::V6(g),
                        });
                        if b.len() == 32 {
                            ex.nh_ll = Some(b[16..].try_into().unwrap());
                        }
                    }
                    _ => return Err(err3(9)),
                }
                p.mp_reach = Some((f, rest));
            }
            MP_UNREACH => {
                if v.len() < 3 {
                    return Err(err3(9));
                }
                match Family::from_afi_safi(u16::from_be_bytes([v[0], v[1]]), v[2]) {
                    Some(f) => p.mp_unreach = Some((f, &v[3..])),
                    None => p.unknown_family = true,
                }
            }
            _ => {
                if want.is_none() && flags & 0x80 == 0 {
                    // RFC 7606 prefers this over resetting the session.
                    taw = taw.or(Some("unrecognized well-known attribute"));
                    continue;
                }
                // Carried opaquely; unknown non-transitive ones are dropped.
                if want.is_some() || flags & 0x40 != 0 {
                    let fl = if want.is_none() { flags & 0xc0 | 0x20 } else { flags & 0xe0 };
                    ex.other.push((fl, typ, Blob::new(v)));
                }
            }
        }
    }
    if !ctx.as4 {
        // RFC 6793: AS4_* are only valid if AGGREGATOR did not lose information.
        let trust = match (ex.aggregator, as4_aggr) {
            (Some((aspath::AS_TRANS, _)), Some(a4)) => {
                ex.aggregator = Some(a4);
                true
            }
            (Some(_), Some(_)) => false,
            _ => true,
        };
        if let (true, Some(v)) = (trust, as4_path) {
            if let Some(a4) = aspath::parse(v, true) {
                p.attrs.as_path = Blob::new(&aspath::merge_as4(&p.attrs.as_path, &aspath::strip_confed(&a4)));
            }
        }
    }
    if let Some(nh) = mp_nh {
        if p.seen >> NEXT_HOP & 1 == 0 || p.mp_reach.is_some() {
            p.attrs.nexthop = nh;
            p.attrs.flags |= F_NEXTHOP;
        }
    }
    // The characteristics are those of the next hop named in them.
    ex.other.retain(|(_, t, v)| *t != NHC || nhc_next_hop(v) == Some(p.attrs.nexthop));
    if ex != NO_EXTRA {
        ex.other.sort_by_key(|o| o.1);
        p.attrs.extra = Some(Arc::new(ex));
    }
    p.treat_as_withdraw = taw;
    Ok(p)
}

fn strip_rd(nh: &[u8]) -> Option<Vec<u8>> {
    match nh.len() {
        12 | 24 => Some(nh[8..].to_vec()),
        48 => Some([&nh[8..24], &nh[32..48]].concat()),
        _ => None,
    }
}

/// How to encode towards a peer (or an update group).
#[derive(Clone, Copy, Debug)]
pub struct EncodeCtx {
    pub as4: bool,
    pub ibgp: bool,
}

pub fn push_attr(out: &mut Vec<u8>, flags: u8, typ: u8, v: &[u8]) {
    if v.len() > 255 {
        out.extend_from_slice(&[flags | 0x10, typ]);
        out.extend_from_slice(&(v.len() as u16).to_be_bytes());
    } else {
        out.extend_from_slice(&[flags & !0x10, typ, v.len() as u8]);
    }
    out.extend_from_slice(v);
}

/// Does this family/next hop use the classic NEXT_HOP + trailing NLRI form?
pub fn classic(fam: Family, nh: IpAddr) -> bool {
    fam == Family::V4Unicast && nh.is_ipv4()
}

/// Encode everything except MP_REACH. For the classic IPv4 form, returns
/// the offset of the 4 octet next hop value.
pub fn encode_attrs(a: &Attrs, fam: Family, ctx: EncodeCtx, out: &mut Vec<u8>) -> Option<usize> {
    let mut nh_off = None;
    push_attr(out, 0x40, ORIGIN, &[a.origin]);
    let mut need_as4 = false;
    if ctx.as4 {
        push_attr(out, 0x40, AS_PATH, &a.as_path);
    } else {
        let mut t = Vec::with_capacity(a.as_path.len());
        need_as4 = aspath::encode_as2(&a.as_path, &mut t);
        push_attr(out, 0x40, AS_PATH, &t);
    }
    if let (true, IpAddr::V4(nh)) = (classic(fam, a.nexthop), a.nexthop) {
        push_attr(out, 0x40, NEXT_HOP, &nh.octets());
        nh_off = Some(out.len() - 4);
    }
    if a.has(F_MED) {
        push_attr(out, 0x80, MED, &a.med.to_be_bytes());
    }
    if ctx.ibgp {
        push_attr(out, 0x40, LOCAL_PREF, &a.local_pref.to_be_bytes());
    }
    if a.has(F_ATOMIC) {
        push_attr(out, 0x40, ATOMIC_AGGREGATE, &[]);
    }
    let x = a.x();
    let mut as4_aggr = None;
    if let Some((asn, id)) = x.aggregator {
        let full = [&asn.to_be_bytes()[..], &id].concat();
        if ctx.as4 {
            push_attr(out, 0xc0, AGGREGATOR, &full);
        } else {
            let short = u16::try_from(asn).unwrap_or(aspath::AS_TRANS as u16);
            push_attr(out, 0xc0, AGGREGATOR, &[&short.to_be_bytes()[..], &id].concat());
            if asn > 0xffff {
                as4_aggr = Some(full);
            }
        }
    }
    if !a.comm.is_empty() {
        push_attr(out, 0xc0, COMMUNITIES, &a.comm);
    }
    if ctx.ibgp {
        if let Some(o) = x.originator {
            push_attr(out, 0x80, ORIGINATOR_ID, &o);
        }
        if !x.cluster.is_empty() {
            push_attr(out, 0x80, CLUSTER_LIST, &x.cluster);
        }
    }
    if !a.ecomm.is_empty() {
        push_attr(out, 0xc0, EXT_COMMUNITIES, &a.ecomm);
    }
    if need_as4 {
        push_attr(out, 0xc0, AS4_PATH, &aspath::strip_confed(&a.as_path));
    }
    if let Some(f) = as4_aggr {
        push_attr(out, 0xc0, AS4_AGGREGATOR, &f);
    }
    if let Some(g) = x.aigp {
        push_attr(out, 0x80, AIGP, &[&[1, 0, 11][..], &g.to_be_bytes()].concat());
    }
    if !a.lcomm.is_empty() {
        push_attr(out, 0xc0, LARGE_COMMUNITIES, &a.lcomm);
    }
    if let Some(o) = x.otc {
        push_attr(out, 0xc0, OTC, &o.to_be_bytes());
    }
    for (fl, t, v) in &x.other {
        push_attr(out, *fl, *t, v);
    }
    nh_off
}

/// Next hop field of MP_REACH.
pub fn mp_nexthop(a: &Attrs, fam: Family, out: &mut Vec<u8>) {
    if fam.flowspec() {
        return;
    }
    if fam.vpn() {
        out.extend_from_slice(&[0; 8]);
    }
    match a.nexthop {
        IpAddr::V4(v4) if fam.afi_safi().0 == 2 => out.extend_from_slice(&v4.to_ipv6_mapped().octets()),
        IpAddr::V4(v4) => out.extend_from_slice(&v4.octets()),
        IpAddr::V6(v6) => {
            out.extend_from_slice(&v6.octets());
            if let Some(ll) = a.x().nh_ll {
                if fam.vpn() {
                    out.extend_from_slice(&[0; 8]);
                }
                out.extend_from_slice(&ll);
            }
        }
    }
}

pub fn community_str(c: u32) -> String {
    match c {
        C_GSHUT => "graceful-shutdown".into(),
        C_LLGR_STALE => "llgr-stale".into(),
        C_ACCEPT_OWN => "accept-own".into(),
        0xffff0002 => "route-filter-translated-v4".into(),
        0xffff0003 => "route-filter-v4".into(),
        0xffff0004 => "route-filter-translated-v6".into(),
        0xffff0005 => "route-filter-v6".into(),
        0xffff0008 => "accept-own-nexthop".into(),
        C_NO_LLGR => "no-llgr".into(),
        C_BLACKHOLE => "blackhole".into(),
        C_NO_EXPORT => "no-export".into(),
        C_NO_ADVERTISE => "no-advertise".into(),
        C_LOCAL_AS => "local-AS".into(),
        C_NO_PEER => "no-peer".into(),
        _ => format!("{}:{}", c >> 16, c & 0xffff),
    }
}

pub fn parse_community(s: &str) -> Option<u32> {
    Some(match s {
        "graceful-shutdown" => C_GSHUT,
        "llgr-stale" => C_LLGR_STALE,
        "accept-own" => C_ACCEPT_OWN,
        "route-filter-translated-v4" => 0xffff0002,
        "route-filter-v4" => 0xffff0003,
        "route-filter-translated-v6" => 0xffff0004,
        "route-filter-v6" => 0xffff0005,
        "accept-own-nexthop" => 0xffff0008,
        "no-llgr" => C_NO_LLGR,
        "blackhole" => C_BLACKHOLE,
        "no-export" => C_NO_EXPORT,
        "no-advertise" => C_NO_ADVERTISE,
        "local-AS" | "local-as" => C_LOCAL_AS,
        "no-peer" => C_NO_PEER,
        "internet" => 0,
        _ => match s.split_once(':') {
            Some((a, b)) => (a.parse::<u16>().ok()? as u32) << 16 | b.parse::<u16>().ok()? as u32,
            None => s.parse().ok()?,
        },
    })
}

pub fn comm_string(a: &Attrs) -> String {
    a.communities().map(community_str).collect::<Vec<_>>().join(" ")
}

pub fn lcomm_string(a: &Attrs) -> String {
    let f = |c: &[u8]| {
        let g = |i: usize| u32::from_be_bytes(c[i..i + 4].try_into().unwrap());
        format!("{}:{}:{}", g(0), g(4), g(8))
    };
    a.lcomm.chunks_exact(12).map(f).collect::<Vec<_>>().join(" ")
}

pub fn parse_lcomm(s: &str) -> Option<[u8; 12]> {
    let mut o = [0u8; 12];
    let p: Vec<&str> = s.split(':').collect();
    if p.len() != 3 {
        return None;
    }
    for (i, x) in p.iter().enumerate() {
        o[i * 4..i * 4 + 4].copy_from_slice(&x.parse::<u32>().ok()?.to_be_bytes());
    }
    Some(o)
}

/// Parse `rt`/`soo` value to an extended community.
pub fn parse_ecomm(subtype: u8, s: &str) -> Option<[u8; 8]> {
    let (t, b) = super::nlri::parse_asn_nn(s)?;
    let mut o = [0u8; 8];
    o[0] = t;
    o[1] = subtype;
    o[2..].copy_from_slice(&b);
    Some(o)
}

pub fn ecomm_string(a: &Attrs) -> String {
    let f = |c: &[u8]| -> String {
        let name = match c[1] {
            2 if c[0] <= 2 => "RT",
            3 if c[0] <= 2 => "SoO",
            _ => {
                return match (c[0], c[1]) {
                    (0 | 0x40, 4) => {
                        let bw = f32::from_be_bytes([c[4], c[5], c[6], c[7]]).max(0.0) as u64;
                        let unit = match bw {
                            125_000_000.. => format!("{:.3} Gbps", (bw / 125_000_000) as f32),
                            125_000.. => format!("{:.3} Mbps", (bw / 125_000) as f32),
                            125.. => format!("{:.3} Kbps", (bw / 125) as f32),
                            _ => format!("{} bps", bw * 8),
                        };
                        format!("LB:{}:{bw} ({unit})", u16::from_be_bytes([c[2], c[3]]))
                    }
                    (1 | 0x41, 9) => format!("NT:{}", Ipv4Addr::new(c[2], c[3], c[4], c[5])),
                    (3, 0x0b) => {
                        let v = u32::from_be_bytes([c[4], c[5], c[6], c[7]]);
                        format!("Color:{}{}:{v}", c[2] >> 7, c[2] >> 6 & 1)
                    }
                    (3, 0x0c) => format!("ET:{}", u16::from_be_bytes([c[6], c[7]])),
                    (6, 0) => {
                        let sticky = if c[2] & 1 != 0 { ", sticky MAC" } else { "" };
                        format!("MM:{}{sticky}", u32::from_be_bytes([c[4], c[5], c[6], c[7]]))
                    }
                    (6, 1) => format!("ESI-label-Rt:{}", if c[2] & 1 != 0 { "SA" } else { "AA" }),
                    (6, 2) => {
                        let m: Vec<String> = c[2..8].iter().map(|b| format!("{b:02x}")).collect();
                        format!("ES-Import-Rt:{}", m.join(":"))
                    }
                    (6, 6) => format!("DF: (alg: {}, pref: {})", c[2] & 0x1f, u16::from_be_bytes([c[6], c[7]])),
                    (6, 8) => {
                        let f: Vec<&str> = [(4, "Proxy"), (2, "Override Flag"), (1, "Router Flag")].iter().filter(|x| c[2] & x.0 != 0).map(|x| x.1).collect();
                        format!("ND:{}", f.join(", "))
                    }
                    (1, 0x0c) => format!("NH:{}:{}", Ipv4Addr::new(c[2], c[3], c[4], c[5]), c[7]),
                    (8, 0) => format!("FS:redirect IP {:#x}", c[7]),
                    (0x80..=0x82, 8) => {
                        let mut rd = [0u8; 8];
                        rd[1] = c[0] & 0x7f;
                        rd[2..].copy_from_slice(&c[2..]);
                        format!("FS:redirect VRF RT:{}", super::nlri::RouteDist(rd))
                    }
                    (0x80, 7) => {
                        format!("FS:action {}{}", if c[7] & 1 != 0 { "terminate (apply)" } else { "eval stops" }, if c[7] & 2 != 0 { ", sample" } else { "" })
                    }
                    (0x80, 6) => format!("FS:rate {:.6}", f32::from_be_bytes([c[4], c[5], c[6], c[7]])),
                    (0x80, 9) => format!("FS:marking {}", c[7]),
                    (3, 0x0d) => "Default Gateway".into(),
                    (6, 3) => {
                        let m: Vec<String> = c[2..8].iter().map(|b| format!("{b:02x}")).collect();
                        format!("Rmac:{}", m.join(":"))
                    }
                    (0x43 | 0x03, 0) => {
                        let st = ["valid", "not-found", "invalid"].get(c[7] as usize).copied().unwrap_or("?");
                        format!("OVS:{st}")
                    }
                    _ => c.iter().map(|b| format!("{b:02x}")).collect(),
                }
            }
        };
        let mut rd = [0u8; 8];
        rd[1] = c[0];
        rd[2..].copy_from_slice(&c[2..]);
        format!("{name}:{}", super::nlri::RouteDist(rd))
    };
    a.ecomm.chunks_exact(8).map(f).collect::<Vec<_>>().join(" ")
}

/// Link bandwidth extended community, in bytes per second.
/// Link bandwidth in octets per second. `integer`: the short form does not
/// hold a float.
pub fn bandwidth(a: &Attrs, integer: bool) -> Option<u64> {
    let short = a.ecomm.chunks_exact(8).find(|c| c[0] & 0xbf == 0 && c[1] == 4).map(|c| {
        let v = [c[4], c[5], c[6], c[7]];
        if integer { u32::from_be_bytes(v) as u64 } else { f32::from_be_bytes(v).max(0.0) as u64 }
    });
    let long = || {
        let v = a.other(IPV6_EXT_COMMUNITIES)?;
        let c = v.chunks_exact(20).find(|c| c[0] & 0xbf == 2 && c[1] == 6)?;
        Some(u64::from_be_bytes(c[4..12].try_into().unwrap()))
    };
    short.filter(|b| *b > 0).or_else(long).filter(|b| *b > 0)
}

/// Replace the link bandwidth.
pub fn set_bandwidth(a: &mut Attrs, asn: u32, bytes: u64, local: bool, style: crate::policy::BwStyle) {
    let t = if local { 0x40 } else { 0 };
    if style.extended {
        let mut c = [0u8; 20];
        c[0] = 2 | t;
        c[1] = 6;
        c[4..12].copy_from_slice(&bytes.to_be_bytes());
        c[12..16].copy_from_slice(&asn.to_be_bytes());
        let old = a.other(IPV6_EXT_COMMUNITIES).cloned().unwrap_or_default();
        let mut v: Vec<u8> = old.chunks_exact(20).filter(|c| !(c[0] & 0xbf == 2 && c[1] == 6)).flatten().copied().collect();
        v.extend_from_slice(&c);
        a.set_other(0xc0, IPV6_EXT_COMMUNITIES, Some(&v));
        return;
    }
    let b = if style.integer { bytes.min(u32::MAX as u64) as u32 } else { (bytes as f32).to_bits() }.to_be_bytes();
    let asn = u16::try_from(asn).unwrap_or(aspath::AS_TRANS as u16).to_be_bytes();
    let mut v: Vec<u8> = a.ecomm.chunks_exact(8).filter(|c| !(c[0] & 0xbf == 0 && c[1] == 4)).flatten().copied().collect();
    v.extend_from_slice(&[t, 4, asn[0], asn[1], b[0], b[1], b[2], b[3]]);
    a.ecomm = canon_list(&v, 8);
}

/// Label index of a prefix SID (RFC 8669).
pub fn set_label_index(a: &mut Attrs, i: u32) {
    let v = [&[1, 0, 7, 0, 0, 0][..], &i.to_be_bytes()].concat();
    a.set_other(0xc0, PREFIX_SID, Some(&v));
}

pub fn label_index(a: &Attrs) -> Option<u32> {
    let mut r = Rd(a.other(PREFIX_SID)?);
    while let (Some(t), Some(l)) = (r.u8(), r.u16()) {
        let v = r.take(l as usize)?;
        if t == 1 && l == 7 {
            return Some(u32::from_be_bytes(v[3..].try_into().unwrap()));
        }
    }
    None
}

/// SRv6 service TLV (RFC 9252): 4 is the older VPN SID, 5 an L3 service.
pub fn srv6_service(a: &Attrs) -> Option<(u8, &[u8])> {
    let mut r = Rd(a.other(PREFIX_SID)?);
    while let (Some(t), Some(l)) = (r.u8(), r.u16()) {
        let v = r.take(l as usize)?;
        if t == 4 || t == 5 {
            return Some((t, v));
        }
    }
    None
}

/// The segment that packets have to be sent to for SRv6. Part of it may be in
/// the label field.
pub fn srv6_sid(a: &Attrs) -> Option<std::net::Ipv6Addr> {
    let (t, v) = srv6_service(a)?;
    if t == 4 {
        // Reserved, type, flags, segment.
        return v.get(3..19).map(|s| <[u8; 16]>::try_from(s).unwrap().into());
    }
    let mut r = Rd(v.get(1..)?);
    while let (Some(t), Some(l)) = (r.u8(), r.u16()) {
        let v = r.take(l as usize)?;
        if t != 1 {
            continue;
        }
        let mut sid = u128::from_be_bytes(v.get(1..17)?.try_into().unwrap());
        // SID structure: lengths of block, node, function and argument, then
        // how much is in the label, and where it belongs.
        let mut r = Rd(v.get(21..)?);
        while let (Some(t), Some(l)) = (r.u8(), r.u16()) {
            let v = r.take(l as usize)?;
            if t != 1 || l < 6 || v[4] == 0 {
                continue;
            }
            let (len, at, label) = (v[4] as u32, v[5] as u32, a.label >> 4);
            // Special labels are none, so there is nothing that could be right.
            if len > 20 || len + at > 128 || label < 16 {
                return None;
            }
            let shift = 128 - at - len;
            sid = sid & !((u128::MAX >> (128 - len)) << shift) | ((label >> (20 - len)) as u128) << shift;
        }
        return Some(sid.into()).filter(|_| sid != 0);
    }
    None
}

/// Tunnel type from the encapsulation community.
pub fn tunnel_type(a: &Attrs) -> crate::policy::Dataplane {
    use crate::policy::Dataplane::*;
    if srv6_service(a).is_some() {
        return Srv6;
    }
    match a.ecomm.chunks_exact(8).find(|c| c[0] == 3 && c[1] == 0x0c).map(|c| c[7]) {
        Some(10) => Mpls,
        _ => Vxlan,
    }
}

/// Node targets say which routers a route is for (draft-ietf-idr-node-target-ext-comm).
pub fn node_target_ok(a: &Attrs, id: [u8; 4]) -> bool {
    let mut t = a.ecomm.chunks_exact(8).filter(|c| c[..2] == [1, 9]).peekable();
    t.peek().is_none() || t.any(|c| c[2..6] == id)
}

/// VNI in the first label of an EVPN discovery, MAC/IP or prefix route as received.
pub fn evpn_vni(raw: &[u8]) -> Option<u32> {
    let at = match raw.first()? {
        1 => 2 + 22,
        2 => 2 + 30 + *raw.get(31)? as usize / 8,
        5 => raw.len().checked_sub(3)?,
        _ => return None,
    };
    let b = raw.get(at..at + 3)?;
    Some(u32::from_be_bytes([0, b[0], b[1], b[2]]))
}

/// Set the gateway of an EVPN prefix route of the same address family.
pub fn set_evpn_gateway(a: &mut Attrs, g: IpAddr) {
    let gw = match g {
        IpAddr::V4(g) => g.octets().to_vec(),
        IpAddr::V6(g) => g.octets().to_vec(),
    };
    let mut raw = a.x().nlri.to_vec();
    // Type, length, RD, ESI, tag, length, prefix, gateway, label.
    if raw.first() == Some(&5) && raw.len() == 2 + 8 + 10 + 4 + 1 + 2 * gw.len() + 3 {
        let at = raw.len() - 3 - gw.len();
        raw[at..at + gw.len()].copy_from_slice(&gw);
        a.edit_extra(|x| x.nlri = Blob::new(&raw));
    }
}

/// Next hop in a characteristics attribute.
fn nhc_next_hop(v: &[u8]) -> Option<IpAddr> {
    match v.get(3)? {
        4 => Some(IpAddr::V4(<[u8; 4]>::try_from(v.get(4..8)?).ok()?.into())),
        16 => Some(IpAddr::V6(<[u8; 16]>::try_from(v.get(4..20)?).ok()?.into())),
        _ => None,
    }
}

/// Characteristics after the next hop, as (code, value).
pub fn nhc_tlvs(v: &[u8]) -> Vec<(u16, &[u8])> {
    let mut r = Rd(v.get(4 + v.get(3).copied().unwrap_or(0) as usize..).unwrap_or(&[]));
    let mut out = vec![];
    while let (Some(c), Some(l)) = (r.u16(), r.u16()) {
        let Some(b) = r.take(l as usize) else { break };
        out.push((c, b));
    }
    out
}

/// Number of next-next hops behind the next hop.
pub fn next_next_hops(a: &Attrs) -> Option<u64> {
    let v = a.other(NHC)?;
    nhc_tlvs(v).iter().find(|t| t.0 == NHC_NNHN).map(|t| (t.1.len() as u64 / 4).saturating_sub(1)).filter(|n| *n > 0)
}
