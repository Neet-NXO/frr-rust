//! Bodies of the basic LSA types of both versions, in common terms.

use crate::lsa::*;
use igp::wire::{Rd, Wr};
use rib_api::Prefix;
use std::net::IpAddr;

pub const LINK_P2P: u8 = 1;
pub const LINK_TRANSIT: u8 = 2;
pub const LINK_STUB: u8 = 3;
pub const LINK_VIRTUAL: u8 = 4;

/// Bits of a router LSA: area border, AS boundary, virtual link end, NSSA translator.
pub const R_B: u8 = 1;
pub const R_E: u8 = 2;
pub const R_V: u8 = 4;
pub const R_NT: u8 = 0x10;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RouterInfo {
    pub flags: u8,
    /// Version 3.
    pub options: u32,
}

/// A link of a router LSA.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Link {
    pub kind: u8,
    /// Neighbor's router id; version 3: also of the DR for transit links.
    pub peer: u32,
    /// Version 2: link id. Version 3: neighbor's interface id.
    pub id: u32,
    /// Version 2: link data. Version 3: our interface id.
    pub data: u32,
    pub metric: u32,
}

pub fn parse_router(v3: bool, b: &[u8]) -> Option<(RouterInfo, Vec<Link>)> {
    let mut r = Rd(b);
    let flags = r.u8()?;
    let mut links = vec![];
    if v3 {
        let options = r.u24()?;
        while !r.is_empty() {
            let kind = r.u8()?;
            r.u8()?;
            let metric = r.u16()? as u32;
            let (data, id, peer) = (r.u32()?, r.u32()?, r.u32()?);
            links.push(Link { kind, peer, id, data, metric });
        }
        return Some((RouterInfo { flags, options }, links));
    }
    r.u8()?;
    for _ in 0..r.u16()? {
        let (id, data) = (r.u32()?, r.u32()?);
        let (kind, tos, metric) = (r.u8()?, r.u8()?, r.u16()? as u32);
        r.take(tos as usize * 4)?;
        links.push(Link { kind, peer: id, id, data, metric });
    }
    Some((RouterInfo { flags, options: 0 }, links))
}

pub fn build_router(v3: bool, info: RouterInfo, links: &[Link]) -> Vec<u8> {
    let mut b = vec![info.flags];
    if v3 {
        b.p24(info.options);
        for l in links {
            b.p8(l.kind);
            b.p8(0);
            b.p16(l.metric as u16);
            b.p32(l.data);
            b.p32(l.id);
            b.p32(l.peer);
        }
    } else {
        b.p8(0);
        b.p16(links.len() as u16);
        for l in links {
            b.p32(l.id);
            b.p32(l.data);
            b.p8(l.kind);
            b.p8(0);
            b.p16(l.metric as u16);
        }
    }
    b
}

/// Version 2: mask. Version 3: options. Then the routers.
pub fn parse_network(_v3: bool, b: &[u8]) -> Option<(u32, Vec<u32>)> {
    let mut r = Rd(b);
    let first = r.u32()?;
    Some((first, std::iter::from_fn(|| r.u32()).collect()))
}

pub fn put_prefix(b: &mut Vec<u8>, p: &Prefix, options: u8, third: u16) {
    b.p8(p.len());
    b.p8(options);
    b.p16(third);
    put_addr(b, p);
}

fn put_addr(b: &mut Vec<u8>, p: &Prefix) {
    if let IpAddr::V6(a) = p.addr() {
        b.put(&a.octets()[..(p.len() as usize).div_ceil(32) * 4]);
    }
}

fn take_addr(r: &mut Rd, len: u8) -> Option<Prefix> {
    let n = (len as usize).div_ceil(32) * 4;
    if len > 128 {
        return None;
    }
    let mut a = [0; 16];
    a[..n].copy_from_slice(r.take(n)?);
    Some(Prefix::v6(u128::from_be_bytes(a), len))
}

/// Prefix, options, and the 16 bits behind them.
pub fn take_prefix(r: &mut Rd) -> Option<(Prefix, u8, u16)> {
    let (len, opt, third) = (r.u8()?, r.u8()?, r.u16()?);
    Some((take_addr(r, len)?, opt, third))
}

pub fn mask_len(m: u32) -> Option<u8> {
    (m.leading_ones() == m.count_ones()).then_some(m.count_ones() as u8)
}

pub fn parse_summary(v3: bool, k: &LsaKey, b: &[u8]) -> Option<(Prefix, u32)> {
    let mut r = Rd(b);
    if v3 {
        let m = r.u32()? & 0xff_ffff;
        let (p, opt, _) = take_prefix(&mut r)?;
        return (opt & v3::P_NU == 0).then_some((p, m));
    }
    let len = mask_len(r.u32()?)?;
    Some((Prefix::v4(k.id, len), r.u32()? & 0xff_ffff))
}

pub fn build_summary(v3: bool, p: &Prefix, metric: u32) -> Vec<u8> {
    let mut b = vec![];
    if v3 {
        b.p32(metric);
        put_prefix(&mut b, p, 0, 0);
    } else {
        b.p32(rib_api::mask4(u32::MAX, p.len()));
        b.p32(metric);
    }
    b
}

/// Router id of the AS boundary router and the metric.
pub fn parse_asbr_summary(v3: bool, k: &LsaKey, b: &[u8]) -> Option<(u32, u32)> {
    let mut r = Rd(b);
    r.u32()?;
    let m = r.u32()? & 0xff_ffff;
    Some((if v3 { r.u32()? } else { k.id }, m))
}

pub fn build_asbr_summary(v3: bool, rid: u32, options: u32, metric: u32) -> Vec<u8> {
    let mut b = vec![];
    b.p32(if v3 { options } else { 0 });
    b.p32(metric);
    if v3 {
        b.p32(rid);
    }
    b
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct External {
    pub prefix: Prefix,
    pub metric: u32,
    pub type2: bool,
    pub fwd: Option<IpAddr>,
    pub tag: u32,
    /// To be translated at the border of the NSSA.
    pub p_bit: bool,
}

pub fn parse_external(v3: bool, k: &LsaKey, options: u8, b: &[u8]) -> Option<External> {
    let mut r = Rd(b);
    if v3 {
        let w = r.u32()?;
        let flags = (w >> 24) as u8;
        let (prefix, opt, _) = take_prefix(&mut r)?;
        if opt & v3::P_NU != 0 {
            return None;
        }
        let fwd = if flags & 2 != 0 { Some(IpAddr::V6(r.u128()?.into())) } else { None };
        let tag = if flags & 1 != 0 { r.u32()? } else { 0 };
        return Some(External { prefix, metric: w & 0xff_ffff, type2: flags & 4 != 0, fwd, tag, p_bit: opt & v3::P_P != 0 });
    }
    let len = mask_len(r.u32()?)?;
    let (m, fwd, tag) = (r.u32()?, r.u32()?, r.u32()?);
    Some(External {
        prefix: Prefix::v4(k.id, len),
        metric: m & 0xff_ffff,
        type2: m >> 31 != 0,
        fwd: (fwd != 0).then(|| IpAddr::V4(fwd.into())),
        tag,
        p_bit: options as u32 & v2::O_NP != 0,
    })
}

pub fn build_external(v3: bool, x: &External) -> Vec<u8> {
    let mut b = vec![];
    if v3 {
        let flags = (x.type2 as u32) << 2 | (x.fwd.is_some() as u32) << 1 | (x.tag != 0) as u32;
        b.p32(flags << 24 | x.metric);
        put_prefix(&mut b, &x.prefix, if x.p_bit { v3::P_P } else { 0 }, 0);
        if let Some(IpAddr::V6(a)) = x.fwd {
            b.put(&a.octets());
        }
        if x.tag != 0 {
            b.p32(x.tag);
        }
        return b;
    }
    b.p32(rib_api::mask4(u32::MAX, x.prefix.len()));
    b.p32((x.type2 as u32) << 31 | x.metric);
    b.p32(match x.fwd {
        Some(IpAddr::V4(a)) => a.into(),
        _ => 0,
    });
    b.p32(x.tag);
    b
}

/// Referenced type, id, router, and the prefixes with options and metric.
#[allow(clippy::type_complexity)]
pub fn parse_intra(b: &[u8]) -> Option<(u16, u32, u32, Vec<(Prefix, u8, u32)>)> {
    let mut r = Rd(b);
    let n = r.u16()?;
    let (kind, id, adv) = (r.u16()?, r.u32()?, r.u32()?);
    let mut v = vec![];
    for _ in 0..n {
        let (p, o, m) = take_prefix(&mut r)?;
        v.push((p, o, m as u32));
    }
    Some((kind, id, adv, v))
}

pub fn build_intra(kind: u16, id: u32, adv: u32, list: &[(Prefix, u8, u32)]) -> Vec<u8> {
    let mut b = vec![];
    b.p16(list.len() as u16);
    b.p16(kind);
    b.p32(id);
    b.p32(adv);
    for (p, o, m) in list {
        put_prefix(&mut b, p, *o, (*m).min(0xffff) as u16);
    }
    b
}

/// Priority, options, link-local address, prefixes with options.
#[allow(clippy::type_complexity)]
pub fn parse_link(b: &[u8]) -> Option<(u8, u32, std::net::Ipv6Addr, Vec<(Prefix, u8)>)> {
    let mut r = Rd(b);
    let (prio, opt, ll, n) = (r.u8()?, r.u24()?, r.u128()?, r.u32()?);
    let mut v = vec![];
    for _ in 0..n {
        let (p, o, _) = take_prefix(&mut r)?;
        v.push((p, o));
    }
    Some((prio, opt, ll.into(), v))
}

pub fn build_link(prio: u8, options: u32, ll: std::net::Ipv6Addr, list: &[Prefix]) -> Vec<u8> {
    let mut b = vec![prio];
    b.p24(options);
    b.put(&ll.octets());
    b.p32(list.len() as u32);
    for p in list {
        put_prefix(&mut b, p, 0, 0);
    }
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trips() {
        let l = vec![Link { kind: 1, peer: 9, id: 9, data: 7, metric: 10 }, Link { kind: 3, peer: 1, id: 1, data: 0xffffff00, metric: 1 }];
        let i = RouterInfo { flags: 3, options: 0 };
        assert_eq!(parse_router(false, &build_router(false, i, &l)), Some((i, l.clone())));
        let i = RouterInfo { flags: 3, options: 0x13 };
        assert_eq!(parse_router(true, &build_router(true, i, &l)), Some((i, l)));
        for (v3, p, fwd) in [(false, "10.0.0.0/8", "1.2.3.4"), (true, "2001:db8::/33", "2001:db8::1")] {
            let prefix: Prefix = p.parse().unwrap();
            let k = LsaKey { kind: 5, id: if let IpAddr::V4(a) = prefix.addr() { a.into() } else { 3 }, adv: 1 };
            for fwd in [None, Some(fwd.parse().unwrap())] {
                let x = External { prefix, metric: 20, type2: true, fwd, tag: 77, p_bit: true };
                assert_eq!(parse_external(v3, &k, 8, &build_external(v3, &x)), Some(x));
            }
            assert_eq!(parse_summary(v3, &k, &build_summary(v3, &prefix, 5)), Some((prefix, 5)));
        }
        let list = vec![("2001:db8:1::/48".parse().unwrap(), 2, 7), ("::/0".parse().unwrap(), 0, 1)];
        assert_eq!(parse_intra(&build_intra(0x2001, 1, 2, &list)), Some((0x2001, 1, 2, list)));
        assert!(parse_intra(&[0, 9, 0, 0]).is_none());
    }
}
