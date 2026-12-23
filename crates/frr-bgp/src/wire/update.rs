//! UPDATE messages: parsing into batches and building packed messages.

use super::{
    attr::{self, Attrs, EncodeCtx, ParseCtx},
    finish,
    nlri::{self, Family, Nlri},
    push_header, Notification, HEADER_LEN, MSG_UPDATE,
};
use std::ops::Range;

/// A consecutive run of NLRI with the same fate.
#[derive(Debug)]
pub enum Run {
    /// Attribute set, its hash, and the range of `Batch::nlri`.
    Announce(Family, Box<Attrs>, u64, Range<u32>),
    Withdraw(Family, Range<u32>),
    EndOfRib(Family),
    /// Route refresh received: (family, subtype).
    Refresh(Family, u8),
}

/// Parsed UPDATEs of one session, in order.
#[derive(Debug, Default)]
pub struct Batch {
    pub runs: Vec<Run>,
    pub nlri: Vec<Nlri>,
    pub updates: u32,
    /// Messages handled by treat-as-withdraw, with the last reason.
    pub errors: u32,
    pub last_error: Option<&'static str>,
}

/// Parse one UPDATE (header included) and append it to `b`.
pub fn parse(
    msg: &[u8],
    ctx: &ParseCtx,
    families: &[Family],
    addpath: &[Family],
    hash: impl Fn(&Attrs) -> u64,
    b: &mut Batch,
) -> Result<(), Notification> {
    let bad = || Notification::new(3, 1);
    let body = &msg[HEADER_LEN..];
    b.updates += 1;
    let wl = u16::from_be_bytes([body[0], body[1]]) as usize;
    let wd = body.get(2..2 + wl).ok_or_else(bad)?;
    let rest = &body[2 + wl..];
    if rest.len() < 2 {
        return Err(bad());
    }
    let al = u16::from_be_bytes([rest[0], rest[1]]) as usize;
    let at = rest.get(2..2 + al).ok_or_else(bad)?;
    let nl = &rest[2 + al..];
    if wl == 0 && al == 0 && nl.is_empty() {
        b.runs.push(Run::EndOfRib(Family::V4Unicast));
        return Ok(());
    }
    let ap = |f: Family| addpath.contains(&f);
    let mut withdraw = |b: &mut Batch, f: Family, data: &[u8]| -> Result<(), Notification> {
        let s = b.nlri.len() as u32;
        nlri::parse(f, ap(f), true, data, |n| b.nlri.push(n)).ok_or_else(|| Notification::new(3, 10))?;
        let e = b.nlri.len() as u32;
        if e > s {
            b.runs.push(Run::Withdraw(f, s..e));
        }
        Ok(())
    };
    let v4 = families.contains(&Family::V4Unicast);
    if !wd.is_empty() && v4 {
        withdraw(b, Family::V4Unicast, wd)?;
    }
    if al == 0 {
        // NLRI without attributes: mandatory attributes are missing.
        return if nl.is_empty() { Ok(()) } else { withdraw(b, Family::V4Unicast, nl) };
    }
    let mut p = attr::parse_attrs(at, ctx)?;
    if let Some((f, data)) = p.mp_unreach {
        if data.is_empty() && p.mp_reach.is_none() && nl.is_empty() && wl == 0 {
            b.runs.push(Run::EndOfRib(f));
            return Ok(());
        }
        if families.contains(&f) {
            withdraw(b, f, data)?;
        }
    }
    let mp = p.mp_reach.filter(|(f, _)| families.contains(f));
    if nl.is_empty() && mp.is_none() {
        return Ok(());
    }
    let missing = |t: u8| p.seen >> t & 1 == 0;
    let taw = p.treat_as_withdraw.or_else(|| {
        if missing(attr::ORIGIN) || missing(attr::AS_PATH) {
            Some("missing mandatory attribute")
        } else if !nl.is_empty() && missing(attr::NEXT_HOP) {
            Some("missing NEXT_HOP")
        } else if !ctx.ebgp && missing(attr::LOCAL_PREF) {
            // RFC 7606 7.5 asks for this only when malformed; be liberal.
            None
        } else {
            None
        }
    });
    if let Some(why) = taw {
        b.errors += 1;
        b.last_error = Some(why);
        if let Some((f, data)) = mp {
            withdraw(b, f, data)?;
        }
        if !nl.is_empty() && v4 {
            withdraw(b, Family::V4Unicast, nl)?;
        }
        return Ok(());
    }
    let mut announce = |b: &mut Batch, f: Family, data: &[u8], a: Attrs| -> Result<(), Notification> {
        let s = b.nlri.len() as u32;
        nlri::parse(f, ap(f), false, data, |n| b.nlri.push(n)).ok_or_else(|| Notification::new(3, 10))?;
        let e = b.nlri.len() as u32;
        if e > s {
            let h = hash(&a);
            b.runs.push(Run::Announce(f, Box::new(a), h, s..e));
        }
        Ok(())
    };
    if !nl.is_empty() && v4 {
        let mut a = p.attrs.clone();
        if mp.is_some() {
            // Both forms in one UPDATE: re-read the classic NEXT_HOP.
            if let Some(nh) = classic_next_hop(at) {
                a.nexthop = nh;
                a.edit_extra(|x| x.nh_ll = None);
            }
        }
        announce(b, Family::V4Unicast, nl, a)?;
    }
    if let Some((f, data)) = mp {
        announce(b, f, data, std::mem::take(&mut p.attrs))?;
    }
    Ok(())
}

fn classic_next_hop(mut at: &[u8]) -> Option<std::net::IpAddr> {
    while at.len() >= 3 {
        let (l, h) = if at[0] & 0x10 != 0 {
            (u16::from_be_bytes([at[2], *at.get(3)?]) as usize, 4)
        } else {
            (at[2] as usize, 3)
        };
        if at[1] == attr::NEXT_HOP {
            return Some(std::net::Ipv4Addr::from(<[u8; 4]>::try_from(at.get(h..h + 4)?).ok()?).into());
        }
        at = at.get(h + l..)?;
    }
    None
}

/// Packed UPDATE messages shared by all members of an update group.
#[derive(Default, Debug)]
pub struct Packed {
    pub data: Vec<u8>,
    /// Offsets of next hop values that each session replaces with its own address.
    pub nh_offsets: Vec<u32>,
    pub messages: u32,
}

/// Append UPDATEs announcing `items` with attributes `a`.
///
/// `write` appends the NLRI of one item. `self_nh`: the next hop is a
/// placeholder that is patched per session.
pub fn build_announce<T>(
    a: &Attrs,
    fam: Family,
    ctx: EncodeCtx,
    max: usize,
    self_nh: bool,
    items: &[T],
    mut write: impl FnMut(&T, &mut Vec<u8>),
    out: &mut Packed,
) {
    let mut attrs = Vec::with_capacity(256);
    let nh_in = attr::encode_attrs(a, fam, ctx, &mut attrs);
    let classic = attr::classic(fam, a.nexthop);
    let mut i = 0;
    let mut one = Vec::with_capacity(64);
    while i < items.len() {
        let start = out.data.len();
        push_header(&mut out.data, MSG_UPDATE);
        out.data.extend_from_slice(&[0, 0, 0, 0]);
        let at = out.data.len();
        let mut mp_len = 0;
        if !classic {
            let (afi, safi) = fam.afi_safi();
            out.data.extend_from_slice(&[0x90, attr::MP_REACH, 0, 0]);
            out.data.extend_from_slice(&afi.to_be_bytes());
            out.data.push(safi);
            out.data.push(0);
            let n0 = out.data.len();
            attr::mp_nexthop(a, fam, &mut out.data);
            let n = out.data.len();
            out.data[n0 - 1] = (n - n0) as u8;
            out.data.push(0);
            if self_nh && n > n0 {
                out.nh_offsets.push((n0 + if fam.vpn() { 8 } else { 0 }) as u32);
            }
            mp_len = at + 4;
        } else {
            if let (true, Some(o)) = (self_nh, nh_in) {
                out.nh_offsets.push((at + o) as u32);
            }
            out.data.extend_from_slice(&attrs);
            let al = (out.data.len() - at) as u16;
            out.data[at - 2..at].copy_from_slice(&al.to_be_bytes());
        }
        let budget = max - if classic { 0 } else { attrs.len() };
        let first = i;
        while i < items.len() {
            let before = out.data.len();
            if before - start + 40 <= budget {
                write(&items[i], &mut out.data);
                if out.data.len() - start > budget {
                    out.data.truncate(before);
                    break;
                }
            } else {
                one.clear();
                write(&items[i], &mut one);
                if before - start + one.len() > budget {
                    break;
                }
                out.data.extend_from_slice(&one);
            }
            i += 1;
        }
        if i == first {
            // Attributes leave no room for even one NLRI: cannot be advertised.
            out.data.truncate(start);
            while out.nh_offsets.last().is_some_and(|o| *o as usize >= start) {
                out.nh_offsets.pop();
            }
            return;
        }
        if !classic {
            let l = (out.data.len() - mp_len) as u16;
            out.data[mp_len - 2..mp_len].copy_from_slice(&l.to_be_bytes());
            out.data.extend_from_slice(&attrs);
            let al = (out.data.len() - at) as u16;
            out.data[at - 2..at].copy_from_slice(&al.to_be_bytes());
        }
        finish(&mut out.data, start);
        out.messages += 1;
    }
}

/// Append UPDATEs withdrawing `items`.
pub fn build_withdraw<T>(
    fam: Family,
    max: usize,
    items: &[T],
    mut write: impl FnMut(&T, &mut Vec<u8>),
    out: &mut Packed,
) {
    let mut i = 0;
    while i < items.len() {
        let start = out.data.len();
        push_header(&mut out.data, MSG_UPDATE);
        let classic = fam == Family::V4Unicast;
        out.data.extend_from_slice(&[0, 0]);
        let at = out.data.len();
        if !classic {
            let (afi, safi) = fam.afi_safi();
            out.data.extend_from_slice(&[0, 0, 0x90, attr::MP_UNREACH, 0, 0]);
            out.data.extend_from_slice(&afi.to_be_bytes());
            out.data.push(safi);
        }
        let first = i;
        while i < items.len() {
            let before = out.data.len();
            write(&items[i], &mut out.data);
            if out.data.len() - start + 2 > max {
                out.data.truncate(before);
                break;
            }
            i += 1;
        }
        if i == first {
            out.data.truncate(start);
            return;
        }
        let end = out.data.len();
        if classic {
            let l = (end - at) as u16;
            out.data[at - 2..at].copy_from_slice(&l.to_be_bytes());
            out.data.extend_from_slice(&[0, 0]);
        } else {
            out.data[at..at + 2].copy_from_slice(&((end - at - 2) as u16).to_be_bytes());
            out.data[at + 4..at + 6].copy_from_slice(&((end - at - 6) as u16).to_be_bytes());
        }
        finish(&mut out.data, start);
        out.messages += 1;
    }
}

pub fn end_of_rib(fam: Family) -> Vec<u8> {
    let mut v = super::begin(MSG_UPDATE);
    if fam == Family::V4Unicast {
        v.extend_from_slice(&[0; 4]);
    } else {
        let (afi, safi) = fam.afi_safi();
        v.extend_from_slice(&[0, 0, 0, 6, 0x80, attr::MP_UNREACH, 3]);
        v.extend_from_slice(&afi.to_be_bytes());
        v.push(safi);
    }
    finish(&mut v, 0);
    v
}

#[cfg(test)]
mod tests {
    use super::super::{aspath, nlri::{vpn_key, Key, Prefix, RouteDist, FAMILIES}};
    use super::*;

    fn split(p: &Packed, max: usize) -> Vec<&[u8]> {
        let (mut v, mut d) = (vec![], &p.data[..]);
        while !d.is_empty() {
            let (l, _) = super::super::parse_header(d, max).unwrap();
            v.push(&d[..l]);
            d = &d[l..];
        }
        v
    }
    fn attrs(nh: &str) -> Attrs {
        let mut a = Attrs {
            origin: 0,
            nexthop: nh.parse().unwrap(),
            med: 5,
            local_pref: 200,
            as_path: aspath::from_seq(&[65001, 400000]),
            flags: attr::F_MED | attr::F_LOCAL_PREF | attr::F_NEXTHOP | attr::F_ATOMIC,
            ..Default::default()
        };
        a.set_communities(vec![0xffffff01, 65001 << 16 | 5]);
        a.ecomm = Blob::new(&attr::parse_ecomm(2, "65001:7").unwrap());
        a.lcomm = Blob::new(&attr::parse_lcomm("1:2:3").unwrap());
        a.edit_extra(|x| {
            x.aggregator = Some((400000, [1, 1, 1, 1]));
            x.originator = Some([2, 2, 2, 2]);
            x.cluster = Blob::new(&[3, 3, 3, 3]);
            x.otc = Some(65001);
            x.aigp = Some(77);
            x.other = vec![(0xe0, 99, Blob::new(&[1, 2, 3]))];
        });
        a
    }
    use crate::blob::Blob;

    fn roundtrip(fam: Family, nh: &str, as4: bool, addpath: bool, max: usize, keys: Vec<Key>, label: u32) {
        let mut a = attrs(nh);
        let mut p = Packed::default();
        build_announce(&a, fam, EncodeCtx { as4, ibgp: true }, max, false, &keys, |k, o| {
            nlri::encode(fam, k.as_ref(), addpath.then_some(9), label, None, o)
        }, &mut p);
        let ctx = ParseCtx { as4, ..Default::default() };
        let ap = if addpath { vec![fam] } else { vec![] };
        let mut b = Batch::default();
        let msgs = split(&p, max);
        assert_eq!(msgs.len(), p.messages as usize);
        for m in msgs {
            parse(m, &ctx, &[fam], &ap, |_| 0, &mut b).unwrap();
        }
        assert_eq!(b.errors, 0, "{:?}", b.last_error);
        assert_eq!(b.nlri.iter().map(|n| n.key.clone()).collect::<Vec<_>>(), keys);
        a.weight = 0;
        for r in &b.runs {
            let Run::Announce(_, got, ..) = r else { panic!() };
            assert_eq!(**got, a);
        }
        // and withdraw
        let mut p = Packed::default();
        build_withdraw(fam, max, &keys, |k, o| nlri::encode(fam, k.as_ref(), addpath.then_some(9), 0x800000, None, o), &mut p);
        let mut b = Batch::default();
        for m in split(&p, max) {
            parse(m, &ctx, &[fam], &ap, |_| 0, &mut b).unwrap();
        }
        assert!(b.runs.iter().all(|r| matches!(r, Run::Withdraw(..))));
        assert_eq!(b.nlri.iter().map(|n| n.key.clone()).collect::<Vec<_>>(), keys);
    }

    #[test]
    fn announce_withdraw_roundtrip_all_ip_families() {
        let v4: Vec<Key> = (0..5000u32).map(|i| Key::V4((i << 8 | 10 << 24).to_be_bytes(), 24)).collect();
        let v6: Vec<Key> = (0..3000u128).map(|i| Key::V6((i << 80 | 0x2001 << 112).to_be_bytes(), 48)).collect();
        let rd: RouteDist = "1.2.3.4:5".parse().unwrap();
        let vpn4: Vec<Key> = (0..2000u32).map(|i| vpn_key(rd, &Prefix::new(std::net::Ipv4Addr::from(i << 12).into(), 20).unwrap())).collect();
        for as4 in [true, false] {
            for ap in [true, false] {
                roundtrip(Family::V4Unicast, "10.0.0.1", as4, ap, 4096, v4.clone(), 0);
                roundtrip(Family::V4Unicast, "2001:db8::1", as4, ap, 65535, v4.clone(), 0);
                roundtrip(Family::V6Unicast, "2001:db8::1", as4, ap, 4096, v6.clone(), 0);
                roundtrip(Family::V4Labeled, "10.0.0.1", as4, ap, 4096, v4.clone(), 0x641);
                roundtrip(Family::V4Vpn, "10.0.0.1", as4, ap, 4096, vpn4.clone(), 0x641);
            }
        }
    }

    #[test]
    fn eor() {
        for f in FAMILIES {
            let mut b = Batch::default();
            parse(&end_of_rib(f), &ParseCtx::default(), &FAMILIES, &[], |_| 0, &mut b).unwrap();
            assert!(matches!(b.runs[..], [Run::EndOfRib(g)] if g == f));
        }
    }

    #[test]
    fn rfc7606_treat_as_withdraw() {
        let mk = |attrs: &[u8]| {
            let mut m = super::super::begin(MSG_UPDATE);
            m.extend_from_slice(&[0, 0]);
            m.extend_from_slice(&(attrs.len() as u16).to_be_bytes());
            m.extend_from_slice(attrs);
            m.extend_from_slice(&[8, 10]);
            finish(&mut m, 0);
            m
        };
        let ctx = ParseCtx { as4: true, ebgp: true, ..Default::default() };
        let base = [0x40, 1, 1, 0, 0x40, 2, 6, 2, 1, 0, 0, 0, 5, 0x40, 3, 4, 10, 0, 0, 1];
        let run = |extra: &[u8]| {
            let mut b = Batch::default();
            parse(&mk(&[&base[..], extra].concat()), &ctx, &[Family::V4Unicast], &[], |_| 0, &mut b).unwrap();
            (matches!(b.runs[0], Run::Withdraw(..)), b.errors)
        };
        assert_eq!(run(&[]), (false, 0));
        assert_eq!(run(&[0x80, 4, 3, 0, 0, 0]), (true, 1)); // bad MED length
        assert_eq!(run(&[0xc0, 8, 3, 0, 0, 0]), (true, 1)); // bad communities length
        assert_eq!(run(&[0x40, 8, 4, 0, 0, 0, 1]), (true, 1)); // wrong flags
        assert_eq!(run(&[0xc0, 8, 200, 0]), (true, 1)); // overrun
        assert_eq!(run(&[0xc0, 7, 3, 0, 0, 0]), (false, 0)); // AGGREGATOR: discard
        // missing next hop
        let mut b = Batch::default();
        parse(&mk(&base[..13]), &ctx, &[Family::V4Unicast], &[], |_| 0, &mut b).unwrap();
        assert!(matches!(b.runs[0], Run::Withdraw(..)));
        // unknown well-known attribute resets the session
        let mut b = Batch::default();
        let e = parse(&mk(&[&base[..], &[0x40, 99, 0]].concat()), &ctx, &[Family::V4Unicast], &[], |_| 0, &mut b);
        assert_eq!(e.unwrap_err().sub, 2);
    }

    /// Mutated messages must never panic.
    #[test]
    fn fuzz_no_panic() {
        let mut p = Packed::default();
        let keys: Vec<Key> = (0..20u32).map(|i| Key::V4((i << 8).to_be_bytes(), 24)).collect();
        build_announce(&attrs("2001:db8::1"), Family::V4Unicast, EncodeCtx { as4: true, ibgp: true }, 4096, false, &keys,
            |k, o| nlri::encode(Family::V4Unicast, k.as_ref(), None, 0, None, o), &mut p);
        let mut s = 0x1234_5678_9abc_def1u64;
        let mut rnd = || {
            s ^= s << 13;
            s ^= s >> 7;
            s ^= s << 17;
            s as usize
        };
        for i in 0..200_000 {
            let mut m = p.data.clone();
            for _ in 0..1 + rnd() % 4 {
                let l = m.len();
                m[HEADER_LEN + rnd() % (l - HEADER_LEN)] = rnd() as u8;
            }
            let mut b = Batch::default();
            let ctx = ParseCtx { as4: i % 2 == 0, ebgp: i % 3 == 0, ..Default::default() };
            let ap: &[Family] = if i % 5 == 0 { &FAMILIES } else { &[] };
            let _ = parse(&m, &ctx, &FAMILIES, ap, |_| 0, &mut b);
        }
    }
}
