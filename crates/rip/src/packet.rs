//! Packets of RIP versions 1 and 2, of RIPng, and authentication.

use proto_rt::auth;
use proto_rt::wire::{Rd, Wr};
use rib_api::Prefix;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const REQUEST: u8 = 1;
pub const RESPONSE: u8 = 2;
pub const INFINITY: u8 = 16;
pub const HEADER: usize = 4;
pub const ENTRY: usize = 20;
/// Entries in a RIP packet.
pub const MAX_ENTRIES: usize = 25;

const AF_INET: u16 = 2;
const AF_AUTH: u16 = 0xffff;
const AUTH_TRAILER: u16 = 1;
const AUTH_TEXT: u16 = 2;
const AUTH_MD5: u16 = 3;
const DIGEST: usize = 16;
/// Metric that marks an entry with the next hop of those that follow.
const NEXT_HOP: u8 = 0xff;

/// A route in a packet.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rte {
    pub prefix: Prefix,
    pub tag: u16,
    pub metric: u8,
    /// `None`: the sender of the packet.
    pub nexthop: Option<IpAddr>,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum AuthMode {
    #[default]
    None,
    Text,
    Md5 {
        /// Give the length of the digest as RFC 2082 does, not as old versions of
        /// ripd and other implementations do.
        rfc: bool,
    },
}

/// The password, padded with zeros, and the number of the key.
pub type Secret = (u8, [u8; 16]);

/// Command and version. `None`: not a valid packet.
pub fn header(p: &[u8]) -> Option<(u8, u8)> {
    (p.len() >= HEADER && (p.len() - HEADER).is_multiple_of(ENTRY)).then(|| (p[0], p[1]))
}

fn start(command: u8, version: u8) -> Vec<u8> {
    vec![command, version, 0, 0]
}

/// A request for the whole table: a single entry of no family, infinitely far.
pub fn whole_table(v6: bool, version: u8) -> Vec<u8> {
    let mut o = start(REQUEST, version);
    o.extend([0; ENTRY - 1]);
    o.push(INFINITY);
    debug_assert!(v6 || o.len() == HEADER + ENTRY);
    o
}

/// Is this all of a request, apart from authentication, one for the whole table?
pub fn wants_all(v6: bool, entries: &[u8]) -> bool {
    let e = entries;
    e.len() == ENTRY
        && e[ENTRY - 1] == INFINITY
        && if v6 {
            e[..ENTRY - 1].iter().all(|b| *b == 0)
        } else {
            e[..2] == [0, 0] && e[16..19] == [0; 3]
        }
}

/// Fill in the metrics of a request for certain routes.
pub fn answer(v6: bool, version: u8, entries: &[u8], metric: impl Fn(&Prefix) -> u8) -> Vec<u8> {
    let mut o = start(RESPONSE, version);
    for e in entries.chunks_exact(ENTRY) {
        let at = o.len();
        o.extend_from_slice(e);
        let p = if v6 {
            let a: [u8; 16] = e[..16].try_into().unwrap();
            Prefix::v6(u128::from_be_bytes(a), e[18])
        } else {
            let w = |i: usize| u32::from_be_bytes(e[i..i + 4].try_into().unwrap());
            Prefix::v4(w(4), w(8).leading_ones() as u8)
        };
        o[at + 16..at + 19].copy_from_slice(if v6 { &e[16..19] } else { &[0; 3] });
        o[at + 19] = metric(&p);
    }
    o
}

// ---- IPv4 ----

/// Length of the class A, B or C network an address is in.
pub fn class_len(a: Ipv4Addr) -> u8 {
    match a.octets()[0] {
        0..=127 => 8,
        128..=191 => 16,
        _ => 24,
    }
}

/// Are packets without masks sent from this address about its subnets?
fn subnetted(ifaddr: (Ipv4Addr, u8)) -> Option<Prefix> {
    let class = class_len(ifaddr.0);
    (ifaddr.1 > class).then(|| Prefix::new(ifaddr.0.into(), class))
}

/// The mask that a route without one has, seen from an interface with this address.
fn guess_len(a: Ipv4Addr, ifaddr: (Ipv4Addr, u8)) -> Option<u8> {
    let fits = |l: u8| Prefix::new(a.into(), l).addr() == a;
    if subnetted(ifaddr).is_some_and(|c| c.contains(a.into())) {
        return Some(if fits(ifaddr.1) { ifaddr.1 } else { 32 });
    }
    Some(class_len(a)).filter(|l| fits(*l))
}

/// May the route be in a version 1 packet sent from this address?
pub fn v1_can_carry(p: &Prefix, ifaddr: (Ipv4Addr, u8)) -> bool {
    let IpAddr::V4(a) = p.addr() else {
        return false;
    };
    if a.is_unspecified() {
        return p.is_default();
    }
    guess_len(a, ifaddr) == Some(p.len())
}

fn destination_ok(a: Ipv4Addr) -> bool {
    a.is_unspecified() || !(a.octets()[0] == 0 || a.is_loopback() || a.octets()[0] >= 224)
}

/// The routes in a response, and how many entries were bad.
pub fn parse_v4(version: u8, entries: &[u8], ifaddr: (Ipv4Addr, u8)) -> (Vec<Rte>, u32) {
    let mut v = Vec::with_capacity(entries.len() / ENTRY);
    let mut bad = 0;
    for e in entries.chunks_exact(ENTRY) {
        match v4_entry(version, e, ifaddr) {
            Ok(Some(r)) => v.push(r),
            Ok(None) => {}
            Err(()) => bad += 1,
        }
    }
    (v, bad)
}

fn v4_entry(version: u8, e: &[u8], ifaddr: (Ipv4Addr, u8)) -> Result<Option<Rte>, ()> {
    let mut r = Rd(e);
    let mut u32s = || r.u32().map_err(|_| ());
    let head = u32s()?;
    let (addr, mask, nexthop) = (Ipv4Addr::from(u32s()?), u32s()?, Ipv4Addr::from(u32s()?));
    let metric = u32s()?;
    let tag = head as u16;
    if (head >> 16) as u16 != AF_INET || (version == 1 && tag != 0) {
        return Ok(None);
    }
    if !destination_ok(addr)
        || !(1..=INFINITY as u32).contains(&metric)
        || (version == 1 && !nexthop.is_unspecified())
    {
        return Err(());
    }
    if nexthop.is_multicast() {
        return Ok(None);
    }
    let len = if addr.is_unspecified() {
        0
    } else if version == 1 || mask == 0 {
        match guess_len(addr, ifaddr) {
            Some(l) => l,
            None => return Ok(None),
        }
    } else {
        let l = mask.leading_ones();
        if mask.count_ones() != l {
            return Err(());
        }
        l as u8
    };
    let prefix = Prefix::new(addr.into(), len);
    if prefix.addr() != addr {
        return Err(());
    }
    let nexthop = (!nexthop.is_unspecified()).then_some(nexthop.into());
    Ok(Some(Rte {
        prefix,
        tag,
        metric: metric as u8,
        nexthop,
    }))
}

fn put_v4(o: &mut Vec<u8>, version: u8, r: &Rte) {
    let v2 = version != 1;
    let mask = if r.prefix.is_default() {
        0
    } else {
        u32::MAX << (32 - r.prefix.len() as u32)
    };
    let nexthop = r
        .nexthop
        .filter(|_| v2)
        .unwrap_or(Ipv4Addr::UNSPECIFIED.into());
    o.p16(AF_INET)
        .p16(if v2 { r.tag } else { 0 })
        .addr(r.prefix.addr());
    o.p32(if v2 { mask } else { 0 })
        .addr(nexthop)
        .p32(r.metric as u32);
}

/// Whole responses with these routes. `seq` is for MD5.
pub fn responses_v4(
    version: u8,
    routes: &[Rte],
    mode: AuthMode,
    secret: Secret,
    seq: u32,
) -> Vec<Vec<u8>> {
    let mode = if version == 1 { AuthMode::None } else { mode };
    let max = MAX_ENTRIES
        - match mode {
            AuthMode::None => 0,
            AuthMode::Text => 1,
            AuthMode::Md5 { .. } => 2,
        };
    let entries = |c: &[Rte]| {
        let mut b = Vec::with_capacity(c.len() * ENTRY);
        c.iter().for_each(|r| put_v4(&mut b, version, r));
        b
    };
    routes
        .chunks(max)
        .map(|c| sealed(&start(RESPONSE, version), &entries(c), mode, secret, seq))
        .collect()
}

/// A packet with authentication.
pub fn sealed(head: &[u8], entries: &[u8], mode: AuthMode, (id, key): Secret, seq: u32) -> Vec<u8> {
    let mut o = head[..HEADER].to_vec();
    match mode {
        AuthMode::None => o.extend(entries),
        AuthMode::Text => {
            o.p16(AF_AUTH).p16(AUTH_TEXT).bytes(&key).bytes(entries);
        }
        AuthMode::Md5 { rfc } => {
            let len = HEADER + ENTRY + entries.len();
            o.p16(AF_AUTH)
                .p16(AUTH_MD5)
                .p16(len as u16)
                .p8(id)
                .p8(if rfc { DIGEST } else { ENTRY } as u8);
            o.p32(seq)
                .p64(0)
                .bytes(entries)
                .p16(AF_AUTH)
                .p16(AUTH_TRAILER);
            let d = auth::md5(&[&o, &key]);
            o.bytes(&d);
        }
    }
    o
}

/// What the first entry says about authentication.
#[derive(Debug, PartialEq, Eq)]
pub enum Claim<'a> {
    None,
    Text(&'a [u8]),
    /// Key and sequence number.
    Md5(u8, u32),
}

/// The entries without those for authentication, and what is claimed.
pub fn split_auth(p: &[u8]) -> Option<(&[u8], Claim<'_>)> {
    let e = &p[HEADER..];
    if e.len() < ENTRY || e[..2] != AF_AUTH.to_be_bytes() {
        return Some((e, Claim::None));
    }
    match u16::from_be_bytes([e[2], e[3]]) {
        AUTH_TEXT => Some((&e[ENTRY..], Claim::Text(&e[4..ENTRY]))),
        AUTH_MD5 => {
            let mut r = Rd(&e[4..]);
            let (len, id, alen, seq) = (
                r.u16().ok()? as usize,
                r.u8().ok()?,
                r.u8().ok()?,
                r.u32().ok()?,
            );
            let sound = (alen as usize == DIGEST || alen as usize == ENTRY)
                && len >= HEADER + ENTRY
                && (len - HEADER).is_multiple_of(ENTRY)
                && p.len() >= len + 4 + DIGEST;
            sound.then(|| (&p[HEADER + ENTRY..len], Claim::Md5(id, seq)))
        }
        _ => None,
    }
}

/// To be called only if [`split_auth`] found MD5.
pub fn md5_correct(p: &[u8], key: &[u8; 16]) -> bool {
    let len = u16::from_be_bytes([p[HEADER + 4], p[HEADER + 5]]) as usize;
    let (signed, rest) = p.split_at(len + 4);
    auth::equal(&auth::md5(&[signed, key]), &rest[..DIGEST])
}

// ---- IPv6 ----

pub fn parse_v6(entries: &[u8]) -> (Vec<Rte>, u32) {
    let mut v = Vec::with_capacity(entries.len() / ENTRY);
    let mut bad = 0;
    let mut nexthop = None;
    for e in entries.chunks_exact(ENTRY) {
        let a: [u8; 16] = e[..16].try_into().unwrap();
        let (a, tag, len, metric) = (
            Ipv6Addr::from(a),
            u16::from_be_bytes([e[16], e[17]]),
            e[18],
            e[19],
        );
        if metric == NEXT_HOP {
            // Anything but a link-local address means the sender.
            nexthop = proto_rt::ifaces::is_link_local(a).then_some(a.into());
            continue;
        }
        let bits = Prefix::new(a.into(), len);
        if !(1..=INFINITY).contains(&metric)
            || len > 128
            || a.is_multicast()
            || proto_rt::ifaces::is_link_local(a)
            || a.is_loopback()
            || bits.addr() != a
        {
            bad += 1;
            continue;
        }
        v.push(Rte {
            prefix: bits,
            tag,
            metric,
            nexthop,
        });
    }
    (v, bad)
}

/// Responses that fit into `mtu`. Routes with the same next hop go together.
pub fn responses_v6(routes: &mut [Rte], mtu: usize) -> Vec<Vec<u8>> {
    let max = ((mtu.clamp(1280, 9000) - 48 - HEADER) / ENTRY).max(2);
    routes.sort_by_key(|r| r.nexthop);
    let mut all = vec![];
    let mut cur = start(RESPONSE, 1);
    let mut hop: Option<IpAddr> = None;
    for r in routes.iter() {
        let room = max - (cur.len() - HEADER) / ENTRY;
        if room == 0 || (room == 1 && r.nexthop != hop) {
            all.push(std::mem::replace(&mut cur, start(RESPONSE, 1)));
            hop = None;
        }
        if r.nexthop != hop {
            cur.addr(r.nexthop.unwrap_or(Ipv6Addr::UNSPECIFIED.into()))
                .p16(0)
                .p8(0)
                .p8(NEXT_HOP);
            hop = r.nexthop;
        }
        cur.addr(r.prefix.addr())
            .p16(r.tag)
            .p8(r.prefix.len())
            .p8(r.metric);
    }
    if cur.len() > HEADER {
        all.push(cur);
    }
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rte(p: &str, metric: u8, nexthop: Option<&str>) -> Rte {
        Rte {
            prefix: p.parse().unwrap(),
            tag: 7,
            metric,
            nexthop: nexthop.map(|n| n.parse().unwrap()),
        }
    }

    const HERE: (Ipv4Addr, u8) = (Ipv4Addr::new(10, 1, 1, 1), 24);

    #[test]
    fn version_2() {
        let v = vec![
            rte("10.0.0.0/8", 1, None),
            rte("0.0.0.0/0", 16, Some("192.0.2.1")),
            rte("192.0.2.1/32", 3, None),
        ];
        let p = responses_v4(2, &v, AuthMode::None, (0, [0; 16]), 0);
        assert_eq!(p.len(), 1);
        assert_eq!(header(&p[0]), Some((RESPONSE, 2)));
        assert_eq!(
            p[0][4..24],
            [0, 2, 0, 7, 10, 0, 0, 0, 255, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]
        );
        assert_eq!(parse_v4(2, &p[0][HEADER..], HERE), (v, 0));
        assert_eq!(header(&p[0][..23]), None);
        assert_eq!(header(&[1, 2, 0]), None);
    }

    #[test]
    fn wrong_entries() {
        let good = responses_v4(
            2,
            &[rte("10.0.0.0/8", 1, None)],
            AuthMode::None,
            (0, [0; 16]),
            0,
        )
        .remove(0);
        // Each: what to write where, and whether that counts as bad.
        for (at, bytes, bad) in [
            (1, &[3][..], 0),
            (4, &[127], 1),
            (4, &[0, 1], 1),
            (4, &[224], 1),
            (5, &[1], 1),
            (8, &[255, 0, 255, 0], 1),
            (12, &[224, 0, 0, 1], 0),
            (19, &[0], 1),
            (19, &[17], 1),
            (16, &[1], 1),
        ] {
            let mut e = good[HEADER..].to_vec();
            e[at..at + bytes.len()].copy_from_slice(bytes);
            assert_eq!(parse_v4(2, &e, HERE), (vec![], bad), "{at} {bytes:?}");
        }
        let v6 = |p: &str, m| responses_v6(&mut [rte(p, m, None)], 1500).remove(0);
        for p in [
            v6("ff02::/16", 1),
            v6("fe80::/64", 1),
            v6("::1/128", 1),
            v6("2001:db8::/32", 0),
            v6("2001:db8::/32", 17),
        ] {
            assert_eq!(parse_v6(&p[HEADER..]), (vec![], 1), "{p:?}");
        }
        let mut p = v6("2001:db8::/32", 1);
        p[HEADER + 18] = 16;
        assert_eq!(parse_v6(&p[HEADER..]).1, 1);
        p[HEADER + 18] = 129;
        assert_eq!(parse_v6(&p[HEADER..]).1, 1);
    }

    #[test]
    fn version_1() {
        // Subnets of our network have our mask, others the one of their class.
        for (p, ok) in [
            ("10.1.7.0/24", true),
            ("10.1.7.0/25", false),
            ("10.1.7.1/32", true),
            ("10.0.0.0/8", false),
            ("172.16.0.0/16", true),
            ("172.16.1.0/24", false),
            ("192.0.2.0/24", true),
            ("0.0.0.0/0", true),
        ] {
            let r = Rte {
                tag: 0,
                ..rte(p, 2, None)
            };
            assert_eq!(v1_can_carry(&r.prefix, HERE), ok, "{p}");
            if ok {
                let b = responses_v4(1, &[r], AuthMode::Text, (0, [1; 16]), 0).remove(0);
                assert_eq!(b.len(), HEADER + ENTRY);
                assert_eq!(b[12..20], [0; 8]);
                assert_eq!(parse_v4(1, &b[HEADER..], HERE), (vec![r], 0));
            }
        }
        // Not subnetted: the network as a whole.
        assert!(v1_can_carry(&"10.0.0.0/8".parse().unwrap(), (HERE.0, 8)));
    }

    #[test]
    fn authentication() {
        let many: Vec<Rte> = (0..30)
            .map(|i| rte(&format!("10.{i}.0.0/16"), 1, None))
            .collect();
        let mut key = [0; 16];
        key[..6].copy_from_slice(b"secret");
        let text = responses_v4(2, &many, AuthMode::Text, (0, key), 0);
        assert_eq!(
            text.iter().map(|p| p.len()).collect::<Vec<_>>(),
            [504, 4 + 20 * 7]
        );
        let (e, c) = split_auth(&text[0]).unwrap();
        assert_eq!(c, Claim::Text(&key));
        assert_eq!(parse_v4(2, e, HERE).0, many[..24]);
        for rfc in [false, true] {
            let md5 = responses_v4(2, &many, AuthMode::Md5 { rfc }, (5, key), 99);
            assert_eq!(md5.len(), 2);
            assert_eq!(md5[0][4 + 7], if rfc { 16 } else { 20 });
            for (p, part) in md5.iter().zip(many.chunks(23)) {
                assert!(p.len() <= 512);
                let (e, c) = split_auth(p).unwrap();
                assert_eq!(c, Claim::Md5(5, 99));
                assert_eq!(parse_v4(2, e, HERE).0, part);
                assert!(md5_correct(p, &key));
                assert!(!md5_correct(p, &[1; 16]));
                let mut wrong = p.clone();
                wrong[40] ^= 1;
                assert!(!md5_correct(&wrong, &key));
                // Wrong lengths must not lead anywhere.
                for l in [0u16, 3, 20, 24 + 1, 1000, 65535] {
                    wrong[8..10].copy_from_slice(&l.to_be_bytes());
                    assert_eq!(split_auth(&wrong), None);
                }
            }
        }
        let plain = responses_v4(2, &many, AuthMode::None, (0, key), 0);
        assert_eq!(plain[0].len(), 504);
        assert_eq!(split_auth(&plain[0]).unwrap().1, Claim::None);
    }

    #[test]
    fn requests() {
        for v6 in [false, true] {
            let r = whole_table(v6, 2);
            assert_eq!(r.len(), 24);
            assert!(wants_all(v6, &r[HEADER..]));
            assert!(!wants_all(v6, &[&r[HEADER..], &r[HEADER..]].concat()));
            assert!(!wants_all(v6, &[]));
        }
        let q = responses_v4(
            2,
            &[rte("10.0.0.0/8", 1, None), rte("11.0.0.0/8", 1, None)],
            AuthMode::None,
            (0, [0; 16]),
            0,
        )
        .remove(0);
        assert!(!wants_all(false, &q[HEADER..]));
        let ten: Prefix = "10.0.0.0/8".parse().unwrap();
        let a = answer(false, 2, &q[HEADER..], |p| if *p == ten { 5 } else { 16 });
        assert_eq!(
            parse_v4(2, &a[HEADER..], HERE)
                .0
                .iter()
                .map(|r| r.metric)
                .collect::<Vec<_>>(),
            [5, 16]
        );
        let q = responses_v6(&mut [rte("2001:db8::/32", 1, None)], 1500).remove(0);
        let a = answer(
            true,
            1,
            &q[HEADER..],
            |p| if p.len() == 32 { 4 } else { 16 },
        );
        assert_eq!(parse_v6(&a[HEADER..]).0[0], rte("2001:db8::/32", 4, None));
    }

    #[test]
    fn ripng() {
        let mut v = vec![
            rte("2001:db8:2::/48", 2, Some("fe80::5")),
            rte("2001:db8::/32", 1, None),
            rte("::/0", 16, Some("fe80::5")),
        ];
        let p = responses_v6(&mut v, 1500);
        assert_eq!((p.len(), p[0].len()), (1, HEADER + 4 * ENTRY));
        assert_eq!(parse_v6(&p[0][HEADER..]), (v, 0));
        // The next hop is repeated in every packet.
        let mut v: Vec<Rte> = (0..200)
            .map(|i| rte(&format!("2001:db8:{i:x}::/48"), 1, Some("fe80::9")))
            .collect();
        let p = responses_v6(&mut v, 1500);
        assert!(p.iter().all(|p| p.len() <= 1500 - 48));
        let all: Vec<Rte> = p.iter().flat_map(|p| parse_v6(&p[HEADER..]).0).collect();
        assert_eq!(all, v);
    }

    #[test]
    fn garbage() {
        let mut r = proto_rt::Rng::new(1);
        for i in 0..20000 {
            let mut p: Vec<u8> = (0..HEADER + ENTRY * (i % 6))
                .map(|_| r.u64() as u8)
                .collect();
            if p.len() > 8 && i % 2 == 0 {
                p[4..10].copy_from_slice(&[255, 255, 0, 3, 0, r.u64() as u8]);
            }
            if let Some((e, c)) = split_auth(&p) {
                if let Claim::Md5(..) = c {
                    md5_correct(&p, &[0; 16]);
                }
                for v in [1, 2] {
                    parse_v4(v, e, HERE);
                }
                parse_v6(e);
                answer(true, 1, e, |_| 1);
                answer(false, 1, e, |_| 1);
            }
        }
    }
}
