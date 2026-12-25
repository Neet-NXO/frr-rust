//! Packets of RFC 8966, with the extensions for round trip times (RFC 9616) and diversity.

use proto_rt::wire::{Malformed, Parse, Rd, Wr};
use rib_api::Prefix;
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub const PORT: u16 = 6696;
pub const GROUP: Ipv6Addr = Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6);
/// A metric or cost that means "unreachable".
pub const INFINITY: u16 = 0xffff;
const MAGIC: u8 = 42;
const VERSION: u8 = 2;
const HEADER: usize = 4;
/// So many radio channels are remembered of a route.
pub const CHANNELS: usize = 8;

mod tlv {
    pub const PAD1: u8 = 0;
    pub const PADN: u8 = 1;
    pub const ACK_REQUEST: u8 = 2;
    pub const ACK: u8 = 3;
    pub const HELLO: u8 = 4;
    pub const IHU: u8 = 5;
    pub const ROUTER_ID: u8 = 6;
    pub const NEXT_HOP: u8 = 7;
    pub const UPDATE: u8 = 8;
    pub const ROUTE_REQUEST: u8 = 9;
    pub const SEQNO_REQUEST: u8 = 10;
}

mod sub {
    pub const PAD1: u8 = 0;
    pub const DIVERSITY: u8 = 2;
    pub const TIMESTAMP: u8 = 3;
    /// Those who do not know such a one must ignore the whole message.
    pub const MANDATORY: u8 = 0x80;
}

const UNICAST: u16 = 0x8000;
const SET_PREFIX: u8 = 0x80;
const SET_ID: u8 = 0x40;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Default, serde::Serialize, serde::Deserialize)]
pub struct RouterId(pub [u8; 8]);

impl std::fmt::Display for RouterId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        self.0.iter().enumerate().try_for_each(|(i, b)| write!(f, "{}{b:02x}", if i == 0 { "" } else { ":" }))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Update {
    /// `None`: everything that the sender has announced. Only with an infinite metric.
    pub prefix: Option<Prefix>,
    /// Only missing if the metric is infinite, as is the next hop.
    pub id: Option<RouterId>,
    pub nexthop: Option<IpAddr>,
    /// Hundredths of a second.
    pub interval: u16,
    pub seqno: u16,
    pub metric: u16,
    /// Filled with zeros.
    pub channels: [u8; CHANNELS],
}

/// Intervals are in hundredths of a second.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Msg {
    AckRequest { nonce: u16, interval: u16 },
    Ack { nonce: u16 },
    /// `sent`: microseconds on the sender's clock.
    Hello { unicast: bool, seqno: u16, interval: u16, sent: Option<u32> },
    /// `addr`: `None` means whoever receives it. `times`: when the last hello was sent, and
    /// when it was received.
    Ihu { addr: Option<IpAddr>, rxcost: u16, interval: u16, times: Option<(u32, u32)> },
    Update(Update),
    /// `None`: all routes.
    RouteRequest(Option<Prefix>),
    SeqnoRequest { prefix: Prefix, seqno: u16, hops: u8, id: RouterId },
}

/// Family of addresses: 0 any, 1 IPv4, 2 IPv6, 3 link-local IPv6.
fn family(a: IpAddr) -> u8 {
    match a {
        IpAddr::V4(_) => 1,
        IpAddr::V6(a) if a.segments()[..4] == [0xfe80, 0, 0, 0] => 3,
        IpAddr::V6(_) => 2,
    }
}

fn put_addr(o: &mut Vec<u8>, a: IpAddr) {
    match a {
        IpAddr::V4(a) => o.bytes(&a.octets()),
        IpAddr::V6(v) if family(a) == 3 => o.bytes(&v.octets()[8..]),
        IpAddr::V6(v) => o.bytes(&v.octets()),
    };
}

fn octets(a: IpAddr) -> Vec<u8> {
    match a {
        IpAddr::V4(a) => a.octets().into(),
        IpAddr::V6(a) => a.octets().into(),
    }
}

/// Ok(None): a family that we do not know, or any.
fn get_addr(r: &mut Rd, family: u8) -> Parse<Option<IpAddr>> {
    Ok(match family {
        1 => Some(r.ipv4()?.into()),
        2 => Some(Ipv6Addr::from(r.array::<16>()?).into()),
        3 => {
            let mut a = [0; 16];
            (a[0], a[1]) = (0xfe, 0x80);
            a[8..].copy_from_slice(&r.array::<8>()?);
            Some(Ipv6Addr::from(a).into())
        }
        _ => None,
    })
}

/// `default`: what the omitted bytes are taken from.
fn get_prefix(r: &mut Rd, family: u8, len: u8, omitted: usize, default: Option<[u8; 16]>) -> Parse<(Prefix, [u8; 16])> {
    let max = if family == 1 { 32 } else { 128 };
    let n = (len as usize).div_ceil(8);
    if !(1..=3).contains(&family) || len > max || omitted > 16 || (omitted > 0 && default.is_none()) {
        return Err(Malformed);
    }
    let mut a = [0; 16];
    a[..omitted].copy_from_slice(&default.unwrap_or_default()[..omitted]);
    if family == 3 {
        // Link-local routes make no sense, but the rest of the packet may.
        r.take(n.saturating_sub(8))?;
        return Err(Malformed);
    }
    let rest = r.take(n.saturating_sub(omitted))?;
    if n > omitted {
        a[omitted..n].copy_from_slice(rest);
    }
    let addr: IpAddr = if family == 1 { Ipv4Addr::new(a[0], a[1], a[2], a[3]).into() } else { Ipv6Addr::from(a).into() };
    Ok((Prefix::new(addr, len), a))
}

/// What sub-messages say that we know.
#[derive(Default)]
struct Extra {
    channels: [u8; CHANNELS],
    times: Vec<u32>,
}

/// Ok(None): something mandatory that we do not know.
fn extra(mut r: Rd) -> Parse<Option<Extra>> {
    let mut e = Extra::default();
    while !r.is_empty() {
        let t = r.u8()?;
        if t == sub::PAD1 {
            continue;
        }
        let n = r.u8()? as usize;
        let mut v = r.sub(n)?;
        match t {
            sub::DIVERSITY => {
                let n = n.min(CHANNELS);
                e.channels[..n].copy_from_slice(v.take(n)?);
            }
            sub::TIMESTAMP => {
                while v.len() >= 4 {
                    e.times.push(v.u32()?);
                }
            }
            t if t & sub::MANDATORY != 0 => return Ok(None),
            _ => {}
        }
    }
    Ok(Some(e))
}

/// What earlier messages of a packet mean for later ones.
#[derive(Default)]
struct State {
    id: Option<RouterId>,
    v4_hop: Option<IpAddr>,
    v6_hop: Option<IpAddr>,
    v4: Option<[u8; 16]>,
    v6: Option<[u8; 16]>,
}

/// The messages of a packet. Those that make no sense are left out.
pub fn decode(b: &[u8], from: Ipv6Addr) -> Result<Vec<Msg>, &'static str> {
    if b.len() < HEADER || b[0] != MAGIC || b[1] != VERSION {
        return Err("not a Babel packet");
    }
    let n = u16::from_be_bytes([b[2], b[3]]) as usize;
    // What follows the body is a trailer.
    let mut r = Rd(b.get(HEADER..HEADER + n).ok_or("truncated")?);
    let mut s = State { v6_hop: Some(from.into()), ..State::default() };
    let mut out = vec![];
    while let Ok(t) = r.u8() {
        if t == tlv::PAD1 {
            continue;
        }
        let v = r.u8().and_then(|n| r.sub(n as usize)).map_err(|_| "truncated message")?;
        if t != tlv::PADN {
            if let Ok(Some(m)) = message(t, v, &mut s) {
                out.push(m);
            }
        }
    }
    Ok(out)
}

fn message(t: u8, mut r: Rd, s: &mut State) -> Parse<Option<Msg>> {
    let bad_id = |i: &RouterId| i.0 == [0; 8] || i.0 == [255; 8];
    let m = match t {
        tlv::ACK_REQUEST => {
            r.u16()?;
            Msg::AckRequest { nonce: r.u16()?, interval: r.u16()? }
        }
        tlv::ACK => Msg::Ack { nonce: r.u16()? },
        tlv::HELLO => {
            let (flags, seqno, interval) = (r.u16()?, r.u16()?, r.u16()?);
            let Some(e) = extra(r)? else { return Ok(None) };
            return Ok(Some(Msg::Hello { unicast: flags & UNICAST != 0, seqno, interval, sent: e.times.first().copied() }));
        }
        tlv::IHU => {
            let (f, _, rxcost, interval) = (r.u8()?, r.u8()?, r.u16()?, r.u16()?);
            let addr = get_addr(&mut r, f)?;
            if addr.is_none() && f != 0 {
                return Ok(None);
            }
            let Some(e) = extra(r)? else { return Ok(None) };
            let times = if let [a, b, ..] = e.times[..] { Some((a, b)) } else { None };
            return Ok(Some(Msg::Ihu { addr, rxcost, interval, times }));
        }
        tlv::ROUTER_ID => {
            r.u16()?;
            s.id = Some(RouterId(r.array()?)).filter(|i| !bad_id(i));
            return Ok(None);
        }
        tlv::NEXT_HOP => {
            let (f, _) = (r.u8()?, r.u8()?);
            match get_addr(&mut r, f)? {
                Some(a) if a.is_ipv4() => s.v4_hop = Some(a),
                Some(a) => s.v6_hop = Some(a),
                None => {}
            }
            return Ok(None);
        }
        tlv::UPDATE => {
            let (f, flags, len, omitted) = (r.u8()?, r.u8()?, r.u8()?, r.u8()? as usize);
            let (interval, seqno, metric) = (r.u16()?, r.u16()?, r.u16()?);
            let default = if f == 1 { &mut s.v4 } else { &mut s.v6 };
            let prefix = if f == 0 {
                if metric != INFINITY || len != 0 {
                    return Err(Malformed);
                }
                None
            } else {
                let (p, bytes) = get_prefix(&mut r, f, len, omitted, *default).inspect_err(|_| {
                    // Later ones would be completed in the wrong way.
                    if flags & SET_PREFIX != 0 {
                        *default = None;
                    }
                })?;
                if flags & SET_PREFIX != 0 {
                    *default = Some(bytes);
                }
                if flags & SET_ID != 0 {
                    let mut i = [0; 8];
                    if f == 1 {
                        i[4..].copy_from_slice(&bytes[..4]);
                    } else {
                        i.copy_from_slice(&bytes[8..]);
                    }
                    s.id = Some(RouterId(i)).filter(|i| !bad_id(i));
                }
                Some(p)
            };
            let Some(e) = extra(r)? else { return Ok(None) };
            let nexthop = if f == 1 { s.v4_hop } else { s.v6_hop };
            if metric != INFINITY && (s.id.is_none() || nexthop.is_none()) {
                return Err(Malformed);
            }
            return Ok(Some(Msg::Update(Update { prefix, id: s.id, nexthop, interval, seqno, metric, channels: e.channels })));
        }
        tlv::ROUTE_REQUEST => {
            let (f, len) = (r.u8()?, r.u8()?);
            Msg::RouteRequest(if f == 0 { None } else { Some(get_prefix(&mut r, f, len, 0, None)?.0) })
        }
        tlv::SEQNO_REQUEST => {
            let (f, len, seqno, hops, _) = (r.u8()?, r.u8()?, r.u16()?, r.u8()?, r.u8()?);
            let id = RouterId(r.array()?);
            Msg::SeqnoRequest { prefix: get_prefix(&mut r, f, len, 0, None)?.0, seqno, hops, id }
        }
        _ => return Ok(None),
    };
    Ok(extra(r)?.map(|_| m))
}

/// Collects messages into packets of limited size.
pub struct Writer {
    max: usize,
    done: Vec<Vec<u8>>,
    b: Vec<u8>,
    id: Option<RouterId>,
    hops: BTreeMap<bool, IpAddr>,
    last: BTreeMap<bool, Vec<u8>>,
    /// Our own address, which needs no mention.
    src: Ipv6Addr,
}

impl Writer {
    pub fn new(max: usize, src: Ipv6Addr) -> Writer {
        Writer { max, done: vec![], b: vec![], id: None, hops: BTreeMap::new(), last: BTreeMap::new(), src }
    }

    fn close(&mut self) {
        if self.b.len() > HEADER {
            let n = self.b.len() - HEADER;
            self.b.set16(2, n as u16);
            self.done.push(std::mem::take(&mut self.b));
        }
        self.b.clear();
        self.id = None;
        self.hops.clear();
        self.last.clear();
    }

    /// Make room for so many bytes; what was said in an earlier packet has to be repeated.
    fn room(&mut self, n: usize) {
        if self.b.len() + n > self.max {
            self.close();
        }
        if self.b.is_empty() {
            self.b.p8(MAGIC).p8(VERSION).p16(0);
        }
    }

    fn tlv(&mut self, t: u8, f: impl FnOnce(&mut Vec<u8>)) {
        self.b.p8(t).p8(0);
        let start = self.b.len();
        f(&mut self.b);
        self.b[start - 1] = (self.b.len() - start) as u8;
    }

    pub fn add(&mut self, m: &Msg) {
        self.room(48);
        let put_prefix = |o: &mut Vec<u8>, p: &Prefix| {
            o.bytes(&octets(p.addr())[..(p.len() as usize).div_ceil(8)]);
        };
        let family = |p: &Prefix| if p.is_ipv6() { 2 } else { 1 };
        match m {
            Msg::AckRequest { nonce, interval } => self.tlv(tlv::ACK_REQUEST, |o| {
 o.p16(0).p16(*nonce).p16(*interval);
 }),
            Msg::Ack { nonce } => self.tlv(tlv::ACK, |o| {
 o.p16(*nonce);
 }),
            Msg::Hello { unicast, seqno, interval, sent } => self.tlv(tlv::HELLO, |o| {
                o.p16(if *unicast { UNICAST } else { 0 }).p16(*seqno).p16(*interval);
                if let Some(t) = sent {
                    o.p8(sub::TIMESTAMP).p8(4).p32(*t);
                }
            }),
            Msg::Ihu { addr, rxcost, interval, times } => self.tlv(tlv::IHU, |o| {
                o.p8(addr.map_or(0, self::family)).p8(0).p16(*rxcost).p16(*interval);
                if let Some(a) = addr {
                    put_addr(o, *a);
                }
                if let Some((a, b)) = times {
                    o.p8(sub::TIMESTAMP).p8(8).p32(*a).p32(*b);
                }
            }),
            Msg::Update(u) => self.update(u),
            Msg::RouteRequest(None) => self.tlv(tlv::ROUTE_REQUEST, |o| {
 o.p8(0).p8(0);
 }),
            Msg::RouteRequest(Some(p)) => self.tlv(tlv::ROUTE_REQUEST, |o| {
                o.p8(family(p)).p8(p.len());
                put_prefix(o, p);
            }),
            Msg::SeqnoRequest { prefix: p, seqno, hops, id } => self.tlv(tlv::SEQNO_REQUEST, |o| {
                o.p8(family(p)).p8(p.len()).p16(*seqno).p8(*hops).p8(0).bytes(&id.0);
                put_prefix(o, p);
            }),
        }
    }

    fn update(&mut self, u: &Update) {
        // With router ID and next hop.
        self.room(12 + 20 + 40);
        if let Some(i) = u.id.filter(|i| self.id != Some(*i)) {
            self.tlv(tlv::ROUTER_ID, |o| {
 o.p16(0).bytes(&i.0);
 });
            self.id = Some(i);
        }
        let Some(p) = u.prefix else {
            return self.tlv(tlv::UPDATE, |o| {
 o.p32(0).p16(u.interval).p16(u.seqno).p16(INFINITY);
 });
        };
        let v6 = p.is_ipv6();
        if let Some(h) = u.nexthop {
            let known = self.hops.get(&v6).copied().or(v6.then_some(self.src.into()));
            if known != Some(h) {
                self.tlv(tlv::NEXT_HOP, |o| {
                    o.p8(family(h)).p8(0);
                    put_addr(o, h);
                });
                self.hops.insert(v6, h);
            }
        }
        let a = octets(p.addr());
        let n = (p.len() as usize).div_ceil(8);
        let same = self.last.get(&v6).map_or(0, |l| l.iter().zip(&a[..n]).take_while(|(x, y)| x == y).count());
        self.tlv(tlv::UPDATE, |o| {
            o.p8(if v6 { 2 } else { 1 }).p8(SET_PREFIX).p8(p.len()).p8(same as u8);
            o.p16(u.interval).p16(u.seqno).p16(u.metric).bytes(&a[same..n]);
            let k = u.channels.iter().take_while(|c| **c != 0).count();
            if k > 0 {
                o.p8(sub::DIVERSITY).p8(k as u8).bytes(&u.channels[..k]);
            }
        });
        self.last.insert(v6, a);
    }

    pub fn finish(mut self) -> Vec<Vec<u8>> {
        self.close();
        self.done
    }
}

/// How much newer `a` is than `b`, on a circle.
pub fn seqno_diff(a: u16, b: u16) -> i16 {
    a.wrapping_sub(b) as i16
}

#[cfg(test)]
mod tests {
    use super::*;

    const SRC: Ipv6Addr = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);

    fn update(p: &str, metric: u16) -> Update {
        let prefix: Prefix = p.parse().unwrap();
        let nexthop = if prefix.is_ipv6() { SRC.into() } else { "10.0.0.1".parse().unwrap() };
        Update { prefix: Some(prefix), id: Some(RouterId([1, 2, 3, 4, 5, 6, 7, 8])), nexthop: Some(nexthop), interval: 1600, seqno: 9, metric, channels: [0; CHANNELS] }
    }

    fn write(all: &[Msg], max: usize) -> Vec<Vec<u8>> {
        let mut w = Writer::new(max, SRC);
        all.iter().for_each(|m| w.add(m));
        w.finish()
    }

    fn sample() -> Vec<Msg> {
        let id = RouterId([8; 8]);
        let p = |s: &str| s.parse::<Prefix>().unwrap();
        vec![
            Msg::AckRequest { nonce: 7, interval: 100 },
            Msg::Ack { nonce: 7 },
            Msg::Hello { unicast: false, seqno: 5, interval: 400, sent: None },
            Msg::Hello { unicast: true, seqno: 6, interval: 0, sent: Some(77) },
            Msg::Ihu { addr: None, rxcost: 96, interval: 1200, times: None },
            Msg::Ihu { addr: Some("fe80::2".parse().unwrap()), rxcost: 96, interval: 1200, times: Some((1, 2)) },
            Msg::Ihu { addr: Some("2001:db8::2".parse().unwrap()), rxcost: INFINITY, interval: 1200, times: None },
            Msg::Ihu { addr: Some("10.0.0.2".parse().unwrap()), rxcost: INFINITY, interval: 1200, times: None },
            Msg::Update(update("2001:db8:1::/48", 5)),
            Msg::Update(update("2001:db8:1:2::/64", 5)),
            Msg::Update(update("10.1.0.0/16", 5)),
            Msg::Update(update("0.0.0.0/0", 5)),
            Msg::Update(Update { channels: [1, 255, 0, 0, 0, 0, 0, 0], ..update("10.1.2.0/24", 5) }),
            Msg::Update(Update { nexthop: Some("fe80::9".parse().unwrap()), id: Some(id), ..update("::/0", 5) }),
            Msg::Update(Update { id: Some(id), ..update("2001:db8::1/128", INFINITY) }),
            Msg::RouteRequest(None),
            Msg::RouteRequest(Some(p("10.0.0.0/8"))),
            Msg::RouteRequest(Some(p("::/0"))),
            Msg::SeqnoRequest { prefix: p("2001:db8::/32"), seqno: 5, hops: 64, id },
            Msg::SeqnoRequest { prefix: p("10.1.128.0/17"), seqno: 5, hops: 64, id },
        ]
    }

    #[test]
    fn round_trip() {
        let b = write(&sample(), 1400);
        assert_eq!(b.len(), 1);
        assert_eq!(decode(&b[0], SRC).unwrap(), sample());
        // In small packets: the same, with everything repeated that is needed.
        let b = write(&sample(), 100);
        assert!(b.len() > 4 && b.iter().all(|b| b.len() <= 100));
        let all: Vec<Msg> = b.iter().flat_map(|b| decode(b, SRC).unwrap()).collect();
        assert_eq!(all, sample());
        assert!(write(&[], 100).is_empty());
        // The next hop comes from the sender's address.
        let w = Msg::Update(Update { prefix: None, id: None, ..update("::/0", INFINITY) });
        assert_eq!(decode(&write(std::slice::from_ref(&w), 100)[0], SRC).unwrap(), [w]);
    }

    #[test]
    fn compression() {
        // Prefixes share bytes, and router ID and next hop are said once.
        let one = write(&[Msg::Update(update("2001:db8:1:1::/64", 5))], 1400)[0].len();
        let two = write(&[Msg::Update(update("2001:db8:1:1::/64", 5)), Msg::Update(update("2001:db8:1:2::/64", 5))], 1400)[0].len();
        assert_eq!((one, two - one), (4 + 12 + 12 + 8, 12 + 1));
    }

    fn raw(tlvs: &[&[u8]]) -> Vec<Msg> {
        let body = tlvs.concat();
        let mut b = vec![42, 2, 0, body.len() as u8];
        b.extend(body);
        // A trailer.
        b.extend([16, 1, 0]);
        decode(&b, SRC).unwrap()
    }

    #[test]
    fn odd_ones() {
        let id: &[u8] = &[6, 10, 0, 0, 1, 1, 1, 1, 1, 1, 1, 1];
        let up = |flags, omitted, bytes: &[u8], tail: &[u8]| {
            let mut v = vec![8, (10 + bytes.len() + tail.len()) as u8, 2, flags, 64, omitted, 0, 100, 0, 1, 0, 5];
            v.extend(bytes);
            v.extend(tail);
            v
        };
        let full = [0x20, 1, 0xd, 0xb8, 0, 0, 0, 1];
        assert_eq!(raw(&[&[0], &[1, 2, 0, 0], id, &up(0x80, 0, &full, &[]), &up(0, 7, &[2], &[])]).len(), 2);
        // Without a router ID, with one that is not allowed, and without a default prefix.
        assert_eq!(raw(&[&up(0, 0, &full, &[])]), []);
        assert_eq!(raw(&[&[6, 10, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0], &up(0, 0, &full, &[])]), []);
        assert_eq!(raw(&[id, &up(0, 7, &[2], &[])]), []);
        // Something mandatory: ignored, but it still sets the prefix.
        assert_eq!(raw(&[id, &up(0x80, 0, &full, &[128, 1, 0]), &up(0, 7, &[2], &[9, 1, 0])]).len(), 1);
        // The router ID from the prefix.
        let v = raw(&[&[8, 26, 2, 0x40, 128, 0, 0, 100, 0, 1, 0, 5, 0x20, 1, 0xd, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 7]]);
        assert!(matches!(v[..], [Msg::Update(Update { id: Some(RouterId([0, 0, 0, 0, 0, 0, 0, 7])), .. })]));
        // IPv4 without a next hop, and unknown families and messages.
        assert_eq!(raw(&[id, &[8, 11, 1, 0, 8, 0, 0, 100, 0, 1, 0, 5, 10]]), []);
        assert_eq!(raw(&[id, &[8, 11, 4, 0, 8, 0, 0, 100, 0, 1, 0, 5, 10], &[200, 1, 1], &[7, 3, 9, 0, 0], &[5, 6, 4, 0, 0, 0, 0, 0]]), []);
        for b in [&[42, 2, 0][..], &[43, 2, 0, 0], &[42, 3, 0, 0], &[42, 2, 0, 5, 0], &[42, 2, 0, 2, 4, 9]] {
            assert!(decode(b, SRC).is_err());
        }
    }

    #[test]
    fn nonsense() {
        let good = write(&sample(), 1400).remove(0);
        let mut rng = proto_rt::Rng::new(1);
        for _ in 0..100_000 {
            let mut b = good.clone();
            for _ in 0..rng.range(1, 5) {
                let i = rng.range(4, b.len() as u64 - 1) as usize;
                b[i] = rng.u64() as u8;
            }
            let _ = decode(&b, SRC);
        }
    }

    #[test]
    fn seqnos() {
        assert_eq!((seqno_diff(1, 0xffff), seqno_diff(5, 7), seqno_diff(3, 3)), (2, -2, 0));
    }
}
